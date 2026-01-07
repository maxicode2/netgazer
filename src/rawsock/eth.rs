use crate::rawsock::{Adapter, IpPacket};
use async_scoped::TokioScope;
use async_trait::async_trait;
use pnet::datalink;
use pnet::datalink::Channel::Ethernet;
use pnet::datalink::{DataLinkReceiver, DataLinkSender, MacAddr};
use pnet::ipnetwork::IpNetwork;
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::{MutablePacket, Packet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::sync::Mutex;

pub struct EthernetAdapter {
    name: String,
    tx: Mutex<Box<dyn DataLinkSender>>,
    rx: Mutex<Box<dyn DataLinkReceiver>>,

    mac: MacAddr,
    v4_gateway: MacAddr,
    v4_addr: Ipv4Addr,
}

impl EthernetAdapter {
    pub async fn new(name: String, gateway_v4: Ipv4Addr) -> io::Result<Self> {
        let iface = datalink::interfaces()
            .into_iter()
            .find(|iface| iface.name == name)
            .unwrap();
        let chan = datalink::channel(
            &iface,
            datalink::Config {
                write_buffer_size: 32768,
                read_buffer_size: 32768,
                ..Default::default()
            },
        )?;
        if let Ethernet(mut tx, mut rx) = chan {
            let mac = iface
                .mac
                .ok_or(io::Error::from(io::ErrorKind::AddrNotAvailable))?;

            let v4_addr = iface
                .ips
                .iter()
                .find(|net| net.contains(IpAddr::V4(gateway_v4)))
                .map(IpNetwork::ip);
            let v4_addr = match v4_addr {
                Some(IpAddr::V4(addr)) => addr,
                Some(_) => unreachable!("Unexpected network type"),
                None => return Err(io::Error::from(io::ErrorKind::AddrNotAvailable)),
            };

            let v4_gateway = Self::arp_probe(&mut tx, &mut rx, mac, v4_addr, gateway_v4).await?;

            Ok(EthernetAdapter {
                name,
                tx: Mutex::new(tx),
                rx: Mutex::new(rx),

                mac,
                v4_gateway,
                v4_addr,
            })
        } else {
            Err(io::Error::new(
                io::ErrorKind::Other,
                "Requested interface is not of type ethernet",
            ))
        }
    }

    async fn arp_probe(
        tx: &mut Box<dyn DataLinkSender>,
        rx: &mut Box<dyn DataLinkReceiver>,
        mac: MacAddr,
        ip: Ipv4Addr,
        target: Ipv4Addr,
    ) -> io::Result<MacAddr> {
        // FIXME: this is technically incorrect because we could receive the arp response
        //        before the read loop begins
        let mut buf = vec![0u8; 14 + 28];
        let mut eth_pkt = MutableEthernetPacket::new(&mut buf).unwrap();
        eth_pkt.set_source(mac);
        eth_pkt.set_destination(MacAddr::broadcast());
        eth_pkt.set_ethertype(EtherTypes::Arp);

        let mut arp_pkt = MutableArpPacket::new(eth_pkt.payload_mut()).unwrap();
        arp_pkt.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp_pkt.set_protocol_type(EtherTypes::Ipv4);
        arp_pkt.set_hw_addr_len(6);
        arp_pkt.set_proto_addr_len(4);
        arp_pkt.set_operation(ArpOperations::Request);
        arp_pkt.set_sender_hw_addr(mac);
        arp_pkt.set_sender_proto_addr(ip);
        arp_pkt.set_target_hw_addr(MacAddr::zero());
        arp_pkt.set_target_proto_addr(target);

        match tx.send_to(buf.as_slice(), None) {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(e),
            None => {
                // pnet's implementations of send_to appear to only return
                // None when the packet won't fit in the tx buffer?
                return Err(io::Error::from(io::ErrorKind::ResourceBusy));
            }
        }

        let timeout_duration = Duration::from_secs(5);
        let start = std::time::Instant::now();

        let (_, res) = TokioScope::scope_and_block(|s| {
            s.spawn_blocking(|| {
                loop {
                    if start.elapsed() > timeout_duration {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }

                    match rx.next() {
                        Ok(data) => {
                            if let Some(eth_pk) = EthernetPacket::new(data) {
                                if eth_pk.get_ethertype() != EtherTypes::Arp {
                                    continue;
                                }
                                // TODO: check destination mac?

                                if let Some(arp_pk) = ArpPacket::new(eth_pk.payload())
                                    && arp_pk.get_operation() == ArpOperations::Reply
                                    && arp_pk.get_sender_proto_addr() == target
                                {
                                    return Ok(arp_pk.get_sender_hw_addr());
                                }
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            })
        });

        res.into_iter().next().unwrap()?
    }
}

#[async_trait]
impl Adapter for EthernetAdapter {
    fn v4_addr(&self) -> Ipv4Addr {
        self.v4_addr
    }

    async fn send(&mut self, data: &[u8]) -> Option<io::Result<()>> {
        let ip_ver = data[0] >> 4;
        match ip_ver {
            4 => {
                let mut buf = vec![0u8; 18 + data.len()];
                let mut eth_pkt = MutableEthernetPacket::new(buf.as_mut_slice()).unwrap();
                eth_pkt.set_destination(self.v4_gateway);
                eth_pkt.set_source(self.mac);
                eth_pkt.set_ethertype(EtherTypes::Ipv4);
                eth_pkt.set_payload(data);

                self.tx.lock().await.send_to(&*buf, None)
            }
            6 => {
                todo!("IP version 6 not implemented")
            }
            _ => {
                unimplemented!("IP version {ip_ver} is not supported");
            }
        }
    }
    async fn recv(&mut self) -> io::Result<Option<IpPacket>> {
        let mut rx = self.rx.lock().await;
        let data = rx.next()?;
        let eth_pk = EthernetPacket::new(data).unwrap();

        if eth_pk.get_destination() != self.mac {
            return Ok(None);
        }

        match eth_pk.get_ethertype() {
            EtherTypes::Ipv4 => {
                // Get the IP packet portion from the ethernet payload
                let ip_data = eth_pk.payload();
                match Ipv4Packet::new(ip_data) {
                    None => Ok(None),
                    Some(ip_pk) => {
                        if ip_pk.get_destination() != self.v4_addr {
                            return Ok(None);
                        }
                        // Copy the packet data to owned memory
                        let owned_data = ip_pk.packet().to_vec();
                        let owned_packet = Ipv4Packet::owned(owned_data).unwrap();
                        Ok(Some(IpPacket::V4(owned_packet)))
                    }
                }
            }
            EtherTypes::Ipv6 => {
                // TODO: implement this
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}
