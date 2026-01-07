use async_scoped::TokioScope;
use pnet::datalink;
use pnet::datalink::{Channel, DataLinkReceiver, DataLinkSender, NetworkInterface};
use pnet::ipnetwork::IpNetwork;
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::{MutablePacket, Packet};
use pnet::util::MacAddr;
use std::fmt::Debug;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

pub struct IpAddrs {
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}

#[derive(Debug)]
pub enum IpPacket<'a> {
    V4(Ipv4Packet<'a>),
    V6(Ipv6Packet<'a>),
}

#[derive(Debug, Clone)]
pub enum Interface {
    L2 {
        iface: NetworkInterface,
        v4_addr: Ipv4Addr,

        mac: MacAddr,
        gateway: MacAddr,
    },
    L3 {
        iface: NetworkInterface,
        v4_addr: Ipv4Addr,
    },
}
impl Interface {
    pub async fn new(name: String, gateway_v4: Ipv4Addr) -> io::Result<Interface> {
        let iface = datalink::interfaces()
            .into_iter()
            .find(|iface| iface.name == name)
            .unwrap();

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

        match iface.mac {
            Some(mac) => {
                let chan = datalink::channel(
                    &iface,
                    datalink::Config {
                        write_buffer_size: 32768,
                        read_buffer_size: 32768,
                        ..Default::default()
                    },
                )?;
                if let Channel::Ethernet(mut tx, mut rx) = chan {
                    Ok(Interface::L2 {
                        iface,
                        v4_addr,
                        mac,
                        gateway: arp_probe(&mut tx, &mut rx, mac, v4_addr, gateway_v4).await?,
                    })
                } else {
                    unreachable!("Unexpected network type");
                }
            }
            None => Ok(Interface::L3 { iface, v4_addr }),
        }
    }

    pub fn open(&self) -> io::Result<IpSocket> {
        let chan = datalink::channel(
            &self.iface(),
            datalink::Config {
                write_buffer_size: 32768,
                read_buffer_size: 32768,
                ..Default::default()
            },
        )?;
        if let Channel::Ethernet(tx, rx) = chan {
            Ok(IpSocket {
                iface: self,
                tx,
                rx,
            })
        } else {
            unreachable!("Unexpected network type");
        }
    }

    pub fn v4_addr(&self) -> Ipv4Addr {
        match self {
            Interface::L2 { v4_addr, .. } | Interface::L3 { v4_addr, .. } => *v4_addr,
        }
    }
    fn iface(&self) -> &NetworkInterface {
        match self {
            Interface::L2 { iface, .. } | Interface::L3 { iface, .. } => iface,
        }
    }
}

pub struct IpSocket<'a> {
    iface: &'a Interface,

    tx: Box<dyn DataLinkSender>,
    rx: Box<dyn DataLinkReceiver>,
}

impl IpSocket<'_> {
    pub fn send(&mut self, ip_pk: &[u8]) -> Option<io::Result<()>> {
        match self.iface {
            Interface::L2 { mac, gateway, .. } => {
                let mut buf = vec![0u8; 18 + ip_pk.len()];
                let mut eth_pk = MutableEthernetPacket::new(buf.as_mut_slice()).unwrap();
                eth_pk.set_destination(*gateway);
                eth_pk.set_source(*mac);
                eth_pk.set_payload(ip_pk);

                let ip_ver = ip_pk[0] >> 4;
                eth_pk.set_ethertype(match ip_ver {
                    4 => EtherTypes::Ipv4,
                    6 => EtherTypes::Ipv6,
                    _ => panic!("Unknown IP version"),
                });

                self.tx.send_to(&*buf, None)
            }
            Interface::L3 { .. } => self.tx.send_to(&*ip_pk, None),
        }
    }
    pub fn recv(&mut self) -> io::Result<Option<IpPacket<'_>>> {
        let data = self.rx.next()?;
        let ip_pk: Option<IpPacket> = match self.iface {
            Interface::L2 { mac, .. } => {
                let eth_pk = EthernetPacket::new(data).unwrap();
                if eth_pk.get_destination() != *mac {
                    return Ok(None);
                }
                let ethertype = eth_pk.get_ethertype();

                // Extract IP data directly from data slice to avoid borrowing from eth_pk
                let ip_data = &data[14..]; // Ethernet header is 14 bytes
                let ip_ver = ip_data[0] >> 4;
                match (ethertype, ip_ver) {
                    (EtherTypes::Ipv4, 4) => Ipv4Packet::new(ip_data).map(IpPacket::V4),
                    (EtherTypes::Ipv6, 6) => Ipv6Packet::new(ip_data).map(IpPacket::V6),
                    _ => None,
                }
            }
            Interface::L3 { .. } => {
                let ip_ver = data[0] >> 4;
                match ip_ver {
                    4 => Ipv4Packet::new(data).map(IpPacket::V4),
                    6 => Ipv6Packet::new(data).map(IpPacket::V6),
                    _ => None,
                }
            }
        };

        match ip_pk {
            None => return Ok(None),
            Some(IpPacket::V4(ref ip_pk)) => {
                if ip_pk.get_destination() != self.iface.v4_addr() {
                    return Ok(None);
                }
            }
            Some(IpPacket::V6(ref ip_pk)) => {
                // TODO: implement this
                return Ok(None);
            }
        }

        Ok(ip_pk)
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
