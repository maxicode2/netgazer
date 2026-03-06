use crate::rawsock::IpPacket;
use crate::scan::ScanConfig;
use crate::scan::result::PortState;
use crate::scan::target::{Target, Socket};
use governor::clock::Clock;
use governor::{Quota, RateLimiter};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{MutableIpv4Packet, checksum as ipv4_checksum};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags, TcpPacket, ipv4_checksum as tcp_checksum};
use pnet::packet::{MutablePacket, Packet};
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;

pub fn tcp_syn_scan(
    cfg: Arc<ScanConfig>,
    mut inp: mpsc::Receiver<Target>,
) -> impl Stream<Item = (Target, PortState)> {
    let (sink, out) = mpsc::channel(cfg.spew_buffer);
    let backpressure = sink.clone();

    let src_port_rsvp = Arc::new(PortRSVP::new().unwrap());
    let src_port = src_port_rsvp.port;
    let rate = RateLimiter::direct(cfg.spew_rate);

    let send_cfg = Arc::clone(&cfg);
    let send_thread = tokio::task::spawn_blocking(move || {
        let mut sock = send_cfg.iface.open().unwrap();
        let mut probe = DialProbe::new();

        while let Some(target) = inp.blocking_recv() {
            while backpressure.capacity() >= send_cfg.spew_hwm {
                sleep(Duration::from_millis(100)); // TODO: calculate based on rate
                log::warn!("SYN Buffer high water mark reached. Is the send thread too slow?")
            }

            while let Err(wait) = rate.check() {
                sleep(wait.wait_time_from(rate.clock().now()))
            }
            let probe = probe.build(send_cfg.src_v4, src_port, target.ip, target.socket.into());
            sock.send(probe);
        }

        drop(Arc::clone(&src_port_rsvp));
    });

    let recv_ctx = Arc::clone(&cfg);
    tokio::task::spawn_blocking(move || {
        let ctx = recv_ctx;
        let mut sock = ctx.iface.open().unwrap();

        while !send_thread.is_finished() {
            let res = sock.recv().unwrap();
            let (target, proto, payload) = match &res {
                Some(IpPacket::V4(ip_pk)) => (
                    |socket| {
                        Target {
                            ip: ip_pk.get_source(),
                            socket,
                        }
                    },
                    ip_pk.get_next_level_protocol(),
                    ip_pk.payload(),
                ),
                Some(IpPacket::V6(_)) => todo!(),
                None => continue,
            };

            match proto {
                IpNextHeaderProtocols::Tcp => {
                    let pk = TcpPacket::new(payload).unwrap();
                    let socket = target(Socket::TCP(pk.get_source()));
                    let state = if pk.get_flags() & (TcpFlags::SYN | TcpFlags::ACK) > 0 {
                        PortState::Open
                    } else {
                        PortState::Closed
                    };

                    sink.blocking_send((socket, state)).unwrap();
                }
                _ => continue,
            }
        }

        sleep(Duration::from_secs(5));
    });

    ReceiverStream::new(out)
}

struct DialProbe {
    buf: [u8; 20 + 24],
}
impl DialProbe {
    fn new() -> Self {
        DialProbe { buf: [0; 20 + 24] }
    }
    fn build(
        &mut self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> &[u8; 20 + 24] {
        let mut ip_pk = MutableIpv4Packet::new(&mut self.buf).unwrap();

        ip_pk.set_version(4);
        ip_pk.set_header_length(5);
        ip_pk.set_total_length(44);
        ip_pk.set_identification(rand::random());
        ip_pk.set_flags(0);
        ip_pk.set_fragment_offset(0);
        ip_pk.set_ttl(64);
        ip_pk.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip_pk.set_source(src_ip);
        ip_pk.set_destination(dst_ip);
        ip_pk.set_checksum(ipv4_checksum(&ip_pk.to_immutable()));

        let mut tcp_pk = MutableTcpPacket::new(ip_pk.payload_mut()).unwrap();
        tcp_pk.set_source(src_port);
        tcp_pk.set_destination(dst_port);
        tcp_pk.set_sequence(rand::random());
        tcp_pk.set_acknowledgement(0);
        tcp_pk.set_data_offset(5);
        tcp_pk.set_flags(TcpFlags::SYN);
        tcp_pk.set_window(1024);
        tcp_pk.set_urgent_ptr(0);
        // tcp_pk.set_options(&[TcpOption::mss(1460)]);

        tcp_pk.set_checksum(tcp_checksum(&tcp_pk.to_immutable(), &src_ip, &dst_ip));

        &self.buf
    }
}

struct PortRSVP {
    _sock: TcpListener,
    port: u16,
}
impl PortRSVP {
    pub fn new() -> io::Result<PortRSVP> {
        let sock = TcpListener::bind("0.0.0.0:0")?;
        let port = sock.local_addr()?.port();
        Ok(PortRSVP { _sock: sock, port })
    }
}
