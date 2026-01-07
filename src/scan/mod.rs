use crate::rawsock::{Interface, IpPacket};
use crate::scan::target::Targets;
use crate::scan::tcp::tcp_probe_v4;
use async_scoped::TokioScope;
use governor::{Quota, RateLimiter};
use nonzero_ext::nonzero;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::tcp::TcpPacket;
use pnet::packet::Packet;
use std::net::Ipv4Addr;
use std::sync::Arc;

pub mod target;
mod tcp;

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub iface: Interface,
    pub src_v4: Ipv4Addr,
    pub src_port: u16,

    pub targets: Targets,
}

pub async fn do_scan(config: ScanConfig) {
    let rate = RateLimiter::direct(Quota::per_second(nonzero!(100_000_000u32)));
    let config = Arc::new(config);

    TokioScope::scope_and_block(|s| {
        s.spawn(async {
            let config = Arc::clone(&config);
            let mut sock = config.iface.open().unwrap();

            for target in config.targets.iter_v4() {
                rate.until_ready().await;
                tcp_probe_v4(&config, &mut sock, target);
            }
        });

        s.spawn(async {
            let config = Arc::clone(&config);
            let mut sock = config.iface.open().unwrap();

            loop {
                match sock.recv().unwrap() {
                    Some(IpPacket::V4(ip_pk)) => match ip_pk.get_next_level_protocol() {
                        IpNextHeaderProtocols::Tcp => {
                            println!(
                                "open: {:?}:{:?}",
                                ip_pk.get_source(),
                                TcpPacket::new(ip_pk.payload()).unwrap().get_source()
                            );
                        }
                        _ => {}
                    },
                    Some(IpPacket::V6(_)) => todo!(),
                    None => {}
                }
            }
        });
    });
}
