use crate::rawsock::{Adapter, IpPacket};
use crate::scan::target::Targets;
use crate::scan::tcp::tcp_probe_v4;
use governor::{Quota, RateLimiter};
use nonzero_ext::nonzero;
use pnet::packet::Packet;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::tcp::TcpPacket;
use std::mem;
use std::net::Ipv4Addr;
use tokio::spawn;

pub mod target;
mod tcp;

pub struct ScanConfig {
    pub adapter: Box<dyn Adapter>,
    pub src_v4: Ipv4Addr,
    pub src_port: u16,

    pub targets: Targets,
}

pub struct B(*mut ScanConfig);
unsafe impl Send for B {}

pub async fn do_scan(mut config: ScanConfig) {
    let rate = RateLimiter::direct(Quota::per_second(nonzero!(100_000_000u32)));

    let c1: B = B(&mut config as *mut ScanConfig);
    let c2: B = B(&mut config as *mut ScanConfig);
    let c3: B = B(&mut config as *mut ScanConfig);

    let send = spawn(async move {
        let c1 = c1;
        let c4 = c3;
        for target in unsafe { &mut *c4.0 }.targets.iter_v4() {
            rate.until_ready().await;
            tcp_probe_v4(unsafe { &mut *c1.0 }, target).await;
        }
    });

    let recv = spawn(async move {
        let c2 = c2;
        let config = unsafe { &mut *c2.0 };
        loop {
            match config.adapter.recv().await.unwrap() {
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
                None => {}
            }
        }
    });
    tokio::join!(send, recv);
    mem::drop(config);
}
