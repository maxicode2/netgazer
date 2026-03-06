use crate::rawsock::Interface;
use crate::scan::target::{Target, Socket, Targets};
use crate::scan::tcp::tcp_scan;
use rules::Rules;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use governor::Quota;
use tokio::spawn;
use tokio::sync::mpsc;

mod result;
pub mod rules;
pub mod target;
mod tcp;

#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub iface: Interface,
    pub src_v4: Ipv4Addr,

    pub rules: Rules,

    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub max_banner_len: usize,

    pub spew_rate: Quota,
    pub spew_hwm: usize,
    pub spew_buffer: usize,
}

pub async fn do_scan(cfg: ScanConfig, targets: Targets) {
    let ctx = Arc::new(cfg);

    let (tx, tcp_rx) = mpsc::channel::<Target>(1024);
    let (syn_tx, mut syn_out) = mpsc::channel::<Target>(1024);
    tx
        .send(Target {
            ip: Ipv4Addr::new(142, 250, 189, 206),
            socket: Socket::TCP(80),
        })
        .await
        .unwrap();
    tx
        .send(Target {
            ip: Ipv4Addr::new(142, 250, 189, 206),
            socket: Socket::TCP(443),
        })
        .await
        .unwrap();
    tx
        .send(Target {
            ip: Ipv4Addr::new(172, 65, 217, 91),
            socket: Socket::TCP(25565),
        })
        .await
        .unwrap();

    tokio::try_join! {
        spawn(async move {
            tcp_scan(Arc::clone(&ctx), tcp_rx, syn_tx).await;
        }),
        // spawn(async move {
        //     while let Some(target) = syn_out.recv().await {
        //         println!("open: {:?}:{:?}", target.ip, target.socket);
        //     }
        // })
    }
    .unwrap();
}
