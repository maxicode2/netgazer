use crate::rawsock::Interface;
use crate::scan::result::TargetResult;
use crate::scan::result::collect::collect_results;
use crate::scan::target::{Target, Targets};
use crate::scan::tcp::tcp_scan;
use governor::Quota;
use indicatif::{ProgressBar, ProgressStyle};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::spawn;
use tokio::sync::mpsc;

mod result;
pub mod target;
mod tcp;

#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub iface: Interface,
    pub src_v4: Ipv4Addr,
    pub out_path: String,

    pub connect_timeout: Duration,
    pub timeout: Duration,

    pub spew_rate: Quota,
    pub spew_hwm: usize,
    pub spew_buffer: usize,
    pub slurp_timeout: Duration,
}

pub async fn do_scan(cfg: ScanConfig, targets: Targets) {
    let ctx = Arc::new(cfg);

    let (tx, tcp_rx) = mpsc::channel::<Target>(1024);
    let (tcp_tx, rx) = mpsc::channel::<TargetResult>(1024);

    // tx
    //     .send(Target {
    //         ip: Ipv4Addr::new(142, 250, 189, 206),
    //         socket: Socket::TCP(80),
    //     })
    //     .await
    //     .unwrap();
    // tx
    //     .send(Target {
    //         ip: Ipv4Addr::new(142, 250, 189, 206),
    //         socket: Socket::TCP(443),
    //     })
    //     .await
    //     .unwrap();
    // tx
    //     .send(Target {
    //         ip: Ipv4Addr::new(172, 65, 217, 91),
    //         socket: Socket::TCP(25565),
    //     })
    //     .await
    //     .unwrap();

    tokio::try_join! {
        spawn(async move {
            let pb = ProgressBar::new(targets.len());
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.green} [{eta_precise}>{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({per_sec}) active:{active} nyield:{nyield}")
                    .unwrap()
                    .progress_chars("#>-")
            );
            for x in targets.iter() {
                tx.send(x).await.unwrap();
                pb.inc(1);
            }
            drop(tx);
        }),
        spawn(async move {
            tcp_scan(Arc::clone(&ctx), tcp_rx, tcp_tx).await;
        }),
        spawn(async move {
            collect_results(rx, "out.db".to_string()).await;
        }),
        // spawn(async move {
        //     while let Some(target) = syn_out.recv().await {
        //         println!("open: {:?}:{:?}", target.ip, target.socket);
        //     }
        // })
    }
    .unwrap();
}
