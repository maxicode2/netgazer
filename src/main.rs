mod rawsock;
mod scan;

use crate::rawsock::Interface;
use crate::scan::target::Targets;
use crate::scan::{ScanConfig, do_scan};
use pnet::ipnetwork::Ipv4Network;
use std::net::Ipv4Addr;

#[tokio::main]
async fn main() {
    let iface = Interface::new("en0".to_string(), Ipv4Addr::new(192, 168, 1, 254))
        .await
        .unwrap();

    let cfg = ScanConfig {
        src_v4: iface.v4_addr(),
        src_port: 61337,
        iface,

        targets: Targets::new(
            vec![Ipv4Network::new(Ipv4Addr::new(1, 0, 0, 0), 8).unwrap()],
            vec![80, 443],
        ),
    };

    do_scan(cfg).await;

    // let pb = ProgressBar::new(cfg.targets.len() as u64);
    // pb.set_style(
    //     ProgressStyle::default_bar()
    //         .template("{spinner:.green} [{eta_precise}>{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({per_sec}) active:{active} nyield:{nyield}")
    //         .unwrap()
    //         .progress_chars("#>-")
    // );
    //
    // pb.finish_with_message("Scan complete");
}
