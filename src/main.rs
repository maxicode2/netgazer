mod rawsock;
mod scan;

use crate::scan::target::Targets;
use crate::scan::{ScanConfig, do_scan};
use pnet::ipnetwork::Ipv4Network;
use pnet::packet::{MutablePacket, Packet};
use rawsock::Adapter;
use rawsock::eth::EthernetAdapter;
use std::net::Ipv4Addr;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_millis(1000);
const MAX_CONCURRENCY: usize = 10000;

#[tokio::main]
async fn main() {
    let adapter = EthernetAdapter::new("en0".to_string(), Ipv4Addr::new(192, 168, 1, 254))
        .await
        .unwrap();

    let cfg = ScanConfig {
        src_v4: adapter.v4_addr(),
        src_port: 61337,
        adapter: Box::new(adapter),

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
