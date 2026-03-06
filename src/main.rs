mod rawsock;
mod scan;
mod util;

use crate::rawsock::Interface;
use crate::scan::target::Targets;
use crate::scan::{ScanConfig, do_scan};
use clap::Parser;
use pnet::ipnetwork::Ipv4Network;
use scan::rules::Rules;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use governor::Quota;

#[derive(Parser)]
struct Cli {
    #[arg(short = 'e', long = None)]
    iface: String,

    #[arg(short = None, long = "src-ip")]
    src_ip: Ipv4Addr,

    #[arg(short = None, long = "gateway")]
    gateway: Ipv4Addr,
}

#[tokio::main]
async fn main() {
    let args = Cli::parse();

    let iface = Interface::new(args.iface, args.src_ip, args.gateway)
        .await
        .unwrap();

    let rules_file = std::fs::read_to_string("data/services.txt").unwrap();
    let rules = Rules::load(&rules_file).unwrap();

    let cfg = ScanConfig {
        src_v4: iface.v4_addr(),
        iface,

        rules,

        connect_timeout: Duration::from_secs(2),
        timeout: Duration::from_secs(2),
        max_banner_len: 64 * 1024,
        spew_rate: Quota::per_second(10_000.try_into().unwrap()),
        spew_hwm: 8192,
        spew_buffer: 10_000
    };

    let targets = Targets::new(
        vec![Ipv4Network::new(Ipv4Addr::new(1, 0, 0, 0), 8).unwrap()],
        vec![80, 443],
    );

    do_scan(cfg, targets).await;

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
