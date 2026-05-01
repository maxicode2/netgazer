mod rawsock;
mod scan;
mod util;
mod data;

use crate::rawsock::Interface;
use crate::scan::target::Targets;
use crate::scan::{ScanConfig, do_scan};
use clap::Parser;
use pnet::ipnetwork::Ipv4Network;
use std::net::Ipv4Addr;
use std::time::Duration;
use governor::Quota;
use ipnet::Ipv4Net;

#[derive(Parser)]
struct Cli {
    #[arg(short = 'e', long = None)]
    iface: String,

    #[arg(short = None, long = "src-ip")]
    src_ip: Ipv4Addr,

    #[arg(short = None, long = "gateway")]
    gateway: Ipv4Addr,

    #[arg(short = None, long = "out")]
    out: String,

    #[arg(short = 'p', long = "ports", value_delimiter = ',', value_parser = parse_num)]
    ports: Vec<u16>,
}

fn parse_num(s: &str) -> Result<i32, String> {
    s.parse::<i32>()
        .map_err(|_| format!("`{s}` is not a valid integer"))
}

#[tokio::main]
async fn main() {
    let args = Cli::parse();

    let iface = Interface::new(args.iface, args.src_ip, args.gateway)
        .await
        .unwrap();

    let cfg = ScanConfig {
        src_v4: iface.v4_addr(),
        iface,
        out_path: args.out,

        connect_timeout: Duration::from_secs(2),
        timeout: Duration::from_secs(2),
        spew_rate: Quota::per_second(50_000.try_into().unwrap()),
        spew_hwm: 8192,
        spew_buffer: 50_000,
        slurp_timeout: Duration::from_secs(10),
    };

    let targets = Targets::new(
        vec![Ipv4Net::new(Ipv4Addr::new(1, 0, 0, 0), 8).unwrap()],
        vec![21, 22, 23, 80, 443, 445, 3389, 3306, 5432, 8080, 8443, 9000, 18789],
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
