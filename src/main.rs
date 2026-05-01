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
    #[arg(short = 'e', long = "iface")]
    iface: String,

    #[arg(short = None, long = "src-ip")]
    src_ip: Ipv4Addr,

    #[arg(short = None, long = "gateway")]
    gateway: Ipv4Addr,

    #[arg(short = None, long = "out")]
    out: String,

    #[arg(short = 'p', long = "ports", value_delimiter = ',', value_parser = parse_num)]
    ports: Vec<u16>,

    #[arg(short = None, long = "spew-rate")]
    spew_rate: u32,

    #[arg(short = None, long = "spew-hwm")]
    spew_hwm: usize,

    #[arg(short = None, long = "spew-buffer")]
    spew_buffer: usize,

    #[arg(required = true, value_delimiter = ',', value_parser = parse_subnet)]
    targets: Vec<Ipv4Net>,
}

fn parse_num(s: &str) -> Result<u16, String> {
    s.parse::<u16>()
        .map_err(|_| format!("`{s}` is not a valid integer"))
}

fn parse_subnet(s: &str) -> Result<Ipv4Net, String> {
    s.parse::<Ipv4Net>().map_err(|_| format!("`{s}` is not a valid ipv4 address"))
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
        spew_rate: Quota::per_second(args.spew_rate.try_into().unwrap()),
        spew_hwm: args.spew_hwm,
        spew_buffer: args.spew_buffer,
        slurp_timeout: Duration::from_secs(10),
    };

    let targets = Targets::new(
        args.targets,
        args.ports,
    );

    do_scan(cfg, targets).await;
}
