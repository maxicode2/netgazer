use crate::rawsock::Adapter;
use crate::scan::target::Ipv4Target;
use crate::scan::{ScanConfig};
use pnet::packet::MutablePacket;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{MutableIpv4Packet, checksum as ipv4_checksum};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags, ipv4_checksum as tcp_checksum};
use std::net::Ipv4Addr;

pub async fn tcp_probe_v4(ctx: &mut ScanConfig, target: Ipv4Target) {
    let probe = build_v4_probe(ctx.src_v4, ctx.src_port, target.ip, target.port.into());
    ctx.adapter.send(&*probe).await;
}

fn build_v4_probe(src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 20 + 24];
    let mut ip_pk = MutableIpv4Packet::new(&mut buf).unwrap();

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

    buf
}
