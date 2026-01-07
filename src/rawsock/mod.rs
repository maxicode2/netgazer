use async_trait::async_trait;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use std::fmt::Debug;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

pub mod eth;

#[async_trait]
pub trait Adapter: Send + Sync {
    fn v4_addr(&self) -> Ipv4Addr;

    async fn send(&mut self, data: &[u8]) -> Option<io::Result<()>>;
    async fn recv(&mut self) -> io::Result<Option<IpPacket>>;
}

pub struct IpAddrs {
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}

#[derive(Debug)]
pub enum IpPacket<'a> {
    V4(Ipv4Packet<'a>),
}
