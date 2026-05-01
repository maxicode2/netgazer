use crate::util::feistel::FeistelShuffle;
use crate::util::netmath::NetSize;
use ipnet::Ipv4Net;
use std::fmt;
use std::fmt::Display;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct Targets {
    subnets: Vec<Ipv4Net>,
    tcp_ports: Vec<u16>,
}
impl Targets {
    pub fn new(mut subnets: Vec<Ipv4Net>, tcp: Vec<u16>) -> Targets {
        subnets = Ipv4Net::aggregate(&subnets);
        subnets.sort_unstable();
        Targets {
            subnets,
            tcp_ports: tcp,
        }
    }

    pub fn len(&self) -> u64 {
        self.tcp_ports.len() as u64 * self.subnets.iter().fold(0, |a, x| a + x.size()) as u64
    }

    pub fn iter(&self) -> TargetIterator {
        TargetIterator::new(self.subnets.clone(), self.tcp_ports.clone(), 69420)
    }
}

pub struct TargetIterator {
    subnets: Vec<Ipv4Net>,
    ports: Vec<u16>,
    i: u32,
    n: u32,

    shuffle: FeistelShuffle<u32, 2>,
}
impl TargetIterator {
    pub fn new(subnets: Vec<Ipv4Net>, ports: Vec<u16>, seed: u32) -> TargetIterator {
        let n = subnets.iter().fold(0, |a, x| a + x.size());

        TargetIterator {
            subnets,
            ports,
            i: 0,
            n,

            shuffle: FeistelShuffle::new(n, seed),
        }
    }
}
impl TargetIterator {
    fn nth_host(&self, mut n: u32) -> Ipv4Addr {
        for subnet in &self.subnets {
            let subnet_size = subnet.size();
            if n < subnet_size {
                return Ipv4Addr::from_bits(subnet.network().to_bits() + n);
            }
            n -= subnet_size;
        }
        panic!("shuffled index did not map to an ip")
    }
}
impl Iterator for TargetIterator {
    type Item = Target;
    fn next(&mut self) -> Option<Self::Item> {
        if self.i >= self.n {
            if self.ports.len() == 0 {
                return None;
            }

            self.ports.remove(0);
            self.i = 0;
        }

        let ret = Target {
            ip: self.nth_host(self.shuffle.shuffle(self.i)),
            socket: Socket::TCP(self.ports[0]),
        };

        self.i += 1;

        Some(ret)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub ip: Ipv4Addr,
    pub socket: Socket,
}
impl Into<SocketAddr> for Target {
    fn into(self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(self.ip, self.socket.into()))
    }
}
impl Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ip, self.socket)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    TCP,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Socket {
    TCP(u16),
}
impl Socket {
    pub fn from(proto: Protocol, port: u16) -> Socket {
        match proto {
            Protocol::TCP => Socket::TCP(port),
        }
    }
}
impl Into<u16> for Socket {
    fn into(self) -> u16 {
        match self {
            Self::TCP(port) => port,
        }
    }
}
impl Display for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Socket::TCP(port) => write!(f, "tcp/{port}"),
        }
    }
}
