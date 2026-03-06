use pnet::ipnetwork::Ipv4Network;
use std::fmt;
use std::fmt::Display;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct Targets {
    subnets: Vec<Ipv4Network>,
    tcp_ports: Vec<u16>,
}
impl Targets {
    pub fn new(subnets: Vec<Ipv4Network>, tcp: Vec<u16>) -> Targets {
        Targets {
            subnets,
            tcp_ports: tcp,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = Target> + use<'_> {
        // TODO: manually unroll this
        self.subnets
            .iter()
            .flat_map(|subnet: &Ipv4Network| Ipv4Network::iter(*subnet))
            .flat_map(|ip| {
                self.tcp_ports.iter().map(move |port| Target {
                    ip,
                    socket: Socket::TCP(*port),
                })
            })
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
pub const ALL_PROTOCOLS: &[Protocol] = &[Protocol::TCP];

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
