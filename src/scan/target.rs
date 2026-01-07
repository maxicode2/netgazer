use pnet::ipnetwork::Ipv4Network;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct Targets {
    v4: Vec<Ipv4Network>,
    tcp: Vec<u16>,
}
impl Targets {
    pub fn new(v4: Vec<Ipv4Network>, tcp: Vec<u16>) -> Targets {
        Targets { v4, tcp }
    }

    pub fn iter_v4(&self) -> impl Iterator<Item = Ipv4Target> + use<'_> {
        // TODO: manually unroll this
        self.v4
            .iter()
            .flat_map(|subnet: &Ipv4Network| Ipv4Network::iter(*subnet))
            .flat_map(|ip| {
                self.tcp.iter().map(move |port| Ipv4Target {
                    ip,
                    port: Port::TCP(*port),
                })
            })
    }
}

pub struct Ipv4Target {
    pub ip: Ipv4Addr,
    pub port: Port,
}

pub enum Port {
    TCP(u16),
}
impl Into<u16> for Port {
    fn into(self) -> u16 {
        match self {
            Self::TCP(port) => port,
        }
    }
}
