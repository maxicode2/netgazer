use crate::scan::target::{ALL_PROTOCOLS, Protocol, Socket};
use std::borrow::Cow;

mod ast;
mod probe;
mod banner;

use crate::scan::rules::probe::Probes;
pub use probe::Probe;
use crate::scan::rules::banner::{BannerPatterns, BannerPatternsBuilder};
use crate::util::map::ProtocolMap;

#[derive(Clone, Debug)]
pub struct Rules {
    probes: Probes,
    matchers: ProtocolMap<BannerPatterns>,
}

impl Rules {
    pub fn load(f: &str) -> anyhow::Result<Self> {
        let mut probes = Probes::new();
        let mut matchers = ProtocolMap::new_from_fn(BannerPatternsBuilder::new);

        for item in ast::parser::main(f)? {
            match item {
                ast::Item::Probe {
                    name,
                    sockets,
                    payload,
                } => {
                    let sockets = sockets.into_iter().flat_map(|(protocols, ports)| {
                        let ports = ports.unwrap_or(vec![(0, 35565)]);
                        protocols.map_or(Cow::Borrowed(ALL_PROTOCOLS), Cow::Owned).into_iter().flat_map(|protocol|
                            ports.iter().flat_map(|(a, b)| *a..=*b).map(|port| Socket::from(*protocol, port)).collect::<Vec<_>>()
                        ).collect::<Vec<_>>()
                    });

                    probes.add(sockets, Probe { name, payload });
                }
                ast::Item::Match {
                    name,
                    protocols,
                    service,
                    regex,
                } => {
                    for protocol in protocols.map_or(Cow::Borrowed(ALL_PROTOCOLS), Cow::Owned).into_iter() {
                        matchers[*protocol].add(&name, &service, &regex);
                    }
                }
            }
        }

        let matchers = ProtocolMap {
            tcp: matchers.tcp.build()?,
        };

        Ok(Rules {
            probes,
            matchers,
        })
    }

    pub fn get_probes(&self, sock: Socket) -> impl Iterator<Item = &Probe> + ExactSizeIterator + '_ {
        self.probes.get(sock)
    }

    pub fn matches(&self, protocol: Protocol, buf: &[u8]) -> Option<(&str, &str)> {
        self.matchers[protocol].matches(buf)
    }
}
