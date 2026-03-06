use crate::scan::target::Socket;
use crate::util::lazy_vec::LazyVec;
use crate::util::map::SockMap;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Probe {
    pub name: String,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Probes {
    probes: Vec<Probe>,
    map: SockMap<LazyVec<u32>>,
}

impl Probes {
    pub fn new() -> Self {
        Probes {
            probes: Vec::new(),
            map: SockMap::new_from_fn(|| LazyVec::new()),
        }
    }

    #[inline]
    pub fn add(&mut self, sockets: impl Iterator<Item = Socket>, probe: Probe) {
        let index = self.probes.len() as u32;
        self.probes.push(probe);

        for socket in sockets {
            self.map[socket].push(index)
        }
    }

    #[inline]
    pub fn get(&self, socket: Socket) -> impl Iterator<Item = &Probe> + ExactSizeIterator + '_ {
        let probes = &self.probes;
        self.map[socket].as_ref().iter().map(move |&i| &probes[i as usize])
    }
}
