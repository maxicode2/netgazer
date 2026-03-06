use crate::scan::target::{Protocol, Socket};
use std::ops::{Index, IndexMut};

#[derive(Debug, Clone)]
pub struct ProtocolMap<T> {
    pub tcp: T,
}
impl<T> ProtocolMap<T> {
    pub fn new_from_fn<F>(f: F) -> Self
    where
        F: Fn() -> T,
    {
        ProtocolMap { tcp: f() }
    }
}
impl<T> Index<Protocol> for ProtocolMap<T> {
    type Output = T;
    fn index(&self, key: Protocol) -> &Self::Output {
        match key {
            Protocol::TCP => &self.tcp,
        }
    }
}
impl<T> IndexMut<Protocol> for ProtocolMap<T> {
    fn index_mut(&mut self, key: Protocol) -> &mut Self::Output {
        match key {
            Protocol::TCP => &mut self.tcp,
        }
    }
}

#[repr(transparent)]
#[derive(Clone, Debug)]
pub struct SockMap<T>(ProtocolMap<Vec<T>>);
impl<T> SockMap<T> {
    pub fn new_from_fn<F>(f: F) -> Self
    where
        F: Fn() -> T,
    {
        SockMap(ProtocolMap::new_from_fn(|| {
            (0..65536).map(|_| f()).collect()
        }))
    }
}
impl<T> Index<Socket> for SockMap<T> {
    type Output = T;

    fn index(&self, key: Socket) -> &Self::Output {
        match key {
            Socket::TCP(port) => &self.0.tcp[port as usize],
        }
    }
}
impl<T> IndexMut<Socket> for SockMap<T> {
    fn index_mut(&mut self, key: Socket) -> &mut Self::Output {
        match key {
            Socket::TCP(port) => &mut self.0.tcp[port as usize],
        }
    }
}
