use num_traits::{PrimInt, Unsigned};

pub trait NetSize<T: PrimInt + Unsigned> {
    /// Returns the total number of addresses in the network
    fn size(&self) -> T;
}

impl NetSize<u32> for ipnet::Ipv4Net {
    fn size(&self) -> u32 {
        // Total addresses = 2^(32 - prefix)
        1u32 << (32 - self.prefix_len())
    }
}
