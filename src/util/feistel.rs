use num_traits::{FromPrimitive, PrimInt, Unsigned, WrappingAdd};
use std::ops::BitXorAssign;

pub struct FeistelShuffle<
    T: Unsigned + PrimInt + WrappingAdd + BitXorAssign + FromPrimitive,
    const N: usize,
> {
    seed: T,
    range: T,
    half_bits: usize,
}

impl<T: Unsigned + PrimInt + WrappingAdd + BitXorAssign + FromPrimitive, const N: usize>
    FeistelShuffle<T, N>
{
    /// Constructs a new shuffle with a given seed and **noninclusive** range
    pub fn new(range: T, seed: T) -> Self {
        // Use the smallest even bitsize possible
        let half_bits = (size_of::<T>() * 8 - range.leading_zeros() as usize).div_ceil(2);

        Self {
            seed,
            range,
            half_bits,
        }
    }

    #[inline(always)]
    fn round_function(&self, right: T, round_key: T) -> T {
        let mut x = right.wrapping_add(&round_key).wrapping_add(&self.seed);
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    }

    fn encrypt(&self, mut val: T) -> T {
        let mask = (T::one() << self.half_bits) - T::one();

        let mut i = T::zero();
        while i < T::from(N).unwrap() {
            let left = val >> self.half_bits;
            let right = val & mask;

            let f_out = self.round_function(right, i) & mask;
            val = (right << self.half_bits) | (left ^ f_out);

            i = i + T::one();
        }

        val
    }

    pub fn shuffle(&self, index: T) -> T {
        let mut current = index;
        loop {
            current = self.encrypt(current);
            if current < self.range {
                return current;
            }
            // If outside range, "Cycle-Walk" by encrypting again
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::hint::black_box;

    #[test]
    fn test_feistel_is_perfect_permutation() {
        let range = 13371337;
        let seed = 12345;
        let shuffler = FeistelShuffle::<u32, 2>::new(range, seed);

        let mut seen = HashSet::new();

        for i in 0..range {
            let result = shuffler.shuffle(i);

            // 1. Check if the value is within bounds
            assert!(
                result < range,
                "output {} is out of bounds for range {}",
                result,
                range
            );

            let is_new = seen.insert(result);
            assert!(is_new, "value {} was generated twice", result);
        }

        assert_eq!(seen.len() as u32, range, "not all values were covered");
    }

    #[test]
    fn visit_all_ips() {
        let range = 0xffffffff;
        let s = FeistelShuffle::<u32, 1>::new(range, 1337);

        for i in 0..range {
            black_box(s.shuffle(i));
        }
    }
}
