use std::ops::{Deref, Index};

#[derive(Clone, Debug)]
pub struct LazyVec<T> {
    inner: Option<Vec<T>>,
}

impl<T> LazyVec<T> {
    #[inline]
    pub const fn new() -> Self {
        Self { inner: None }
    }

    #[inline]
    pub fn push(&mut self, value: T) {
        match &mut self.inner {
            Some(vec) => vec.push(value),
            None => self.inner = Some(vec![value]),
        }
    }

    #[inline]
    pub fn get(&self, index: usize) -> &T {
        match &self.inner {
            Some(vec) => &vec[index],
            None => panic!("index out of bounds: the len is 0 but the index is {index}"),
        }
    }
}

impl<T> Index<usize> for LazyVec<T> {
    type Output = T;

    #[inline]
    fn index(&self, index: usize) -> &T {
        self.get(index)
    }
}

impl<T> Deref for LazyVec<T> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        match self.inner {
            Some(ref vec) => vec.as_slice(),
            None => &[],
        }
    }
}
