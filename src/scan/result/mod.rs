mod collect;

use crate::scan::rules::Probe;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

pub struct PortResult<'a> {
    state: PortState,
    matches: Vec<(MatchResult<'a>)>,
}

pub struct MatchResult<'a> {
    // rule: &'a MatchRule,
    banner: BannerResult<'a>,
}

pub struct BannerResult<'a> {
    probe: &'a Probe,
    data: Vec<Vec<u8>>,
}

pub struct ScanResults {}
impl ScanResults {}
