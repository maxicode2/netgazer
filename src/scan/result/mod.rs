pub mod collect;

use crate::scan::target::Target;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TargetResult {
    pub target: Target,
    pub state: PortState,
}
