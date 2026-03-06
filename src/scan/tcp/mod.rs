use crate::scan::ScanConfig;
use crate::scan::target::Target;
use crate::scan::tcp::syn::tcp_syn_scan;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::{Stream, StreamExt};

mod connect;
mod syn;

pub async fn tcp_scan(
    ctx: Arc<ScanConfig>,
    inp: mpsc::Receiver<Target>,
    out: mpsc::Sender<Target>,
) {
    let mut syn = tcp_syn_scan(ctx, inp);
    while let Some((target, state)) = syn.next().await {
        println!("{:?}: {target}", state);
    }
}
