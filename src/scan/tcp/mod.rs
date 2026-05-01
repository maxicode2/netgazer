use crate::scan::ScanConfig;
use crate::scan::target::Target;
use crate::scan::tcp::syn::tcp_syn_scan;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use crate::scan::result::TargetResult;

mod syn;

pub async fn tcp_scan(
    cfg: Arc<ScanConfig>,
    inp: mpsc::Receiver<Target>,
    out: mpsc::Sender<TargetResult>,
) {
    let mut syn = tcp_syn_scan(cfg, inp);
    while let Some(result) = syn.next().await {
        out.send(result).await.unwrap();
    }
}
