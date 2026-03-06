use std::collections::HashSet;
use crate::scan::ScanConfig;
use crate::scan::rules::Probe;
use crate::scan::target::{Target, Protocol};
use crate::util::io::read_timeout;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, stdout};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;
use tokio::{io, time};

pub async fn tcp_connect_scan(ctx: &ScanConfig, target: Target) -> Option<(String, String)> {
    let mut banners = Vec::new();

    // let mut banners= HashSet::new();
    let probes = ctx.rules.get_probes(target.socket);
    let mut buf = vec![0u8; ctx.max_banner_len];
    if probes.len() == 0 {
        let n = collect_banner(ctx, target, None, &mut buf).await.unwrap();
        banners.push(ctx.rules.matches(Protocol::TCP, &buf[..n]));
    } else {
        for probe in probes {
            let n = collect_banner(ctx, target, Some(probe), &mut buf)
                .await
                .unwrap();
            banners.push(ctx.rules.matches(Protocol::TCP, &buf[..n]));
        }
    }

    println!("{:?} {:?}", target, banners);

    None
}

async fn collect_banner(
    ctx: &ScanConfig,
    target: Target,
    probe: Option<&Probe>,
    buf: &mut [u8],
) -> io::Result<usize> {
    let addr: SocketAddr = target.into();
    let mut stream = timeout(ctx.connect_timeout, TcpStream::connect(addr))
        .await
        .unwrap_or(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timeout whilst dialing target",
        )))?;

    if let Some(probe) = probe {
        timeout(ctx.timeout, stream.write_all(&probe.payload))
            .await
            .unwrap_or(Ok(()))?;
    }

    let res = read_timeout(ctx.timeout, &mut stream, buf).await;
    drop(stream);
    Ok(res.n)
}
