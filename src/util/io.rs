use std::io;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time;

pub struct ReadResult {
    pub n: usize,
    pub timeout: bool,
    pub error: Option<io::Error>,
}

pub async fn read_timeout(
    timeout: Duration,
    stream: &mut (impl AsyncReadExt + Unpin),
    mut buf: &mut [u8],
) -> ReadResult {
    let mut total = 0;
    while buf.len() > 0 {
        match time::timeout(timeout, stream.read(buf)).await {
            Ok(Ok(n)) => {
                if n == 0 {
                    return ReadResult {
                        n: total,
                        timeout: false,
                        error: None,
                    };
                }
                total += n;
                buf = &mut buf[n..];
            }
            Ok(Err(e)) => {
                return ReadResult {
                    n: total,
                    timeout: false,
                    error: Some(e),
                };
            }
            Err(_) => {
                return ReadResult {
                    n: total,
                    timeout: true,
                    error: None,
                };
            }
        }
    }

    ReadResult {
        n: total,
        timeout: false,
        error: None,
    }
}
