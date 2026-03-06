use crate::scan::result::{PortResult, PortState};
use crate::scan::target::{ALL_PROTOCOLS, Socket, Target};
use duckdb::params;
use tokio::sync::mpsc;

pub async fn collect_results(mut inp: mpsc::Receiver<(Target, PortResult)>, path: String) {
    let db = duckdb::Connection::open(path).unwrap();
    db.execute("CREATE TYPE protocol AS ENUM ('tcp');", vec![])
        .unwrap();
    db.execute(
        "CREATE TYPE state AS ENUM ('open', 'closed', 'filtered');",
        vec![],
    )
    .unwrap();
    db.execute(
        "CREATE TABLE results (ip UINTEGER, protocol protocol, port USMALLINT, state state);",
        vec![],
    )
    .unwrap();
    let mut appender = db.appender("results").unwrap();
    while let Some((target, result)) = inp.recv().await {
        appender
            .append_row(params![
                target.ip.to_bits(),
                match target.socket {
                    Socket::TCP(port) => "tcp",
                },
                match target.socket {
                    Socket::TCP(port) => port,
                },
                match result.state {
                    PortState::Open => "open",
                    PortState::Closed => "closed",
                    PortState::Filtered => "filtered"
                }
            ])
            .unwrap();
    }
}
