use crate::scan::result::{TargetResult, PortState};
use crate::scan::target::{Socket, Target};
use duckdb::params;
use tokio::sync::mpsc;

pub async fn collect_results(mut inp: mpsc::Receiver<TargetResult>, path: String) {
    tokio::task::spawn_blocking(move || {
        let db = duckdb::Connection::open(path).unwrap();
        db.execute("CREATE TYPE protocol AS ENUM ('tcp');", params![])
            .unwrap();
        db.execute(
            "CREATE TYPE state AS ENUM ('open', 'closed', 'filtered');",
            params![],
        )
        .unwrap();
        db.execute(
            "CREATE TABLE results (ip UINTEGER, protocol protocol, port USMALLINT, state state);",
            params![],
        )
        .unwrap();
        let mut appender = db.appender("results").unwrap();
        let mut i = 0;
        while let Some(TargetResult { target, state }) = inp.blocking_recv() {
            // println!("{:?} {:?}", target, state);
            appender
                .append_row(params![
                    target.ip.to_bits(),
                    match target.socket {
                        Socket::TCP(_port) => "tcp",
                    },
                    match target.socket {
                        Socket::TCP(port) => port,
                    },
                    match state {
                        PortState::Open => "open",
                        PortState::Closed => "closed",
                        PortState::Filtered => "filtered"
                    }
                ])
                .unwrap();

            if i > 1000 {
                appender.flush().unwrap();
                i = 0;
            }
            else {
                i += 1;
            }
        }
        appender.flush().unwrap();
    })
    .await
    .unwrap();
}
