//! JSON log output (#26): one valid JSON object per line, consistent `decoy`, `session_id` and `src` fields, and
//! attacker-supplied text escaped. One test in its own binary, so that it can own the process-wide `tracing`
//! subscriber. All traffic is synthetic and on loopback.

#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use chimera_event::{Environment, SensorInfo};
use chimera_sensor::capture::PasswordPolicy;
use chimera_sensor::config::{HttpConfig, TelnetConfig};
use chimera_sensor::http::HttpDecoy;
use chimera_sensor::logging::{LogFormat, subscriber};
use chimera_sensor::sink::EventSink;
use chimera_sensor::telnet::TelnetDecoy;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing_subscriber::EnvFilter;

mod common;
use common::LogBuffer;

const T: Duration = Duration::from_secs(10);

fn sensor() -> SensorInfo {
    SensorInfo {
        sensor_id: common::TEST_SENSOR_ID.into(),
        display_name: None,
        deployment_id: "test".into(),
        environment: Environment::Lab,
        decoy: String::new(),
        profile: String::new(),
        software: "chimera-sensor test".into(),
    }
}

/// A username with a quote, a backslash, an escape sequence and a bidi override: hostile to log viewers.
const HOSTILE: &str = "ro\"ot\\\u{1b}[2J\u{202e}x";

#[tokio::test]
async fn json_logs_have_consistent_fields_and_escape_attacker_text() {
    let logs = LogBuffer::default();
    tracing::subscriber::set_global_default(subscriber(
        LogFormat::Json,
        EnvFilter::new("info"),
        logs.make_writer(),
    ))
    .unwrap();

    let (sink, _events) = EventSink::channel(1024);
    let (stop, stop_rx) = watch::channel(false);
    let telnet = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let telnet_addr = telnet.local_addr().unwrap();
    let telnet_decoy = Arc::new(TelnetDecoy::new(
        TelnetConfig {
            failure_delay_ms: 0,
            ..TelnetConfig::default()
        },
        "test-tenant".into(),
        sensor(),
        PasswordPolicy::LengthOnly,
        4096,
        sink.clone(),
    ));
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http.local_addr().unwrap();
    let http_decoy = Arc::new(HttpDecoy::new(
        HttpConfig {
            failure_delay_ms: 0,
            ..HttpConfig::default()
        },
        "test-tenant".into(),
        sensor(),
        PasswordPolicy::LengthOnly,
        sink,
    ));
    let servers = [
        tokio::spawn(telnet_decoy.serve(telnet, stop_rx.clone())),
        tokio::spawn(http_decoy.serve(http, stop_rx)),
    ];

    let mut s = TcpStream::connect(telnet_addr).await.unwrap();
    s.write_all(format!("{HOSTILE}\r\npw\r\n").as_bytes())
        .await
        .unwrap();
    let mut seen = Vec::new();
    while !seen.windows(15).any(|w| w == b"Login incorrect") {
        let mut buf = [0u8; 512];
        let n = timeout(T, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0, "telnet closed early");
        seen.extend_from_slice(&buf[..n]);
    }
    drop(s);

    let form = "user=root&pass=x";
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    );
    let mut s = TcpStream::connect(http_addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    timeout(T, s.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    drop(s);

    stop.send(true).unwrap();
    for server in servers {
        timeout(T, server).await.unwrap().unwrap();
    }

    let text = logs.text();
    assert!(!text.contains('\u{1b}'), "raw escape character in the log");
    assert!(!text.contains('\u{202e}'), "raw bidi override in the log");
    let lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON ({e}): {line}")))
        .collect();
    for line in &lines {
        for key in ["timestamp", "level", "target", "message"] {
            assert!(line.get(key).is_some(), "{key} missing: {line}");
        }
    }
    let mut decoys = std::collections::BTreeSet::new();
    let session_lines: Vec<&Value> = lines
        .iter()
        .filter(|l| {
            let m = l["message"].as_str().unwrap_or("");
            m.starts_with("telnet: ") || m.starts_with("http: ")
        })
        .collect();
    assert!(session_lines.len() >= 6, "{text}");
    for line in &session_lines {
        let decoy = line["decoy"]
            .as_str()
            .unwrap_or_else(|| panic!("decoy missing: {line}"));
        decoys.insert(decoy.to_owned());
        assert!(
            line["message"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{decoy}: "))
        );
        assert_eq!(line["src"], "127.0.0.1", "{line}");
        let session = line["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("session_id missing: {line}"));
        assert!(uuid::Uuid::parse_str(session).is_ok(), "{line}");
        assert!(line.get("session").is_none(), "old field name: {line}");
    }
    assert_eq!(decoys.into_iter().collect::<Vec<_>>(), ["http", "telnet"]);
    let start = session_lines
        .iter()
        .find(|l| l["message"] == "telnet: session start")
        .unwrap();
    assert!(start["src_port"].as_u64().is_some(), "{start}");
    // The hostile username is logged as escaped text, recoverable from the JSON.
    let attempt = session_lines
        .iter()
        .find(|l| l["message"] == "telnet: login attempt")
        .unwrap();
    let logged = attempt["username"].as_str().unwrap();
    assert!(logged.contains("ro"), "{attempt}");
    assert!(!logged.contains('\u{1b}'), "{attempt}");
}
