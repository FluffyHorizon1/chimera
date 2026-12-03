//! The sensor's logs never contain a captured password outside `plain` (#24). One test in its own binary, so that it
//! can own the process-wide `tracing` subscriber. All traffic is synthetic and on loopback.

#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use chimera_event::{Environment, Event, SensorInfo};
use chimera_sensor::capture::PasswordPolicy;
use chimera_sensor::config::{HttpConfig, TelnetConfig};
use chimera_sensor::http::HttpDecoy;
use chimera_sensor::sink::EventSink;
use chimera_sensor::telnet::TelnetDecoy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

mod common;
use common::{LogBuffer, Validator, json_lines, non_plain};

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

/// Run one Telnet and one HTTP session against fresh decoys under `policy`; returns every event emitted.
async fn exercise(policy: &PasswordPolicy) -> Vec<Event> {
    let (sink, mut events) = EventSink::channel(1024);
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
        policy.clone(),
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
        policy.clone(),
        sink,
    ));
    let servers = [
        tokio::spawn(telnet_decoy.serve(telnet, stop_rx.clone())),
        tokio::spawn(http_decoy.serve(http, stop_rx)),
    ];

    let mut s = TcpStream::connect(telnet_addr).await.unwrap();
    s.write_all(b"root\r\nTelnet-Secret-1\r\n").await.unwrap();
    let mut seen = Vec::new();
    while !seen.windows(15).any(|w| w == b"Login incorrect") {
        let mut buf = [0u8; 512];
        let n = timeout(T, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0, "telnet closed early");
        seen.extend_from_slice(&buf[..n]);
    }
    drop(s);

    // Basic "root:Basic-Secret-2", a query password and a form body, then a JSON login.
    let form = "user=root&pass=Form-Secret-4";
    let json = r#"{"username":"root","password":"Json-Secret-5"}"#;
    let request = format!(
        "POST /login?user=root&pwd=Query-Secret-3 HTTP/1.1\r\nHost: x\r\n\
         Authorization: Basic cm9vdDpCYXNpYy1TZWNyZXQtMg==\r\nContent-Length: {}\r\n\r\n{form}\
         POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{json}",
        form.len(),
        json.len()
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
    let mut out = Vec::new();
    while let Ok(e) = events.try_recv() {
        out.push(e);
    }
    out
}

#[tokio::test]
async fn non_plain_modes_keep_passwords_out_of_logs_and_events() {
    let logs = LogBuffer::default();
    logs.install_global();
    let validator = Validator::new();
    for policy in non_plain() {
        let events = exercise(&policy).await;
        validator.check_all(&events);
        let json = json_lines(&events);
        let log = logs.text();
        // The capture really happened and was logged (usernames are logged, passwords never).
        assert!(log.contains("telnet: login attempt"), "{log}");
        assert!(log.contains("http: login attempt"), "{log}");
        assert_eq!(
            events.iter().filter(|e| e.kind() == "auth.attempt").count(),
            4,
            "{policy:?}: telnet, basic, query, form"
        );
        for (i, secret) in [
            "Telnet-Secret-1",
            "Basic-Secret-2",
            "cm9vdDpCYXNpYy1TZWNyZXQtMg",
            "Query-Secret-3",
            "Form-Secret-4",
            "Json-Secret-5",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !log.contains(secret),
                "{policy:?}: secret #{i} found in logs"
            );
            assert!(
                !json.contains(secret),
                "{policy:?}: secret #{i} found in events"
            );
        }
    }
}
