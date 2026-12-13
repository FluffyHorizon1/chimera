//! The loopback-only intake: newline-delimited JSON from the honeypots, with a line-size cap, a connection cap and a
//! read timeout (a connection that sends nothing for `intake.read_timeout_secs` is closed and counted).
//!
//! Lines longer than the cap are dropped and counted; an incomplete last line is dropped. The read buffers are
//! zeroized after use, because they can hold a cleartext password until the line is mapped.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use zeroize::{Zeroize, Zeroizing};

use crate::bridge::{Bridge, Counters};
use crate::capture::{CaptureKey, PasswordPolicy};
use crate::config::{Config, PasswordSetting};
use crate::spool::Spool;
use crate::state;

const READ_CHUNK: usize = 8192;

/// A running bridge.
pub struct Running {
    /// The address the intake listens on.
    pub addr: SocketAddr,
    /// The node's `sensor_id`.
    pub sensor_id: uuid::Uuid,
    /// The node's `key_id`.
    pub key_id: String,
    task: tokio::task::JoinHandle<Counters>,
}

impl Running {
    /// Wait for the bridge to stop (after the stop signal) and return its counters.
    pub async fn join(self) -> Result<Counters> {
        self.task.await.context("bridge task failed")
    }
}

/// Load the node state and capture key, open the spool, bind the intake and start serving until `stop` is set.
pub async fn start(config: &Config, mut stop: watch::Receiver<bool>) -> Result<Running> {
    config.validate()?;
    let loaded = state::load_or_create(&config.node.state_dir)?;
    if loaded.created {
        tracing::warn!(
            "a new node identity or signing key was created; enrol it at the collector (`bumble-bee-bridge enrolment`)"
        );
    }
    let policy = match config.capture.password {
        PasswordSetting::HmacSha256 => {
            let (Some(file), Some(key_id)) = (&config.capture.key_file, &config.capture.key_id)
            else {
                unreachable!("validated")
            };
            PasswordPolicy::Hmac(CaptureKey::load(file, key_id.clone())?)
        }
        PasswordSetting::None => PasswordPolicy::LengthOnly,
        PasswordSetting::Plain | PasswordSetting::Sha256 => unreachable!("refused by validation"),
    };
    let spool = Spool::open(&config.spool.dir, config.spool.limits())?;
    let listen = config.intake.listen;
    ensure!(
        listen.ip().to_canonical().is_loopback(),
        "the intake listens on loopback only"
    );
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding the intake to {listen}"))?;
    let addr = listener
        .local_addr()
        .context("reading the intake address")?;
    let sensor_id = loaded.signer.sensor_id();
    let key_id = loaded.signer.key_id().to_owned();
    let bridge = Arc::new(Mutex::new(Bridge::new(
        config.node.tenant.clone(),
        config.node.deployment_id.clone(),
        config.node.display_name.clone(),
        policy,
        loaded.signer,
        spool,
    )));
    let max_line = config.intake.max_line_bytes;
    let read_timeout = Duration::from_secs(u64::from(config.intake.read_timeout_secs));
    let slots = Arc::new(Semaphore::new(config.intake.max_connections));
    let heartbeat_secs = config.health.heartbeat_secs;
    tracing::info!(%addr, "intake listening (loopback only)");
    let task = tokio::spawn(async move {
        if heartbeat_secs > 0 {
            lock(&bridge).heartbeat(heartbeat_secs);
        }
        let period = Duration::from_secs(u64::from(heartbeat_secs.max(1)));
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = ticker.tick(), if heartbeat_secs > 0 => lock(&bridge).heartbeat(heartbeat_secs),
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { continue };
                    if !peer.ip().to_canonical().is_loopback() {
                        lock(&bridge).counters.connections_refused += 1;
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                        lock(&bridge).counters.connections_refused += 1;
                        continue;
                    };
                    let bridge = Arc::clone(&bridge);
                    let stop = stop.clone();
                    connections.spawn(async move {
                        connection(stream, &bridge, max_line, read_timeout, stop).await;
                        drop(permit);
                    });
                }
            }
        }
        drop(listener);
        while connections.join_next().await.is_some() {}
        let mut b = lock(&bridge);
        let c = b.counters;
        if c.events_dropped_daily_cap + c.events_dropped_error + c.events_dropped_oversized > 0 {
            b.health();
        }
        let counters = b.counters;
        tracing::info!(?counters, "bridge stopped");
        counters
    });
    Ok(Running {
        addr,
        sensor_id,
        key_id,
        task,
    })
}

fn lock(bridge: &Mutex<Bridge>) -> std::sync::MutexGuard<'_, Bridge> {
    bridge
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn connection(
    mut stream: TcpStream,
    bridge: &Mutex<Bridge>,
    max_line: usize,
    read_timeout: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut buf = Zeroizing::new(vec![0u8; READ_CHUNK]);
    // Allocated once at its largest size, so a growing line is never reallocated (and left behind unzeroized).
    let mut line = Zeroizing::new(Vec::with_capacity(max_line));
    let mut discarding = false;
    loop {
        let n = tokio::select! {
            r = tokio::time::timeout(read_timeout, stream.read(&mut buf[..])) => match r {
                Ok(Ok(0) | Err(_)) => break,
                Ok(Ok(n)) => n,
                Err(_) => {
                    lock(bridge).counters.connections_timed_out += 1;
                    break;
                }
            },
            _ = stop.changed() => break,
        };
        let mut chunk = &buf[..n];
        while !chunk.is_empty() {
            match chunk.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    if !discarding {
                        if line.len() + i > max_line {
                            lock(bridge).counters.lines_too_long += 1;
                        } else {
                            line.extend_from_slice(&chunk[..i]);
                            lock(bridge).handle_line(&line);
                        }
                    }
                    discarding = false;
                    line.zeroize();
                    chunk = &chunk[i + 1..];
                }
                None => {
                    if !discarding {
                        if line.len() + chunk.len() > max_line {
                            discarding = true;
                            line.zeroize();
                            lock(bridge).counters.lines_too_long += 1;
                        } else {
                            line.extend_from_slice(chunk);
                        }
                    }
                    chunk = &[];
                }
            }
        }
        buf.zeroize();
        buf.resize(READ_CHUNK, 0);
    }
    if !line.is_empty() {
        lock(bridge).counters.lines_malformed += 1;
    }
}
