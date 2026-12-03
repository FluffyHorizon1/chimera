//! Local runtime metrics (#25): Prometheus text exposition (format 0.0.4) and a minimal HTTP endpoint that serves it.
//!
//! Shared by `chimera-sensor` and `chimera-ship`. Nothing here opens an outbound connection: the endpoint only
//! answers scrapes on a listener the binary binds (loopback by default; anything else needs an explicit opt-in in
//! the binary's configuration). Only counters and gauges are exposed, never event content or addresses.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

/// Prometheus metric type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricType {
    /// Only ever increases (until the process restarts).
    Counter,
    /// Can go up and down.
    Gauge,
}

impl MetricType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
        }
    }
}

/// One sample of a family: its label values and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub labels: Vec<(&'static str, String)>,
    pub value: u64,
}

impl Sample {
    /// A sample without labels.
    pub fn plain(value: u64) -> Self {
        Self {
            labels: Vec::new(),
            value,
        }
    }

    /// A sample with one label.
    pub fn labelled(label: &'static str, value_of_label: impl Into<String>, value: u64) -> Self {
        Self {
            labels: vec![(label, value_of_label.into())],
            value,
        }
    }
}

/// A metric family: name, help text, type and samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Family {
    pub name: &'static str,
    pub help: &'static str,
    pub kind: MetricType,
    pub samples: Vec<Sample>,
}

impl Family {
    pub fn counter(name: &'static str, help: &'static str, samples: Vec<Sample>) -> Self {
        Self {
            name,
            help,
            kind: MetricType::Counter,
            samples,
        }
    }

    pub fn gauge(name: &'static str, help: &'static str, samples: Vec<Sample>) -> Self {
        Self {
            name,
            help,
            kind: MetricType::Gauge,
            samples,
        }
    }
}

/// Escape a label value (`\`, `"` and newline), as the text format requires.
fn escape_label(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn write_sample(out: &mut String, name: &str, s: &Sample) {
    out.push_str(name);
    if !s.labels.is_empty() {
        out.push('{');
        for (i, (k, v)) in s.labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{k}=\"{}\"", escape_label(v));
        }
        out.push('}');
    }
    let _ = write!(out, " {}", s.value);
}

/// The Prometheus text exposition of `families` (`# HELP`, `# TYPE`, then one line per sample).
pub fn render(families: &[Family]) -> String {
    let mut out = String::new();
    for f in families {
        let _ = writeln!(out, "# HELP {} {}", f.name, f.help.replace('\n', " "));
        let _ = writeln!(out, "# TYPE {} {}", f.name, f.kind.as_str());
        for s in &f.samples {
            write_sample(&mut out, f.name, s);
            out.push('\n');
        }
    }
    out
}

/// All samples on one line (`name{label="v"}=value ...`), for periodic structured logs. Zero-valued samples are
/// left out to keep log lines short; a counter that is absent is 0.
pub fn compact(families: &[Family]) -> String {
    let mut out = String::new();
    for f in families {
        for s in f.samples.iter().filter(|s| s.value != 0) {
            if !out.is_empty() {
                out.push(' ');
            }
            let mut line = String::new();
            write_sample(&mut line, f.name, s);
            // `name{..} 5` -> `name{..}=5`
            if let Some(i) = line.rfind(' ') {
                line.replace_range(i..=i, "=");
            }
            out.push_str(&line);
        }
    }
    out
}

/// Largest request head the endpoint reads.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// Read and write timeout per scrape connection.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// The metrics path.
pub const PATH: &str = "/metrics";
/// The liveness path (#27): `200 ok` while the process is running. It carries no state and calls no renderer.
pub const HEALTH_PATH: &str = "/healthz";

/// What a request asked for.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Metrics { head_only: bool },
    Health { head_only: bool },
    NotFound,
    MethodNotAllowed,
    BadRequest,
}

fn route(head: &[u8]) -> Route {
    let Some(line) = head.split(|&b| b == b'\n').next() else {
        return Route::BadRequest;
    };
    let line = String::from_utf8_lossy(line);
    let mut parts = line.trim_end_matches('\r').split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Route::BadRequest;
    };
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Route::BadRequest;
    }
    let path = target.split('?').next().unwrap_or_default();
    match (method, path) {
        ("GET", PATH) => Route::Metrics { head_only: false },
        ("HEAD", PATH) => Route::Metrics { head_only: true },
        ("GET", HEALTH_PATH) => Route::Health { head_only: false },
        ("HEAD", HEALTH_PATH) => Route::Health { head_only: true },
        (_, PATH | HEALTH_PATH) => Route::MethodNotAllowed,
        _ => Route::NotFound,
    }
}

fn read_head(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(512);
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && !head.windows(2).any(|w| w == b"\n\n") {
        if head.len() >= MAX_REQUEST_BYTES {
            break;
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    Ok(head)
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str, head_only: bool) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    if !head_only {
        let _ = stream.write_all(body.as_bytes());
    }
    let _ = stream.flush();
}

/// Answer one scrape connection.
pub fn handle(mut stream: TcpStream, render: &dyn Fn() -> String) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let Ok(head) = read_head(&mut stream) else {
        return;
    };
    match route(&head) {
        Route::Metrics { head_only } => respond(
            &mut stream,
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            &render(),
            head_only,
        ),
        Route::Health { head_only } => {
            respond(&mut stream, "200 OK", "text/plain", "ok\n", head_only)
        }
        Route::NotFound => respond(
            &mut stream,
            "404 Not Found",
            "text/plain",
            "not found\n",
            false,
        ),
        Route::MethodNotAllowed => respond(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            "method not allowed\n",
            false,
        ),
        Route::BadRequest => respond(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            "bad request\n",
            false,
        ),
    }
}

/// Serve `GET /metrics` and `GET /healthz` on `listener` from a background thread, one connection at a time (each bounded by
/// [`IO_TIMEOUT`] and [`MAX_REQUEST_BYTES`]), until the process exits. `render` is called once per scrape.
pub fn serve<F>(listener: TcpListener, render: F) -> std::io::Result<std::thread::JoinHandle<()>>
where
    F: Fn() -> String + Send + 'static,
{
    std::thread::Builder::new()
        .name("metrics".into())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => handle(s, &render),
                    // Accept errors (for example too many open files) must not spin.
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn families() -> Vec<Family> {
        vec![
            Family::counter(
                "x_events_total",
                "Events.",
                vec![
                    Sample::labelled("kind", "a\"b\\c\nd", 3),
                    Sample::labelled("kind", "z", 0),
                ],
            ),
            Family::gauge("x_depth", "Depth.", vec![Sample::plain(7)]),
        ]
    }

    #[test]
    fn renders_text_format_with_escaped_labels() {
        assert_eq!(
            render(&families()),
            "# HELP x_events_total Events.\n# TYPE x_events_total counter\n\
             x_events_total{kind=\"a\\\"b\\\\c\\nd\"} 3\nx_events_total{kind=\"z\"} 0\n\
             # HELP x_depth Depth.\n# TYPE x_depth gauge\nx_depth 7\n"
        );
    }

    #[test]
    fn compact_skips_zeroes() {
        assert_eq!(
            compact(&families()),
            "x_events_total{kind=\"a\\\"b\\\\c\\nd\"}=3 x_depth=7"
        );
    }

    #[test]
    fn routes_only_get_and_head_of_the_metrics_path() {
        assert_eq!(
            route(b"GET /metrics HTTP/1.1\r\n\r\n"),
            Route::Metrics { head_only: false }
        );
        assert_eq!(
            route(b"HEAD /metrics?x=1 HTTP/1.0\r\n\r\n"),
            Route::Metrics { head_only: true }
        );
        assert_eq!(
            route(b"POST /metrics HTTP/1.1\r\n\r\n"),
            Route::MethodNotAllowed
        );
        assert_eq!(route(b"GET / HTTP/1.1\r\n\r\n"), Route::NotFound);
        assert_eq!(
            route(b"GET /healthz HTTP/1.1\r\n\r\n"),
            Route::Health { head_only: false }
        );
        assert_eq!(
            route(b"HEAD /healthz?x HTTP/1.0\r\n\r\n"),
            Route::Health { head_only: true }
        );
        assert_eq!(
            route(b"POST /healthz HTTP/1.1\r\n\r\n"),
            Route::MethodNotAllowed
        );
        assert_eq!(route(b"GET /healthz/x HTTP/1.1\r\n\r\n"), Route::NotFound);
        assert_eq!(route(b"GET /metrics\r\n\r\n"), Route::BadRequest);
        assert_eq!(route(b"\x16\x03\x01garbage"), Route::BadRequest);
        assert_eq!(route(b""), Route::BadRequest);
    }

    fn get(addr: std::net::SocketAddr, request: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(request).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn serves_metrics_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        serve(listener, || render(&families())).unwrap();
        let r = get(addr, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "expected 200 OK");
        assert!(
            r.contains("text/plain; version=0.0.4"),
            "expected the Prometheus content type"
        );
        assert!(r.ends_with("x_depth 7\n"), "expected the metrics body");
        let r = get(addr, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(
            r.starts_with("HTTP/1.1 200 OK\r\n"),
            "expected 200 OK for /healthz"
        );
        assert!(
            r.ends_with("\r\n\r\nok\n"),
            "expected the liveness body only"
        );
        let r = get(addr, b"GET /other HTTP/1.1\r\n\r\n");
        assert!(
            r.starts_with("HTTP/1.1 404"),
            "expected 404 for another path"
        );
        // An oversized head is answered (bad request) and does not block later scrapes.
        let mut big = b"GET /metrics".to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_REQUEST_BYTES * 2));
        // (The server closes with request bytes unread, so the client may see a reset instead of the answer.)
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.write_all(&big);
            let mut out = String::new();
            if s.read_to_string(&mut out).is_ok() && !out.is_empty() {
                assert!(
                    out.starts_with("HTTP/1.1 400") || out.starts_with("HTTP/1.1 404"),
                    "expected 400 or 404 for an oversized request"
                );
            }
        }
        let r = get(addr, b"HEAD /metrics HTTP/1.1\r\n\r\n");
        assert!(
            r.starts_with("HTTP/1.1 200") && r.ends_with("\r\n\r\n"),
            "expected a 200 head without a body"
        );
    }

    #[test]
    fn never_echoes_request_text() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        serve(listener, || render(&families())).unwrap();
        for request in [
            b"GET /metrics%0d%0aInjected-Marker:1 HTTP/1.1\r\n\r\n".as_slice(),
            b"GET /Injected-Marker\x1b[2J HTTP/1.1\r\n\r\n".as_slice(),
            b"Injected-Marker /metrics HTTP/1.1\r\n\r\n".as_slice(),
            b"GET /metrics HTTP/1.1\r\nX-Injected-Marker: \x07\r\n\r\n".as_slice(),
        ] {
            let r = get(addr, request);
            assert!(r.starts_with("HTTP/1.1 "), "expected an HTTP status line");
            assert!(
                !r.contains("Injected-Marker") && !r.contains('\x1b') && !r.contains('\x07'),
                "request text was echoed in the response"
            );
        }
    }
}
