//! Log output format (#26): human-readable text (the default) or JSON Lines, one object per event.
//!
//! JSON output puts the event's fields at the top level next to `timestamp`, `level`, `target` and `message`. Field
//! values, including attacker-supplied text, are JSON-escaped, so one log event is always exactly one line. See
//! `docs/LOGGING.md`.

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

/// `--log-format`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable lines (the default).
    #[default]
    Text,
    /// JSON Lines: one JSON object per event.
    Json,
}

/// The filter from `RUST_LOG`, or `info` when it is unset or invalid.
fn filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
}

/// A subscriber writing `format` to `writer`. Text output escapes control characters in field values; JSON output
/// escapes every value as JSON.
pub fn subscriber<W>(
    format: LogFormat,
    filter: EnvFilter,
    writer: W,
) -> Box<dyn tracing::Subscriber + Send + Sync>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer);
    match format {
        LogFormat::Text => Box::new(builder.finish()),
        LogFormat::Json => Box::new(
            builder
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
                .finish(),
        ),
    }
}

/// Install the process-wide subscriber, writing to standard output (as before #26). Does nothing if one is already
/// installed.
pub fn init(format: LogFormat) {
    let _ = tracing::subscriber::set_global_default(subscriber(format, filter(), std::io::stdout));
}
