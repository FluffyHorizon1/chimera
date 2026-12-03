//! Every configuration setting of the sensor and the shipper is documented in `docs/CONFIG.md` (#28).

/// The `pub` fields of `struct <name>` in `source`, with serde renames applied.
fn fields(source: &str, name: &str) -> Vec<String> {
    let start = source
        .find(&format!("pub struct {name} {{"))
        .unwrap_or_else(|| panic!("struct {name} not found"));
    let body = &source[start..];
    let body = &body[..body.find("\n}").expect("end of struct")];
    let mut out = Vec::new();
    let mut rename = None;
    for line in body.lines().skip(1) {
        let line = line.trim();
        if let Some(rest) = line.split("rename = \"").nth(1) {
            rename = rest.split('"').next().map(str::to_owned);
        }
        if let Some(rest) = line.strip_prefix("pub ") {
            let field = rest.split(':').next().expect("field name").to_owned();
            out.push(rename.take().unwrap_or(field));
        }
    }
    assert!(!out.is_empty(), "struct {name} has no fields");
    out
}

#[test]
fn every_setting_is_documented() {
    let doc = include_str!("../../../docs/CONFIG.md");
    let sensor = include_str!("../src/config.rs");
    let ship = include_str!("../../chimera-ship/src/config.rs");
    let tables: &[(&str, &str, &str)] = &[
        (sensor, "sensor", "SensorConfig"),
        (sensor, "spool", "SpoolConfig"),
        (sensor, "capture", "CaptureConfig"),
        (sensor, "limits", "LimitsConfig"),
        (sensor, "telnet", "TelnetConfig"),
        (sensor, "http", "HttpConfig"),
        (sensor, "ssh", "SshConfig"),
        (sensor, "metrics", "MetricsConfig"),
        (sensor, "health", "HealthConfig"),
        (sensor, "sandbox", "SandboxConfig"),
        (ship, "ship", "ShipConfig"),
        (ship, "siem", "SiemConfig"),
        (ship, "metrics", "MetricsConfig"),
        (ship, "sandbox", "SandboxConfig"),
    ];
    let mut missing = Vec::new();
    for (source, table, name) in tables {
        for field in fields(source, name) {
            if !doc.contains(&format!("| `{table}.{field}` |")) {
                missing.push(format!("{table}.{field}"));
            }
        }
    }
    assert!(missing.is_empty(), "not in docs/CONFIG.md: {missing:?}");
    // Every top-level table of both configurations has a section.
    for table in [
        "sensor", "spool", "capture", "limits", "telnet", "http", "ssh", "metrics", "health",
        "sandbox", "ship", "siem",
    ] {
        assert!(
            doc.contains(&format!("### `[{table}]`")),
            "[{table}] section"
        );
    }
}

#[test]
fn default_retention_is_30_days_everywhere() {
    let doc = include_str!("../../../docs/CONFIG.md");
    assert!(doc.contains("| `spool.retention_days` | 30 |"));
    assert!(doc.contains("**30 days** by default"));
    assert!(include_str!("../../../chimera.example.toml").contains("retention_days = 30"));
    assert_eq!(
        chimera_sensor::config::SpoolConfig::default().retention_days,
        30
    );
}
