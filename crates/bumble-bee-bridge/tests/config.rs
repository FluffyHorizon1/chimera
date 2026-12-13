//! Configuration checks: loopback-only intake, no cleartext capture, lab only, unknown keys rejected.

use bumble_bee_bridge::config::Config;

fn base(intake: &str, capture: &str, extra: &str) -> String {
    format!(
        "[node]\ntenant = \"test-tenant\"\ndeployment_id = \"bumble-bee\"\nstate_dir = \"/tmp/bb-state\"\n{extra}\n\
         [intake]\n{intake}\n[capture]\n{capture}\n[spool]\ndir = \"/tmp/bb-spool\"\n"
    )
}

const HMAC: &str = "password = \"hmac_sha256\"\nkey_file = \"/tmp/k\"\nkey_id = \"bb-1\"";

fn err(text: &str) -> String {
    format!("{:#}", Config::parse(text).expect_err("refused"))
}

#[test]
fn a_loopback_intake_with_hmac_capture_is_accepted() {
    let c = Config::parse(&base("listen = \"127.0.0.1:9700\"", HMAC, "")).expect("valid");
    assert_eq!(c.intake.listen.to_string(), "127.0.0.1:9700");
    Config::parse(&base("listen = \"[::1]:9700\"", "password = \"none\"", "")).expect("valid");
    Config::parse(&base("", HMAC, "")).expect("defaults to loopback");
}

#[test]
fn non_loopback_intake_addresses_are_refused() {
    for listen in [
        "0.0.0.0:9700",
        "[::]:9700",
        "192.0.2.1:9700",
        "[::ffff:192.0.2.1]:9700",
        "[2001:db8::1]:9700",
    ] {
        let e = err(&base(&format!("listen = \"{listen}\""), HMAC, ""));
        assert!(e.contains("loopback"), "{listen}: {e}");
    }
    // Hostnames are not IP literals.
    assert!(Config::parse(&base("listen = \"localhost:9700\"", HMAC, "")).is_err());
    // There is no expose opt-in for the intake.
    assert!(Config::parse(&base("listen = \"0.0.0.0:9700\"\nexpose = true", HMAC, "")).is_err());
}

#[test]
fn cleartext_and_unkeyed_capture_are_refused() {
    assert!(
        err(&base("", "password = \"plain\"", "")).contains("never records a cleartext password")
    );
    assert!(err(&base("", "password = \"sha256\"", "")).contains("refused"));
    assert!(err(&base("", "password = \"hmac_sha256\"", "")).contains("key_file"));
    assert!(err(&base("", "password = \"none\"\nkey_id = \"x\"", "")).contains("only used"));
}

#[test]
fn only_the_lab_environment_is_accepted() {
    let e = err(&base("", HMAC, "environment = \"production\""));
    assert!(e.contains("lab only"), "{e}");
}

#[test]
fn unknown_keys_and_out_of_range_values_are_refused() {
    assert!(Config::parse(&base("", HMAC, "colour = \"blue\"")).is_err());
    assert!(Config::parse(&base("max_line_bytes = 10", HMAC, "")).is_err());
    assert!(Config::parse(&base("max_connections = 0", HMAC, "")).is_err());
    assert!(Config::parse(&base("max_connections = 1000", HMAC, "")).is_err());
    let text = base("", HMAC, "").replace("[spool]\n", "[spool]\nmax_daily_bytes = 5\n");
    assert!(Config::parse(&text).is_err());
    let text = format!("{}[health]\nheartbeat_secs = 10\n", base("", HMAC, ""));
    assert!(Config::parse(&text).is_err());
    assert!(
        Config::parse(
            &base("", HMAC, "").replace("tenant = \"test-tenant\"", "tenant = \"TEST-TENANT\"")
        )
        .is_err()
    );
}

#[test]
fn spool_retention_and_intake_timeout_have_defaults_and_bounds() {
    let c = Config::parse(&base("", HMAC, "")).expect("valid");
    assert_eq!(c.spool.max_total_bytes, 256 * 1024 * 1024);
    assert_eq!(c.spool.max_age_days, 7);
    assert_eq!(c.intake.read_timeout_secs, 300);

    let with_spool = |extra: &str| {
        base("", HMAC, "").replace(
            "[spool]\ndir = \"/tmp/bb-spool\"\n",
            &format!("[spool]\ndir = \"/tmp/bb-spool\"\n{extra}\n"),
        )
    };
    Config::parse(&with_spool("max_total_bytes = 67108864\nmax_age_days = 90")).expect("valid");
    assert!(err(&with_spool("max_total_bytes = 1048576")).contains("spool.max_total_bytes"));
    assert!(err(&with_spool("max_total_bytes = 17179869185")).contains("spool.max_total_bytes"));
    assert!(err(&with_spool("max_age_days = 0")).contains("spool.max_age_days"));
    assert!(err(&with_spool("max_age_days = 91")).contains("spool.max_age_days"));

    Config::parse(&base("read_timeout_secs = 1", HMAC, "")).expect("valid");
    Config::parse(&base("read_timeout_secs = 86400", HMAC, "")).expect("valid");
    assert!(err(&base("read_timeout_secs = 0", HMAC, "")).contains("intake.read_timeout_secs"));
    assert!(err(&base("read_timeout_secs = 86401", HMAC, "")).contains("intake.read_timeout_secs"));
}
