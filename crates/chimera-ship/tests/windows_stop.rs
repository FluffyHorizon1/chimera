//! A console stop (Ctrl-C or Ctrl-Break, which is what a service wrapper sends) stops the shipper on Windows the way
//! SIGTERM does on Unix: the cursor is committed and the final statistics are logged. Windows only. The SIEM is a
//! local mock.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::{MockSiem, Pki};

/// `CREATE_NEW_CONSOLE`: the program gets a console of its own, so that a control event reaches only it.
const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;

/// Send a console control event (`CTRL_C_EVENT` = 0, `CTRL_BREAK_EVENT` = 1) to the console of process `pid`, from a
/// helper PowerShell that attaches to that console and ignores the event itself. The program must have been started
/// with `CREATE_NEW_CONSOLE`, so that the event reaches it and nothing else. The workspace forbids `unsafe`, so the
/// Win32 calls are made by the helper, not by this test.
fn send_console_event(pid: u32, event: u32) {
    let script = format!(
        r#"
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ConsoleEvents {{
    public delegate bool Handler(uint type);
    [DllImport("kernel32.dll")] static extern bool FreeConsole();
    [DllImport("kernel32.dll")] static extern bool AttachConsole(uint pid);
    [DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(Handler h, bool add);
    [DllImport("kernel32.dll")] static extern bool GenerateConsoleCtrlEvent(uint ev, uint group);
    static Handler keep;
    public static int Send(uint pid, uint ev) {{
        FreeConsole();
        if (!AttachConsole(pid)) return 2;
        keep = t => true;
        if (!SetConsoleCtrlHandler(keep, true)) return 3;
        if (!GenerateConsoleCtrlEvent(ev, 0)) return 4;
        System.Threading.Thread.Sleep(1000);
        return 0;
    }}
}}
'@
exit [ConsoleEvents]::Send({pid}, {event})
"#
    );
    let file = std::env::temp_dir().join(format!("chimera-send-event-{pid}-{event}.ps1"));
    std::fs::write(&file, script).unwrap();
    let shell = Path::new(&std::env::var("SystemRoot").unwrap())
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let out = Command::new(shell)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&file)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&file);
    assert!(
        out.status.success(),
        "sending the console event failed: {:?}\n{}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn stop_with_console_event(event: u32, name: &str) {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("ship-state");
    let lines: Vec<String> = (0..4).map(common::event_line).collect();
    common::append(&spool, "events-2026-12-03.jsonl", &lines);
    let config = work.path().join("chimera-ship.toml");
    std::fs::write(
        &config,
        format!(
            "[ship]\nenabled = true\nspool_dir = '{}'\nstate_dir = '{}'\nsensor_state_dir = '{}'\n\
             poll_interval_ms = 20\nbackoff_initial_ms = 10\nbackoff_max_ms = 50\n\
             [siem]\nhost = \"127.0.0.1\"\nport = {}\nserver_name = \"{}\"\nca_file = '{}'\n\
             client_cert_file = '{}'\nclient_key_file = '{}'\n",
            spool.display(),
            state_dir.display(),
            pki.sensor_state_dir.display(),
            siem.port,
            common::SERVER_NAME,
            pki.ca_file.display(),
            pki.client_cert_file.display(),
            pki.client_key_file.display(),
        ),
    )
    .unwrap();
    let log = work.path().join("ship.log");
    let log_file = std::fs::File::create(&log).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_chimera-ship"))
        .args(["run", "--config"])
        .arg(&config)
        .creation_flags(CREATE_NEW_CONSOLE)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file)
        .spawn()
        .unwrap();
    let read_log = || std::fs::read_to_string(&log).unwrap_or_default();

    // Shipped and confirmed: the SIEM has the records and the shipper has saved its position.
    let deadline = Instant::now() + Duration::from_secs(60);
    while siem.state.records().len() < lines.len()
        || chimera_ship::state::load(&state_dir).map_or(true, |s| s.position.is_none())
    {
        assert!(Instant::now() < deadline, "nothing shipped\n{}", read_log());
        assert!(child.try_wait().unwrap().is_none(), "{}", read_log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    send_console_event(child.id(), event);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "{status}\n{}", read_log());
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("did not stop after {name}\n{}", read_log());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let log = read_log();
    assert!(log.contains("shutting down"), "{log}");
    assert!(log.contains(name), "{name} not named\n{log}");
    assert!(log.contains("metrics at shutdown"), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn ctrl_break_stops_the_shipper_cleanly_after_shipping() {
    stop_with_console_event(CTRL_BREAK_EVENT, "Ctrl-Break").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_still_does_the_same() {
    stop_with_console_event(CTRL_C_EVENT, "Ctrl-C").await;
}
