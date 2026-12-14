//! A console stop (Ctrl-C or Ctrl-Break, which is what a service wrapper sends, or closing the console window) stops
//! the sensor on Windows the way SIGTERM does on Unix: open sessions are ended and spooled with `sensor_shutdown`, the
//! final statistics are logged, the spool is left readable, the listener is released, no process is left behind and a
//! new sensor can start on the same spool and port. Windows only. All traffic is synthetic and on loopback.
//!
//! Not covered here (a hosted runner cannot do it, or the program has no code for it): a real system shutdown or
//! logoff event, and a service-control stop (the programs have no service-control integration; a service wrapper
//! sends Ctrl-C, which is the first case). See docs/DEPLOYMENT.md.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_chimera-sensor");
const WAIT: Duration = Duration::from_secs(60);
/// `CREATE_NEW_CONSOLE`: the program gets a console of its own, so that a control event reaches only it.
const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
/// Not sent as a control event: closing the console window makes the console host deliver `CTRL_CLOSE_EVENT` (2).
const CTRL_CLOSE_EVENT: u32 = 2;
/// How long a delivered console close has to log `shutting down`. Windows ends a process that does not handle
/// `CTRL_CLOSE_EVENT` in about five seconds, so a process still running after this, with no shutdown log, never
/// received the event.
const CLOSE_DELIVERY: Duration = Duration::from_secs(15);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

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

/// Close the console window of process `pid` (`WM_CLOSE` to its console window), which makes the console host send
/// `CTRL_CLOSE_EVENT` to the processes attached to it. Returns `false` when this session has no console window to
/// close (the helper exits with 5 or 6), which a hosted runner may not have; the caller then reports "not feasible".
/// A window that accepts the message but never dispatches it (a non-interactive session) is also not feasible: the
/// caller treats a process that is still running, with no shutdown log, after [`CLOSE_DELIVERY`] as that case.
fn send_console_close(pid: u32) -> bool {
    let script = format!(
        r#"
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ConsoleClose {{
    public delegate bool Handler(uint type);
    [DllImport("kernel32.dll")] static extern bool FreeConsole();
    [DllImport("kernel32.dll")] static extern bool AttachConsole(uint pid);
    [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(Handler h, bool add);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
    static Handler keep;
    public static int Close(uint pid) {{
        FreeConsole();
        if (!AttachConsole(pid)) return 2;
        keep = t => true;
        SetConsoleCtrlHandler(keep, true);
        IntPtr w = GetConsoleWindow();
        if (w == IntPtr.Zero) return 5;
        bool posted = PostMessage(w, 0x0010, IntPtr.Zero, IntPtr.Zero);
        FreeConsole();
        if (!posted) return 6;
        System.Threading.Thread.Sleep(3000);
        return 0;
    }}
}}
'@
exit [ConsoleClose]::Close({pid})
"#
    );
    let file = std::env::temp_dir().join(format!("chimera-send-close-{pid}.ps1"));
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
    match out.status.code() {
        Some(0) => true,
        Some(5 | 6) => false,
        other => panic!(
            "closing the console failed: {other:?}\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}

/// Command lines of the processes whose command line mentions `needle` (an orphaned sensor would show up here).
fn processes_mentioning(needle: &str) -> Vec<String> {
    let shell = Path::new(&std::env::var("SystemRoot").unwrap())
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let script = format!(
        "Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -and $_.CommandLine.Contains('{}') -and $_.Name -ne 'powershell.exe' }} | ForEach-Object {{ $_.CommandLine }}",
        needle.replace('\'', "''")
    );
    let out = Command::new(shell)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

fn stop_with_console_event(event: u32, name: &str) {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("capture.key");
    let out = Command::new(BIN)
        .args(["gen-key", "--out"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let port = free_port();
    let spool = dir.path().join("spool");
    let config = dir.path().join("chimera.toml");
    std::fs::write(
        &config,
        format!(
            "[sensor]\nname = \"e2e\"\ndeployment_id = \"e2e\"\ntenant = \"test-tenant\"\nstate_dir = '{}'\n\
             [spool]\ndir = '{}'\n\
             [capture]\nkey_file = '{}'\nkey_id = \"test-only-e2e\"\n\
             [telnet]\nlisten = \"127.0.0.1:{port}\"\nfailure_delay_ms = 0\n",
            dir.path().join("state").display(),
            spool.display(),
            key.display(),
        ),
    )
    .unwrap();
    let log = dir.path().join("sensor.log");
    let log_file = std::fs::File::create(&log).unwrap();
    let mut child = Command::new(BIN)
        .arg("run")
        .arg("--config")
        .arg(&config)
        // The CI runner's account is elevated; the sensor refuses that unless told otherwise.
        .arg("--allow-root")
        .current_dir(dir.path())
        .creation_flags(CREATE_NEW_CONSOLE)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file)
        .spawn()
        .unwrap();
    let read_log = || std::fs::read_to_string(&log).unwrap_or_default();

    // An open session that has not ended by itself.
    let deadline = Instant::now() + WAIT;
    let mut s = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        assert!(Instant::now() < deadline, "never accepted\n{}", read_log());
        std::thread::sleep(Duration::from_millis(100));
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut buf = [0u8; 256];
    let mut seen = Vec::new();
    while !seen.windows(6).any(|w| w == b"login:") {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "closed early");
        seen.extend_from_slice(&buf[..n]);
    }
    s.write_all(b"root\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(500));

    if event == CTRL_CLOSE_EVENT {
        if !send_console_close(child.id()) {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!("NOT FEASIBLE on this runner: the sensor's console has no window to close");
            return;
        }
    } else {
        send_console_event(child.id(), event);
    }
    let close_sent = Instant::now();
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            // After a console close Windows may end the process with its own exit code; what matters is below.
            if event != CTRL_CLOSE_EVENT {
                assert!(status.success(), "{status}\n{}", read_log());
            }
            break;
        }
        if event == CTRL_CLOSE_EVENT
            && close_sent.elapsed() >= CLOSE_DELIVERY
            && !read_log().contains("shutting down")
        {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!(
                "NOT FEASIBLE on this runner: WM_CLOSE was posted to the sensor's console window but \
                 CTRL_CLOSE_EVENT was not delivered"
            );
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("did not stop after {name}\n{}", read_log());
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let log = read_log();
    assert!(log.contains("shutting down"), "{log}");
    assert!(log.contains(name), "{name} not named\n{log}");
    assert!(log.contains("stopped"), "no final statistics\n{log}");
    let mut text = String::new();
    for entry in std::fs::read_dir(&spool).unwrap() {
        text.push_str(&std::fs::read_to_string(entry.unwrap().path()).unwrap());
    }
    let ended = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|v| v["kind"] == "session.end")
        .unwrap_or_else(|| panic!("no session.end was written\n{log}\n{text}"));
    assert_eq!(ended["data"]["reason"], "sensor_shutdown", "{ended}");
    // The spool was closed cleanly: whole lines only.
    assert!(text.ends_with('\n'), "the spool ends in a partial line");
    drop(s);

    // The listener is released: nothing answers on the port any more, and it can be bound again.
    assert!(
        TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_secs(2)
        )
        .is_err(),
        "the port still answers after the stop"
    );
    drop(TcpListener::bind(("127.0.0.1", port)).expect("the port was not released"));
    // No process of this run is left (the sensor itself, or anything it started).
    let left = processes_mentioning(&dir.path().display().to_string());
    assert!(left.is_empty(), "left running after {name}: {left:?}");

    // A new sensor starts on the same spool, state and port, and stops cleanly again.
    let log2 = dir.path().join("sensor2.log");
    let log_file = std::fs::File::create(&log2).unwrap();
    let mut again = Command::new(BIN)
        .arg("run")
        .arg("--config")
        .arg(&config)
        .arg("--allow-root")
        .current_dir(dir.path())
        .creation_flags(CREATE_NEW_CONSOLE)
        .stdin(Stdio::null())
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file)
        .spawn()
        .unwrap();
    let read_log2 = || std::fs::read_to_string(&log2).unwrap_or_default();
    let deadline = Instant::now() + WAIT;
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "no restart\n{}", read_log2());
        assert!(again.try_wait().unwrap().is_none(), "{}", read_log2());
        std::thread::sleep(Duration::from_millis(100));
    }
    send_console_event(again.id(), CTRL_C_EVENT);
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = again.try_wait().unwrap() {
            assert!(status.success(), "{status}\n{}", read_log2());
            break;
        }
        if Instant::now() >= deadline {
            let _ = again.kill();
            panic!("the restarted sensor did not stop\n{}", read_log2());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(read_log2().contains("stopped"), "{}", read_log2());
}

#[test]
fn ctrl_break_ends_open_sessions_and_logs_the_final_statistics() {
    stop_with_console_event(CTRL_BREAK_EVENT, "Ctrl-Break");
}

#[test]
fn ctrl_c_still_does_the_same() {
    stop_with_console_event(CTRL_C_EVENT, "Ctrl-C");
}

#[test]
fn closing_the_console_ends_open_sessions_and_leaves_a_usable_spool() {
    stop_with_console_event(CTRL_CLOSE_EVENT, "console close");
}
