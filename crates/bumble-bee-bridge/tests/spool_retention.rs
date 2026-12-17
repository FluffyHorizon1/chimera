//! Spool retention and file safety: maximum age (including at open), total size cap (oldest day files first,
//! counted), a day file that cannot be deleted, private files from creation and refusal of a symbolic link at the
//! day-file path.

use std::path::Path;
use std::sync::{Arc, Mutex};

use bumble_bee_bridge::spool::{Limits, Pruned, Spool, Written};
use chimera_event::timestamp::{CalendarDate, format_date, today_utc};

fn day_file(dir: &Path, date: CalendarDate) -> std::path::PathBuf {
    dir.join(format!("events-{}.jsonl", format_date(date)))
}

fn days_ago(n: u32) -> CalendarDate {
    let mut d = today_utc();
    for _ in 0..n {
        d = d.previous_day().expect("a previous day");
    }
    d
}

fn write_lines(path: &Path, lines: usize, width: usize) {
    let line = format!("{}\n", "x".repeat(width - 1));
    std::fs::write(path, line.repeat(lines)).expect("writing a fixture day file");
}

#[test]
fn day_files_older_than_the_maximum_age_are_removed_and_counted() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("spool");
    std::fs::create_dir(&dir).unwrap();
    let old = day_file(&dir, days_ago(8));
    let kept = day_file(&dir, days_ago(7));
    write_lines(&old, 3, 10);
    write_lines(&kept, 2, 10);
    std::fs::write(dir.join("notes.txt"), "not a day file").unwrap();

    let mut spool = Spool::open(
        &dir,
        Limits {
            max_daily_bytes: 1 << 20,
            max_total_bytes: 1 << 24,
            max_age_days: 7,
        },
    )
    .unwrap();
    assert!(
        !old.exists(),
        "older than the maximum age, removed when the spool opens"
    );
    assert!(kept.exists(), "exactly the maximum age is kept");
    assert!(dir.join("notes.txt").exists(), "other names are left alone");
    assert_eq!(
        spool.pruned(),
        Pruned {
            files: 1,
            events: 3,
            bytes: 30
        }
    );
    // A later write must not count the same file again.
    assert_eq!(spool.write(b"{}").unwrap(), Written::Yes);
    assert_eq!(
        spool.pruned(),
        Pruned {
            files: 1,
            events: 3,
            bytes: 30
        }
    );
}

#[test]
fn the_total_cap_removes_the_oldest_day_files_first_then_drops_new_events() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("spool");
    std::fs::create_dir(&dir).unwrap();
    let oldest = day_file(&dir, days_ago(3));
    let older = day_file(&dir, days_ago(1));
    write_lines(&oldest, 4, 100);
    write_lines(&older, 4, 100);

    let mut spool = Spool::open(
        &dir,
        Limits {
            max_daily_bytes: 1 << 20,
            max_total_bytes: 1000,
            max_age_days: 30,
        },
    )
    .unwrap();
    let record = vec![b'r'; 99];
    // 800 bytes on disk; two records (200 bytes) fit.
    assert_eq!(spool.write(&record).unwrap(), Written::Yes);
    assert_eq!(spool.write(&record).unwrap(), Written::Yes);
    assert!(oldest.exists() && older.exists());
    // The third needs room: the oldest file goes first.
    assert_eq!(spool.write(&record).unwrap(), Written::Yes);
    assert!(!oldest.exists(), "oldest removed first");
    assert!(older.exists());
    assert_eq!(spool.pruned().events, 4);
    for _ in 0..4 {
        assert_eq!(spool.write(&record).unwrap(), Written::Yes);
    }
    assert!(!older.exists(), "then the next oldest");
    assert_eq!(spool.pruned().files, 2);
    assert_eq!(spool.pruned().events, 8);
    // Only today's file is left: 7 records (700 bytes); 3 more fit, then events are dropped.
    for _ in 0..3 {
        assert_eq!(spool.write(&record).unwrap(), Written::Yes);
    }
    assert_eq!(spool.write(&record).unwrap(), Written::TotalCap);
    let today = std::fs::read(day_file(&dir, today_utc())).unwrap();
    assert_eq!(today.len(), 1000);
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn an_undeletable_oldest_day_file_does_not_block_pruning_newer_ones() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("spool");
    std::fs::create_dir(&dir).unwrap();
    // `earlier_files` keeps a directory whose name is a day file, and `remove_file` fails on a directory on
    // Linux and Windows (including as root). A non-empty directory is the oldest earlier day, so retention must
    // fail on it and remove the newer regular file instead. Permission tricks are not used: they do not stop
    // root, and a read-only file is still deleted on Linux.
    let stuck = day_file(&dir, days_ago(3));
    std::fs::create_dir(&stuck).unwrap();
    std::fs::write(stuck.join("held"), b"keep").unwrap();
    let newer = day_file(&dir, days_ago(1));
    write_lines(&newer, 4, 100);

    let stuck_size = std::fs::metadata(&stuck).unwrap().len();
    // One 100-byte record fits only after the 400-byte file is gone. The stuck entry's size stays in the total.
    let max_total = stuck_size + 200;

    let logs = LogBuffer::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        let mut spool = Spool::open(
            &dir,
            Limits {
                max_daily_bytes: 1 << 20,
                max_total_bytes: max_total,
                max_age_days: 30,
            },
        )
        .unwrap();
        assert!(stuck.exists());
        assert!(newer.exists());
        assert_eq!(spool.pruned().files, 0);

        let record = vec![b'r'; 99];
        assert_eq!(spool.write(&record).unwrap(), Written::Yes);
        assert!(stuck.join("held").exists(), "the unremovable day stays");
        assert!(
            !newer.exists(),
            "the next earlier day file is removed to make room"
        );
        assert_eq!(spool.pruned().files, 1);
        assert_eq!(spool.pruned().events, 4);

        // One more record fills the remaining room. Further writes are dropped, and the stuck day is not
        // retried on each of them.
        assert_eq!(spool.write(&record).unwrap(), Written::Yes);
        assert_eq!(spool.write(&record).unwrap(), Written::TotalCap);
        assert_eq!(spool.write(&record).unwrap(), Written::TotalCap);
        assert_eq!(spool.write(&record).unwrap(), Written::TotalCap);
        assert!(stuck.join("held").exists());
        assert_eq!(spool.pruned().files, 1);
        assert_eq!(
            std::fs::read(day_file(&dir, today_utc())).unwrap().len(),
            200
        );
    });

    let text = String::from_utf8(logs.0.lock().expect("log buffer").clone()).unwrap();
    let failures = text.matches("could not remove").count();
    assert_eq!(failures, 1, "warned once, not on every write:\n{text}");
}

#[test]
fn the_daily_cap_still_applies() {
    let root = tempfile::tempdir().unwrap();
    let mut spool = Spool::open(&root.path().join("spool"), Limits::daily_only(250)).unwrap();
    let record = vec![b'r'; 99];
    assert_eq!(spool.write(&record).unwrap(), Written::Yes);
    assert_eq!(spool.write(&record).unwrap(), Written::Yes);
    assert_eq!(spool.write(&record).unwrap(), Written::DailyCap);
}

#[test]
fn a_new_day_file_is_private_from_creation() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("spool");
    let mut spool = Spool::open(&dir, Limits::daily_only(1 << 20)).unwrap();
    spool.write(b"{}").unwrap();
    let path = day_file(&dir, today_utc());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    chimera_event::fs_perm::check_private_file(&path).unwrap();
    // No staging directory or other entry is left behind.
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_at_the_day_file_path_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("spool");
    std::fs::create_dir(&dir).unwrap();
    let target = root.path().join("elsewhere");
    std::fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(&target, day_file(&dir, today_utc())).unwrap();
    let mut spool = Spool::open(&dir, Limits::daily_only(1 << 20)).unwrap();
    let err = spool.write(b"{}").expect_err("refused");
    assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"",
        "nothing written through the link"
    );
}
