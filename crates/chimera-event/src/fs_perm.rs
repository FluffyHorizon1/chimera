//! Owner-only storage on every supported platform (#21 spool, #80 state directory).
//!
//! - **Unix:** callers set POSIX modes (`0700` directories, `0600` files; `0750`/`0640` with `share_with_group`).
//! - **Windows:** [`restrict_dir`] gives a directory a protected access control list (inheritance from the parent
//!   removed) that grants full control only to the current account, `SYSTEM` and `Administrators`, inherited by
//!   everything created in it. Existing entries are reset to inherit that list. It uses the system's own `icacls`
//!   and `whoami` tools (by absolute path under `%SystemRoot%\System32`), because the workspace forbids `unsafe`
//!   code and so cannot call the Win32 security API directly.
//! - **New private files** ([`create_private_file`]) are private from the moment they exist on both: mode `0600` at
//!   creation on Unix; on Windows, created and restricted inside a private staging directory, then linked into place.

use std::io;
use std::path::Path;

/// Restrict `dir` to the current account (see the module documentation). A no-op off Windows, where callers set
/// POSIX modes instead.
pub fn restrict_dir(dir: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows::restrict_dir(dir)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Refuse a private file (a signing, capture or TLS client key) whose access control list grants access to any
/// account other than the current one, `SYSTEM` and `Administrators`, inherited entries included: the Windows
/// counterpart of the Unix check for group and other permission bits. A no-op off Windows, where callers check the
/// POSIX mode instead.
pub fn check_private_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows::check_private_file(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

/// Give a file a protected access control list (explicit entries reset, no inheritance from its folder) that grants full control only to the
/// current account, `SYSTEM` and `Administrators`, and check the result: the Windows counterpart of creating a file
/// with mode `0600`. A no-op off Windows.
pub fn restrict_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows::restrict_file(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

/// Create `path` (which must not exist) holding `bytes`, readable and writable by the current account only from the
/// moment it exists: the bytes are never in a file that anyone else could open.
///
/// - **Unix:** `O_CREAT | O_EXCL` with mode `0600`, then the write and `fsync`.
/// - **Windows:** the file is created, restricted ([`restrict_file`]: a protected list for this account, `SYSTEM` and
///   `Administrators`) and written inside a new private staging directory next to `path` ([`restrict_dir`] runs
///   before the file exists, so the file inherits the private list as it is created). It is then hard-linked to
///   `path`, which fails if `path` exists, so nothing is ever replaced; the security descriptor travels with the
///   file. The staging directory is always removed, and `path` is removed again if the final check fails.
///
/// An existing `path` is an [`io::ErrorKind::AlreadyExists`] error.
pub fn create_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows::create_private_file(path, bytes)
    }
    #[cfg(not(windows))]
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        if written.is_err() {
            drop(file);
            let _ = std::fs::remove_file(path);
        }
        written
    }
}

/// The name of the private staging directory [`create_private_file`] uses next to `path` on Windows: hidden-style,
/// unique per process and call, and never a name the program reads.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn staging_dir_name(path: &Path) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    format!(".{name}.new-{}-{n}-{nanos}", std::process::id())
}

/// The trustees of the allow entries in an SDDL string's DACL that are not `owner_sid`, `SYSTEM` or `Administrators`,
/// followed by the file's owner when the SDDL names one that is none of those (an owner can always change the list).
pub fn sddl_foreign_trustees(sddl: &str, owner_sid: &str) -> Vec<String> {
    let trusted = |t: &str| is_owner(t, owner_sid) || TRUSTED.contains(&t);
    let mut foreign: Vec<String> = sddl_allow_trustees(sddl)
        .1
        .into_iter()
        .filter(|t| !trusted(t))
        .collect();
    if let Some(owner) = sddl_owner(sddl)
        && !trusted(owner)
        && !foreign.iter().any(|t| t == owner)
    {
        foreign.push(owner.to_owned());
    }
    foreign
}

/// `SYSTEM` and `Administrators`, as SDDL aliases and SIDs: trusted besides the running account.
const TRUSTED: [&str; 4] = ["SY", "S-1-5-18", "BA", "S-1-5-32-544"];

/// The owner (`O:`) of an SDDL string, if it names one.
pub fn sddl_owner(sddl: &str) -> Option<&str> {
    let rest = sddl.strip_prefix("O:")?;
    let end = rest
        .find([':', '('])
        .map_or(rest.len(), |i| i.saturating_sub(1));
    let owner = &rest[..end];
    (!owner.is_empty()).then_some(owner)
}
/// A readable name for an SDDL trustee in an error message.
#[cfg_attr(not(windows), allow(dead_code))]
fn trustee_name(trustee: &str) -> String {
    let name = match trustee {
        "WD" | "S-1-1-0" => "Everyone",
        "BU" | "S-1-5-32-545" => "Users",
        "AU" | "S-1-5-11" => "Authenticated Users",
        "IU" | "S-1-5-4" => "Interactive",
        "NU" | "S-1-5-2" => "Network",
        "BG" | "S-1-5-32-546" => "Guests",
        "PU" | "S-1-5-32-547" => "Power Users",
        "LS" | "S-1-5-19" => "Local Service",
        "NS" | "S-1-5-20" => "Network Service",
        "CO" | "S-1-3-0" => "Creator Owner",
        _ => return trustee.to_owned(),
    };
    format!("{name} ({trustee})")
}

/// The trustees (SIDs or SDDL aliases) of the allow entries in an SDDL string's DACL, and whether the DACL is
/// protected (`D:P...`). Exposed for tests on every platform.
///
/// Every allow type counts: plain (`A`), object (`OA`), callback (`XA`) and callback object (`ZA`) entries. Entries
/// are split on balanced parentheses, so a conditional expression (which has its own parentheses) stays inside its
/// entry. The DACL ends where a SACL (`S:`) starts.
pub fn sddl_allow_trustees(sddl: &str) -> (bool, Vec<String>) {
    let Some(dacl) = sddl.split_once("D:").map(|(_, d)| d) else {
        return (false, Vec::new());
    };
    let flags_end = dacl.find('(').unwrap_or(dacl.len());
    let protected = dacl[..flags_end].contains('P');
    let trustees = sddl_aces(&dacl[flags_end..])
        .into_iter()
        .filter_map(|ace| {
            let fields = split_top_level(ace, ';');
            let allow = matches!(fields.first().copied(), Some("A" | "OA" | "XA" | "ZA"));
            allow.then(|| fields.get(5).map(|t| t.trim().to_owned()))?
        })
        .collect();
    (protected, trustees)
}

/// The entries (without their outer parentheses) at the start of `aces`, up to the first text outside an entry.
fn sddl_aces(aces: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in aces.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    start = i + 1;
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(&aces[start..i]);
                }
            }
            // Text between entries (for example `S:` starting the SACL) ends the DACL.
            _ if depth == 0 => break,
            _ => {}
        }
    }
    out
}

/// `text` split on `sep` outside parentheses.
fn split_top_level(text: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in text.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            c if c == sep && depth == 0 => {
                out.push(&text[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&text[start..]);
    out
}

/// Whether an SDDL DACL grants access to nobody but `owner_sid`, `SYSTEM` and `Administrators`, and is protected
/// (does not inherit from the parent): the state of a directory after [`restrict_dir`].
pub fn sddl_is_owner_only(sddl: &str, owner_sid: &str) -> bool {
    sddl_allow_trustees(sddl).0 && sddl_grants_only_owner(sddl, owner_sid)
}

/// Whether an SDDL DACL grants access to nobody but `owner_sid`, `SYSTEM` and `Administrators` (inherited entries
/// included): the state of a file inside a restricted directory.
pub fn sddl_grants_only_owner(sddl: &str, owner_sid: &str) -> bool {
    let (_, trustees) = sddl_allow_trustees(sddl);
    !trustees.is_empty()
        && trustees
            .iter()
            .all(|t| is_owner(t, owner_sid) || TRUSTED.contains(&t.as_str()))
}

/// Whether an SDDL trustee is `owner_sid`. SDDL writes some account SIDs as aliases: `LA` is the machine's built-in
/// Administrator account (`S-1-5-21-…-500`) and `LG` its Guest account (`…-501`).
fn is_owner(trustee: &str, owner_sid: &str) -> bool {
    let local_rid =
        |rid: &str| owner_sid.starts_with("S-1-5-21-") && owner_sid.rsplit('-').next() == Some(rid);
    trustee == owner_sid
        || (trustee == "LA" && local_rid("500"))
        || (trustee == "LG" && local_rid("501"))
}

/// A file name for one `icacls /save` dump that no other call can be using (#133).
///
/// The process id separates processes; a process-wide counter separates concurrent calls in one process (tests run in
/// parallel threads, and two calls could read the same clock value, so a timestamp alone is not unique). The
/// timestamp only keeps names from different runs of the same process id apart.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn acl_dump_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!("chimera-acl-{}-{n}-{nanos}.txt", std::process::id())
}

/// Wrap `err` with the step that failed, keeping its kind (#133: a bare "file not found" did not say which step).
#[cfg_attr(not(windows), allow(dead_code))]
fn step_error(step: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{step}: {err}"))
}

#[cfg(windows)]
pub mod windows {
    //! The Windows implementation, using `icacls.exe` and `whoami.exe` from `%SystemRoot%\System32`.

    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn system32(tool: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join(tool)
    }

    fn run(tool: &str, args: &[&std::ffi::OsStr]) -> io::Result<String> {
        let out = Command::new(system32(tool)).args(args).output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "{tool} failed ({}): {}{}",
                out.status,
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The current account's SID (`S-1-...`), from `whoami /user`.
    pub fn current_user_sid() -> io::Result<String> {
        let out = run(
            "whoami.exe",
            &[
                "/user".as_ref(),
                "/fo".as_ref(),
                "csv".as_ref(),
                "/nh".as_ref(),
            ],
        )?;
        out.split(',')
            .map(|f| f.trim().trim_matches('"'))
            .find(|f| f.starts_with("S-1-"))
            .map(str::to_owned)
            .ok_or_else(|| io::Error::other(format!("whoami printed no SID: {out}")))
    }

    pub fn restrict_dir(dir: &Path) -> io::Result<()> {
        let sid = current_user_sid()
            .map_err(|e| super::step_error("looking up the current account (whoami /user)", e))?;
        let d = dir.as_os_str();
        // 1. Drop explicit entries below and on `dir`, so everything inherits from `dir` alone.
        run(
            "icacls.exe",
            &[
                d,
                "/reset".as_ref(),
                "/T".as_ref(),
                "/C".as_ref(),
                "/Q".as_ref(),
            ],
        )
        .map_err(|e| super::step_error(&format!("icacls /reset on {}", dir.display()), e))?;
        // 2. Stop inheriting from the parent and grant only this account, SYSTEM and Administrators.
        let me = format!("*{sid}:(OI)(CI)F");
        run(
            "icacls.exe",
            &[
                d,
                "/inheritance:r".as_ref(),
                "/grant:r".as_ref(),
                me.as_ref(),
                "*S-1-5-18:(OI)(CI)F".as_ref(),
                "*S-1-5-32-544:(OI)(CI)F".as_ref(),
                "/Q".as_ref(),
            ],
        )
        .map_err(|e| {
            super::step_error(
                &format!("icacls /inheritance:r /grant:r on {}", dir.display()),
                e,
            )
        })?;
        let sddl = sddl(dir).map_err(|e| {
            super::step_error(&format!("reading back the ACL of {}", dir.display()), e)
        })?;
        if !super::sddl_is_owner_only(&sddl, &sid) {
            return Err(io::Error::other(format!(
                "{} is still accessible to other accounts after restricting it: {sddl}",
                dir.display()
            )));
        }
        Ok(())
    }

    /// See [`super::restrict_file`].
    pub fn restrict_file(path: &Path) -> io::Result<()> {
        let sid = current_user_sid()
            .map_err(|e| super::step_error("looking up the current account (whoami /user)", e))?;
        let me = format!("*{sid}:F");
        // Drop explicit entries first (`/reset` leaves only what the folder passes down), then the inherited ones.
        run(
            "icacls.exe",
            &[path.as_os_str(), "/reset".as_ref(), "/Q".as_ref()],
        )
        .map_err(|e| super::step_error(&format!("icacls /reset on {}", path.display()), e))?;
        run(
            "icacls.exe",
            &[
                path.as_os_str(),
                "/inheritance:r".as_ref(),
                "/grant:r".as_ref(),
                me.as_ref(),
                "*S-1-5-18:F".as_ref(),
                "*S-1-5-32-544:F".as_ref(),
                "/Q".as_ref(),
            ],
        )
        .map_err(|e| {
            super::step_error(
                &format!("icacls /inheritance:r /grant:r on {}", path.display()),
                e,
            )
        })?;
        check_private_file(path)
    }

    /// See [`super::create_private_file`].
    pub fn create_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", path.display()),
            ));
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("path has no file name"))?;
        let staging = parent.join(super::staging_dir_name(path));
        // `create_dir` fails if the name exists, so a planted directory or link is never used.
        std::fs::create_dir(&staging).map_err(|e| {
            super::step_error(
                &format!("creating the staging directory {}", staging.display()),
                e,
            )
        })?;
        let staged = staging.join(name);
        let result = stage_and_link(&staging, &staged, path, bytes);
        let _ = std::fs::remove_dir_all(&staging);
        result?;
        if let Err(e) = check_private_file(path) {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        Ok(())
    }

    /// Restrict `staging`, create `staged` in it, restrict and write it, then hard-link it to `path`.
    fn stage_and_link(staging: &Path, staged: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        restrict_dir(staging)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(staged)
            .map_err(|e| super::step_error(&format!("creating {}", staged.display()), e))?;
        // Explicit and protected, so the list stays private wherever the file is linked to.
        restrict_file(staged)?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| super::step_error(&format!("writing {}", staged.display()), e))?;
        drop(file);
        std::fs::hard_link(staged, path)
            .map_err(|e| super::step_error(&format!("linking {} into place", path.display()), e))
    }

    /// See [`super::check_private_file`].
    pub fn check_private_file(path: &Path) -> io::Result<()> {
        let sid = current_user_sid()
            .map_err(|e| super::step_error("looking up the current account (whoami /user)", e))?;
        let sddl = sddl(path)
            .map_err(|e| super::step_error(&format!("reading the ACL of {}", path.display()), e))?;
        let foreign = super::sddl_foreign_trustees(&sddl, &sid);
        if foreign.is_empty() {
            return Ok(());
        }
        let names: Vec<String> = foreign.iter().map(|t| super::trustee_name(t)).collect();
        Err(io::Error::other(format!(
            "its access control list also grants access to {}; limit it to the account that runs the program, for \
             example: icacls \"{}\" /inheritance:r /grant:r \"*{sid}:R\"",
            names.join(", "),
            path.display()
        )))
    }

    /// The SDDL of `path`'s security descriptor, via `icacls /save` (a UTF-16LE file: name line, SDDL line).
    pub fn sddl(path: &Path) -> io::Result<String> {
        let parent = path.parent().unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("path has no file name"))?;
        // Unique per call (#133): a shared name let one call delete the dump another was about to read.
        let out = std::env::temp_dir().join(super::acl_dump_name());
        let pattern = parent.join(name);
        let result = run(
            "icacls.exe",
            &[
                pattern.as_os_str(),
                "/save".as_ref(),
                out.as_os_str(),
                "/Q".as_ref(),
            ],
        )
        .map_err(|e| super::step_error(&format!("icacls /save for {}", path.display()), e))
        .and_then(|_| {
            std::fs::read(&out).map_err(|e| {
                super::step_error(
                    &format!("reading the icacls /save output {}", out.display()),
                    e,
                )
            })
        });
        let _ = std::fs::remove_file(&out);
        let bytes = result?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = String::from_utf16_lossy(&units);
        text.lines()
            .map(|l| l.trim_start_matches('\u{feff}').trim())
            .find(|l| l.contains("D:"))
            .map(str::to_owned)
            .ok_or_else(|| io::Error::other(format!("no DACL in icacls output: {text}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sddl_dacls() {
        let me = "S-1-5-21-1-2-3-1001";
        let ok = format!("O:BAG:SYD:PAI(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        assert!(sddl_is_owner_only(&ok, me));
        let (protected, trustees) = sddl_allow_trustees(&ok);
        assert!(protected);
        assert_eq!(trustees, [me, "SY", "BA"]);
        for bad in [
            format!("D:AI(A;OICI;FA;;;{me})"), // not protected: inherits from the parent
            format!("D:PAI(A;OICI;FA;;;{me})(A;OICI;0x1200a9;;;BU)"), // Users can read
            format!("D:P(A;;FA;;;{me})(A;;FR;;;WD)"), // Everyone
            format!("D:P(A;;FA;;;{me})(A;;FR;;;AU)"), // Authenticated Users
            "D:P".to_owned(),                  // no entries at all
            "O:BA".to_owned(),                 // no DACL
        ] {
            assert!(!sddl_is_owner_only(&bad, me), "{bad}");
        }
        // The built-in Administrator account appears as the `LA` alias, and only matches that account.
        let admin = "S-1-5-21-1-2-3-500";
        let la = "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;LA)";
        assert!(sddl_is_owner_only(la, admin));
        assert!(!sddl_is_owner_only(la, me));
        assert!(!sddl_is_owner_only("D:P(A;;FA;;;LG)", admin));
        // Deny entries do not grant anything.
        assert!(sddl_is_owner_only(
            &format!("D:P(D;;FA;;;WD)(A;;FA;;;{me})"),
            me
        ));
    }

    #[test]
    fn every_allow_entry_type_counts_and_conditions_do_not_split_entries() {
        let me = "S-1-5-21-1-2-3-1001";
        // Object allow and callback allow entries grant access like plain ones.
        let object = format!(
            "D:P(A;;FA;;;{me})(OA;;FR;bf967aba-0de6-11d0-a285-00aa003049e2;;BU)(ZA;;FR;;;S-1-5-21-9-9-9-1002)"
        );
        assert_eq!(
            sddl_foreign_trustees(&object, me),
            ["BU", "S-1-5-21-9-9-9-1002"]
        );
        // A conditional (callback) entry with nested parentheses in its condition.
        let conditional = format!(
            "D:P(A;;FA;;;{me})(XA;;FR;;;WD;(Member_of {{SID(BA)}} || (@User.dept == \"x\")))(A;;FA;;;SY)"
        );
        let (_, trustees) = sddl_allow_trustees(&conditional);
        assert_eq!(trustees, [me, "WD", "SY"]);
        assert!(!sddl_grants_only_owner(&conditional, me));
        // A SACL after the DACL is not read as part of it.
        let with_sacl = format!("D:P(A;;FA;;;{me})S:(AU;SA;FA;;;WD)");
        assert_eq!(sddl_allow_trustees(&with_sacl).1, [me]);
        // Deny and audit entries still name nobody.
        assert!(sddl_foreign_trustees(&format!("D:P(D;;FA;;;WD)(A;;FA;;;{me})"), me).is_empty());
    }

    #[test]
    fn an_untrusted_owner_is_foreign() {
        let me = "S-1-5-21-1-2-3-1001";
        let clean = format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)");
        // Owned by this account, by Administrators or by SYSTEM: fine.
        for owner in [me, "BA", "SY", "S-1-5-32-544"] {
            let sddl = format!("O:{owner}G:SY{clean}");
            assert_eq!(sddl_owner(&sddl), Some(owner));
            assert!(sddl_foreign_trustees(&sddl, me).is_empty(), "{sddl}");
        }
        // Owned by another account: it can rewrite the list, so it is named.
        let other = "S-1-5-21-9-9-9-1002";
        let sddl = format!("O:{other}G:SY{clean}");
        assert_eq!(sddl_foreign_trustees(&sddl, me), [other]);
        let sddl = format!("O:{other}{clean}");
        assert_eq!(sddl_owner(&sddl), Some(other));
        // Named once even when it is also granted access.
        let sddl = format!("O:{other}D:P(A;;FA;;;{me})(A;;FR;;;{other})");
        assert_eq!(sddl_foreign_trustees(&sddl, me), [other]);
        // No owner in the dump: only the list is checked.
        assert_eq!(sddl_owner(&clean), None);
    }

    #[test]
    fn creates_a_private_file_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private.key");
        create_private_file(&path, b"test-only\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"test-only\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Never replaced.
        let err = create_private_file(&path, b"other\n").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"test-only\n");
        // Nothing else is left in the directory (no staging directory on Windows).
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("private.key")]);
    }

    #[test]
    fn staging_names_are_unique_and_hidden() {
        let p = Path::new("dir/capture.key");
        let a = staging_dir_name(p);
        let b = staging_dir_name(p);
        assert_ne!(a, b);
        assert!(a.starts_with(".capture.key.new-"), "{a}");
    }

    #[test]
    fn foreign_trustees_are_everyone_but_the_owner_system_and_administrators() {
        let me = "S-1-5-21-1-2-3-1001";
        let ok = format!("D:PAI(A;;FA;;;{me})(A;;FA;;;SY)(A;;FA;;;BA)");
        assert!(sddl_foreign_trustees(&ok, me).is_empty());
        let inherited =
            format!("D:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;FA;;;{me})(A;ID;0x1200a9;;;BU)");
        assert_eq!(sddl_foreign_trustees(&inherited, me), ["BU"]);
        let wide =
            format!("D:P(A;;FA;;;{me})(A;;FR;;;WD)(A;;FR;;;AU)(D;;FA;;;S-1-5-21-9-9-9-1002)");
        assert_eq!(sddl_foreign_trustees(&wide, me), ["WD", "AU"]);
        // Another account's SID is foreign, and a deny entry names nobody.
        let other = format!("D:P(A;;FA;;;{me})(A;;FR;;;S-1-5-21-9-9-9-1002)");
        assert_eq!(sddl_foreign_trustees(&other, me), ["S-1-5-21-9-9-9-1002"]);
        assert_eq!(trustee_name("BU"), "Users (BU)");
        assert_eq!(trustee_name("S-1-5-21-9-9-9-1002"), "S-1-5-21-9-9-9-1002");
    }

    /// Concurrent calls never share an `icacls /save` dump name (#133).
    #[test]
    fn acl_dump_names_are_unique_across_threads() {
        let names: Vec<String> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| (0..1000).map(|_| acl_dump_name()).collect::<Vec<_>>()))
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect()
        });
        let unique: std::collections::HashSet<&String> = names.iter().collect();
        assert_eq!(unique.len(), names.len());
        assert!(
            names
                .iter()
                .all(|n| n.starts_with("chimera-acl-") && n.ends_with(".txt"))
        );
    }

    #[test]
    fn step_errors_name_the_step_and_keep_the_kind() {
        let e = step_error(
            "icacls /save for x",
            io::Error::from(io::ErrorKind::NotFound),
        );
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(e.to_string().starts_with("icacls /save for x: "), "{e}");
    }

    /// Many directories restricted at once, as parallel tests do: each must end up owner-only (#133).
    #[cfg(windows)]
    #[test]
    fn concurrent_restrict_dir_is_reliable() {
        let root = tempfile::tempdir().unwrap();
        let sid = windows::current_user_sid().unwrap();
        std::thread::scope(|scope| {
            for t in 0..8 {
                let root = root.path();
                let sid = &sid;
                scope.spawn(move || {
                    for i in 0..5 {
                        let dir = root.join(format!("t{t}")).join(format!("nested/state{i}"));
                        std::fs::create_dir_all(&dir).unwrap();
                        restrict_dir(&dir).unwrap();
                        let sddl = windows::sddl(&dir).unwrap();
                        assert!(sddl_is_owner_only(&sddl, sid), "{}: {sddl}", dir.display());
                    }
                });
            }
        });
    }
}
