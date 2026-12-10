//! Build script shared by `chimera-sensor` and `chimera-ship` (#42): stamps the git commit into the binary.
//!
//! Sets `CHIMERA_BUILD_COMMIT` (40 lowercase hex characters, or `unknown`) and `CHIMERA_LONG_VERSION` (`<version>
//! (commit <commit>)`), used by `--version`. The commit comes from the `CHIMERA_BUILD_COMMIT` environment variable
//! when it is set (CI sets it to the commit it builds), else from `git rev-parse HEAD` when the source is a git
//! checkout, else `unknown`. Nothing else about the build machine (time, user, host, path) is embedded, so two builds
//! of the same commit with the same toolchain stay identical (docs/RELEASING.md, "Reproducible builds").
//!
//! On a Windows host building for a Windows MSVC target it also embeds a Windows version resource (file and product
//! version, product name, description, copyright), so Explorer, `Get-Item ... .VersionInfo` and inventory tools can
//! identify the binary. A missing resource compiler is a warning for local builds; set
//! `CHIMERA_REQUIRE_VERSION_RESOURCE=1` (release.yml and artefacts.yml do) to make it an error.

use std::process::Command;

fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8(out.stdout).ok()?.trim().to_owned())
}

fn main() {
    println!("cargo:rerun-if-env-changed=CHIMERA_BUILD_COMMIT");
    let commit = match std::env::var("CHIMERA_BUILD_COMMIT") {
        Ok(c) => {
            let c = c.trim().to_ascii_lowercase();
            if is_commit(&c) {
                c
            } else {
                println!(
                    "cargo:warning=CHIMERA_BUILD_COMMIT is not a 40-character commit id; using `unknown`"
                );
                "unknown".to_owned()
            }
        }
        Err(_) => {
            // Rebuild when HEAD moves (a checkout, or a commit on the current branch).
            for path in ["HEAD", "packed-refs"] {
                if let Some(p) = git(&["rev-parse", "--git-path", path]) {
                    println!("cargo:rerun-if-changed={p}");
                }
            }
            if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"])
                && let Some(p) = git(&["rev-parse", "--git-path", &r])
            {
                println!("cargo:rerun-if-changed={p}");
            }
            git(&["rev-parse", "HEAD"])
                .filter(|c| is_commit(c))
                .unwrap_or_else(|| "unknown".to_owned())
        }
    };
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    println!("cargo:rustc-env=CHIMERA_BUILD_COMMIT={commit}");
    println!("cargo:rustc-env=CHIMERA_LONG_VERSION={version} (commit {commit})");
    windows_version_resource(&commit);
}

/// Embeds the Windows version resource. Host-gated like the `winresource` build-dependency it uses (build scripts run
/// on the host); also checks the target, so a Windows host building for another target embeds nothing.
#[cfg(windows)]
fn windows_version_resource(commit: &str) {
    println!("cargo:rerun-if-env-changed=CHIMERA_REQUIRE_VERSION_RESOURCE");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }
    let name = std::env::var("CARGO_PKG_NAME").unwrap_or_default();
    let description = std::env::var("CARGO_PKG_DESCRIPTION").unwrap_or_default();
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "Chimera")
        .set("FileDescription", &description)
        .set("InternalName", &name)
        .set("OriginalFilename", &format!("{name}.exe"))
        .set("CompanyName", "Secured Cyber Solutions Ltd")
        .set(
            "LegalCopyright",
            "Copyright (c) 2026 Secured Cyber Solutions Ltd. All rights reserved.",
        )
        .set("Comments", &format!("commit {commit}"));
    if let Err(e) = res.compile() {
        let required = std::env::var("CHIMERA_REQUIRE_VERSION_RESOURCE").is_ok_and(|v| v == "1");
        if required {
            panic!("could not embed the Windows version resource: {e}");
        }
        println!("cargo:warning=no Windows version resource embedded: {e}");
    }
}

#[cfg(not(windows))]
fn windows_version_resource(_commit: &str) {}
