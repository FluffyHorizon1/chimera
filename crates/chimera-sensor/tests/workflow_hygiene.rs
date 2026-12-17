//! Hygiene checks on `.github/workflows` (#46): the draft-artefacts build stays read-only and never touches a
//! release, only its keyless signing job (#45) gets an OIDC token, `release.yml` and the shared build stay unsigned
//! (ADR 0006), every third-party action is pinned by commit SHA, only the owner-approved upload job in `release.yml`
//! can write, and the artefact names match `docs/RELEASING.md`.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn workflow(name: &str) -> String {
    std::fs::read_to_string(root().join(".github/workflows").join(name)).unwrap()
}

/// The workflow's executable lines: whole-line and trailing `# comments` removed, blank lines dropped.
fn code(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| match l.find(" # ") {
            Some(i) => &l[..i],
            None => l,
        })
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn all_workflows() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root().join(".github/workflows"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".yml"))
        .collect();
    names.sort();
    names
}

#[test]
fn every_third_party_action_is_pinned_by_commit_sha() {
    for name in all_workflows() {
        for line in code(&workflow(&name)) {
            let Some(rest) = line
                .strip_prefix("- uses:")
                .or_else(|| line.strip_prefix("uses:"))
            else {
                continue;
            };
            let target = rest.trim();
            if target.starts_with("./") {
                continue; // a reusable workflow in this repository
            }
            let (_, version) = target
                .split_once('@')
                .unwrap_or_else(|| panic!("{name}: {target} has no version"));
            assert!(
                version.len() == 40
                    && version
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{name}: {target} is not pinned to a full commit SHA"
            );
        }
    }
}

/// The jobs of a workflow: name and executable lines (see [`code`]), in order.
fn jobs(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_jobs = false;
    for raw in text.lines() {
        if raw.trim_end() == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        let is_header = raw.starts_with("  ")
            && !raw.starts_with("   ")
            && !raw.trim_start().starts_with('#')
            && raw.trim_end().ends_with(':');
        if is_header {
            out.push((raw.trim().trim_end_matches(':').to_owned(), Vec::new()));
        } else if let Some((_, lines)) = out.last_mut() {
            lines.extend(code(raw));
        }
    }
    out
}

/// Signing and key material: allowed only in the draft workflow's `sign` job.
const SIGNING: [&str; 6] = [
    "id-token",
    "cosign",
    "sigstore",
    "sign-blob",
    "gpg ",
    "minisign",
];

/// Never in a draft-artefacts workflow, signing job included.
const NEVER_IN_DRAFTS: [&str; 7] = [
    "contents: write",
    "attestations",
    "gh release",
    "git tag",
    "git push",
    "secrets.",
    "environment:",
];

fn assert_absent(name: &str, lines: &[String], patterns: &[&str]) {
    for pattern in patterns {
        for line in lines {
            assert!(
                !line.contains(pattern),
                "{name}: `{line}` (matches `{pattern}`) is not allowed here"
            );
        }
    }
}

#[test]
fn shared_build_is_read_only_and_unsigned() {
    let shared = code(&workflow("build-artefacts.yml"));
    assert_absent("build-artefacts.yml", &shared, &NEVER_IN_DRAFTS);
    assert_absent("build-artefacts.yml", &shared, &SIGNING);
    assert!(shared.iter().any(|l| l == "contents: read"));
    // The shared recipe runs only when called.
    assert!(shared.iter().any(|l| l == "workflow_call:"));
    for trigger in [
        "push:",
        "pull_request:",
        "workflow_dispatch:",
        "schedule:",
        "tags:",
    ] {
        assert!(
            !shared.iter().any(|l| l == trigger),
            "build-artefacts.yml must not have a {trigger} trigger"
        );
    }
}

#[test]
fn draft_artefacts_never_release_and_only_the_sign_job_gets_oidc() {
    let text = workflow("artefacts.yml");
    let all = code(&text);
    assert_absent("artefacts.yml", &all, &NEVER_IN_DRAFTS);
    assert!(all.iter().any(|l| l == "contents: read"));
    assert!(all.iter().any(|l| l == "workflow_dispatch:"));
    assert!(
        !all.iter().any(|l| l.starts_with("tags:")),
        "a draft build is never triggered by a tag"
    );
    assert!(
        all.iter()
            .any(|l| l == "uses: ./.github/workflows/build-artefacts.yml"),
        "the draft build must use the shared build recipe"
    );
    let jobs = jobs(&text);
    assert!(jobs.iter().any(|(n, _)| n == "build"));
    let mut signed = false;
    for (job, lines) in &jobs {
        if job == "sign" {
            signed = true;
            // Keyless (OIDC) signing, never on a pull request (the dry run stays unsigned).
            assert!(lines.iter().any(|l| l == "id-token: write"));
            assert!(lines.iter().any(|l| l == "contents: read"));
            assert!(
                lines
                    .iter()
                    .any(|l| l == "if: github.event_name != 'pull_request'")
            );
            assert!(lines.iter().any(|l| l.contains("cosign verify-blob")));
        } else {
            assert_absent(&format!("artefacts.yml job {job}"), lines, &SIGNING);
        }
    }
    assert!(signed, "artefacts.yml has no keyless signing job (#45)");
}

#[test]
fn releases_stay_unsigned_until_adr_0006() {
    // Build provenance (attest-build-provenance, with its id-token) stays; signing waits on ADR 0006.
    let release = code(&workflow("release.yml"));
    assert_absent(
        "release.yml",
        &release,
        &["cosign", "sigstore", "sign-blob", "gpg ", "minisign"],
    );
}

#[test]
fn only_the_approved_upload_job_can_write() {
    let release = code(&workflow("release.yml"));
    let writes = release
        .iter()
        .filter(|l| l.as_str() == "contents: write")
        .count();
    assert_eq!(
        writes, 1,
        "release.yml: exactly one job may have contents: write"
    );
    // The one writer is the upload job, behind the `release` Environment.
    let upload = release
        .iter()
        .position(|l| l == "upload:")
        .expect("upload job");
    let write = release.iter().position(|l| l == "contents: write").unwrap();
    let env = release
        .iter()
        .position(|l| l == "environment: release")
        .expect("release environment");
    assert!(
        upload < env && env < write,
        "contents: write must be in the upload job behind the release environment"
    );
    // The release build is the shared recipe.
    assert!(
        release
            .iter()
            .any(|l| l == "uses: ./.github/workflows/build-artefacts.yml")
    );
    // No workflow creates, edits or deletes a release or pushes a tag.
    for name in all_workflows() {
        for line in code(&workflow(&name)) {
            for verb in [
                "gh release create",
                "gh release edit",
                "gh release delete",
                "git tag",
                "git push",
            ] {
                assert!(
                    !line.contains(verb),
                    "{name}: `{line}` must not run `{verb}`"
                );
            }
        }
    }
}

#[test]
fn required_check_names_are_unchanged() {
    let ci = code(&workflow("ci.yml"));
    for name in [
        "name: rustfmt",
        "name: clippy",
        "name: test (${{ matrix.os }})",
        "name: cargo-audit",
        "name: cargo-deny",
        "name: msrv",
    ] {
        assert!(
            ci.iter().any(|l| l == name),
            "ci.yml lost the required check `{name}`"
        );
    }
}

#[test]
fn draft_artefact_names_match_the_releasing_docs() {
    let draft = workflow("artefacts.yml");
    let docs = std::fs::read_to_string(root().join("docs/RELEASING.md")).unwrap();
    // binaries-name: draft (one artefact per target), sbom-name: draft-sbom, and the checksum artefact.
    assert!(draft.contains("binaries-name: draft\n") || draft.contains("binaries-name: draft\r\n"));
    assert!(draft.contains("sbom-name: draft-sbom"));
    assert!(draft.contains("name: draft-checksums"));
    for name in [
        "draft-<target>",
        "draft-sbom",
        "draft-checksums",
        "SHA256SUMS",
        "artefacts.yml",
        "build-artefacts.yml",
        "draft-signed",
    ] {
        assert!(
            docs.contains(name),
            "docs/RELEASING.md does not mention `{name}`"
        );
    }
}
