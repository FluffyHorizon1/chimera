//! Hygiene checks on `.github/workflows` (#46): the draft-artefacts build stays read-only and unsigned, never touches
//! a release, every third-party action is pinned by commit SHA, only the owner-approved upload job in `release.yml`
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

#[test]
fn draft_artefacts_are_read_only_unsigned_and_never_release() {
    // None of these may appear in the draft build, the shared build recipe or the checksum job. Each pattern is a
    // fragment of an executable line (comments are ignored).
    let forbidden = [
        "contents: write",
        "id-token",
        "attestations",
        "cosign",
        "sigstore",
        "gpg ",
        "minisign",
        "gh release",
        "git tag",
        "git push",
        "secrets.",
        "environment:",
    ];
    for name in ["artefacts.yml", "build-artefacts.yml"] {
        let lines = code(&workflow(name));
        for pattern in forbidden {
            for line in &lines {
                assert!(
                    !line.contains(pattern),
                    "{name}: `{line}` (matches `{pattern}`) does not belong in a draft-artefacts build"
                );
            }
        }
        assert!(
            lines.iter().any(|l| l == "contents: read"),
            "{name}: no `contents: read` permission"
        );
        for line in &lines {
            assert!(
                !line.starts_with("tags:"),
                "{name}: a draft build is never triggered by a tag"
            );
        }
    }
    let draft = code(&workflow("artefacts.yml"));
    assert!(draft.iter().any(|l| l == "workflow_dispatch:"));
    assert!(
        draft
            .iter()
            .any(|l| l == "uses: ./.github/workflows/build-artefacts.yml"),
        "the draft build must use the shared build recipe"
    );
    // The shared recipe runs only when called.
    let shared = code(&workflow("build-artefacts.yml"));
    assert!(shared.iter().any(|l| l == "workflow_call:"));
    for trigger in ["push:", "pull_request:", "workflow_dispatch:", "schedule:"] {
        assert!(
            !shared.iter().any(|l| l == trigger),
            "build-artefacts.yml must not have a {trigger} trigger"
        );
    }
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
    ] {
        assert!(
            docs.contains(name),
            "docs/RELEASING.md does not mention `{name}`"
        );
    }
}
