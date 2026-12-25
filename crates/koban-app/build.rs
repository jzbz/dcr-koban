// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Build script embedding the short git commit hash and Windows icon/version metadata.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    emit_git_hash();
    windows_icon();
}

fn emit_git_hash() {
    println!("cargo:rerun-if-env-changed=KOBAN_GIT_HASH");

    let repo_root = PathBuf::from("../..");
    watch_git_head(&repo_root);

    let hash = std::env::var("KOBAN_GIT_HASH")
        .ok()
        .map(|v| sanitize_short_hash(&v))
        .filter(|v| !v.is_empty())
        .or_else(|| git_short_head(&repo_root))
        .unwrap_or_default();

    println!("cargo:rustc-env=KOBAN_GIT_HASH={hash}");
}

fn sanitize_short_hash(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
        return String::new();
    }
    trimmed
        .chars()
        .take(12)
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.')
        .collect()
}

fn git_short_head(repo_root: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let clean = sanitize_short_hash(&text);
    (!clean.is_empty()).then_some(clean)
}

fn watch_git_head(repo_root: &Path) {
    let dot_git = repo_root.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let Ok(content) = std::fs::read_to_string(&dot_git) else {
            return;
        };
        let Some(rel) = content.trim().strip_prefix("gitdir:") else {
            return;
        };
        let p = PathBuf::from(rel.trim());
        if p.is_absolute() {
            p
        } else {
            repo_root.join(p)
        }
    } else {
        return;
    };

    let head_path = git_dir.join("HEAD");
    if head_path.exists() {
        println!("cargo:rerun-if-changed={}", head_path.display());
        if let Ok(head) = std::fs::read_to_string(&head_path)
            && let Some(ref_rel) = head.trim().strip_prefix("ref:")
        {
            let ref_path = git_dir.join(ref_rel.trim());
            if ref_path.exists() {
                println!("cargo:rerun-if-changed={}", ref_path.display());
            }
            let packed = git_dir.join("packed-refs");
            if packed.exists() {
                println!("cargo:rerun-if-changed={}", packed.display());
            }
        }
    }
}

#[cfg(windows)]
fn windows_icon() {
    println!("cargo:rerun-if-changed=../../packaging/icons/pw.dcr.Koban.ico");

    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../packaging/icons/pw.dcr.Koban.ico");
    res.set("FileDescription", "Decred Koban");
    res.set("ProductName", "Decred Koban");
    res.set(
        "Comments",
        "Pure-Rust Decred desktop wallet with SPV, StakeShuffle privacy, automated staking, and built-in Tor",
    );
    res.set(
        "LegalCopyright",
        "Copyright (c) 2026 The Decred Koban developers",
    );

    if let Err(e) = res.compile() {
        println!("cargo:warning=no Windows icon embedded: {e}");
    }
}

#[cfg(not(windows))]
fn windows_icon() {}
