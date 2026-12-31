//! Records a bounded source revision and cleanliness for compile-time identity.
//!
//! An explicit packager state (`MARS_SOURCE_STATE`) is used with
//! `MARS_SOURCE_REVISION` and skips git. Otherwise git is probed only at
//! `CARGO_MANIFEST_DIR`. A missing git binary, a failed probe, or a revision
//! that is not 40 hexadecimal digits records `unknown` and an empty revision.
//! A dirty packager revision may also use the Nix form `{40-hex}-dirty`; the
//! suffix is removed and the state stays dirty. Metadata gaps do not fail the
//! build.
//!
//! Rerun directives cover the package inputs plus the git HEAD, index, and
//! current branch ref resolved by git. That includes a linked worktree, where
//! `.git` is a gitfile. Emitting any `rerun-if-changed` path replaces Cargo's
//! default package scan, so those package inputs have to be listed here. The
//! crate lives at `crates/mars`, so workspace-level inputs are reached through
//! `../..` and are skipped when they are absent from a packaged build.

use std::path::Path;
use std::process::{Command, Stdio};

const REVISION_HEX_LEN: usize = 40;
const CLI_TREE_SHA256_HEX_LEN: usize = 64;
const CLI_TREE_PATHS: &[&str] = &["Cargo.toml", "Cargo.lock", "crates", "schemas"];

/// Crate-local inputs, relative to `CARGO_MANIFEST_DIR`.
const PACKAGE_INPUTS: &[&str] = &["build.rs", "Cargo.toml", "src", "tests", "benches"];

/// Workspace-root inputs, relative to `CARGO_MANIFEST_DIR`. They are absent from
/// a standalone `cargo package` build, where missing paths are skipped.
const WORKSPACE_INPUTS: &[&str] = &[
    "../../Cargo.lock",
    "../../Cargo.toml",
    "../../schemas",
    "../../docs",
    "../../scripts",
    "../../flake.nix",
    "../../README.md",
];

fn main() {
    println!("cargo:rerun-if-env-changed=MARS_SOURCE_REVISION");
    println!("cargo:rerun-if-env-changed=MARS_SOURCE_STATE");
    println!("cargo:rerun-if-env-changed=MARS_CLI_TREE_SHA256");
    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        emit_package_rerun_directives(&manifest_dir);
        emit_git_rerun_directives(&manifest_dir);
    }

    let (revision, state) = match packager_override() {
        Some(recorded) => recorded,
        None => probe_git(),
    };
    let (revision, state) = normalize_recorded(&revision, &state);
    let cli_tree_sha256 = resolve_cli_tree_sha256();
    println!("cargo:rustc-env=MARS_SOURCE_REVISION={revision}");
    println!("cargo:rustc-env=MARS_SOURCE_STATE={state}");
    println!("cargo:rustc-env=MARS_CLI_TREE_SHA256={cli_tree_sha256}");
}

/// Non-empty `MARS_SOURCE_STATE` is an explicit packager input. Empty or
/// absent state falls through to the git probe.
fn packager_override() -> Option<(String, String)> {
    let state = std::env::var_os("MARS_SOURCE_STATE")?;
    if state.is_empty() {
        return None;
    }
    let state = state.to_str().unwrap_or("").to_string();
    let revision = std::env::var("MARS_SOURCE_REVISION").unwrap_or_default();
    Some((revision, state))
}

fn probe_git() -> (String, String) {
    let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        return unknown_record();
    };
    let Some(head) = run_git(&manifest_dir, &["rev-parse", "HEAD"]) else {
        return unknown_record();
    };
    let Some(revision) = git_stdout_line(&head) else {
        return unknown_record();
    };
    if !is_lowercase_hex_revision(&revision) {
        return unknown_record();
    }
    let Some(status) = run_git(
        &manifest_dir,
        &["status", "--porcelain", "--untracked-files=normal"],
    ) else {
        return unknown_record();
    };
    let state = if status.is_empty() { "clean" } else { "dirty" };
    (revision, state.to_string())
}

fn unknown_record() -> (String, String) {
    (String::new(), "unknown".to_string())
}

fn resolve_cli_tree_sha256() -> String {
    if let Some(override_val) = std::env::var_os("MARS_CLI_TREE_SHA256") {
        if !override_val.is_empty() {
            return override_val
                .to_str()
                .and_then(canonical_cli_tree_sha256)
                .unwrap_or_else(|| "unknown".to_string());
        }
    }
    probe_git_cli_tree_sha256().unwrap_or_else(|| "unknown".to_string())
}

fn probe_git_cli_tree_sha256() -> Option<String> {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let toplevel = git_stdout_line(&run_git(&manifest_dir, &["rev-parse", "--show-toplevel"])?)?;
    if toplevel.is_empty() {
        return None;
    }
    let mut args = vec!["ls-tree", "-r", "HEAD", "--"];
    args.extend_from_slice(CLI_TREE_PATHS);
    let listing = run_git(&toplevel, &args)?;
    if listing.is_empty() {
        return None;
    }
    Some(sha256_hex(&listing))
}

fn canonical_cli_tree_sha256(value: &str) -> Option<String> {
    if value.len() != CLI_TREE_SHA256_HEX_LEN {
        return None;
    }
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

/// `git -C <manifest> -c color.ui=false …`, with repository-location variables
/// removed so the probe cannot follow an ambient checkout.
fn run_git(manifest_dir: &str, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(manifest_dir)
        .arg("-c")
        .arg("color.ui=false")
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .current_dir(manifest_dir)
        .output()
        .ok()?;
    if output.status.success() {
        Some(output.stdout)
    } else {
        None
    }
}

fn git_stdout_line(stdout: &[u8]) -> Option<String> {
    let mut text = String::from_utf8(stdout.to_vec()).ok()?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Some(text)
}

fn is_lowercase_hex_revision(revision: &str) -> bool {
    revision.len() == REVISION_HEX_LEN
        && revision
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn canonical_revision(revision: &str) -> Option<String> {
    if revision.len() != REVISION_HEX_LEN {
        return None;
    }
    if !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(revision.to_ascii_lowercase())
}

fn normalize_recorded(revision: &str, state: &str) -> (String, &'static str) {
    let revision = canonical_revision(revision_for_state(revision, state));
    match (state, revision) {
        ("clean", Some(revision)) => (revision, "clean"),
        ("dirty", Some(revision)) => (revision, "dirty"),
        _ => (String::new(), "unknown"),
    }
}

/// Nix `dirtyRev` is the commit plus a `-dirty` suffix. Only the dirty state
/// accepts that form. Keep this in step with `build_identity::normalize_recorded`.
fn revision_for_state<'a>(revision: &'a str, state: &str) -> &'a str {
    if state == "dirty" {
        revision.strip_suffix("-dirty").unwrap_or(revision)
    } else {
        revision
    }
}

fn emit_package_rerun_directives(manifest_dir: &str) {
    for relative in PACKAGE_INPUTS.iter().chain(WORKSPACE_INPUTS) {
        let path = Path::new(manifest_dir).join(relative);
        if path.exists() {
            if let Some(text) = path.to_str() {
                println!("cargo:rerun-if-changed={text}");
            }
        }
    }
}

/// Watch the git files that change the recorded revision or cleanliness.
/// `git rev-parse` follows a linked-worktree gitfile, so the directive is the
/// real HEAD, index, or branch ref rather than a missing `.git/HEAD`.
fn emit_git_rerun_directives(manifest_dir: &str) {
    emit_existing_git_file(manifest_dir, "HEAD");
    emit_existing_git_file(manifest_dir, "index");
    let Some(stdout) = run_git(manifest_dir, &["symbolic-ref", "-q", "HEAD"]) else {
        return;
    };
    let Some(refname) = git_stdout_line(&stdout) else {
        return;
    };
    if refname.is_empty() || refname.contains(['\n', '\r']) || refname.starts_with('-') {
        return;
    }
    emit_existing_git_file(manifest_dir, &refname);
}

fn emit_existing_git_file(manifest_dir: &str, spec: &str) {
    let Some(path) = absolute_git_path(manifest_dir, spec) else {
        return;
    };
    if std::fs::metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
        println!("cargo:rerun-if-changed={path}");
    }
}

fn absolute_git_path(manifest_dir: &str, spec: &str) -> Option<String> {
    if let Some(stdout) = run_git(
        manifest_dir,
        &["rev-parse", "--path-format=absolute", "--git-path", spec],
    ) {
        if let Some(path) = git_stdout_line(&stdout) {
            if !path.is_empty() {
                return Some(path);
            }
        }
    }
    let git_dir = git_stdout_line(&run_git(
        manifest_dir,
        &["rev-parse", "--absolute-git-dir"],
    )?)?;
    let relative = git_stdout_line(&run_git(manifest_dir, &["rev-parse", "--git-path", spec])?)?;
    let relative_path = Path::new(&relative);
    let resolved = if relative_path.is_absolute() {
        relative_path.to_path_buf()
    } else {
        Path::new(&git_dir).join(relative_path)
    };
    resolved.to_str().map(ToString::to_string)
}
