//! Non-CAM live quota observation for the local Codex CLI.
//!
//! `codex app-server` speaks newline-delimited JSON-RPC on stdio. After an
//! `initialize` request, `account/rateLimits/read` reports the subscription
//! windows (typically a 5-hour and a 7-day window). This module contains:
//!
//! - a pure, bounded parser ([`parse_codex_rate_limits_response`]);
//! - a multi-window summary ([`CodexUsageObservation::summary_at`]) that tells
//!   the selector whether Codex is exhausted, pressured or about to reset;
//! - a bounded, headless probe ([`discover_codex_live_usage`]) that always
//!   terminates the spawned `codex app-server` before returning.

use std::cmp::Reverse;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifacts::state_auth::sha256_hex;

/// Maximum accepted size of an `app-server` response capture (256 KiB).
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Hard wall-clock timeout for the live probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// JSON-RPC id of the `account/rateLimits/read` request.
const RATE_LIMITS_REQUEST_ID: i64 = 2;
/// Full-scale basis points.
const FULL_BP: u16 = 10_000;
/// Below this remaining share the tightest window is considered scarce and
/// its reset horizon is clamped to the longest window's horizon.
const SCARCE_REMAINING_BP: u16 = 1_000;

const INITIALIZE_REQUEST: &str = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"mars-quota-probe\",\"version\":\"0.4.0\"}}}\n";
const RATE_LIMITS_REQUEST: &str =
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"account/rateLimits/read\",\"params\":{}}\n";

/// One Codex subscription quota window (for example the 5-hour or 7-day one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexQuotaWindow {
    /// Window slot reported by Codex (`primary` or `secondary`).
    pub id: String,
    /// Window length in seconds (`windowDurationMins * 60`).
    pub window_seconds: i64,
    /// Remaining share of the window in basis points (`0..=10_000`).
    pub remaining_basis_points: u16,
    /// Unix timestamp (seconds) at which the window resets, when reported.
    pub resets_at_unix_secs: Option<i64>,
}

impl CodexQuotaWindow {
    /// Share of the window length that is still ahead of `now`, in basis points.
    fn reset_remaining_basis_points(&self, now_unix_secs: i64) -> Option<u16> {
        let resets_at = self.resets_at_unix_secs?;
        if self.window_seconds <= 0 {
            return None;
        }
        let left = i128::from(resets_at) - i128::from(now_unix_secs);
        let bp = (left * i128::from(FULL_BP) / i128::from(self.window_seconds))
            .clamp(0, i128::from(FULL_BP));
        u16::try_from(bp).ok()
    }
}

/// A single validated `account/rateLimits/read` observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexUsageObservation {
    pub windows: Vec<CodexQuotaWindow>,
    pub ordinary_usage_allowed: Option<bool>,
    /// True when purchased credits (or unlimited credits) can absorb overage.
    pub credits_overage_available: bool,
    pub plan_type: Option<String>,
    pub source_sha256: String,
    pub observed_at_unix_millis: u64,
}

/// Collapsed multi-window quota state used by runtime selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexQuotaSummary {
    pub remaining_basis_points: u16,
    pub pressure_basis_points: u16,
    pub reset_remaining_basis_points: Option<u16>,
    pub exhausted: bool,
}

impl CodexUsageObservation {
    /// Summarize the observation at `now_unix_secs`.
    ///
    /// Windows that already reset are dropped. Returns `None` when no active
    /// window remains (the observation is stale and carries no information).
    pub fn summary_at(&self, now_unix_secs: i64) -> Option<CodexQuotaSummary> {
        let mut max_expired_window_secs: Option<i64> = None;
        let mut any_exhausted_window_expired = false;
        let mut active: Vec<(&CodexQuotaWindow, Option<u16>)> = Vec::new();
        for window in &self.windows {
            if window
                .resets_at_unix_secs
                .is_some_and(|resets_at| resets_at <= now_unix_secs)
            {
                max_expired_window_secs = Some(
                    max_expired_window_secs
                        .map_or(window.window_seconds, |m| m.max(window.window_seconds)),
                );
                if window.remaining_basis_points == 0 {
                    any_exhausted_window_expired = true;
                }
                continue;
            }
            active.push((window, window.reset_remaining_basis_points(now_unix_secs)));
        }
        if active.is_empty() {
            return None;
        }

        let any_zero = active.iter().any(|(w, _)| w.remaining_basis_points == 0);
        // `ordinaryUsageAllowed: false` is a snapshot of the moment the exhausted
        // window was hit; once that window has reset the stale flag must not keep
        // a healthy remaining window exhausted.
        let ordinary_usage_blocked =
            self.ordinary_usage_allowed == Some(false) && !any_exhausted_window_expired;
        if (any_zero || ordinary_usage_blocked) && !self.credits_overage_available {
            let latest_reset = |w: &CodexQuotaWindow| w.resets_at_unix_secs.unwrap_or(i64::MAX);
            let chosen = if any_zero {
                active
                    .iter()
                    .filter(|(w, _)| w.remaining_basis_points == 0)
                    .max_by_key(|(w, _)| (latest_reset(w), w.id.as_str()))
            } else {
                active
                    .iter()
                    .max_by_key(|(w, _)| (w.window_seconds, latest_reset(w), w.id.as_str()))
            }?;
            return Some(CodexQuotaSummary {
                remaining_basis_points: 0,
                pressure_basis_points: FULL_BP,
                reset_remaining_basis_points: chosen.1,
                exhausted: true,
            });
        }

        let longest = active.iter().max_by_key(|(w, reset)| {
            (w.window_seconds, reset.unwrap_or(u16::MAX), w.id.as_str())
        })?;
        let tightest = active.iter().min_by_key(|(w, reset)| {
            (
                w.remaining_basis_points,
                Reverse(reset.unwrap_or(u16::MAX)),
                Reverse(w.window_seconds),
                w.id.as_str(),
            )
        })?;
        let longer_window_expired =
            max_expired_window_secs.is_some_and(|expired| expired > longest.0.window_seconds);
        let reset_remaining_basis_points = if longer_window_expired {
            None
        } else if tightest.0.remaining_basis_points < SCARCE_REMAINING_BP {
            tightest.1.zip(longest.1).map(|(t, l)| t.max(l))
        } else {
            longest.1
        };
        Some(CodexQuotaSummary {
            remaining_basis_points: tightest.0.remaining_basis_points,
            pressure_basis_points: FULL_BP.saturating_sub(tightest.0.remaining_basis_points),
            reset_remaining_basis_points,
            exhausted: false,
        })
    }
}

fn is_rate_limits_response(value: &Value) -> bool {
    value
        .get("id")
        .and_then(Value::as_i64)
        .is_some_and(|id| id == RATE_LIMITS_REQUEST_ID)
}

/// Locate the `result` of the `id == 2` response in NDJSON (or a single
/// pretty-printed JSON object containing `result`).
fn find_result(bytes: &[u8]) -> Option<Value> {
    for line in bytes.split(|b| *b == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        let Ok(mut value) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if value.is_object() && is_rate_limits_response(&value) {
            return value.get_mut("result").map(Value::take);
        }
    }
    let mut whole = serde_json::from_slice::<Value>(bytes).ok()?;
    if whole.is_object() && whole.get("id").is_none() && whole.get("result").is_some() {
        return whole.get_mut("result").map(Value::take);
    }
    None
}

fn pick_bucket(result: &Value) -> Option<&Value> {
    let is_bucket = |v: &&Value| v.is_object();
    if let Some(bucket) = result.get("rateLimits").filter(is_bucket) {
        return Some(bucket);
    }
    let by_id = result.get("rateLimitsByLimitId")?.as_object()?;
    by_id
        .get("codex")
        .filter(is_bucket)
        .or_else(|| by_id.values().find(|v| v.is_object()))
}

fn parse_window(id: &str, value: Option<&Value>) -> Result<Option<CodexQuotaWindow>> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if !value.is_object() {
        bail!("Codex rate-limit window {id} is not an object");
    }
    let Some(used) = value.get("usedPercent").and_then(Value::as_f64) else {
        bail!("Codex rate-limit window {id} lacks a numeric usedPercent");
    };
    if !used.is_finite() || used < 0.0 {
        bail!("Codex rate-limit window {id} usedPercent is out of range");
    }
    // An overspent window (> 100%) is exhausted, not malformed.
    let used_bp = (used.min(100.0) * 100.0).round() as u16;
    let Some(mins) = value
        .get("windowDurationMins")
        .and_then(Value::as_i64)
        .filter(|m| *m > 0)
    else {
        bail!("Codex rate-limit window {id} lacks a positive windowDurationMins");
    };
    let Some(window_seconds) = mins.checked_mul(60) else {
        bail!("Codex rate-limit window {id} windowDurationMins overflows");
    };
    let resets_at_unix_secs = match value.get("resetsAt") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_i64() {
            Some(secs) => Some(secs),
            None => bail!("Codex rate-limit window {id} resetsAt is not an integer"),
        },
    };
    Ok(Some(CodexQuotaWindow {
        id: id.to_owned(),
        window_seconds,
        remaining_basis_points: FULL_BP.saturating_sub(used_bp),
        resets_at_unix_secs,
    }))
}

fn credits_overage_available(bucket: &Value) -> bool {
    let Some(credits) = bucket.get("credits").filter(|c| c.is_object()) else {
        return false;
    };
    if credits.get("unlimited").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if credits.get("hasCredits").and_then(Value::as_bool) != Some(true) {
        return false;
    }
    let balance = match credits.get("balance") {
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        Some(Value::Number(n)) => n.as_f64(),
        _ => None,
    };
    balance.is_some_and(|b| b.is_finite() && b > 0.0)
}

/// Parse the captured `codex app-server` stdout (or a bare response object)
/// into a [`CodexUsageObservation`].
///
/// Returns `Ok(None)` when no `id == 2` result, no rate-limit bucket or no
/// quota window is present, and `Err` for out-of-range or malformed fields
/// and oversized input.
pub fn parse_codex_rate_limits_response(
    bytes: &[u8],
    observed_at_unix_millis: u64,
) -> Result<Option<CodexUsageObservation>> {
    if observed_at_unix_millis == 0 {
        bail!("Codex usage observation timestamp must be non-zero");
    }
    if bytes.len() > MAX_RESPONSE_BYTES {
        bail!(
            "Codex rate-limit response exceeds {} bytes",
            MAX_RESPONSE_BYTES
        );
    }
    let Some(result) = find_result(bytes) else {
        return Ok(None);
    };
    let Some(bucket) = pick_bucket(&result) else {
        return Ok(None);
    };
    let mut windows = Vec::new();
    for id in ["primary", "secondary"] {
        if let Some(window) = parse_window(id, bucket.get(id))? {
            windows.push(window);
        }
    }
    if windows.is_empty() {
        return Ok(None);
    }
    Ok(Some(CodexUsageObservation {
        windows,
        ordinary_usage_allowed: result.get("ordinaryUsageAllowed").and_then(Value::as_bool),
        credits_overage_available: credits_overage_available(bucket),
        plan_type: bucket
            .get("planType")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        source_sha256: sha256_hex(bytes),
        observed_at_unix_millis,
    }))
}

/// Kills and reaps the probe child on every exit path.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Read stdout lines (bounded) until the `id == 2` response arrives or EOF.
fn read_until_rate_limits_response(stdout: impl Read) -> Vec<u8> {
    let mut reader = BufReader::new(stdout.take(MAX_RESPONSE_BYTES as u64));
    let mut captured = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        captured.extend_from_slice(&line);
        let is_response = serde_json::from_slice::<Value>(line.trim_ascii())
            .ok()
            .is_some_and(|v| v.is_object() && is_rate_limits_response(&v));
        if is_response {
            break;
        }
    }
    captured
}

/// Ask the local Codex CLI for its live subscription quota.
///
/// Spawns `<program> app-server` headlessly in `current_dir`, performs the
/// JSON-RPC `initialize` + `account/rateLimits/read` exchange with a 5-second
/// hard timeout, and always kills and reaps the child before returning. Any
/// spawn, I/O, timeout or parse failure yields `Ok(None)`.
pub fn discover_codex_live_usage(
    program: &Path,
    current_dir: &Path,
    observed_at_unix_millis: u64,
) -> Result<Option<CodexUsageObservation>> {
    discover_codex_live_usage_in_home(program, current_dir, None, observed_at_unix_millis)
}

/// [`discover_codex_live_usage`] for one managed multi-account Codex home.
///
/// The probe runs with `CODEX_HOME` pointing at the account's isolated home, so
/// each registered account reports its own subscription windows and reset
/// timing and the ambient operator home is never read.
pub fn discover_codex_live_usage_with_home(
    program: &Path,
    current_dir: &Path,
    codex_home: &Path,
    observed_at_unix_millis: u64,
) -> Result<Option<CodexUsageObservation>> {
    if !codex_home.is_absolute() {
        bail!("managed Codex home must be an absolute path");
    }
    discover_codex_live_usage_in_home(
        program,
        current_dir,
        Some(codex_home),
        observed_at_unix_millis,
    )
}

fn discover_codex_live_usage_in_home(
    program: &Path,
    current_dir: &Path,
    codex_home: Option<&Path>,
    observed_at_unix_millis: u64,
) -> Result<Option<CodexUsageObservation>> {
    if observed_at_unix_millis == 0 {
        bail!("Codex usage observation timestamp must be non-zero");
    }
    let mut command = Command::new(program);
    if let Some(codex_home) = codex_home {
        command.env("CODEX_HOME", codex_home);
    }
    command
        .arg("app-server")
        .current_dir(current_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: never flash a console window.
        command.creation_flags(0x0800_0000);
    }
    let Ok(child) = command.spawn() else {
        return Ok(None);
    };
    let mut guard = ChildGuard(child);
    let (Some(mut stdin), Some(stdout)) = (guard.0.stdin.take(), guard.0.stdout.take()) else {
        return Ok(None);
    };

    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let spawned = std::thread::Builder::new()
        .name("codex-usage-probe".to_owned())
        .spawn(move || {
            let _ = tx.send(read_until_rate_limits_response(stdout));
        });
    if spawned.is_err() {
        return Ok(None);
    }

    // Keep stdin open until the response arrives so the server does not exit
    // on EOF before answering.
    if stdin
        .write_all(INITIALIZE_REQUEST.as_bytes())
        .and_then(|()| stdin.write_all(RATE_LIMITS_REQUEST.as_bytes()))
        .and_then(|()| stdin.flush())
        .is_err()
    {
        return Ok(None);
    }

    let captured = rx.recv_timeout(PROBE_TIMEOUT).ok();
    drop(stdin);
    drop(guard);
    let Some(captured) = captured else {
        return Ok(None);
    };
    Ok(parse_codex_rate_limits_response(&captured, observed_at_unix_millis).unwrap_or(None))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000_000;
    const FIVE_H: i64 = 18_000;
    const SEVEN_D: i64 = 604_800;

    fn exhausted_response(credits: &str) -> String {
        format!(
            r#"{{"id":2,"result":{{"ordinaryUsageAllowed":false,"rateLimits":{{"limitId":"codex","primary":{{"usedPercent":100,"windowDurationMins":10080,"resetsAt":1798930033}},"secondary":null,"credits":{credits},"planType":"pro","rateLimitReachedType":"rate_limit_reached"}},"rateLimitsByLimitId":{{"codex":{{"limitId":"codex","primary":{{"usedPercent":100,"windowDurationMins":10080,"resetsAt":1798930033}},"secondary":null,"planType":"pro"}}}}}}}}"#
        )
    }

    fn window(id: &str, window_seconds: i64, remaining_bp: u16, left_bp: u16) -> CodexQuotaWindow {
        CodexQuotaWindow {
            id: id.to_owned(),
            window_seconds,
            remaining_basis_points: remaining_bp,
            resets_at_unix_secs: Some(
                NOW + window_seconds * i64::from(left_bp) / i64::from(FULL_BP),
            ),
        }
    }

    fn observation(windows: Vec<CodexQuotaWindow>) -> CodexUsageObservation {
        CodexUsageObservation {
            windows,
            ordinary_usage_allowed: Some(true),
            credits_overage_available: false,
            plan_type: Some("pro".to_owned()),
            source_sha256: "0".repeat(64),
            observed_at_unix_millis: 1,
        }
    }

    #[test]
    fn managed_home_probe_requires_absolute_home_and_nonzero_timestamp() {
        let program = Path::new("/nonexistent/codex");
        let cwd = Path::new("/");
        assert!(
            discover_codex_live_usage_with_home(program, cwd, Path::new("relative/home"), 1)
                .is_err()
        );
        assert!(
            discover_codex_live_usage_with_home(program, cwd, Path::new("/tmp/acct"), 0).is_err()
        );
        // An unspawnable program yields no observation, never an ambient fallback.
        assert_eq!(
            discover_codex_live_usage_with_home(program, cwd, Path::new("/tmp/acct"), 1).unwrap(),
            None
        );
    }

    #[test]
    #[cfg(unix)]
    fn managed_home_probe_runs_with_the_account_codex_home() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("codex-usage-home-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("fake-codex");
        let marker = dir.join("seen-home");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s' \"$CODEX_HOME\" > '{}'\nexit 0\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let home = dir.join("account-home");
        let _ = discover_codex_live_usage_with_home(&program, &dir, &home, 1);
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            home.to_string_lossy()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_ordinary_usage_flag_is_ignored_after_exhausted_window_resets() {
        let mut exhausted_weekly = window("secondary", SEVEN_D, 0, 100);
        exhausted_weekly.resets_at_unix_secs = Some(NOW + 100);
        let healthy_five_hour = window("primary", FIVE_H, 9_000, 8_000);
        let mut obs = observation(vec![exhausted_weekly, healthy_five_hour]);
        obs.ordinary_usage_allowed = Some(false);

        let before_reset = obs.summary_at(NOW).unwrap();
        assert!(before_reset.exhausted);

        let after_reset = obs.summary_at(NOW + 100).unwrap();
        assert!(!after_reset.exhausted);
        assert_eq!(after_reset.remaining_basis_points, 9_000);
        assert_eq!(after_reset.reset_remaining_basis_points, None);
    }

    #[test]
    fn real_exhausted_response_is_exhausted() {
        let body = exhausted_response(r#"{"hasCredits":false,"unlimited":false,"balance":"0"}"#);
        let observation = parse_codex_rate_limits_response(body.as_bytes(), 1_700_000_000_000)
            .unwrap()
            .unwrap();
        assert_eq!(observation.windows.len(), 1);
        assert_eq!(observation.windows[0].id, "primary");
        assert_eq!(observation.windows[0].window_seconds, SEVEN_D);
        assert_eq!(observation.windows[0].remaining_basis_points, 0);
        assert_eq!(observation.ordinary_usage_allowed, Some(false));
        assert!(!observation.credits_overage_available);
        assert_eq!(observation.plan_type.as_deref(), Some("pro"));
        assert_eq!(observation.source_sha256.len(), 64);
        let summary = observation.summary_at(1_798_000_000).unwrap();
        assert!(summary.exhausted);
        assert_eq!(summary.remaining_basis_points, 0);
        assert_eq!(summary.pressure_basis_points, 10_000);
        assert!(observation.summary_at(1_798_930_033).is_none());
    }

    #[test]
    fn credits_prevent_exhaustion_but_keep_pressure() {
        let body = exhausted_response(r#"{"hasCredits":true,"unlimited":false,"balance":"12.50"}"#);
        let observation = parse_codex_rate_limits_response(body.as_bytes(), 1)
            .unwrap()
            .unwrap();
        assert!(observation.credits_overage_available);
        let summary = observation.summary_at(1_798_000_000).unwrap();
        assert!(!summary.exhausted);
        assert_eq!(summary.remaining_basis_points, 0);
        assert_eq!(summary.pressure_basis_points, 10_000);
    }

    #[test]
    fn unlimited_or_empty_credits_are_classified() {
        let unlimited =
            exhausted_response(r#"{"hasCredits":false,"unlimited":true,"balance":"0"}"#);
        assert!(
            parse_codex_rate_limits_response(unlimited.as_bytes(), 1)
                .unwrap()
                .unwrap()
                .credits_overage_available
        );
        let zero = exhausted_response(r#"{"hasCredits":true,"unlimited":false,"balance":"0"}"#);
        assert!(
            !parse_codex_rate_limits_response(zero.as_bytes(), 1)
                .unwrap()
                .unwrap()
                .credits_overage_available
        );
        let numeric = exhausted_response(r#"{"hasCredits":true,"unlimited":false,"balance":3}"#);
        assert!(
            parse_codex_rate_limits_response(numeric.as_bytes(), 1)
                .unwrap()
                .unwrap()
                .credits_overage_available
        );
    }

    #[test]
    fn parses_primary_and_secondary_from_ndjson_with_noise() {
        let body = concat!(
            "codex warming up\n",
            "\n",
            "{\"id\":1,\"result\":{\"userAgent\":\"codex\"}}\n",
            "{\"method\":\"notice\",\"params\":{}}\n",
            "{\"id\":2,\"result\":{\"ordinaryUsageAllowed\":true,\"rateLimitsByLimitId\":{\"other\":{\"primary\":{\"usedPercent\":1,\"windowDurationMins\":60}},\"codex\":{\"primary\":{\"usedPercent\":10.5,\"windowDurationMins\":300,\"resetsAt\":1000},\"secondary\":{\"usedPercent\":64,\"windowDurationMins\":10080,\"resetsAt\":2000},\"planType\":\" plus \"}}}}\n",
        );
        let observation = parse_codex_rate_limits_response(body.as_bytes(), 5)
            .unwrap()
            .unwrap();
        assert_eq!(observation.windows.len(), 2);
        assert_eq!(observation.windows[0].id, "primary");
        assert_eq!(observation.windows[0].window_seconds, FIVE_H);
        assert_eq!(observation.windows[0].remaining_basis_points, 8_950);
        assert_eq!(observation.windows[0].resets_at_unix_secs, Some(1000));
        assert_eq!(observation.windows[1].id, "secondary");
        assert_eq!(observation.windows[1].remaining_basis_points, 3_600);
        assert_eq!(observation.ordinary_usage_allowed, Some(true));
        assert_eq!(observation.plan_type.as_deref(), Some("plus"));
        assert_eq!(observation.observed_at_unix_millis, 5);
    }

    #[test]
    fn falls_back_to_first_bucket_and_bare_pretty_object() {
        let body = "{\n \"result\": {\n \"rateLimitsByLimitId\": {\n \"zzz\": {\"primary\": {\"usedPercent\": 25, \"windowDurationMins\": 300}}\n }\n }\n}";
        let observation = parse_codex_rate_limits_response(body.as_bytes(), 1)
            .unwrap()
            .unwrap();
        assert_eq!(observation.windows[0].remaining_basis_points, 7_500);
        assert_eq!(observation.windows[0].resets_at_unix_secs, None);
        assert_eq!(observation.ordinary_usage_allowed, None);
        assert_eq!(observation.plan_type, None);
    }

    #[test]
    fn absent_buckets_or_windows_are_none() {
        for body in [
            "",
            "not json at all\n",
            "{\"id\":1,\"result\":{}}\n",
            "{\"id\":2,\"error\":{\"code\":-1,\"message\":\"boom\"}}\n",
            "{\"id\":2,\"result\":{}}\n",
            "{\"id\":2,\"result\":{\"rateLimits\":null,\"rateLimitsByLimitId\":null}}\n",
            "{\"id\":2,\"result\":{\"rateLimits\":{\"primary\":null,\"secondary\":null}}}\n",
        ] {
            assert_eq!(
                parse_codex_rate_limits_response(body.as_bytes(), 1).unwrap(),
                None,
                "{body}"
            );
        }
    }

    #[test]
    fn malformed_out_of_range_and_oversized_inputs_are_rejected() {
        let ok = exhausted_response(r#"{"hasCredits":false,"unlimited":false,"balance":"0"}"#);
        assert!(parse_codex_rate_limits_response(ok.as_bytes(), 0).is_err());
        assert!(parse_codex_rate_limits_response(&vec![b' '; MAX_RESPONSE_BYTES + 1], 1).is_err());
        let wrap = |window: &str| {
            format!("{{\"id\":2,\"result\":{{\"rateLimits\":{{\"primary\":{window}}}}}}}\n")
        };
        let clamped = wrap(r#"{"usedPercent":100.5,"windowDurationMins":300}"#);
        let observation = parse_codex_rate_limits_response(clamped.as_bytes(), 1)
            .unwrap()
            .unwrap();
        assert_eq!(observation.windows[0].remaining_basis_points, 0);
        for window in [
            r#"{"usedPercent":-1,"windowDurationMins":300}"#,
            r#"{"usedPercent":"50","windowDurationMins":300}"#,
            r#"{"windowDurationMins":300}"#,
            r#"{"usedPercent":50}"#,
            r#"{"usedPercent":50,"windowDurationMins":0}"#,
            r#"{"usedPercent":50,"windowDurationMins":-5}"#,
            r#"{"usedPercent":50,"windowDurationMins":300.5}"#,
            r#"{"usedPercent":50,"windowDurationMins":9223372036854775807}"#,
            r#"{"usedPercent":50,"windowDurationMins":300,"resetsAt":"soon"}"#,
            r#""primary""#,
        ] {
            let body = wrap(window);
            assert!(
                parse_codex_rate_limits_response(body.as_bytes(), 1).is_err(),
                "{window}"
            );
        }
    }

    #[test]
    fn expiring_weekly_window_reports_short_reset_horizon() {
        let observation = observation(vec![
            window("primary", FIVE_H, 9_000, 8_000),
            window("secondary", SEVEN_D, 3_600, 100),
        ]);
        let summary = observation.summary_at(NOW).unwrap();
        assert!(!summary.exhausted);
        assert_eq!(summary.remaining_basis_points, 3_600);
        assert_eq!(summary.pressure_basis_points, 6_400);
        assert_eq!(summary.reset_remaining_basis_points, Some(100));
    }

    #[test]
    fn scarce_weekly_window_reports_long_reset_horizon() {
        let observation = observation(vec![
            window("primary", FIVE_H, 9_000, 2_000),
            window("secondary", SEVEN_D, 1_500, 9_000),
        ]);
        let summary = observation.summary_at(NOW).unwrap();
        assert_eq!(summary.remaining_basis_points, 1_500);
        assert_eq!(summary.pressure_basis_points, 8_500);
        assert_eq!(summary.reset_remaining_basis_points, Some(9_000));
    }

    #[test]
    fn tight_short_window_is_clamped_to_longest_horizon() {
        let observation = observation(vec![
            window("primary", FIVE_H, 500, 2_000),
            window("secondary", SEVEN_D, 6_000, 8_000),
        ]);
        let summary = observation.summary_at(NOW).unwrap();
        assert_eq!(summary.remaining_basis_points, 500);
        assert_eq!(summary.pressure_basis_points, 9_500);
        assert_eq!(summary.reset_remaining_basis_points, Some(8_000));
    }

    #[test]
    fn expired_longer_window_hides_reset_and_all_expired_is_none() {
        let observation = observation(vec![
            window("primary", FIVE_H, 9_000, 5_000),
            CodexQuotaWindow {
                resets_at_unix_secs: Some(NOW + 10),
                ..window("secondary", SEVEN_D, 3_600, 100)
            },
        ]);
        let before = observation.summary_at(NOW).unwrap();
        assert_eq!(before.remaining_basis_points, 3_600);
        let after_weekly = observation.summary_at(NOW + 10).unwrap();
        assert_eq!(after_weekly.remaining_basis_points, 9_000);
        assert_eq!(after_weekly.reset_remaining_basis_points, None);
        assert!(!after_weekly.exhausted);
        assert_eq!(observation.summary_at(NOW + 1_000_000), None);
    }

    #[test]
    fn exhausted_picks_latest_reset_among_empty_windows() {
        let mut observation = observation(vec![
            window("primary", FIVE_H, 0, 2_000),
            window("secondary", SEVEN_D, 0, 9_000),
        ]);
        let summary = observation.summary_at(NOW).unwrap();
        assert!(summary.exhausted);
        assert_eq!(summary.reset_remaining_basis_points, Some(9_000));
        // Unknown reset sorts last (latest).
        observation.windows[0].resets_at_unix_secs = None;
        assert_eq!(
            observation
                .summary_at(NOW)
                .unwrap()
                .reset_remaining_basis_points,
            None
        );
    }

    #[test]
    fn ordinary_usage_disallowed_without_empty_window_is_exhausted() {
        let mut observation = observation(vec![
            window("primary", FIVE_H, 4_000, 5_000),
            window("secondary", SEVEN_D, 4_000, 7_000),
        ]);
        observation.ordinary_usage_allowed = Some(false);
        let summary = observation.summary_at(NOW).unwrap();
        assert!(summary.exhausted);
        assert_eq!(summary.remaining_basis_points, 0);
        assert_eq!(summary.reset_remaining_basis_points, Some(7_000));
        observation.credits_overage_available = true;
        assert!(!observation.summary_at(NOW).unwrap().exhausted);
    }

    #[cfg(unix)]
    mod live {
        use super::*;

        fn run_fake(script: &str) -> Option<CodexUsageObservation> {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("app-server"), script).unwrap();
            discover_codex_live_usage(Path::new("/bin/sh"), dir.path(), 42).unwrap()
        }

        #[test]
        fn discovers_usage_and_does_not_wait_for_server_exit() {
            let started = std::time::Instant::now();
            let observation = run_fake(concat!(
                "read init\nread limits\n",
                "echo 'startup noise'\n",
                "echo '{\"id\":1,\"result\":{}}'\n",
                "echo '{\"id\":2,\"result\":{\"rateLimits\":{\"primary\":{\"usedPercent\":40,\"windowDurationMins\":300,\"resetsAt\":4102444800}}}}'\n",
                "sleep 60\n",
            ))
            .unwrap();
            assert!(started.elapsed() < Duration::from_secs(4));
            assert_eq!(observation.windows[0].remaining_basis_points, 6_000);
            assert_eq!(observation.observed_at_unix_millis, 42);
        }

        #[test]
        fn silent_or_broken_servers_yield_none() {
            assert_eq!(run_fake("exit 0\n"), None);
            assert_eq!(run_fake("read a\nread b\necho 'garbage'\n"), None);
            assert_eq!(
                discover_codex_live_usage(Path::new("/definitely/not/a/codex"), Path::new("/"), 1)
                    .unwrap(),
                None
            );
        }
    }
}
