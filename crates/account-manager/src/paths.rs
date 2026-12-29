//! Application data-directory identity.
//!
//! The `ProjectDirs` qualifier triple is the installation's name on disk.
//! Backup and the encrypted-file store both live under it, so they share
//! this helper rather than repeating the triple and drifting apart.

use directories::ProjectDirs;
use std::path::{Path, PathBuf};

/// Platform project directories for this application, if the host can
/// resolve a home / data directory.
pub fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("dev", "metadevelop", "coding-agent-manager")
}

/// Versioned, non-secret stored-account metadata under the application data
/// directory. Tests pass an isolated data directory directly.
pub fn stored_accounts_path(data_dir: &Path) -> PathBuf {
    data_dir.join("stored-accounts.json")
}

/// Secret-free per-provider account selection policy (`Auto` / `Pinned`).
pub fn selection_policy_path(data_dir: &Path) -> PathBuf {
    data_dir.join("selection-policy.json")
}

/// Secret-free durable per-account usage ledger (verified quota snapshots and
/// observed 429 throttle deadlines).
pub fn usage_ledger_path(data_dir: &Path) -> PathBuf {
    data_dir.join("usage-ledger.json")
}

/// Secret-free durable per-account local consumption history and active
/// reservations, keyed by `(provider, account, incarnation, reset window)`.
pub fn account_usage_path(data_dir: &Path) -> PathBuf {
    data_dir.join("account-usage.json")
}

/// Secret-free operator-configured per-account soft/hard thresholds and
/// reserve floors.
pub fn account_limits_path(data_dir: &Path) -> PathBuf {
    data_dir.join("account-limits.json")
}

/// Secret-free manual quota reset overrides.
pub fn reset_overrides_path(data_dir: &Path) -> PathBuf {
    data_dir.join("reset-overrides.json")
}
