//! Durable manual quota reset announcements.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::account_authority::lock::RegistryFileLock;
use crate::error::{Error, Result};
use crate::{fsx, paths};

const SCHEMA_VERSION: u32 = 1;
const RETENTION: Duration = Duration::days(7);
const MAX_TEXT_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResetOverrideSource {
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManualResetOverride {
    pub provider_id: String,
    /// Absent when the announcement applies to every account of the provider.
    pub account_id: Option<String>,
    pub resets_at: String,
    pub created_at: String,
    pub source: ResetOverrideSource,
    /// Optional public context about the announcement. Do not include credentials.
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Document {
    schema_version: u32,
    overrides: Vec<ManualResetOverride>,
}

type OverrideKey = (String, Option<String>);
type Overrides = BTreeMap<OverrideKey, (OffsetDateTime, ManualResetOverride)>;

/// A loaded view of quota announcements. Mutations reload under a file lock.
#[derive(Debug)]
pub struct ResetOverrideStore {
    path: PathBuf,
    overrides: Overrides,
}

impl ResetOverrideStore {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = paths::reset_overrides_path(data_dir);
        let overrides = Self::read(&path)?;
        Ok(Self { path, overrides })
    }

    fn read(path: &Path) -> Result<Overrides> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(error) => return Err(fsx::io_at(path, error)),
        };
        let document: Document = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("malformed reset override document"))?;
        if document.schema_version != SCHEMA_VERSION {
            return Err(invalid("unsupported reset override schema version"));
        }
        let mut overrides = BTreeMap::new();
        for mut entry in document.overrides {
            let reset = validate(&mut entry)?;
            if overrides.insert(key(&entry), (reset, entry)).is_some() {
                return Err(invalid("duplicate reset override key"));
            }
        }
        Ok(overrides)
    }

    fn write(&mut self, overrides: Overrides) -> Result<()> {
        let document = Document {
            schema_version: SCHEMA_VERSION,
            overrides: overrides.values().map(|(_, entry)| entry.clone()).collect(),
        };
        fsx::write_atomic(&self.path, &serde_json::to_vec_pretty(&document)?)?;
        self.overrides = overrides;
        Ok(())
    }

    pub fn set_override(
        &mut self,
        mut override_entry: ManualResetOverride,
        now: OffsetDateTime,
    ) -> Result<ManualResetOverride> {
        let reset = validate(&mut override_entry)?;
        if reset <= now {
            return Err(invalid("resetsAt must be in the future"));
        }
        let _lock = RegistryFileLock::acquire(&self.path)?;
        let mut overrides = Self::read(&self.path)?;
        overrides.retain(|_, (reset, _)| *reset >= now.saturating_sub(RETENTION));
        overrides.insert(key(&override_entry), (reset, override_entry.clone()));
        self.write(overrides)?;
        Ok(override_entry)
    }

    pub fn clear_override(&mut self, provider_id: &str, account_id: Option<&str>) -> Result<bool> {
        let provider = clean_text(provider_id, "providerId")?;
        let account = account_id
            .map(|id| clean_text(id, "accountId"))
            .transpose()?;
        let _lock = RegistryFileLock::acquire(&self.path)?;
        let mut overrides = Self::read(&self.path)?;
        if overrides.remove(&(provider, account)).is_none() {
            self.overrides = overrides;
            return Ok(false);
        }
        self.write(overrides)?;
        Ok(true)
    }

    pub fn list_active(
        &self,
        provider_id: Option<&str>,
        now: OffsetDateTime,
    ) -> Vec<ManualResetOverride> {
        let mut entries: Vec<_> = self
            .overrides
            .values()
            .filter(|(reset, entry)| {
                *reset > now && provider_id.is_none_or(|id| entry.provider_id == id)
            })
            .collect();
        // The map supplies the provider and account tie-breakers.
        entries.sort_by_key(|(reset, _)| *reset);
        entries
            .into_iter()
            .map(|(_, entry)| entry.clone())
            .collect()
    }

    pub fn effective_manual_reset_at(
        &self,
        provider_id: &str,
        account_id: &str,
        now: OffsetDateTime,
    ) -> Option<OffsetDateTime> {
        self.active_for_account(provider_id, account_id, now)
            .map(|(reset, _)| *reset)
    }

    pub fn effective_manual_override(
        &self,
        provider_id: &str,
        account_id: &str,
        now: OffsetDateTime,
    ) -> Option<ManualResetOverride> {
        self.active_for_account(provider_id, account_id, now)
            .map(|(_, entry)| entry.clone())
    }

    fn active_for_account(
        &self,
        provider_id: &str,
        account_id: &str,
        now: OffsetDateTime,
    ) -> Option<&(OffsetDateTime, ManualResetOverride)> {
        self.matching(provider_id, account_id)
            .filter(|(reset, _)| *reset > now)
            .min_by_key(|(reset, entry)| (*reset, entry.account_id.is_none()))
    }

    pub fn latest_passed_reset_at(
        &self,
        provider_id: &str,
        account_id: &str,
        now: OffsetDateTime,
    ) -> Option<OffsetDateTime> {
        let oldest = now.saturating_sub(RETENTION);
        self.matching(provider_id, account_id)
            .map(|(reset, _)| *reset)
            .filter(|reset| (oldest..=now).contains(reset))
            .max()
    }

    fn matching(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> impl Iterator<Item = &(OffsetDateTime, ManualResetOverride)> {
        let provider = self.overrides.get(&(provider_id.to_owned(), None));
        let account = self
            .overrides
            .get(&(provider_id.to_owned(), Some(account_id.to_owned())));
        [provider, account].into_iter().flatten()
    }

    pub(crate) fn passed_overrides(
        &self,
        now: OffsetDateTime,
    ) -> impl Iterator<Item = (OffsetDateTime, &ManualResetOverride)> {
        let retained = now.saturating_sub(RETENTION)..=now;
        self.overrides
            .values()
            .filter_map(move |(reset, entry)| retained.contains(reset).then_some((*reset, entry)))
    }
}

fn key(entry: &ManualResetOverride) -> OverrideKey {
    (entry.provider_id.clone(), entry.account_id.clone())
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: "reset-overrides".to_owned(),
        reason: reason.into(),
    }
}

fn clean_text(value: &str, field: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TEXT_BYTES || value.chars().any(char::is_control) {
        return Err(invalid(format!("invalid {field}")));
    }
    Ok(trimmed.to_owned())
}

fn validate(entry: &mut ManualResetOverride) -> Result<OffsetDateTime> {
    entry.provider_id = clean_text(&entry.provider_id, "providerId")?;
    entry.account_id = entry
        .account_id
        .as_deref()
        .map(|id| clean_text(id, "accountId"))
        .transpose()?;
    entry.note = entry
        .note
        .as_deref()
        .map(|note| clean_text(note, "note"))
        .transpose()?;
    OffsetDateTime::parse(&entry.created_at, &Rfc3339).map_err(|_| invalid("invalid createdAt"))?;
    OffsetDateTime::parse(&entry.resets_at, &Rfc3339).map_err(|_| invalid("invalid resetsAt"))
}
