//! Bounded selected Claude credential reads shared by the Linux launcher and macOS relay.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use coding_agent_manager_lib::storage::Secret;
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::artifacts::state_auth::sha256_hex;

const MAX_CLAUDE_CREDENTIAL_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CredentialIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    length: u64,
    modified: Option<SystemTime>,
    digest: String,
}

pub(crate) fn safe_account_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.contains("..")
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

pub(crate) fn require_private_managed_home(data_dir: &Path, path: &Path) -> Result<()> {
    let relative = path
        .strip_prefix(data_dir)
        .context("managed Claude home is outside the Coding Agent Manager data directory")?;
    let canonical_data_dir = fs::canonicalize(data_dir)
        .context("failed to canonicalize the Coding Agent Manager data directory")?;
    let canonical_home = fs::canonicalize(path).with_context(|| {
        format!(
            "failed to canonicalize managed Claude home {}",
            path.display()
        )
    })?;
    if canonical_home != canonical_data_dir.join(relative) {
        bail!("managed Claude home traverses a symbolic-link alias");
    }
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect managed Claude home {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed Claude home is not a non-symlink directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o077 != 0
        {
            bail!("managed Claude home is not private to the launch owner");
        }
    }
    Ok(())
}

pub(crate) fn open_credential_file(path: &Path) -> Result<File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new().read(true).open(path);
    let file = file.context("failed to open managed Claude credential source")?;
    let metadata = file
        .metadata()
        .context("failed to inspect managed Claude credential source")?;
    if !metadata.is_file() || metadata.len() > MAX_CLAUDE_CREDENTIAL_BYTES as u64 {
        bail!("managed Claude credential source is not a bounded regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
            || metadata.permissions().mode() & 0o077 != 0
        {
            bail!("managed Claude credential source is not private to the launch owner");
        }
    }
    Ok(file)
}

pub(crate) fn read_oauth_grant(
    file: &mut File,
    deadline_unix_millis: u64,
) -> Result<(Secret, CredentialIdentity, u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = SensitiveBytes::default();
    file.take((MAX_CLAUDE_CREDENTIAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes.0)?;
    if bytes.len() > MAX_CLAUDE_CREDENTIAL_BYTES {
        bail!("managed Claude credential source exceeds the bounded size");
    }
    let digest = sha256_hex(&bytes);
    let value = serde_json::from_slice::<UniqueJson>(&bytes)
        .context("managed Claude credential source is not unique-key JSON")?;
    let extracted = (|| -> Result<(Vec<u8>, u64)> {
        let oauth = value
            .0
            .as_object()
            .and_then(|root| root.get("claudeAiOauth"))
            .and_then(Value::as_object)
            .context("managed Claude credential source has no OAuth object")?;
        let expires_at = oauth
            .get("expiresAt")
            .and_then(Value::as_u64)
            .context("managed Claude OAuth access expiry is unavailable")?;
        let token = oauth
            .get("accessToken")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && !value.contains(['\r', '\n', '\0']))
            .context("managed Claude OAuth access token is unavailable")?
            .as_bytes()
            .to_vec();
        Ok((token, expires_at))
    })();
    let (mut token, expires_at) = extracted?;
    let now = match now_unix_millis() {
        Ok(now) => now,
        Err(error) => {
            token.fill(0);
            return Err(error);
        }
    };
    if expires_at <= deadline_unix_millis || deadline_unix_millis <= now {
        token.fill(0);
        bail!("managed Claude OAuth access token does not cover the launch deadline");
    }
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            token.fill(0);
            return Err(error.into());
        }
    };
    let identity = credential_identity(&metadata, digest);
    Ok((Secret::new(token), identity, expires_at))
}

#[derive(Default)]
struct SensitiveBytes(Vec<u8>);

impl std::ops::Deref for SensitiveBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for SensitiveBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

#[derive(Deserialize)]
struct SensitiveString(String);

impl Drop for SensitiveString {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
    }
}

fn zero_json_string_values(value: &mut Value) {
    match value {
        Value::String(string) => {
            let mut bytes = std::mem::take(string).into_bytes();
            bytes.fill(0);
        }
        Value::Array(values) => values.iter_mut().for_each(zero_json_string_values),
        Value::Object(values) => {
            for (key, mut value) in std::mem::take(values) {
                let mut key = key.into_bytes();
                key.fill(0);
                zero_json_string_values(&mut value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

pub(crate) fn verify_credential_source(
    mut held: &File,
    path: &Path,
    expected: &CredentialIdentity,
) -> Result<()> {
    let observed = open_credential_file(path)?;
    if credential_identity(&observed.metadata()?, String::new())
        != credential_identity_without_digest(expected)
    {
        bail!("managed Claude credential source identity changed");
    }
    held.seek(SeekFrom::Start(0))?;
    let mut bytes = SensitiveBytes::default();
    held.take((MAX_CLAUDE_CREDENTIAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes.0)?;
    let unchanged =
        bytes.len() <= MAX_CLAUDE_CREDENTIAL_BYTES && sha256_hex(&bytes) == expected.digest;
    if !unchanged {
        bail!("managed Claude credential source changed");
    }
    Ok(())
}

fn credential_identity(metadata: &fs::Metadata, digest: String) -> CredentialIdentity {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    CredentialIdentity {
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        length: metadata.len(),
        modified: metadata.modified().ok(),
        digest,
    }
}

fn credential_identity_without_digest(identity: &CredentialIdentity) -> CredentialIdentity {
    CredentialIdentity {
        #[cfg(unix)]
        device: identity.device,
        #[cfg(unix)]
        inode: identity.inode,
        length: identity.length,
        modified: identity.modified,
        digest: String::new(),
    }
}

pub(crate) fn now_unix_millis() -> Result<u64> {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
        .context("current time does not fit Claude deadline representation")
}

struct UniqueJson(Value);

impl Drop for UniqueJson {
    fn drop(&mut self) {
        zero_json_string_values(&mut self.0);
    }
}

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = Value;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("JSON without duplicate object keys")
            }
            fn visit_map<A>(self, mut access: A) -> std::result::Result<Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut guarded = UniqueJson(Value::Object(Map::new()));
                while let Some(mut key) = access.next_key::<SensitiveString>()? {
                    let mut value = access.next_value::<UniqueJson>()?;
                    let map = guarded
                        .0
                        .as_object_mut()
                        .ok_or_else(|| A::Error::custom("internal JSON guard type mismatch"))?;
                    if map.contains_key(key.0.as_str()) {
                        return Err(A::Error::custom("duplicate JSON object key"));
                    }
                    let key = std::mem::take(&mut key.0);
                    let value = std::mem::replace(&mut value.0, Value::Null);
                    map.insert(key, value);
                }
                Ok(std::mem::replace(&mut guarded.0, Value::Null))
            }
            fn visit_seq<A>(self, mut access: A) -> std::result::Result<Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut guarded = UniqueJson(Value::Array(Vec::new()));
                while let Some(mut value) = access.next_element::<UniqueJson>()? {
                    let array = guarded
                        .0
                        .as_array_mut()
                        .ok_or_else(|| A::Error::custom("internal JSON guard type mismatch"))?;
                    array.push(std::mem::replace(&mut value.0, Value::Null));
                }
                Ok(std::mem::replace(&mut guarded.0, Value::Null))
            }
            fn visit_bool<E>(self, value: bool) -> std::result::Result<Value, E> {
                Ok(Value::Bool(value))
            }
            fn visit_i64<E>(self, value: i64) -> std::result::Result<Value, E> {
                Ok(Value::from(value))
            }
            fn visit_u64<E>(self, value: u64) -> std::result::Result<Value, E> {
                Ok(Value::from(value))
            }
            fn visit_f64<E>(self, value: f64) -> std::result::Result<Value, E> {
                Ok(Value::from(value))
            }
            fn visit_str<E>(self, value: &str) -> std::result::Result<Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Value::String(value.to_owned()))
            }
            fn visit_string<E>(self, value: String) -> std::result::Result<Value, E> {
                Ok(Value::String(value))
            }
            fn visit_none<E>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_unit<E>(self) -> std::result::Result<Value, E> {
                Ok(Value::Null)
            }
        }
        deserializer.deserialize_any(UniqueVisitor).map(UniqueJson)
    }
}
