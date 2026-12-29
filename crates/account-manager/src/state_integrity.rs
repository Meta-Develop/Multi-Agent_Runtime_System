//! Tamper-evident integrity tags for the durable account usage and limits
//! documents.
//!
//! The optimizer and the relay trust these documents for spend decisions
//! (reserve floors, hard ceilings, active holds), so a document that was edited
//! or truncated outside the application must never be believed. Every write
//! attaches an HMAC-SHA-256 tag computed with a per-installation random key
//! stored owner-only next to the documents; every read verifies the tag in
//! constant time and fails closed on a missing or mismatching tag.
//!
//! Threat model: this detects corruption and edits by anything that cannot read
//! the owner-only key file. It does not defend against a process that already
//! runs as the same operating-system user and can read the key.

use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};
use crate::fsx;

/// File name of the installation integrity key, beside the protected documents.
pub const INTEGRITY_KEY_FILE: &str = "account-state-integrity-v1.key";

const KEY_BYTES: usize = 32;
const BLOCK_BYTES: usize = 64;
const TAG_PREFIX: &str = "hmac-sha256-v1:";

fn integrity_error(reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: "account-state-integrity".to_owned(),
        reason: reason.into(),
    }
}

fn hmac_sha256(key: &[u8; KEY_BYTES], domain: &str, payload: &[u8]) -> [u8; 32] {
    let mut inner_pad = [0x36_u8; BLOCK_BYTES];
    let mut outer_pad = [0x5c_u8; BLOCK_BYTES];
    for (index, byte) in key.iter().enumerate() {
        inner_pad[index] ^= byte;
        outer_pad[index] ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(domain.as_bytes());
    inner.update([0_u8]);
    inner.update(payload);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Secret key authenticating one installation's durable account state.
pub struct IntegrityKey {
    bytes: [u8; KEY_BYTES],
}

impl std::fmt::Debug for IntegrityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IntegrityKey(<redacted>)")
    }
}

impl Drop for IntegrityKey {
    fn drop(&mut self) {
        self.bytes = [0; KEY_BYTES];
    }
}

fn key_path_for(document: &Path) -> PathBuf {
    document
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(INTEGRITY_KEY_FILE)
}

fn read_key(path: &Path) -> Result<Option<IntegrityKey>> {
    match std::fs::read(path) {
        Ok(raw) => {
            let bytes: [u8; KEY_BYTES] = raw
                .as_slice()
                .try_into()
                .map_err(|_| integrity_error("the integrity key file is malformed"))?;
            Ok(Some(IntegrityKey { bytes }))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(fsx::io_at(path, error)),
    }
}

impl IntegrityKey {
    /// Load the key beside `document`; `None` when the installation has none yet.
    pub fn load_for(document: &Path) -> Result<Option<Self>> {
        read_key(&key_path_for(document))
    }

    /// Load the key beside `document`, creating it race-free when absent.
    pub fn load_or_create_for(document: &Path) -> Result<Self> {
        let path = key_path_for(document);
        if let Some(key) = read_key(&path)? {
            return Ok(key);
        }
        if let Some(parent) = path.parent() {
            fsx::create_dir_all_private(parent)?;
        }
        let mut bytes = [0_u8; KEY_BYTES];
        getrandom::getrandom(&mut bytes)
            .map_err(|_| integrity_error("no operating-system randomness for the integrity key"))?;
        let mut nonce = [0_u8; 8];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| integrity_error("no operating-system randomness for the integrity key"))?;
        let staging = path.with_extension(format!(
            "tmp-{}",
            STANDARD_NO_PAD.encode(nonce).replace(['/', '+'], "x")
        ));
        fsx::write_atomic(&staging, &bytes)?;
        // A hard link fails when the key already exists, so two racing
        // processes converge on whichever key landed first.
        let linked = std::fs::hard_link(&staging, &path);
        let _ = std::fs::remove_file(&staging);
        match linked {
            Ok(()) => Ok(Self { bytes }),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => read_key(&path)?
                .ok_or_else(|| integrity_error("the integrity key vanished while being created")),
            Err(error) => Err(fsx::io_at(&path, error)),
        }
    }

    /// Authentication tag over `payload`, domain separated per document kind.
    pub fn seal(&self, domain: &str, payload: &[u8]) -> String {
        format!(
            "{TAG_PREFIX}{}",
            STANDARD_NO_PAD.encode(hmac_sha256(&self.bytes, domain, payload))
        )
    }

    /// Constant-time check that `tag` authenticates `payload`.
    pub fn verify(&self, domain: &str, payload: &[u8], tag: &str) -> Result<()> {
        let expected = self.seal(domain, payload);
        if bool::from(expected.as_bytes().ct_eq(tag.as_bytes())) {
            Ok(())
        } else {
            Err(integrity_error(
                "the document failed integrity verification and is not trusted",
            ))
        }
    }
}

/// Verify `tag` for a document stored at `path`, failing closed when the tag
/// or the installation key is missing.
pub fn verify_document(path: &Path, domain: &str, payload: &[u8], tag: Option<&str>) -> Result<()> {
    let tag = tag.ok_or_else(|| {
        integrity_error("the document carries no integrity tag and is not trusted")
    })?;
    let key = IntegrityKey::load_for(path)?.ok_or_else(|| {
        integrity_error(
            "the integrity key is missing, so the document cannot be verified; remove the document to start over",
        )
    })?;
    key.verify(domain, payload, tag)
}

/// Compute the tag for a document about to be written to `path`.
pub fn seal_document(path: &Path, domain: &str, payload: &[u8]) -> Result<String> {
    Ok(IntegrityKey::load_or_create_for(path)?.seal(domain, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_the_rfc_4231_style_construction() {
        // HMAC-SHA256 with a 32 byte key of 0x0b..., data "Hi There" is not the
        // RFC vector (that key is 20 bytes), so cross-check the construction
        // against an independent computation of the same definition.
        let key = [0x0b_u8; KEY_BYTES];
        let mut padded = [0_u8; BLOCK_BYTES];
        padded[..KEY_BYTES].copy_from_slice(&key);
        let mut inner = Sha256::new();
        inner.update(padded.map(|b| b ^ 0x36));
        inner.update(b"d\0Hi There");
        let inner = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(padded.map(|b| b ^ 0x5c));
        outer.update(inner);
        let expected: [u8; 32] = outer.finalize().into();
        assert_eq!(hmac_sha256(&key, "d", b"Hi There"), expected);
    }

    #[test]
    fn seal_verify_round_trip_rejects_tampering_and_other_domains() {
        let dir = tempfile::tempdir().expect("tempdir");
        let document = dir.path().join("doc.json");
        let tag = seal_document(&document, "usage", b"payload").expect("seal");
        verify_document(&document, "usage", b"payload", Some(&tag)).expect("verifies");
        assert!(verify_document(&document, "usage", b"payload!", Some(&tag)).is_err());
        assert!(verify_document(&document, "limits", b"payload", Some(&tag)).is_err());
        assert!(verify_document(&document, "usage", b"payload", None).is_err());
        assert!(
            verify_document(&document, "usage", b"payload", Some("hmac-sha256-v1:AAAA")).is_err()
        );
    }

    #[test]
    fn key_is_created_once_and_reused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let document = dir.path().join("doc.json");
        assert!(IntegrityKey::load_for(&document).expect("none").is_none());
        let first = IntegrityKey::load_or_create_for(&document).expect("create");
        let second = IntegrityKey::load_or_create_for(&document).expect("reuse");
        assert_eq!(first.seal("d", b"x"), second.seal("d", b"x"));
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec![INTEGRITY_KEY_FILE.to_owned()]);
    }

    #[test]
    fn a_missing_key_fails_closed_for_an_existing_document() {
        let dir = tempfile::tempdir().expect("tempdir");
        let document = dir.path().join("doc.json");
        assert!(verify_document(&document, "usage", b"p", Some("hmac-sha256-v1:AAAA")).is_err());
    }
}
