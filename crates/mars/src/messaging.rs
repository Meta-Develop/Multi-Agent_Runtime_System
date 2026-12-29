//! Authenticated, durable inter-agent message transport.
//!
//! The broker implements explicit at-least-once delivery. A successful receive
//! durably records a delivery attempt before returning the envelope; the same
//! recipient can receive it again until a durable acknowledgement is recorded.
//! Sender roles are always read from the hierarchy authority binding captured
//! when the broker is created. Presented credentials and their secrets are
//! intentionally memory-only and never enter envelopes or store events.

pub mod envelope;
pub mod store;
pub(crate) mod transport;
pub mod turn;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Component, Path},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    artifacts::state_auth::{random_identifier, sha256_hex},
    hierarchy_ledger::{HierarchyLedgerSnapshot, RoleCategory},
};

pub use envelope::{
    DeliveryGuarantee, EnvelopeValidationError, GovernedChannel, MessageAddress, MessageEnvelope,
    MessageId, MessagingLimits, PeerAdvisoryLimits, RecipientDeliveryState,
};
pub use turn::*;

pub(crate) use store::MAX_AUTHORITY_IDENTITIES;
use store::{
    absolute_normalized_store_path, MessagingStore, StoreError, StoreEvent, StoreIntegrityKey,
};

const MAX_CREDENTIAL_SECRET_BYTES: usize = 4_096;
pub(crate) const MAX_CREDENTIALS_HARD_LIMIT: usize = 4_096;
const MAX_IDENTIFIER_BYTES: usize = 256;
// Substring exclusion remains fail-closed, but one attempted append may spend
// no more than this many bounded comparison-work units inspecting credentials.
const MAX_CREDENTIAL_INSPECTION_WORK: usize = 64 * 1024 * 1024;
const BROKER_ID_PREFIX: &str = "messaging-v1";
const BROKER_BINDING_DOMAIN: &[u8] = b"MACO\0messaging-broker-store-binding\0sha256\0v1\0";
const STORE_KEY_CREDENTIAL_DOMAIN: &[u8] = b"MACO\0messaging-store-integrity-key\0credential\0v1\0";
const STORE_KEY_AGGREGATE_DOMAIN: &[u8] = b"MACO\0messaging-store-integrity-key\0aggregate\0v1\0";

/// Human-facing logical prefix for supervisor-provisioned peer-advisory channels.
pub const PEER_ADVISORY_CHANNEL_LOGICAL_PREFIX: &str = "peer-advisory/";
/// Canonical broker `GovernedChannel` prefix for peer-advisory channels.
pub const PEER_ADVISORY_CHANNEL_PREFIX: &str = "peer-advisory:";
/// Schema version for typed [`PeerAdvisoryPayload`] records.
pub const PEER_ADVISORY_PAYLOAD_VERSION: u32 = 1;

const fn default_peer_advisory_version() -> u32 {
    PEER_ADVISORY_PAYLOAD_VERSION
}

/// Advisory kind for Phase 1 bounded async peer coordination.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerAdvisoryKind {
    Finding,
    DeadEnd,
    CoverageUpdate,
    Question,
}

/// Typed, bounded peer-advisory payload carried inside a governed channel envelope.
///
/// Peer advisories are strictly advisory observations or questions; they carry
/// no delegation, claim, budget, or merge authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAdvisoryPayload {
    #[serde(default = "default_peer_advisory_version")]
    pub version: u32,
    pub kind: PeerAdvisoryKind,
    pub body: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

impl PeerAdvisoryPayload {
    pub fn new(kind: PeerAdvisoryKind, body: impl Into<String>) -> Self {
        Self {
            version: PEER_ADVISORY_PAYLOAD_VERSION,
            kind,
            body: body.into(),
            paths: Vec::new(),
            symbols: Vec::new(),
            evidence_refs: Vec::new(),
        }
    }

    pub fn validate(&self, limits: &PeerAdvisoryLimits) -> Result<usize, MessagingError> {
        self.validate_with_forbidden_host_prefixes(limits, &[])
    }

    pub fn validate_with_forbidden_host_prefixes(
        &self,
        limits: &PeerAdvisoryLimits,
        forbidden_host_prefixes: &[&str],
    ) -> Result<usize, MessagingError> {
        limits.validate()?;
        if self.version != PEER_ADVISORY_PAYLOAD_VERSION {
            return Err(MessagingError::InvalidPeerAdvisoryPayload {
                reason: "unsupported peer advisory payload version",
            });
        }
        validate_peer_advisory_text(
            "body",
            &self.body,
            limits.max_body_bytes,
            true,
            forbidden_host_prefixes,
        )?;
        if self.paths.len() > limits.max_paths {
            return Err(MessagingError::InvalidPeerAdvisoryPayload {
                reason: "peer advisory path count exceeds configured limit",
            });
        }
        for path in &self.paths {
            validate_repo_relative_path(path, limits.max_path_bytes)?;
            if contains_host_path(path, forbidden_host_prefixes) {
                return Err(MessagingError::PeerAdvisoryHostPathRejected { field: "paths" });
            }
        }
        if self.symbols.len() > limits.max_symbols {
            return Err(MessagingError::InvalidPeerAdvisoryPayload {
                reason: "peer advisory symbol count exceeds configured limit",
            });
        }
        for symbol in &self.symbols {
            validate_peer_advisory_text(
                "symbols",
                symbol,
                limits.max_symbol_bytes,
                false,
                forbidden_host_prefixes,
            )?;
        }
        if self.evidence_refs.len() > limits.max_evidence_refs {
            return Err(MessagingError::InvalidPeerAdvisoryPayload {
                reason: "peer advisory evidence_refs count exceeds configured limit",
            });
        }
        for reference in &self.evidence_refs {
            validate_peer_advisory_text(
                "evidence_refs",
                reference,
                limits.max_evidence_ref_bytes,
                false,
                forbidden_host_prefixes,
            )?;
        }
        let encoded =
            serde_json::to_vec(self).map_err(|_| MessagingError::InvalidPeerAdvisoryPayload {
                reason: "failed to encode peer advisory payload",
            })?;
        if encoded.len() > limits.max_payload_bytes {
            return Err(MessagingError::PeerAdvisoryPayloadTooLarge {
                actual: encoded.len(),
                max: limits.max_payload_bytes,
            });
        }
        Ok(encoded.len())
    }
}

impl PeerAdvisoryLimits {
    pub fn validate(&self) -> Result<(), MessagingError> {
        self.validate_reason()
            .map_err(|reason| MessagingError::InvalidPeerAdvisoryLimits { reason })
    }
}

/// One delivered unacknowledged peer advisory record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAdvisoryRecord {
    pub message_id: MessageId,
    pub channel: String,
    pub channel_id: String,
    pub sender_id: String,
    pub sender_role: RoleCategory,
    pub sequence: u64,
    pub delivery_attempt: u32,
    pub advisory: PeerAdvisoryPayload,
}

/// Bounded unread batch returned by `read_peer_advisories` (`read_messages`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAdvisoryReadBatch {
    pub channel: String,
    pub channel_id: String,
    pub messages: Vec<PeerAdvisoryRecord>,
    pub returned_bytes: usize,
    pub truncated_by_message_cap: bool,
    pub truncated_by_byte_cap: bool,
}

/// Deduplicates repeated at-least-once deliveries by `message_id` while
/// preserving ascending broker sequence order.
pub fn deduplicate_peer_advisories(
    records: impl IntoIterator<Item = PeerAdvisoryRecord>,
) -> Vec<PeerAdvisoryRecord> {
    let mut by_id: BTreeMap<MessageId, PeerAdvisoryRecord> = BTreeMap::new();
    for record in records {
        by_id
            .entry(record.message_id.clone())
            .and_modify(|existing| {
                if record.delivery_attempt > existing.delivery_attempt {
                    *existing = record.clone();
                }
            })
            .or_insert(record);
    }
    let mut deduped: Vec<PeerAdvisoryRecord> = by_id.into_values().collect();
    deduped.sort_by(|left, right| {
        left.sequence
            .cmp(&right.sequence)
            .then_with(|| left.message_id.cmp(&right.message_id))
    });
    deduped
}

/// Returns the canonical broker channel id (`peer-advisory:<wave-id>`) for a validated wave id.
pub fn peer_advisory_channel_id(wave_id: &str) -> Result<String, MessagingError> {
    validate_peer_advisory_wave_id(wave_id)?;
    Ok(format!("{PEER_ADVISORY_CHANNEL_PREFIX}{wave_id}"))
}

/// Returns the logical channel name (`peer-advisory/<wave-id>`) for a validated wave id.
pub fn peer_advisory_logical_channel(wave_id: &str) -> Result<String, MessagingError> {
    validate_peer_advisory_wave_id(wave_id)?;
    Ok(format!("{PEER_ADVISORY_CHANNEL_LOGICAL_PREFIX}{wave_id}"))
}

/// Resolves either `peer-advisory/<wave-id>` or `peer-advisory:<wave-id>` into
/// `(logical_channel, canonical_channel_id)` after strict wave-id validation.
pub fn resolve_peer_advisory_channel_id(
    channel_ref: &str,
) -> Result<(String, String), MessagingError> {
    let wave_id = channel_ref
        .strip_prefix(PEER_ADVISORY_CHANNEL_LOGICAL_PREFIX)
        .or_else(|| channel_ref.strip_prefix(PEER_ADVISORY_CHANNEL_PREFIX))
        .ok_or_else(|| MessagingError::InvalidPeerAdvisoryChannel {
            channel: redact_host_paths_in_text(channel_ref, &[]),
        })?;
    validate_peer_advisory_wave_id(wave_id)?;
    Ok((
        format!("{PEER_ADVISORY_CHANNEL_LOGICAL_PREFIX}{wave_id}"),
        format!("{PEER_ADVISORY_CHANNEL_PREFIX}{wave_id}"),
    ))
}

/// Redacts recognized host-path tokens and explicit host prefixes in text.
pub fn redact_host_paths_in_text(text: &str, extra_prefixes: &[&str]) -> String {
    let mut redacted = text.to_string();
    for prefix in extra_prefixes {
        if !prefix.is_empty() {
            redacted = redacted.replace(prefix, "[REDACTED_HOST_PATH]");
        }
    }
    let mut output = String::with_capacity(redacted.len());
    let mut cursor = 0_usize;
    while cursor < redacted.len() {
        if let Some(span_end) = host_path_span_at(&redacted, cursor) {
            output.push_str("[REDACTED_HOST_PATH]");
            cursor = span_end;
        } else if let Some(character) = redacted[cursor..].chars().next() {
            output.push(character);
            cursor = cursor.saturating_add(character.len_utf8());
        } else {
            break;
        }
    }
    output
}

/// A caller-presented identity and secret.
///
/// The fields are private and `Debug` always redacts the secret. This value is
/// never serializable, and the broker never copies it into durable state.
#[derive(Clone, Eq, PartialEq)]
pub struct PresentedCredential {
    agent_id: String,
    secret: String,
}

impl PresentedCredential {
    pub fn new(
        agent_id: impl Into<String>,
        secret: impl Into<String>,
    ) -> Result<Self, MessagingError> {
        let agent_id = agent_id.into();
        let secret = secret.into();
        validate_identifier("credential agent id", &agent_id, MAX_IDENTIFIER_BYTES)?;
        validate_secret(&secret)?;
        Ok(Self { agent_id, secret })
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }
}

impl fmt::Debug for PresentedCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PresentedCredential")
            .field("agent_id", &self.agent_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// A bounded in-memory credential registry.
///
/// Registration returns a presentation value for convenience. Only agent ids
/// are exposed by `Debug`; secrets remain process-local and are not serialized.
#[derive(Clone)]
pub struct CredentialRegistry {
    max_credentials: usize,
    credentials: BTreeMap<String, String>,
}

impl CredentialRegistry {
    pub fn new(max_credentials: usize) -> Result<Self, MessagingError> {
        if max_credentials == 0 || max_credentials > MAX_CREDENTIALS_HARD_LIMIT {
            return Err(MessagingError::InvalidCredentialLimit {
                requested: max_credentials,
                hard_limit: MAX_CREDENTIALS_HARD_LIMIT,
            });
        }
        Ok(Self {
            max_credentials,
            credentials: BTreeMap::new(),
        })
    }

    pub fn register(
        &mut self,
        agent_id: impl Into<String>,
        secret: impl Into<String>,
    ) -> Result<PresentedCredential, MessagingError> {
        let presented = PresentedCredential::new(agent_id, secret)?;
        if let Some(existing) = self.credentials.get(presented.agent_id()) {
            if secrets_equal(existing.as_bytes(), presented.secret.as_bytes()) {
                return Err(MessagingError::DuplicateCredential {
                    agent_id: presented.agent_id.clone(),
                });
            }
            return Err(MessagingError::ConflictingCredential {
                agent_id: presented.agent_id.clone(),
            });
        }
        let mut secret_reused = false;
        for existing in self.credentials.values() {
            secret_reused |= secrets_equal(existing.as_bytes(), presented.secret.as_bytes());
        }
        if secret_reused {
            return Err(MessagingError::CredentialSecretReuse {
                agent_id: presented.agent_id.clone(),
            });
        }
        if self.credentials.len() >= self.max_credentials {
            return Err(MessagingError::CredentialCapacityExceeded {
                limit: self.max_credentials,
            });
        }
        self.credentials
            .insert(presented.agent_id.clone(), presented.secret.clone());
        Ok(presented)
    }

    pub fn from_limits(limits: &MessagingLimits) -> Result<Self, MessagingError> {
        Self::new(limits.max_credentials)
    }

    pub fn len(&self) -> usize {
        self.credentials.len()
    }

    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty()
    }

    pub fn contains_principal(&self, agent_id: &str) -> bool {
        self.credentials.contains_key(agent_id)
    }

    fn authenticate(&self, presented: &PresentedCredential) -> Result<(), MessagingError> {
        let Some(expected) = self.credentials.get(presented.agent_id()) else {
            return Err(MessagingError::UnknownCredential {
                agent_id: presented.agent_id.clone(),
            });
        };
        if !secrets_equal(expected.as_bytes(), presented.secret.as_bytes()) {
            return Err(MessagingError::BadCredential {
                agent_id: presented.agent_id.clone(),
            });
        }
        Ok(())
    }

    fn principals(&self) -> impl Iterator<Item = &str> {
        self.credentials.keys().map(String::as_str)
    }

    fn payload_contains_registered_secret(&self, payload: &Value) -> Result<bool, MessagingError> {
        self.payload_contains_registered_secret_with_budget(payload, MAX_CREDENTIAL_INSPECTION_WORK)
    }

    fn payload_contains_registered_secret_with_budget(
        &self,
        payload: &Value,
        max_work: usize,
    ) -> Result<bool, MessagingError> {
        let mut found = false;
        let mut pending = vec![payload];
        let mut work_used = 0_usize;
        while let Some(value) = pending.pop() {
            match value {
                Value::String(string) => {
                    found |=
                        self.string_contains_registered_secret(string, &mut work_used, max_work)?;
                }
                Value::Array(values) => pending.extend(values.iter()),
                Value::Object(entries) => {
                    for (key, value) in entries {
                        found |=
                            self.string_contains_registered_secret(key, &mut work_used, max_work)?;
                        pending.push(value);
                    }
                }
                Value::Null | Value::Bool(_) | Value::Number(_) => {}
            }
        }
        Ok(found)
    }

    fn string_contains_registered_secret(
        &self,
        value: &str,
        work_used: &mut usize,
        max_work: usize,
    ) -> Result<bool, MessagingError> {
        let mut found = false;
        for secret in self.credentials.values() {
            let work = credential_substring_scan_work(value.len(), secret.len())
                .ok_or(MessagingError::PayloadCredentialInspectionLimitExceeded { max_work })?;
            charge_credential_inspection(work_used, work, max_work)?;
            found |= contains_bytes_constant_time(value.as_bytes(), secret.as_bytes());
        }
        Ok(found)
    }
}

impl fmt::Debug for CredentialRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let principals: Vec<&str> = self.principals().collect();
        formatter
            .debug_struct("CredentialRegistry")
            .field("max_credentials", &self.max_credentials)
            .field("principals", &principals)
            .finish()
    }
}

/// Result of an authenticated durable acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcknowledgementOutcome {
    Acknowledged,
    AlreadyAcknowledged,
}

/// Typed refusals and persistence failures from the messaging broker.
#[derive(Debug, Error)]
pub enum MessagingError {
    #[error("credential registry bound {requested} is outside 1..={hard_limit}")]
    InvalidCredentialLimit { requested: usize, hard_limit: usize },
    #[error("credential secret must contain 1..={MAX_CREDENTIAL_SECRET_BYTES} bytes")]
    InvalidCredentialSecret,
    #[error("messaging store integrity key derivation failed")]
    IntegrityKeyDerivation,
    #[error("messaging broker store binding derivation failed")]
    BrokerBindingDerivation,
    #[error("messaging broker instance identity generation failed")]
    BrokerIdentityGeneration,
    #[error("{field} is malformed")]
    InvalidIdentifier { field: &'static str },
    #[error("credential registry reached its bound of {limit} principals")]
    CredentialCapacityExceeded { limit: usize },
    #[error("credential for principal {agent_id:?} is already registered")]
    DuplicateCredential { agent_id: String },
    #[error("credential for principal {agent_id:?} conflicts with an existing registration")]
    ConflictingCredential { agent_id: String },
    #[error("credential secret for principal {agent_id:?} is already bound to another principal")]
    CredentialSecretReuse { agent_id: String },
    #[error("credential principal {agent_id:?} is unknown")]
    UnknownCredential { agent_id: String },
    #[error("credential for principal {agent_id:?} is invalid")]
    BadCredential { agent_id: String },
    #[error("credential principal {agent_id:?} is absent from the hierarchy authority binding")]
    UnknownAuthorityPrincipal { agent_id: String },
    #[error("the credential registry contains no principals")]
    EmptyCredentialRegistry,
    #[error("principal {agent_id:?} is not a delegating coordinator")]
    UnauthorizedChannelCreator { agent_id: String },
    #[error("channel {channel_id:?} already exists")]
    DuplicateChannel { channel_id: String },
    #[error("governed channel capacity is exhausted at {limit} channels")]
    ChannelCapacityExceeded { limit: usize },
    #[error("channel {channel_id:?} has a duplicate member {agent_id:?}")]
    DuplicateChannelMember {
        channel_id: String,
        agent_id: String,
    },
    #[error("channel {channel_id:?} has a duplicate publisher {agent_id:?}")]
    DuplicateChannelPublisher {
        channel_id: String,
        agent_id: String,
    },
    #[error("channel {channel_id:?} exceeds its {limit}-member limit")]
    TooManyChannelMembers { channel_id: String, limit: usize },
    #[error("channel {channel_id:?} exceeds its {limit}-publisher limit")]
    TooManyChannelPublishers { channel_id: String, limit: usize },
    #[error("channel {channel_id:?} policy is invalid")]
    InvalidChannelPolicy { channel_id: String },
    #[error("channel {channel_id:?} is unknown")]
    UnknownChannel { channel_id: String },
    #[error("principal {agent_id:?} is not a member of channel {channel_id:?}")]
    NonMemberDelivery {
        channel_id: String,
        agent_id: String,
    },
    #[error("principal {agent_id:?} is not a member of channel {channel_id:?}")]
    NonMemberChannelOperation {
        channel_id: String,
        agent_id: String,
    },
    #[error("principal {agent_id:?} cannot publish to channel {channel_id:?}")]
    UnauthorizedBroadcastPublication {
        channel_id: String,
        agent_id: String,
    },
    #[error("direct recipient {recipient_id:?} is unknown")]
    UnknownRecipient { recipient_id: String },
    #[error("direct recipient {recipient_id:?} is known but not credential-addressable")]
    MisaddressedRecipient { recipient_id: String },
    #[error("principal {agent_id:?} is not a recipient of direct message {message_id}")]
    NonRecipientDelivery {
        message_id: MessageId,
        agent_id: String,
    },
    #[error("principal {agent_id:?} is not a recipient of message {message_id}")]
    NonRecipientAcknowledgement {
        message_id: MessageId,
        agent_id: String,
    },
    #[error(
        "principal {agent_id:?} is not a member of channel {channel_id:?} and cannot acknowledge message {message_id}"
    )]
    NonMemberAcknowledgement {
        channel_id: String,
        message_id: MessageId,
        agent_id: String,
    },
    #[error("message {message_id} is unknown")]
    UnknownMessage { message_id: MessageId },
    #[error("message sequence or identifier space is exhausted")]
    MessageSequenceExhausted,
    #[error("message capacity is exhausted at {limit} messages")]
    MessageCapacityExceeded { limit: usize },
    #[error("message {message_id} delivery attempts are exhausted for recipient {recipient_id:?}")]
    DeliveryAttemptLimitExceeded {
        message_id: MessageId,
        recipient_id: String,
    },
    #[error("message payload contains registered credential material")]
    PayloadContainsCredentialSecret,
    #[error("message payload credential inspection exceeds the {max_work}-work-unit safety limit")]
    PayloadCredentialInspectionLimitExceeded { max_work: usize },
    #[error(
        "channel {channel_id:?} uses the reserved peer-advisory prefix and requires peer-advisory operations"
    )]
    ReservedPeerAdvisoryChannel { channel_id: String },
    #[error("peer advisory limits are invalid: {reason}")]
    InvalidPeerAdvisoryLimits { reason: &'static str },
    #[error("peer advisory channel {channel:?} is malformed or not a peer-advisory wave channel")]
    InvalidPeerAdvisoryChannel { channel: String },
    #[error("peer advisory payload is invalid: {reason}")]
    InvalidPeerAdvisoryPayload { reason: &'static str },
    #[error(
        "peer advisory path is invalid ({reason}); must be a normalized repository-relative path"
    )]
    InvalidPeerAdvisoryPath { reason: &'static str },
    #[error("peer advisory field {field} contains a disallowed host path")]
    PeerAdvisoryHostPathRejected { field: &'static str },
    #[error("peer advisory payload is {actual} bytes and exceeds its {max}-byte limit")]
    PeerAdvisoryPayloadTooLarge { actual: usize, max: usize },
    #[error("peer advisory lane {sender_id:?} reached its {limit}-message chatter cap")]
    PeerAdvisoryLaneMessageLimitExceeded { sender_id: String, limit: usize },
    #[error("peer advisory run channel chatter reached its {limit}-message cap")]
    PeerAdvisoryRunMessageLimitExceeded { limit: usize },
    #[error("peer advisory unread batch {field} request ({requested}) is outside 1..={max}")]
    PeerAdvisoryBatchLimitExceeded {
        field: &'static str,
        requested: usize,
        max: usize,
    },
    #[error("message {message_id} does not belong to peer advisory channel {channel_id:?}")]
    PeerAdvisoryChannelMismatch {
        channel_id: String,
        message_id: MessageId,
    },
    #[error("durable messaging state is inconsistent: {kind}")]
    InconsistentState { kind: &'static str },
    #[error("messaging envelope is invalid: {0}")]
    Envelope(#[from] EnvelopeValidationError),
    #[error("messaging store failed: {0}")]
    Store(#[from] StoreError),
}

/// One append-only dynamic O1 authority extension revision `(revision, added_identities)`.
pub(crate) type AuthorityExtensionRecord = (u32, BTreeMap<String, RoleCategory>);

/// Durable authenticated direct-message and governed-channel broker.
pub struct MessagingBroker {
    store: MessagingStore,
    credentials: CredentialRegistry,
    authority_binding: BTreeMap<String, RoleCategory>,
    limits: MessagingLimits,
    channels: BTreeMap<String, GovernedChannel>,
    messages: BTreeMap<MessageId, MessageEnvelope>,
    message_order: Vec<MessageId>,
    next_sequence: u64,
}

impl MessagingBroker {
    pub fn create(
        path: impl AsRef<Path>,
        credentials: CredentialRegistry,
        hierarchy: &HierarchyLedgerSnapshot,
        limits: MessagingLimits,
    ) -> Result<Self, MessagingError> {
        limits.validate()?;
        validate_registry_binding(&credentials, &hierarchy.effective_categories)?;
        validate_registry_limits(&credentials, &limits)?;
        let integrity_key = derive_store_integrity_key(&credentials)?;
        let path = absolute_normalized_store_path(path.as_ref())?;
        let broker_binding = broker_instance_binding(&path, &hierarchy.effective_categories)?;
        let generation =
            random_identifier().map_err(|_| MessagingError::BrokerIdentityGeneration)?;
        let broker_instance_id = format!("{broker_binding}-{generation}");
        let store = MessagingStore::create(
            &path,
            broker_instance_id,
            hierarchy.effective_categories.clone(),
            limits.clone(),
            integrity_key,
        )?;
        Self::from_store(store, credentials, hierarchy, limits)
    }

    pub fn open(
        path: impl AsRef<Path>,
        credentials: CredentialRegistry,
        hierarchy: &HierarchyLedgerSnapshot,
        limits: MessagingLimits,
    ) -> Result<Self, MessagingError> {
        limits.validate()?;
        validate_registry_binding(&credentials, &hierarchy.effective_categories)?;
        validate_registry_limits(&credentials, &limits)?;
        let integrity_key = derive_store_integrity_key(&credentials)?;
        let path = absolute_normalized_store_path(path.as_ref())?;
        let expected_broker_binding =
            broker_instance_binding(&path, &hierarchy.effective_categories)?;
        let store = MessagingStore::open(
            &path,
            &expected_broker_binding,
            &hierarchy.effective_categories,
            &limits,
            integrity_key,
        )?;
        Self::from_store(store, credentials, hierarchy, limits)
    }

    pub fn open_or_create(
        path: impl AsRef<Path>,
        credentials: CredentialRegistry,
        hierarchy: &HierarchyLedgerSnapshot,
        limits: MessagingLimits,
    ) -> Result<Self, MessagingError> {
        let path = absolute_normalized_store_path(path.as_ref())?;
        if MessagingStore::exists(&path) {
            Self::open(&path, credentials, hierarchy, limits)
        } else {
            Self::create(&path, credentials, hierarchy, limits)
        }
    }

    /// Opens an existing journal whose initial HMAC binding was established by
    /// `initial_credentials` / `initial_hierarchy` and whose effective authority
    /// was extended via append-only `AuthorityExtended` revisions.
    pub(crate) fn open_with_dynamic_extensions(
        path: impl AsRef<Path>,
        initial_credentials: CredentialRegistry,
        runtime_credentials: CredentialRegistry,
        initial_hierarchy: &HierarchyLedgerSnapshot,
        extended_hierarchy: &HierarchyLedgerSnapshot,
        limits: MessagingLimits,
    ) -> Result<Self, MessagingError> {
        limits.validate()?;
        validate_registry_binding(
            &initial_credentials,
            &initial_hierarchy.effective_categories,
        )?;
        validate_registry_binding(
            &runtime_credentials,
            &extended_hierarchy.effective_categories,
        )?;
        validate_registry_limits(&runtime_credentials, &limits)?;
        let integrity_key = derive_store_integrity_key(&initial_credentials)?;
        let path = absolute_normalized_store_path(path.as_ref())?;
        let expected_broker_binding =
            broker_instance_binding(&path, &initial_hierarchy.effective_categories)?;
        let store = MessagingStore::open(
            &path,
            &expected_broker_binding,
            &initial_hierarchy.effective_categories,
            &limits,
            integrity_key,
        )?;
        if store.effective_authority_binding() != &extended_hierarchy.effective_categories {
            return Err(MessagingError::InconsistentState {
                kind: "replayed extended messaging authority differs from expected hierarchy",
            });
        }
        Self::from_store(store, runtime_credentials, initial_hierarchy, limits)
    }

    /// Authenticates and inspects append-only `AuthorityExtended` revisions
    /// recorded in an existing journal using the initial descriptor credentials.
    pub(crate) fn inspect_authority_extensions(
        path: impl AsRef<Path>,
        initial_credentials: CredentialRegistry,
        initial_hierarchy: &HierarchyLedgerSnapshot,
        limits: MessagingLimits,
    ) -> Result<Vec<AuthorityExtensionRecord>, MessagingError> {
        limits.validate()?;
        validate_registry_binding(
            &initial_credentials,
            &initial_hierarchy.effective_categories,
        )?;
        validate_registry_limits(&initial_credentials, &limits)?;
        let integrity_key = derive_store_integrity_key(&initial_credentials)?;
        let path = absolute_normalized_store_path(path.as_ref())?;
        let expected_broker_binding =
            broker_instance_binding(&path, &initial_hierarchy.effective_categories)?;
        let store = MessagingStore::open(
            &path,
            &expected_broker_binding,
            &initial_hierarchy.effective_categories,
            &limits,
            integrity_key,
        )?;
        Ok(store.authority_extensions())
    }

    /// Durably appends a monotonic `AuthorityExtended` revision to the
    /// authenticated journal and registers the corresponding runtime credentials.
    pub(crate) fn extend_authority(
        &mut self,
        revision: u32,
        added_identities: BTreeMap<String, RoleCategory>,
        added_credentials: Vec<(String, String)>,
    ) -> Result<Vec<(String, PresentedCredential)>, MessagingError> {
        if revision == 0 || added_identities.is_empty() {
            return Err(MessagingError::InconsistentState {
                kind: "dynamic authority extension requires revision >= 1 and non-empty identities",
            });
        }
        if added_identities.len() != added_credentials.len() {
            return Err(MessagingError::InconsistentState {
                kind: "dynamic authority extension credentials do not match added identities",
            });
        }
        let mut staged_credentials = self.credentials.clone();
        let mut presented = Vec::with_capacity(added_credentials.len());
        let mut seen = BTreeSet::new();
        for (agent_id, secret) in added_credentials {
            if !added_identities.contains_key(&agent_id)
                || !seen.insert(agent_id.clone())
                || self.authority_binding.contains_key(&agent_id)
            {
                return Err(MessagingError::InconsistentState {
                    kind: "dynamic authority extension identity is duplicate or mismatched",
                });
            }
            let capability = staged_credentials.register(agent_id.clone(), secret)?;
            presented.push((agent_id, capability));
        }
        validate_registry_limits(&staged_credentials, &self.limits)?;
        self.store.append(StoreEvent::AuthorityExtended {
            revision,
            added_identities: added_identities.clone(),
        })?;
        self.credentials = staged_credentials;
        self.authority_binding.extend(added_identities);
        Ok(presented)
    }

    pub fn broker_instance_id(&self) -> &str {
        &self.store.header().broker_instance_id
    }

    pub fn create_channel<I, M, P, Q>(
        &mut self,
        credential: &PresentedCredential,
        channel_id: impl Into<String>,
        members: I,
        publishers: P,
    ) -> Result<GovernedChannel, MessagingError>
    where
        I: IntoIterator<Item = M>,
        M: Into<String>,
        P: IntoIterator<Item = Q>,
        Q: Into<String>,
    {
        let (creator_id, creator_role) = self.authenticate(credential)?;
        if creator_role != RoleCategory::DelegatingCoordinator {
            return Err(MessagingError::UnauthorizedChannelCreator {
                agent_id: creator_id,
            });
        }

        let channel_id = channel_id.into();
        validate_identifier("channel id", &channel_id, self.limits.max_identifier_bytes)?;
        if channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX) {
            return Err(MessagingError::ReservedPeerAdvisoryChannel { channel_id });
        }
        self.create_channel_internal(&creator_id, channel_id, members, publishers, None)
    }

    fn create_channel_internal<I, M, P, Q>(
        &mut self,
        creator_id: &str,
        channel_id: String,
        members: I,
        publishers: P,
        peer_advisory_limits: Option<PeerAdvisoryLimits>,
    ) -> Result<GovernedChannel, MessagingError>
    where
        I: IntoIterator<Item = M>,
        M: Into<String>,
        P: IntoIterator<Item = Q>,
        Q: Into<String>,
    {
        validate_identifier("channel id", &channel_id, self.limits.max_identifier_bytes)?;
        if self.channels.contains_key(&channel_id) {
            return Err(MessagingError::DuplicateChannel { channel_id });
        }
        if self.channels.len() >= self.limits.max_channels {
            return Err(MessagingError::ChannelCapacityExceeded {
                limit: self.limits.max_channels,
            });
        }
        let members = collect_unique_policy(
            &channel_id,
            members,
            self.limits.max_members_per_channel,
            self.limits.max_identifier_bytes,
            |channel_id, agent_id| MessagingError::DuplicateChannelMember {
                channel_id,
                agent_id,
            },
            |channel_id, limit| MessagingError::TooManyChannelMembers { channel_id, limit },
        )?;
        let publishers = collect_unique_policy(
            &channel_id,
            publishers,
            self.limits.max_publishers_per_channel,
            self.limits.max_identifier_bytes,
            |channel_id, agent_id| MessagingError::DuplicateChannelPublisher {
                channel_id,
                agent_id,
            },
            |channel_id, limit| MessagingError::TooManyChannelPublishers { channel_id, limit },
        )?;

        if !members.contains(creator_id)
            || !publishers.contains(creator_id)
            || publishers.is_empty()
            || members.is_empty()
            || !publishers.is_subset(&members)
        {
            return Err(MessagingError::InvalidChannelPolicy { channel_id });
        }
        for principal in members.iter().chain(publishers.iter()) {
            if !self.authority_binding.contains_key(principal) {
                return Err(MessagingError::UnknownRecipient {
                    recipient_id: principal.clone(),
                });
            }
            if !self.credentials.contains_principal(principal) {
                return Err(MessagingError::MisaddressedRecipient {
                    recipient_id: principal.clone(),
                });
            }
        }

        let channel = match peer_advisory_limits {
            Some(peer_limits) => {
                peer_limits.validate()?;
                GovernedChannel::new_peer_advisory(
                    channel_id.clone(),
                    members,
                    publishers,
                    peer_limits,
                    &self.limits,
                )
                .map_err(|_| MessagingError::InvalidChannelPolicy {
                    channel_id: channel_id.clone(),
                })?
            }
            None => GovernedChannel::new(channel_id.clone(), members, publishers, &self.limits)
                .map_err(|_| MessagingError::InvalidChannelPolicy {
                    channel_id: channel_id.clone(),
                })?,
        };
        self.store.append(StoreEvent::ChannelCreated {
            channel: channel.clone(),
        })?;
        self.channels.insert(channel_id, channel.clone());
        Ok(channel)
    }

    pub fn send_direct(
        &mut self,
        credential: &PresentedCredential,
        recipient_id: impl Into<String>,
        payload: impl Into<Value>,
    ) -> Result<MessageEnvelope, MessagingError> {
        let (sender_id, sender_role) = self.authenticate(credential)?;
        let recipient_id = recipient_id.into();
        validate_identifier(
            "direct recipient id",
            &recipient_id,
            self.limits.max_identifier_bytes,
        )?;
        if !self.authority_binding.contains_key(&recipient_id) {
            return Err(MessagingError::UnknownRecipient { recipient_id });
        }
        if !self.credentials.contains_principal(&recipient_id) {
            return Err(MessagingError::MisaddressedRecipient { recipient_id });
        }
        let recipients = BTreeSet::from([recipient_id.clone()]);
        self.append_message(
            MessageAddress::Direct { recipient_id },
            &sender_id,
            sender_role,
            recipients,
            payload.into(),
        )
    }

    pub fn publish_channel(
        &mut self,
        credential: &PresentedCredential,
        channel_id: impl Into<String>,
        payload: impl Into<Value>,
    ) -> Result<MessageEnvelope, MessagingError> {
        let (sender_id, sender_role) = self.authenticate(credential)?;
        let channel_id = channel_id.into();
        validate_identifier("channel id", &channel_id, self.limits.max_identifier_bytes)?;
        if channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX) {
            return Err(MessagingError::ReservedPeerAdvisoryChannel { channel_id });
        }
        self.publish_channel_internal(&sender_id, sender_role, channel_id, payload.into())
    }

    fn publish_channel_internal(
        &mut self,
        sender_id: &str,
        sender_role: RoleCategory,
        channel_id: String,
        payload: Value,
    ) -> Result<MessageEnvelope, MessagingError> {
        let Some(channel) = self.channels.get(&channel_id) else {
            return Err(MessagingError::UnknownChannel { channel_id });
        };
        if !channel.members.contains(sender_id) {
            return Err(MessagingError::NonMemberChannelOperation {
                channel_id,
                agent_id: sender_id.to_string(),
            });
        }
        if !channel.publishers.contains(sender_id) {
            return Err(MessagingError::UnauthorizedBroadcastPublication {
                channel_id,
                agent_id: sender_id.to_string(),
            });
        }
        let recipients = channel.members.clone();
        self.append_message(
            MessageAddress::Channel {
                channel_id: channel_id.clone(),
            },
            sender_id,
            sender_role,
            recipients,
            payload,
        )
    }

    /// Returns the oldest unacknowledged message addressed to the caller.
    ///
    /// Peer-advisory channel messages are intentionally excluded here so they
    /// remain isolated to bounded [`Self::read_peer_advisories`] batches.
    ///
    /// A delivery attempt is durably appended before the envelope is returned.
    pub fn receive_next(
        &mut self,
        credential: &PresentedCredential,
    ) -> Result<Option<MessageEnvelope>, MessagingError> {
        let (recipient_id, _) = self.authenticate(credential)?;
        let selected = self.message_order.iter().find_map(|message_id| {
            self.messages.get(message_id).and_then(|message| {
                if matches!(
                    &message.address,
                    MessageAddress::Channel { channel_id }
                        if channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX)
                ) {
                    return None;
                }
                message
                    .recipients
                    .get(&recipient_id)
                    .and_then(|state| (!state.acknowledged).then(|| message_id.clone()))
            })
        });
        selected
            .map(|message_id| self.record_delivery_attempt(&message_id, &recipient_id))
            .transpose()
    }

    /// Delivers one exact message to an authenticated intended recipient.
    ///
    /// Authorization and delivery eligibility are checked before the durable
    /// attempt is appended. An acknowledged recipient receives `None` and is
    /// never redelivered.
    pub fn receive_message(
        &mut self,
        credential: &PresentedCredential,
        message_id: &MessageId,
    ) -> Result<Option<MessageEnvelope>, MessagingError> {
        let (recipient_id, _) = self.authenticate(credential)?;
        message_id.validate(&self.limits)?;
        let Some(message) = self.messages.get(message_id) else {
            return Err(MessagingError::UnknownMessage {
                message_id: message_id.clone(),
            });
        };
        let Some(delivery) = message.recipients.get(&recipient_id) else {
            return match &message.address {
                MessageAddress::Direct { .. } => Err(MessagingError::NonRecipientDelivery {
                    message_id: message_id.clone(),
                    agent_id: recipient_id,
                }),
                MessageAddress::Channel { channel_id } => Err(MessagingError::NonMemberDelivery {
                    channel_id: channel_id.clone(),
                    agent_id: recipient_id,
                }),
            };
        };
        if let MessageAddress::Channel { channel_id } = &message.address {
            if channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX) {
                return Err(MessagingError::ReservedPeerAdvisoryChannel {
                    channel_id: channel_id.clone(),
                });
            }
        }
        if delivery.acknowledged {
            return Ok(None);
        }
        self.record_delivery_attempt(message_id, &recipient_id)
            .map(Some)
    }

    /// Returns the oldest unacknowledged channel message for a member.
    ///
    /// Calling this method as a non-member is an explicit typed refusal rather
    /// than an empty receive result. Reserved `peer-advisory:*` channels are
    /// rejected so callers must use bounded [`Self::read_peer_advisories`].
    pub fn receive_next_from_channel(
        &mut self,
        credential: &PresentedCredential,
        channel_id: impl Into<String>,
    ) -> Result<Option<MessageEnvelope>, MessagingError> {
        let (recipient_id, _) = self.authenticate(credential)?;
        let channel_id = channel_id.into();
        validate_identifier("channel id", &channel_id, self.limits.max_identifier_bytes)?;
        if channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX) {
            return Err(MessagingError::ReservedPeerAdvisoryChannel { channel_id });
        }
        let Some(channel) = self.channels.get(&channel_id) else {
            return Err(MessagingError::UnknownChannel { channel_id });
        };
        if !channel.members.contains(&recipient_id) {
            return Err(MessagingError::NonMemberDelivery {
                channel_id,
                agent_id: recipient_id.to_string(),
            });
        }
        let selected = self.message_order.iter().find_map(|message_id| {
            self.messages.get(message_id).and_then(|message| {
                let belongs_to_channel = matches!(
                    &message.address,
                    MessageAddress::Channel { channel_id: message_channel }
                        if message_channel == &channel_id
                );
                if !belongs_to_channel {
                    return None;
                }
                message
                    .recipients
                    .get(&recipient_id)
                    .and_then(|state| (!state.acknowledged).then(|| message_id.clone()))
            })
        });
        selected
            .map(|message_id| self.record_delivery_attempt(&message_id, &recipient_id))
            .transpose()
    }

    pub fn acknowledge(
        &mut self,
        credential: &PresentedCredential,
        message_id: &MessageId,
    ) -> Result<AcknowledgementOutcome, MessagingError> {
        let (recipient_id, _) = self.authenticate(credential)?;
        message_id.validate(&self.limits)?;
        let Some(message) = self.messages.get(message_id) else {
            return Err(MessagingError::UnknownMessage {
                message_id: message_id.clone(),
            });
        };
        if let MessageAddress::Channel { channel_id } = &message.address {
            if channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX) {
                return Err(MessagingError::ReservedPeerAdvisoryChannel {
                    channel_id: channel_id.clone(),
                });
            }
        }
        self.acknowledge_internal(recipient_id, message_id)
    }

    fn acknowledge_internal(
        &mut self,
        recipient_id: String,
        message_id: &MessageId,
    ) -> Result<AcknowledgementOutcome, MessagingError> {
        let Some(message) = self.messages.get(message_id) else {
            return Err(MessagingError::UnknownMessage {
                message_id: message_id.clone(),
            });
        };
        let Some(delivery) = message.recipients.get(&recipient_id) else {
            return match &message.address {
                MessageAddress::Channel { channel_id } => {
                    Err(MessagingError::NonMemberAcknowledgement {
                        channel_id: channel_id.clone(),
                        message_id: message_id.clone(),
                        agent_id: recipient_id,
                    })
                }
                MessageAddress::Direct { .. } => Err(MessagingError::NonRecipientAcknowledgement {
                    message_id: message_id.clone(),
                    agent_id: recipient_id,
                }),
            };
        };
        if delivery.acknowledged {
            return Ok(AcknowledgementOutcome::AlreadyAcknowledged);
        }
        if delivery.delivery_attempts == 0 {
            return Err(MessagingError::InconsistentState {
                kind: "acknowledgement before first delivery is forbidden",
            });
        }

        self.store.append(StoreEvent::Acknowledged {
            message_id: message_id.clone(),
            recipient_id: recipient_id.clone(),
        })?;
        let Some(message) = self.messages.get_mut(message_id) else {
            return Err(MessagingError::InconsistentState {
                kind: "message disappeared after acknowledgement append",
            });
        };
        let Some(delivery) = message.recipients.get_mut(&recipient_id) else {
            return Err(MessagingError::InconsistentState {
                kind: "recipient disappeared after acknowledgement append",
            });
        };
        if !delivery
            .acknowledge()
            .map_err(|_| MessagingError::InconsistentState {
                kind: "recipient became ineligible after acknowledgement append",
            })?
        {
            return Err(MessagingError::InconsistentState {
                kind: "recipient became acknowledged after acknowledgement append",
            });
        }
        Ok(AcknowledgementOutcome::Acknowledged)
    }

    pub fn channel(&self, channel_id: &str) -> Option<&GovernedChannel> {
        self.channels.get(channel_id)
    }

    /// Returns canonical IDs for all provisioned/recovered `peer-advisory:*` channels.
    pub fn peer_advisory_channel_ids(&self) -> Vec<String> {
        self.channels
            .keys()
            .filter(|channel_id| channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX))
            .cloned()
            .collect()
    }

    /// Returns the authenticated persisted [`PeerAdvisoryLimits`] for one
    /// canonical `peer-advisory:*` channel, failing closed if absent or invalid.
    pub fn peer_advisory_channel_limits(
        &self,
        canonical_channel_id: &str,
    ) -> Result<PeerAdvisoryLimits, MessagingError> {
        let Some(channel) = self.channels.get(canonical_channel_id) else {
            return Err(MessagingError::UnknownChannel {
                channel_id: canonical_channel_id.to_string(),
            });
        };
        let Some(peer_limits) = channel.peer_advisory_limits else {
            return Err(MessagingError::InconsistentState {
                kind: "persisted peer-advisory channel is missing authenticated limits",
            });
        };
        peer_limits.validate()?;
        Ok(peer_limits)
    }

    /// Provisions a supervisor-governed `peer-advisory/<wave-id>` channel
    /// (persisted under canonical broker id `peer-advisory:<wave-id>`) with
    /// authenticated [`PeerAdvisoryLimits`] durable across recovery.
    ///
    /// Only an authenticated `DelegatingCoordinator` may provision the channel.
    pub fn provision_peer_advisory_channel<I, M, P, Q>(
        &mut self,
        coordinator_credential: &PresentedCredential,
        wave_id: &str,
        members: I,
        publishers: P,
        peer_limits: PeerAdvisoryLimits,
    ) -> Result<GovernedChannel, MessagingError>
    where
        I: IntoIterator<Item = M>,
        M: Into<String>,
        P: IntoIterator<Item = Q>,
        Q: Into<String>,
    {
        let (creator_id, creator_role) = self.authenticate(coordinator_credential)?;
        if creator_role != RoleCategory::DelegatingCoordinator {
            return Err(MessagingError::UnauthorizedChannelCreator {
                agent_id: creator_id,
            });
        }
        peer_limits.validate()?;
        let canonical_channel_id = peer_advisory_channel_id(wave_id)?;
        self.create_channel_internal(
            &creator_id,
            canonical_channel_id,
            members,
            publishers,
            Some(peer_limits),
        )
    }

    /// Publishes a typed, bounded peer advisory (`message` primitive) to a
    /// supervisor-provisioned `peer-advisory/<wave-id>` channel.
    pub fn publish_peer_advisory(
        &mut self,
        credential: &PresentedCredential,
        channel_ref: &str,
        advisory: &PeerAdvisoryPayload,
        limits: &PeerAdvisoryLimits,
    ) -> Result<MessageEnvelope, MessagingError> {
        self.publish_peer_advisory_with_host_prefixes(
            credential,
            channel_ref,
            advisory,
            limits,
            &[],
        )
    }

    /// Publishes a typed, bounded peer advisory while also rejecting any
    /// caller-supplied host path prefixes (such as run or worktree roots).
    pub fn publish_peer_advisory_with_host_prefixes(
        &mut self,
        credential: &PresentedCredential,
        channel_ref: &str,
        advisory: &PeerAdvisoryPayload,
        limits: &PeerAdvisoryLimits,
        forbidden_host_prefixes: &[&str],
    ) -> Result<MessageEnvelope, MessagingError> {
        let (sender_id, sender_role) = self.authenticate(credential)?;
        let (_logical_channel, canonical_channel_id) =
            resolve_peer_advisory_channel_id(channel_ref)?;
        let Some(channel) = self.channels.get(&canonical_channel_id) else {
            return Err(MessagingError::UnknownChannel {
                channel_id: canonical_channel_id,
            });
        };
        if !channel.members.contains(&sender_id) {
            return Err(MessagingError::NonMemberChannelOperation {
                channel_id: canonical_channel_id,
                agent_id: sender_id,
            });
        }
        if !channel.publishers.contains(&sender_id) {
            return Err(MessagingError::UnauthorizedBroadcastPublication {
                channel_id: canonical_channel_id,
                agent_id: sender_id,
            });
        }
        let Some(persisted_limits) = channel.peer_advisory_limits else {
            return Err(MessagingError::InconsistentState {
                kind: "persisted peer-advisory channel is missing authenticated limits",
            });
        };
        persisted_limits.validate()?;
        limits.validate()?;

        // Enforce both the persisted authenticated limits and caller-supplied
        // limits so recovery or callers can never widen configured bounds.
        advisory
            .validate_with_forbidden_host_prefixes(&persisted_limits, forbidden_host_prefixes)?;
        advisory.validate_with_forbidden_host_prefixes(limits, forbidden_host_prefixes)?;

        let effective_run_cap = persisted_limits
            .max_messages_per_run
            .min(limits.max_messages_per_run);
        let effective_lane_cap = persisted_limits
            .max_messages_per_lane
            .min(limits.max_messages_per_lane);

        let mut run_advisory_count = 0_usize;
        let mut lane_advisory_count = 0_usize;
        for envelope in self.messages.values() {
            let is_peer_advisory = matches!(
                &envelope.address,
                MessageAddress::Channel { channel_id }
                    if channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX)
            );
            if !is_peer_advisory {
                continue;
            }
            run_advisory_count = run_advisory_count.saturating_add(1);
            if envelope.sender_id == sender_id {
                lane_advisory_count = lane_advisory_count.saturating_add(1);
            }
        }
        if run_advisory_count >= effective_run_cap {
            return Err(MessagingError::PeerAdvisoryRunMessageLimitExceeded {
                limit: effective_run_cap,
            });
        }
        if lane_advisory_count >= effective_lane_cap {
            return Err(MessagingError::PeerAdvisoryLaneMessageLimitExceeded {
                sender_id,
                limit: effective_lane_cap,
            });
        }

        let payload = serde_json::to_value(advisory).map_err(|_| {
            MessagingError::InvalidPeerAdvisoryPayload {
                reason: "failed to encode peer advisory JSON value",
            }
        })?;
        self.publish_channel_internal(&sender_id, sender_role, canonical_channel_id, payload)
    }

    /// Reads a bounded batch of unacknowledged peer advisories (`read_messages`
    /// primitive) from a supervisor-provisioned `peer-advisory/<wave-id>` channel.
    ///
    /// Delivery attempts are durably recorded before returning envelopes; messages
    /// remain eligible for retry until explicitly acknowledged.
    pub fn read_peer_advisories(
        &mut self,
        credential: &PresentedCredential,
        channel_ref: &str,
        max_messages: Option<usize>,
        max_bytes: Option<usize>,
        limits: &PeerAdvisoryLimits,
    ) -> Result<PeerAdvisoryReadBatch, MessagingError> {
        let (recipient_id, _) = self.authenticate(credential)?;
        limits.validate()?;
        let (logical_channel, canonical_channel_id) =
            resolve_peer_advisory_channel_id(channel_ref)?;
        let Some(channel) = self.channels.get(&canonical_channel_id) else {
            return Err(MessagingError::UnknownChannel {
                channel_id: canonical_channel_id,
            });
        };
        if !channel.members.contains(&recipient_id) {
            return Err(MessagingError::NonMemberDelivery {
                channel_id: canonical_channel_id,
                agent_id: recipient_id,
            });
        }
        let Some(persisted_limits) = channel.peer_advisory_limits else {
            return Err(MessagingError::InconsistentState {
                kind: "persisted peer-advisory channel is missing authenticated limits",
            });
        };
        persisted_limits.validate()?;
        let effective_max_batch_messages = persisted_limits
            .max_unread_batch_messages
            .min(limits.max_unread_batch_messages);
        let effective_max_batch_bytes = persisted_limits
            .max_unread_batch_bytes
            .min(limits.max_unread_batch_bytes);
        let message_cap = match max_messages {
            Some(requested) if requested == 0 || requested > effective_max_batch_messages => {
                return Err(MessagingError::PeerAdvisoryBatchLimitExceeded {
                    field: "max_messages",
                    requested,
                    max: effective_max_batch_messages,
                });
            }
            Some(requested) => requested,
            None => effective_max_batch_messages,
        };
        let byte_cap = match max_bytes {
            Some(requested) if requested == 0 || requested > effective_max_batch_bytes => {
                return Err(MessagingError::PeerAdvisoryBatchLimitExceeded {
                    field: "max_bytes",
                    requested,
                    max: effective_max_batch_bytes,
                });
            }
            Some(requested) => requested,
            None => effective_max_batch_bytes,
        };

        let mut selected: Vec<(MessageId, PeerAdvisoryPayload, usize)> = Vec::new();
        let mut seen_ids: BTreeSet<MessageId> = BTreeSet::new();
        let mut returned_bytes = 0_usize;
        let mut truncated_by_message_cap = false;
        let mut truncated_by_byte_cap = false;

        for message_id in &self.message_order {
            let Some(message) = self.messages.get(message_id) else {
                continue;
            };
            let belongs_to_channel = matches!(
                &message.address,
                MessageAddress::Channel { channel_id } if channel_id == &canonical_channel_id
            );
            if !belongs_to_channel {
                continue;
            }
            let Some(delivery) = message.recipients.get(&recipient_id) else {
                continue;
            };
            if delivery.acknowledged || !seen_ids.insert(message_id.clone()) {
                continue;
            }
            let advisory: PeerAdvisoryPayload = serde_json::from_value(message.payload.clone())
                .map_err(|_| MessagingError::InconsistentState {
                    kind: "peer advisory channel contains a non-advisory payload",
                })?;
            let encoded_bytes = serde_json::to_vec(&advisory)
                .map_err(|_| MessagingError::InconsistentState {
                    kind: "failed to size peer advisory payload",
                })?
                .len();
            if selected.len() >= message_cap {
                truncated_by_message_cap = true;
                break;
            }
            if returned_bytes.saturating_add(encoded_bytes) > byte_cap {
                truncated_by_byte_cap = true;
                break;
            }
            returned_bytes = returned_bytes.saturating_add(encoded_bytes);
            selected.push((message_id.clone(), advisory, encoded_bytes));
        }

        let mut records = Vec::with_capacity(selected.len());
        for (message_id, advisory, _encoded_bytes) in selected {
            let delivered = self.record_delivery_attempt(&message_id, &recipient_id)?;
            let delivery_attempt = delivered
                .recipients
                .get(&recipient_id)
                .map(|state| state.delivery_attempts)
                .ok_or(MessagingError::InconsistentState {
                    kind: "delivered peer advisory lost recipient state",
                })?;
            records.push(PeerAdvisoryRecord {
                message_id: delivered.id,
                channel: logical_channel.clone(),
                channel_id: canonical_channel_id.clone(),
                sender_id: delivered.sender_id,
                sender_role: delivered.sender_role,
                sequence: delivered.sequence,
                delivery_attempt,
                advisory,
            });
        }

        Ok(PeerAdvisoryReadBatch {
            channel: logical_channel,
            channel_id: canonical_channel_id,
            messages: deduplicate_peer_advisories(records),
            returned_bytes,
            truncated_by_message_cap,
            truncated_by_byte_cap,
        })
    }

    /// Durably acknowledges one peer-advisory message after verifying channel
    /// membership and exact channel binding.
    pub fn acknowledge_peer_advisory(
        &mut self,
        credential: &PresentedCredential,
        channel_ref: &str,
        message_id: &MessageId,
    ) -> Result<AcknowledgementOutcome, MessagingError> {
        let (recipient_id, _) = self.authenticate(credential)?;
        let (_logical_channel, canonical_channel_id) =
            resolve_peer_advisory_channel_id(channel_ref)?;
        message_id.validate(&self.limits)?;
        let Some(channel) = self.channels.get(&canonical_channel_id) else {
            return Err(MessagingError::UnknownChannel {
                channel_id: canonical_channel_id,
            });
        };
        if !channel.members.contains(&recipient_id) {
            return Err(MessagingError::NonMemberAcknowledgement {
                channel_id: canonical_channel_id,
                message_id: message_id.clone(),
                agent_id: recipient_id,
            });
        }
        let Some(message) = self.messages.get(message_id) else {
            return Err(MessagingError::UnknownMessage {
                message_id: message_id.clone(),
            });
        };
        let matches_channel = matches!(
            &message.address,
            MessageAddress::Channel { channel_id } if channel_id == &canonical_channel_id
        );
        if !matches_channel {
            return Err(MessagingError::PeerAdvisoryChannelMismatch {
                channel_id: canonical_channel_id,
                message_id: message_id.clone(),
            });
        }
        self.acknowledge_internal(recipient_id, message_id)
    }

    #[cfg(test)]
    fn message_for_test(&self, message_id: &MessageId) -> Option<&MessageEnvelope> {
        self.messages.get(message_id)
    }

    fn from_store(
        store: MessagingStore,
        credentials: CredentialRegistry,
        hierarchy: &HierarchyLedgerSnapshot,
        limits: MessagingLimits,
    ) -> Result<Self, MessagingError> {
        if store.header().authority_binding != hierarchy.effective_categories {
            return Err(MessagingError::InconsistentState {
                kind: "persisted hierarchy authority binding changed",
            });
        }
        if store.header().limits != limits {
            return Err(MessagingError::InconsistentState {
                kind: "persisted messaging limits changed",
            });
        }

        let mut broker = Self {
            store,
            credentials,
            authority_binding: hierarchy.effective_categories.clone(),
            limits,
            channels: BTreeMap::new(),
            messages: BTreeMap::new(),
            message_order: Vec::new(),
            next_sequence: 1,
        };
        broker.replay()?;
        Ok(broker)
    }

    fn authenticate(
        &self,
        credential: &PresentedCredential,
    ) -> Result<(String, RoleCategory), MessagingError> {
        self.credentials.authenticate(credential)?;
        let Some(role) = self.authority_binding.get(credential.agent_id()).copied() else {
            return Err(MessagingError::UnknownAuthorityPrincipal {
                agent_id: credential.agent_id().to_string(),
            });
        };
        Ok((credential.agent_id().to_string(), role))
    }

    fn append_message(
        &mut self,
        address: MessageAddress,
        sender_id: &str,
        sender_role: RoleCategory,
        recipient_ids: BTreeSet<String>,
        payload: Value,
    ) -> Result<MessageEnvelope, MessagingError> {
        if let Err(error) = envelope::validate_payload(&payload, &self.limits) {
            envelope::drop_payload_iteratively(payload);
            return Err(error.into());
        }
        if self
            .credentials
            .payload_contains_registered_secret(&payload)?
        {
            return Err(MessagingError::PayloadContainsCredentialSecret);
        }
        if self.messages.len() >= self.limits.max_messages {
            return Err(MessagingError::MessageCapacityExceeded {
                limit: self.limits.max_messages,
            });
        }
        let sequence = self.next_sequence;
        let id = message_id(self.broker_instance_id(), sequence, &self.limits)?;
        let envelope = MessageEnvelope::new(
            id.clone(),
            address,
            sender_id,
            sender_role,
            sequence,
            payload,
            recipient_ids,
            &self.limits,
        )?;
        if self.messages.contains_key(&id) {
            return Err(MessagingError::InconsistentState {
                kind: "derived message id is duplicated",
            });
        }
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(MessagingError::MessageSequenceExhausted)?;

        self.store.append(StoreEvent::MessageSent {
            envelope: envelope.clone(),
        })?;
        self.messages.insert(id.clone(), envelope.clone());
        self.message_order.push(id);
        self.next_sequence = next_sequence;
        Ok(envelope)
    }

    fn record_delivery_attempt(
        &mut self,
        message_id: &MessageId,
        recipient_id: &str,
    ) -> Result<MessageEnvelope, MessagingError> {
        let Some(message) = self.messages.get(message_id) else {
            return Err(MessagingError::UnknownMessage {
                message_id: message_id.clone(),
            });
        };
        let Some(delivery) = message.recipients.get(recipient_id) else {
            return Err(MessagingError::InconsistentState {
                kind: "delivery selection chose a non-recipient",
            });
        };
        if delivery.acknowledged {
            return Err(MessagingError::InconsistentState {
                kind: "delivery selection chose an acknowledged recipient",
            });
        }
        let mut preview = delivery.clone();
        let attempt = preview.record_delivery_attempt(&self.limits).map_err(|_| {
            MessagingError::DeliveryAttemptLimitExceeded {
                message_id: message_id.clone(),
                recipient_id: recipient_id.to_string(),
            }
        })?;

        self.store.append(StoreEvent::DeliveryAttempted {
            message_id: message_id.clone(),
            recipient_id: recipient_id.to_string(),
            attempt,
        })?;
        let Some(message) = self.messages.get_mut(message_id) else {
            return Err(MessagingError::InconsistentState {
                kind: "message disappeared after delivery append",
            });
        };
        let Some(delivery) = message.recipients.get_mut(recipient_id) else {
            return Err(MessagingError::InconsistentState {
                kind: "recipient disappeared after delivery append",
            });
        };
        *delivery = preview;
        Ok(message.clone())
    }

    fn replay(&mut self) -> Result<(), MessagingError> {
        let events = self.store.events().to_vec();
        for (index, event) in events.into_iter().enumerate() {
            match event {
                StoreEvent::Created {
                    broker_instance_id,
                    authority_binding,
                    limits,
                } => {
                    if index != 0
                        || broker_instance_id != self.store.header().broker_instance_id
                        || authority_binding != self.authority_binding
                        || limits != self.limits
                    {
                        return Err(MessagingError::InconsistentState {
                            kind: "store creation event does not match its header",
                        });
                    }
                }
                StoreEvent::AuthorityExtended {
                    added_identities, ..
                } => {
                    if index == 0 || added_identities.is_empty() {
                        return Err(MessagingError::InconsistentState {
                            kind: "authority extension is empty or precedes store creation",
                        });
                    }
                    for (agent_id, role) in added_identities {
                        if self.authority_binding.contains_key(&agent_id) {
                            return Err(MessagingError::InconsistentState {
                                kind: "authority extension duplicates an existing principal",
                            });
                        }
                        if !self.credentials.contains_principal(&agent_id) {
                            return Err(MessagingError::InconsistentState {
                                kind: "authority extension principal lacks a runtime credential",
                            });
                        }
                        self.authority_binding.insert(agent_id, role);
                    }
                }
                StoreEvent::ChannelCreated { channel } => {
                    if index == 0 || self.channels.contains_key(&channel.channel_id) {
                        return Err(MessagingError::InconsistentState {
                            kind: "channel creation is duplicated or precedes store creation",
                        });
                    }
                    if self.channels.len() >= self.limits.max_channels {
                        return Err(MessagingError::InconsistentState {
                            kind: "persisted channel count exceeds its configured bound",
                        });
                    }
                    self.validate_replayed_channel(&channel)?;
                    self.channels.insert(channel.channel_id.clone(), channel);
                }
                StoreEvent::MessageSent { envelope } => {
                    if index == 0 || envelope.sequence != self.next_sequence {
                        return Err(MessagingError::InconsistentState {
                            kind: "message sequence is missing, duplicated, or out of order",
                        });
                    }
                    if self.messages.len() >= self.limits.max_messages {
                        return Err(MessagingError::InconsistentState {
                            kind: "persisted message count exceeds its configured bound",
                        });
                    }
                    let expected_id =
                        message_id(self.broker_instance_id(), envelope.sequence, &self.limits)?;
                    if envelope.id != expected_id || self.messages.contains_key(&envelope.id) {
                        return Err(MessagingError::InconsistentState {
                            kind: "message id is duplicated or inconsistent with its sequence",
                        });
                    }
                    self.validate_replayed_message(&envelope)?;
                    self.next_sequence = self
                        .next_sequence
                        .checked_add(1)
                        .ok_or(MessagingError::MessageSequenceExhausted)?;
                    self.message_order.push(envelope.id.clone());
                    self.messages.insert(envelope.id.clone(), envelope);
                }
                StoreEvent::DeliveryAttempted {
                    message_id,
                    recipient_id,
                    attempt,
                } => {
                    let Some(message) = self.messages.get_mut(&message_id) else {
                        return Err(MessagingError::InconsistentState {
                            kind: "delivery attempt references an unknown message",
                        });
                    };
                    let Some(delivery) = message.recipients.get_mut(&recipient_id) else {
                        return Err(MessagingError::InconsistentState {
                            kind: "delivery attempt references a non-recipient",
                        });
                    };
                    let mut preview = delivery.clone();
                    let expected_attempt =
                        preview.record_delivery_attempt(&self.limits).map_err(|_| {
                            MessagingError::InconsistentState {
                                kind: "persisted delivery attempt exceeds its configured bound",
                            }
                        })?;
                    if expected_attempt != attempt {
                        return Err(MessagingError::InconsistentState {
                            kind: "delivery attempts are duplicated, out of order, or after acknowledgement",
                        });
                    }
                    *delivery = preview;
                }
                StoreEvent::Acknowledged {
                    message_id,
                    recipient_id,
                } => {
                    let Some(message) = self.messages.get_mut(&message_id) else {
                        return Err(MessagingError::InconsistentState {
                            kind: "acknowledgement references an unknown message",
                        });
                    };
                    let Some(delivery) = message.recipients.get_mut(&recipient_id) else {
                        return Err(MessagingError::InconsistentState {
                            kind: "acknowledgement references a non-recipient",
                        });
                    };
                    let first =
                        delivery
                            .acknowledge()
                            .map_err(|_| MessagingError::InconsistentState {
                                kind: "acknowledgement precedes delivery",
                            })?;
                    if !first {
                        return Err(MessagingError::InconsistentState {
                            kind: "acknowledgement is duplicated",
                        });
                    }
                }
            }
        }
        if self.store.events().is_empty() {
            return Err(MessagingError::InconsistentState {
                kind: "store has no creation event",
            });
        }
        Ok(())
    }

    fn validate_replayed_channel(&self, channel: &GovernedChannel) -> Result<(), MessagingError> {
        channel
            .validate(&self.limits)
            .map_err(|_| MessagingError::InconsistentState {
                kind: "persisted channel policy violates messaging bounds",
            })?;
        if channel.channel_id.starts_with(PEER_ADVISORY_CHANNEL_PREFIX) {
            if resolve_peer_advisory_channel_id(&channel.channel_id).is_err() {
                return Err(MessagingError::InconsistentState {
                    kind: "persisted peer-advisory channel id is malformed",
                });
            }
            match &channel.peer_advisory_limits {
                Some(peer_limits) => {
                    peer_limits
                        .validate()
                        .map_err(|_| MessagingError::InconsistentState {
                            kind: "persisted peer-advisory channel limits are invalid",
                        })?;
                }
                None => {
                    return Err(MessagingError::InconsistentState {
                        kind: "persisted peer-advisory channel is missing authenticated limits",
                    });
                }
            }
        } else if channel.peer_advisory_limits.is_some() {
            return Err(MessagingError::InconsistentState {
                kind: "non-peer-advisory channel must not persist peer-advisory limits",
            });
        }
        if channel.members.is_empty()
            || channel.publishers.is_empty()
            || !channel.publishers.is_subset(&channel.members)
            || channel
                .members
                .iter()
                .chain(channel.publishers.iter())
                .any(|principal| !self.authority_binding.contains_key(principal))
        {
            return Err(MessagingError::InconsistentState {
                kind: "persisted channel policy contains an unknown or unauthorized principal",
            });
        }
        if channel
            .members
            .iter()
            .chain(channel.publishers.iter())
            .any(|principal| !self.credentials.contains_principal(principal))
        {
            return Err(MessagingError::InconsistentState {
                kind: "persisted channel policy contains a known but non-addressable principal",
            });
        }
        Ok(())
    }

    fn validate_replayed_message(&self, envelope: &MessageEnvelope) -> Result<(), MessagingError> {
        envelope
            .validate(&self.limits)
            .map_err(|_| MessagingError::InconsistentState {
                kind: "persisted envelope violates messaging bounds",
            })?;
        if envelope.guarantee != DeliveryGuarantee::AtLeastOnce
            || envelope
                .recipients
                .values()
                .any(|delivery| delivery.delivery_attempts != 0 || delivery.acknowledged)
        {
            return Err(MessagingError::InconsistentState {
                kind: "new message contains an unsupported guarantee or pre-mutated delivery state",
            });
        }
        let Some(expected_role) = self.authority_binding.get(&envelope.sender_id).copied() else {
            return Err(MessagingError::InconsistentState {
                kind: "message sender is absent from the authority binding",
            });
        };
        if expected_role != envelope.sender_role {
            return Err(MessagingError::InconsistentState {
                kind: "message sender role differs from the authority binding",
            });
        }
        if envelope
            .recipients
            .keys()
            .any(|recipient| !self.credentials.contains_principal(recipient))
        {
            return Err(MessagingError::InconsistentState {
                kind: "persisted message recipient is no longer credential-addressable",
            });
        }
        match &envelope.address {
            MessageAddress::Direct { recipient_id } => {
                if !self.authority_binding.contains_key(recipient_id)
                    || envelope.recipients.len() != 1
                    || !envelope.recipients.contains_key(recipient_id)
                {
                    return Err(MessagingError::InconsistentState {
                        kind: "direct message recipients do not match its address",
                    });
                }
            }
            MessageAddress::Channel { channel_id } => {
                let Some(channel) = self.channels.get(channel_id) else {
                    return Err(MessagingError::InconsistentState {
                        kind: "channel message references an unknown channel",
                    });
                };
                if !channel.publishers.contains(&envelope.sender_id)
                    || !channel.members.contains(&envelope.sender_id)
                    || envelope.recipients.keys().ne(channel.members.iter())
                {
                    return Err(MessagingError::InconsistentState {
                        kind: "channel message violates persisted publisher or membership policy",
                    });
                }
            }
        }
        Ok(())
    }
}

fn validate_registry_binding(
    credentials: &CredentialRegistry,
    authority_binding: &BTreeMap<String, RoleCategory>,
) -> Result<(), MessagingError> {
    if credentials.is_empty() {
        return Err(MessagingError::EmptyCredentialRegistry);
    }
    for agent_id in credentials.principals() {
        if !authority_binding.contains_key(agent_id) {
            return Err(MessagingError::UnknownAuthorityPrincipal {
                agent_id: agent_id.to_string(),
            });
        }
    }
    Ok(())
}

fn validate_registry_limits(
    credentials: &CredentialRegistry,
    limits: &MessagingLimits,
) -> Result<(), MessagingError> {
    if credentials.len() > limits.max_credentials {
        return Err(MessagingError::CredentialCapacityExceeded {
            limit: limits.max_credentials,
        });
    }
    for principal in credentials.principals() {
        validate_identifier(
            "credential agent id",
            principal,
            limits.max_identifier_bytes,
        )?;
    }
    Ok(())
}

fn collect_unique_policy<I, S, F, G>(
    channel_id: &str,
    values: I,
    limit: usize,
    max_identifier_bytes: usize,
    duplicate: F,
    too_many: G,
) -> Result<BTreeSet<String>, MessagingError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: Fn(String, String) -> MessagingError,
    G: Fn(String, usize) -> MessagingError,
{
    let mut collected = BTreeSet::new();
    for value in values {
        if collected.len() >= limit {
            return Err(too_many(channel_id.to_string(), limit));
        }
        let value = value.into();
        validate_identifier("channel principal id", &value, max_identifier_bytes)?;
        if !collected.insert(value.clone()) {
            return Err(duplicate(channel_id.to_string(), value));
        }
    }
    Ok(collected)
}

fn validate_identifier(
    field: &'static str,
    value: &str,
    max_bytes: usize,
) -> Result<(), MessagingError> {
    if value.is_empty()
        || value != value.trim()
        || value.len() > max_bytes
        || !value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | ':')
        })
    {
        return Err(MessagingError::InvalidIdentifier { field });
    }
    Ok(())
}

fn validate_peer_advisory_wave_id(wave_id: &str) -> Result<(), MessagingError> {
    let max_wave_len = MAX_IDENTIFIER_BYTES.saturating_sub(PEER_ADVISORY_CHANNEL_PREFIX.len());
    if wave_id.is_empty()
        || wave_id != wave_id.trim()
        || wave_id.len() > max_wave_len
        || wave_id == "."
        || wave_id == ".."
        || !wave_id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(MessagingError::InvalidPeerAdvisoryChannel {
            channel: redact_host_paths_in_text(
                &format!("{PEER_ADVISORY_CHANNEL_LOGICAL_PREFIX}{wave_id}"),
                &[],
            ),
        });
    }
    Ok(())
}

fn validate_repo_relative_path(path: &str, max_bytes: usize) -> Result<(), MessagingError> {
    if path.is_empty() || path != path.trim() {
        return Err(MessagingError::InvalidPeerAdvisoryPath {
            reason: "empty or untrimmed path",
        });
    }
    if path.len() > max_bytes {
        return Err(MessagingError::InvalidPeerAdvisoryPath {
            reason: "path exceeds maximum byte length",
        });
    }
    if path.contains('\\')
        || path.starts_with('/')
        || path.starts_with('~')
        || path.contains("//")
        || path.chars().any(char::is_control)
        || has_windows_drive_prefix(path)
    {
        return Err(MessagingError::InvalidPeerAdvisoryPath {
            reason: "disallowed root, separator, or control character",
        });
    }
    let mut normal_segments = 0_usize;
    for component in Path::new(path).components() {
        match component {
            Component::Normal(segment) if !segment.is_empty() => {
                normal_segments = normal_segments.saturating_add(1);
            }
            _ => {
                return Err(MessagingError::InvalidPeerAdvisoryPath {
                    reason: "non-normal path component",
                });
            }
        }
    }
    if normal_segments == 0 {
        return Err(MessagingError::InvalidPeerAdvisoryPath {
            reason: "missing path segments",
        });
    }
    Ok(())
}

fn validate_peer_advisory_text(
    field: &'static str,
    value: &str,
    max_bytes: usize,
    allow_multiline: bool,
    forbidden_host_prefixes: &[&str],
) -> Result<(), MessagingError> {
    if value.trim().is_empty() {
        return Err(MessagingError::InvalidPeerAdvisoryPayload {
            reason: "peer advisory text field must not be empty",
        });
    }
    if value.len() > max_bytes {
        return Err(MessagingError::PeerAdvisoryPayloadTooLarge {
            actual: value.len(),
            max: max_bytes,
        });
    }
    let has_disallowed_control = value.chars().any(|character| {
        if allow_multiline {
            character.is_control() && !matches!(character, '\n' | '\t')
        } else {
            character.is_control()
        }
    });
    if has_disallowed_control {
        return Err(MessagingError::InvalidPeerAdvisoryPayload {
            reason: "peer advisory text field contains disallowed control characters",
        });
    }
    if contains_host_path(value, forbidden_host_prefixes) {
        return Err(MessagingError::PeerAdvisoryHostPathRejected { field });
    }
    Ok(())
}

fn has_windows_drive_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn contains_host_path(text: &str, extra_prefixes: &[&str]) -> bool {
    for prefix in extra_prefixes {
        if !prefix.is_empty() && text.contains(prefix) {
            return true;
        }
    }
    let mut cursor = 0_usize;
    while cursor < text.len() {
        if host_path_span_at(text, cursor).is_some() {
            return true;
        }
        if let Some(character) = text[cursor..].chars().next() {
            cursor = cursor.saturating_add(character.len_utf8());
        } else {
            break;
        }
    }
    false
}

fn is_general_host_path_boundary_char(previous: char) -> bool {
    !(previous.is_ascii_alphanumeric() || matches!(previous, '_' | '-' | '.' | '/'))
}

fn is_host_path_boundary(text: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let Some(previous) = text[..start].chars().next_back() else {
        return true;
    };
    is_general_host_path_boundary_char(previous)
}

fn is_attached_flag_host_path_boundary(text: &str, start: usize) -> bool {
    let prefix = &text[..start];
    let trimmed = prefix.trim_end_matches(|character: char| character.is_ascii_alphanumeric());
    if trimmed.len() == prefix.len() || !trimmed.ends_with('-') {
        return false;
    }
    let flag_start = trimmed.trim_end_matches('-').len();
    let dash_count = trimmed.len().saturating_sub(flag_start);
    if !(1..=2).contains(&dash_count) {
        return false;
    }
    flag_start == 0
        || text[..flag_start]
            .chars()
            .next_back()
            .is_none_or(is_general_host_path_boundary_char)
}

fn starts_with_unix_host_root_ci(candidate: &str, with_leading_slash: bool) -> bool {
    const UNIX_HOST_ROOT_NAMES: &[&str] = &[
        "users",
        "home",
        "root",
        "tmp",
        "var",
        "run",
        "private",
        "etc",
        "opt",
        "volumes",
        "mnt",
        "srv",
        "proc",
        "sys",
        "dev",
        "library",
        "applications",
        "usr",
        "nix",
    ];
    let after_slash = if with_leading_slash {
        let Some(rest) = candidate.strip_prefix('/') else {
            return false;
        };
        rest
    } else {
        candidate
    };
    UNIX_HOST_ROOT_NAMES.iter().any(|root| {
        after_slash
            .get(..root.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(root))
            && after_slash
                .as_bytes()
                .get(root.len())
                .is_some_and(|&sep| sep == b'/' || (!with_leading_slash && sep == b'\\'))
    })
}

fn matches_traversal_prefixed_host_root(rest: &str) -> bool {
    let mut tail = rest;
    let mut saw_parent_dir = false;
    loop {
        if let Some(next) = tail
            .strip_prefix("../")
            .or_else(|| tail.strip_prefix("..\\"))
        {
            saw_parent_dir = true;
            tail = next;
        } else if saw_parent_dir {
            if let Some(next) = tail.strip_prefix("./").or_else(|| tail.strip_prefix(".\\")) {
                tail = next;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    if !saw_parent_dir {
        return false;
    }
    let tail = tail.trim_start_matches(['/', '\\']);
    starts_with_unix_host_root_ci(tail, false)
}

fn host_path_span_at(text: &str, start: usize) -> Option<usize> {
    let at_general_boundary = is_host_path_boundary(text, start);
    let at_flag_boundary = !at_general_boundary && is_attached_flag_host_path_boundary(text, start);
    if !at_general_boundary && !at_flag_boundary {
        return None;
    }
    let rest = &text[start..];
    let lower_prefix_matches = rest
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file://"));
    let leading_slashes = rest.bytes().take_while(|&byte| byte == b'/').count();
    let normalized_unix_rest = if leading_slashes > 1 {
        &rest[leading_slashes - 1..]
    } else {
        rest
    };
    let traversal_after_slash = normalized_unix_rest
        .strip_prefix('/')
        .is_some_and(matches_traversal_prefixed_host_root);
    let matched = lower_prefix_matches
        || starts_with_unix_host_root_ci(normalized_unix_rest, true)
        || matches_traversal_prefixed_host_root(rest)
        || traversal_after_slash
        || rest.starts_with("~/")
        || has_windows_drive_prefix(rest)
        || (rest.starts_with("\\\\") && rest.len() > 2 && rest[2..].contains('\\'));
    if !matched {
        return None;
    }
    let span_len = rest
        .find(|character: char| {
            character.is_whitespace()
                || matches!(
                    character,
                    '"' | '\'' | '`' | ')' | ']' | '}' | ',' | ';' | '>' | '|'
                )
        })
        .unwrap_or(rest.len());
    Some(start.saturating_add(span_len))
}

fn validate_secret(secret: &str) -> Result<(), MessagingError> {
    if secret.is_empty() || secret.len() > MAX_CREDENTIAL_SECRET_BYTES {
        return Err(MessagingError::InvalidCredentialSecret);
    }
    Ok(())
}

/// Temporary derived material is zeroed on every return path. Raw credential
/// secrets are hashed directly from the bounded registry string and are never
/// copied into an aggregate buffer.
struct SensitiveBytes(Vec<u8>);

impl SensitiveBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn empty() -> Self {
        Self(Vec::new())
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

impl Drop for SensitiveBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn derive_store_integrity_key(
    credentials: &CredentialRegistry,
) -> Result<StoreIntegrityKey, MessagingError> {
    let mut aggregate = SensitiveBytes::new(sha256_hex(STORE_KEY_AGGREGATE_DOMAIN).into_bytes());
    for (agent_id, secret) in &credentials.credentials {
        let secret_digest = SensitiveBytes::new(sha256_hex(secret.as_bytes()).into_bytes());
        let mut credential_frame = SensitiveBytes::empty();
        append_key_part(&mut credential_frame, STORE_KEY_CREDENTIAL_DOMAIN)?;
        append_key_part(&mut credential_frame, agent_id.as_bytes())?;
        append_key_part(&mut credential_frame, secret_digest.as_slice())?;
        let credential_digest =
            SensitiveBytes::new(sha256_hex(credential_frame.as_slice()).into_bytes());

        let mut aggregate_frame = SensitiveBytes::empty();
        append_key_part(&mut aggregate_frame, STORE_KEY_AGGREGATE_DOMAIN)?;
        append_key_part(&mut aggregate_frame, aggregate.as_slice())?;
        append_key_part(&mut aggregate_frame, agent_id.as_bytes())?;
        append_key_part(&mut aggregate_frame, credential_digest.as_slice())?;
        aggregate = SensitiveBytes::new(sha256_hex(aggregate_frame.as_slice()).into_bytes());
    }

    let key = decode_sha256_hex(aggregate.as_slice())?;
    Ok(StoreIntegrityKey::new(key))
}

/// Fully replayed events; integrity keys and presented credentials are excluded.
#[derive(serde::Serialize)]
pub(crate) struct MigratedMessagingEvents {
    events: Vec<StoreEvent>,
    #[serde(skip)]
    _source_lock: MessagingStore,
}

pub(crate) fn migration_export<F>(
    path: &Path,
    logical_path: &Path,
    initial_credentials: CredentialRegistry,
    hierarchy: &HierarchyLedgerSnapshot,
    limits: MessagingLimits,
    mut derive_dynamic_secret: F,
) -> Result<MigratedMessagingEvents, MessagingError>
where
    F: FnMut(u32, &str) -> Result<String, MessagingError>,
{
    limits.validate()?;
    validate_registry_binding(&initial_credentials, &hierarchy.effective_categories)?;
    validate_registry_limits(&initial_credentials, &limits)?;
    let path = absolute_normalized_store_path(path)?;
    // Retirement renames the physical source without changing its authenticated
    // broker identity. Only offline migration supplies the original path.
    let logical_path = absolute_normalized_store_path(logical_path)?;
    let expected_binding = broker_instance_binding(&logical_path, &hierarchy.effective_categories)?;
    let store = MessagingStore::open_migration_source(
        &path,
        &expected_binding,
        &hierarchy.effective_categories,
        &limits,
        derive_store_integrity_key(&initial_credentials)?,
    )?;
    let mut runtime_credentials = initial_credentials;
    for (revision, added_identities) in store.authority_extensions() {
        for agent_id in added_identities.keys() {
            let secret = derive_dynamic_secret(revision, agent_id)?;
            runtime_credentials.register(agent_id.clone(), secret)?;
        }
    }
    validate_registry_limits(&runtime_credentials, &limits)?;
    let broker = MessagingBroker::from_store(store, runtime_credentials, hierarchy, limits)?;
    Ok(MigratedMessagingEvents {
        events: broker.store.events().to_vec(),
        _source_lock: broker.store,
    })
}

pub(crate) fn migration_import<F>(
    path: &Path,
    initial_credentials: CredentialRegistry,
    hierarchy: &HierarchyLedgerSnapshot,
    limits: MessagingLimits,
    history: &MigratedMessagingEvents,
    mut derive_dynamic_secret: F,
) -> anyhow::Result<()>
where
    F: FnMut(u32, &str) -> anyhow::Result<String>,
{
    validate_registry_binding(&initial_credentials, &hierarchy.effective_categories)?;
    validate_registry_limits(&initial_credentials, &limits)?;
    let path = absolute_normalized_store_path(path)?;
    let old_id = match history.events.first() {
        Some(StoreEvent::Created {
            broker_instance_id,
            authority_binding,
            limits: source_limits,
        }) if authority_binding == &hierarchy.effective_categories && source_limits == &limits => {
            broker_instance_id
        }
        _ => anyhow::bail!("messaging migration has no matching authenticated creation record"),
    };
    let generation = old_id
        .rsplit_once('-')
        .map(|(_, generation)| generation)
        .ok_or_else(|| anyhow::anyhow!("messaging migration broker generation is missing"))?;
    let new_id = format!(
        "{}-{generation}",
        broker_instance_binding(&path, &hierarchy.effective_categories)?
    );
    let mut events = history.events.clone();
    let mut extended_hierarchy = hierarchy.clone();
    let mut runtime_credentials = initial_credentials.clone();
    for event in &mut events {
        match event {
            StoreEvent::Created {
                broker_instance_id, ..
            } => *broker_instance_id = new_id.clone(),
            StoreEvent::AuthorityExtended {
                revision,
                added_identities,
            } => {
                for (agent_id, role) in added_identities.iter() {
                    let secret = derive_dynamic_secret(*revision, agent_id)?;
                    runtime_credentials.register(agent_id.clone(), secret)?;
                    extended_hierarchy
                        .effective_categories
                        .insert(agent_id.clone(), *role);
                }
            }
            StoreEvent::MessageSent { envelope } => {
                envelope.id = message_id(&new_id, envelope.sequence, &limits)?;
            }
            StoreEvent::DeliveryAttempted { message_id, .. }
            | StoreEvent::Acknowledged { message_id, .. } => {
                let suffix = message_id
                    .as_str()
                    .strip_prefix(old_id)
                    .filter(|suffix| suffix.starts_with('-'))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "messaging migration reference has a foreign broker identity"
                        )
                    })?;
                *message_id = MessageId::new_with_limits(format!("{new_id}{suffix}"), &limits)?;
            }
            StoreEvent::ChannelCreated { .. } => {}
        }
    }
    MessagingStore::migration_import(
        &path,
        &events,
        derive_store_integrity_key(&initial_credentials)?,
    )?;
    if extended_hierarchy.effective_categories == hierarchy.effective_categories {
        MessagingBroker::open(&path, initial_credentials, hierarchy, limits)?;
    } else {
        MessagingBroker::open_with_dynamic_extensions(
            &path,
            initial_credentials,
            runtime_credentials,
            hierarchy,
            &extended_hierarchy,
            limits,
        )?;
    }
    Ok(())
}

fn append_key_part(frame: &mut SensitiveBytes, bytes: &[u8]) -> Result<(), MessagingError> {
    let length = u64::try_from(bytes.len()).map_err(|_| MessagingError::IntegrityKeyDerivation)?;
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(bytes);
    Ok(())
}

fn decode_sha256_hex(hex: &[u8]) -> Result<[u8; 32], MessagingError> {
    if hex.len() != 64 {
        return Err(MessagingError::IntegrityKeyDerivation);
    }
    let mut output = [0_u8; 32];
    for (index, pair) in hex.chunks_exact(2).enumerate() {
        let high = decode_hex_nibble(pair[0]).ok_or(MessagingError::IntegrityKeyDerivation)?;
        let low = decode_hex_nibble(pair[1]).ok_or(MessagingError::IntegrityKeyDerivation)?;
        output[index] = (high << 4) | low;
    }
    Ok(output)
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn secrets_equal(left: &[u8], right: &[u8]) -> bool {
    let max_len = left.len().max(right.len());
    let mut difference = left.len() ^ right.len();
    for index in 0..max_len {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(left_byte ^ right_byte);
    }
    difference == 0
}

fn contains_bytes_constant_time(value: &[u8], secret: &[u8]) -> bool {
    if secret.is_empty() || secret.len() > value.len() {
        return false;
    }
    let mut found = false;
    for start in 0..=value.len() - secret.len() {
        let mut difference = 0_u8;
        for (offset, secret_byte) in secret.iter().enumerate() {
            difference |= value[start + offset] ^ *secret_byte;
        }
        found |= difference == 0;
    }
    found
}

fn credential_substring_scan_work(value_len: usize, secret_len: usize) -> Option<usize> {
    let comparisons = if secret_len == 0 || secret_len > value_len {
        0
    } else {
        value_len
            .checked_sub(secret_len)?
            .checked_add(1)?
            .checked_mul(secret_len)?
    };
    // Charge one unit even when there are no candidate windows so a payload
    // with many strings and many longer credentials is still bounded.
    comparisons.checked_add(1)
}

fn charge_credential_inspection(
    work_used: &mut usize,
    additional_work: usize,
    max_work: usize,
) -> Result<(), MessagingError> {
    let next = work_used
        .checked_add(additional_work)
        .ok_or(MessagingError::PayloadCredentialInspectionLimitExceeded { max_work })?;
    if next > max_work {
        return Err(MessagingError::PayloadCredentialInspectionLimitExceeded { max_work });
    }
    *work_used = next;
    Ok(())
}

fn broker_instance_binding(
    normalized_path: &Path,
    authority: &BTreeMap<String, RoleCategory>,
) -> Result<String, MessagingError> {
    let mut material = Vec::new();
    material.extend_from_slice(BROKER_BINDING_DOMAIN);
    append_broker_binding_part(
        &mut material,
        normalized_path.as_os_str().as_encoded_bytes(),
    )?;
    let authority_count =
        u64::try_from(authority.len()).map_err(|_| MessagingError::BrokerBindingDerivation)?;
    append_broker_binding_part(&mut material, &authority_count.to_be_bytes())?;
    for (agent_id, role) in authority {
        append_broker_binding_part(&mut material, agent_id.as_bytes())?;
        append_broker_binding_part(&mut material, role.as_str().as_bytes())?;
    }
    Ok(format!("{BROKER_ID_PREFIX}-{}", sha256_hex(&material)))
}

fn append_broker_binding_part(material: &mut Vec<u8>, bytes: &[u8]) -> Result<(), MessagingError> {
    let length = u64::try_from(bytes.len()).map_err(|_| MessagingError::BrokerBindingDerivation)?;
    material.extend_from_slice(&length.to_be_bytes());
    material.extend_from_slice(bytes);
    Ok(())
}

fn message_id(
    broker_instance_id: &str,
    sequence: u64,
    limits: &MessagingLimits,
) -> Result<MessageId, MessagingError> {
    if sequence == 0 {
        return Err(MessagingError::MessageSequenceExhausted);
    }
    MessageId::new_with_limits(format!("{broker_instance_id}-{sequence:020}"), limits)
        .map_err(MessagingError::from)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    fn hierarchy() -> HierarchyLedgerSnapshot {
        let mut snapshot = HierarchyLedgerSnapshot::default();
        snapshot.effective_categories.insert(
            "coordinator".to_string(),
            RoleCategory::DelegatingCoordinator,
        );
        snapshot.effective_categories.insert(
            "worker-a".to_string(),
            RoleCategory::NonDelegatingTerminalWorker,
        );
        snapshot.effective_categories.insert(
            "worker-b".to_string(),
            RoleCategory::NonDelegatingTerminalWorker,
        );
        snapshot
            .effective_categories
            .insert("outsider".to_string(), RoleCategory::ReadOnlyResearcher);
        snapshot
    }

    fn credentials() -> (
        CredentialRegistry,
        PresentedCredential,
        PresentedCredential,
        PresentedCredential,
        PresentedCredential,
    ) {
        let mut registry = CredentialRegistry::new(8).expect("registry");
        let coordinator = registry
            .register("coordinator", "coordinator-secret")
            .expect("coordinator");
        let worker_a = registry
            .register("worker-a", "worker-a-secret")
            .expect("worker a");
        let worker_b = registry
            .register("worker-b", "worker-b-secret")
            .expect("worker b");
        let outsider = registry
            .register("outsider", "outsider-secret")
            .expect("outsider");
        (registry, coordinator, worker_a, worker_b, outsider)
    }

    fn tail_anchor_for_test(path: &Path) -> std::path::PathBuf {
        let mut anchor = path.as_os_str().to_os_string();
        anchor.push(".tail-anchor");
        anchor.into()
    }

    #[test]
    fn open_rejects_authenticated_store_transplanted_from_another_path() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let source = temporary.path().join("source.jsonl");
        let target = temporary.path().join("target.jsonl");
        let snapshot = hierarchy();
        let limits = MessagingLimits::default();
        let (registry, _, _, _, _) = credentials();
        let broker = MessagingBroker::create(&source, registry, &snapshot, limits.clone())
            .expect("create source broker");
        drop(broker);

        std::fs::copy(&source, &target).expect("transplant authenticated journal");
        std::fs::copy(tail_anchor_for_test(&source), tail_anchor_for_test(&target))
            .expect("transplant authenticated tail anchor");

        let (registry, _, _, _, _) = credentials();
        assert!(matches!(
            MessagingBroker::open(&target, registry, &snapshot, limits),
            Err(MessagingError::Store(StoreError::BrokerBindingMismatch))
        ));
    }

    #[test]
    fn broker_binding_uses_one_absolute_lexically_normalized_store_path() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let canonical = temporary.path().join("messages.jsonl");
        let lexical_alias = temporary
            .path()
            .join("component-that-need-not-exist")
            .join("..")
            .join("messages.jsonl");
        let normalized_canonical =
            absolute_normalized_store_path(&canonical).expect("normalize canonical path");
        let normalized_alias =
            absolute_normalized_store_path(&lexical_alias).expect("normalize lexical alias");
        assert_eq!(normalized_alias, normalized_canonical);

        let snapshot = hierarchy();
        assert_eq!(
            broker_instance_binding(&normalized_alias, &snapshot.effective_categories)
                .expect("alias binding"),
            broker_instance_binding(&normalized_canonical, &snapshot.effective_categories)
                .expect("canonical binding")
        );

        let limits = MessagingLimits::default();
        let (registry, _, _, _, _) = credentials();
        let broker = MessagingBroker::create(&lexical_alias, registry, &snapshot, limits.clone())
            .expect("create through lexical alias");
        drop(broker);
        let (registry, _, _, _, _) = credentials();
        MessagingBroker::open(&canonical, registry, &snapshot, limits)
            .expect("open through canonical path");
    }

    #[test]
    fn broker_binding_separates_absolute_locations_with_identical_leaf_text() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let first =
            absolute_normalized_store_path(&temporary.path().join("first").join("messages.jsonl"))
                .expect("normalize first location");
        let second =
            absolute_normalized_store_path(&temporary.path().join("second").join("messages.jsonl"))
                .expect("normalize second location");
        let snapshot = hierarchy();

        assert_ne!(
            broker_instance_binding(&first, &snapshot.effective_categories).expect("first binding"),
            broker_instance_binding(&second, &snapshot.effective_categories)
                .expect("second binding")
        );
    }

    #[test]
    fn same_path_recreation_changes_ids_and_refuses_stale_acknowledgement() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let limits = MessagingLimits::default();
        let (registry, coordinator, _, _, _) = credentials();
        let mut first = MessagingBroker::create(&path, registry, &snapshot, limits.clone())
            .expect("create first broker");
        let first_instance = first.broker_instance_id().to_string();
        let first_message = first
            .send_direct(&coordinator, "worker-a", "first generation")
            .expect("send first-generation message");
        drop(first);

        std::fs::remove_file(&path).expect("remove first journal");
        std::fs::remove_file(tail_anchor_for_test(&path)).expect("remove first tail anchor");

        let (registry, coordinator, worker_a, _, _) = credentials();
        let mut second = MessagingBroker::create(&path, registry, &snapshot, limits)
            .expect("recreate broker at same path");
        let second_message = second
            .send_direct(&coordinator, "worker-a", "second generation")
            .expect("send second-generation message");
        second
            .receive_message(&worker_a, &second_message.id)
            .expect("deliver second-generation message")
            .expect("message is pending");

        assert_ne!(second.broker_instance_id(), first_instance);
        assert_ne!(second_message.id, first_message.id);
        assert!(matches!(
            second.acknowledge(&worker_a, &first_message.id),
            Err(MessagingError::UnknownMessage { message_id }) if message_id == first_message.id
        ));
        assert!(second
            .receive_message(&worker_a, &second_message.id)
            .expect("stale acknowledgement did not alter the new message")
            .is_some());
    }

    #[test]
    fn credential_debug_is_redacted_and_authentication_errors_are_distinct() {
        let mut registry = CredentialRegistry::new(2).expect("registry");
        let credential = registry
            .register("worker-a", "a-secret-that-must-not-leak")
            .expect("credential");
        assert!(!format!("{credential:?}").contains("a-secret-that-must-not-leak"));
        assert!(!format!("{registry:?}").contains("a-secret-that-must-not-leak"));

        let unknown = PresentedCredential::new("unknown", "secret").expect("unknown");
        assert!(matches!(
            registry.authenticate(&unknown),
            Err(MessagingError::UnknownCredential { .. })
        ));
        let bad = PresentedCredential::new("worker-a", "bad").expect("bad");
        assert!(matches!(
            registry.authenticate(&bad),
            Err(MessagingError::BadCredential { .. })
        ));

        let reuse = registry
            .register("worker-b", "a-secret-that-must-not-leak")
            .expect_err("one secret cannot alias two principals");
        assert!(matches!(
            &reuse,
            MessagingError::CredentialSecretReuse { .. }
        ));
        assert!(!reuse.to_string().contains("a-secret-that-must-not-leak"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn store_integrity_key_is_order_stable_secret_bound_and_not_persisted() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let limits = MessagingLimits::default();

        let mut reverse_registry = CredentialRegistry::new(8).expect("registry");
        reverse_registry
            .register("outsider", "outsider-secret")
            .expect("outsider");
        reverse_registry
            .register("worker-b", "worker-b-secret")
            .expect("worker b");
        reverse_registry
            .register("worker-a", "worker-a-secret")
            .expect("worker a");
        let reverse_coordinator = reverse_registry
            .register("coordinator", "coordinator-secret")
            .expect("coordinator");
        let mut broker =
            MessagingBroker::create(&path, reverse_registry, &snapshot, limits.clone())
                .expect("create broker");
        broker
            .send_direct(
                &reverse_coordinator,
                "worker-a",
                "credential-free durable payload",
            )
            .expect("send durable envelope");
        drop(broker);

        let durable_bytes = std::fs::read(&path).expect("read journal");
        for secret in [
            b"coordinator-secret".as_slice(),
            b"worker-a-secret".as_slice(),
            b"worker-b-secret".as_slice(),
            b"outsider-secret".as_slice(),
        ] {
            assert!(!durable_bytes
                .windows(secret.len())
                .any(|window| window == secret));
        }

        let (registry, _, _, _, _) = credentials();
        let reopened = MessagingBroker::open(&path, registry, &snapshot, limits.clone())
            .expect("BTree principal order makes derivation stable");
        drop(reopened);

        let mut wrong_registry = CredentialRegistry::new(8).expect("registry");
        wrong_registry
            .register("coordinator", "wrong-coordinator-secret")
            .expect("coordinator");
        wrong_registry
            .register("worker-a", "worker-a-secret")
            .expect("worker a");
        wrong_registry
            .register("worker-b", "worker-b-secret")
            .expect("worker b");
        wrong_registry
            .register("outsider", "outsider-secret")
            .expect("outsider");
        assert!(matches!(
            MessagingBroker::open(&path, wrong_registry, &snapshot, limits),
            Err(MessagingError::Store(_))
        ));
    }

    #[test]
    fn direct_delivery_is_at_least_once_and_ack_survives_reopen() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let limits = MessagingLimits::default();
        let (registry, coordinator, worker_a, _, _) = credentials();
        let mut broker = MessagingBroker::create(&path, registry, &snapshot, limits.clone())
            .expect("create broker");
        let sent = broker
            .send_direct(&coordinator, "worker-a", "do the bounded task")
            .expect("send");
        assert_eq!(sent.sender_role, RoleCategory::DelegatingCoordinator);

        let first = broker
            .receive_next(&worker_a)
            .expect("receive")
            .expect("message");
        let second = broker
            .receive_next(&worker_a)
            .expect("redelivery")
            .expect("message");
        assert_eq!(first.id, second.id);
        assert_eq!(second.recipients["worker-a"].delivery_attempts, 2);
        assert_eq!(
            broker.acknowledge(&worker_a, &sent.id).expect("ack"),
            AcknowledgementOutcome::Acknowledged
        );
        assert_eq!(
            broker.acknowledge(&worker_a, &sent.id).expect("repeat ack"),
            AcknowledgementOutcome::AlreadyAcknowledged
        );
        drop(broker);

        let (registry, _, worker_a, _, _) = credentials();
        let mut reopened =
            MessagingBroker::open(&path, registry, &snapshot, limits).expect("reopen broker");
        assert!(reopened
            .receive_next(&worker_a)
            .expect("receive after reopen")
            .is_none());
        assert_eq!(
            reopened
                .message_for_test(&sent.id)
                .expect("durable message")
                .recipients["worker-a"]
                .delivery_attempts,
            2
        );
    }

    #[test]
    fn governed_channel_fans_out_exactly_to_members() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let (registry, coordinator, worker_a, worker_b, outsider) = credentials();
        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, MessagingLimits::default())
                .expect("create broker");
        broker
            .create_channel(
                &coordinator,
                "team",
                ["coordinator", "worker-a", "worker-b"],
                ["coordinator"],
            )
            .expect("channel");
        let sent = broker
            .publish_channel(&coordinator, "team", "broadcast")
            .expect("publish");
        assert_eq!(
            sent.recipients.keys().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "coordinator".to_string(),
                "worker-a".to_string(),
                "worker-b".to_string()
            ])
        );
        let before_refusal = std::fs::metadata(&path).expect("journal metadata").len();
        assert!(matches!(
            broker.receive_message(&outsider, &sent.id),
            Err(MessagingError::NonMemberDelivery { .. })
        ));
        assert_eq!(
            std::fs::metadata(&path).expect("journal metadata").len(),
            before_refusal
        );
        assert!(broker
            .receive_next(&worker_a)
            .expect("worker receive")
            .is_some());
        assert!(matches!(
            broker.receive_next_from_channel(&outsider, "team"),
            Err(MessagingError::NonMemberDelivery { .. })
        ));
        assert!(matches!(
            broker.publish_channel(&outsider, "team", "not a member"),
            Err(MessagingError::NonMemberChannelOperation { .. })
        ));
        assert!(matches!(
            broker.publish_channel(&worker_b, "team", "not allowed"),
            Err(MessagingError::UnauthorizedBroadcastPublication { .. })
        ));
    }

    #[test]
    fn caller_cannot_claim_a_more_powerful_sender_role() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let snapshot = hierarchy();
        let (registry, _, worker_a, worker_b, _) = credentials();
        let mut broker = MessagingBroker::create(
            temporary.path().join("messages.jsonl"),
            registry,
            &snapshot,
            MessagingLimits::default(),
        )
        .expect("create broker");
        let sent = broker
            .send_direct(&worker_a, worker_b.agent_id(), "work")
            .expect("send");
        assert_eq!(sent.sender_role, RoleCategory::NonDelegatingTerminalWorker);
    }

    #[test]
    fn exact_direct_receive_refuses_non_recipient_without_append() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let (registry, coordinator, worker_a, _, outsider) = credentials();
        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, MessagingLimits::default())
                .expect("create broker");
        let sent = broker
            .send_direct(&coordinator, "worker-a", "direct")
            .expect("send");

        let before_refusal = std::fs::metadata(&path).expect("journal metadata").len();
        assert!(matches!(
            broker.receive_message(&outsider, &sent.id),
            Err(MessagingError::NonRecipientDelivery { .. })
        ));
        assert_eq!(
            std::fs::metadata(&path).expect("journal metadata").len(),
            before_refusal
        );

        let delivered = broker
            .receive_message(&worker_a, &sent.id)
            .expect("receive exact message")
            .expect("unacknowledged delivery");
        assert_eq!(delivered.recipients["worker-a"].delivery_attempts, 1);
        broker
            .acknowledge(&worker_a, &sent.id)
            .expect("acknowledge exact message");
        let before_acknowledged_receive = std::fs::metadata(&path).expect("journal metadata").len();
        assert!(broker
            .receive_message(&worker_a, &sent.id)
            .expect("acknowledged receive")
            .is_none());
        assert_eq!(
            std::fs::metadata(&path).expect("journal metadata").len(),
            before_acknowledged_receive
        );
    }

    #[test]
    fn channel_policy_iterators_stop_at_their_configured_bound() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let (registry, coordinator, _, _, _) = credentials();
        let limits = MessagingLimits {
            max_members_per_channel: 2,
            max_publishers_per_channel: 1,
            ..MessagingLimits::default()
        };
        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, limits).expect("create broker");
        let initial_bytes = std::fs::metadata(&path).expect("journal metadata").len();

        let member_pulls = Cell::new(0_usize);
        let members = std::iter::from_fn(|| {
            let index = member_pulls.get();
            member_pulls.set(index + 1);
            Some(match index {
                0 => "coordinator".to_string(),
                1 => "worker-a".to_string(),
                _ => format!("unbounded-member-{index}"),
            })
        });
        assert!(matches!(
            broker.create_channel(&coordinator, "too-many-members", members, ["coordinator"]),
            Err(MessagingError::TooManyChannelMembers { limit: 2, .. })
        ));
        assert_eq!(member_pulls.get(), 3);
        assert_eq!(
            std::fs::metadata(&path).expect("journal metadata").len(),
            initial_bytes
        );

        let publisher_pulls = Cell::new(0_usize);
        let publishers = std::iter::from_fn(|| {
            let index = publisher_pulls.get();
            publisher_pulls.set(index + 1);
            Some(if index == 0 {
                "coordinator".to_string()
            } else {
                "worker-a".to_string()
            })
        });
        assert!(matches!(
            broker.create_channel(
                &coordinator,
                "too-many-publishers",
                ["coordinator", "worker-a"],
                publishers
            ),
            Err(MessagingError::TooManyChannelPublishers { limit: 1, .. })
        ));
        assert_eq!(publisher_pulls.get(), 2);
        assert_eq!(
            std::fs::metadata(&path).expect("journal metadata").len(),
            initial_bytes
        );
    }

    #[test]
    fn replay_validation_requires_recipient_addressability() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let snapshot = hierarchy();
        let (registry, coordinator, _, _, _) = credentials();
        let mut broker = MessagingBroker::create(
            temporary.path().join("messages.jsonl"),
            registry,
            &snapshot,
            MessagingLimits::default(),
        )
        .expect("create broker");
        let channel = broker
            .create_channel(
                &coordinator,
                "team",
                ["coordinator", "worker-a"],
                ["coordinator"],
            )
            .expect("channel");
        let direct = broker
            .send_direct(&coordinator, "worker-a", "direct")
            .expect("direct message");

        broker.credentials.credentials.remove("worker-a");
        assert!(matches!(
            broker.validate_replayed_channel(&channel),
            Err(MessagingError::InconsistentState { .. })
        ));
        assert!(matches!(
            broker.validate_replayed_message(&direct),
            Err(MessagingError::InconsistentState { .. })
        ));
    }

    #[test]
    fn identifiers_match_ledger_alphabet_and_configured_byte_limit() {
        assert!(PresentedCredential::new("worker:one", "secret").is_ok());
        assert!(matches!(
            PresentedCredential::new("worker/one", "secret"),
            Err(MessagingError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            PresentedCredential::new("wørker", "secret"),
            Err(MessagingError::InvalidIdentifier { .. })
        ));

        let temporary = tempfile::tempdir().expect("temporary directory");
        let mut snapshot = HierarchyLedgerSnapshot::default();
        snapshot
            .effective_categories
            .insert("a".to_string(), RoleCategory::DelegatingCoordinator);
        snapshot
            .effective_categories
            .insert("b".to_string(), RoleCategory::NonDelegatingTerminalWorker);
        let mut registry = CredentialRegistry::new(2).expect("registry");
        let a = registry.register("a", "secret-a").expect("principal a");
        registry.register("b", "secret-b").expect("principal b");
        let limits = MessagingLimits {
            max_identifier_bytes: 1,
            ..MessagingLimits::default()
        };
        let mut broker = MessagingBroker::create(
            temporary.path().join("messages.jsonl"),
            registry,
            &snapshot,
            limits,
        )
        .expect("create broker");
        assert!(matches!(
            broker.send_direct(&a, "bb", "payload"),
            Err(MessagingError::InvalidIdentifier { .. })
        ));
    }

    #[test]
    fn credential_inspection_budget_has_an_exact_fail_closed_boundary() {
        let mut registry = CredentialRegistry::new(1).expect("registry");
        registry.register("worker", "abc").expect("credential");
        let payload = Value::String("xxxxx".to_string());
        let exact_work = credential_substring_scan_work(5, 3).expect("bounded work");
        assert_eq!(exact_work, 10);
        assert!(matches!(
            registry.payload_contains_registered_secret_with_budget(&payload, exact_work),
            Ok(false)
        ));
        assert!(matches!(
            registry.payload_contains_registered_secret_with_budget(&payload, exact_work - 1),
            Err(MessagingError::PayloadCredentialInspectionLimitExceeded { max_work })
                if max_work == exact_work - 1
        ));
    }

    #[test]
    fn credential_inspection_covers_nested_object_keys_and_string_values() {
        let mut registry = CredentialRegistry::new(1).expect("registry");
        registry
            .register("worker", "registered-secret")
            .expect("credential");
        let key_payload = serde_json::json!({
            "outer": [{"prefix-registered-secret-suffix": null}]
        });
        let value_payload = serde_json::json!({
            "outer": [{"value": "prefix-registered-secret-suffix"}]
        });
        assert!(matches!(
            registry.payload_contains_registered_secret(&key_payload),
            Ok(true)
        ));
        assert!(matches!(
            registry.payload_contains_registered_secret(&value_payload),
            Ok(true)
        ));
    }

    #[test]
    fn over_budget_credential_inspection_is_typed_and_append_free() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let mut snapshot = HierarchyLedgerSnapshot::default();
        snapshot
            .effective_categories
            .insert("a".to_string(), RoleCategory::DelegatingCoordinator);
        snapshot
            .effective_categories
            .insert("b".to_string(), RoleCategory::NonDelegatingTerminalWorker);
        let mut registry = CredentialRegistry::new(2).expect("registry");
        let sender = registry
            .register("a", "a".repeat(256))
            .expect("sender credential");
        registry
            .register("b", "b".repeat(256))
            .expect("recipient credential");
        let limits = MessagingLimits {
            max_payload_bytes: 512 * 1024,
            ..MessagingLimits::default()
        };
        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, limits).expect("create broker");
        let before = std::fs::read(&path).expect("journal before refusal");

        let error = broker
            .send_direct(&sender, "b", "x".repeat(300_000))
            .expect_err("pathological scan work must be refused before append");
        assert!(matches!(
            error,
            MessagingError::PayloadCredentialInspectionLimitExceeded {
                max_work: MAX_CREDENTIAL_INSPECTION_WORK
            }
        ));
        assert_eq!(std::fs::read(&path).expect("journal after refusal"), before);
    }

    #[test]
    fn delivery_exhaustion_and_oversized_payload_are_explicit_and_append_free() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let (registry, coordinator, worker_a, _, _) = credentials();
        let limits = MessagingLimits {
            max_delivery_attempts: 1,
            max_payload_bytes: 8,
            ..MessagingLimits::default()
        };
        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, limits).expect("create broker");
        let sent = broker
            .send_direct(&coordinator, "worker-a", "ok")
            .expect("send bounded payload");
        broker
            .receive_message(&worker_a, &sent.id)
            .expect("first delivery")
            .expect("pending message");

        let before_exhaustion = std::fs::metadata(&path).expect("journal metadata").len();
        assert!(matches!(
            broker.receive_message(&worker_a, &sent.id),
            Err(MessagingError::DeliveryAttemptLimitExceeded { .. })
        ));
        assert_eq!(
            std::fs::metadata(&path).expect("journal metadata").len(),
            before_exhaustion
        );
        assert_eq!(
            broker
                .message_for_test(&sent.id)
                .expect("message state")
                .recipients["worker-a"]
                .delivery_attempts,
            1
        );

        let before_payload_refusal = std::fs::metadata(&path).expect("journal metadata").len();
        assert!(matches!(
            broker.send_direct(&coordinator, "worker-a", "payload-too-large"),
            Err(MessagingError::Envelope(
                EnvelopeValidationError::PayloadTooLarge { .. }
            ))
        ));
        assert_eq!(
            std::fs::metadata(&path).expect("journal metadata").len(),
            before_payload_refusal
        );
    }

    #[test]
    fn reopened_exhaustion_identifies_message_for_acknowledgement_and_unblocks_order() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let (registry, coordinator, worker_a, _, _) = credentials();
        let limits = MessagingLimits {
            max_delivery_attempts: 1,
            ..MessagingLimits::default()
        };
        let mut broker = MessagingBroker::create(&path, registry, &snapshot, limits.clone())
            .expect("create broker");
        let first = broker
            .send_direct(&coordinator, "worker-a", "first")
            .expect("send first");
        let second = broker
            .send_direct(&coordinator, "worker-a", "second")
            .expect("send second");
        let delivered = broker
            .receive_next(&worker_a)
            .expect("deliver first")
            .expect("first pending message");
        assert_eq!(delivered.id, first.id);
        drop(broker);

        let (registry, _, worker_a, _, _) = credentials();
        let mut reopened = MessagingBroker::open(&path, registry, &snapshot, limits)
            .expect("reopen broker after lost delivery return");
        let before_exhaustion = std::fs::read(&path).expect("journal before exhaustion");
        let error = reopened
            .receive_next(&worker_a)
            .expect_err("oldest message is durably exhausted");
        let exhausted_id = match error {
            MessagingError::DeliveryAttemptLimitExceeded {
                message_id,
                recipient_id,
            } => {
                assert_eq!(message_id, first.id);
                assert_eq!(recipient_id, "worker-a");
                message_id
            }
            other => panic!("unexpected receive error: {other:?}"),
        };
        assert_eq!(
            std::fs::read(&path).expect("journal after exhaustion"),
            before_exhaustion
        );

        assert_eq!(
            reopened
                .acknowledge(&worker_a, &exhausted_id)
                .expect("acknowledge exhausted message"),
            AcknowledgementOutcome::Acknowledged
        );
        let next = reopened
            .receive_next(&worker_a)
            .expect("receive after acknowledgement")
            .expect("second pending message");
        assert_eq!(next.id, second.id);
    }

    #[test]
    fn nested_payload_credential_secret_is_typed_redacted_and_append_free() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let snapshot = hierarchy();
        let (registry, coordinator, _, _, _) = credentials();
        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, MessagingLimits::default())
                .expect("create broker");
        let credential_secret = "worker-a-secret";
        let mut secret_bearing_object = serde_json::Map::new();
        secret_bearing_object.insert(
            format!("key-prefix-{credential_secret}-suffix"),
            serde_json::json!({
                "nested": [
                    {"value": format!("value-prefix-{credential_secret}-suffix")}
                ]
            }),
        );
        let payload = serde_json::json!({
            "outer": [Value::Object(secret_bearing_object)]
        });
        let before_refusal = std::fs::read(&path).expect("journal before payload refusal");

        let error = broker
            .send_direct(&coordinator, "worker-a", payload)
            .expect_err("registered credential material must be refused");
        assert!(matches!(
            &error,
            MessagingError::PayloadContainsCredentialSecret
        ));
        assert!(!format!("{error:?}").contains(credential_secret));
        assert!(!error.to_string().contains(credential_secret));
        assert_eq!(
            std::fs::read(&path).expect("journal after payload refusal"),
            before_refusal
        );
    }

    #[test]
    fn dynamic_authority_extension_persists_replays_and_rejects_duplicates_or_out_of_order() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let path = temporary.path().join("messages.jsonl");
        let initial_snapshot = hierarchy();
        let (initial_registry, coordinator, _, _, _) = credentials();
        let limits = MessagingLimits::default();
        let mut broker = MessagingBroker::create(
            &path,
            initial_registry.clone(),
            &initial_snapshot,
            limits.clone(),
        )
        .expect("create initial broker");

        // Out-of-order revision (2 instead of 1) and duplicate principal must fail closed.
        let mut bad_dup = BTreeMap::new();
        bad_dup.insert(
            "coordinator".to_string(),
            RoleCategory::DelegatingCoordinator,
        );
        assert!(broker
            .extend_authority(
                1,
                bad_dup,
                vec![("coordinator".to_string(), "dup-secret".to_string())],
            )
            .is_err());
        let mut added = BTreeMap::new();
        added.insert(
            "o1-replan-r1-1-sec".to_string(),
            RoleCategory::DelegatingCoordinator,
        );
        assert!(broker
            .extend_authority(
                2,
                added.clone(),
                vec![(
                    "o1-replan-r1-1-sec".to_string(),
                    "dyn-o1-secret".to_string()
                )],
            )
            .is_err());

        // Revision 1 succeeds and enables messaging for the dynamically admitted O1.
        let presented = broker
            .extend_authority(
                1,
                added.clone(),
                vec![(
                    "o1-replan-r1-1-sec".to_string(),
                    "dyn-o1-secret".to_string(),
                )],
            )
            .expect("admit dynamic O1 authority revision 1");
        let dyn_cred = presented[0].1.clone();
        let sent = broker
            .send_direct(&dyn_cred, "coordinator", "dynamic O1 reporting")
            .expect("dynamic O1 sends direct message");
        let received = broker
            .receive_next(&coordinator)
            .expect("coordinator receives dynamic O1 message")
            .expect("pending dynamic O1 message");
        assert_eq!(received.id, sent.id);
        assert_eq!(received.sender_id, "o1-replan-r1-1-sec");
        drop(broker);

        // Inspect persisted extensions using only initial credentials, then reopen extended.
        let extensions = MessagingBroker::inspect_authority_extensions(
            &path,
            initial_registry.clone(),
            &initial_snapshot,
            limits.clone(),
        )
        .expect("inspect persisted authority extensions");
        assert_eq!(extensions, vec![(1, added.clone())]);

        let mut extended_snapshot = initial_snapshot.clone();
        extended_snapshot.effective_categories.extend(added);
        let mut runtime_registry = initial_registry.clone();
        let dyn_cred_reopened = runtime_registry
            .register("o1-replan-r1-1-sec", "dyn-o1-secret")
            .expect("re-register dynamic O1 credential");
        let mut reopened = MessagingBroker::open_with_dynamic_extensions(
            &path,
            initial_registry,
            runtime_registry,
            &initial_snapshot,
            &extended_snapshot,
            limits,
        )
        .expect("reopen dynamically extended broker");
        reopened
            .send_direct(&dyn_cred_reopened, "coordinator", "post-reopen message")
            .expect("dynamic O1 continues messaging after reopen");
    }

    #[test]
    fn tampered_and_out_of_order_authority_extended_records_fail_closed_on_disk_replay() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("messaging.jsonl");
        let limits = MessagingLimits::default();
        let initial_snapshot = hierarchy();
        let (initial_registry, _, _, _, _) = credentials();

        let mut broker = MessagingBroker::create(
            &path,
            initial_registry.clone(),
            &initial_snapshot,
            limits.clone(),
        )
        .expect("create broker");
        let mut added = BTreeMap::new();
        added.insert(
            "o1-replan-r1-1-sec".to_string(),
            RoleCategory::DelegatingCoordinator,
        );
        let presented = broker
            .extend_authority(
                1,
                added.clone(),
                vec![(
                    "o1-replan-r1-1-sec".to_string(),
                    "dyn-o1-secret".to_string(),
                )],
            )
            .expect("admit revision 1");
        broker
            .send_direct(&presented[0].1, "coordinator", "before tamper")
            .expect("send message");
        drop(broker);

        let original_bytes = std::fs::read_to_string(&path).expect("read journal");

        // 1. Mutating an AuthorityExtended identity payload on disk breaks HMAC verification.
        let tampered_identity =
            original_bytes.replacen("o1-replan-r1-1-sec", "o1-replan-r1-1-bad", 1);
        assert_ne!(tampered_identity, original_bytes);
        std::fs::write(&path, &tampered_identity).expect("write tampered identity journal");
        assert!(
            MessagingBroker::inspect_authority_extensions(
                &path,
                initial_registry.clone(),
                &initial_snapshot,
                limits.clone(),
            )
            .is_err(),
            "tampered AuthorityExtended payload must fail closed on inspect"
        );
        let mut runtime_registry = initial_registry.clone();
        runtime_registry
            .register("o1-replan-r1-1-sec", "dyn-o1-secret")
            .expect("register");
        let mut extended_snapshot = initial_snapshot.clone();
        extended_snapshot.effective_categories.extend(added.clone());
        assert!(
            MessagingBroker::open_with_dynamic_extensions(
                &path,
                initial_registry.clone(),
                runtime_registry.clone(),
                &initial_snapshot,
                &extended_snapshot,
                limits.clone(),
            )
            .is_err(),
            "tampered AuthorityExtended payload must fail closed on open"
        );

        // 2. Mutating the revision field on disk (making it out-of-order) fails closed.
        let tampered_revision = original_bytes.replacen("\"revision\":1", "\"revision\":2", 1);
        assert_ne!(tampered_revision, original_bytes);
        std::fs::write(&path, &tampered_revision).expect("write out-of-order revision journal");
        assert!(
            MessagingBroker::inspect_authority_extensions(
                &path,
                initial_registry.clone(),
                &initial_snapshot,
                limits.clone(),
            )
            .is_err(),
            "out-of-order AuthorityExtended revision must fail closed"
        );

        // 3. Restoring original bytes allows clean recovery again.
        std::fs::write(&path, &original_bytes).expect("restore original journal");
        let recovered = MessagingBroker::inspect_authority_extensions(
            &path,
            initial_registry,
            &initial_snapshot,
            limits,
        )
        .expect("restored journal inspects cleanly");
        assert_eq!(recovered, vec![(1, added)]);
    }

    #[test]
    fn peer_advisory_provisioning_and_bounded_publish_read_dedup_ack_work_end_to_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("peer-advisory.jsonl");
        let mut snapshot = hierarchy();
        snapshot
            .effective_categories
            .insert("researcher-a".to_string(), RoleCategory::ReadOnlyResearcher);
        snapshot
            .effective_categories
            .insert("researcher-b".to_string(), RoleCategory::ReadOnlyResearcher);
        let mut registry = CredentialRegistry::new(8).expect("registry");
        let coordinator = registry
            .register("coordinator", "coordinator-secret")
            .expect("coordinator");
        let researcher_a = registry
            .register("researcher-a", "researcher-a-secret")
            .expect("researcher-a");
        let researcher_b = registry
            .register("researcher-b", "researcher-b-secret")
            .expect("researcher-b");
        let outsider = registry
            .register("outsider", "outsider-secret")
            .expect("outsider");
        let limits = MessagingLimits::default();
        let peer_limits = PeerAdvisoryLimits::default();

        let mut broker =
            MessagingBroker::create(&path, registry.clone(), &snapshot, limits.clone())
                .expect("create broker");

        // Non-coordinator cannot provision peer-advisory channel.
        assert!(matches!(
            broker.provision_peer_advisory_channel(
                &researcher_a,
                "wave-1",
                ["coordinator", "researcher-a", "researcher-b"],
                ["coordinator", "researcher-a", "researcher-b"],
                peer_limits,
            ),
            Err(MessagingError::UnauthorizedChannelCreator { .. })
        ));

        // Supervisor/coordinator provisions peer-advisory/wave-1 with explicit wave members/publishers.
        let channel = broker
            .provision_peer_advisory_channel(
                &coordinator,
                "wave-1",
                ["coordinator", "researcher-a", "researcher-b"],
                ["coordinator", "researcher-a", "researcher-b"],
                peer_limits,
            )
            .expect("provision peer-advisory channel");
        assert_eq!(channel.channel_id, "peer-advisory:wave-1");
        assert_eq!(channel.peer_advisory_limits, Some(peer_limits));

        // Non-member outsider is refused fail-closed on publish, read, and ack.
        let sample = PeerAdvisoryPayload {
            version: PEER_ADVISORY_PAYLOAD_VERSION,
            kind: PeerAdvisoryKind::Finding,
            body: "Located token parser in crates/mars/src/messaging.rs".to_string(),
            paths: vec!["crates/mars/src/messaging.rs".to_string()],
            symbols: vec!["MessagingBroker::publish_peer_advisory".to_string()],
            evidence_refs: vec!["rg:validate_identifier".to_string()],
        };
        assert!(matches!(
            broker.publish_peer_advisory(&outsider, "peer-advisory/wave-1", &sample, &peer_limits),
            Err(MessagingError::NonMemberChannelOperation { .. })
        ));
        assert!(matches!(
            broker.read_peer_advisories(
                &outsider,
                "peer-advisory/wave-1",
                Some(4),
                None,
                &peer_limits
            ),
            Err(MessagingError::NonMemberDelivery { .. })
        ));

        let sent_1 = broker
            .publish_peer_advisory(&researcher_a, "peer-advisory/wave-1", &sample, &peer_limits)
            .expect("publish finding");
        let dead_end = PeerAdvisoryPayload {
            version: PEER_ADVISORY_PAYLOAD_VERSION,
            kind: PeerAdvisoryKind::DeadEnd,
            body: "No dynamic allocation path in envelope parser".to_string(),
            paths: vec!["crates/mars/src/messaging/envelope.rs".to_string()],
            symbols: Vec::new(),
            evidence_refs: Vec::new(),
        };
        let sent_2 = broker
            .publish_peer_advisory(
                &researcher_a,
                "peer-advisory/wave-1",
                &dead_end,
                &peer_limits,
            )
            .expect("publish dead end");
        let coverage = PeerAdvisoryPayload::new(
            PeerAdvisoryKind::CoverageUpdate,
            "Completed read-only inspection of crates/mars/src/messaging.rs",
        );
        let _sent_3 = broker
            .publish_peer_advisory(
                &researcher_a,
                "peer-advisory/wave-1",
                &coverage,
                &peer_limits,
            )
            .expect("publish coverage update");

        // Non-member cannot acknowledge even with a real message id.
        assert!(matches!(
            broker.acknowledge_peer_advisory(&outsider, "peer-advisory/wave-1", &sent_1.id),
            Err(MessagingError::NonMemberAcknowledgement { .. })
        ));

        // Bounded unread batch read returns at most max_messages=2 and signals truncation.
        let batch_1 = broker
            .read_peer_advisories(
                &researcher_b,
                "peer-advisory/wave-1",
                Some(2),
                None,
                &peer_limits,
            )
            .expect("read batch 1");
        assert_eq!(batch_1.channel, "peer-advisory/wave-1");
        assert_eq!(batch_1.channel_id, "peer-advisory:wave-1");
        assert_eq!(batch_1.messages.len(), 2);
        assert!(batch_1.truncated_by_message_cap);
        assert!(!batch_1.truncated_by_byte_cap);
        assert_eq!(batch_1.messages[0].message_id, sent_1.id);
        assert_eq!(batch_1.messages[0].delivery_attempt, 1);
        assert_eq!(batch_1.messages[1].message_id, sent_2.id);

        // Retrying before ack redelivers unacknowledged messages; receiver deduplicates by message_id.
        let retry_batch = broker
            .read_peer_advisories(
                &researcher_b,
                "peer-advisory/wave-1",
                Some(2),
                None,
                &peer_limits,
            )
            .expect("retry unacked batch");
        assert_eq!(retry_batch.messages[0].message_id, sent_1.id);
        assert_eq!(retry_batch.messages[0].delivery_attempt, 2);
        let deduped =
            deduplicate_peer_advisories(batch_1.messages.into_iter().chain(retry_batch.messages));
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].message_id, sent_1.id);
        assert_eq!(deduped[0].delivery_attempt, 2);
        assert_eq!(deduped[1].message_id, sent_2.id);

        // Explicit ack removes acknowledged messages from future unread batches across broker reopen.
        assert_eq!(
            broker
                .acknowledge_peer_advisory(&researcher_b, "peer-advisory/wave-1", &sent_1.id)
                .expect("ack 1"),
            AcknowledgementOutcome::Acknowledged
        );
        assert_eq!(
            broker
                .acknowledge_peer_advisory(&researcher_b, "peer-advisory/wave-1", &sent_2.id)
                .expect("ack 2"),
            AcknowledgementOutcome::Acknowledged
        );
        drop(broker);

        let mut reopened =
            MessagingBroker::open(&path, registry, &snapshot, limits).expect("reopen broker");
        let remaining = reopened
            .read_peer_advisories(
                &researcher_b,
                "peer-advisory/wave-1",
                Some(8),
                None,
                &peer_limits,
            )
            .expect("read remaining after reopen");
        assert_eq!(remaining.messages.len(), 1);
        assert_eq!(
            remaining.messages[0].advisory.kind,
            PeerAdvisoryKind::CoverageUpdate
        );
    }

    #[test]
    fn peer_advisory_enforces_chatter_size_batch_path_host_path_and_secret_limits_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("peer-limits.jsonl");
        let mut snapshot = hierarchy();
        snapshot
            .effective_categories
            .insert("researcher-a".to_string(), RoleCategory::ReadOnlyResearcher);
        snapshot
            .effective_categories
            .insert("researcher-b".to_string(), RoleCategory::ReadOnlyResearcher);
        let mut registry = CredentialRegistry::new(8).expect("registry");
        let coordinator = registry
            .register("coordinator", "coordinator-secret-token-12345")
            .expect("coordinator");
        let researcher_a = registry
            .register("researcher-a", "researcher-a-secret-token-67890")
            .expect("researcher-a");
        let researcher_b = registry
            .register("researcher-b", "researcher-b-secret-token-abcde")
            .expect("researcher-b");
        let limits = MessagingLimits::default();
        let tight_limits = PeerAdvisoryLimits {
            max_messages_per_lane: 2,
            max_messages_per_run: 3,
            max_payload_bytes: 256,
            max_body_bytes: 200,
            max_unread_batch_messages: 2,
            max_unread_batch_bytes: 512,
            ..PeerAdvisoryLimits::default()
        };

        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, limits).expect("create broker");
        broker
            .provision_peer_advisory_channel(
                &coordinator,
                "wave-tight",
                ["coordinator", "researcher-a", "researcher-b"],
                ["coordinator", "researcher-a", "researcher-b"],
                tight_limits,
            )
            .expect("provision wave-tight");

        // 1. Non-repo-relative paths (traversal, absolute, home, Windows drive, dot segments) fail closed
        //    and never echo the rejected raw path in error messages.
        for bad_path in [
            "../outside.rs",
            "crates/../../outside.rs",
            "/etc/passwd",
            "~/secrets.txt",
            "C:\\Users\\alice\\repo\\lib.rs",
            "./src/lib.rs",
            "src//lib.rs",
            "src\\lib.rs",
        ] {
            let mut payload = PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "path check");
            payload.paths.push(bad_path.to_string());
            let err = broker
                .publish_peer_advisory(
                    &researcher_a,
                    "peer-advisory/wave-tight",
                    &payload,
                    &tight_limits,
                )
                .expect_err("bad path should fail closed");
            assert!(
                matches!(err, MessagingError::InvalidPeerAdvisoryPath { .. }),
                "bad path should fail closed: {bad_path:?} -> {err:?}"
            );
            assert!(
                !err.to_string().contains(bad_path) && !format!("{err:?}").contains(bad_path),
                "InvalidPeerAdvisoryPath must not echo raw rejected path {bad_path:?}: {err} / {err:?}"
            );
        }

        // 2. Host paths in body / evidence_refs fail closed, while redact_host_paths_in_text sanitizes.
        for leaky in [
            "Observed artifact at /Users/alice/work/file.rs",
            "See /home/operator/repo/src/lib.rs for details",
            "Temp output in /tmp/mars-worktree/out.log",
            "Check ~/private/config.toml",
            "Windows path C:\\Users\\alice\\repo\\main.rs",
            "URI file:///Users/alice/secret.txt",
        ] {
            let payload = PeerAdvisoryPayload::new(PeerAdvisoryKind::Question, leaky);
            assert!(
                matches!(
                    broker.publish_peer_advisory(
                        &researcher_a,
                        "peer-advisory/wave-tight",
                        &payload,
                        &tight_limits
                    ),
                    Err(MessagingError::PeerAdvisoryHostPathRejected { field: "body" })
                ),
                "host path should fail closed: {leaky:?}"
            );
            let sanitized = redact_host_paths_in_text(leaky, &[]);
            assert!(sanitized.contains("[REDACTED_HOST_PATH]"));
            assert!(!contains_host_path(&sanitized, &[]));
        }

        // 3. Registered credential substrings fail closed.
        let secret_leak = PeerAdvisoryPayload::new(
            PeerAdvisoryKind::Finding,
            "Saw token researcher-b-secret-token-abcde in log",
        );
        assert!(matches!(
            broker.publish_peer_advisory(
                &researcher_a,
                "peer-advisory/wave-tight",
                &secret_leak,
                &tight_limits
            ),
            Err(MessagingError::PayloadContainsCredentialSecret)
        ));

        // 4. Oversized payload bytes fail closed.
        let oversized = PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "a".repeat(201));
        assert!(matches!(
            broker.publish_peer_advisory(
                &researcher_a,
                "peer-advisory/wave-tight",
                &oversized,
                &tight_limits
            ),
            Err(MessagingError::PeerAdvisoryPayloadTooLarge { .. })
        ));

        // 5. Over-limit unread batch size requests fail closed.
        assert!(matches!(
            broker.read_peer_advisories(
                &researcher_b,
                "peer-advisory/wave-tight",
                Some(3),
                None,
                &tight_limits
            ),
            Err(MessagingError::PeerAdvisoryBatchLimitExceeded {
                field: "max_messages",
                ..
            })
        ));
        assert!(matches!(
            broker.read_peer_advisories(
                &researcher_b,
                "peer-advisory/wave-tight",
                None,
                Some(513),
                &tight_limits
            ),
            Err(MessagingError::PeerAdvisoryBatchLimitExceeded {
                field: "max_bytes",
                ..
            })
        ));

        // 6. Per-lane and per-run chatter caps fail closed.
        for index in 1..=2 {
            broker
                .publish_peer_advisory(
                    &researcher_a,
                    "peer-advisory/wave-tight",
                    &PeerAdvisoryPayload::new(
                        PeerAdvisoryKind::Finding,
                        format!("lane a note {index}"),
                    ),
                    &tight_limits,
                )
                .expect("within lane cap");
        }
        assert!(matches!(
            broker.publish_peer_advisory(
                &researcher_a,
                "peer-advisory/wave-tight",
                &PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "lane a overflow"),
                &tight_limits
            ),
            Err(MessagingError::PeerAdvisoryLaneMessageLimitExceeded { limit: 2, .. })
        ));

        broker
            .publish_peer_advisory(
                &researcher_b,
                "peer-advisory/wave-tight",
                &PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "lane b note 1"),
                &tight_limits,
            )
            .expect("3rd run message allowed");
        assert!(matches!(
            broker.publish_peer_advisory(
                &researcher_b,
                "peer-advisory/wave-tight",
                &PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "run overflow"),
                &tight_limits
            ),
            Err(MessagingError::PeerAdvisoryRunMessageLimitExceeded { limit: 3 })
        ));
    }

    #[test]
    fn generic_channel_operations_reject_reserved_peer_advisory_prefix_and_isolate_receive_next() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("peer-reserved-prefix.jsonl");
        let mut snapshot = hierarchy();
        snapshot
            .effective_categories
            .insert("researcher-a".to_string(), RoleCategory::ReadOnlyResearcher);
        snapshot
            .effective_categories
            .insert("researcher-b".to_string(), RoleCategory::ReadOnlyResearcher);
        let mut registry = CredentialRegistry::new(8).expect("registry");
        let coordinator = registry
            .register("coordinator", "coordinator-secret-reserved")
            .expect("coordinator");
        let researcher_a = registry
            .register("researcher-a", "researcher-a-secret-reserved")
            .expect("researcher-a");
        let researcher_b = registry
            .register("researcher-b", "researcher-b-secret-reserved")
            .expect("researcher-b");
        let limits = MessagingLimits::default();
        let peer_limits = PeerAdvisoryLimits::default();

        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, limits).expect("create broker");

        // Generic create_channel refuses peer-advisory:* even for a coordinator.
        assert!(matches!(
            broker.create_channel(
                &coordinator,
                "peer-advisory:self-created",
                ["coordinator", "researcher-a"],
                ["coordinator", "researcher-a"],
            ),
            Err(MessagingError::ReservedPeerAdvisoryChannel { ref channel_id })
                if channel_id == "peer-advisory:self-created"
        ));
        assert!(broker.channel("peer-advisory:self-created").is_none());

        // Provision legitimately via supervisor helper.
        let channel = broker
            .provision_peer_advisory_channel(
                &coordinator,
                "wave-isolated",
                ["coordinator", "researcher-a", "researcher-b"],
                ["coordinator", "researcher-a", "researcher-b"],
                peer_limits,
            )
            .expect("provision peer advisory channel");
        assert_eq!(channel.channel_id, "peer-advisory:wave-isolated");
        assert_eq!(
            broker.peer_advisory_channel_ids(),
            vec!["peer-advisory:wave-isolated".to_string()]
        );

        // Generic publish_channel cannot bypass typed peer-advisory validation/caps.
        assert!(matches!(
            broker.publish_channel(
                &researcher_a,
                "peer-advisory:wave-isolated",
                serde_json::json!({"arbitrary": "/Users/alice/secret"}),
            ),
            Err(MessagingError::ReservedPeerAdvisoryChannel { ref channel_id })
                if channel_id == "peer-advisory:wave-isolated"
        ));

        // Publish a valid peer advisory, then prove generic receive_next_from_channel,
        // receive_message, and receive_next do not bypass bounded read_peer_advisories.
        let sent_advisory = broker
            .publish_peer_advisory(
                &researcher_a,
                "peer-advisory/wave-isolated",
                &PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "isolated advisory note"),
                &peer_limits,
            )
            .expect("publish typed peer advisory");

        assert!(matches!(
            broker.receive_next_from_channel(&researcher_b, "peer-advisory:wave-isolated"),
            Err(MessagingError::ReservedPeerAdvisoryChannel { ref channel_id })
                if channel_id == "peer-advisory:wave-isolated"
        ));
        assert!(matches!(
            broker.receive_message(&researcher_b, &sent_advisory.id),
            Err(MessagingError::ReservedPeerAdvisoryChannel { ref channel_id })
                if channel_id == "peer-advisory:wave-isolated"
        ));
        assert!(
            broker
                .receive_next(&researcher_b)
                .expect("generic receive_next succeeds")
                .is_none(),
            "generic receive_next must skip peer-advisory:* channel messages"
        );

        // Non-peer-advisory direct messages still deliver via generic receive_next.
        let direct = broker
            .send_direct(
                &coordinator,
                "researcher-b",
                serde_json::json!({"note": "normal direct"}),
            )
            .expect("send direct message");
        let received = broker
            .receive_next(&researcher_b)
            .expect("receive direct message")
            .expect("direct message must be returned");
        assert_eq!(received.id, direct.id);

        // Bounded read_peer_advisories still delivers the peer advisory with attempt 1.
        let batch = broker
            .read_peer_advisories(
                &researcher_b,
                "peer-advisory/wave-isolated",
                Some(4),
                None,
                &peer_limits,
            )
            .expect("read peer advisories");
        assert_eq!(batch.messages.len(), 1);
        assert_eq!(batch.messages[0].message_id, sent_advisory.id);
        assert_eq!(batch.messages[0].delivery_attempt, 1);

        // Generic acknowledge cannot bypass peer-advisory channel binding.
        assert!(matches!(
            broker.acknowledge(&researcher_b, &sent_advisory.id),
            Err(MessagingError::ReservedPeerAdvisoryChannel { ref channel_id })
                if channel_id == "peer-advisory:wave-isolated"
        ));
        // Channel-bound acknowledge_peer_advisory succeeds.
        assert_eq!(
            broker
                .acknowledge_peer_advisory(
                    &researcher_b,
                    "peer-advisory/wave-isolated",
                    &sent_advisory.id,
                )
                .expect("acknowledge_peer_advisory succeeds"),
            AcknowledgementOutcome::Acknowledged
        );
    }

    #[test]
    fn host_path_detection_rejects_punctuation_and_flag_prefixed_paths_without_false_positives() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("peer-host-boundaries.jsonl");
        let mut snapshot = hierarchy();
        snapshot
            .effective_categories
            .insert("researcher-a".to_string(), RoleCategory::ReadOnlyResearcher);
        let mut registry = CredentialRegistry::new(8).expect("registry");
        let coordinator = registry
            .register("coordinator", "coordinator-secret-host-paths")
            .expect("coordinator");
        let researcher_a = registry
            .register("researcher-a", "researcher-a-secret-host-paths")
            .expect("researcher-a");
        let limits = MessagingLimits::default();
        let peer_limits = PeerAdvisoryLimits::default();

        let mut broker =
            MessagingBroker::create(&path, registry, &snapshot, limits).expect("create broker");
        broker
            .provision_peer_advisory_channel(
                &coordinator,
                "wave-boundaries",
                ["coordinator", "researcher-a"],
                ["coordinator", "researcher-a"],
                peer_limits,
            )
            .expect("provision channel");

        for leaky in [
            "error at:/Users/alice/x",
            "macos lowercase /users/alice/x",
            "system path /usr/local/bin/tool",
            "nix store /nix/store/0000-pkg/bin/mars",
            "traversal ../../home/op/secret.txt",
            "traversal ../Users/alice/file.rs",
            "traversal ../../../etc/passwd",
            "win traversal ..\\Users\\alice\\secret",
            "rg:/home/op/repo/lib.rs",
            "</home/op/file",
            "|/Users/bob/secret",
            "-I/home/op/include",
            "cc -L/Users/alice/lib -o/tmp/build.o",
            "path=/Users/alice/work",
            "socket:/run/user/1000/bus",
            "-IC:\\Users\\alice\\include",
            "output>/private/tmp/leak.log",
            "//home/op/file",
        ] {
            let payload = PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, leaky);
            assert!(
                matches!(
                    broker.publish_peer_advisory(
                        &researcher_a,
                        "peer-advisory/wave-boundaries",
                        &payload,
                        &peer_limits,
                    ),
                    Err(MessagingError::PeerAdvisoryHostPathRejected { field: "body" })
                ),
                "host path variant must fail closed: {leaky:?}"
            );
            let sanitized = redact_host_paths_in_text(leaky, &[]);
            assert!(
                sanitized.contains("[REDACTED_HOST_PATH]"),
                "redaction missed host path: {leaky:?} -> {sanitized:?}"
            );
            assert!(
                !contains_host_path(&sanitized, &[]),
                "redacted string still matched host path: {sanitized:?}"
            );
        }

        for leaky_path in [
            "-I/home/op/include",
            "at:/Users/alice/secret",
            "ref:/custom-repo-root/src/lib.rs",
        ] {
            let mut payload = PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "clean summary");
            payload.paths = vec![leaky_path.to_string()];
            assert!(matches!(
                broker.publish_peer_advisory_with_host_prefixes(
                    &researcher_a,
                    "peer-advisory/wave-boundaries",
                    &payload,
                    &peer_limits,
                    &["/custom-repo-root"],
                ),
                Err(MessagingError::PeerAdvisoryHostPathRejected { field: "paths" })
            ));
        }

        // Repo-relative paths and URLs must not trigger false positives.
        for clean in [
            "Checked crates/mars/src/home/mod.rs and docs/tmp/notes.md",
            "Reference https://example.com/home/page and rg:validate_identifier",
            "Compare foo-bar/var/baz against crates/mars/src/run/mod.rs",
            "Relative repo traversal ../crates/mars/src/lib.rs is not a host root",
        ] {
            let payload = PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, clean);
            broker
                .publish_peer_advisory(
                    &researcher_a,
                    "peer-advisory/wave-boundaries",
                    &payload,
                    &peer_limits,
                )
                .unwrap_or_else(|err| panic!("clean text should be accepted ({clean:?}): {err}"));
        }
    }

    #[test]
    fn persisted_peer_advisory_limits_survive_reopen_and_reject_widening() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("peer-persisted-limits.jsonl");
        let mut snapshot = hierarchy();
        snapshot
            .effective_categories
            .insert("researcher-a".to_string(), RoleCategory::ReadOnlyResearcher);
        snapshot
            .effective_categories
            .insert("researcher-b".to_string(), RoleCategory::ReadOnlyResearcher);
        let mut registry = CredentialRegistry::new(8).expect("registry");
        let coordinator = registry
            .register("coordinator", "coordinator-secret-persist")
            .expect("coordinator");
        let researcher_a = registry
            .register("researcher-a", "researcher-a-secret-persist")
            .expect("researcher-a");
        let researcher_b = registry
            .register("researcher-b", "researcher-b-secret-persist")
            .expect("researcher-b");
        let limits = MessagingLimits::default();
        let tight_limits = PeerAdvisoryLimits {
            max_messages_per_lane: 2,
            max_messages_per_run: 4,
            max_payload_bytes: 256,
            max_body_bytes: 120,
            max_unread_batch_messages: 1,
            max_unread_batch_bytes: 256,
            ..PeerAdvisoryLimits::default()
        };

        {
            let mut broker =
                MessagingBroker::create(&path, registry.clone(), &snapshot, limits.clone())
                    .expect("create broker");
            let provisioned = broker
                .provision_peer_advisory_channel(
                    &coordinator,
                    "wave-persist",
                    ["coordinator", "researcher-a", "researcher-b"],
                    ["coordinator", "researcher-a", "researcher-b"],
                    tight_limits,
                )
                .expect("provision channel");
            assert_eq!(provisioned.peer_advisory_limits, Some(tight_limits));
            broker
                .publish_peer_advisory(
                    &researcher_a,
                    "peer-advisory/wave-persist",
                    &PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "msg 1"),
                    &tight_limits,
                )
                .expect("publish 1");
            broker
                .publish_peer_advisory(
                    &researcher_a,
                    "peer-advisory/wave-persist",
                    &PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "msg 2"),
                    &tight_limits,
                )
                .expect("publish 2");
        }

        let mut reopened =
            MessagingBroker::open(&path, registry, &snapshot, limits).expect("reopen broker");
        assert_eq!(
            reopened
                .peer_advisory_channel_limits("peer-advisory:wave-persist")
                .expect("persisted limits recovered"),
            tight_limits
        );

        // Even if caller supplies wider default limits, persisted tight limits still bind.
        let wide_defaults = PeerAdvisoryLimits::default();
        assert!(matches!(
            reopened.publish_peer_advisory(
                &researcher_a,
                "peer-advisory/wave-persist",
                &PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "msg 3 must fail"),
                &wide_defaults,
            ),
            Err(MessagingError::PeerAdvisoryLaneMessageLimitExceeded { limit: 2, .. })
        ));
        assert!(matches!(
            reopened.publish_peer_advisory(
                &researcher_b,
                "peer-advisory/wave-persist",
                &PeerAdvisoryPayload::new(PeerAdvisoryKind::Finding, "x".repeat(121)),
                &wide_defaults,
            ),
            Err(MessagingError::PeerAdvisoryPayloadTooLarge { max: 120, .. })
        ));
        assert!(matches!(
            reopened.read_peer_advisories(
                &researcher_b,
                "peer-advisory/wave-persist",
                Some(2),
                None,
                &wide_defaults,
            ),
            Err(MessagingError::PeerAdvisoryBatchLimitExceeded {
                field: "max_messages",
                requested: 2,
                max: 1,
            })
        ));
    }

    #[test]
    fn replay_fails_closed_when_peer_advisory_channel_lacks_persisted_limits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("peer-missing-limits.jsonl");
        let mut snapshot = hierarchy();
        snapshot
            .effective_categories
            .insert("researcher-a".to_string(), RoleCategory::ReadOnlyResearcher);
        let mut registry = CredentialRegistry::new(8).expect("registry");
        registry
            .register("coordinator", "coordinator-secret-missing-limits")
            .expect("coordinator");
        registry
            .register("researcher-a", "researcher-a-secret-missing-limits")
            .expect("researcher-a");
        let limits = MessagingLimits::default();
        let integrity_key = derive_store_integrity_key(&registry).expect("key");
        let canonical_path = absolute_normalized_store_path(&path).expect("canonical path");
        let broker_binding =
            broker_instance_binding(&canonical_path, &snapshot.effective_categories)
                .expect("binding");
        let broker_id = format!("{broker_binding}-testgen");
        let mut store = MessagingStore::create(
            &canonical_path,
            broker_id,
            snapshot.effective_categories.clone(),
            limits.clone(),
            integrity_key,
        )
        .expect("create store");
        let legacy_channel = GovernedChannel::new(
            "peer-advisory:legacy-unbounded",
            BTreeSet::from(["coordinator".to_string(), "researcher-a".to_string()]),
            BTreeSet::from(["coordinator".to_string(), "researcher-a".to_string()]),
            &limits,
        )
        .expect("channel without peer limits");
        store
            .append(StoreEvent::ChannelCreated {
                channel: legacy_channel,
            })
            .expect("append legacy channel");
        drop(store);

        let err = match MessagingBroker::open(&path, registry, &snapshot, limits) {
            Ok(_) => panic!("peer-advisory channel lacking persisted limits must fail closed"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            MessagingError::InconsistentState {
                kind: "persisted peer-advisory channel is missing authenticated limits"
            }
        ));
    }
}
