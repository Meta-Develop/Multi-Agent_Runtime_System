//! Six-class teardown classification, protected-session freeze/thaw state
//! machine, and ordered teardown receipt sealing for the macOS Embedded Linux
//! micro-VM (`Slice 5-VM Phase 5v-d` host contract).
//!
//! Security invariants:
//! - Every VM termination classifies into exactly one of six explicit
//!   [`DarwinVmTeardownClass`] outcomes (`NormalExit`, `OperatorCancellation`,
//!   `RuntimeTimeout`, `GuestCrash`, `HelperLost`, `FreezeAbandoned`).
//! - Freeze/thaw transitions are strictly monotonic, bounded by
//!   [`DarwinVmFreezePolicy`] (`max_freeze_duration_secs`,
//!   `max_freeze_transition_secs`, `max_freeze_cycles`), bound to single-use
//!   256-bit freeze nonces exchanged over the `AF_VSOCK` `Freeze`/`Frozen`/
//!   `Thaw`/`Thawed` protocol (while `Helper.swift` `SIGUSR1`/`SIGUSR2` drives
//!   hypervisor-level `vm.pause`/`vm.resume` with matching `>=` deadline
//!   semantics), and deterministically escalate to `FreezeAbandoned` if
//!   `Freezing`, `Frozen`, or `Thawing` exceeds its bounded deadline.
//! - Sealing [`DarwinVmTeardownReceipt`] enforces strict one-shot barrier
//!   ordering (`VmStopped` bound to verified helper outcome -> `HelperReaped`
//!   -> `EphemeralSeedDestroyed` carrying a sealed [`SeedDestructionProof`] ->
//!   `Terminated`), refusing out-of-order barriers, mismatched teardown
//!   classes, or duplicate resealing.

use crate::darwin_vm::lifecycle::DarwinVmLifecycleEvent;
use crate::darwin_vm::seed::SeedDestructionProof;
use crate::darwin_vm::{validate_non_empty_token, validate_sha256_hex, DARWIN_VM_SCHEMA_VERSION};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[cfg(test)]
const SHA256_HEX_LEN: usize = 64;

/// Maximum permitted freeze duration for a protected VM session (1 hour).
pub const DARWIN_VM_MAX_FREEZE_DURATION_SECS: u64 = 3600;
/// Maximum permitted freeze/thaw transition wait window (`Freezing`/`Thawing`).
pub const DARWIN_VM_MAX_FREEZE_TRANSITION_SECS: u64 = 60;
/// Default bounded transition wait window for `Freezing`/`Thawing` states.
pub const DARWIN_VM_DEFAULT_FREEZE_TRANSITION_SECS: u64 = 30;
/// Maximum permitted freeze/thaw cycles within one VM incarnation.
pub const DARWIN_VM_MAX_FREEZE_CYCLES: u32 = 16;

/// Explicit 6-class teardown taxonomy for macOS Embedded Linux micro-VMs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DarwinVmTeardownClass {
    /// Guest workload finished and shut down cleanly within graceful timeout.
    NormalExit,
    /// Operator or custodian cancellation (`SIGTERM`/`SIGINT` or vsock `Cancel`).
    OperatorCancellation,
    /// Bounded `max_runtime_secs` wall-clock ceiling expired (`exit_code == 124`).
    RuntimeTimeout,
    /// Guest stopped unexpectedly with a hypervisor/kernel error or failed start.
    GuestCrash,
    /// Helper process disappeared, crashed, or tripped parent-loss supervision.
    HelperLost,
    /// Frozen protected session exceeded `max_freeze_duration_secs`, hung in
    /// `Freezing`/`Thawing`, or failed to thaw cleanly.
    FreezeAbandoned,
}

impl DarwinVmTeardownClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NormalExit => "normal_exit",
            Self::OperatorCancellation => "operator_cancellation",
            Self::RuntimeTimeout => "runtime_timeout",
            Self::GuestCrash => "guest_crash",
            Self::HelperLost => "helper_lost",
            Self::FreezeAbandoned => "freeze_abandoned",
        }
    }

    pub fn from_wire_str(value: &str) -> Result<Self> {
        match value {
            "normal_exit" => Ok(Self::NormalExit),
            "operator_cancellation" => Ok(Self::OperatorCancellation),
            "runtime_timeout" => Ok(Self::RuntimeTimeout),
            "guest_crash" => Ok(Self::GuestCrash),
            "helper_lost" => Ok(Self::HelperLost),
            "freeze_abandoned" => Ok(Self::FreezeAbandoned),
            other => bail!("unsupported Darwin VM teardown_class '{other}'"),
        }
    }

    /// Classifies a completed helper lifecycle event and exit status into one
    /// of the six teardown classes, failing closed on contradictory claims
    /// (such as claiming `normal_exit` alongside a non-zero exit status).
    pub fn classify_helper_outcome(
        stopped_event: Option<&DarwinVmLifecycleEvent>,
        exit_code: i32,
    ) -> Result<Self> {
        let Some(event) = stopped_event else {
            return Ok(Self::HelperLost);
        };
        ensure!(
            event.schema_version == DARWIN_VM_SCHEMA_VERSION && event.event == "stopped",
            "teardown classification requires a schema v1 'stopped' lifecycle event"
        );
        if let Some(raw_class) = event.teardown_class.as_deref() {
            let parsed = Self::from_wire_str(raw_class)?;
            if parsed == Self::NormalExit {
                ensure!(
                    exit_code == 0,
                    "helper claimed teardown_class='normal_exit' with non-zero exit_code {exit_code}"
                );
            }
            return Ok(parsed);
        }
        let reason = event.reason.as_deref().unwrap_or_default();
        if reason.contains("freeze_deadline_exceeded")
            || reason.contains("freeze_abandoned")
            || reason.contains("thaw_failed")
        {
            return Ok(Self::FreezeAbandoned);
        }
        if reason.contains("parent_exited") || reason.contains("parent_already_exited") {
            return Ok(Self::HelperLost);
        }
        if reason.contains("max_runtime_exceeded") || exit_code == 124 {
            return Ok(Self::RuntimeTimeout);
        }
        if reason.contains("sigterm")
            || reason.contains("sigint")
            || exit_code == 143
            || exit_code == 130
        {
            return Ok(Self::OperatorCancellation);
        }
        if exit_code == 0 && reason == "guest_stopped" {
            return Ok(Self::NormalExit);
        }
        Ok(Self::GuestCrash)
    }

    /// Reconciles the teardown class originally requested by the host against
    /// the class actually observed from the helper's `stopped` event / exit
    /// code, preventing wedged teardowns on legitimate escalations while still
    /// refusing contradictory claims fail-closed.
    ///
    /// Precedence & reconciliation rules:
    /// - Exact match (`requested == observed`) -> `requested`.
    /// - Observed `HelperLost` (watchdog `_exit`, `SIGKILL`, or parent-loss)
    ///   or `GuestCrash` always escalates and wins over the requested class.
    /// - Host-initiated `FreezeAbandoned` or `RuntimeTimeout` accepts helper
    ///   `OperatorCancellation` (because the host stops a hung/timed-out helper
    ///   via `SIGTERM`/`SIGINT`) while preserving the host's root class.
    /// - Contradictory downgrades or unrelated mismatches (e.g. helper claiming
    ///   `NormalExit` when the host requested `FreezeAbandoned`, `RuntimeTimeout`,
    ///   `OperatorCancellation`, `GuestCrash`, or `HelperLost`) fail closed.
    pub fn reconcile(requested: Self, observed: Self) -> Result<Self> {
        if requested == observed {
            return Ok(requested);
        }
        match (requested, observed) {
            (_, Self::HelperLost) => Ok(Self::HelperLost),
            (_, Self::GuestCrash) => Ok(Self::GuestCrash),
            (Self::FreezeAbandoned, Self::OperatorCancellation) => Ok(Self::FreezeAbandoned),
            (Self::RuntimeTimeout, Self::OperatorCancellation) => Ok(Self::RuntimeTimeout),
            _ => bail!(
                "helper teardown outcome '{}' contradicts active teardown class '{}'",
                observed.as_str(),
                requested.as_str()
            ),
        }
    }
}

/// Bounded policy governing protected-session freeze/thaw behavior.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DarwinVmFreezePolicy {
    pub max_freeze_duration_secs: u64,
    pub max_freeze_transition_secs: u64,
    pub max_freeze_cycles: u32,
}

impl Default for DarwinVmFreezePolicy {
    fn default() -> Self {
        Self {
            max_freeze_duration_secs: 300,
            max_freeze_transition_secs: DARWIN_VM_DEFAULT_FREEZE_TRANSITION_SECS,
            max_freeze_cycles: 4,
        }
    }
}

impl DarwinVmFreezePolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=DARWIN_VM_MAX_FREEZE_DURATION_SECS).contains(&self.max_freeze_duration_secs),
            "max_freeze_duration_secs {} outside bounds (1..={DARWIN_VM_MAX_FREEZE_DURATION_SECS})",
            self.max_freeze_duration_secs
        );
        ensure!(
            (1..=DARWIN_VM_MAX_FREEZE_TRANSITION_SECS).contains(&self.max_freeze_transition_secs),
            "max_freeze_transition_secs {} outside bounds (1..={DARWIN_VM_MAX_FREEZE_TRANSITION_SECS})",
            self.max_freeze_transition_secs
        );
        ensure!(
            (1..=DARWIN_VM_MAX_FREEZE_CYCLES).contains(&self.max_freeze_cycles),
            "max_freeze_cycles {} outside bounds (1..={DARWIN_VM_MAX_FREEZE_CYCLES})",
            self.max_freeze_cycles
        );
        Ok(())
    }
}

/// Immutable receipt sealed exactly once after every mandatory teardown barrier
/// (`VmStopped` -> `HelperReaped` -> `EphemeralSeedDestroyed`) has succeeded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DarwinVmTeardownReceipt {
    pub schema_version: u32,
    pub incarnation_id: String,
    pub requested_teardown_class: DarwinVmTeardownClass,
    pub observed_helper_class: DarwinVmTeardownClass,
    pub teardown_class: DarwinVmTeardownClass,
    pub helper_pid: u32,
    pub exit_code: i32,
    pub freeze_cycles_completed: u32,
    pub firewall_policy_sha256: String,
    pub seed_destruction: SeedDestructionProof,
    pub sealed_at_unix_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TeardownProgress {
    requested_class: DarwinVmTeardownClass,
    observed_helper_class: Option<DarwinVmTeardownClass>,
    class: DarwinVmTeardownClass,
    vm_stopped: bool,
    exit_code: Option<i32>,
    helper_reaped_pid: Option<u32>,
    seed_destruction: Option<SeedDestructionProof>,
}

/// Monotonic session lifecycle state for a single Darwin VM incarnation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DarwinVmSessionState {
    Initialized,
    Booting,
    Running,
    Freezing {
        freeze_nonce_hex: String,
        requested_at_unix_secs: u64,
    },
    Frozen {
        freeze_nonce_hex: String,
        frozen_at_unix_secs: u64,
        state_digest_hex: String,
    },
    Thawing {
        freeze_nonce_hex: String,
        requested_at_unix_secs: u64,
    },
    TearingDown {
        class: DarwinVmTeardownClass,
    },
    Terminated {
        class: DarwinVmTeardownClass,
    },
}

/// Strict host custodian state machine governing one Darwin VM incarnation
/// from launch through protected freeze/thaw cycles and ordered 6-class teardown.
#[derive(Clone, Debug)]
pub struct DarwinVmSessionMachine {
    incarnation_id: String,
    firewall_policy_sha256: String,
    ephemeral_shred_root: String,
    freeze_policy: DarwinVmFreezePolicy,
    state: DarwinVmSessionState,
    freeze_cycles_completed: u32,
    used_freeze_nonces: BTreeSet<String>,
    teardown: Option<TeardownProgress>,
    receipt: Option<DarwinVmTeardownReceipt>,
}

impl DarwinVmSessionMachine {
    pub fn new(
        incarnation_id: String,
        firewall_policy_sha256: String,
        ephemeral_shred_root: String,
        freeze_policy: DarwinVmFreezePolicy,
    ) -> Result<Self> {
        validate_non_empty_token(&incarnation_id, "session.incarnation_id")?;
        validate_sha256_hex(&firewall_policy_sha256, "session.firewall_policy_sha256")?;
        let normalized_shred_root = ephemeral_shred_root.trim_end_matches('/').to_owned();
        ensure!(
            normalized_shred_root.starts_with('/') && normalized_shred_root.len() > 1,
            "session.ephemeral_shred_root must be a canonical non-root absolute path"
        );
        freeze_policy.validate()?;
        Ok(Self {
            incarnation_id,
            firewall_policy_sha256,
            ephemeral_shred_root: normalized_shred_root,
            freeze_policy,
            state: DarwinVmSessionState::Initialized,
            freeze_cycles_completed: 0,
            used_freeze_nonces: BTreeSet::new(),
            teardown: None,
            receipt: None,
        })
    }

    pub fn state(&self) -> &DarwinVmSessionState {
        &self.state
    }

    pub fn freeze_cycles_completed(&self) -> u32 {
        self.freeze_cycles_completed
    }

    pub fn teardown_receipt(&self) -> Option<&DarwinVmTeardownReceipt> {
        self.receipt.as_ref()
    }

    pub fn mark_booting(&mut self) -> Result<()> {
        ensure!(
            self.state == DarwinVmSessionState::Initialized,
            "cannot transition to Booting from {:?}",
            self.state
        );
        self.state = DarwinVmSessionState::Booting;
        Ok(())
    }

    pub fn mark_running(&mut self) -> Result<()> {
        ensure!(
            self.state == DarwinVmSessionState::Booting,
            "cannot transition to Running from {:?}",
            self.state
        );
        self.state = DarwinVmSessionState::Running;
        Ok(())
    }

    /// Initiates a protected freeze from `Running`, enforcing `max_freeze_cycles`
    /// and single-use 256-bit freeze nonces.
    pub fn request_freeze(&mut self, freeze_nonce_hex: String, now_unix_secs: u64) -> Result<()> {
        ensure!(
            self.state == DarwinVmSessionState::Running,
            "cannot request freeze from state {:?}",
            self.state
        );
        ensure!(
            self.freeze_cycles_completed < self.freeze_policy.max_freeze_cycles,
            "freeze cycle cap ({}) reached for incarnation '{}'",
            self.freeze_policy.max_freeze_cycles,
            self.incarnation_id
        );
        validate_sha256_hex(&freeze_nonce_hex, "freeze_nonce_hex")?;
        ensure!(
            self.used_freeze_nonces.insert(freeze_nonce_hex.clone()),
            "freeze_nonce_hex must be unique across freeze/thaw cycles"
        );
        self.state = DarwinVmSessionState::Freezing {
            freeze_nonce_hex,
            requested_at_unix_secs: now_unix_secs,
        };
        Ok(())
    }

    /// Confirms that the guest/helper paused the VM and recorded a state digest.
    pub fn confirm_frozen(
        &mut self,
        freeze_nonce_hex: &str,
        state_digest_hex: String,
        now_unix_secs: u64,
    ) -> Result<()> {
        let DarwinVmSessionState::Freezing {
            freeze_nonce_hex: expected_nonce,
            requested_at_unix_secs,
        } = &self.state
        else {
            bail!("cannot confirm freeze from state {:?}", self.state);
        };
        ensure!(
            freeze_nonce_hex == expected_nonce,
            "confirm_frozen nonce does not match pending freeze request"
        );
        ensure!(
            now_unix_secs >= *requested_at_unix_secs,
            "freeze confirmation timestamp moved backwards"
        );
        if now_unix_secs.saturating_sub(*requested_at_unix_secs)
            >= self.freeze_policy.max_freeze_transition_secs
        {
            self.begin_teardown(DarwinVmTeardownClass::FreezeAbandoned)?;
            bail!(
                "freeze transition for '{}' exceeded max_freeze_transition_secs ({}); escalated to freeze_abandoned",
                self.incarnation_id,
                self.freeze_policy.max_freeze_transition_secs
            );
        }
        validate_sha256_hex(&state_digest_hex, "state_digest_hex")?;
        self.state = DarwinVmSessionState::Frozen {
            freeze_nonce_hex: expected_nonce.clone(),
            frozen_at_unix_secs: now_unix_secs,
            state_digest_hex,
        };
        Ok(())
    }

    /// Enforces freeze deadlines across `Freezing`, `Frozen`, and `Thawing`,
    /// using `>=` semantics matching `Helper.swift`'s timer expiration.
    pub fn enforce_freeze_deadline(&mut self, now_unix_secs: u64) -> Result<bool> {
        let expired = match &self.state {
            DarwinVmSessionState::Freezing {
                requested_at_unix_secs,
                ..
            }
            | DarwinVmSessionState::Thawing {
                requested_at_unix_secs,
                ..
            } => {
                now_unix_secs.saturating_sub(*requested_at_unix_secs)
                    >= self.freeze_policy.max_freeze_transition_secs
            }
            DarwinVmSessionState::Frozen {
                frozen_at_unix_secs,
                ..
            } => {
                now_unix_secs.saturating_sub(*frozen_at_unix_secs)
                    >= self.freeze_policy.max_freeze_duration_secs
            }
            _ => false,
        };
        if expired {
            self.begin_teardown(DarwinVmTeardownClass::FreezeAbandoned)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Requests a verified thaw from `Frozen`, enforcing the matching freeze
    /// nonce and bounded freeze deadline (`>=`, matching `Helper.swift`).
    pub fn request_thaw(&mut self, freeze_nonce_hex: &str, now_unix_secs: u64) -> Result<()> {
        let DarwinVmSessionState::Frozen {
            freeze_nonce_hex: expected_nonce,
            frozen_at_unix_secs,
            ..
        } = &self.state
        else {
            bail!("cannot request thaw from state {:?}", self.state);
        };
        ensure!(
            now_unix_secs >= *frozen_at_unix_secs,
            "thaw request timestamp moved backwards"
        );
        if now_unix_secs.saturating_sub(*frozen_at_unix_secs)
            >= self.freeze_policy.max_freeze_duration_secs
        {
            self.begin_teardown(DarwinVmTeardownClass::FreezeAbandoned)?;
            bail!(
                "frozen session '{}' reached max_freeze_duration_secs ({}); escalated to freeze_abandoned teardown",
                self.incarnation_id,
                self.freeze_policy.max_freeze_duration_secs
            );
        }
        ensure!(
            freeze_nonce_hex == expected_nonce,
            "request_thaw nonce does not match frozen session nonce"
        );
        self.state = DarwinVmSessionState::Thawing {
            freeze_nonce_hex: expected_nonce.clone(),
            requested_at_unix_secs: now_unix_secs,
        };
        Ok(())
    }

    /// Confirms that the helper/guest resumed the VM back into `Running`.
    pub fn confirm_thawed(&mut self, freeze_nonce_hex: &str, now_unix_secs: u64) -> Result<()> {
        let DarwinVmSessionState::Thawing {
            freeze_nonce_hex: expected_nonce,
            requested_at_unix_secs,
        } = &self.state
        else {
            bail!("cannot confirm thaw from state {:?}", self.state);
        };
        ensure!(
            freeze_nonce_hex == expected_nonce,
            "confirm_thawed nonce does not match pending thaw request"
        );
        ensure!(
            now_unix_secs >= *requested_at_unix_secs,
            "thaw confirmation timestamp moved backwards"
        );
        if now_unix_secs.saturating_sub(*requested_at_unix_secs)
            >= self.freeze_policy.max_freeze_transition_secs
        {
            self.begin_teardown(DarwinVmTeardownClass::FreezeAbandoned)?;
            bail!(
                "thaw transition for '{}' exceeded max_freeze_transition_secs ({}); escalated to freeze_abandoned",
                self.incarnation_id,
                self.freeze_policy.max_freeze_transition_secs
            );
        }
        self.freeze_cycles_completed = self
            .freeze_cycles_completed
            .checked_add(1)
            .context("freeze cycle counter overflow")?;
        self.state = DarwinVmSessionState::Running;
        Ok(())
    }

    /// Enters `TearingDown` with an immutable root [`DarwinVmTeardownClass`].
    pub fn begin_teardown(&mut self, class: DarwinVmTeardownClass) -> Result<()> {
        match self.state {
            DarwinVmSessionState::TearingDown { .. } | DarwinVmSessionState::Terminated { .. } => {
                bail!(
                    "cannot begin teardown ({}) from state {:?}",
                    class.as_str(),
                    self.state
                );
            }
            _ => {}
        }
        self.teardown = Some(TeardownProgress {
            requested_class: class,
            observed_helper_class: None,
            class,
            vm_stopped: false,
            exit_code: None,
            helper_reaped_pid: None,
            seed_destruction: None,
        });
        self.state = DarwinVmSessionState::TearingDown { class };
        Ok(())
    }

    /// Barrier 1: records that the guest VM stopped and reconciles the helper's
    /// reported lifecycle outcome (`stopped_event`, `exit_code`) against the
    /// teardown class entered at `begin_teardown`.
    pub fn record_vm_stopped(
        &mut self,
        stopped_event: Option<&DarwinVmLifecycleEvent>,
        exit_code: i32,
    ) -> Result<DarwinVmTeardownClass> {
        ensure!(
            matches!(self.state, DarwinVmSessionState::TearingDown { .. }),
            "record_vm_stopped requires active TearingDown state (got {:?})",
            self.state
        );
        let observed_class =
            DarwinVmTeardownClass::classify_helper_outcome(stopped_event, exit_code)?;
        let progress = self
            .teardown
            .as_mut()
            .context("record_vm_stopped requires active TearingDown state")?;
        ensure!(
            !progress.vm_stopped,
            "vm_stopped teardown barrier already recorded"
        );
        let effective_class =
            DarwinVmTeardownClass::reconcile(progress.requested_class, observed_class)?;
        progress.observed_helper_class = Some(observed_class);
        progress.class = effective_class;
        progress.vm_stopped = true;
        progress.exit_code = Some(exit_code);
        self.state = DarwinVmSessionState::TearingDown {
            class: effective_class,
        };
        Ok(effective_class)
    }

    /// Barrier 2: records that the helper process PID has been reaped.
    pub fn record_helper_reaped(&mut self, helper_pid: u32) -> Result<()> {
        ensure!(
            matches!(self.state, DarwinVmSessionState::TearingDown { .. }),
            "record_helper_reaped requires active TearingDown state"
        );
        ensure!(helper_pid > 0, "helper_pid must be positive");
        let progress = self
            .teardown
            .as_mut()
            .context("record_helper_reaped requires active TearingDown state")?;
        ensure!(
            progress.vm_stopped,
            "cannot record helper_reaped before vm_stopped barrier"
        );
        ensure!(
            progress.helper_reaped_pid.is_none(),
            "helper_reaped teardown barrier already recorded"
        );
        progress.helper_reaped_pid = Some(helper_pid);
        Ok(())
    }

    /// Barrier 3: records a sealed [`SeedDestructionProof`] produced by
    /// `verify_ephemeral_seed_destruction` (or `verify_ephemeral_seed_destruction_after_helper_loss`
    /// strictly when the observed helper outcome was `HelperLost`) and enforces
    /// exact binding to this session's `incarnation_id` and `ephemeral_shred_root`.
    pub fn record_seed_destroyed(&mut self, proof: SeedDestructionProof) -> Result<()> {
        ensure!(
            matches!(self.state, DarwinVmSessionState::TearingDown { .. }),
            "record_seed_destroyed requires active TearingDown state"
        );
        ensure!(
            proof.incarnation_id() == self.incarnation_id,
            "seed destruction proof incarnation '{}' does not match session '{}'",
            proof.incarnation_id(),
            self.incarnation_id
        );
        ensure!(
            proof.shred_root() == self.ephemeral_shred_root,
            "seed destruction proof shred_root '{}' does not match session '{}'",
            proof.shred_root(),
            self.ephemeral_shred_root
        );
        ensure!(
            proof.expected_count() > 0
                && proof.verified_absent_paths().len() == proof.expected_count(),
            "seed destruction proof failed completeness invariants"
        );
        let progress = self
            .teardown
            .as_mut()
            .context("record_seed_destroyed requires active TearingDown state")?;
        ensure!(
            progress.helper_reaped_pid.is_some(),
            "cannot record seed_destroyed before helper_reaped barrier"
        );
        ensure!(
            progress.seed_destruction.is_none(),
            "seed_destroyed teardown barrier already recorded"
        );
        if proof.helper_confirmed_shred() {
            ensure!(
                proof.reported_shredded_count() >= proof.expected_count(),
                "seed destruction proof reported fewer shredded files than expected"
            );
        } else {
            ensure!(
                progress.observed_helper_class == Some(DarwinVmTeardownClass::HelperLost),
                "host-only seed destruction proof without helper confirmation is only permitted for helper_lost teardowns"
            );
        }
        progress.seed_destruction = Some(proof);
        Ok(())
    }

    /// Barrier 4: seals the immutable [`DarwinVmTeardownReceipt`] exactly once
    /// and transitions the session to `Terminated`. Fails closed if any earlier
    /// barrier is missing OR if already sealed.
    pub fn seal_teardown_receipt(
        &mut self,
        sealed_at_unix_secs: u64,
    ) -> Result<DarwinVmTeardownReceipt> {
        ensure!(
            matches!(self.state, DarwinVmSessionState::TearingDown { .. })
                && self.receipt.is_none(),
            "teardown receipt can only be sealed once from TearingDown (current state: {:?})",
            self.state
        );
        ensure!(
            sealed_at_unix_secs > 0,
            "sealed_at_unix_secs must be positive"
        );
        let progress = self
            .teardown
            .as_ref()
            .context("cannot seal teardown receipt without active teardown")?;
        ensure!(
            progress.vm_stopped,
            "cannot seal teardown receipt before vm_stopped barrier"
        );
        let exit_code = progress
            .exit_code
            .context("missing exit_code in teardown progress")?;
        let helper_pid = progress
            .helper_reaped_pid
            .context("cannot seal teardown receipt before helper_reaped barrier")?;
        let seed_destruction = progress
            .seed_destruction
            .clone()
            .context("cannot seal teardown receipt before seed_destroyed barrier")?;
        let observed_helper_class = progress
            .observed_helper_class
            .context("missing observed_helper_class in teardown progress")?;
        let receipt = DarwinVmTeardownReceipt {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            incarnation_id: self.incarnation_id.clone(),
            requested_teardown_class: progress.requested_class,
            observed_helper_class,
            teardown_class: progress.class,
            helper_pid,
            exit_code,
            freeze_cycles_completed: self.freeze_cycles_completed,
            firewall_policy_sha256: self.firewall_policy_sha256.clone(),
            seed_destruction,
            sealed_at_unix_secs,
        };
        self.state = DarwinVmSessionState::Terminated {
            class: progress.class,
        };
        self.receipt = Some(receipt.clone());
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHRED_ROOT: &str = "/private/var/tmp/mars-vm/run-1";

    fn sample_proof(incarnation_id: &str) -> SeedDestructionProof {
        SeedDestructionProof::for_test(
            incarnation_id,
            SAMPLE_SHRED_ROOT,
            vec![format!("{SAMPLE_SHRED_ROOT}/seed.img")],
            1,
            true,
        )
    }

    fn helper_loss_proof(incarnation_id: &str) -> SeedDestructionProof {
        SeedDestructionProof::for_test(
            incarnation_id,
            SAMPLE_SHRED_ROOT,
            vec![format!("{SAMPLE_SHRED_ROOT}/seed.img")],
            0,
            false,
        )
    }

    fn stopped_event(reason: &str, class: &str) -> DarwinVmLifecycleEvent {
        DarwinVmLifecycleEvent {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            event: "stopped".to_owned(),
            architecture: "arm64".to_owned(),
            network_profile: "none".to_owned(),
            reason: Some(reason.to_owned()),
            shredded_files: Some(1),
            teardown_class: Some(class.to_owned()),
        }
    }

    #[test]
    fn six_class_teardown_classifier_maps_all_six_classes_and_rejects_contradictions() -> Result<()>
    {
        assert_eq!(
            DarwinVmTeardownClass::classify_helper_outcome(
                Some(&stopped_event("guest_stopped", "normal_exit")),
                0,
            )?,
            DarwinVmTeardownClass::NormalExit
        );
        assert_eq!(
            DarwinVmTeardownClass::classify_helper_outcome(
                Some(&stopped_event("sigterm", "operator_cancellation")),
                143,
            )?,
            DarwinVmTeardownClass::OperatorCancellation
        );
        assert_eq!(
            DarwinVmTeardownClass::classify_helper_outcome(
                Some(&stopped_event("max_runtime_exceeded", "runtime_timeout")),
                124,
            )?,
            DarwinVmTeardownClass::RuntimeTimeout
        );
        assert_eq!(
            DarwinVmTeardownClass::classify_helper_outcome(
                Some(&stopped_event("vm stopped with error", "guest_crash")),
                1,
            )?,
            DarwinVmTeardownClass::GuestCrash
        );
        assert_eq!(
            DarwinVmTeardownClass::classify_helper_outcome(None, 9)?,
            DarwinVmTeardownClass::HelperLost
        );
        assert_eq!(
            DarwinVmTeardownClass::classify_helper_outcome(
                Some(&stopped_event(
                    "freeze_deadline_exceeded",
                    "freeze_abandoned"
                )),
                125,
            )?,
            DarwinVmTeardownClass::FreezeAbandoned
        );

        assert!(DarwinVmTeardownClass::classify_helper_outcome(
            Some(&stopped_event("guest_stopped", "normal_exit")),
            1,
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn freeze_thaw_state_machine_enforces_all_deadlines_binding_and_one_shot_seal() -> Result<()> {
        let mut machine = DarwinVmSessionMachine::new(
            "inc-session-1".to_owned(),
            "c".repeat(SHA256_HEX_LEN),
            SAMPLE_SHRED_ROOT.to_owned(),
            DarwinVmFreezePolicy {
                max_freeze_duration_secs: 60,
                max_freeze_transition_secs: 15,
                max_freeze_cycles: 2,
            },
        )?;
        assert!(machine.mark_running().is_err());
        assert!(machine.request_freeze("1".repeat(64), 100).is_err());

        machine.mark_booting()?;
        machine.mark_running()?;

        // Cycle 1: Freeze -> Frozen -> Thaw -> Running.
        let nonce1 = "1".repeat(64);
        machine.request_freeze(nonce1.clone(), 100)?;
        assert!(!machine.enforce_freeze_deadline(110)?);
        assert!(machine
            .confirm_frozen(&"2".repeat(64), "d".repeat(64), 101)
            .is_err());
        machine.confirm_frozen(&nonce1, "d".repeat(64), 101)?;
        assert!(!machine.enforce_freeze_deadline(160)?);
        assert!(machine.request_thaw(&"2".repeat(64), 160).is_err());
        machine.request_thaw(&nonce1, 160)?;
        machine.confirm_thawed(&nonce1, 165)?;
        assert_eq!(machine.freeze_cycles_completed(), 1);
        assert_eq!(*machine.state(), DarwinVmSessionState::Running);

        // Reusing nonce1 fails closed.
        assert!(machine.request_freeze(nonce1, 170).is_err());

        // Cycle 2: exact >= boundary (frozen_at=201, now=261 -> elapsed=60 >= 60) escalates!
        let nonce2 = "2".repeat(64);
        machine.request_freeze(nonce2.clone(), 200)?;
        machine.confirm_frozen(&nonce2, "e".repeat(64), 201)?;
        assert!(machine.request_thaw(&nonce2, 261).is_err());
        assert_eq!(
            *machine.state(),
            DarwinVmSessionState::TearingDown {
                class: DarwinVmTeardownClass::FreezeAbandoned
            }
        );

        // Contradictory helper outcome (e.g. claiming normal_exit) fails closed.
        assert!(machine
            .record_vm_stopped(Some(&stopped_event("guest_stopped", "normal_exit")), 0)
            .is_err());
        // Out-of-order barriers fail closed.
        assert!(machine.record_helper_reaped(4242).is_err());
        assert!(machine
            .record_seed_destroyed(sample_proof("inc-session-1"))
            .is_err());
        assert!(machine.seal_teardown_receipt(305).is_err());

        // Matching helper outcome + strict ordered barriers succeed.
        let freeze_ev = stopped_event("freeze_deadline_exceeded", "freeze_abandoned");
        assert_eq!(
            machine.record_vm_stopped(Some(&freeze_ev), 125)?,
            DarwinVmTeardownClass::FreezeAbandoned
        );
        assert!(machine.seal_teardown_receipt(305).is_err());
        machine.record_helper_reaped(4242)?;
        assert!(machine.seal_teardown_receipt(305).is_err());
        // Proof bound to a different incarnation or shred_root fails closed.
        assert!(machine
            .record_seed_destroyed(sample_proof("inc-other-session"))
            .is_err());
        assert!(machine
            .record_seed_destroyed(SeedDestructionProof::for_test(
                "inc-session-1",
                "/private/var/tmp/mars-vm/other-run",
                vec!["/private/var/tmp/mars-vm/other-run/seed.img".to_owned()],
                1,
                true,
            ))
            .is_err());
        // Helper-loss fallback proof is rejected when helper was not HelperLost.
        assert!(machine
            .record_seed_destroyed(helper_loss_proof("inc-session-1"))
            .is_err());
        machine.record_seed_destroyed(sample_proof("inc-session-1"))?;
        let receipt = machine.seal_teardown_receipt(305)?;
        assert_eq!(
            receipt.requested_teardown_class,
            DarwinVmTeardownClass::FreezeAbandoned
        );
        assert_eq!(
            receipt.observed_helper_class,
            DarwinVmTeardownClass::FreezeAbandoned
        );
        assert_eq!(
            receipt.teardown_class,
            DarwinVmTeardownClass::FreezeAbandoned
        );
        assert_eq!(receipt.helper_pid, 4242);
        assert_eq!(receipt.exit_code, 125);
        assert_eq!(receipt.freeze_cycles_completed, 1);
        assert_eq!(
            *machine.state(),
            DarwinVmSessionState::Terminated {
                class: DarwinVmTeardownClass::FreezeAbandoned
            }
        );
        // One-shot immutability: resealing MUST fail closed.
        assert!(machine.seal_teardown_receipt(999).is_err());
        assert_eq!(machine.teardown_receipt().unwrap().sealed_at_unix_secs, 305);

        // Transition timeout on hung Freezing escalates to FreezeAbandoned AND reconciles
        // cleanly when the host sends SIGTERM (helper reports operator_cancellation/143).
        let mut hung_freeze = DarwinVmSessionMachine::new(
            "inc-hung-freeze".to_owned(),
            "c".repeat(SHA256_HEX_LEN),
            SAMPLE_SHRED_ROOT.to_owned(),
            DarwinVmFreezePolicy {
                max_freeze_duration_secs: 60,
                max_freeze_transition_secs: 10,
                max_freeze_cycles: 2,
            },
        )?;
        hung_freeze.mark_booting()?;
        hung_freeze.mark_running()?;
        hung_freeze.request_freeze("3".repeat(64), 100)?;
        assert!(hung_freeze.enforce_freeze_deadline(110)?);
        let sigterm_ev = stopped_event("sigterm", "operator_cancellation");
        assert_eq!(
            hung_freeze.record_vm_stopped(Some(&sigterm_ev), 143)?,
            DarwinVmTeardownClass::FreezeAbandoned
        );
        hung_freeze.record_helper_reaped(5001)?;
        hung_freeze.record_seed_destroyed(sample_proof("inc-hung-freeze"))?;
        let hung_receipt = hung_freeze.seal_teardown_receipt(115)?;
        assert_eq!(
            hung_receipt.requested_teardown_class,
            DarwinVmTeardownClass::FreezeAbandoned
        );
        assert_eq!(
            hung_receipt.observed_helper_class,
            DarwinVmTeardownClass::OperatorCancellation
        );
        assert_eq!(
            hung_receipt.teardown_class,
            DarwinVmTeardownClass::FreezeAbandoned
        );

        // Watchdog _exit (no stopped event -> HelperLost) during OperatorCancellation escalates
        // cleanly to HelperLost and accepts host-only lstat seed destruction proof.
        let mut watchdog_cancel = DarwinVmSessionMachine::new(
            "inc-watchdog".to_owned(),
            "c".repeat(SHA256_HEX_LEN),
            SAMPLE_SHRED_ROOT.to_owned(),
            DarwinVmFreezePolicy::default(),
        )?;
        watchdog_cancel.mark_booting()?;
        watchdog_cancel.mark_running()?;
        watchdog_cancel.begin_teardown(DarwinVmTeardownClass::OperatorCancellation)?;
        assert_eq!(
            watchdog_cancel.record_vm_stopped(None, 143)?,
            DarwinVmTeardownClass::HelperLost
        );
        assert_eq!(
            *watchdog_cancel.state(),
            DarwinVmSessionState::TearingDown {
                class: DarwinVmTeardownClass::HelperLost
            }
        );
        watchdog_cancel.record_helper_reaped(5002)?;
        watchdog_cancel.record_seed_destroyed(helper_loss_proof("inc-watchdog"))?;
        let wd_receipt = watchdog_cancel.seal_teardown_receipt(120)?;
        assert_eq!(
            wd_receipt.requested_teardown_class,
            DarwinVmTeardownClass::OperatorCancellation
        );
        assert_eq!(
            wd_receipt.observed_helper_class,
            DarwinVmTeardownClass::HelperLost
        );
        assert_eq!(wd_receipt.teardown_class, DarwinVmTeardownClass::HelperLost);

        // GuestCrash racing with OperatorCancellation escalates to GuestCrash.
        let mut crash_race = DarwinVmSessionMachine::new(
            "inc-crash-race".to_owned(),
            "c".repeat(SHA256_HEX_LEN),
            SAMPLE_SHRED_ROOT.to_owned(),
            DarwinVmFreezePolicy::default(),
        )?;
        crash_race.mark_booting()?;
        crash_race.mark_running()?;
        crash_race.begin_teardown(DarwinVmTeardownClass::OperatorCancellation)?;
        let crash_ev = stopped_event("vm stopped with error", "guest_crash");
        assert_eq!(
            crash_race.record_vm_stopped(Some(&crash_ev), 1)?,
            DarwinVmTeardownClass::GuestCrash
        );
        Ok(())
    }
}
