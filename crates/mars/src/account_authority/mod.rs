//! Thin MARS consumer for Coding Agent Manager selected-account authority.

use std::collections::BTreeMap;
use std::sync::Mutex;

#[cfg(any(target_os = "linux", test))]
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

pub(crate) mod authority_socket_config;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod auto_selection;
#[cfg(target_os = "linux")]
pub(crate) mod claude;
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
mod claude_readiness;
#[cfg(target_os = "linux")]
pub(crate) use coding_agent_manager_lib::account_authority::claude_credential;
#[cfg(target_os = "linux")]
pub(crate) mod codex;
#[cfg(target_os = "linux")]
pub(crate) mod cursor;
#[cfg(target_os = "linux")]
pub(crate) mod gemini;
#[cfg(target_os = "linux")]
pub(crate) mod grok;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod managed_home;
#[cfg(target_os = "linux")]
pub(crate) mod selected_launch;
#[cfg(target_os = "linux")]
pub(crate) mod socket_client;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const GROK_CLI_PROVIDER_ID: &str = "grok-cli";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const CLAUDE_CODE_PROVIDER_ID: &str = "claude-code";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const GEMINI_CLI_PROVIDER_ID: &str = "gemini-cli";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const CURSOR_PROVIDER_ID: &str = "cursor";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const VIBE_CLI_PROVIDER_ID: &str = "vibe-cli";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const ANTIGRAVITY_CLI_PROVIDER_ID: &str = "antigravity-cli";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const DEEPSEEK_CLI_PROVIDER_ID: &str = "deepseek-cli";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const GITHUB_COPILOT_PROVIDER_ID: &str = "github-copilot";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const OPENCODE_CLI_PROVIDER_ID: &str = "opencode-cli";
pub const FIREWORKS_NEXUS_PROVIDER_ID: &str = "fireworks-nexus";

#[cfg(target_os = "linux")]
pub(crate) const CODEX_CLI_PROVIDER_ID: &str = "codex-cli";

/// The selected CAM identity, never a credential or an ambient-home assertion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FrozenCodexSelectedBinding {
    /// Socket observed at admission; absence means the local registry was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_socket: Option<std::path::PathBuf>,
    pub authority_id: String,
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
}

/// The admitted auth source for a run, including explicit unmanaged admission.
/// A missing selection from a configured socket is always a refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CodexRunAccountBinding {
    // Portable launch/pricing contracts match these states; only Linux admits them.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Missing,
    /// No socket or local selection was configured when this run was admitted.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    LocalAuth,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Selected(FrozenCodexSelectedBinding),
}

#[cfg(target_os = "linux")]
impl FrozenCodexSelectedBinding {
    pub(crate) fn to_selected_binding(
        &self,
    ) -> coding_agent_manager_lib::account_authority::SelectedAccountBinding {
        coding_agent_manager_lib::account_authority::SelectedAccountBinding {
            provider_id: self.provider_id.clone(),
            account_id: self.account_id.clone(),
            account_incarnation: self.account_incarnation.clone(),
            selection_revision: self.selection_revision,
        }
    }
}

static CODEX_RUN_ACCOUNT_BINDINGS: Mutex<BTreeMap<String, CodexRunAccountBinding>> =
    Mutex::new(BTreeMap::new());

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn record_observed_codex_selection(
    run_id: Option<&str>,
    provider_id: &str,
    authority_id: Option<String>,
    binding: Option<&coding_agent_manager_lib::account_authority::SelectedAccountBinding>,
) {
    record_codex_selection(run_id, provider_id, authority_id, binding, None, false);
}

#[cfg(target_os = "linux")]
pub(crate) fn record_observed_codex_selection_from_source(
    run_id: Option<&str>,
    provider_id: &str,
    authority_id: Option<String>,
    binding: Option<&coding_agent_manager_lib::account_authority::SelectedAccountBinding>,
    authority_socket: Option<&std::path::Path>,
) {
    record_codex_selection(
        run_id,
        provider_id,
        authority_id,
        binding,
        authority_socket,
        true,
    );
}

#[cfg(target_os = "linux")]
fn record_codex_selection(
    run_id: Option<&str>,
    provider_id: &str,
    authority_id: Option<String>,
    binding: Option<&coding_agent_manager_lib::account_authority::SelectedAccountBinding>,
    authority_socket: Option<&std::path::Path>,
    allow_local_auth: bool,
) {
    if provider_id != CODEX_CLI_PROVIDER_ID {
        return;
    }
    let Some(run_id) = run_id else { return };
    let frozen = match (authority_id, binding) {
        (Some(authority_id), Some(binding)) if binding.provider_id == CODEX_CLI_PROVIDER_ID => {
            CodexRunAccountBinding::Selected(FrozenCodexSelectedBinding {
                authority_socket: authority_socket.map(Into::into),
                authority_id,
                provider_id: binding.provider_id.clone(),
                account_id: binding.account_id.clone(),
                account_incarnation: binding.account_incarnation.clone(),
                selection_revision: binding.selection_revision,
            })
        }
        (None, None) if allow_local_auth && authority_socket.is_none() => {
            CodexRunAccountBinding::LocalAuth
        }
        _ => CodexRunAccountBinding::Missing,
    };
    // Re-observation cannot rewrite a running parent's identity or its children's identity.
    CODEX_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Codex run account binding lock")
        .entry(run_id.to_string())
        .or_insert(frozen);
}

/// Revalidation must use the same source admitted at observation. A removed
/// implicit installation must never turn a socket-bound run into local auth.
#[cfg(target_os = "linux")]
pub(crate) fn cam_socket_for_frozen_selection(
    frozen_socket: Option<&std::path::Path>,
) -> Result<Option<std::path::PathBuf>> {
    let configured = configured_cam_authority_socket();
    if frozen_socket.is_some() && configured.as_deref() != frozen_socket {
        return Err(anyhow!(
            "CAM authority socket configuration changed since selection observation; refusing local fallback"
        ));
    }
    Ok(configured)
}

/// Use the source admitted by scheduler observation when rechecking a selected
/// candidate before constructing its launch command.
#[cfg(target_os = "linux")]
pub(crate) fn cam_socket_for_run_selection(
    run_id: &str,
    provider_id: &str,
) -> Result<Option<std::path::PathBuf>> {
    let socket = match provider_id {
        CODEX_CLI_PROVIDER_ID => match codex_run_account_binding(run_id) {
            Some(CodexRunAccountBinding::Selected(frozen)) => frozen.authority_socket,
            _ => None,
        },
        GROK_CLI_PROVIDER_ID => {
            grok_run_account_binding(run_id).and_then(|frozen| frozen.authority_socket)
        }
        CLAUDE_CODE_PROVIDER_ID => {
            claude_run_account_binding(run_id).and_then(|frozen| frozen.authority_socket)
        }
        GEMINI_CLI_PROVIDER_ID => {
            gemini_run_account_binding(run_id).and_then(|frozen| frozen.authority_socket)
        }
        CURSOR_PROVIDER_ID => {
            cursor_run_account_binding(run_id).and_then(|frozen| frozen.authority_socket)
        }
        VIBE_CLI_PROVIDER_ID
        | ANTIGRAVITY_CLI_PROVIDER_ID
        | DEEPSEEK_CLI_PROVIDER_ID
        | GITHUB_COPILOT_PROVIDER_ID
        | OPENCODE_CLI_PROVIDER_ID
        | FIREWORKS_NEXUS_PROVIDER_ID => managed_home_run_account_binding(provider_id, run_id)
            .and_then(|frozen| frozen.authority_socket),
        _ => None,
    };
    cam_socket_for_frozen_selection(socket.as_deref())
}

pub(crate) fn codex_run_account_binding(run_id: &str) -> Option<CodexRunAccountBinding> {
    CODEX_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Codex run account binding lock")
        .get(run_id)
        .cloned()
}

#[cfg(test)]
pub(crate) fn install_pricing_account_fixture(run_id: &str, account_id: &str) {
    CODEX_RUN_ACCOUNT_BINDINGS.lock().unwrap().insert(
        run_id.to_string(),
        CodexRunAccountBinding::Selected(FrozenCodexSelectedBinding {
            authority_socket: None,
            authority_id: "synthetic-pricing-authority".to_string(),
            provider_id: "codex-cli".to_string(),
            account_id: account_id.to_string(),
            account_incarnation: "synthetic-pricing-incarnation".to_string(),
            selection_revision: 1,
        }),
    );
}

/// Non-secret selected binding recorded on MARS execution evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ManagedGrokAccountSelectionEvidence {
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
    /// Opaque CAM authority identity. Present whenever the frozen selection captured it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_id: Option<String>,
}

/// Non-secret Gemini selected binding recorded on MARS execution evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ManagedGeminiAccountSelectionEvidence {
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_id: Option<String>,
}

/// Frozen selected Grok binding admitted for selector observation and launch.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct FrozenGrokSelectedBinding {
    pub authority_socket: Option<std::path::PathBuf>,
    pub authority_id: Option<String>,
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
}

/// Frozen selected Claude binding admitted for selector observation and launch.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct FrozenClaudeSelectedBinding {
    pub authority_socket: Option<std::path::PathBuf>,
    pub authority_id: Option<String>,
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
}

impl FrozenClaudeSelectedBinding {
    #[cfg(target_os = "linux")]
    pub(crate) fn from_selected_binding(
        authority_id: Option<String>,
        binding: &coding_agent_manager_lib::account_authority::SelectedAccountBinding,
    ) -> Self {
        Self {
            authority_socket: None,
            authority_id,
            provider_id: binding.provider_id.clone(),
            account_id: binding.account_id.clone(),
            account_incarnation: binding.account_incarnation.clone(),
            selection_revision: binding.selection_revision,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn to_selected_binding(
        &self,
    ) -> coding_agent_manager_lib::account_authority::SelectedAccountBinding {
        coding_agent_manager_lib::account_authority::SelectedAccountBinding {
            provider_id: self.provider_id.clone(),
            account_id: self.account_id.clone(),
            account_incarnation: self.account_incarnation.clone(),
            selection_revision: self.selection_revision,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_selected_binding(
        &self,
        binding: &coding_agent_manager_lib::account_authority::SelectedAccountBinding,
    ) -> bool {
        self.provider_id == binding.provider_id
            && self.account_id == binding.account_id
            && self.account_incarnation == binding.account_incarnation
            && self.selection_revision == binding.selection_revision
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ManagedCursorAccountSelectionEvidence {
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct FrozenCursorSelectedBinding {
    pub authority_socket: Option<std::path::PathBuf>,
    pub authority_id: Option<String>,
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
}

impl FrozenCursorSelectedBinding {
    #[cfg(target_os = "linux")]
    pub(crate) fn from_selected_binding(
        authority_id: Option<String>,
        binding: &coding_agent_manager_lib::account_authority::SelectedAccountBinding,
    ) -> Self {
        Self {
            authority_socket: None,
            authority_id,
            provider_id: binding.provider_id.clone(),
            account_id: binding.account_id.clone(),
            account_incarnation: binding.account_incarnation.clone(),
            selection_revision: binding.selection_revision,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn to_selected_binding(
        &self,
    ) -> coding_agent_manager_lib::account_authority::SelectedAccountBinding {
        coding_agent_manager_lib::account_authority::SelectedAccountBinding {
            provider_id: self.provider_id.clone(),
            account_id: self.account_id.clone(),
            account_incarnation: self.account_incarnation.clone(),
            selection_revision: self.selection_revision,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_selection_evidence(
        &self,
        evidence: &ManagedCursorAccountSelectionEvidence,
    ) -> bool {
        evidence.provider_id == self.provider_id
            && evidence.account_id == self.account_id
            && evidence.account_incarnation == self.account_incarnation
            && evidence.selection_revision == self.selection_revision
            && (self.authority_id.is_none() || evidence.authority_id == self.authority_id)
    }
}

impl FrozenGrokSelectedBinding {
    #[cfg(target_os = "linux")]
    pub(crate) fn from_selected_binding(
        authority_id: Option<String>,
        binding: &coding_agent_manager_lib::account_authority::SelectedAccountBinding,
    ) -> Self {
        Self {
            authority_socket: None,
            authority_id,
            provider_id: binding.provider_id.clone(),
            account_id: binding.account_id.clone(),
            account_incarnation: binding.account_incarnation.clone(),
            selection_revision: binding.selection_revision,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn to_selected_binding(
        &self,
    ) -> coding_agent_manager_lib::account_authority::SelectedAccountBinding {
        coding_agent_manager_lib::account_authority::SelectedAccountBinding {
            provider_id: self.provider_id.clone(),
            account_id: self.account_id.clone(),
            account_incarnation: self.account_incarnation.clone(),
            selection_revision: self.selection_revision,
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn matches_selection_evidence(
        &self,
        evidence: &ManagedGrokAccountSelectionEvidence,
    ) -> bool {
        evidence.provider_id == self.provider_id
            && evidence.account_id == self.account_id
            && evidence.account_incarnation == self.account_incarnation
            && evidence.selection_revision == self.selection_revision
            && (self.authority_id.is_none() || evidence.authority_id == self.authority_id)
    }
}

/// Frozen selected Gemini binding admitted for selector observation and launch.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct FrozenGeminiSelectedBinding {
    pub authority_socket: Option<std::path::PathBuf>,
    pub authority_id: Option<String>,
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
}

impl FrozenGeminiSelectedBinding {
    #[cfg(target_os = "linux")]
    pub(crate) fn from_selected_binding(
        authority_id: Option<String>,
        binding: &coding_agent_manager_lib::account_authority::SelectedAccountBinding,
    ) -> Self {
        Self {
            authority_socket: None,
            authority_id,
            provider_id: binding.provider_id.clone(),
            account_id: binding.account_id.clone(),
            account_incarnation: binding.account_incarnation.clone(),
            selection_revision: binding.selection_revision,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn to_selected_binding(
        &self,
    ) -> coding_agent_manager_lib::account_authority::SelectedAccountBinding {
        coding_agent_manager_lib::account_authority::SelectedAccountBinding {
            provider_id: self.provider_id.clone(),
            account_id: self.account_id.clone(),
            account_incarnation: self.account_incarnation.clone(),
            selection_revision: self.selection_revision,
        }
    }

    pub(crate) fn matches_selection_evidence(
        &self,
        evidence: &ManagedGeminiAccountSelectionEvidence,
    ) -> bool {
        evidence.provider_id == self.provider_id
            && evidence.account_id == self.account_id
            && evidence.account_incarnation == self.account_incarnation
            && evidence.selection_revision == self.selection_revision
            && (self.authority_id.is_none() || evidence.authority_id == self.authority_id)
    }
}

#[cfg(test)]
thread_local! {
    static FROZEN_GROK_SELECTION: std::cell::RefCell<Option<FrozenGrokSelectedBinding>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(not(test))]
static FROZEN_GROK_SELECTION: Mutex<Option<FrozenGrokSelectedBinding>> = Mutex::new(None);

/// Production-contract store of admitted Grok bindings keyed by supervisor run id.
/// Launch must copy this onto the run/launch contract; it is never the launch source of truth.
static GROK_RUN_ACCOUNT_BINDINGS: Mutex<BTreeMap<String, FrozenGrokSelectedBinding>> =
    Mutex::new(BTreeMap::new());
static GEMINI_RUN_ACCOUNT_BINDINGS: Mutex<BTreeMap<String, FrozenGeminiSelectedBinding>> =
    Mutex::new(BTreeMap::new());

/// Production-contract store of admitted Claude bindings keyed by supervisor run id.
static CLAUDE_RUN_ACCOUNT_BINDINGS: Mutex<BTreeMap<String, FrozenClaudeSelectedBinding>> =
    Mutex::new(BTreeMap::new());
static CURSOR_RUN_ACCOUNT_BINDINGS: Mutex<BTreeMap<String, FrozenCursorSelectedBinding>> =
    Mutex::new(BTreeMap::new());

/// Frozen selected binding for a provider whose managed account is an isolated
/// vendor home (Vibe, Antigravity). Launch stages the session from exactly
/// [`Self::managed_home`] and never falls back to the ambient operator home.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct FrozenManagedHomeSelectedBinding {
    pub authority_socket: Option<std::path::PathBuf>,
    pub authority_id: Option<String>,
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
    pub selection_revision: u64,
    /// Isolated managed home resolved from the registry at selection time;
    /// `None` when it could not be resolved, which launch refuses.
    pub managed_home: Option<std::path::PathBuf>,
}

impl FrozenManagedHomeSelectedBinding {
    #[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
    pub(crate) fn from_selected_binding(
        authority_id: Option<String>,
        binding: &coding_agent_manager_lib::account_authority::SelectedAccountBinding,
        managed_home: Option<std::path::PathBuf>,
    ) -> Self {
        Self {
            authority_socket: None,
            authority_id,
            provider_id: binding.provider_id.clone(),
            account_id: binding.account_id.clone(),
            account_incarnation: binding.account_incarnation.clone(),
            selection_revision: binding.selection_revision,
            managed_home,
        }
    }
}

/// Insert `frozen` for `key` unless a binding already exists, under the
/// provider's own binding mutex, and return the binding that won.
#[cfg(target_os = "linux")]
fn insert_if_absent<K: Ord, T: Clone>(slots: &Mutex<BTreeMap<K, T>>, key: K, frozen: T) -> T {
    slots
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(key)
        .or_insert(frozen)
        .clone()
}

/// Discovery-time recording of one observed account for `run_id`, strictly
/// INSERT-ONLY: the binding is inserted with `entry().or_insert()` inside the
/// provider's own binding mutex, so a concurrent discovery can never replace
/// or clear a binding another one inserted first (explicit cleanup stays with
/// the `admit_*` primitives). Returns the run's binding after insertion (the
/// winner) with its recorded authority ID, for the caller's full winner check;
/// `None` for a provider without per-run account bindings or a Codex run
/// already admitted without a selected account.
#[cfg(target_os = "linux")]
pub(crate) fn insert_observed_run_account_binding(
    run_id: &str,
    provider_id: &str,
    authority_id: Option<String>,
    binding: &coding_agent_manager_lib::account_authority::SelectedAccountBinding,
    authority_socket: Option<&std::path::Path>,
    data_dir: Option<&std::path::Path>,
) -> Option<(
    coding_agent_manager_lib::account_authority::SelectedAccountBinding,
    Option<String>,
)> {
    if binding.provider_id != provider_id {
        return None;
    }
    let socket = authority_socket.map(std::path::PathBuf::from);
    let run = run_id.to_string();
    match provider_id {
        CODEX_CLI_PROVIDER_ID => {
            let authority_id = authority_id?;
            let frozen = CodexRunAccountBinding::Selected(FrozenCodexSelectedBinding {
                authority_socket: socket,
                authority_id,
                provider_id: binding.provider_id.clone(),
                account_id: binding.account_id.clone(),
                account_incarnation: binding.account_incarnation.clone(),
                selection_revision: binding.selection_revision,
            });
            match insert_if_absent(&CODEX_RUN_ACCOUNT_BINDINGS, run, frozen) {
                CodexRunAccountBinding::Selected(winner) => {
                    Some((winner.to_selected_binding(), Some(winner.authority_id)))
                }
                _ => None,
            }
        }
        GROK_CLI_PROVIDER_ID => {
            let mut frozen =
                FrozenGrokSelectedBinding::from_selected_binding(authority_id, binding);
            frozen.authority_socket = socket;
            let winner = insert_if_absent(&GROK_RUN_ACCOUNT_BINDINGS, run, frozen);
            freeze_observed_grok_selection(Some(winner.clone()));
            Some((winner.to_selected_binding(), winner.authority_id))
        }
        CLAUDE_CODE_PROVIDER_ID => {
            let mut frozen =
                FrozenClaudeSelectedBinding::from_selected_binding(authority_id, binding);
            frozen.authority_socket = socket;
            let winner = insert_if_absent(&CLAUDE_RUN_ACCOUNT_BINDINGS, run, frozen);
            Some((winner.to_selected_binding(), winner.authority_id))
        }
        GEMINI_CLI_PROVIDER_ID => {
            let mut frozen =
                FrozenGeminiSelectedBinding::from_selected_binding(authority_id, binding);
            frozen.authority_socket = socket;
            let winner = insert_if_absent(&GEMINI_RUN_ACCOUNT_BINDINGS, run, frozen);
            Some((winner.to_selected_binding(), winner.authority_id))
        }
        CURSOR_PROVIDER_ID => {
            let mut frozen =
                FrozenCursorSelectedBinding::from_selected_binding(authority_id, binding);
            frozen.authority_socket = socket;
            let winner = insert_if_absent(&CURSOR_RUN_ACCOUNT_BINDINGS, run, frozen);
            Some((winner.to_selected_binding(), winner.authority_id))
        }
        VIBE_CLI_PROVIDER_ID
        | ANTIGRAVITY_CLI_PROVIDER_ID
        | DEEPSEEK_CLI_PROVIDER_ID
        | GITHUB_COPILOT_PROVIDER_ID
        | OPENCODE_CLI_PROVIDER_ID
        | FIREWORKS_NEXUS_PROVIDER_ID => {
            let managed_home = data_dir
                .and_then(|data_dir| managed_home::resolve_managed_home(data_dir, binding).ok());
            let mut frozen = FrozenManagedHomeSelectedBinding::from_selected_binding(
                authority_id,
                binding,
                managed_home,
            );
            frozen.authority_socket = socket;
            let key = (provider_id.to_string(), run);
            let winner = insert_if_absent(&MANAGED_HOME_RUN_ACCOUNT_BINDINGS, key, frozen);
            Some((
                coding_agent_manager_lib::account_authority::SelectedAccountBinding {
                    provider_id: winner.provider_id,
                    account_id: winner.account_id,
                    account_incarnation: winner.account_incarnation,
                    selection_revision: winner.selection_revision,
                },
                winner.authority_id,
            ))
        }
        _ => None,
    }
}

/// The execution authority ID recorded with the account binding `run_id`
/// froze for `provider_id`; exact re-observation must match it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn frozen_run_authority_id(provider_id: &str, run_id: &str) -> Option<String> {
    match provider_id {
        // `CODEX_CLI_PROVIDER_ID` (Linux-only constant).
        "codex-cli" => match codex_run_account_binding(run_id)? {
            CodexRunAccountBinding::Selected(frozen) => Some(frozen.authority_id),
            _ => None,
        },
        GROK_CLI_PROVIDER_ID => grok_run_account_binding(run_id)?.authority_id,
        CLAUDE_CODE_PROVIDER_ID => claude_run_account_binding(run_id)?.authority_id,
        GEMINI_CLI_PROVIDER_ID => gemini_run_account_binding(run_id)?.authority_id,
        CURSOR_PROVIDER_ID => cursor_run_account_binding(run_id)?.authority_id,
        VIBE_CLI_PROVIDER_ID
        | ANTIGRAVITY_CLI_PROVIDER_ID
        | DEEPSEEK_CLI_PROVIDER_ID
        | GITHUB_COPILOT_PROVIDER_ID
        | OPENCODE_CLI_PROVIDER_ID
        | FIREWORKS_NEXUS_PROVIDER_ID => {
            managed_home_run_account_binding(provider_id, run_id)?.authority_id
        }
        _ => None,
    }
}

/// The exact selected account binding `run_id` froze for `provider_id`: the
/// account a later discovery or lens must re-observe (never the provider's
/// current default). Codex local-auth and missing states name no account.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn frozen_run_selected_binding(
    provider_id: &str,
    run_id: &str,
) -> Option<coding_agent_manager_lib::account_authority::SelectedAccountBinding> {
    let binding = |provider: String, account: String, incarnation: String, revision: u64| {
        coding_agent_manager_lib::account_authority::SelectedAccountBinding {
            provider_id: provider,
            account_id: account,
            account_incarnation: incarnation,
            selection_revision: revision,
        }
    };
    match provider_id {
        // `CODEX_CLI_PROVIDER_ID` (Linux-only constant).
        "codex-cli" => match codex_run_account_binding(run_id)? {
            CodexRunAccountBinding::Selected(frozen) => Some(binding(
                frozen.provider_id,
                frozen.account_id,
                frozen.account_incarnation,
                frozen.selection_revision,
            )),
            _ => None,
        },
        GROK_CLI_PROVIDER_ID => grok_run_account_binding(run_id).map(|frozen| {
            binding(
                frozen.provider_id,
                frozen.account_id,
                frozen.account_incarnation,
                frozen.selection_revision,
            )
        }),
        CLAUDE_CODE_PROVIDER_ID => claude_run_account_binding(run_id).map(|frozen| {
            binding(
                frozen.provider_id,
                frozen.account_id,
                frozen.account_incarnation,
                frozen.selection_revision,
            )
        }),
        GEMINI_CLI_PROVIDER_ID => gemini_run_account_binding(run_id).map(|frozen| {
            binding(
                frozen.provider_id,
                frozen.account_id,
                frozen.account_incarnation,
                frozen.selection_revision,
            )
        }),
        CURSOR_PROVIDER_ID => cursor_run_account_binding(run_id).map(|frozen| {
            binding(
                frozen.provider_id,
                frozen.account_id,
                frozen.account_incarnation,
                frozen.selection_revision,
            )
        }),
        VIBE_CLI_PROVIDER_ID
        | ANTIGRAVITY_CLI_PROVIDER_ID
        | DEEPSEEK_CLI_PROVIDER_ID
        | GITHUB_COPILOT_PROVIDER_ID
        | OPENCODE_CLI_PROVIDER_ID
        | FIREWORKS_NEXUS_PROVIDER_ID => {
            managed_home_run_account_binding(provider_id, run_id).map(|frozen| {
                binding(
                    frozen.provider_id,
                    frozen.account_id,
                    frozen.account_incarnation,
                    frozen.selection_revision,
                )
            })
        }
        _ => None,
    }
}

/// Whether `provider_id` binds its managed account as an isolated vendor home.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_managed_home_provider(provider_id: &str) -> bool {
    matches!(
        provider_id,
        VIBE_CLI_PROVIDER_ID
            | ANTIGRAVITY_CLI_PROVIDER_ID
            | DEEPSEEK_CLI_PROVIDER_ID
            | GITHUB_COPILOT_PROVIDER_ID
            | OPENCODE_CLI_PROVIDER_ID
            | FIREWORKS_NEXUS_PROVIDER_ID
    )
}

/// Production-contract stores of admitted managed-home bindings keyed by
/// `(provider id, supervisor run id)`.
static MANAGED_HOME_RUN_ACCOUNT_BINDINGS: Mutex<
    BTreeMap<(String, String), FrozenManagedHomeSelectedBinding>,
> = Mutex::new(BTreeMap::new());

/// Admit or clear the immutable managed-home binding of one provider for a run.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) fn admit_managed_home_run_account_binding(
    provider_id: &str,
    run_id: &str,
    frozen: Option<FrozenManagedHomeSelectedBinding>,
) -> Option<FrozenManagedHomeSelectedBinding> {
    let mut slots = MANAGED_HOME_RUN_ACCOUNT_BINDINGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = (provider_id.to_string(), run_id.to_string());
    match frozen {
        Some(frozen) => {
            slots.insert(key, frozen.clone());
            Some(frozen)
        }
        None => {
            slots.remove(&key);
            None
        }
    }
}

/// Clone the admitted managed-home binding of `provider_id` for one run.
pub(crate) fn managed_home_run_account_binding(
    provider_id: &str,
    run_id: &str,
) -> Option<FrozenManagedHomeSelectedBinding> {
    MANAGED_HOME_RUN_ACCOUNT_BINDINGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&(provider_id.to_string(), run_id.to_string()))
        .cloned()
}

/// Record or clear the Vibe / Antigravity binding admitted from selector
/// observation for one run, resolving the account's isolated managed home from
/// the registry under `data_dir` (matching incarnation, `Complete` only).
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) fn record_observed_managed_home_selection(
    run_id: Option<&str>,
    provider_id: &str,
    authority_id: Option<String>,
    binding: Option<&coding_agent_manager_lib::account_authority::SelectedAccountBinding>,
    authority_socket: Option<&std::path::Path>,
    data_dir: Option<&std::path::Path>,
) -> Option<FrozenManagedHomeSelectedBinding> {
    if !is_managed_home_provider(provider_id) {
        return None;
    }
    let frozen = binding.map(|binding| {
        let managed_home = data_dir
            .and_then(|data_dir| managed_home::resolve_managed_home(data_dir, binding).ok());
        let mut frozen = FrozenManagedHomeSelectedBinding::from_selected_binding(
            authority_id,
            binding,
            managed_home,
        );
        frozen.authority_socket = authority_socket.map(Into::into);
        frozen
    });
    if let Some(run_id) = run_id {
        admit_managed_home_run_account_binding(provider_id, run_id, frozen.clone());
    }
    frozen
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn admit_claude_run_account_binding(
    run_id: &str,
    frozen: Option<FrozenClaudeSelectedBinding>,
) -> Option<FrozenClaudeSelectedBinding> {
    let mut slots = CLAUDE_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Claude run account binding lock");
    match frozen {
        Some(frozen) => {
            slots.insert(run_id.to_string(), frozen.clone());
            Some(frozen)
        }
        None => {
            slots.remove(run_id);
            None
        }
    }
}

pub(crate) fn claude_run_account_binding(run_id: &str) -> Option<FrozenClaudeSelectedBinding> {
    CLAUDE_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Claude run account binding lock")
        .get(run_id)
        .cloned()
}

#[cfg(target_os = "linux")]
pub(crate) fn require_carried_claude_launch_binding(
    carried: Option<&FrozenClaudeSelectedBinding>,
    cam_socket_configured: bool,
) -> Result<Option<&FrozenClaudeSelectedBinding>> {
    carried.map(Some).ok_or_else(|| {
        let message = if cam_socket_configured {
            "no frozen Claude selection binding from Coding Agent Manager authority socket observation"
        } else {
            "no frozen Claude selection binding from Coding Agent Manager registry observation"
        };
        anyhow!(message)
    })
}

/// Admit or clear the immutable Grok binding for one supervisor run id.
///
/// Clearing another run id cannot drop this run's evidence. Multiple reads clone the
/// same admitted binding. Launch still copies the value onto the run/launch contract.
#[cfg(test)]
pub(crate) fn admit_grok_run_account_binding(
    run_id: &str,
    frozen: Option<FrozenGrokSelectedBinding>,
) -> Option<FrozenGrokSelectedBinding> {
    let mut slots = GROK_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Grok run account binding lock");
    match frozen {
        Some(frozen) => {
            slots.insert(run_id.to_string(), frozen.clone());
            Some(frozen)
        }
        None => {
            slots.remove(run_id);
            None
        }
    }
}

/// Clone the admitted binding for one run. Does not consume or weaken the stored evidence.
pub(crate) fn grok_run_account_binding(run_id: &str) -> Option<FrozenGrokSelectedBinding> {
    GROK_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Grok run account binding lock")
        .get(run_id)
        .cloned()
}

#[cfg(test)]
pub(crate) fn admit_gemini_run_account_binding(
    run_id: &str,
    frozen: Option<FrozenGeminiSelectedBinding>,
) -> Option<FrozenGeminiSelectedBinding> {
    let mut slots = GEMINI_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Gemini run account binding lock");
    match frozen {
        Some(frozen) => {
            slots.insert(run_id.to_string(), frozen.clone());
            Some(frozen)
        }
        None => {
            slots.remove(run_id);
            None
        }
    }
}

pub(crate) fn gemini_run_account_binding(run_id: &str) -> Option<FrozenGeminiSelectedBinding> {
    GEMINI_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Gemini run account binding lock")
        .get(run_id)
        .cloned()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn require_carried_gemini_launch_binding(
    carried: Option<&FrozenGeminiSelectedBinding>,
    _cam_socket_configured: bool,
) -> Result<Option<&FrozenGeminiSelectedBinding>> {
    Ok(Some(carried.ok_or_else(|| {
        anyhow!("no frozen Gemini selection binding was carried for this run")
    })?))
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn record_observed_cursor_selection(
    run_id: Option<&str>,
    provider_id: &str,
    authority_id: Option<String>,
    binding: Option<&coding_agent_manager_lib::account_authority::SelectedAccountBinding>,
) -> Option<FrozenCursorSelectedBinding> {
    record_observed_cursor_selection_from_source(run_id, provider_id, authority_id, binding, None)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn record_observed_cursor_selection_from_source(
    run_id: Option<&str>,
    provider_id: &str,
    authority_id: Option<String>,
    binding: Option<&coding_agent_manager_lib::account_authority::SelectedAccountBinding>,
    authority_socket: Option<&std::path::Path>,
) -> Option<FrozenCursorSelectedBinding> {
    if provider_id != CURSOR_PROVIDER_ID {
        return None;
    }
    let frozen = binding.map(|binding| {
        let mut frozen = FrozenCursorSelectedBinding::from_selected_binding(authority_id, binding);
        frozen.authority_socket = authority_socket.map(Into::into);
        frozen
    });
    if let Some(run_id) = run_id {
        let mut slots = CURSOR_RUN_ACCOUNT_BINDINGS
            .lock()
            .expect("Cursor run account binding lock");
        match frozen.clone() {
            Some(binding) => {
                slots.insert(run_id.to_string(), binding);
            }
            None => {
                slots.remove(run_id);
            }
        }
    }
    frozen
}

pub(crate) fn cursor_run_account_binding(run_id: &str) -> Option<FrozenCursorSelectedBinding> {
    CURSOR_RUN_ACCOUNT_BINDINGS
        .lock()
        .expect("Cursor run account binding lock")
        .get(run_id)
        .cloned()
}

/// Resolve the frozen binding carried on a specific launch contract.
///
/// A configured CAM socket with no binding for this run refuses, even if another run
/// left evidence in ambient process state.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn require_carried_grok_launch_binding(
    carried: Option<&FrozenGrokSelectedBinding>,
    cam_socket_configured: bool,
) -> Result<Option<&FrozenGrokSelectedBinding>> {
    if cam_socket_configured {
        let frozen = carried.ok_or_else(|| {
            anyhow!(
                "no frozen Grok selection binding from Coding Agent Manager authority socket observation"
            )
        })?;
        Ok(Some(frozen))
    } else {
        Ok(carried)
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn freeze_observed_grok_selection(frozen: Option<FrozenGrokSelectedBinding>) {
    #[cfg(test)]
    {
        FROZEN_GROK_SELECTION.with(|cell| *cell.borrow_mut() = frozen);
    }
    #[cfg(not(test))]
    {
        *FROZEN_GROK_SELECTION
            .lock()
            .expect("frozen Grok selection lock") = frozen;
    }
}

#[cfg(test)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn frozen_observed_grok_selection() -> Option<FrozenGrokSelectedBinding> {
    FROZEN_GROK_SELECTION.with(|cell| cell.borrow().clone())
}

#[cfg(test)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct FrozenGrokSelectionGuard {
    previous: Option<FrozenGrokSelectedBinding>,
}

#[cfg(test)]
impl FrozenGrokSelectionGuard {
    pub(crate) fn pin(frozen: Option<FrozenGrokSelectedBinding>) -> Self {
        let previous = frozen_observed_grok_selection();
        freeze_observed_grok_selection(frozen);
        Self { previous }
    }
}

#[cfg(test)]
impl Drop for FrozenGrokSelectionGuard {
    fn drop(&mut self) {
        freeze_observed_grok_selection(self.previous.take());
    }
}

pub(crate) use authority_socket_config::configured_cam_authority_socket;
#[cfg(target_os = "linux")]
pub(crate) use claude::ClaudeLaunchAuthority;
#[cfg(target_os = "linux")]
pub(crate) use cursor::CursorLaunchAuthority;
#[cfg(target_os = "linux")]
pub(crate) use grok::GrokLaunchAuthority;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use grok::{
    activate_cam_grok_test_harness, build_cam_grok_test_harness, CamGrokTestHarness,
};
#[cfg(target_os = "linux")]
pub(crate) use socket_client::{
    observe_selected_authority_via_socket, selected_binding_via_authority_socket,
};

#[cfg(test)]
mod run_binding_tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn socket_observed_provider_bindings_refuse_absent_implicit_installation() {
        use authority_socket_config::CamAuthoritySocketTestGuard;
        use coding_agent_manager_lib::account_authority::SelectedAccountBinding;

        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("mars/account-authority.sock");
        let _socket = CamAuthoritySocketTestGuard::install_default(socket.clone());
        let binding = |provider: &str| SelectedAccountBinding {
            provider_id: provider.into(),
            account_id: "synthetic".into(),
            account_incarnation: "synthetic-incarnation".into(),
            selection_revision: 1,
        };
        let mut grok = FrozenGrokSelectedBinding::from_selected_binding(
            Some("synthetic-authority".into()),
            &binding(GROK_CLI_PROVIDER_ID),
        );
        grok.authority_socket = Some(socket.clone());
        let mut gemini = FrozenGeminiSelectedBinding::from_selected_binding(
            Some("synthetic-authority".into()),
            &binding(GEMINI_CLI_PROVIDER_ID),
        );
        gemini.authority_socket = Some(socket.clone());
        let mut claude = FrozenClaudeSelectedBinding::from_selected_binding(
            Some("synthetic-authority".into()),
            &binding(CLAUDE_CODE_PROVIDER_ID),
        );
        claude.authority_socket = Some(socket.clone());
        let mut cursor = FrozenCursorSelectedBinding::from_selected_binding(
            Some("synthetic-authority".into()),
            &binding(CURSOR_PROVIDER_ID),
        );
        cursor.authority_socket = Some(socket);
        let errors = [
            grok::acquire_grok_launch_authority(Some(&grok))
                .err()
                .unwrap(),
            gemini::acquire_gemini_launch_authority(Some(&gemini), None)
                .err()
                .unwrap(),
            claude::acquire_claude_launch_authority(Some(&claude), u64::MAX, None)
                .err()
                .unwrap(),
            cursor::acquire_cursor_launch_authority(Some(&cursor), None)
                .err()
                .unwrap(),
        ];
        for error in errors {
            assert!(format!("{error:#}").contains("refusing local fallback"));
        }
    }

    fn synthetic_binding(account_id: &str, revision: u64) -> FrozenGrokSelectedBinding {
        FrozenGrokSelectedBinding {
            authority_socket: None,
            authority_id: Some(format!("auth-{account_id}")),
            provider_id: GROK_CLI_PROVIDER_ID.to_string(),
            account_id: account_id.to_string(),
            account_incarnation: format!("inc-{account_id}"),
            selection_revision: revision,
        }
    }

    fn synthetic_gemini_binding(account_id: &str, revision: u64) -> FrozenGeminiSelectedBinding {
        FrozenGeminiSelectedBinding {
            authority_socket: None,
            authority_id: Some(format!("gemini-auth-{account_id}")),
            provider_id: GEMINI_CLI_PROVIDER_ID.to_string(),
            account_id: account_id.to_string(),
            account_incarnation: format!("gemini-inc-{account_id}"),
            selection_revision: revision,
        }
    }

    #[test]
    fn two_run_interleaving_cannot_launch_with_sibling_evidence() {
        const RUN_A: &str = "issue-601-run-a";
        const RUN_B: &str = "issue-601-run-b";
        let binding_a = synthetic_binding("account-a", 1);
        let binding_b = synthetic_binding("account-b", 2);
        admit_grok_run_account_binding(RUN_A, Some(binding_a.clone()));
        freeze_observed_grok_selection(Some(binding_a.clone()));
        let carried_a =
            grok_run_account_binding(RUN_A).expect("run A must admit a carried binding");
        let first_read = grok_run_account_binding(RUN_A);
        let second_read = grok_run_account_binding(RUN_A);
        assert_eq!(first_read.as_ref(), Some(&binding_a));
        assert_eq!(second_read, first_read);
        assert_eq!(carried_a, binding_a);

        let ready = Arc::new(Barrier::new(2));
        let overwritten = Arc::new(Barrier::new(2));
        std::thread::scope(|scope| {
            let ready_a = ready.clone();
            let overwritten_a = overwritten.clone();
            let carried_a = carried_a.clone();
            let binding_a = binding_a.clone();
            let binding_b_for_a = binding_b.clone();
            scope.spawn(move || {
                ready_a.wait();
                overwritten_a.wait();
                let map_again = grok_run_account_binding(RUN_A).expect("run A map must survive");
                assert_eq!(map_again, binding_a);
                assert_eq!(carried_a, binding_a);
                let _ambient_b = FrozenGrokSelectionGuard::pin(Some(binding_b_for_a.clone()));
                let launched = require_carried_grok_launch_binding(Some(&carried_a), true)
                    .expect("run A launch uses the carried contract");
                assert_eq!(launched, Some(&carried_a));
                assert_ne!(launched, Some(&binding_b_for_a));
                let missing = require_carried_grok_launch_binding(None, true)
                    .expect_err("socket with no binding for THIS run must refuse");
                assert!(
                    missing
                        .to_string()
                        .contains("no frozen Grok selection binding"),
                    "unexpected refusal: {missing:#}"
                );
            });

            ready.wait();
            admit_grok_run_account_binding(RUN_B, Some(binding_b.clone()));
            freeze_observed_grok_selection(Some(binding_b.clone()));
            admit_grok_run_account_binding(RUN_B, Some(binding_b.clone()));
            overwritten.wait();
        });

        freeze_observed_grok_selection(None);
        admit_grok_run_account_binding(RUN_B, None);
        let after_clear = grok_run_account_binding(RUN_A).expect("clearing B cannot drop A");
        assert_eq!(after_clear, binding_a);
        assert_eq!(frozen_observed_grok_selection(), None);
        let still_carried = require_carried_grok_launch_binding(Some(&carried_a), true)
            .expect("carried A survives observation clearing");
        assert_eq!(still_carried, Some(&carried_a));
        admit_grok_run_account_binding(RUN_A, None);
    }

    #[test]
    fn socket_without_this_run_binding_refuses_even_when_sibling_evidence_exists() {
        const RUN_B: &str = "issue-601-sibling-b";
        let binding_b = synthetic_binding("account-b", 9);
        admit_grok_run_account_binding(RUN_B, Some(binding_b.clone()));
        freeze_observed_grok_selection(Some(binding_b));
        let error = require_carried_grok_launch_binding(None, true)
            .expect_err("configured socket with no frozen binding for this run must refuse");
        assert!(
            error
                .to_string()
                .contains("no frozen Grok selection binding"),
            "unexpected refusal: {error:#}"
        );
        admit_grok_run_account_binding(RUN_B, None);
        freeze_observed_grok_selection(None);
    }

    #[test]
    fn gemini_run_binding_is_isolated_and_required_for_socket_launch() {
        const RUN_A: &str = "gemini-run-a";
        const RUN_B: &str = "gemini-run-b";
        let binding_a = synthetic_gemini_binding("account-a", 3);
        let binding_b = synthetic_gemini_binding("account-b", 4);
        admit_gemini_run_account_binding(RUN_A, Some(binding_a.clone()));
        admit_gemini_run_account_binding(RUN_B, Some(binding_b.clone()));
        assert_eq!(gemini_run_account_binding(RUN_A), Some(binding_a.clone()));
        assert_eq!(gemini_run_account_binding(RUN_B), Some(binding_b));
        assert_eq!(
            require_carried_gemini_launch_binding(Some(&binding_a), true)
                .expect("socket launch uses this run's binding"),
            Some(&binding_a)
        );
        let missing = require_carried_gemini_launch_binding(None, true)
            .expect_err("socket launch without this run's binding must refuse");
        assert!(missing
            .to_string()
            .contains("no frozen Gemini selection binding"));
        let local_missing = require_carried_gemini_launch_binding(None, false)
            .expect_err("local launch without this run's binding must refuse");
        assert!(local_missing
            .to_string()
            .contains("no frozen Gemini selection binding"));
        admit_gemini_run_account_binding(RUN_B, None);
        assert_eq!(gemini_run_account_binding(RUN_A), Some(binding_a));
        admit_gemini_run_account_binding(RUN_A, None);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod insert_only_recording_tests {
    use super::*;
    use coding_agent_manager_lib::account_authority::SelectedAccountBinding;

    fn binding(provider: &str, account: &str, revision: u64) -> SelectedAccountBinding {
        SelectedAccountBinding {
            provider_id: provider.to_string(),
            account_id: account.to_string(),
            account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
            selection_revision: revision,
        }
    }

    #[test]
    fn concurrent_discoveries_insert_exactly_one_winner_per_provider() {
        for provider in [
            CODEX_CLI_PROVIDER_ID,
            GROK_CLI_PROVIDER_ID,
            CLAUDE_CODE_PROVIDER_ID,
            GEMINI_CLI_PROVIDER_ID,
            CURSOR_PROVIDER_ID,
            VIBE_CLI_PROVIDER_ID,
            ANTIGRAVITY_CLI_PROVIDER_ID,
            DEEPSEEK_CLI_PROVIDER_ID,
            GITHUB_COPILOT_PROVIDER_ID,
            OPENCODE_CLI_PROVIDER_ID,
            FIREWORKS_NEXUS_PROVIDER_ID,
        ] {
            let run = format!("insert-only-{provider}");
            let winners: Vec<_> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..8_u64)
                    .map(|index| {
                        let run = run.as_str();
                        scope.spawn(move || {
                            insert_observed_run_account_binding(
                                run,
                                provider,
                                Some(format!("authority-{}", index % 2)),
                                &binding(provider, &format!("acct-{index}"), index),
                                None,
                                None,
                            )
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("recorder thread"))
                    .collect()
            });
            let first = winners[0].clone().expect("a winner is recorded");
            assert!(
                winners.iter().all(|winner| winner.as_ref() == Some(&first)),
                "{provider}: every discovery observes the same single winner"
            );
            // A later observation of the same account at another selection
            // revision or authority neither replaces the winner nor passes the
            // caller's complete winner comparison.
            let mut drifted = first.0.clone();
            drifted.selection_revision += 100;
            let after = insert_observed_run_account_binding(
                &run,
                provider,
                Some("authority-replacement".to_string()),
                &drifted,
                None,
                None,
            );
            assert_eq!(after.as_ref(), Some(&first), "{provider}");
            assert_ne!(after, Some((drifted, Some("authority-replacement".into()))));
            assert_eq!(
                frozen_run_selected_binding(provider, &run),
                Some(first.0.clone())
            );
            assert_eq!(frozen_run_authority_id(provider, &run), first.1);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod launch_endpoint_tests;
