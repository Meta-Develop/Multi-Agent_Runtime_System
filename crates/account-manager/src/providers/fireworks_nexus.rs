//! Fireworks Nexus external inference provider adapter.
//!
//! For guest runs, the host keeps the key and gives OpenCode only an ephemeral
//! relay token and loopback URL. Direct local runs inject only the selected
//! provider's key into OpenCode's scoped environment and redact it from output.
//! Fireworks requires no OpenCode Zen account or OPENCODE_API_KEY.

use super::{
    account_id_is_safe, catalog_refresh as catalog, managed_account_dir, ActivationMechanism,
    AuthObservation, CategoryObservation, ManagedAccountPlan, ModelsObservation,
    OAuthLoginRunError, PendingOAuthHomePlan, PreparedPendingOAuthHome, ProviderAdapter,
    StoredAccountRegistry,
};
use crate::{
    account_authority::claude_credential::open_credential_file,
    error::{Error, Result},
    fsx,
    login::LoginUrlHandoff,
    model::{
        Account, AuthKind, InstallState, Maturity, ProviderCapability, ProviderDescriptor,
        QuotaSnapshot, QuotaSource, StoredAccountMaterial, StoredAccountMetadata,
        StoredAccountState,
    },
    paths,
    storage::{CredentialStore, Secret},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::Zeroizing;

pub const PROVIDER_ID: &str = "fireworks-nexus";
pub const API_KEY_ENV: &str = "FIREWORKS_API_KEY";
const VERIFY_URL: &str = "https://api.fireworks.ai/verifyApiKey";
const MODELS_URL: &str = "https://api.fireworks.ai/v1/serverless/models?use_cases=coding";
const TIMEOUT: Duration = Duration::from_secs(5);
const META: &str = "account_meta.json";
const SLOTS: &[&str] = &[
    "api-key",
    "oauth-token",
    "credentials.json",
    "nexus/credentials.json",
    ".nexus/credentials.json",
    ".config/nexus/credentials.json",
    "config/nexus/credentials.json",
    "data/nexus/credentials.json",
];
const XDG: [(&str, &str); 4] = [
    ("XDG_CONFIG_HOME", "config"),
    ("XDG_DATA_HOME", "data"),
    ("XDG_STATE_HOME", "state"),
    ("XDG_CACHE_HOME", "cache"),
];

type ProbeResult<T> = std::result::Result<T, String>;
pub type IdentityProbe =
    Arc<dyn Fn(&str, Duration) -> ProbeResult<(reqwest::header::HeaderMap, Vec<u8>)> + Send + Sync>;
pub type ModelsProbe = Arc<dyn Fn(&str, Duration) -> ProbeResult<Vec<u8>> + Send + Sync>;
/// Receives the pinned URL, credential and remaining time.
pub type QuotaProbe = Arc<dyn Fn(&str, &str, Duration) -> ProbeResult<Vec<u8>> + Send + Sync>;
/// Replace the program while retaining production isolation and cancellation.
pub type OAuthLoginRunner = Arc<dyn Fn() -> Command + Send + Sync>;

#[derive(Clone, Default)]
pub struct FireworksNexusAdapter {
    home: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    api_key: Option<Zeroizing<Vec<u8>>>,
    identity_probe: Option<IdentityProbe>,
    models_probe: Option<ModelsProbe>,
    quota_probe: Option<QuotaProbe>,
    login_runner: Option<OAuthLoginRunner>,
}

fn invalid(reason: &'static str) -> Error {
    Error::ConfigRead {
        provider: PROVIDER_ID.into(),
        reason: reason.into(),
    }
}
fn refused(reason: &'static str) -> Error {
    Error::ConfigWrite {
        provider: PROVIDER_ID.into(),
        reason: reason.into(),
    }
}
fn validate_metadata(a: &StoredAccountMetadata) -> Result<()> {
    if a.provider_id != PROVIDER_ID
        || !account_id_is_safe(&a.id)
        || a.material != StoredAccountMaterial::VendorHome
        || !matches!(a.auth_kind, AuthKind::ApiKey | AuthKind::OAuth)
    {
        return Err(invalid("invalid managed Fireworks account"));
    }
    Ok(())
}

fn directory(path: &Path, create: bool) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(false);
            }
            fsx::create_dir_all_private(path)?;
        }
        Err(_) => return Err(invalid("cannot inspect managed directory")),
        Ok(_) => {}
    }
    let meta =
        fs::symlink_metadata(path).map_err(|_| invalid("cannot inspect managed directory"))?;
    if !meta.is_dir() {
        return Err(invalid("expected a non-symlink directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != 0o700 {
            return Err(invalid("managed directory must be private"));
        }
    }
    Ok(true)
}

pub(crate) fn check_home(data: &Path, home: &Path, create: bool) -> Result<bool> {
    let accounts = data.join("accounts");
    let provider = accounts.join(PROVIDER_ID);
    for dir in [data, &accounts, &provider, home] {
        if !directory(dir, create)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn private_slot(home: &Path, name: &str) -> Result<Option<fs::File>> {
    let mut path = home.to_path_buf();
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        if parts.peek().is_some() && !directory(&path, false)? {
            return Ok(None);
        }
    }
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.is_file() => {}
        _ => return Err(invalid("unsafe private file")),
    }
    let file = open_credential_file(&path).map_err(|_| invalid("cannot open private file"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file
            .metadata()
            .map_err(|_| invalid("cannot inspect private file"))?
            .mode()
            & 0o777
            != 0o600
        {
            return Err(invalid("expected a 0600 private file"));
        }
    }
    Ok(Some(file))
}

fn read_small(file: fs::File) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("private file read failed"))?;
    if bytes.len() > 65536 {
        return Err(invalid("private file exceeds size limit"));
    }
    Ok(bytes)
}

pub(crate) fn credential_source(home: &Path) -> Result<Option<(PathBuf, fs::File)>> {
    let mut source = None;
    for name in SLOTS {
        if let Some(file) = private_slot(home, name)? {
            if source.is_some() {
                return Err(invalid("ambiguous Fireworks credential sources"));
            }
            source = Some((home.join(name), file));
        }
    }
    Ok(source)
}

fn validate_key(bytes: &[u8]) -> Result<&str> {
    if !(16..=4096).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(invalid("invalid Fireworks credential"));
    }
    std::str::from_utf8(bytes).map_err(|_| invalid("invalid Fireworks credential"))
}

pub(crate) fn decode_credential(
    path: &Path,
    bytes: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>> {
    fn decode_key<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, D::Error> {
        String::deserialize(deserializer).map(|key| Zeroizing::new(key.into_bytes()))
    }

    #[derive(Deserialize)]
    struct Credentials {
        #[serde(
            alias = "apiKey",
            alias = "access_token",
            alias = "accessToken",
            alias = "token",
            deserialize_with = "decode_key"
        )]
        api_key: Zeroizing<Vec<u8>>,
    }
    let key = if path.extension().is_some_and(|ext| ext == "json") {
        let parsed: Credentials =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid Nexus credential JSON"))?;
        parsed.api_key
    } else {
        bytes
    };
    validate_key(&key)?;
    Ok(key)
}

fn read_home(home: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    credential_source(home)?
        .map(|(path, file)| decode_credential(&path, read_small(file)?))
        .transpose()
}

pub fn read_managed_credential(
    data_dir: &Path,
    account_id: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if !account_id_is_safe(account_id) {
        return Err(invalid("invalid account id"));
    }
    let home = managed_account_dir(data_dir, PROVIDER_ID, account_id);
    if !check_home(data_dir, &home, false)? {
        return Ok(None);
    }
    read_home(&home)
}

pub(crate) fn has_material(home: &Path) -> bool {
    matches!(read_home(home), Ok(Some(_)))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    account_id: String,
    user_id: Option<String>,
}
impl Identity {
    fn validate(&self) -> Result<()> {
        for id in std::iter::once(&self.account_id).chain(&self.user_id) {
            if id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(invalid("invalid Fireworks identity"));
            }
        }
        Ok(())
    }
}

impl FireworksNexusAdapter {
    pub fn with_home(home: impl Into<PathBuf>) -> Self {
        Self {
            home: Some(home.into()),
            ..Self::default()
        }
    }

    pub fn with_data_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(path.into());
        self
    }

    #[doc(hidden)]
    pub fn with_test_api_key(mut self, key: &str) -> Self {
        self.api_key = Some(Zeroizing::new(key.as_bytes().to_vec()));
        self
    }

    pub fn with_identity_probe(mut self, probe: IdentityProbe) -> Self {
        self.identity_probe = Some(probe);
        self
    }

    pub fn with_models_probe(mut self, probe: ModelsProbe) -> Self {
        self.models_probe = Some(probe);
        self
    }

    pub fn with_quota_probe(mut self, probe: QuotaProbe) -> Self {
        self.quota_probe = Some(probe);
        self
    }

    pub fn with_oauth_login_runner(mut self, runner: OAuthLoginRunner) -> Self {
        self.login_runner = Some(runner);
        self
    }

    fn live(&self) -> bool {
        catalog::allows_live_model_catalog_fetch(self.home.as_deref(), self.data_dir.as_deref())
    }

    fn data(&self) -> Option<PathBuf> {
        self.data_dir
            .clone()
            .or_else(|| {
                if self.home.is_some() {
                    None
                } else {
                    paths::project_dirs().map(|p| p.data_dir().to_owned())
                }
            })
            .filter(|p| p.is_absolute())
    }

    fn require_data(&self) -> Result<PathBuf> {
        self.data()
            .ok_or_else(|| refused("managed data directory unavailable"))
    }

    fn prepare(&self, a: &StoredAccountMetadata) -> Result<PathBuf> {
        validate_metadata(a)?;
        let data = self.require_data()?;
        let home = managed_account_dir(&data, PROVIDER_ID, &a.id);
        check_home(&data, &home, true)?;
        private_slot(&home, META)?;
        for (_, name) in XDG {
            directory(&home.join(name), true)?;
        }
        Ok(home)
    }

    fn recheck_home(&self, home: &Path) -> Result<()> {
        if !check_home(&self.require_data()?, home, false)? {
            return Err(refused("managed home unavailable"));
        }
        Ok(())
    }

    fn verify(&self, home: &Path, key: &str) -> Result<()> {
        private_slot(home, META)?;
        let (headers, body) = match &self.identity_probe {
            Some(probe) => probe(key, TIMEOUT),
            None if self.live() => catalog::bounded_bearer_get(VERIFY_URL, key, &[], TIMEOUT),
            None => return Ok(()),
        }
        .map_err(|_| refused("Fireworks account verification failed"))?;
        let bad = || invalid("invalid Fireworks identity response");
        let header = |name: &str| {
            if headers.get_all(name).iter().count() > 1 {
                return Err(bad());
            }
            headers
                .get(name)
                .map(|v| v.to_str().map(str::to_owned).map_err(|_| bad()))
                .transpose()
        };
        let account_id = header("x-fireworks-account-id")?.ok_or_else(bad)?;
        let mut user_id = header("x-fireworks-user-id")?;
        if user_id.is_none() && !body.is_empty() {
            #[derive(Deserialize)]
            struct User {
                #[serde(alias = "userId")]
                user_id: Option<String>,
            }
            user_id = serde_json::from_slice::<User>(&body)
                .map_err(|_| bad())?
                .user_id;
        }
        let identity = Identity {
            account_id,
            user_id,
        };
        identity.validate()?;
        if identity.account_id.contains(key)
            || identity
                .user_id
                .as_deref()
                .is_some_and(|id| id.contains(key))
        {
            return Err(bad());
        }
        self.recheck_home(home)?;
        private_slot(home, META)?;
        fsx::write_atomic(
            &home.join(META),
            &serde_json::to_vec(&identity).map_err(|_| bad())?,
        )
    }
    pub(crate) fn prepare_pending_oauth_home(
        &self,
        a: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        if a.auth_kind != AuthKind::OAuth || a.state != StoredAccountState::Pending || a.is_selected
        {
            return Err(refused("expected pending OAuth account"));
        }
        let path = self.prepare(a)?;
        let plan = if read_home(&path)?.is_some() {
            PendingOAuthHomePlan::RecoveredExistingMarker
        } else {
            PendingOAuthHomePlan::NeedsInteractiveOAuth
        };
        Ok(PreparedPendingOAuthHome { path, plan })
    }
    pub(crate) fn prepare_reauth_oauth_home(
        &self,
        a: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        if a.auth_kind != AuthKind::OAuth || a.state == StoredAccountState::Deleting {
            return Err(refused("expected OAuth account"));
        }
        let path = self.prepare(a)?;
        credential_source(&path)?;
        Ok(PreparedPendingOAuthHome {
            path,
            plan: PendingOAuthHomePlan::NeedsInteractiveOAuth,
        })
    }
    pub(crate) async fn run_pending_oauth_login(
        &self,
        home: &Path,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> std::result::Result<(), OAuthLoginRunError> {
        if *cancel.borrow() {
            return Err(OAuthLoginRunError::Cancelled);
        }
        if plan == PendingOAuthHomePlan::RecoveredExistingMarker {
            return Ok(());
        }
        let mut cmd = match &self.login_runner {
            Some(runner) => runner(),
            None if self.home.is_some() => {
                return Err(OAuthLoginRunError::Failed(refused(
                    "native login disabled for injected home",
                )))
            }
            None => {
                let mut cmd = Command::new("nexus");
                cmd.arg("login");
                cmd
            }
        };
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: The child only calls async-signal-safe umask before exec.
            unsafe {
                cmd.pre_exec(|| {
                    libc::umask(0o077);
                    Ok(())
                });
            }
        }
        cmd.env_clear().current_dir(home).env("HOME", home);
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        for (var, name) in XDG {
            cmd.env(var, home.join(name));
        }
        crate::login::run_vendor_oauth_handoff_inner(cmd, PROVIDER_ID, false, cancel, handoff).await
    }
    pub(crate) fn finish_pending_oauth_login(&self, home: &Path) -> Result<()> {
        self.recheck_home(home)?;
        let key =
            read_home(home)?.ok_or_else(|| refused("Nexus login did not store a credential"))?;
        self.verify(home, validate_key(&key)?)
    }

    fn stored_accounts(&self) -> Result<Vec<StoredAccountMetadata>> {
        let Some(data_dir) = self.data() else {
            return Ok(Vec::new());
        };
        let registry_path = paths::stored_accounts_path(&data_dir);
        if matches!(
            fs::symlink_metadata(&registry_path),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ) {
            return Ok(Vec::new());
        }
        let registry = StoredAccountRegistry::new(registry_path);
        Ok(registry
            .load()?
            .into_iter()
            .filter(|account| account.provider_id == PROVIDER_ID)
            .collect())
    }

    fn fetch_models(&self, home: &Path) -> Result<Option<ModelsObservation>> {
        if self.models_probe.is_none() && !self.live() {
            return Ok(None);
        }
        let Some(key) = read_home(home)? else {
            return Ok(None);
        };
        let token = validate_key(&key)?;
        let Ok(bytes) = (match &self.models_probe {
            Some(probe) => probe(token, TIMEOUT),
            None => catalog::http_openai_models_probe(MODELS_URL, token, &[], TIMEOUT),
        }) else {
            return Ok(None);
        };
        let bad = || invalid("invalid Fireworks model catalog");
        if bytes.len() > catalog::MAX_MODEL_CATALOG_BYTES {
            return Err(bad());
        }
        let root: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
        let native = root.get("models");
        let entries = native
            .or_else(|| root.get("data"))
            .and_then(|v| v.as_array())
            .ok_or_else(bad)?;
        let models =
            catalog::parse_model_entries(entries, OffsetDateTime::now_utc(), native.is_some())
                .ok_or_else(bad)?;
        if models.models.iter().any(|m| m.model_id.contains(token)) {
            return Err(bad());
        }
        self.recheck_home(home)?;
        catalog::write_model_catalog_cache_atomic(home, PROVIDER_ID, &models)?;
        Ok(Some(models))
    }

    fn models(&self, a: &StoredAccountMetadata) -> Result<Option<ModelsObservation>> {
        validate_metadata(a)?;
        let Some(data) = self.data() else {
            return Ok(None);
        };
        let home = managed_account_dir(&data, PROVIDER_ID, &a.id);
        if a.state != StoredAccountState::Complete || !check_home(&data, &home, false)? {
            return Ok(None);
        }
        let cache = catalog::read_bounded_model_catalog_cache(
            &home.join(catalog::MODEL_CATALOG_CACHE_FILE),
        )
        .map_err(|_| invalid("unsafe model cache"))?;
        let cached = cache
            .as_ref()
            .map(|bytes| {
                catalog::parse_model_catalog_cache_at(bytes, OffsetDateTime::now_utc())
                    .ok_or_else(|| invalid("invalid model cache"))
            })
            .transpose()?;
        if cached
            .as_ref()
            .and_then(|m| m.provenance.as_ref())
            .is_some_and(|p| !p.stale)
        {
            return Ok(cached);
        }
        Ok(self.fetch_models(&home)?.or(cached))
    }

    fn usage(
        &self,
        a: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<Vec<QuotaSnapshot>> {
        validate_metadata(a)?;
        let Some(data) = self.data() else {
            return Ok(vec![]);
        };
        let home = managed_account_dir(&data, PROVIDER_ID, &a.id);
        if a.state != StoredAccountState::Complete || !check_home(&data, &home, false)? {
            return Ok(vec![]);
        }
        let Some(file) = private_slot(&home, META)? else {
            return Ok(vec![]);
        };
        let identity: Identity = serde_json::from_slice(&read_small(file)?)
            .map_err(|_| invalid("invalid account metadata"))?;
        identity.validate()?;
        let Some(user) = identity.user_id else {
            return Ok(vec![]);
        };
        let Some(key) = read_home(&home)? else {
            return Ok(vec![]);
        };
        let token = validate_key(&key)?;
        let url = format!(
            "https://api.fireworks.ai/v1/accounts/{}/users/{user}/nexusPlanUsage",
            identity.account_id
        );
        let timeout = deadline.map_or(TIMEOUT, |d| {
            d.saturating_duration_since(Instant::now()).min(TIMEOUT)
        });
        if timeout.is_zero() {
            return Ok(vec![]);
        }
        let body = match &self.quota_probe {
            Some(probe) => probe(&url, token, timeout),
            None if self.live() => catalog::http_openai_models_probe(&url, token, &[], timeout),
            None => return Ok(vec![]),
        };
        let Ok(body) = body else { return Ok(vec![]) };
        parse_usage(a, &body)
    }
}

fn parse_usage(a: &StoredAccountMetadata, body: &[u8]) -> Result<Vec<QuotaSnapshot>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Window {
        used_percent: f64,
        end_time: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Usage {
        rolling_window: Window,
        monthly: Window,
    }
    let bad = || invalid("invalid Nexus plan usage");
    let usage: Usage = serde_json::from_slice(body).map_err(|_| bad())?;
    let captured = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| bad())?;
    // The shared quota schema carries primary and secondary windows in order.
    [
        ("rollingWindow", usage.rolling_window),
        ("monthly", usage.monthly),
    ]
    .into_iter()
    .map(|(label, w)| {
        if !(0.0..=100.0).contains(&w.used_percent)
            || OffsetDateTime::parse(&w.end_time, &Rfc3339).is_err()
        {
            return Err(bad());
        }
        Ok(QuotaSnapshot {
            account_id: a.id.clone(),
            model: None,
            utilization: (w.used_percent / 100.) as f32,
            window_label: Some(label.into()),
            resets_at: Some(w.end_time),
            captured_at: captured.clone(),
            source: QuotaSource::Api,
            account_incarnation: Some(a.account_incarnation.clone()),
        })
    })
    .collect()
}

impl ProviderAdapter for FireworksNexusAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn default_execution_harness(&self) -> Option<&'static str> {
        Some(super::DEFAULT_EXTERNAL_MODEL_HARNESS)
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: PROVIDER_ID.into(),
            display_name: "Fireworks Nexus".into(),
            vendor: "Fireworks AI".into(),
            auth_kinds: vec![AuthKind::OAuth, AuthKind::ApiKey],
            maturity: Maturity::Supported,
            install_state: self.detect(),
            capabilities: vec![
                ProviderCapability::AddAccount,
                ProviderCapability::SwitchAccount,
                ProviderCapability::DeleteAccount,
            ],
        }
    }

    fn config_paths(&self) -> Vec<PathBuf> {
        self.data()
            .or_else(|| self.home.clone())
            .map(|d| d.join("accounts").join(PROVIDER_ID))
            .into_iter()
            .collect()
    }

    fn detect(&self) -> InstallState {
        if self.home.is_none() && super::binary_on_path("nexus") {
            InstallState::Installed
        } else {
            InstallState::Unknown
        }
    }

    fn list_accounts(&self) -> Result<Vec<Account>> {
        let mut accounts: Vec<Account> = self
            .stored_accounts()?
            .into_iter()
            .map(|stored| {
                let binding_matches =
                    matches!(stored.auth_kind, AuthKind::ApiKey | AuthKind::OAuth)
                        && stored.material == StoredAccountMaterial::VendorHome;
                let complete = stored.state == StoredAccountState::Complete && binding_matches;
                Account {
                    id: stored.id,
                    provider_id: PROVIDER_ID.to_string(),
                    label: stored.label,
                    masked_identity: None,
                    auth_kind: stored.auth_kind,
                    is_active: false,
                    is_selected_for_launch: complete && stored.is_selected,
                    is_stored: true,
                    is_incomplete: !complete,
                    expires_at: None,
                    account_incarnation: Some(stored.account_incarnation),
                }
            })
            .collect();
        accounts.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(accounts)
    }

    fn activation_mechanism(&self) -> ActivationMechanism {
        ActivationMechanism::LaunchEnvironment
    }

    fn managed_account_plan(&self) -> Option<ManagedAccountPlan> {
        self.managed_account_plan_for(AuthKind::ApiKey)
    }

    fn managed_account_plan_for(&self, auth_kind: AuthKind) -> Option<ManagedAccountPlan> {
        matches!(auth_kind, AuthKind::ApiKey | AuthKind::OAuth).then_some(ManagedAccountPlan {
            auth_kind,
            material: StoredAccountMaterial::VendorHome,
        })
    }

    fn provision_stored_account(&self, a: &StoredAccountMetadata) -> Result<Option<Secret>> {
        validate_metadata(a)?;
        if a.auth_kind != AuthKind::ApiKey
            || a.state != StoredAccountState::Pending
            || a.is_selected
        {
            return Err(refused("expected pending API key account"));
        }
        let key = self
            .api_key
            .clone()
            .or_else(|| {
                if self.home.is_none() {
                    std::env::var(API_KEY_ENV)
                        .ok()
                        .map(|s| Zeroizing::new(s.into_bytes()))
                } else {
                    None
                }
            })
            .ok_or_else(|| refused("FIREWORKS_API_KEY unavailable"))?;
        let token = validate_key(&key)?;
        let home = self.prepare(a)?;
        if credential_source(&home)?.is_some_and(|(path, _)| path != home.join("api-key")) {
            return Err(refused("unexpected OAuth credentials"));
        }
        self.verify(&home, token)?;
        private_slot(&home, "api-key")?;
        fsx::write_atomic(&home.join("api-key"), &key)?;
        Ok(None)
    }

    fn validate_stored_account_delete(&self, a: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(a)?;
        let data = self.require_data()?;
        let home = managed_account_dir(&data, PROVIDER_ID, &a.id);
        if check_home(&data, &home, false)? {
            credential_source(&home)?;
            private_slot(&home, META)?;
        }
        Ok(())
    }

    fn cleanup_managed_account_dir(&self, a: &StoredAccountMetadata) -> Result<()> {
        self.validate_stored_account_delete(a)?;
        super::remove_managed_account_dir_safe(&self.require_data()?, PROVIDER_ID, &a.id)
    }

    fn activate_account(&self, _: &str) -> Result<()> {
        Err(Error::NotImplemented("fireworks-nexus::activate_account"))
    }

    fn quota(&self) -> Result<Vec<QuotaSnapshot>> {
        Ok(vec![])
    }

    fn quota_for_account(&self, a: &StoredAccountMetadata) -> Result<Vec<QuotaSnapshot>> {
        self.usage(a, None)
    }

    fn quota_and_plan_for_account_with_deadline(
        &self,
        a: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<(Vec<QuotaSnapshot>, Option<String>)> {
        Ok((self.usage(a, deadline)?, None))
    }

    fn observe_models_for_account(
        &self,
        a: &StoredAccountMetadata,
    ) -> Result<CategoryObservation<ModelsObservation>> {
        Ok(match self.models(a) {
            Ok(Some(m)) => CategoryObservation::observed(m),
            Ok(None) => CategoryObservation::unknown(),
            Err(e) => CategoryObservation::failed(super::observe::observation_error_from_core(&e)),
        })
    }

    fn observe_auth_for_account(
        &self,
        a: &StoredAccountMetadata,
        _: Option<&dyn CredentialStore>,
    ) -> Result<CategoryObservation<AuthObservation>> {
        validate_metadata(a)?;
        let Some(data) = self.data() else {
            return Ok(CategoryObservation::unknown());
        };
        Ok(match read_managed_credential(&data, &a.id) {
            Ok(Some(_)) => CategoryObservation::observed(AuthObservation {
                auth_kind: a.auth_kind,
                masked_identity: None,
                expires_at: None,
            }),
            Ok(None) => CategoryObservation::unknown(),
            Err(e) => CategoryObservation::failed(super::observe::observation_error_from_core(&e)),
        })
    }
}
