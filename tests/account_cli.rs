//! Hermetic end-to-end tests for `mars account` through the real binary.
//!
//! Every invocation passes `--data-dir <tempdir>` and a private `HOME`, so the
//! user's real account registry, keychain and application directory are never
//! read or mutated. Accounts are seeded with the account manager library's
//! registry API and usage is seeded through `usage-ledger.json`.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
use coding_agent_manager_lib::paths;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mars");
const SECRET: &str = "sk-live-0123456789abcdefSECRETKEYMATERIAL";

struct Sandbox {
    root: TempDir,
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            root: TempDir::new().expect("tempdir"),
        }
    }

    fn data_dir(&self) -> std::path::PathBuf {
        let dir = self.root.path().join("data");
        std::fs::create_dir_all(&dir).expect("data dir");
        dir
    }

    fn mars(&self, args: &[&str]) -> Output {
        self.mars_env(args, &[])
    }

    fn mars_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let home = self.root.path().join("home");
        std::fs::create_dir_all(&home).expect("home");
        let data = self.data_dir();
        let mut command = Command::new(BIN);
        command
            .arg("account")
            .args(args)
            .arg("--data-dir")
            .arg(&data)
            .current_dir(self.root.path())
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("xdg"))
            .env("XDG_CONFIG_HOME", home.join("xdg-config"));
        for (key, value) in env {
            command.env(key, value);
        }
        let output = command.output().expect("run mars");
        Output {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut with_json = args.to_vec();
        with_json.push("--json");
        let output = self.mars(&with_json);
        assert!(output.ok, "mars account {args:?} failed: {}", output.stderr);
        serde_json::from_str(&output.stdout).expect("JSON stdout")
    }

    /// Enroll a complete account and return its incarnation.
    fn seed(&self, provider: &str, account_id: &str, label: &str) -> String {
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&self.data_dir()));
        let label = label.to_owned();
        registry
            .enroll_complete_under_lock(
                provider,
                account_id,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
                move |_| Ok(Some(label)),
            )
            .expect("enroll")
            .expect("newly enrolled")
    }

    fn write_ledger(&self, entries: Vec<Value>, throttles: Vec<Value>) {
        let document = json!({ "schemaVersion": 1, "entries": entries, "throttles": throttles });
        std::fs::write(
            paths::usage_ledger_path(&self.data_dir()),
            serde_json::to_vec_pretty(&document).expect("ledger json"),
        )
        .expect("write ledger");
    }
}

fn provider<'a>(document: &'a Value, id: &str) -> &'a Value {
    document["providers"]
        .as_array()
        .expect("providers array")
        .iter()
        .find(|entry| entry["provider_id"] == id)
        .unwrap_or_else(|| panic!("provider {id} missing from {document}"))
}

fn account<'a>(provider: &'a Value, id: &str) -> &'a Value {
    provider["accounts"]
        .as_array()
        .expect("accounts array")
        .iter()
        .find(|entry| entry["account_id"] == id)
        .unwrap_or_else(|| panic!("account {id} missing from {provider}"))
}

fn rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

fn now_unix() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("unix seconds")
}

fn snapshot_entry(
    provider: &str,
    account: &str,
    incarnation: &str,
    utilization: f64,
    resets_in_seconds: i64,
) -> Value {
    let now = now_unix();
    json!({
        "providerId": provider,
        "accountId": account,
        "accountIncarnation": incarnation,
        "windowLabel": "5h",
        "utilization": utilization,
        "source": "api",
        "capturedAt": rfc3339(now),
        "resetsAt": rfc3339(now + resets_in_seconds),
    })
}

#[test]
fn list_reports_every_provider_in_auto_mode_on_an_empty_registry() {
    let sandbox = Sandbox::new();
    let document = sandbox.json(&["list"]);
    let providers = document["providers"].as_array().expect("providers");
    assert_eq!(providers.len(), 8);
    for entry in providers {
        assert_eq!(entry["selection_mode"], "auto", "{entry}");
        assert_eq!(entry["pinned_account_id"], Value::Null);
        assert_eq!(entry["accounts"], json!([]));
    }
    assert!(
        !paths::stored_accounts_path(&sandbox.data_dir()).exists(),
        "a read-only list must not create the registry"
    );
}

#[test]
fn list_shows_populated_accounts_with_default_auto_mode() {
    let sandbox = Sandbox::new();
    sandbox.seed("codex-cli", "work", "Work");
    sandbox.seed("codex-cli", "personal", "Personal");
    sandbox.seed("claude-code", "main", "Main");

    let document = sandbox.json(&["list"]);
    let codex = provider(&document, "codex-cli");
    assert_eq!(codex["selection_mode"], "auto");
    assert_eq!(codex["accounts"].as_array().expect("accounts").len(), 2);
    let work = account(codex, "work");
    assert_eq!(work["label"], "Work");
    assert_eq!(work["state"], "complete");
    assert_eq!(work["auth_kind"], "oauth");
    assert_eq!(work["is_pinned"], false);
    assert_eq!(
        provider(&document, "claude-code")["accounts"]
            .as_array()
            .expect("accounts")
            .len(),
        1
    );

    let filtered = sandbox.json(&["list", "--provider", "claude"]);
    assert_eq!(
        filtered["providers"].as_array().expect("providers").len(),
        1
    );

    let text = sandbox.mars(&["list", "--provider", "codex"]);
    assert!(text.ok, "{}", text.stderr);
    assert!(
        text.stdout.contains("codex-cli  mode=auto"),
        "{}",
        text.stdout
    );
    assert!(text.stdout.contains("work"), "{}", text.stdout);
}

#[test]
fn use_pins_a_provider_and_auto_restores_automatic_selection() {
    let sandbox = Sandbox::new();
    sandbox.seed("codex-cli", "work", "Work");
    sandbox.seed("codex-cli", "personal", "Personal");

    let pinned = sandbox.json(&["use", "codex", "personal"]);
    assert_eq!(pinned["selection_mode"], "pinned");
    assert_eq!(pinned["pinned_account_id"], "personal");

    let document = sandbox.json(&["list", "--provider", "codex-cli"]);
    let codex = provider(&document, "codex-cli");
    assert_eq!(codex["selection_mode"], "pinned");
    assert_eq!(codex["pinned_account_id"], "personal");
    assert_eq!(account(codex, "personal")["is_pinned"], true);
    assert_eq!(account(codex, "personal")["is_selected"], true);
    assert_eq!(account(codex, "work")["is_pinned"], false);

    let auto = sandbox.json(&["auto", "codex"]);
    assert_eq!(auto["selection_mode"], "auto");
    assert_eq!(auto["pinned_account_id"], Value::Null);
    let document = sandbox.json(&["list", "--provider", "codex-cli"]);
    assert_eq!(provider(&document, "codex-cli")["selection_mode"], "auto");
}

#[test]
fn use_rejects_an_unknown_account_without_changing_the_policy() {
    let sandbox = Sandbox::new();
    sandbox.seed("codex-cli", "work", "Work");
    let output = sandbox.mars(&["use", "codex", "ghost"]);
    assert!(!output.ok);
    assert!(output.stderr.contains("ghost"), "{}", output.stderr);
    let document = sandbox.json(&["list", "--provider", "codex"]);
    assert_eq!(provider(&document, "codex-cli")["selection_mode"], "auto");
}

#[test]
fn usage_ranks_accounts_and_never_fabricates_unknown_quota() {
    let sandbox = Sandbox::new();
    let expiring = sandbox.seed("codex-cli", "expiring", "Expiring");
    let fresh = sandbox.seed("codex-cli", "fresh", "Fresh");
    let exhausted = sandbox.seed("codex-cli", "exhausted", "Exhausted");
    sandbox.seed("codex-cli", "unknown", "Unknown");
    sandbox.write_ledger(
        vec![
            // 70% of the window left but the window resets in 20 minutes: burn it down.
            snapshot_entry("codex-cli", "expiring", &expiring, 0.30, 20 * 60),
            // Slightly more remaining quota, but the reset is hours away.
            snapshot_entry("codex-cli", "fresh", &fresh, 0.10, 290 * 60),
            snapshot_entry("codex-cli", "exhausted", &exhausted, 1.0, 120 * 60),
        ],
        vec![],
    );

    let document = sandbox.json(&["usage", "codex"]);
    assert_eq!(document["refreshed"], false);
    let codex = provider(&document, "codex-cli");
    assert_eq!(codex["selection_mode"], "auto");
    assert_eq!(codex["auto_selected_account_id"], "expiring");

    let order: Vec<&str> = codex["accounts"]
        .as_array()
        .expect("accounts")
        .iter()
        .map(|entry| entry["account_id"].as_str().expect("id"))
        .collect();
    assert_eq!(order, ["expiring", "fresh", "unknown", "exhausted"]);

    let expiring = account(codex, "expiring");
    assert_eq!(expiring["rank"], 1);
    assert_eq!(expiring["eligibility"], "eligible");
    assert_eq!(expiring["is_auto_selected"], true);
    assert_eq!(expiring["window_label"], "5h");
    assert!(expiring["resets_at"].is_string());
    let resets_in = expiring["resets_in_seconds"].as_i64().expect("countdown");
    assert!(
        (20 * 60 - 120..=20 * 60).contains(&resets_in),
        "{resets_in}"
    );
    assert!(expiring["resets_in"]
        .as_str()
        .expect("text")
        .starts_with("in "));

    assert_eq!(account(codex, "fresh")["eligibility"], "eligible");
    assert_eq!(account(codex, "fresh")["is_auto_selected"], false);

    let unknown = account(codex, "unknown");
    assert_eq!(unknown["eligibility"], "unknown_quota");
    assert_eq!(unknown["utilization"], Value::Null);
    assert_eq!(unknown["window_label"], Value::Null);
    assert_eq!(unknown["resets_at"], Value::Null);

    let exhausted = account(codex, "exhausted");
    assert_eq!(exhausted["eligibility"], "exhausted");
    assert_eq!(exhausted["rank"], 4);
    assert_eq!(exhausted["is_auto_selected"], false);

    let text = sandbox.mars(&["usage", "codex"]);
    assert!(text.ok, "{}", text.stderr);
    assert!(text.stdout.contains("> expiring"), "{}", text.stdout);
    assert!(text.stdout.contains("used=unknown"), "{}", text.stdout);
    assert!(text.stdout.contains("exhausted"), "{}", text.stdout);
}

#[test]
fn usage_flags_throttled_and_near_exhausted_accounts() {
    let sandbox = Sandbox::new();
    let throttled = sandbox.seed("claude-code", "throttled", "Throttled");
    let hot = sandbox.seed("claude-code", "hot", "Hot");
    let calm = sandbox.seed("claude-code", "calm", "Calm");
    sandbox.write_ledger(
        vec![
            snapshot_entry("claude-code", "hot", &hot, 0.95, 200 * 60),
            snapshot_entry("claude-code", "calm", &calm, 0.40, 200 * 60),
        ],
        vec![json!({
            "providerId": "claude-code",
            "accountId": "throttled",
            "accountIncarnation": throttled,
            "until": rfc3339(now_unix() + 600),
        })],
    );
    let document = sandbox.json(&["usage", "claude"]);
    let claude = provider(&document, "claude-code");
    assert_eq!(account(claude, "throttled")["eligibility"], "throttled");
    assert!(account(claude, "throttled")["throttled_until"].is_string());
    assert_eq!(account(claude, "hot")["eligibility"], "near_exhaustion");
    assert_eq!(account(claude, "calm")["rank"], 1);
    assert_eq!(claude["auto_selected_account_id"], "calm");
}

#[test]
fn usage_in_pinned_mode_reports_the_pin_instead_of_an_auto_winner() {
    let sandbox = Sandbox::new();
    let expiring = sandbox.seed("codex-cli", "expiring", "Expiring");
    let fresh = sandbox.seed("codex-cli", "fresh", "Fresh");
    sandbox.write_ledger(
        vec![
            snapshot_entry("codex-cli", "expiring", &expiring, 0.30, 20 * 60),
            snapshot_entry("codex-cli", "fresh", &fresh, 0.10, 290 * 60),
        ],
        vec![],
    );
    sandbox.json(&["use", "codex", "fresh"]);
    let document = sandbox.json(&["usage", "codex"]);
    let codex = provider(&document, "codex-cli");
    assert_eq!(codex["selection_mode"], "pinned");
    assert_eq!(codex["auto_selected_account_id"], Value::Null);
    assert_eq!(account(codex, "fresh")["is_pinned"], true);
    assert_eq!(account(codex, "expiring")["is_auto_selected"], false);

    let single = sandbox.json(&["usage", "codex", "--account", "fresh"]);
    let accounts = provider(&single, "codex-cli")["accounts"]
        .as_array()
        .expect("accounts")
        .clone();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["account_id"], "fresh");

    let missing = sandbox.mars(&["usage", "codex", "--account", "ghost"]);
    assert!(!missing.ok);
    let without_provider = sandbox.mars(&["usage", "--account", "fresh"]);
    assert!(!without_provider.ok);
}

#[test]
fn usage_without_a_provider_lists_only_providers_with_accounts() {
    let sandbox = Sandbox::new();
    sandbox.seed("vibe-cli", "mistral", "Mistral");
    let document = sandbox.json(&["usage"]);
    let providers = document["providers"].as_array().expect("providers");
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0]["provider_id"], "vibe-cli");
    assert_eq!(
        providers[0]["accounts"][0]["eligibility"], "unknown_quota",
        "{document}"
    );
}

#[test]
fn remove_refuses_without_yes_and_clears_the_pin_with_yes() {
    let sandbox = Sandbox::new();
    sandbox.seed("codex-cli", "work", "Work");
    sandbox.seed("codex-cli", "personal", "Personal");
    sandbox.json(&["use", "codex", "work"]);

    let refused = sandbox.mars(&["remove", "codex", "work"]);
    assert!(!refused.ok);
    assert!(refused.stderr.contains("--yes"), "{}", refused.stderr);
    let document = sandbox.json(&["list", "--provider", "codex"]);
    let codex = provider(&document, "codex-cli");
    assert_eq!(codex["accounts"].as_array().expect("accounts").len(), 2);
    assert_eq!(codex["selection_mode"], "pinned");

    let removed = sandbox.json(&["remove", "codex", "work", "--yes"]);
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["pin_cleared"], true);

    let document = sandbox.json(&["list", "--provider", "codex"]);
    let codex = provider(&document, "codex-cli");
    assert_eq!(codex["selection_mode"], "auto");
    assert_eq!(codex["pinned_account_id"], Value::Null);
    let remaining = codex["accounts"].as_array().expect("accounts");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["account_id"], "personal");

    let missing = sandbox.mars(&["remove", "codex", "work", "--yes"]);
    assert!(!missing.ok);
}

#[test]
fn removing_an_unpinned_account_keeps_the_existing_pin() {
    let sandbox = Sandbox::new();
    sandbox.seed("codex-cli", "work", "Work");
    sandbox.seed("codex-cli", "personal", "Personal");
    sandbox.json(&["use", "codex", "work"]);
    let removed = sandbox.json(&["remove", "codex", "personal", "--yes"]);
    assert_eq!(removed["pin_cleared"], false);
    let document = sandbox.json(&["list", "--provider", "codex"]);
    assert_eq!(provider(&document, "codex-cli")["selection_mode"], "pinned");
}

#[test]
fn provider_aliases_resolve_and_invalid_providers_are_rejected() {
    let sandbox = Sandbox::new();
    for (alias, canonical) in [
        ("agy", "antigravity-cli"),
        ("antigravity", "antigravity-cli"),
        ("vibe", "vibe-cli"),
        ("codex", "codex-cli"),
        ("claude", "claude-code"),
        ("grok", "grok-cli"),
        ("gemini", "gemini-cli"),
        ("cursor", "cursor"),
        ("copilot", "github-copilot"),
        ("github-copilot", "github-copilot"),
    ] {
        let document = sandbox.json(&["list", "--provider", alias]);
        let providers = document["providers"].as_array().expect("providers");
        assert_eq!(providers.len(), 1, "{alias}");
        assert_eq!(providers[0]["provider_id"], canonical, "{alias}");
    }

    let invalid = sandbox.mars(&["list", "--provider", "not-a-provider"]);
    assert!(!invalid.ok);
    assert!(
        invalid.stderr.contains("unknown provider"),
        "{}",
        invalid.stderr
    );
    assert!(!sandbox.mars(&["auto", "not-a-provider"]).ok);
    assert!(!sandbox.mars(&["usage", "not-a-provider"]).ok);
}

#[test]
fn add_rejects_raw_keys_and_never_leaks_secret_material() {
    let sandbox = Sandbox::new();
    let env = [("MARS_TEST_SECRET", SECRET)];

    let raw = sandbox.mars_env(&["add", "codex", "--api-key", SECRET], &env);
    assert!(!raw.ok);
    assert!(raw.stderr.contains("--api-key-env"), "{}", raw.stderr);

    let raw_equals = sandbox.mars_env(&["add", "gemini", &format!("--api-key={SECRET}")], &env);
    assert!(!raw_equals.ok);

    // Codex has no API-key plan: refused before the named variable is read.
    let unsupported = sandbox.mars_env(
        &[
            "add",
            "codex",
            "--auth-kind",
            "api-key",
            "--api-key-env",
            "MARS_TEST_SECRET",
        ],
        &env,
    );
    assert!(!unsupported.ok);
    assert!(
        unsupported.stderr.contains("does not support"),
        "{}",
        unsupported.stderr
    );

    // A missing variable is reported by name only.
    let missing = sandbox.mars_env(
        &[
            "add",
            "vibe",
            "--auth-kind",
            "api-key",
            "--api-key-env",
            "MARS_TEST_UNSET_VARIABLE",
        ],
        &env,
    );
    assert!(!missing.ok);
    assert!(
        missing.stderr.contains("MARS_TEST_UNSET_VARIABLE"),
        "{}",
        missing.stderr
    );

    // --api-key-env is meaningless for OAuth.
    let oauth = sandbox.mars_env(
        &[
            "add",
            "vibe",
            "--auth-kind",
            "oauth",
            "--api-key-env",
            "MARS_TEST_SECRET",
        ],
        &env,
    );
    assert!(!oauth.ok);

    // Providers that cannot be re-rooted refuse a custom data directory.
    let rooted = sandbox.mars_env(
        &["add", "gemini", "--api-key-env", "MARS_TEST_SECRET"],
        &env,
    );
    assert!(!rooted.ok);

    for output in [&raw, &raw_equals, &unsupported, &missing, &oauth, &rooted] {
        assert!(!output.stdout.contains(SECRET), "stdout leaked a secret");
        assert!(!output.stderr.contains(SECRET), "stderr leaked a secret");
    }
    assert!(
        !paths::stored_accounts_path(&sandbox.data_dir()).exists(),
        "a refused add must not create account metadata"
    );
}

#[test]
fn list_and_usage_output_contains_only_non_secret_metadata() {
    let sandbox = Sandbox::new();
    let incarnation = sandbox.seed("codex-cli", "work", "Work");
    sandbox.write_ledger(
        vec![snapshot_entry(
            "codex-cli",
            "work",
            &incarnation,
            0.5,
            3_600,
        )],
        vec![],
    );
    let env = [("MARS_TEST_SECRET", SECRET), ("OPENAI_API_KEY", SECRET)];
    for args in [
        vec!["list"],
        vec!["list", "--json"],
        vec!["usage", "codex"],
        vec!["usage", "codex", "--json"],
    ] {
        let output = sandbox.mars_env(&args, &env);
        assert!(output.ok, "{args:?}: {}", output.stderr);
        assert!(!output.stdout.contains(SECRET));
        assert!(!output.stderr.contains(SECRET));
        assert!(
            !output.stdout.contains(&incarnation),
            "opaque incarnations are not user-facing"
        );
    }
}

#[test]
fn data_dir_is_not_required_to_exist_for_read_only_commands() {
    let sandbox = Sandbox::new();
    let missing: &Path = &sandbox.root.path().join("never-created");
    let output = Command::new(BIN)
        .args(["account", "list", "--json", "--data-dir"])
        .arg(missing)
        .env("HOME", sandbox.root.path())
        .current_dir(sandbox.root.path())
        .output()
        .expect("run mars");
    assert!(output.status.success());
    assert!(!missing.exists());
}

/// Variables the Copilot token import reads; blanked so an ambient developer
/// or CI token can never reach the credential store from these tests.
const COPILOT_TOKEN_ENV_BLANK: [(&str, &str); 3] = [
    ("COPILOT_GITHUB_TOKEN", ""),
    ("GH_TOKEN", ""),
    ("GITHUB_TOKEN", ""),
];

#[test]
fn copilot_token_enrollment_refuses_raw_tokens_and_missing_variables_without_leaking() {
    let sandbox = Sandbox::new();
    let mut env = COPILOT_TOKEN_ENV_BLANK.to_vec();
    env.push(("MARS_TEST_SECRET", SECRET));

    let raw = sandbox.mars_env(&["add", "copilot", "--api-key", SECRET], &env);
    assert!(!raw.ok);
    assert!(raw.stderr.contains("--api-key-env"), "{}", raw.stderr);

    // With no named variable and none of the documented ones set, the refusal
    // names the canonical variable only.
    let missing = sandbox.mars_env(&["add", "copilot", "--auth-kind", "api-key"], &env);
    assert!(!missing.ok);
    assert!(
        missing.stderr.contains("COPILOT_GITHUB_TOKEN"),
        "{}",
        missing.stderr
    );

    let named_missing = sandbox.mars_env(
        &[
            "add",
            "copilot",
            "--auth-kind",
            "api-key",
            "--api-key-env",
            "MARS_TEST_UNSET_VARIABLE",
        ],
        &env,
    );
    assert!(!named_missing.ok);
    assert!(
        named_missing.stderr.contains("MARS_TEST_UNSET_VARIABLE"),
        "{}",
        named_missing.stderr
    );

    // --api-key-env is meaningless for the OAuth device flow.
    let oauth = sandbox.mars_env(
        &[
            "add",
            "copilot",
            "--auth-kind",
            "oauth",
            "--api-key-env",
            "MARS_TEST_SECRET",
        ],
        &env,
    );
    assert!(!oauth.ok);

    for output in [&raw, &missing, &named_missing, &oauth] {
        assert!(!output.stdout.contains(SECRET), "stdout leaked a secret");
        assert!(!output.stderr.contains(SECRET), "stderr leaked a secret");
    }
    assert!(
        !paths::stored_accounts_path(&sandbox.data_dir()).exists(),
        "a refused add must not create account metadata"
    );
}

#[test]
fn copilot_credential_store_accounts_list_and_never_fabricate_usage() {
    let sandbox = Sandbox::new();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&sandbox.data_dir()));
    registry
        .enroll_complete_under_lock(
            "github-copilot",
            "personal",
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
            |_| Ok(Some("Personal".to_owned())),
        )
        .expect("enroll")
        .expect("newly enrolled");

    let document = sandbox.json(&["list", "--provider", "copilot"]);
    let copilot = provider(&document, "github-copilot");
    let personal = account(copilot, "personal");
    assert_eq!(personal["auth_kind"], "api-key");
    assert_eq!(personal["state"], "complete");

    // Without --refresh no probe runs: the quota stays unknown, never invented.
    let usage = sandbox.json(&["usage", "copilot"]);
    assert_eq!(usage["refreshed"], false);
    let personal = account(provider(&usage, "github-copilot"), "personal");
    assert_eq!(personal["eligibility"], "unknown_quota");
    assert_eq!(personal["utilization"], Value::Null);
}
