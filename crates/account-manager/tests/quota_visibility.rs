//! M4 quota-honesty contract against hermetic provider homes.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use coding_agent_manager_lib::error::Error;
#[cfg(unix)]
use coding_agent_manager_lib::model::{
    AuthKind, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use coding_agent_manager_lib::providers::antigravity_cli::AntigravityCliAdapter;
use coding_agent_manager_lib::providers::claude_code::ClaudeCodeAdapter;
use coding_agent_manager_lib::providers::codex_cli::CodexCliAdapter;
use coding_agent_manager_lib::providers::cursor::CursorAdapter;
use coding_agent_manager_lib::providers::deepseek_cli::DeepSeekCliAdapter;
use coding_agent_manager_lib::providers::gemini_cli::GeminiCliAdapter;
use coding_agent_manager_lib::providers::github_copilot::GithubCopilotAdapter;
use coding_agent_manager_lib::providers::grok_cli::GrokCliAdapter;
#[cfg(unix)]
use coding_agent_manager_lib::providers::managed_account_dir;
use coding_agent_manager_lib::providers::opencode_cli::OpencodeCliAdapter;
use coding_agent_manager_lib::providers::vibe_cli::VibeCliAdapter;
use coding_agent_manager_lib::providers::{self, ProviderAdapter};

const PROVIDER_IDS: [&str; 11] = [
    "claude-code",
    "codex-cli",
    "cursor",
    "grok-cli",
    "gemini-cli",
    "github-copilot",
    "antigravity-cli",
    "vibe-cli",
    "deepseek-cli",
    "opencode-cli",
    "fireworks-nexus",
];
const CLAUDE_PLAN_LABEL: &str = "FAKE-CLAUDE-PLAN";
const MALFORMED_MARKER: &str = "FAKE-CLAUDE-MALFORMED";

#[test]
fn every_registered_provider_has_an_honest_read_only_quota_decision() {
    let registered: Vec<_> = providers::registry()
        .iter()
        .map(|adapter| adapter.id())
        .collect();
    assert_eq!(registered, PROVIDER_IDS);

    for id in registered {
        let fixture = StagedFixture::new(id);
        let adapter = adapter_for_fixture(id, fixture.root());
        let before_quota = TreeSnapshot::capture(fixture.root());

        let snapshots = adapter
            .quota()
            .unwrap_or_else(|error| panic!("`{id}` quota collection failed: {error}"));
        assert!(
            snapshots.is_empty(),
            "`{id}` fabricated a numeric quota signal"
        );
        assert!(
            TreeSnapshot::capture(fixture.root()) == before_quota,
            "`{id}` numeric quota collection modified its fixture tree"
        );

        let before_plan = TreeSnapshot::capture(fixture.root());
        let plan_label = adapter
            .plan_label()
            .unwrap_or_else(|error| panic!("`{id}` plan-label collection failed: {error}"));
        let expected_plan = (id == "claude-code").then_some(CLAUDE_PLAN_LABEL.to_string());
        assert_eq!(plan_label, expected_plan, "`{id}` plan-label decision");

        assert!(
            TreeSnapshot::capture(fixture.root()) == before_plan,
            "`{id}` plan-label collection modified its fixture tree"
        );
    }
}

#[test]
fn malformed_claude_plan_state_fails_without_echoing_file_content() {
    let fixture = StagedFixture::new("claude-code-malformed");
    let home = fixture.root().join("home");
    assert!(
        !home.join(".claude/.credentials.json").exists(),
        "the plan-label fixture must not contain a credential document"
    );
    let before = TreeSnapshot::capture(fixture.root());
    let error = ClaudeCodeAdapter::with_home(home)
        .plan_label()
        .expect_err("malformed plan state must fail closed");

    assert!(
        matches!(
            &error,
            Error::ConfigRead { provider, .. } if provider == "claude-code"
        ),
        "malformed plan state must be a provider-scoped read error"
    );
    for rendered in [format!("{error}"), format!("{error:?}")] {
        assert!(!rendered.contains(MALFORMED_MARKER));
        assert!(!rendered.contains("FAKE-"));
    }
    assert!(
        TreeSnapshot::capture(fixture.root()) == before,
        "Claude plan-label failure modified its fixture tree"
    );
}

/// Live per-account quota is the only account-attributed signal the two
/// probing adapters have. Without a usable probe (no `agy` binary, no network
/// transport) it must be an empty answer, never a fabricated number, and it
/// must not write anything while failing.
#[cfg(unix)]
#[test]
fn live_quota_adapters_fail_closed_and_read_only_without_a_probe() {
    use std::os::unix::fs::PermissionsExt;

    for (id, token_relative, token_body) in [
        (
            "antigravity-cli",
            ".gemini/antigravity-cli/antigravity-oauth-token-unified",
            r#"{"access_token":"FAKE-quota-agy-token"}"#,
        ),
        (
            "vibe-cli",
            "oidc_tokens.json",
            r#"{"access_token":"FAKE-quota-vibe-token","expires_at":4102444800}"#,
        ),
    ] {
        let fixture = StagedFixture::new(id);
        let account = StoredAccountMetadata {
            id: "work".to_string(),
            provider_id: id.to_string(),
            label: "Work".to_string(),
            auth_kind: AuthKind::OAuth,
            state: StoredAccountState::Complete,
            material: StoredAccountMaterial::VendorHome,
            is_selected: true,
            account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
        };
        let adapter = adapter_for_fixture(id, fixture.root());

        // No managed home at all.
        assert!(adapter
            .quota_for_account(&account)
            .expect("missing home is no signal")
            .is_empty());

        // A well-formed private home whose probe cannot run.
        let managed = managed_account_dir(&fixture.root().join("data"), id, "work");
        let token = managed.join(token_relative);
        fs::create_dir_all(token.parent().expect("token parent")).expect("managed home");
        for directory in [&managed, token.parent().expect("token parent")] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .expect("private managed home");
        }
        fs::write(&token, token_body).expect("token");
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).expect("private token");

        let before = TreeSnapshot::capture(fixture.root());
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&account, None)
            .unwrap_or_else(|error| panic!("`{id}` probe failure must not be an error: {error}"));
        assert!(snapshots.is_empty(), "`{id}` fabricated live quota");
        assert_eq!(plan, None, "`{id}` fabricated a plan label");
        assert!(
            TreeSnapshot::capture(fixture.root()) == before,
            "`{id}` failed quota collection modified its tree"
        );

        // A pending account never probes.
        let pending = StoredAccountMetadata {
            state: StoredAccountState::Pending,
            is_selected: false,
            ..account
        };
        assert!(adapter
            .quota_for_account(&pending)
            .expect("pending is no signal")
            .is_empty());
    }
}

/// GitHub Copilot's live usage needs the account's own credential. A hermetic
/// adapter, a missing store or a pending account is "no signal" and never a
/// fabricated number or a network request.
#[test]
fn github_copilot_live_quota_is_no_signal_without_a_credential_or_transport() {
    let fixture = StagedFixture::new("github-copilot");
    let adapter = GithubCopilotAdapter::with_home(fixture.root().join("home"));
    let account = coding_agent_manager_lib::model::StoredAccountMetadata {
        id: "work".to_string(),
        provider_id: "github-copilot".to_string(),
        label: "Work".to_string(),
        auth_kind: coding_agent_manager_lib::model::AuthKind::ApiKey,
        state: coding_agent_manager_lib::model::StoredAccountState::Complete,
        material: coding_agent_manager_lib::model::StoredAccountMaterial::CredentialStore,
        is_selected: true,
        account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
    };
    let before = TreeSnapshot::capture(fixture.root());

    let (snapshots, plan) = adapter
        .quota_and_plan_for_account_with_store_and_deadline(&account, None, None)
        .expect("no store is no signal");
    assert!(snapshots.is_empty(), "fabricated live quota");
    assert_eq!(plan, None, "fabricated a plan label");
    assert!(adapter
        .quota_for_account(&account)
        .expect("store-less account quota")
        .is_empty());
    assert!(
        TreeSnapshot::capture(fixture.root()) == before,
        "quota collection modified the fixture tree"
    );
}

fn adapter_for_fixture(id: &str, root: &Path) -> Box<dyn ProviderAdapter> {
    let home = root.join("home");
    let data_dir = root.join("data");
    let workspace = root.join("workspace");
    match id {
        "claude-code" => Box::new(ClaudeCodeAdapter::with_home(home)),
        "codex-cli" => Box::new(
            CodexCliAdapter::with_home(home)
                .with_data_dir(data_dir)
                .with_tool_running(false)
                .with_login_runner(forbid_vendor_login),
        ),
        "cursor" => Box::new(CursorAdapter::with_home(home)),
        "grok-cli" => Box::new(
            GrokCliAdapter::with_home(home)
                .with_data_dir(data_dir)
                .with_working_directory(workspace)
                .with_program(root.join("bin/grok"))
                .with_login_runner(forbid_vendor_login),
        ),
        "gemini-cli" => Box::new(GeminiCliAdapter::with_test_context(
            home,
            data_dir,
            workspace,
            root.join("system-settings.json"),
            root.join("system-defaults.json"),
            None,
        )),
        "fireworks-nexus" => Box::new(
            coding_agent_manager_lib::providers::fireworks_nexus::FireworksNexusAdapter::with_home(
                home,
            ),
        ),
        "github-copilot" => Box::new(GithubCopilotAdapter::with_home(home)),
        "antigravity-cli" => Box::new(
            AntigravityCliAdapter::with_home(home)
                .with_data_dir(data_dir)
                .with_working_directory(workspace)
                .with_program(root.join("bin/agy"))
                .with_login_runner(forbid_vendor_login),
        ),
        "vibe-cli" => Box::new(
            VibeCliAdapter::with_home(home)
                .with_data_dir(data_dir)
                .with_working_directory(workspace)
                .with_program(root.join("bin/vibe"))
                .with_login_runner(forbid_vendor_login),
        ),
        "deepseek-cli" => Box::new(
            DeepSeekCliAdapter::with_home(home)
                .with_data_dir(data_dir)
                .with_working_directory(workspace)
                .with_program(root.join("bin/dsh")),
        ),
        "opencode-cli" => Box::new(
            OpencodeCliAdapter::with_home(home)
                .with_data_dir(data_dir)
                .with_working_directory(workspace)
                .with_program(root.join("bin/opencode")),
        ),
        other => {
            panic!("`{other}` is registered but quota_visibility.rs has no hermetic adapter arm")
        }
    }
}

fn forbid_vendor_login(_home: &Path) -> io::Result<i32> {
    panic!("quota collection attempted to start a vendor login")
}

struct StagedFixture {
    temp: tempfile::TempDir,
}

impl StagedFixture {
    fn new(name: &str) -> Self {
        let temp = tempfile::tempdir().expect("quota fixture TempDir");
        let source = fixture_root().join(name);
        if source.is_dir() {
            copy_tree(&source, temp.path());
        }
        fs::create_dir_all(temp.path().join("data")).expect("fixture data directory");
        fs::create_dir_all(temp.path().join("workspace")).expect("fixture workspace directory");
        Self { temp }
    }

    fn root(&self) -> &Path {
        self.temp.path()
    }
}

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/quota")
}

#[derive(PartialEq, Eq)]
struct TreeSnapshot(BTreeMap<PathBuf, TreeNode>);

#[derive(PartialEq, Eq)]
enum TreeNode {
    Directory { mode: u32 },
    File { mode: u32, bytes: Vec<u8> },
}

impl TreeSnapshot {
    fn capture(root: &Path) -> Self {
        let mut nodes = BTreeMap::new();
        collect_tree(root, root, &mut nodes);
        Self(nodes)
    }
}

fn collect_tree(root: &Path, path: &Path, nodes: &mut BTreeMap<PathBuf, TreeNode>) {
    let metadata = fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("inspect quota fixture {}: {error}", path.display()));
    if path != root {
        let relative = path.strip_prefix(root).expect("fixture path under root");
        let node = if metadata.is_dir() {
            TreeNode::Directory {
                mode: permission_mode(&metadata),
            }
        } else if metadata.is_file() {
            TreeNode::File {
                mode: permission_mode(&metadata),
                bytes: fs::read(path).unwrap_or_else(|error| panic!("read quota fixture: {error}")),
            }
        } else {
            panic!("quota fixture contains a special file")
        };
        nodes.insert(relative.to_path_buf(), node);
    }

    if metadata.is_dir() {
        for entry in fs::read_dir(path).expect("read quota fixture directory") {
            collect_tree(root, &entry.expect("quota fixture entry").path(), nodes);
        }
    }
}

#[cfg(unix)]
fn permission_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn permission_mode(_metadata: &fs::Metadata) -> u32 {
    0
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap_or_else(|error| {
        panic!(
            "create fixture destination {}: {error}",
            destination.display()
        )
    });
    for entry in fs::read_dir(source)
        .unwrap_or_else(|error| panic!("read fixture source {}: {error}", source.display()))
    {
        let entry = entry.expect("quota fixture entry");
        let target = destination.join(entry.file_name());
        let file_type = entry.file_type().expect("quota fixture file type");
        if file_type.is_dir() {
            copy_tree(&entry.path(), &target);
        } else if file_type.is_file() {
            fs::copy(entry.path(), target).expect("copy quota fixture file");
        } else {
            panic!("quota fixture contains a special file")
        }
    }
}
