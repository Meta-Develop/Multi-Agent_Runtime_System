//! Peer-operator capability for provider execution. Nothing on the wire enables this path.
use super::*;
use crate::{
    account_authority::{
        CodexRunAccountBinding, FrozenCodexSelectedBinding, CODEX_CLI_PROVIDER_ID,
    },
    external_agent::{run_external_agent_cancellable, ExternalAgentCommand, ExternalAgentRun},
    process_runner::ProcessCancellation,
};
use coding_agent_manager_lib::{
    account_authority::{authority_id_for, StoredAccountRegistry},
    paths::{project_dirs, stored_accounts_path},
};

const CONFIG: &str = "native-runtime.json";
const FROZEN: &str = "native-launch.json";
// This capability contains identifiers only, never account material or arbitrary argv.
const MAX_CONFIG: u64 = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeConfig {
    version: u32,
    host_id: HostId,
    runtime: NativeRuntime,
    account_id: String,
    model: String,
    effort: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum NativeRuntime {
    Codex,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenLaunch {
    request: LaunchTransportRequest,
    native: Option<NativeSelection>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeSelection {
    config: NativeConfig,
    account: FrozenCodexSelectedBinding,
}

fn validate_config(config: &NativeConfig, host: &HostId) -> Result<()> {
    if config.version != 1 || &config.host_id != host {
        bail!("native runtime capability version or host mismatch");
    }
    for value in [&config.account_id, &config.model] {
        BoundedLiteral::new(value.as_str())?;
        if value.trim().is_empty() || value.chars().any(char::is_control) {
            bail!("native runtime capability requires nonempty identifiers");
        }
    }
    if !matches!(
        config.effort.as_str(),
        "minimal" | "low" | "medium" | "high" | "xhigh"
    ) {
        bail!("invalid native Codex reasoning effort");
    }
    Ok(())
}

fn operator_config(root: &Path, host: &HostId) -> Result<Option<NativeConfig>> {
    private_dir(root)?;
    let path = root.join(CONFIG);
    if !entry_exists(&path)? {
        return Ok(None);
    }
    let bytes = BoundedRegularReader::read_tree_no_follow_validated(&path, MAX_CONFIG, |m| {
        // SAFETY: geteuid has no preconditions. The reader also enforces regular/single-link.
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            bail!("native runtime capability must be owner-private");
        }
        Ok(())
    })?;
    let config =
        serde_json::from_slice(&bytes).context("invalid native runtime capability schema")?;
    validate_config(&config, host)?;
    Ok(Some(config))
}

fn require_account(config: &NativeConfig, account: &FrozenCodexSelectedBinding) -> Result<()> {
    if account.provider_id != CODEX_CLI_PROVIDER_ID
        || account.account_id != config.account_id
        || account.authority_id.is_empty()
        || account.account_incarnation.is_empty()
    {
        bail!("peer native runtime requires the operator-selected CAM Codex account; no fallback");
    }
    Ok(())
}

fn selected_account(config: &NativeConfig) -> Result<FrozenCodexSelectedBinding> {
    let socket = crate::account_authority::configured_cam_authority_socket();
    let (authority_id, binding) = if let Some(path) = &socket {
        crate::account_authority::selected_binding_via_authority_socket(
            path,
            CODEX_CLI_PROVIDER_ID,
        )?
        .context("peer CAM authority has no selected Codex account; no fallback")?
    } else {
        let dirs = project_dirs().context("peer CAM data directory unavailable")?;
        let registry = StoredAccountRegistry::new(stored_accounts_path(dirs.data_dir()));
        let binding = registry
            .selected_binding(CODEX_CLI_PROVIDER_ID)?
            .context("peer CAM registry has no selected Codex account; no ambient fallback")?;
        (authority_id_for(registry.metadata_path()), binding)
    };
    let account = FrozenCodexSelectedBinding {
        authority_socket: socket,
        authority_id,
        provider_id: binding.provider_id,
        account_id: binding.account_id,
        account_incarnation: binding.account_incarnation,
        selection_revision: binding.selection_revision,
    };
    require_account(config, &account)?;
    Ok(account)
}

/// Freeze only within the owned new-stage reservation, before acknowledging Stage.
/// Existing stages and Launch must load their decision without consulting operator config.
pub(super) fn prepare(root: &Path, dir: &Path, request: &LaunchTransportRequest) -> Result<()> {
    prepare_with_account(root, dir, request, selected_account)
}

fn prepare_with_account(
    root: &Path,
    dir: &Path,
    request: &LaunchTransportRequest,
    select: impl FnOnce(&NativeConfig) -> Result<FrozenCodexSelectedBinding>,
) -> Result<()> {
    let path = dir.join(FROZEN);
    if entry_exists(&path)? {
        load(dir, request)?;
        return Ok(());
    }
    let native = operator_config(root, request.submitted.assignment().host_id())?
        .map(|config| -> Result<NativeSelection> {
            let account = select(&config)?;
            require_account(&config, &account)?;
            let selected = NativeSelection { config, account };
            command(&selected, dir, request)?;
            Ok(selected)
        })
        .transpose()?;
    atomic(
        &path,
        &FrozenLaunch {
            request: request.clone(),
            native,
        },
    )
}

pub(super) fn load(
    dir: &Path,
    request: &LaunchTransportRequest,
) -> Result<Option<NativeSelection>> {
    let frozen: FrozenLaunch = read(&dir.join(FROZEN))?;
    if &frozen.request != request {
        bail!("native runtime launch identity mismatch");
    }
    if let Some(native) = &frozen.native {
        validate_config(&native.config, request.submitted.assignment().host_id())?;
        require_account(&native.config, &native.account)?;
    }
    Ok(frozen.native)
}

/// Rebuild the supported candidate command; never pass wire policy/credential flags to Codex.
fn command(
    native: &NativeSelection,
    dir: &Path,
    request: &LaunchTransportRequest,
) -> Result<ExternalAgentCommand> {
    validate_config(&native.config, request.submitted.assignment().host_id())?;
    require_account(&native.config, &native.account)?;
    let files = dir.join("files");
    if request.stdin.as_str() != "input/prompt" {
        bail!("native peer runtime requires the declared input/prompt");
    }
    let args = request.argv.arguments();
    let literal = |index: usize| match args.get(index) {
        Some(TypedArg::Literal(value)) => Some(value.as_str()),
        _ => None,
    };
    if literal(0) != Some("codex") || literal(1) != Some("exec") || literal(2) != Some("--json") {
        bail!("native peer runtime requires the supported typed Codex candidate command");
    }
    let mut schema = false;
    let mut result = false;
    let mut model = false;
    let mut effort = false;
    let mut disabled = std::collections::BTreeSet::new();
    let mut index = 3;
    while index + 1 < args.len() {
        match literal(index) {
            Some("--disable") => {
                let feature = literal(index + 1).context("native disable must be literal")?;
                if !matches!(feature, "multi_agent" | "goals") || !disabled.insert(feature) {
                    bail!("unsupported native feature override");
                }
            }
            Some("--model") if !model => {
                if literal(index + 1) != Some(native.config.model.as_str()) {
                    bail!("native peer model differs from operator capability");
                }
                model = true;
            }
            Some("-c") if !effort => {
                let expected = format!(
                    "model_reasoning_effort={}",
                    serde_json::to_string(&native.config.effort)?
                );
                if literal(index + 1) != Some(expected.as_str()) {
                    bail!("unsupported native configuration override");
                }
                effort = true;
            }
            Some("--output-schema") if !schema => {
                if !matches!(args.get(index + 1), Some(TypedArg::ManifestPath(path)) if path.as_str() == "input/schema")
                {
                    bail!("native output schema must be the declared input/schema");
                }
                schema = true;
            }
            Some("--output-last-message") if !result => {
                if !matches!(args.get(index + 1), Some(TypedArg::ManifestPath(path)) if path.as_str() == "output/result")
                {
                    bail!("native result must be the declared output/result");
                }
                result = true;
            }
            _ => bail!("unsupported native candidate argument"),
        }
        index += 2;
    }
    if index + 1 != args.len() || args.last() != Some(&TypedArg::FinalStdinMarker) || !result {
        bail!("native candidate requires its result and final stdin marker");
    }
    let mut spec = ExternalAgentCommand::for_supervised_launch(
        "codex",
        files.join("workspace"),
        files.join(request.stdin.as_str()),
        dir.join("native-events.jsonl"),
        files.join("output/result"),
        Duration::from_millis(request.deadline.get()),
    )
    // Generic supervised candidate; its exact lifecycle stays in the helper capability,
    // without pretending to have coordinator-owned Worker/journal grants.
    .with_codex_native_delegation_disabled();
    spec.model = Some(native.config.model.clone());
    spec.reasoning_effort = Some(native.config.effort.clone());
    spec.codex_run_account_binding = Some(CodexRunAccountBinding::Selected(native.account.clone()));
    if schema {
        spec.output_schema = Some(files.join("input/schema"));
    }
    let state: StageState = read(&dir.join("stage.json"))?;
    if submitted(&state) != request.submitted {
        bail!("native staged assignment mismatch");
    }
    for entry in state.request.stage.manifest.entries() {
        if entry.path().as_str().starts_with("input/")
            && entry.input_bytes().is_some()
            && entry.path() != &request.stdin
            && entry.path().as_str() != "input/schema"
            && entry.path().as_str() != super::super::repository::BUNDLE_PATH
        {
            spec = spec.with_read_only_input_file(files.join(entry.path().as_str()));
        }
    }
    for path in std::iter::once(&spec.prompt)
        .chain(spec.output_schema.iter())
        .chain(spec.read_only_input_files.iter())
    {
        let relative = path
            .strip_prefix(&files)?
            .to_str()
            .context("native input path encoding")?;
        let declared = state
            .request
            .stage
            .manifest
            .entries()
            .iter()
            .find(|entry| entry.path().as_str() == relative)
            .and_then(ManifestEntry::input_bytes)
            .context("native input has no staged byte declaration")?;
        let actual = BoundedRegularReader::read_tree_no_follow(
            path,
            crate::external_agent::MAX_PROMPT_BYTES as u64,
        )?;
        if actual != declared {
            bail!("native peer input differs from its staged declaration");
        }
    }
    Ok(spec)
}

/// Seal only in memory, after the durable helper launch owns its exact process identity.
fn seal_command(
    native: &NativeSelection,
    dir: &Path,
    request: &LaunchTransportRequest,
) -> Result<ExternalAgentCommand> {
    let mut spec = command(native, dir, request)?;
    let receipts =
        crate::external_agent::live_budget_input_receipts(&spec).map_err(anyhow::Error::msg)?;
    if receipts.iter().any(|(_, digest)| digest.is_none()) {
        bail!("native peer input receipt is missing");
    }
    let launch: LaunchReceipt = read(&dir.join("launch.json"))?;
    let binding = crate::external_agent::PeerNativeCodexBinding {
        session_dir: dir.to_path_buf(),
        request: request.clone(),
        execution: launch.identity().clone(),
        account: native.account.clone(),
        command: Box::new(spec.clone()),
        input_receipts: receipts,
        prompt_sha256: crate::artifacts::state_auth::sha256_hex(
            &BoundedRegularReader::read_tree_no_follow(
                &spec.prompt,
                crate::external_agent::MAX_PROMPT_BYTES as u64,
            )?,
        ),
        stage_sha256: crate::artifacts::state_auth::sha256_hex(
            &BoundedRegularReader::read_tree_no_follow(dir.join("stage.json"), MAX_FRAME)?,
        ),
        frozen_sha256: crate::artifacts::state_auth::sha256_hex(
            &BoundedRegularReader::read_tree_no_follow(dir.join(FROZEN), MAX_FRAME)?,
        ),
    };
    binding.validate(&spec)?;
    spec.peer_native_codex_binding = Some(std::sync::Arc::new(binding));
    spec.validate_peer_native_codex_binding()?;
    Ok(spec)
}

impl crate::external_agent::PeerNativeCodexBinding {
    pub(in crate::external_agent) fn validate(&self, spec: &ExternalAgentCommand) -> Result<()> {
        let mut unbound = spec.clone();
        unbound.peer_native_codex_binding = None;
        if &unbound != self.command.as_ref()
            || spec.codex_run_account_binding
                != Some(CodexRunAccountBinding::Selected(self.account.clone()))
            || spec.invocation != crate::external_agent::ExternalAgentInvocation::CodexSupervisor
            || spec.agent_lifecycle.is_some()
            || !spec.codex_native_delegation_is_disabled()
            || spec.assignment_process_launch_kind.is_some()
            || self.input_receipts
                != crate::external_agent::live_budget_input_receipts(spec)
                    .map_err(anyhow::Error::msg)?
        {
            bail!("peer native command, account or input receipts changed");
        }
        private_dir(&self.session_dir)?;
        let request = &self.request;
        let root = Path::new(request.target.root.as_str());
        private_dir(root)?;
        if self.session_dir != root.join(request.submitted.session_id().as_str())
            || request.submitted.assignment().host_id() != &request.target.host_id
            || crate::artifacts::state_auth::sha256_hex(&BoundedRegularReader::read_tree_no_follow(
                self.session_dir.join(FROZEN),
                MAX_FRAME,
            )?) != self.frozen_sha256
        {
            bail!("peer native helper identity or frozen operator decision changed");
        }
        if crate::artifacts::state_auth::sha256_hex(&BoundedRegularReader::read_tree_no_follow(
            self.session_dir.join("stage.json"),
            MAX_FRAME,
        )?) != self.stage_sha256
        {
            bail!("peer native staged input authority changed");
        }
        let expected_execution = ExecutionIdentity::from_wire(
            request.submitted.assignment().host_id().clone(),
            request.submitted.assignment().run_id().clone(),
            request.submitted.assignment().assignment_id().clone(),
            request.submitted.assignment().nonce().clone(),
            request.submitted.staged_digest().clone(),
            request.submitted.session_id().clone(),
            request.submitted.workspace_id().clone(),
            request.submitted.launch_spec_digest().clone(),
            request.submitted.collection_authority().clone(),
            self.execution.pid(),
            self.execution.pgid(),
            self.execution.start_token().clone(),
            request.submitted.launch_key().clone(),
        )?;
        if expected_execution != self.execution {
            bail!("peer native execution identity differs from its submitted launch");
        }
        let intent: LaunchTransportRequest = read(&self.session_dir.join("launch-intent.json"))?;
        let launch: LaunchReceipt = read(&self.session_dir.join("launch.json"))?;
        let state: StageState = read(&self.session_dir.join("stage.json"))?;
        let selected =
            load(&self.session_dir, request)?.context("peer native launch lost its capability")?;
        if &intent != request
            || launch.identity() != &self.execution
            || submitted(&state) != request.submitted
            || selected.account != self.account
            || request.argv != *state.request.stage.launch_spec().argv()
            || request.stdin != *state.request.stage.launch_spec().stdin()
            || request.deadline != state.request.stage.launch_spec().deadline()
            || command(&selected, &self.session_dir, request)? != unbound
        {
            bail!("peer native assignment/session/stage/launch binding changed");
        }
        Ok(())
    }
}

/// Both execution modes use the same cancellation file and native containment owner.
pub(super) fn cancellable<T>(dir: &Path, run: impl FnOnce(&ProcessCancellation) -> T) -> T {
    let cancellation = ProcessCancellation::new();
    if dir.join("cancel.json").exists() {
        cancellation.cancel();
    }
    let monitor_cancel = cancellation.clone();
    let cancel_path = dir.join("cancel.json");
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let monitor_finished = finished.clone();
    let monitor = thread::spawn(move || {
        while !monitor_finished.load(std::sync::atomic::Ordering::SeqCst) {
            if cancel_path.exists() {
                monitor_cancel.cancel();
            }
            thread::sleep(Duration::from_millis(10));
        }
    });
    struct Monitor {
        finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }
    impl Drop for Monitor {
        fn drop(&mut self) {
            self.finished
                .store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }
    let _monitor = Monitor {
        finished,
        thread: Some(monitor),
    };
    run(&cancellation)
}

pub(super) fn run(
    native: &NativeSelection,
    dir: &Path,
    request: &LaunchTransportRequest,
) -> Result<()> {
    let spec = match seal_command(native, dir, request) {
        Ok(spec) => spec,
        Err(error) => return refuse_before_provider(dir, &error),
    };
    let report = cancellable(dir, |cancel| run_external_agent_cancellable(&spec, cancel));
    finish(dir, &report)
}

/// No workload has been submitted before these static checks, so failure is known terminal.
pub(super) fn refuse_before_provider(dir: &Path, error: &anyhow::Error) -> Result<()> {
    atomic(&dir.join("runner-error.json"), &error.to_string())?;
    atomic(&dir.join("terminal.json"), &WaitOutcome::Exited { code: 1 })
}

fn finish(dir: &Path, report: &ExternalAgentRun) -> Result<()> {
    // Preserve the actual peer-native observations even if completion/capture later fails.
    // These bytes are diagnostic only; the coordinator never imports native usage authority.
    atomic(&dir.join("native-observation.json"), report)?;
    if !report.scratch_quiescence_verified() {
        bail!("peer native runtime custody is uncertain; retain workspace for reconciliation");
    }
    let state: StageState = read(&dir.join("stage.json"))?;
    if let Some(limit) = state
        .request
        .stage
        .manifest
        .entries()
        .iter()
        .find(|e| e.path().as_str() == EVENTS_OUTPUT)
        .and_then(ManifestEntry::output_max_bytes)
    {
        let bytes = report.stdout.bytes.as_slice();
        let capture = (!report.stdout.raw_capture_truncated() && bytes.len() as u64 <= limit)
            .then_some(bytes);
        atomic(&dir.join("files").join(RUNNER_EVENTS), &capture)?;
    }
    // An interrupted or refused native turn can never become a successful remote candidate.
    let code = match report.exit_code {
        Some(0) if report.safely_executed() => 0,
        Some(code) if code != 0 => code,
        _ => 1,
    };
    atomic(&dir.join("terminal.json"), &WaitOutcome::Exited { code })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_agent::{CapturedOutput, ExternalAgentInvocation, ExternalProgramTrust};
    use crate::process_runner::{
        CapturedBytes, ContainmentBackend, ProcessTreeEvidence, SideEffectConfinementEvidence,
        SideEffectConfinementProfileKind,
    };
    use std::os::unix::fs::symlink;

    pub(super) fn config() -> Result<NativeConfig> {
        Ok(NativeConfig {
            version: 1,
            host_id: HostId::new("test-peer")?,
            runtime: NativeRuntime::Codex,
            account_id: "test-account".into(),
            model: "test-model".into(),
            effort: "high".into(),
        })
    }

    fn account() -> FrozenCodexSelectedBinding {
        FrozenCodexSelectedBinding {
            authority_socket: None,
            authority_id: "test-authority".into(),
            provider_id: CODEX_CLI_PROVIDER_ID.into(),
            account_id: "test-account".into(),
            account_incarnation: "test-incarnation".into(),
            selection_revision: 1,
        }
    }

    pub(super) fn write_config(root: &Path, value: &NativeConfig) -> Result<()> {
        atomic(&root.join(CONFIG), value)
    }

    pub(super) fn fixture() -> Result<(tempfile::TempDir, PathBuf, LaunchTransportRequest)> {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let root = temp.path().canonicalize()?;
        let target = serde_json::from_value(serde_json::json!({
            "host_id":"test-peer", "endpoint":"test.invalid", "port":22,
            "user":"test", "root":root, "helper":"/usr/bin/unused-test-helper"
        }))?;
        let input = LogicalPath::new("input/prompt")?;
        let output = LogicalPath::new("output/result")?;
        let events = LogicalPath::new(EVENTS_OUTPUT)?;
        let args = vec![
            TypedArg::Literal(BoundedLiteral::new("codex")?),
            TypedArg::Literal(BoundedLiteral::new("exec")?),
            TypedArg::Literal(BoundedLiteral::new("--json")?),
            TypedArg::Literal(BoundedLiteral::new("--model")?),
            TypedArg::Literal(BoundedLiteral::new("test-model")?),
            TypedArg::Literal(BoundedLiteral::new("-c")?),
            TypedArg::Literal(BoundedLiteral::new("model_reasoning_effort=\"high\"")?),
            TypedArg::Literal(BoundedLiteral::new("--output-schema")?),
            TypedArg::ManifestPath(LogicalPath::new("input/schema")?),
            TypedArg::Literal(BoundedLiteral::new("--output-last-message")?),
            TypedArg::ManifestPath(output.clone()),
            TypedArg::FinalStdinMarker,
        ];
        let stage = StageRequest::new(
            AssignmentIdentity::new(
                HostId::new("test-peer")?,
                RunId::new("test-run")?,
                AssignmentId::new("test-assignment")?,
                Nonce::new("test-attempt")?,
            ),
            InputManifest::new(vec![
                ManifestEntry::input_file(
                    input.clone(),
                    ManifestPurpose::Prompt,
                    b"edit a.txt".to_vec(),
                )?,
                ManifestEntry::input_file(
                    LogicalPath::new("input/schema")?,
                    ManifestPurpose::Schema,
                    b"{}".to_vec(),
                )?,
                ManifestEntry::input_file(
                    LogicalPath::new("input/receipt")?,
                    ManifestPurpose::Schema,
                    b"declared input".to_vec(),
                )?,
                ManifestEntry::input_file(
                    LogicalPath::new("workspace/a.txt")?,
                    ManifestPurpose::WorkspaceInput,
                    b"before\n".to_vec(),
                )?,
                ManifestEntry::output_path(output.clone(), ManifestPurpose::DeclaredOutput, 4096)?,
                ManifestEntry::output_path(events.clone(), ManifestPurpose::DeclaredOutput, 4096)?,
            ])?,
            LaunchSpec::new(
                TypedArgv::new(args)?,
                input.clone(),
                BoundedMillis::new(1000)?,
            ),
            OutputPolicy::new(
                4096,
                8,
                vec![LogicalPath::new("workspace")?],
                vec![
                    DeclaredOutput::new(output, "application/json", 4096)?,
                    DeclaredOutput::new(events, "application/x-ndjson", 4096)?,
                ],
                8192,
            )?,
        )?;
        let request = StageTransportRequest { target, stage };
        dispatch(&root, Request::Stage(request.clone()))?;
        let dir = root.join(request.stage.key().as_str());
        // This fixture owns its offline stage and explicitly tests fresh profile admission.
        // Production never removes/reselects a frozen decision.
        fs::remove_file(dir.join(FROZEN))?;
        let state: StageState = read(&dir.join("stage.json"))?;
        let launch = LaunchTransportRequest {
            target: request.target,
            submitted: submitted(&state),
            argv: request.stage.launch_spec().argv().clone(),
            stdin: input,
            deadline: request.stage.launch_spec().deadline(),
        };
        Ok((temp, dir, launch))
    }

    pub(super) fn install_launch(dir: &Path, request: &LaunchTransportRequest) -> Result<()> {
        atomic(&dir.join("launch-intent.json"), request)?;
        let launch = &request.submitted;
        let identity = launch.assignment();
        let execution = ExecutionIdentity::from_wire(
            identity.host_id().clone(),
            identity.run_id().clone(),
            identity.assignment_id().clone(),
            identity.nonce().clone(),
            launch.staged_digest().clone(),
            launch.session_id().clone(),
            launch.workspace_id().clone(),
            launch.launch_spec_digest().clone(),
            launch.collection_authority().clone(),
            42,
            42,
            StartToken::new("test-start")?,
            launch.launch_key().clone(),
        )?;
        atomic(
            &dir.join("launch.json"),
            &LaunchReceipt::from_wire(
                EXECUTOR_PROTOCOL_VERSION,
                execution.launch_key().clone(),
                execution,
            ),
        )
    }

    fn admitted() -> Result<(
        tempfile::TempDir,
        PathBuf,
        LaunchTransportRequest,
        ExternalAgentCommand,
    )> {
        let (temp, dir, request) = fixture()?;
        let root = dir.parent().context("root")?;
        write_config(root, &config()?)?;
        prepare_with_account(root, &dir, &request, |_| Ok(account()))?;
        install_launch(&dir, &request)?;
        let selected = load(&dir, &request)?.context("native selection")?;
        let command = seal_command(&selected, &dir, &request)?;
        Ok((temp, dir, request, command))
    }

    #[test]
    fn absent_capability_is_offline_and_replay_never_reselects() -> Result<()> {
        let (_temp, dir, request) = fixture()?;
        let root = dir.parent().context("root")?;
        prepare_with_account(root, &dir, &request, |_| {
            bail!("offline must not consult accounts")
        })?;
        assert!(load(&dir, &request)?.is_none());
        write_config(root, &config()?)?;
        prepare_with_account(root, &dir, &request, |_| bail!("replay must not reselect"))?;
        assert!(load(&dir, &request)?.is_none());
        Ok(())
    }

    #[test]
    fn protected_native_capability_is_frozen_before_intent() -> Result<()> {
        let (_temp, dir, request) = fixture()?;
        let root = dir.parent().context("root")?;
        write_config(root, &config()?)?;
        prepare_with_account(root, &dir, &request, |_| Ok(account()))?;
        assert!(!entry_exists(&dir.join("launch-intent.json"))?);
        assert!(load(&dir, &request)?.is_some());
        fs::remove_file(root.join(CONFIG))?;
        prepare_with_account(root, &dir, &request, |_| bail!("replay must not reselect"))?;
        assert!(load(&dir, &request)?.is_some());
        let mut changed = request.clone();
        changed.deadline = BoundedMillis::new(1001)?;
        assert!(load(&dir, &changed).is_err());
        Ok(())
    }

    #[test]
    fn crash_window_stage_replay_cannot_attach_a_changed_operator_profile() -> Result<()> {
        // fixture retains stage.json but removes the initial frozen decision, reproducing
        // interruption between those writes without entering a provider or account service.
        let (_temp, dir, request) = fixture()?;
        let root = dir.parent().context("root")?;
        let state: StageState = read(&dir.join("stage.json"))?;
        let stage_bytes = fs::read(dir.join("stage.json"))?;
        let input_bytes = fs::read(dir.join("files/input/prompt"))?;
        let mut changed = config()?;
        changed.account_id = "new-account".into();
        changed.model = "new-model".into();
        changed.effort = "low".into();
        write_config(root, &changed)?;
        let _socket =
            crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
                Some(std::ffi::OsStr::new("/missing-replay-test-authority.sock")),
            );
        let error = dispatch(root, Request::Stage(state.request.clone()))
            .err()
            .context("unfrozen stage replay must refuse")?;
        assert!(error
            .to_string()
            .contains("stage replay requires its matching frozen runtime decision"));
        let error = dispatch(root, Request::Launch(request))
            .err()
            .context("unfrozen launch must refuse")?;
        assert!(error
            .to_string()
            .contains("launch requires its matching frozen runtime decision"));
        for name in [
            FROZEN,
            "launch-intent.json",
            "launch.json",
            "native-observation.json",
        ] {
            assert!(
                !entry_exists(&dir.join(name))?,
                "replay must not create {name}"
            );
        }
        assert_eq!(fs::read(dir.join("stage.json"))?, stage_bytes);
        assert_eq!(fs::read(dir.join("files/input/prompt"))?, input_bytes);
        let Reply::DiscardStage(receipt) = dispatch(root, Request::DiscardStage(state.request))?
        else {
            bail!("exact unfrozen-stage discard must remain available");
        };
        assert!(receipt.workspace_removed);
        assert!(!entry_exists(&dir.join("files"))?);
        Ok(())
    }

    #[test]
    fn exact_stage_replay_keeps_frozen_native_and_default_offline_decisions() -> Result<()> {
        for native in [false, true] {
            let (_temp, seed, request) = fixture()?;
            let seed_state: StageState = read(&seed.join("stage.json"))?;
            let (dir, state) = if native {
                let root = seed.parent().context("root")?;
                write_config(root, &config()?)?;
                prepare_with_account(root, &seed, &request, |_| Ok(account()))?;
                (seed, seed_state)
            } else {
                // Exercise fresh production Stage's default-offline freeze as well as replay.
                let root = seed.parent().context("root")?.join("offline-root");
                create_dir(&root)?;
                let mut staged = seed_state.request;
                let mut target = serde_json::to_value(&staged.target)?;
                target["root"] = serde_json::to_value(&root)?;
                staged.target = serde_json::from_value(target)?;
                dispatch(&root, Request::Stage(staged.clone()))?;
                let dir = root.join(staged.stage.key().as_str());
                let state: StageState = read(&dir.join("stage.json"))?;
                (dir, state)
            };
            let root = dir.parent().context("root")?;
            let frozen = fs::read(dir.join(FROZEN))?;
            let mut changed = config()?;
            changed.account_id = "different-account".into();
            changed.model = "different-model".into();
            write_config(root, &changed)?;
            let _socket = crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
                Some(std::ffi::OsStr::new("/missing-stable-replay-test-authority.sock")),
            );
            let Reply::Stage(receipt) = dispatch(root, Request::Stage(state.request.clone()))?
            else {
                bail!("exact frozen stage must replay");
            };
            assert_eq!(receipt, state.receipt);
            assert_eq!(fs::read(dir.join(FROZEN))?, frozen);
            let selected = load(&dir, &staged_launch(&state))?;
            assert_eq!(
                selected.map(|selection| selection.account),
                native.then(account)
            );
            assert!(!entry_exists(&dir.join("launch-intent.json"))?);
        }
        Ok(())
    }

    #[test]
    fn absent_corrupt_or_mismatched_predecessor_decisions_refuse_without_repair() -> Result<()> {
        for predecessor in ["absent", "corrupt", "mismatched"] {
            let (_temp, dir, request) = fixture()?;
            let root = dir.parent().context("root")?;
            let state: StageState = read(&dir.join("stage.json"))?;
            // No current operator config: absence still cannot prove a predecessor was offline.
            match predecessor {
                "corrupt" => fs::write(dir.join(FROZEN), b"{}")?,
                "mismatched" => {
                    let mut changed = request.clone();
                    changed.deadline = BoundedMillis::new(1001)?;
                    atomic(
                        &dir.join(FROZEN),
                        &FrozenLaunch {
                            request: changed,
                            native: None,
                        },
                    )?;
                }
                _ => (),
            }
            let before = if entry_exists(&dir.join(FROZEN))? {
                Some(fs::read(dir.join(FROZEN))?)
            } else {
                None
            };
            assert!(dispatch(root, Request::Stage(state.request.clone())).is_err());
            assert!(dispatch(root, Request::Launch(request)).is_err());
            let after = if entry_exists(&dir.join(FROZEN))? {
                Some(fs::read(dir.join(FROZEN))?)
            } else {
                None
            };
            assert_eq!(
                after, before,
                "must not replace {predecessor} predecessor decision"
            );
            assert!(!entry_exists(&dir.join("launch-intent.json"))?);
            assert!(entry_exists(&dir.join("files/workspace/a.txt"))?);
            assert!(matches!(
                dispatch(root, Request::DiscardStage(state.request))?,
                Reply::DiscardStage(_)
            ));
        }
        Ok(())
    }

    #[test]
    fn submitted_launch_replay_requires_its_decision_and_never_relaunches() -> Result<()> {
        for native in [false, true] {
            let (_temp, dir, request) = fixture()?;
            let root = dir.parent().context("root")?;
            if native {
                write_config(root, &config()?)?;
            }
            prepare_with_account(root, &dir, &request, |_| {
                if native {
                    Ok(account())
                } else {
                    bail!("offline must not select an account")
                }
            })?;
            install_launch(&dir, &request)?;
            let before = fs::read(dir.join("launch-intent.json"))?;
            let receipt: LaunchReceipt = read(&dir.join("launch.json"))?;
            let Reply::Launch(replayed) = dispatch(root, Request::Launch(request.clone()))? else {
                bail!("submitted launch must replay its original receipt");
            };
            assert_eq!(replayed, receipt);
            fs::remove_file(dir.join(FROZEN))?;
            assert!(dispatch(root, Request::Launch(request)).is_err());
            assert_eq!(fs::read(dir.join("launch-intent.json"))?, before);
            assert_eq!(read::<LaunchReceipt>(&dir.join("launch.json"))?, receipt);
            let state: StageState = read(&dir.join("stage.json"))?;
            assert!(dispatch(root, Request::DiscardStage(state.request)).is_err());
            assert!(entry_exists(&dir.join("files/workspace/a.txt"))?);
        }
        Ok(())
    }

    #[test]
    fn capability_rejects_invalid_schema_host_version_and_account_identifiers() -> Result<()> {
        let (_temp, dir, request) = fixture()?;
        let root = dir.parent().context("root")?;
        let host = request.submitted.assignment().host_id();
        for value in [
            serde_json::json!({"version":1,"host_id":"test-peer","runtime":"codex","account_id":"test-account","model":"test-model","effort":"high","usage_trusted":true}),
            serde_json::json!({"version":1,"host_id":"test-peer","runtime":"shell","account_id":"test-account","model":"test-model","effort":"high"}),
            serde_json::json!({"version":1,"host_id":"test-peer","runtime":"codex","model":"test-model","effort":"high"}),
        ] {
            atomic(&root.join(CONFIG), &value)?;
            assert!(operator_config(root, host).is_err());
        }
        for mutate in [0, 1, 2, 3, 4] {
            let mut value = config()?;
            match mutate {
                0 => value.version = 2,
                1 => value.host_id = HostId::new("other-peer")?,
                2 => value.account_id.clear(),
                3 => value.model.clear(),
                _ => value.effort = "auto".into(),
            }
            write_config(root, &value)?;
            assert!(operator_config(root, host).is_err());
        }
        Ok(())
    }

    #[test]
    fn capability_rejects_symlinks_aliases_permissions_special_files_and_oversize() -> Result<()> {
        let (_temp, dir, request) = fixture()?;
        let root = dir.parent().context("root")?;
        let path = root.join(CONFIG);
        let other = root.join("other.json");
        atomic(&other, &config()?)?;
        symlink(&other, &path)?;
        assert!(operator_config(root, request.submitted.assignment().host_id()).is_err());
        fs::remove_file(&path)?;
        fs::hard_link(&other, &path)?;
        assert!(operator_config(root, request.submitted.assignment().host_id()).is_err());
        fs::remove_file(&path)?;
        write_config(root, &config()?)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
        assert!(operator_config(root, request.submitted.assignment().host_id()).is_err());
        fs::remove_file(&path)?;
        create_dir(&path)?;
        assert!(operator_config(root, request.submitted.assignment().host_id()).is_err());
        fs::remove_dir(&path)?;
        fs::write(&path, vec![b'x'; MAX_CONFIG as usize + 1])?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(operator_config(root, request.submitted.assignment().host_id()).is_err());
        let alias = root.join("root-alias");
        symlink(root, &alias)?;
        assert!(operator_config(&alias, request.submitted.assignment().host_id()).is_err());
        Ok(())
    }

    #[test]
    fn missing_or_other_peer_account_refuses_before_launch_intent() -> Result<()> {
        let (_temp, dir, request) = fixture()?;
        let root = dir.parent().context("root")?;
        write_config(root, &config()?)?;
        assert!(
            prepare_with_account(root, &dir, &request, |_| bail!("no selected peer account"))
                .is_err()
        );
        let mut other = account();
        other.account_id = "other-account".into();
        assert!(prepare_with_account(root, &dir, &request, |_| Ok(other)).is_err());
        assert!(!entry_exists(&dir.join(FROZEN))?);
        assert!(!entry_exists(&dir.join("launch-intent.json"))?);
        Ok(())
    }

    #[test]
    fn stage_config_or_account_refusal_rolls_back_only_the_owned_partial_stage() -> Result<()> {
        let (_temp, dir, _request) = fixture()?;
        let original: StageState = read(&dir.join("stage.json"))?;
        let root = dir.parent().context("root")?.join("refusal-root");
        create_dir(&root)?;
        let mut request = original.request;
        let mut target = serde_json::to_value(&request.target)?;
        target["root"] = serde_json::to_value(&root)?;
        request.target = serde_json::from_value(target)?;
        let _socket =
            crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
                Some(std::ffi::OsStr::new("/missing-native-stage-test.sock")),
            );
        for invalid in [true, false] {
            if invalid {
                atomic(&root.join(CONFIG), &serde_json::json!({"invalid": true}))?;
            } else {
                write_config(&root, &config()?)?;
            }
            assert!(dispatch(&root, Request::Stage(request.clone())).is_err());
            assert!(!entry_exists(&root.join(request.stage.key().as_str()))?);
            assert!(
                entry_exists(&dir.join("files/workspace/a.txt"))?,
                "other stage must remain intact"
            );
        }
        Ok(())
    }

    #[test]
    fn native_command_admits_exact_operator_account_and_keeps_native_profiles() -> Result<()> {
        let (_temp, _dir, _request, spec) = admitted()?;
        let repository = git2::Repository::init(&spec.cwd)?;
        for name in ["maco", "maco-state-migration-v1"] {
            crate::safe_state::SafeRoot::open_or_create(repository.commondir().join(name))?;
        }
        for root in crate::external_agent::PERMANENT_CONTROL_ROOTS
            .iter()
            .chain(crate::external_agent::POLICY_CONTROL_ROOTS)
        {
            fs::create_dir_all(spec.cwd.join(root))?;
        }
        assert_eq!(
            spec.codex_account_observation_for_launch()?,
            Some(CodexRunAccountBinding::Selected(account()))
        );
        assert!(spec.agent_lifecycle.is_none());
        assert!(spec.assignment_process_launch_kind.is_none());
        assert_eq!(spec.invocation, ExternalAgentInvocation::CodexSupervisor);
        assert!(
            !crate::external_agent::classify_managed_worker_app_server_for_test(&spec)
                .map_err(anyhow::Error::msg)?
        );
        let controls = crate::external_agent::protected_worktree_controls(&spec)?;
        let profile = crate::external_agent::external_side_effect_profile(
            &spec,
            Path::new("/usr/bin/codex"),
            ExternalProgramTrust::TrustedSystemCodex,
            &controls,
        )?;
        assert!(matches!(
            profile,
            crate::process_runner::SideEffectConfinementProfile::ExternalCodex(_)
        ));
        let argv = crate::external_agent::command_argv(&spec);
        assert!(argv
            .iter()
            .any(|a| a == "default_permissions=\"mars_external_codex\""));
        assert!(argv
            .windows(2)
            .any(|p| p[0] == "--disable" && p[1] == "multi_agent"));
        assert!(argv
            .windows(2)
            .any(|p| p[0] == "--disable" && p[1] == "goals"));
        assert!(argv
            .iter()
            .any(|a| a == "permissions.mars_external_codex.network={enabled=false}"));
        Ok(())
    }

    #[test]
    fn native_capability_rejects_all_later_command_and_input_mutation() -> Result<()> {
        let (_temp, _dir, _request, spec) = admitted()?;
        for mutation in 0..10 {
            let mut changed = spec.clone();
            match mutation {
                0 => changed.program = "other".into(),
                1 => changed.cwd = changed.cwd.join("other"),
                2 => changed.prompt = changed.prompt.with_file_name("other"),
                3 => changed.model = Some("other".into()),
                4 => changed.reasoning_effort = Some("low".into()),
                5 => changed.timeout += Duration::from_secs(1),
                6 => changed.codex_run_account_binding = Some(CodexRunAccountBinding::LocalAuth),
                7 => changed.read_only_input_files.clear(),
                8 => changed.output_schema = None,
                _ => {
                    changed.output_last_message =
                        changed.output_last_message.with_file_name("other")
                }
            }
            assert!(
                changed.codex_account_observation_for_launch().is_err(),
                "mutation {mutation}"
            );
        }
        for path in std::iter::once(&spec.prompt)
            .chain(spec.output_schema.iter())
            .chain(spec.read_only_input_files.iter())
        {
            let old = fs::read(path)?;
            fs::write(path, b"changed")?;
            assert!(spec.codex_account_observation_for_launch().is_err());
            fs::write(path, &old)?;
            spec.codex_account_observation_for_launch()?;
        }
        Ok(())
    }

    #[test]
    fn native_capability_rejects_stage_intent_launch_and_frozen_record_changes() -> Result<()> {
        let (_temp, dir, _request, spec) = admitted()?;
        for name in ["stage.json", "launch-intent.json", "launch.json", FROZEN] {
            let path = dir.join(name);
            let old = fs::read(&path)?;
            fs::write(&path, b"{}")?;
            assert!(
                spec.codex_account_observation_for_launch().is_err(),
                "{name}"
            );
            fs::write(&path, old)?;
            spec.codex_account_observation_for_launch()?;
        }
        Ok(())
    }

    #[test]
    fn public_selected_fields_cannot_replace_private_capability_or_local_observation() -> Result<()>
    {
        let (_temp, _dir, _request, mut spec) = admitted()?;
        spec.peer_native_codex_binding = None;
        assert_eq!(spec.codex_account_observation_for_launch()?, None);
        let mut handle = None;
        let error = crate::external_agent::ValidatedCodexAuth::load_for_command_with_admission(
            &spec,
            Instant::now() + Duration::from_secs(1),
            &mut handle,
            |_| bail!("must not read credentials"),
        )
        .err()
        .context("unsealed native account must refuse")?;
        assert!(error.downcast_ref::<crate::external_agent::CodexAuthValidationFailureCause>().is_some_and(|cause| *cause == crate::external_agent::CodexAuthValidationFailureCause::ManagedSelectionNotCarried));
        Ok(())
    }

    #[test]
    fn selected_native_admission_still_enters_normal_account_authority() -> Result<()> {
        let (_temp, _dir, _request, spec) = admitted()?;
        let _socket =
            crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
                Some(std::ffi::OsStr::new("/missing-native-test-authority.sock")),
            );
        let mut handle = None;
        let error = crate::external_agent::ValidatedCodexAuth::load_for_command_with_admission(
            &spec,
            Instant::now() + Duration::from_secs(1),
            &mut handle,
            |_| bail!("must not read credentials"),
        )
        .err()
        .context("missing selected authority must refuse")?;
        assert_eq!(error.downcast_ref::<crate::external_agent::CodexAuthValidationFailureCause>(), Some(&crate::external_agent::CodexAuthValidationFailureCause::ManagedAuthorityUnavailable));
        Ok(())
    }

    #[test]
    fn arbitrary_wire_flags_and_nonliteral_policy_are_refused() -> Result<()> {
        let (_temp, dir, request) = fixture()?;
        let native = NativeSelection {
            config: config()?,
            account: account(),
        };
        for replacement in [
            "--dangerously-bypass-approvals-and-sandbox",
            "--model-provider",
            "--enable",
        ] {
            let mut changed = request.clone();
            let mut args = changed.argv.arguments().to_vec();
            args[3] = TypedArg::Literal(BoundedLiteral::new(replacement)?);
            changed.argv = TypedArgv::new(args)?;
            assert!(command(&native, &dir, &changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn cancellation_file_drives_existing_native_cancellation_and_monitor_joins() -> Result<()> {
        let (_temp, dir, _request) = fixture()?;
        atomic(&dir.join("cancel.json"), &true)?;
        assert!(cancellable(&dir, ProcessCancellation::is_cancelled));
        fs::remove_file(dir.join("cancel.json"))?;
        assert!(!cancellable(&dir, ProcessCancellation::is_cancelled));
        cancellable(&dir, |cancel| -> Result<()> {
            atomic(&dir.join("cancel.json"), &true)?;
            let start = Instant::now();
            while !cancel.is_cancelled() && start.elapsed() < Duration::from_secs(1) {
                thread::sleep(Duration::from_millis(10));
            }
            assert!(cancel.is_cancelled());
            Ok(())
        })?;
        Ok(())
    }

    fn report(stdout: &[u8]) -> ExternalAgentRun {
        let mut capture = CapturedOutput::from_captured_bytes_for_test(
            &CapturedBytes::from_bounded_protocol(stdout.to_vec()),
        );
        capture.target_launch_attempted = true;
        ExternalAgentRun {
            command: vec!["codex".into()],
            cwd: PathBuf::new(),
            timeout_seconds: 1,
            exit_code: Some(0),
            duration_ms: 1,
            timed_out: false,
            process_tree: Some(ProcessTreeEvidence::VerifiedEmpty(
                ContainmentBackend::SystemdUserService,
            )),
            side_effects: Some(SideEffectConfinementEvidence::Verified(
                SideEffectConfinementProfileKind::ExternalCodex,
            )),
            publishable: true,
            program_trust: ExternalProgramTrust::TrustedSystemCodex,
            codex_permissions: None,
            stdout: capture,
            stderr: CapturedOutput::default(),
            error: None,
            output_last_message: None,
            grok_stream_usage_evidence: None,
            grok_acp_parent_evidence: None,
            cursor_managed_parent_evidence: None,
            codex_parent_evidence: None,
        }
    }

    #[test]
    fn native_capture_and_failure_terminal_are_preserved_without_promoting_remote_usage(
    ) -> Result<()> {
        let (_temp, dir, _request) = fixture()?;
        let mut run = report(b"{\"type\":\"native-event\"}\n");
        run.error = Some("native failure after captured output".into());
        fs::write(dir.join("files/output/result"), b"held native result")?;
        finish(&dir, &run)?;
        assert_eq!(
            read_declared_output(
                &dir.join("files"),
                &DeclaredOutput::new(LogicalPath::new("output/result")?, "application/json", 4096,)?
            )?,
            Some(b"held native result".to_vec())
        );
        assert_eq!(
            read::<Option<Vec<u8>>>(&dir.join("files").join(RUNNER_EVENTS))?,
            Some(run.stdout.bytes.clone())
        );
        assert!(matches!(
            read::<WaitOutcome>(&dir.join("terminal.json"))?,
            WaitOutcome::Exited { code: 1 }
        ));
        let persisted: serde_json::Value = read(&dir.join("native-observation.json"))?;
        assert_eq!(persisted["error"], "native failure after captured output");
        Ok(())
    }

    #[test]
    fn oversized_native_capture_stays_absent_and_nonzero_exit_is_retained() -> Result<()> {
        let (_temp, dir, _request) = fixture()?;
        let mut run = report(&vec![b'x'; 4097]);
        run.exit_code = Some(7);
        finish(&dir, &run)?;
        assert_eq!(
            read::<Option<Vec<u8>>>(&dir.join("files").join(RUNNER_EVENTS))?,
            None
        );
        assert!(matches!(
            read::<WaitOutcome>(&dir.join("terminal.json"))?,
            WaitOutcome::Exited { code: 7 }
        ));
        Ok(())
    }

    #[test]
    fn changed_staged_input_refuses_without_provider_and_remains_collectible_failure() -> Result<()>
    {
        let (_temp, dir, request, spec) = admitted()?;
        let selected = load(&dir, &request)?.context("native selection")?;
        fs::write(&spec.prompt, b"unadmitted prompt")?;
        run(&selected, &dir, &request)?;
        assert!(matches!(
            read::<WaitOutcome>(&dir.join("terminal.json"))?,
            WaitOutcome::Exited { code: 1 }
        ));
        assert!(entry_exists(&dir.join("runner-error.json"))?);
        assert!(
            !entry_exists(&dir.join("native-observation.json"))?,
            "provider runner must not be entered"
        );
        Ok(())
    }

    #[test]
    fn cancelled_native_launch_uses_verified_runner_and_cannot_be_successful() -> Result<()> {
        let (_temp, dir, request, _spec) = admitted()?;
        atomic(&dir.join("cancel.json"), &true)?;
        let selected = load(&dir, &request)?.context("native selection")?;
        run(&selected, &dir, &request)?;
        assert!(matches!(
            read::<WaitOutcome>(&dir.join("terminal.json"))?,
            WaitOutcome::Exited { code: 1 }
        ));
        let observation: serde_json::Value = read(&dir.join("native-observation.json"))?;
        assert!(observation["error"]
            .as_str()
            .is_some_and(|error| error.contains("cancelled before executable preflight")));
        assert!(observation["process_tree"].is_null());
        Ok(())
    }

    #[test]
    fn uncertain_native_containment_keeps_observations_but_never_writes_terminal() -> Result<()> {
        let (_temp, dir, _request) = fixture()?;
        let mut run = report(b"native output");
        run.process_tree = None;
        assert!(finish(&dir, &run).is_err());
        assert!(entry_exists(&dir.join("native-observation.json"))?);
        assert!(!entry_exists(&dir.join("terminal.json"))?);
        Ok(())
    }
}

#[cfg(test)]
mod account_admission_tests {
    use super::*;
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};

    fn native_stage(root: &Path, seed: &Path) -> Result<(PathBuf, LaunchTransportRequest)> {
        create_dir(root)?;
        tests::write_config(root, &tests::config()?)?;
        let state: StageState = read(&seed.join("stage.json"))?;
        let mut request = state.request;
        let mut target = serde_json::to_value(&request.target)?;
        target["root"] = serde_json::to_value(root)?;
        request.target = serde_json::from_value(target)?;
        dispatch(root, Request::Stage(request.clone()))?;
        let dir = root.join(request.stage.key().as_str());
        let state: StageState = read(&dir.join("stage.json"))?;
        let launch = LaunchTransportRequest {
            target: request.target,
            submitted: submitted(&state),
            argv: request.stage.launch_spec().argv().clone(),
            stdin: request.stage.launch_spec().stdin().clone(),
            deadline: request.stage.launch_spec().deadline(),
        };
        tests::install_launch(&dir, &launch)?;
        Ok((dir, launch))
    }

    // Isolate HOME/XDG overrides in a fresh, awaited test process. All material is synthetic.
    #[test]
    fn selected_native_account_lease_admits_only_the_frozen_peer_account() -> Result<()> {
        const CHILD: &str = "MARS_SSH_NATIVE_ACCOUNT_TEST_ROOT";
        const NAME: &str = "external_agent::executor::lifecycle::helper::helper_native::account_admission_tests::selected_native_account_lease_admits_only_the_frozen_peer_account";
        let Some(root) = std::env::var_os(CHILD) else {
            let temp = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()?;
            let root = temp.path().canonicalize()?;
            let output = Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, &root)
                .env("HOME", root.join("home"))
                .env("CODEX_HOME", root.join("ambient-codex"))
                .env("XDG_DATA_HOME", root.join("cam-data"))
                .env_remove(
                    crate::account_authority::authority_socket_config::CAM_AUTHORITY_SOCKET_ENV,
                )
                .output()?;
            assert!(
                output.status.success(),
                "synthetic peer admission child failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
            return Ok(());
        };
        let root = PathBuf::from(root);
        let _socket =
            crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
                None,
            );
        let dirs = project_dirs().context("synthetic peer CAM path")?;
        assert!(dirs.data_dir().starts_with(root.join("cam-data")));
        let registry = StoredAccountRegistry::new(stored_accounts_path(dirs.data_dir()));
        for id in ["test-account", "other-account"] {
            registry.begin_add(
                CODEX_CLI_PROVIDER_ID,
                id,
                id,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )?;
            registry.complete_add(CODEX_CLI_PROVIDER_ID, id)?;
        }
        registry.select_complete_revision(CODEX_CLI_PROVIDER_ID, "test-account", None)?;
        let home = coding_agent_manager_lib::providers::managed_account_dir(
            dirs.data_dir(),
            CODEX_CLI_PROVIDER_ID,
            "test-account",
        );
        create_dir(&root.join("ambient-codex"))?;
        fs::write(root.join("ambient-codex/auth.json"), br#"{"tokens":{"access_token":"FAKE-ambient-peer-token","account_id":"FAKE-ambient-id"}}"#)?;
        fs::create_dir_all(&home)?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        let auth_path = home.join("auth.json");
        fs::write(&auth_path, br#"{"tokens":{"access_token":"FAKE-selected-peer-token","account_id":"FAKE-selected-id"}}"#)?;
        fs::set_permissions(&auth_path, fs::Permissions::from_mode(0o600))?;
        let (_temp, seed, _request) = tests::fixture()?;
        let (dir, request) = native_stage(&root.join("peer-root"), &seed)?;
        let native = load(&dir, &request)?.context("selected native capability")?;
        let spec = seal_command(&native, &dir, &request)?;
        let mut lifecycle = None;
        let auth = crate::external_agent::ValidatedCodexAuth::load_for_command_with_admission(
            &spec,
            Instant::now() + Duration::from_secs(5),
            &mut lifecycle,
            |_| Ok(true),
        )?
        .context("peer selected-account native auth admission")?;
        assert_eq!(auth.path, auth_path);
        assert!(lifecycle.is_some());
        auth.verify_source_unchanged()?;
        assert!(
            registry
                .begin_delete(CODEX_CLI_PROVIDER_ID, "test-account")
                .is_err(),
            "native lease must hold selected account through drain"
        );
        registry.select_complete_revision(CODEX_CLI_PROVIDER_ID, "other-account", None)?;
        auth.verify_source_unchanged()?;
        drop(auth);
        let mut next = None;
        assert!(
            crate::external_agent::ValidatedCodexAuth::load_for_command_with_admission(
                &spec,
                Instant::now() + Duration::from_secs(5),
                &mut next,
                |_| Ok(true),
            )
            .is_err(),
            "a new account selection cannot reuse the frozen peer admission"
        );
        registry.select_complete_revision(CODEX_CLI_PROVIDER_ID, "test-account", None)?;
        let (fresh_dir, fresh_request) = native_stage(&root.join("fresh-peer-root"), &seed)?;
        let fresh_native =
            load(&fresh_dir, &fresh_request)?.context("fresh selected native capability")?;
        let fresh_spec = seal_command(&fresh_native, &fresh_dir, &fresh_request)?;
        fs::remove_file(auth_path)?;
        let mut missing = None;
        assert!(
            crate::external_agent::ValidatedCodexAuth::load_for_command_with_admission(
                &fresh_spec,
                Instant::now() + Duration::from_secs(5),
                &mut missing,
                |_| Ok(true),
            )
            .is_err(),
            "missing selected peer auth cannot use existing ambient auth"
        );
        Ok(())
    }
}
