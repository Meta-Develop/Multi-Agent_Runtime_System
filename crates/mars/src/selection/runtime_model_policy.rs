//! Mandatory runtime model identity policy, independent of routing economics.
//! Qualification, effort selection and acceptance remain the selector's job.
use crate::selection;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeModelPolicy {
    effective_date: String,
    source: String,
    required_models: BTreeMap<String, Vec<RequiredModel>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequiredModel {
    model: String,
    minimum_cli_version: String,
}

fn policy() -> &'static RuntimeModelPolicy {
    static POLICY: OnceLock<RuntimeModelPolicy> = OnceLock::new();
    POLICY.get_or_init(|| {
        let policy: RuntimeModelPolicy =
            serde_json::from_str(include_str!("data/runtime-model-policy.json"))
                .expect("bundled runtime model policy must validate");
        assert!(!policy.effective_date.is_empty() && !policy.source.is_empty());
        for list in policy.required_models.values() {
            assert!(!list.is_empty(), "policy list must not be empty");
            let mut seen = BTreeSet::new();
            for entry in list {
                assert!(
                    seen.insert(entry.model.as_str()),
                    "policy list must not repeat a model"
                );
            }
        }
        policy
    })
}

fn parse_numeric_identifier(part: &str) -> Option<u32> {
    if part.is_empty()
        || (part.len() > 1 && part.starts_with('0'))
        || !part.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    part.parse().ok()
}

fn parse_version_tuple(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split('.');
    let major = parse_numeric_identifier(parts.next()?)?;
    let minor = parse_numeric_identifier(parts.next()?)?;
    let patch = parse_numeric_identifier(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some([major, minor, patch])
}

fn is_valid_build_metadata(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn is_valid_prerelease(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix.split('.').all(|segment| {
            if segment.is_empty()
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return false;
            }
            let all_digits = segment.bytes().all(|byte| byte.is_ascii_digit());
            !(all_digits && segment.len() > 1 && segment.starts_with('0'))
        })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ParsedCliVersion {
    core: [u32; 3],
    /// Stable releases (`true`) sort strictly higher than prereleases (`false`) with the same core tuple.
    stable: bool,
}

fn parse_semver_version(raw: &str) -> Option<ParsedCliVersion> {
    let (without_build, build) = match raw.split_once('+') {
        Some((head, tail)) => (head, Some(tail)),
        None => (raw, None),
    };
    if let Some(build) = build {
        if !is_valid_build_metadata(build) {
            return None;
        }
    }
    let (core, prerelease) = match without_build.split_once('-') {
        Some((head, tail)) => (head, Some(tail)),
        None => (without_build, None),
    };
    if let Some(prerelease) = prerelease {
        if !is_valid_prerelease(prerelease) {
            return None;
        }
    }
    Some(ParsedCliVersion {
        core: parse_version_tuple(core)?,
        stable: prerelease.is_none(),
    })
}

/// Minimum `codex-cli` version enforced at launch by `src/external_agent.rs`.
/// Models whose `minimum_cli_version` exceeds this baseline (e.g. `gpt-6.3-astra`
/// requiring `0.177.0`) require explicit verified CLI version evidence even on
/// prior-backed catalogs.
const BASELINE_AUDITED_CLI_VERSION: ParsedCliVersion = ParsedCliVersion {
    core: [0, 169, 1],
    stable: true,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ObservedCliVersion {
    /// A valid SemVer CLI version parsed from the catalog revision.
    Verified(ParsedCliVersion),
    /// A CLI-observed catalog (`account-observe-sha256:...` or explicit `client_version=`)
    /// whose version is missing, `unknown`, or malformed — always fail closed.
    InvalidOrMissingObserved,
    /// A non-`account-observe` in-memory/prior-backed catalog without `client_version=`.
    /// Admits only models at or below `BASELINE_AUDITED_CLI_VERSION` and fails closed
    /// for any model requiring a newer CLI floor.
    UnversionedPriorBacked,
}

fn catalog_cli_version(catalog: &selection::RuntimeCatalog) -> ObservedCliVersion {
    let prefix = format!("{}-", catalog.runtime);
    if let Some(raw) = catalog.revision.strip_prefix(&prefix) {
        return match parse_semver_version(raw) {
            Some(version) => ObservedCliVersion::Verified(version),
            None => ObservedCliVersion::InvalidOrMissingObserved,
        };
    }
    if let Some((_, raw)) = catalog.revision.split_once(";client_version=") {
        if raw == "unknown" {
            return ObservedCliVersion::UnversionedPriorBacked;
        }
        return match parse_semver_version(raw) {
            Some(version) => ObservedCliVersion::Verified(version),
            None => ObservedCliVersion::InvalidOrMissingObserved,
        };
    }
    if let Some(raw) = catalog.revision.strip_prefix("client_version=") {
        if raw == "unknown" {
            return ObservedCliVersion::UnversionedPriorBacked;
        }
        return match parse_semver_version(raw) {
            Some(version) => ObservedCliVersion::Verified(version),
            None => ObservedCliVersion::InvalidOrMissingObserved,
        };
    }
    if catalog.revision.starts_with("account-observe-sha256:") {
        return ObservedCliVersion::UnversionedPriorBacked;
    }
    ObservedCliVersion::UnversionedPriorBacked
}

fn entry_satisfies_cli_version(
    entry: &RequiredModel,
    observed_version: ObservedCliVersion,
) -> bool {
    let Some(minimum) = parse_semver_version(&entry.minimum_cli_version) else {
        return false;
    };
    match observed_version {
        ObservedCliVersion::Verified(observed) => observed >= minimum,
        ObservedCliVersion::InvalidOrMissingObserved => false,
        ObservedCliVersion::UnversionedPriorBacked => minimum <= BASELINE_AUDITED_CLI_VERSION,
    }
}

/// Returns `Ok(())` when `observed_raw_version` satisfies the policy-declared
/// minimum CLI version for `(runtime, model)` using full SemVer precedence
/// (including prerelease ordering), or `Err(minimum_cli_version)` when the
/// version is below the floor or unparseable.
pub(crate) fn check_cli_version_for_model(
    runtime: &str,
    model: &str,
    observed_raw_version: &str,
) -> Result<(), &'static str> {
    let Some(list) = policy().required_models.get(runtime) else {
        return Ok(());
    };
    let Some(entry) = list.iter().find(|entry| entry.model == model) else {
        return Ok(());
    };
    let Some(minimum) = parse_semver_version(&entry.minimum_cli_version) else {
        return Err(entry.minimum_cli_version.as_str());
    };
    match parse_semver_version(observed_raw_version) {
        Some(observed) if observed >= minimum => Ok(()),
        _ => Err(entry.minimum_cli_version.as_str()),
    }
}

/// Returns the policy-declared minimum CLI version `(major, minor, patch)` for
/// `(runtime, model)`, if any.
#[cfg(test)]
pub(crate) fn minimum_cli_version_for_model(runtime: &str, model: &str) -> Option<(u64, u64, u64)> {
    let list = policy().required_models.get(runtime)?;
    let entry = list.iter().find(|entry| entry.model == model)?;
    let parsed = parse_semver_version(&entry.minimum_cli_version)?;
    Some((
        u64::from(parsed.core[0]),
        u64::from(parsed.core[1]),
        u64::from(parsed.core[2]),
    ))
}

/// Enforces only CLI minimum-version compatibility gates.
///
/// Never hard-locks a runtime to a single preferred model: all compatible,
/// non-prohibited models remain eligible so the objective function picks the
/// optimal `(runtime, model, effort)` based on cost, quality, quota/usage
/// pressure, reset timing, switch cost, and local outcome history.
pub(crate) fn constrain(input: &mut selection::SelectionInput) {
    let trusted_codex = crate::codex_catalog::current_trusted_version();
    constrain_with_trusted_codex_version(input, trusted_codex.as_deref());
}

fn trusted_codex_cli_version(trusted_codex_version: Option<&str>) -> Option<ObservedCliVersion> {
    trusted_codex_version.map(|raw| match parse_semver_version(raw) {
        Some(version) => ObservedCliVersion::Verified(version),
        None => ObservedCliVersion::InvalidOrMissingObserved,
    })
}

/// Policy models whose minimum CLI version `catalog` does not satisfy, judged
/// from that catalog's own observed CLI version (and the trusted Codex version
/// for the Codex runtime).
fn cli_gated_policy_models(
    catalog: &selection::RuntimeCatalog,
    trusted_codex: Option<ObservedCliVersion>,
) -> BTreeSet<String> {
    let Some(list) = policy().required_models.get(&catalog.runtime) else {
        return BTreeSet::new();
    };
    let observed_version = catalog_cli_version(catalog);
    let trusted_override = if catalog.runtime == "codex" {
        trusted_codex
    } else {
        None
    };
    list.iter()
        .filter(|entry| {
            !entry_satisfies_cli_version(entry, observed_version)
                || trusted_override
                    .is_some_and(|trusted| !entry_satisfies_cli_version(entry, trusted))
        })
        .map(|entry| entry.model.clone())
        .collect()
}

/// Models `catalog` may not run because its own observed CLI version is below
/// the policy floor. Sibling account catalogs are judged one by one with this
/// before they are combined, so a newer sibling never launders an older one.
pub(crate) fn cli_gated_models(catalog: &selection::RuntimeCatalog) -> BTreeSet<String> {
    let trusted_codex = crate::codex_catalog::current_trusted_version();
    cli_gated_models_with_trusted_codex_version(catalog, trusted_codex.as_deref())
}

pub(crate) fn cli_gated_models_with_trusted_codex_version(
    catalog: &selection::RuntimeCatalog,
    trusted_codex_version: Option<&str>,
) -> BTreeSet<String> {
    cli_gated_policy_models(catalog, trusted_codex_cli_version(trusted_codex_version))
}

pub(crate) fn constrain_with_trusted_codex_version(
    input: &mut selection::SelectionInput,
    trusted_codex_version: Option<&str>,
) {
    let trusted_codex = trusted_codex_cli_version(trusted_codex_version);
    let mut forbidden = Vec::new();
    for catalog in &input.catalogs {
        let gated = cli_gated_policy_models(catalog, trusted_codex);
        if gated.is_empty() {
            continue;
        }
        // The selector compares the complete candidate key, so the gate must
        // name every account key it can generate for the runtime: the unnamed
        // key and each named account (several pools, or a quota overlay).
        let mut accounts: BTreeSet<Option<String>> = BTreeSet::new();
        accounts.insert(None);
        accounts.extend(
            selection::candidate_account_identities(input, &catalog.runtime)
                .into_iter()
                .map(|(key_account, _)| key_account),
        );
        for model in &catalog.models {
            if !gated.contains(&model.model) {
                continue;
            }
            for effort in &model.supported_efforts {
                for account_id in &accounts {
                    forbidden.push(selection::CandidateKey {
                        account_id: account_id.clone(),
                        runtime: catalog.runtime.clone(),
                        model: model.model.clone(),
                        effort: *effort,
                    });
                }
            }
        }
    }
    input.constraints.forbidden_candidates.extend(forbidden);
}

pub(crate) fn missing_model_guidance(input: &selection::SelectionInput) -> String {
    let priors = selection::built_in_prior_dataset().ok();
    let mut guidance = String::new();
    for catalog in &input.catalogs {
        let Some(list) = policy().required_models.get(&catalog.runtime) else {
            continue;
        };
        let observed_version = catalog_cli_version(catalog);
        let any_usable = catalog.models.iter().any(|model| {
            let incompatible_cli = list.iter().any(|entry| {
                entry.model == model.model && !entry_satisfies_cli_version(entry, observed_version)
            });
            let prohibited_by_prior = priors.as_ref().is_some_and(|dataset| {
                dataset.models.iter().any(|prior| {
                    prior.runtime == catalog.runtime
                        && prior.model == model.model
                        && (prior.prohibited
                            || prior
                                .prohibited_authority_roles
                                .contains(&input.task.authority_role))
                })
            });
            let has_non_forbidden_effort = model.supported_efforts.iter().any(|effort| {
                !input
                    .constraints
                    .forbidden_candidates
                    .contains(&selection::CandidateKey {
                        account_id: None,
                        runtime: catalog.runtime.clone(),
                        model: model.model.clone(),
                        effort: *effort,
                    })
            });
            model.available
                && model.access != Some(selection::ModelAccessOutcome::Unavailable)
                && !incompatible_cli
                && !prohibited_by_prior
                && has_non_forbidden_effort
        });
        if any_usable {
            continue;
        }
        let known = list
            .iter()
            .map(|entry| {
                format!(
                    "'{}' ({}-cli >= {})",
                    entry.model, catalog.runtime, entry.minimum_cli_version
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        guidance.push_str(&format!(
            "; no usable {} model is available in the observed catalog (known CLI version floors: {}); validate the selected account and rerun catalog preflight",
            catalog.runtime, known
        ));
    }
    guidance
}

#[cfg(test)]
fn version_tuple(version: &str) -> [u32; 3] {
    let parts = version.split('.').collect::<Vec<_>>();
    assert!(parts.len() == 3, "policy versions have three components");
    let mut tuple = [0u32; 3];
    for (slot, part) in tuple.iter_mut().zip(parts) {
        *slot = part.parse().expect("numeric policy version component");
    }
    tuple
}

#[cfg(test)]
pub(crate) fn offered_by_codex_cli_0_162(model: &str) -> bool {
    let Some(list) = policy().required_models.get("codex") else {
        return true;
    };
    !list.iter().any(|entry| {
        entry.model == model && version_tuple(&entry.minimum_cli_version) > [0, 162, 0]
    })
}
