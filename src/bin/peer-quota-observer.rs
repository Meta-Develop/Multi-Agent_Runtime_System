//! Authority-host-only bridge for independently verified final allowance units.
//!
//! Usage: peer-quota-observer AUTHORITY_DIR AUTHORITY_ID GENERATION ACCOUNT_ID
//! HOST_ID ATTEMPT_SHA256 --verified-final-actual-units UNITS
//!
//! Run only as the trusted local authority owner. The caller must independently
//! verify the final actual allowance units, including zero for verified unused
//! work. A digest correlates a claim; it supplies no evidence of final usage.
//! Never pass credentials, token counters, partial usage or peer journal guesses.
//! This command stages an observation; coordinator reconciliation releases holds.

use multi_agent_runtime_system::peer_quota::{
    authority::{AuthorityIdentity, PeerQuotaStore, QuotaAttempt},
    PeerQuotaError, PeerUsageSettlement,
};
use std::{
    ffi::OsString,
    io::Write,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_PATH_BYTES: usize = 4096;
const VERIFIED_UNITS_FLAG: &str = "--verified-final-actual-units";

struct Observation {
    directory: PathBuf,
    authority: AuthorityIdentity,
    account_id: u64,
    host_id: u64,
    attempt: QuotaAttempt,
    actual_units: u64,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    ObservationRecorded,
}

#[derive(serde::Serialize)]
struct Receipt {
    outcome: Outcome,
}

fn number(value: &std::ffi::OsStr, allow_zero: bool) -> Result<u64, PeerQuotaError> {
    let text = value.to_str().ok_or(PeerQuotaError::InvalidRequest)?;
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(PeerQuotaError::InvalidRequest);
    }
    text.parse::<u64>()
        .ok()
        .filter(|value| allow_zero || *value != 0)
        .ok_or(PeerQuotaError::InvalidRequest)
}

fn digest(value: &std::ffi::OsStr) -> Result<QuotaAttempt, PeerQuotaError> {
    let text = value.to_str().ok_or(PeerQuotaError::InvalidRequest)?;
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PeerQuotaError::InvalidRequest);
    }
    let mut attempt = [0; 32];
    for (index, byte) in attempt.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| PeerQuotaError::InvalidRequest)?;
    }
    if attempt == [0; 32] {
        return Err(PeerQuotaError::InvalidRequest);
    }
    Ok(attempt)
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Observation, PeerQuotaError> {
    // Bound argument collection and every field before touching authority state.
    let args: Vec<_> = args.into_iter().take(9).collect();
    if args.len() != 8
        || args[0].as_encoded_bytes().is_empty()
        || args[0].as_encoded_bytes().len() > MAX_PATH_BYTES
        || args[6] != VERIFIED_UNITS_FLAG
    {
        return Err(PeerQuotaError::InvalidRequest);
    }
    let directory = PathBuf::from(&args[0]);
    if !directory.is_absolute() {
        return Err(PeerQuotaError::InvalidRequest);
    }
    Ok(Observation {
        directory,
        authority: AuthorityIdentity {
            authority_id: number(&args[1], false)?,
            generation: number(&args[2], false)?,
        },
        account_id: number(&args[3], false)?,
        host_id: number(&args[4], false)?,
        attempt: digest(&args[5])?,
        actual_units: number(&args[7], true)?,
    })
}

fn unix_time() -> Result<u64, PeerQuotaError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| PeerQuotaError::ClockSkew)
}

fn stage(observation: &Observation) -> Result<Outcome, PeerQuotaError> {
    // No bootstrap, remote fallback or caller-supplied timestamp. Store access
    // enforces the existing local ownership, private permissions and bindings.
    let store = PeerQuotaStore::new(
        &observation.directory,
        observation.authority,
        Duration::from_secs(2),
    )?;
    let request = store
        .claimed_attempt(
            observation.account_id,
            observation.host_id,
            observation.attempt,
        )?
        .ok_or(PeerQuotaError::ReservationUnknown)?;
    store.record_observed_usage(
        PeerUsageSettlement {
            account_id: request.account_id,
            host_id: request.host_id,
            reservation_id: request.reservation_id,
            actual_units: observation.actual_units,
        },
        unix_time()?,
    )?;
    Ok(Outcome::ObservationRecorded)
}

fn run() -> Result<(), PeerQuotaError> {
    let observation = parse(std::env::args_os().skip(1))?;
    let receipt = Receipt {
        outcome: stage(&observation)?,
    };
    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, &receipt).map_err(|_| PeerQuotaError::LedgerUnavailable)?;
    writeln!(output).map_err(|_| PeerQuotaError::LedgerUnavailable)
}

fn main() {
    if let Err(error) = run() {
        // PeerQuotaError has fixed messages and never includes caller inputs.
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments() -> Vec<OsString> {
        [
            if cfg!(windows) {
                r"C:\authority"
            } else {
                "/authority"
            },
            "9",
            "2",
            "1",
            "11",
            &"ab".repeat(32),
            VERIFIED_UNITS_FLAG,
            "0",
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }

    #[test]
    fn observer_parser_requires_bounded_exact_verified_inputs() {
        let valid = parse(arguments()).unwrap();
        assert_eq!(valid.actual_units, 0);
        assert_eq!(valid.attempt, [0xab; 32]);
        for (index, value) in [
            (0, "relative".to_owned()),
            (0, "/".repeat(MAX_PATH_BYTES + 1)),
            (1, "0".to_owned()),
            (2, "-1".to_owned()),
            (3, "+1".to_owned()),
            (4, "18446744073709551616".to_owned()),
            (5, "a".repeat(63)),
            (5, "g".repeat(64)),
            (5, "0".repeat(64)),
            (6, "--estimated-units".to_owned()),
            (7, "1.0".to_owned()),
            (7, "18446744073709551616".to_owned()),
        ] {
            let mut args = arguments();
            args[index] = value.into();
            assert!(matches!(parse(args), Err(PeerQuotaError::InvalidRequest)));
        }
        let mut args = arguments();
        args.push("extra".into());
        assert!(matches!(parse(args), Err(PeerQuotaError::InvalidRequest)));
        assert!(matches!(
            parse(arguments().into_iter().take(7)),
            Err(PeerQuotaError::InvalidRequest)
        ));
        let mut args = arguments();
        args[7] = u64::MAX.to_string().into();
        assert_eq!(parse(args).unwrap().actual_units, u64::MAX);
        let mut args = arguments();
        args[5] = "AB".repeat(32).into();
        assert_eq!(parse(args).unwrap().attempt, [0xab; 32]);
        assert_eq!(
            serde_json::to_string(&Receipt {
                outcome: Outcome::ObservationRecorded,
            })
            .unwrap(),
            r#"{"outcome":"observation_recorded"}"#
        );
    }

    #[cfg(unix)]
    const FIXTURE_DIRECTORY_ENV: &str = "PEER_QUOTA_OBSERVER_TEST_AUTHORITY_DIR";

    // Exercise the public forced-command API to create the same attempt claim
    // as a peer. The production observer never spawns a child or speaks SSH.
    #[cfg(unix)]
    #[test]
    fn observer_claim_fixture_endpoint() {
        let Some(directory) = std::env::var_os(FIXTURE_DIRECTORY_ENV) else {
            return;
        };
        let store = PeerQuotaStore::new(
            PathBuf::from(directory),
            AuthorityIdentity {
                authority_id: 9,
                generation: 2,
            },
            Duration::from_secs(2),
        )
        .unwrap();
        multi_agent_runtime_system::peer_quota::authority::serve_stdio_once(&store, 11, 1).unwrap();
    }

    #[cfg(unix)]
    fn fixture(
        actual_units: u64,
    ) -> (
        tempfile::TempDir,
        PeerQuotaStore,
        multi_agent_runtime_system::peer_quota::PeerAdmissionRequest,
        Observation,
    ) {
        use multi_agent_runtime_system::peer_quota::{AccountQuotaState, SharedQuotaLedger};
        use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, process::Stdio};

        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut args = arguments();
        args[0] = directory.path().canonicalize().unwrap().into_os_string();
        args[7] = actual_units.to_string().into();
        let observation = parse(args).unwrap();
        let store = PeerQuotaStore::new(
            &observation.directory,
            observation.authority,
            Duration::from_secs(2),
        )
        .unwrap();
        let now = unix_time().unwrap();
        store
            .provision(
                SharedQuotaLedger::new(
                    3600,
                    2,
                    BTreeMap::from([(1, AccountQuotaState::new(100, 0, now))]),
                )
                .unwrap(),
            )
            .unwrap();
        let request = store.reserve(1, 11, 80, now).unwrap();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "authority": observation.authority,
            "operation": {"ClaimAttempt": [request, observation.attempt]},
        }))
        .unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::observer_claim_fixture_endpoint",
                "--nocapture",
            ])
            .env(FIXTURE_DIRECTORY_ENV, &observation.directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        input.write_all(&bytes).unwrap();
        drop(input);
        assert!(child.wait_with_output().unwrap().status.success());
        assert_eq!(
            store.claimed_attempt(1, 11, observation.attempt).unwrap(),
            Some(request)
        );
        (directory, store, request, observation)
    }

    #[cfg(unix)]
    #[test]
    fn observer_stages_exact_actual_units_and_replays_without_double_charging() {
        use multi_agent_runtime_system::peer_quota::authority::PeerQuotaClient;

        for actual_units in [0, 37, 90] {
            let (_directory, store, request, mut observation) = fixture(actual_units);
            let client = PeerQuotaClient::CoordinatorLocal(store);
            assert_eq!(client.settle_claim(request).unwrap(), None);
            assert_eq!(stage(&observation), Ok(Outcome::ObservationRecorded));
            assert_eq!(stage(&observation), Ok(Outcome::ObservationRecorded));
            observation.actual_units = actual_units + 1;
            assert_eq!(stage(&observation), Err(PeerQuotaError::SettlementConflict));
            observation.actual_units = actual_units;
            let receipt = client.settle_claim(request).unwrap().unwrap();
            assert_eq!(receipt.settlement.actual_units, actual_units);
            assert_eq!(receipt.combined_used_units, actual_units);
            assert_eq!(receipt.remaining_reserved_units, 0);
            assert_eq!(stage(&observation), Ok(Outcome::ObservationRecorded));
            assert_eq!(client.settle_claim(request).unwrap(), Some(receipt));
            observation.actual_units += 1;
            assert_eq!(stage(&observation), Err(PeerQuotaError::SettlementConflict));
        }
    }

    #[cfg(unix)]
    #[test]
    fn observer_rejects_unknown_attempt_wrong_host_account_and_authority() {
        use multi_agent_runtime_system::peer_quota::authority::PeerQuotaClient;

        let (_directory, store, request, mut observation) = fixture(7);
        observation.attempt = [0xcd; 32];
        assert_eq!(stage(&observation), Err(PeerQuotaError::ReservationUnknown));
        observation.attempt = [0xab; 32];
        observation.host_id = 12;
        assert_eq!(stage(&observation), Err(PeerQuotaError::ReservationUnknown));
        observation.host_id = 11;
        observation.account_id = 2;
        assert_eq!(stage(&observation), Err(PeerQuotaError::ReservationUnknown));
        observation.account_id = 1;
        observation.authority.generation += 1;
        assert_eq!(stage(&observation), Err(PeerQuotaError::AuthorityMismatch));
        assert_eq!(
            PeerQuotaClient::CoordinatorLocal(store)
                .settle_claim(request)
                .unwrap(),
            None
        );
    }
}
