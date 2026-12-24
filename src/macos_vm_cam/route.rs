use super::{VmCamCatalog, VmCamReadiness};
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

const MAX_PACKET_BYTES: usize = coding_agent_manager_lib::account_authority::MAX_RESPONSE_BYTES;
#[cfg(target_os = "macos")]
pub(crate) const DOCTOR_INPUT_FLAG: &str = "--lima-cam-observation-stdin";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DoctorPacket {
    readiness: VmCamReadiness,
    catalog: Option<VmCamCatalog>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DoctorObservation {
    pub(crate) provider_id: String,
    pub(crate) selection_revision: u64,
    pub(crate) binding_sha256: String,
    pub(crate) catalog_sha256: Option<String>,
    pub(crate) metadata_bridge_ready: bool,
    pub(crate) execution_support: super::VmCamExecutionSupport,
    pub(crate) vm_execution_ready: bool,
}

impl DoctorPacket {
    fn observation(&self) -> Result<DoctorObservation> {
        use super::VmCamExecutionSupport;
        let ready = &self.readiness;
        let support = super::execution_support(&ready.binding.provider_id);
        ensure!(
            !ready.authority_id.is_empty()
                && ready.metadata_bridge_ready
                && ready.execution_support == support
                && support != VmCamExecutionSupport::UnsupportedProvider
                && !ready.vm_execution_ready
                && ready.catalog_observed == self.catalog.is_some(),
            "invalid Lima CAM diagnostic readiness"
        );
        if let Some(catalog) = &self.catalog {
            catalog.validate(&ready.authority_id, &ready.binding)?;
        }
        Ok(DoctorObservation {
            provider_id: ready.binding.provider_id.clone(),
            selection_revision: ready.binding.selection_revision,
            binding_sha256: crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&(
                "mars-lima-cam-doctor-binding-v1",
                &ready.authority_id,
                &ready.binding,
            ))?),
            catalog_sha256: self.catalog.as_ref().map(|catalog| catalog.sha256.clone()),
            metadata_bridge_ready: true,
            execution_support: support,
            vm_execution_ready: false,
        })
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_doctor_observation(input: impl std::io::Read) -> Result<DoctorObservation> {
    use std::io::Read;

    let mut bytes = Vec::new();
    input
        .take(MAX_PACKET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_PACKET_BYTES,
        "Lima CAM diagnostic exceeded its bounded input size"
    );
    serde_json::from_slice::<DoctorPacket>(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid Lima CAM diagnostic envelope"))?
        .observation()
}

#[cfg(target_os = "macos")]
pub(crate) fn prepare_bridge_observation(
    subcommand: &str,
) -> Result<Option<(super::VmCamSession, Vec<u8>)>> {
    use super::VmCamExecutionSupport;

    let provider = match std::env::var("MARS_LIMA_CAM_PROVIDER") {
        Ok(provider) => provider,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(error) => return Err(error).context("invalid MARS_LIMA_CAM_PROVIDER"),
    };
    let support = super::execution_support(&provider);
    ensure!(
        support != VmCamExecutionSupport::UnsupportedProvider,
        "MARS_LIMA_CAM_PROVIDER must select a supported Desktop provider"
    );
    match subcommand {
        "doctor" => {
            let profile = std::env::var("MARS_LIMA_CAM_NETWORK_PROFILE").context(
                "set MARS_LIMA_CAM_NETWORK_PROFILE=egress to request host CAM diagnostics",
            )?;
            prepare_doctor_packet(&provider, &profile).map(Some)
        }
        "run" | "resume" | "re-audit" | "consult" | "refresh-codex-models" => {
            let reason = match support {
                VmCamExecutionSupport::HostBrokerRequired => {
                    "the selected host provider needs a VM execution broker"
                }
                _ => "the selected provider requires guest-local authentication",
            };
            anyhow::bail!(
                "Lima CAM execution refused: {reason}. For separate guest authentication, unset MARS_LIMA_CAM_PROVIDER and use the guest account setup"
            )
        }
        _ => Ok(None),
    }
}

#[cfg(target_os = "macos")]
fn prepare_doctor_packet(
    provider_id: &str,
    network_profile: &str,
) -> Result<(super::VmCamSession, Vec<u8>)> {
    use coding_agent_manager_lib::{
        account_authority::{AuthorityContext, StoredAccountRegistry},
        paths,
    };
    use std::sync::Arc;

    ensure!(
        network_profile == "egress",
        "Lima CAM needs an egress profile. Offline and unknown profiles refuse host CAM attachments"
    );
    ensure!(
        std::env::var_os("CAM_ACCOUNT_AUTHORITY_SOCKET").is_none()
            && std::env::var_os("MARS_CAM_AUTHORITY_SOCKET").is_none(),
        "Lima CAM cannot attach an external host authority. Use the Desktop-managed local store"
    );
    let dirs = paths::project_dirs().context("cannot resolve the Desktop CAM data directory")?;
    let metadata = paths::stored_accounts_path(dirs.data_dir());
    ensure!(
        std::fs::symlink_metadata(&metadata).is_ok_and(|entry| entry.is_file()),
        "host Desktop CAM has no local account metadata"
    );
    let registry = StoredAccountRegistry::new(metadata);
    let binding = registry
        .selected_binding(provider_id)
        .map_err(|_| anyhow::anyhow!("host Desktop CAM could not verify its selected account"))?
        .context("select an account for this provider in host MARS Desktop")?;
    let session = super::prepare_session(
        network_profile,
        Arc::new(AuthorityContext::new(registry)),
        binding,
    )?;
    let catalog = session.catalog().ok();
    let mut readiness = session.readiness()?;
    readiness.catalog_observed = catalog.is_some();
    let packet = DoctorPacket { readiness, catalog };
    packet.observation()?;
    let bytes = serde_json::to_vec(&packet).context("encode Lima CAM diagnostic")?;
    ensure!(
        bytes.len() <= MAX_PACKET_BYTES,
        "Lima CAM diagnostic exceeds its size limit"
    );
    Ok((session, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use coding_agent_manager_lib::account_authority::SelectedAccountBinding;

    fn diagnostic_packet() -> DoctorPacket {
        DoctorPacket {
            readiness: VmCamReadiness {
                authority_id: "fixture-authority".into(),
                binding: SelectedAccountBinding {
                    provider_id: "claude-code".into(),
                    account_id: "fixture-private-account".into(),
                    account_incarnation: "fixture-incarnation".into(),
                    selection_revision: 1,
                },
                metadata_bridge_ready: true,
                catalog_observed: false,
                execution_support: super::super::VmCamExecutionSupport::HostBrokerRequired,
                vm_execution_ready: false,
            },
            catalog: None,
        }
    }

    #[test]
    fn lima_cam_doctor_reports_binding_without_account_identifiers() -> Result<()> {
        let packet = diagnostic_packet();
        let serialized = serde_json::to_vec(&packet)?;
        let observation = read_doctor_observation(serialized.as_slice())?;
        let report = serde_json::to_string(&observation)?;
        assert_eq!(observation.provider_id, "claude-code");
        assert!(observation.metadata_bridge_ready);
        assert!(!observation.vm_execution_ready);
        assert!(observation.catalog_sha256.is_none());
        assert!(!report.contains("fixture-private-account"));
        assert!(!report.contains("fixture-incarnation"));
        Ok(())
    }

    #[test]
    fn lima_cam_doctor_refuses_unsubstantiated_catalog_or_execution() -> Result<()> {
        let mut packet = diagnostic_packet();
        packet.readiness.catalog_observed = true;
        assert!(read_doctor_observation(serde_json::to_vec(&packet)?.as_slice()).is_err());
        packet.readiness.catalog_observed = false;
        packet.readiness.vm_execution_ready = true;
        assert!(read_doctor_observation(serde_json::to_vec(&packet)?.as_slice()).is_err());
        Ok(())
    }
}
