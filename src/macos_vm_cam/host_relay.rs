//! Host-only credential custody for the Lima Claude inference relay.

use std::fs::File;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use coding_agent_manager_lib::account_authority::{authority_id_for, StoredAccountRegistry};
use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
use coding_agent_manager_lib::relay::RelayServer;

use super::{route::RunPacket, VmCamCatalog, VmCamSession};
use crate::account_authority::claude_credential::{
    now_unix_millis, open_credential_file, read_oauth_grant, require_private_managed_home,
    safe_account_component, verify_credential_source,
};
use crate::account_authority::CLAUDE_CODE_PROVIDER_ID;
use crate::runtime_adapter::claude::CLAUDE_MANAGED_AUXILIARY_MODEL;

const MAX_RELAY_LIFETIME_MILLIS: u64 = 3_600_000;

pub(super) struct HostRelay {
    runtime: Option<tokio::runtime::Runtime>,
    server: Option<RelayServer>,
    session: Arc<VmCamSession>,
}

impl HostRelay {
    pub(super) fn start(
        session: &Arc<VmCamSession>,
        registry: &StoredAccountRegistry,
        catalog: VmCamCatalog,
    ) -> Result<(Self, RunPacket)> {
        let binding = session.binding();
        catalog.validate(&authority_id_for(registry.metadata_path()), binding)?;
        ensure!(
            binding.provider_id == CLAUDE_CODE_PROVIDER_ID
                && safe_account_component(&binding.account_id),
            "Lima relay requires a managed Claude account"
        );
        let account = registry.complete(&binding.provider_id, &binding.account_id)?;
        ensure!(
            account.account_incarnation == binding.account_incarnation
                && account.auth_kind == AuthKind::OAuth
                && account.material == StoredAccountMaterial::VendorHome,
            "Lima relay requires a complete host Claude OAuth vendor home"
        );
        let data = registry
            .metadata_path()
            .parent()
            .context("missing host CAM data directory")?;
        let home = coding_agent_manager_lib::providers::managed_account_dir(
            data,
            &binding.provider_id,
            &binding.account_id,
        );
        require_private_managed_home(data, &home)?;
        let credential_path = home.join(".credentials.json");
        let mut credential = open_credential_file(&credential_path)?;
        let now = now_unix_millis()?;
        // This route never refreshes or copies a login. CAM and its normal
        // credential writer keep their existing refresh ownership.
        let (bearer, identity, expires) = read_oauth_grant(&mut credential, now + 30_000)?;
        let deadline = expires.min(now + MAX_RELAY_LIFETIME_MILLIS);
        session.verify_active()?;
        let mut random = [0; 32];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let relay_token = crate::artifacts::state_auth::sha256_hex(&random);
        let mut models = catalog
            .selectable_model_ids()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        ensure!(
            !models.is_empty(),
            "Lima relay account catalog admits no selectable model"
        );
        // The pinned native client may issue this auxiliary request alongside
        // the selected primary. This relay's model allowlist does not validate
        // auxiliary request shape: it relies on the guest broker to reject
        // Haiku requests with tools before forwarding them here.
        models.push(CLAUDE_MANAGED_AUXILIARY_MODEL.into());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let lease = Arc::clone(session);
        let credential = Mutex::new(credential);
        let server = runtime.block_on(RelayServer::start_vm_claude(
            relay_token.clone(),
            bearer,
            models,
            move || {
                now_unix_millis().is_ok_and(|now| now < deadline)
                    && lease.verify_active().is_ok()
                    && credential.lock().is_ok_and(|file| {
                        verify_credential_source(&file, &credential_path, &identity).is_ok()
                    })
            },
        ))?;
        let relay_port = server.status().port;
        Ok((
            Self {
                runtime: Some(runtime),
                server: Some(server),
                session: Arc::clone(session),
            },
            RunPacket {
                catalog,
                relay_port,
                relay_token,
                relay_deadline_unix_millis: deadline,
            },
        ))
    }
}

impl Drop for HostRelay {
    fn drop(&mut self) {
        self.session.revoke();
        if let (Some(runtime), Some(server)) = (self.runtime.take(), self.server.take()) {
            let _ = runtime.block_on(server.stop());
            runtime.shutdown_timeout(Duration::from_millis(500));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Write};
    use std::net::{Ipv4Addr, TcpStream};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use coding_agent_manager_lib::account_authority::{
        AccountObserveResult, AuthorityContext, CategoryObservation, ModelAccessOutcome,
        ModelCatalogProvenance, ModelCatalogSourceKind, ModelsObservation, ObservedModel,
    };
    use coding_agent_manager_lib::{paths, providers};

    use super::*;

    fn readiness_status(packet: &RunPacket) -> Result<String> {
        let timeout = Duration::from_secs(5);
        let mut stream =
            TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, packet.relay_port).into(), timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        write!(
            stream,
            "GET /mars-vm/ready HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            packet.relay_token
        )?;
        let mut status = String::new();
        BufReader::new(stream).read_line(&mut status)?;
        Ok(status)
    }

    #[test]
    fn replacing_managed_credentials_revokes_host_relay_admission() -> Result<()> {
        let data = tempfile::tempdir()?;
        let provider = CLAUDE_CODE_PROVIDER_ID;
        let account = "test-account";
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(data.path()));
        registry.begin_add(
            provider,
            account,
            "Test account",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        registry.complete_add(provider, account)?;
        registry.select_complete_revision(provider, account, None)?;
        let binding = registry
            .selected_binding(provider)?
            .context("test account binding")?;
        let context = AuthorityContext::new(StoredAccountRegistry::new(registry.metadata_path()));
        let session = Arc::new(super::super::prepare_session(
            "egress",
            Arc::new(context),
            binding.clone(),
        )?);
        let catalog = VmCamCatalog::from_observation(
            &authority_id_for(registry.metadata_path()),
            &binding,
            &AccountObserveResult {
                binding: binding.clone(),
                observed_at: "2026-12-24T00:00:00Z".into(),
                auth: None,
                models: Some(CategoryObservation::observed(ModelsObservation {
                    models: vec![ObservedModel {
                        model_id: "claude-fixture".into(),
                        supported_efforts: Some(vec!["high".into()]),
                        default_effort: Some("high".into()),
                        access: ModelAccessOutcome::UnknownAccess,
                    }],
                    provenance: Some(ModelCatalogProvenance {
                        source_kind: ModelCatalogSourceKind::ManagedHomeCache,
                        fetched_at: Some("2026-12-24T00:00:00Z".into()),
                        client_version: Some("fixture".into()),
                        stale: false,
                        principal_binding: None,
                        access_basis: None,
                    }),
                })),
                quota: None,
            },
        )?;
        let home = providers::managed_account_dir(data.path(), provider, account);
        fs::create_dir_all(&home)?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        let credentials = home.join(".credentials.json");
        let grant = serde_json::json!({"claudeAiOauth": {
            "accessToken": "synthetic-test-grant",
            "expiresAt": now_unix_millis()? + MAX_RELAY_LIFETIME_MILLIS,
        }});
        let replacement = home.join("replacement.json");
        for path in [&credentials, &replacement] {
            let file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)?;
            serde_json::to_writer(file, &grant)?;
        }

        let (_relay, packet) = HostRelay::start(&session, &registry, catalog)?;
        assert_eq!(readiness_status(&packet)?, "HTTP/1.1 204 No Content\r\n");
        // Atomic replacement uses identical contents, so only file identity changes.
        fs::rename(replacement, credentials)?;
        session.verify_active()?;
        assert_eq!(
            readiness_status(&packet)?,
            "HTTP/1.1 503 Service Unavailable\r\n"
        );
        Ok(())
    }
}
