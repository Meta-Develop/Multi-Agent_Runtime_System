//! Host-owned, account-bound VM CAM metadata capability.
//!
//! The VM bridge must forward a private session capability rather than the
//! unrestricted host authority socket. Provider refresh/login state stays in CAM.
//! A metadata bridge alone never establishes provider execution readiness.

pub use coding_agent_manager_lib::account_authority::vm_bridge::{
    execution_support, execution_support_for, guest_login_guidance, prepare_session, VmCamCatalog,
    VmCamError, VmCamExecutionSupport, VmCamReadiness, VmCamSession,
};

mod route;
#[cfg(target_os = "macos")]
pub(crate) use route::prepare_bridge_observation;
#[cfg(any(target_os = "linux", test))]
pub(crate) use route::DoctorObservation;
#[cfg(target_os = "linux")]
pub(crate) use route::{
    active_catalog, active_catalog_for, active_catalog_is_exclusive, active_catalogs, active_relay,
    active_relay_for, bind_run_from_stdin, read_doctor_observation, GuestRelay,
};
