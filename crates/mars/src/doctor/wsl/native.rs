//! The only host-dependent part of WSL doctor; never used by unit tests.
//!
//! Observations reuse the route's contained probe: the system `wsl.exe` is
//! created directly inside a private kill-on-close Job Object with a hidden
//! console, so a doctor that exits or is killed never leaves an observation
//! running outside containment.

use super::{Observation, WslDoctorProbe};
use crate::wsl_route::ProbeFailure;
use std::time::{Duration, Instant};

pub(super) struct NativeProbe;

const TIMEOUT: Duration = Duration::from_secs(20);

impl WslDoctorProbe for NativeProbe {
    fn observe(&self, observation: &Observation) -> Result<String, String> {
        // The contained probe resolves the system wsl.exe, never a checkout
        // or ambient PATH. Missing system WSL is an observation, not an
        // invitation to install it.
        let mut argv = vec!["wsl.exe".to_string()];
        argv.extend(observation.arguments());
        crate::wsl_route::probe_contained(&argv, Instant::now() + TIMEOUT, false).map_err(
            |failure| match failure {
                ProbeFailure::TimedOut => {
                    "WSL observation timed out; no setup or login attempted".into()
                }
                other => format!("cannot observe WSL: {other}; no setup or login attempted"),
            },
        )
    }
}
