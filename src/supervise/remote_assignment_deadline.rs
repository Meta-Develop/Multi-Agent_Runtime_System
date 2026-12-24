use super::*;

/// An assignment cannot acquire execution time from a reboot, another clock
/// namespace, wall-clock corrections, or a newly constructed command.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AssignmentDeadline {
    epoch: String,
    started_ns: u64,
    expires_ns: u64,
}

impl AssignmentDeadline {
    pub(super) fn new(epoch: String, started_ns: u64, timeout: Duration) -> Result<Self> {
        let timeout_ns = u64::try_from(timeout.as_nanos())
            .context("SSH assignment deadline exceeds the monotonic clock range")?;
        let expires_ns = started_ns
            .checked_add(timeout_ns)
            .context("SSH assignment deadline exceeds the monotonic clock range")?;
        Ok(Self {
            epoch,
            started_ns,
            expires_ns,
        })
    }

    pub(super) fn validate(&self) -> Result<()> {
        Digest::new(self.epoch.clone())?;
        if self.expires_ns < self.started_ns {
            bail!("SSH assignment deadline precedes its clock origin");
        }
        Ok(())
    }

    pub(super) fn remaining_at(&self, epoch: &str, now_ns: u64, timeout: Duration) -> Duration {
        let Some(timeout_ns) = self.expires_ns.checked_sub(self.started_ns) else {
            return Duration::ZERO;
        };
        if epoch != self.epoch
            || now_ns < self.started_ns
            || timeout.as_nanos() != u128::from(timeout_ns)
        {
            return Duration::ZERO;
        }
        Duration::from_nanos(self.expires_ns.saturating_sub(now_ns))
    }
}

pub(super) fn clock_epoch() -> Result<String> {
    #[cfg(test)]
    {
        Ok("a".repeat(64))
    }

    #[cfg(all(not(test), target_os = "linux"))]
    {
        use std::os::unix::fs::MetadataExt;
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let boot_id = boot_id.trim();
        anyhow::ensure!(
            boot_id.len() == 36
                && boot_id.bytes().enumerate().all(|(index, byte)| {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        byte == b'-'
                    } else {
                        byte.is_ascii_hexdigit()
                    }
                }),
            "invalid Linux boot identity"
        );
        let ns = fs::metadata("/proc/self/ns/time")?;
        let offsets = fs::read_to_string("/proc/self/timens_offsets")?;
        Ok(crate::artifacts::state_auth::sha256_hex(
            format!(
                "linux-boottime-v1:{boot_id}:{}:{}:{offsets}",
                ns.dev(),
                ns.ino()
            )
            .as_bytes(),
        ))
    }
    #[cfg(all(not(test), target_os = "macos"))]
    {
        let mut value = [0u8; 64];
        let mut len = value.len();
        // SAFETY: The writable buffer has the supplied length, and the input
        // pointer is null because this is a read-only sysctl.
        let result = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                value.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error()).context("read macOS boot identity");
        }
        let value = value
            .get(..len)
            .and_then(|value| value.strip_suffix(&[0]))
            .filter(|value| value.len() == 36)
            .context("invalid macOS boot identity")?;
        Ok(crate::artifacts::state_auth::sha256_hex(
            &[b"macos-monotonic-raw-v1:".as_slice(), value].concat(),
        ))
    }
    #[cfg(not(any(test, target_os = "linux", target_os = "macos")))]
    bail!("durable SSH assignment clock is unavailable on this platform")
}

pub(super) fn clock_nanos() -> Result<u64> {
    #[cfg(test)]
    {
        // Feed the existing transport fake clock into the durable deadline.
        // Keep the origin across fresh tokens and coordinator objects.
        thread_local! {
            static ORIGIN: Instant = super::tests::assignment_deadline_now();
        }
        ORIGIN.with(|origin| {
            u64::try_from(
                super::tests::assignment_deadline_now()
                    .checked_duration_since(*origin)
                    .context("SSH test clock origin is unavailable")?
                    .as_nanos(),
            )
            .context("SSH test clock exceeds the monotonic clock range")
        })
    }
    #[cfg(all(not(test), any(target_os = "linux", target_os = "macos")))]
    {
        #[cfg(target_os = "linux")]
        let clock = libc::CLOCK_BOOTTIME;
        #[cfg(target_os = "macos")]
        let clock = libc::CLOCK_MONOTONIC_RAW;
        let mut value = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: value is a valid writable timespec for this call.
        if unsafe { libc::clock_gettime(clock, &mut value) } != 0 {
            return Err(std::io::Error::last_os_error()).context("read SSH boot clock");
        }
        let seconds = u64::try_from(value.tv_sec)?;
        let nanos = u64::try_from(value.tv_nsec)?;
        anyhow::ensure!(nanos < 1_000_000_000, "invalid SSH boot clock nanoseconds");
        seconds
            .checked_mul(1_000_000_000)
            .and_then(|seconds| seconds.checked_add(nanos))
            .context("SSH boot clock exceeds the monotonic clock range")
    }
    #[cfg(not(any(test, target_os = "linux", target_os = "macos")))]
    bail!("durable SSH assignment clock is unavailable on this platform")
}
