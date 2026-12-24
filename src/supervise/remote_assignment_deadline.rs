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

/// The stop predicate and the final acceptance check use the same clock and
/// latch invalid observations across every child scope.
pub(super) struct ActiveAssignmentDeadline {
    original: Option<AssignmentDeadline>,
    timeout: Duration,
    last_tick: std::sync::Mutex<Option<u64>>,
}

impl ActiveAssignmentDeadline {
    pub(super) fn new(
        original: Option<AssignmentDeadline>,
        timeout: Duration,
        initial_tick: Option<u64>,
    ) -> Self {
        Self {
            original,
            timeout,
            last_tick: std::sync::Mutex::new(initial_tick),
        }
    }

    pub(super) fn remaining(&self) -> Duration {
        let (Some(original), Ok(mut previous)) = (&self.original, self.last_tick.lock()) else {
            return Duration::ZERO;
        };
        let Some(last) = *previous else {
            return Duration::ZERO;
        };
        let observation = clock_epoch().and_then(|epoch| Ok((epoch, clock_nanos()?)));
        let Some((epoch, now)) = observation.ok().filter(|(_, now)| *now >= last) else {
            *previous = None;
            return Duration::ZERO;
        };
        let remaining = original.remaining_at(&epoch, now, self.timeout);
        *previous = (!remaining.is_zero()).then_some(now);
        remaining
    }

    pub(super) fn expired(&self) -> bool {
        self.remaining().is_zero()
    }
}

#[cfg(test)]
thread_local! {
    static BOOT_TEST_TICK: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(in crate::supervise) fn with_ssh_deadline_test_clock<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            BOOT_TEST_TICK.with(|tick| tick.set(self.0));
        }
    }
    let tick = clock_nanos().expect("test boot clock origin");
    let _restore = Restore(BOOT_TEST_TICK.with(|slot| slot.replace(Some(tick))));
    run()
}

#[cfg(all(test, target_os = "linux"))]
pub(in crate::supervise) fn advance_ssh_deadline_test_clock(elapsed: Duration) {
    BOOT_TEST_TICK.with(|slot| {
        let current = slot.get().expect("scoped SSH boot clock");
        let elapsed = u64::try_from(elapsed.as_nanos()).expect("test elapsed nanoseconds");
        slot.set(Some(
            current
                .checked_add(elapsed)
                .expect("test boot clock overflow"),
        ));
    });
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
        if let Some(tick) = BOOT_TEST_TICK.with(std::cell::Cell::get) {
            return Ok(tick);
        }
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
