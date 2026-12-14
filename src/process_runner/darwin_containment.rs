use std::{collections::BTreeSet, fmt::Write as _, io};

#[derive(Default)]
struct DarwinSandboxProfileSpec<'a> {
    read_only_roots: &'a [&'a str],
    writable_roots: &'a [&'a str],
    masked_roots: &'a [&'a str],
    allow_network: bool,
    allow_process_fork: bool,
}

const BASE_PROFILE: &str = r#"(version 1)
(deny default)
(allow process-exec (subpath "/bin") (subpath "/usr/bin"))
(allow signal (target same-sandbox))
(allow sysctl-read)
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))
(allow file-read-metadata)
(allow file-read* (literal "/") (literal "/dev/null") (literal "/dev/urandom")
    (subpath "/bin") (subpath "/usr/bin") (subpath "/usr/lib")
    (subpath "/System/Library") (subpath "/Library/Preferences")
    (subpath "/private/var/db/dyld") (subpath "/private/var/select")
    (subpath "/System/Volumes/Preboot/Cryptexes"))
(allow file-write* (literal "/dev/null"))
"#;

fn validate_root(path: &str) -> io::Result<()> {
    let valid = path.strip_prefix('/').is_some_and(|relative| {
        !relative
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    }) && !path
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '"' | '\\'));
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid Seatbelt root {path:?}"),
        ))
    }
}

fn at_or_below(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl DarwinSandboxProfileSpec<'_> {
    fn roots(&self) -> impl Iterator<Item = &str> {
        self.read_only_roots
            .iter()
            .chain(self.writable_roots)
            .chain(self.masked_roots)
            .copied()
    }

    /// Callers must supply canonical, symlink-resolved roots because Seatbelt
    /// evaluates resolved paths such as `/private/var/...` for `/var/...`.
    /// This renderer validates path syntax. Enforcing canonical paths at the
    /// call site is a prerequisite for Slice 5 production use.
    fn render(&self) -> io::Result<String> {
        for root in self.roots() {
            validate_root(root)?;
        }
        let reads: BTreeSet<_> = self.read_only_roots.iter().copied().collect();
        let writes: BTreeSet<_> = self.writable_roots.iter().copied().collect();
        let masks: BTreeSet<_> = self.masked_roots.iter().copied().collect();
        if reads
            .iter()
            .any(|read| writes.iter().any(|write| at_or_below(read, write)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a read-only root overlaps a writable ancestor",
            ));
        }

        let mut profile = BASE_PROFILE.to_owned();
        if self.allow_process_fork {
            profile.push_str("(allow process-fork)\n");
        }
        if self.allow_network {
            profile.push_str("(allow network-outbound)\n");
        } else {
            profile.push_str("(deny network*)\n");
        }
        for root in reads {
            writeln!(profile, "(allow file-read* (subpath \"{root}\"))").unwrap();
        }
        for root in &writes {
            writeln!(
                profile,
                "(allow file-read* file-write* (subpath \"{root}\"))"
            )
            .unwrap();
        }

        // Later matching rules override earlier grants. Include metadata explicitly
        // to override its standalone allow. Existing hard links and alternate path
        // spellings on case-insensitive volumes remain outside this proof.
        let mut protected_ancestors = BTreeSet::new();
        for root in masks {
            writeln!(
                profile,
                "(deny file-read* file-read-data file-read-metadata file-write* (subpath \"{root}\"))"
            )
            .unwrap();
            let mut parent = root;
            while let Some((ancestor, _)) = parent.rsplit_once('/') {
                if writes.iter().any(|write| at_or_below(ancestor, write)) {
                    protected_ancestors.insert(ancestor);
                }
                parent = ancestor;
            }
        }
        // Prevent moving a masked subtree by renaming one of its writable ancestors.
        for ancestor in protected_ancestors {
            writeln!(profile, "(deny file-write* (literal \"{ancestor}\"))").unwrap();
        }
        Ok(profile)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SignalStatus {
    Signalable,
    Gone,
    Unsignalable,
}

fn classify_signal_errno(errno: i32) -> io::Result<SignalStatus> {
    match errno {
        0 => Ok(SignalStatus::Signalable),
        libc::ESRCH => Ok(SignalStatus::Gone),
        // XNU's killpg1 skips zombies, so even a zombie-only group returns EPERM.
        libc::EPERM => Ok(SignalStatus::Unsignalable),
        _ => Err(io::Error::from_raw_os_error(errno)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_runner::{
        classify_required_containment_backend, RequiredContainmentPlatform,
        RequiredContainmentRefusal,
    };

    #[test]
    fn macos_darwin_containment_classifies_signal_errno() {
        assert_eq!(classify_signal_errno(0).unwrap(), SignalStatus::Signalable);
        assert_eq!(
            classify_signal_errno(libc::ESRCH).unwrap(),
            SignalStatus::Gone
        );
        assert_eq!(
            classify_signal_errno(libc::EPERM).unwrap(),
            SignalStatus::Unsignalable
        );
        assert_eq!(
            classify_signal_errno(libc::EINVAL)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
    }

    #[test]
    fn macos_darwin_containment_sbpl_rejects_injection_and_relative_paths() {
        for path in [
            "/a\0b",
            "/a\nb",
            "/a\rb",
            "/a\"b",
            "/a\\b",
            "/a\tb",
            "/a\u{0085}b",
            "/a/../b",
            "/a/./b",
            "/a//b",
            "/a/",
            "/",
            "a/b",
            "C:/a",
            "",
        ] {
            let roots = &[path];
            for spec in [
                DarwinSandboxProfileSpec {
                    read_only_roots: roots,
                    ..Default::default()
                },
                DarwinSandboxProfileSpec {
                    writable_roots: roots,
                    ..Default::default()
                },
                DarwinSandboxProfileSpec {
                    masked_roots: roots,
                    ..Default::default()
                },
            ] {
                assert_eq!(
                    spec.render().unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }
        for read in ["/work", "/work/nested"] {
            assert_eq!(
                DarwinSandboxProfileSpec {
                    read_only_roots: &[read],
                    writable_roots: &["/work"],
                    ..Default::default()
                }
                .render()
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn macos_darwin_containment_sbpl_orders_masks_after_allows() {
        let spec = DarwinSandboxProfileSpec {
            read_only_roots: &["/z", "/work", "/workbench"],
            writable_roots: &["/work/write"],
            masked_roots: &["/work/write/parent/masked", "/work/secret"],
            ..Default::default()
        };
        let profile = spec.render().unwrap();
        assert!(profile.starts_with("(version 1)\n(deny default)\n"));
        assert!(profile.contains("(deny network*)"));
        assert!(!profile.contains("(allow process-fork)"));
        let read = profile
            .find("(allow file-read* (subpath \"/work\"))")
            .unwrap();
        let write = profile
            .find("(allow file-read* file-write* (subpath \"/work/write\"))")
            .unwrap();
        let mask = profile.find("(deny file-read* file-read-data file-read-metadata file-write* (subpath \"/work/write/parent/masked\"))").unwrap();
        assert!(read < write && write < mask);
        for ancestor in ["/work/write", "/work/write/parent"] {
            let deny = format!("(deny file-write* (literal \"{ancestor}\"))");
            assert!(profile.find(&deny).unwrap() > write);
        }
        assert!(!profile.contains("(deny file-write* (literal \"/work\"))"));
        let reordered = DarwinSandboxProfileSpec {
            read_only_roots: &["/workbench", "/work", "/z", "/work"],
            masked_roots: &["/work/secret", "/work/write/parent/masked"],
            ..spec
        };
        assert_eq!(profile, reordered.render().unwrap());
        let opted_in = DarwinSandboxProfileSpec {
            allow_network: true,
            allow_process_fork: true,
            ..Default::default()
        }
        .render()
        .unwrap();
        assert!(opted_in.contains("(allow network-outbound)"));
        assert!(opted_in.contains("(allow process-fork)"));
        assert!(!opted_in.contains("(deny network*)"));
        assert!(!opted_in.contains("network-bind"));
    }

    #[test]
    fn macos_darwin_containment_production_admission_remains_refused() {
        assert_eq!(
            classify_required_containment_backend(RequiredContainmentPlatform::MacOs),
            Err(RequiredContainmentRefusal::MacOsHasNoReviewedProfile)
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod live {
    use super::*;
    use libc::{c_int, pid_t};
    use std::{
        fs::{self, File},
        io::{Read, Seek, SeekFrom},
        mem::{size_of, MaybeUninit},
        net::TcpListener,
        os::unix::{fs::MetadataExt, process::CommandExt},
        path::{Path, PathBuf},
        process::{Child, Command, ExitStatus, Output, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
    const POLL: Duration = Duration::from_millis(10);
    const WAIT: Duration = Duration::from_secs(10);
    const TERM_GRACE: Duration = Duration::from_millis(150);
    const ALARM_BOUND: Duration = Duration::from_millis(3100);

    fn poll<T>(
        timeout: Duration,
        mut check: impl FnMut() -> io::Result<Option<T>>,
    ) -> io::Result<T> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(value) = check()? {
                return Ok(value);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(POLL.min(remaining));
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct ProcessIdentity {
        pid: pid_t,
        pgid: pid_t,
        started: (u64, u64),
    }

    fn live_identity(pid: pid_t) -> io::Result<Option<ProcessIdentity>> {
        assert!(pid > 1);
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = size_of::<libc::proc_bsdinfo>() as c_int;
        // A nonzero flavor argument includes zombies. A full return initializes info.
        let read = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                1,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if read != size {
            let error = io::Error::last_os_error();
            return if read == 0 && error.raw_os_error() == Some(libc::ESRCH) {
                Ok(None)
            } else {
                Err(io::Error::other(format!(
                    "proc_pidinfo({pid}) returned {read}: {error}"
                )))
            };
        }
        let info = unsafe { info.assume_init() };
        if info.pbi_status == libc::SZOMB {
            return Ok(None);
        }
        if info.pbi_pid != pid as u32 || info.pbi_pgid == 0 || info.pbi_start_tvsec == 0 {
            return Err(io::Error::other("invalid Darwin process identity"));
        }
        Ok(Some(ProcessIdentity {
            pid,
            pgid: pid_t::try_from(info.pbi_pgid).map_err(io::Error::other)?,
            started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
        }))
    }

    // Zero only probes existence. Positive IDs denote a PID and negative IDs a group.
    fn exists(id: pid_t) -> io::Result<bool> {
        assert!(id != 0 && id != -1);
        Ok(signal_result(unsafe { libc::kill(id, 0) })? != SignalStatus::Gone)
    }

    fn signal_result(result: c_int) -> io::Result<SignalStatus> {
        if result == 0 {
            return classify_signal_errno(0);
        }
        let error = io::Error::last_os_error();
        classify_signal_errno(error.raw_os_error().ok_or(error)?)
    }

    struct Cleanup {
        status: ExitStatus,
        witness_alive_after_grace: bool,
        sent_sigkill: bool,
    }

    struct SandboxRun {
        child: Child,
        pgid: pid_t,
        stdout: File,
        stderr: File,
        may_signal: bool,
        settled: bool,
    }

    impl SandboxRun {
        fn spawn(
            spec: &DarwinSandboxProfileSpec<'_>,
            cwd: &Path,
            program: &str,
            args: &[&str],
        ) -> io::Result<Self> {
            let profile = spec.render()?;
            for root in spec.roots().map(Path::new).chain(std::iter::once(cwd)) {
                if fs::canonicalize(root)?.as_os_str() != root.as_os_str() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "noncanonical Seatbelt path",
                    ));
                }
            }
            let executable = fs::symlink_metadata(SANDBOX_EXEC)?;
            if !executable.is_file() || executable.uid() != 0 || executable.mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "untrusted sandbox-exec",
                ));
            }
            let stdout = tempfile::tempfile()?;
            let stderr = tempfile::tempfile()?;
            let mut command = Command::new(SANDBOX_EXEC);
            // Inline SBPL avoids a profile file. Regular files cannot hold a pipe open.
            command
                .args(["-p", &profile, program])
                .args(args)
                .current_dir(cwd)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(stdout.try_clone()?)
                .stderr(stderr.try_clone()?);
            // Only the async-signal-safe setpgid call and errno handling run after fork.
            unsafe {
                command.pre_exec(|| {
                    if libc::setpgid(0, 0) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = command.spawn()?;
            let pgid = child.id() as pid_t;
            Ok(Self {
                child,
                pgid,
                stdout,
                stderr,
                may_signal: true,
                settled: false,
            })
        }

        fn wait_for_exit(&self, timeout: Duration, cancelled: impl Fn() -> bool) -> io::Result<()> {
            poll(timeout, || {
                if cancelled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                // Observe exit without reaping and releasing the leader PID.
                Ok(live_identity(self.pgid)?.is_none().then_some(()))
            })
        }

        fn signal(&mut self, signal: c_int) -> io::Result<bool> {
            if !self.may_signal {
                return Ok(false);
            }
            let probe = signal_result(unsafe { libc::kill(-self.pgid, 0) })?;
            if probe != SignalStatus::Signalable {
                self.may_signal = false;
                return Ok(false);
            }
            // A completed spawn installed this group. The leader has not been reaped.
            let sent = signal_result(unsafe { libc::killpg(self.pgid, signal) })?
                == SignalStatus::Signalable;
            self.may_signal = sent && signal != libc::SIGKILL;
            Ok(sent)
        }

        fn stop(&mut self, witness: Option<ProcessIdentity>) -> io::Result<Cleanup> {
            if self.signal(libc::SIGTERM)? {
                thread::sleep(TERM_GRACE);
            }
            let witness_alive_after_grace = match witness {
                Some(identity) => live_identity(identity.pid)? == Some(identity),
                None => false,
            };
            let sent_sigkill = self.signal(libc::SIGKILL)?;
            let status = self.settle()?;
            Ok(Cleanup {
                status,
                witness_alive_after_grace,
                sent_sigkill,
            })
        }

        fn settle(&mut self) -> io::Result<ExitStatus> {
            self.may_signal = false;
            let status = poll(WAIT, || {
                let status = self.child.try_wait()?;
                // Only ESRCH can prove the group is gone after the leader is reaped.
                Ok(if exists(-self.pgid)? { None } else { status })
            })?;
            self.settled = true;
            Ok(status)
        }

        fn output(&mut self, status: ExitStatus) -> io::Result<Output> {
            fn read_file(file: &mut File) -> io::Result<Vec<u8>> {
                file.seek(SeekFrom::Start(0))?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                Ok(bytes)
            }
            Ok(Output {
                status,
                stdout: read_file(&mut self.stdout)?,
                stderr: read_file(&mut self.stderr)?,
            })
        }
    }

    impl Drop for SandboxRun {
        fn drop(&mut self) {
            if !self.settled {
                let _ = self.signal(libc::SIGKILL);
                self.may_signal = false;
                let _ = self.settle();
            }
        }
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        cwd: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().expect("private Seatbelt fixture");
            let cwd = fs::canonicalize(temp.path()).expect("resolve Seatbelt fixture");
            Self { _temp: temp, cwd }
        }

        fn run(&self, spec: &DarwinSandboxProfileSpec<'_>, program: &str, args: &[&str]) -> Output {
            let mut run =
                SandboxRun::spawn(spec, &self.cwd, program, args).expect("spawn sandbox-exec");
            run.wait_for_exit(WAIT, || false)
                .expect("bounded sandbox-exec command");
            let status = run.stop(None).expect("empty sandbox-exec group").status;
            run.output(status).expect("read sandbox-exec output")
        }

        fn probe(&self) {
            let spec = DarwinSandboxProfileSpec {
                read_only_roots: &[as_str(&self.cwd)],
                ..Default::default()
            };
            assert_success(self.run(&spec, "/usr/bin/true", &[]));
        }
    }

    fn as_str(path: &Path) -> &str {
        path.to_str().expect("UTF-8 Seatbelt fixture path")
    }

    fn assert_success(output: Output) {
        assert!(output.status.success(), "{output:?}");
    }

    fn assert_denied(output: Output, operation: &str) {
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.code().is_some_and(|code| code != 0)
                && diagnostic.contains(operation)
                && !diagnostic.contains("sandbox-exec:")
                && (diagnostic.contains("Operation not permitted")
                    || diagnostic.contains("Permission denied")),
            "{output:?}"
        );
    }

    #[test]
    fn macos_darwin_containment_sandbox_exec_probe_and_fs_bounds() {
        let fixture = Fixture::new();
        fixture.probe();
        let writable = fixture.cwd.join("write");
        let read_only = fixture.cwd.join("read");
        let outside = fixture.cwd.join("outside");
        let protected_parent = writable.join("protected-parent");
        let masked = protected_parent.join("masked");
        let rename_control = writable.join("rename-control");
        for path in [&masked, &read_only, &outside, &rename_control] {
            fs::create_dir_all(path).unwrap();
        }
        let read_file = read_only.join("read-file");
        let secret = masked.join("secret");
        let public = protected_parent.join("public");
        for path in [&read_file, &secret, &public] {
            fs::write(path, "original").unwrap();
        }
        let spec = DarwinSandboxProfileSpec {
            read_only_roots: &[as_str(&read_only)],
            writable_roots: &[as_str(&writable)],
            masked_roots: &[as_str(&masked)],
            ..Default::default()
        };

        let write = |path: &Path| {
            fixture.run(
                &spec,
                "/bin/sh",
                &["-c", "printf changed > \"$1\"", "sh", as_str(path)],
            )
        };
        let allowed = writable.join("new-file");
        assert_success(write(&allowed));
        assert_eq!(fs::read_to_string(&allowed).unwrap(), "changed");
        let rejected = outside.join("outside-file");
        assert_denied(write(&rejected), as_str(&rejected));
        assert!(!rejected.exists());
        assert_denied(write(&read_file), as_str(&read_file));
        assert_eq!(fs::read_to_string(&read_file).unwrap(), "original");

        for (program, flags) in [("/bin/cat", &[][..]), ("/usr/bin/stat", &["-f", "%z"][..])] {
            let check = |path: &Path| {
                let args: Vec<_> = flags.iter().copied().chain([as_str(path)]).collect();
                fixture.run(&spec, program, &args)
            };
            assert_success(check(&read_file));
            assert_success(check(&public));
            assert_denied(check(&secret), as_str(&secret));
        }

        let rename = |path: &Path, destination: &Path| {
            fixture.run(&spec, "/bin/mv", &[as_str(path), as_str(destination)])
        };
        let moved = writable.join("moved");
        assert_success(rename(&rename_control, &moved));
        assert!(moved.is_dir());
        let rejected = writable.join("unmasked");
        assert_denied(
            rename(&protected_parent, &rejected),
            as_str(&protected_parent),
        );
        assert!(!rejected.exists());
        assert_eq!(fs::read_to_string(secret).unwrap(), "original");
    }

    #[test]
    fn macos_darwin_containment_network_deny_blocks_socket() {
        let fixture = Fixture::new();
        fixture.probe();
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("local TCP control listener");
        let port = listener.local_addr().unwrap().port().to_string();
        let denied = DarwinSandboxProfileSpec {
            read_only_roots: &[as_str(&fixture.cwd)],
            ..Default::default()
        };
        let args = ["-n", "-v", "-z", "-w", "1", "127.0.0.1", &port];
        assert_success(fixture.run(
            &DarwinSandboxProfileSpec {
                allow_network: true,
                ..denied
            },
            "/usr/bin/nc",
            &args,
        ));
        assert_denied(fixture.run(&denied, "/usr/bin/nc", &args), "127.0.0.1");
    }

    fn read_marker(path: &Path) -> io::Result<Option<String>> {
        match fs::read_to_string(path) {
            Ok(marker) => Ok(Some(marker)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn ready_pid(path: &Path) -> pid_t {
        poll(WAIT, || {
            let marker = read_marker(path)?;
            Ok(marker
                .as_deref()
                .and_then(|line| line.strip_suffix('\n'))
                .and_then(|pid| pid.parse::<pid_t>().ok())
                .filter(|pid| *pid > 1))
        })
        .unwrap_or_else(|error| panic!("no readiness at {path:?}: {error}"))
    }

    #[test]
    fn macos_darwin_containment_process_group_cleanup_on_timeout_and_cancel() {
        let script = r#"
trap 'exit 0' TERM
/bin/sh -c 'trap "" TERM; printf "%s\n" "$$" > "$1"; exec /bin/sleep 8' sh "$2" &
printf "%s\n" "$$" > "$1"
wait
"#;
        for cancelled in [false, true] {
            let fixture = Fixture::new();
            fixture.probe();
            let parent_marker = fixture.cwd.join("parent");
            let child_marker = fixture.cwd.join("child");
            let spec = DarwinSandboxProfileSpec {
                writable_roots: &[as_str(&fixture.cwd)],
                allow_process_fork: true,
                ..Default::default()
            };
            let mut run = SandboxRun::spawn(
                &spec,
                &fixture.cwd,
                "/bin/sh",
                &[
                    "-c",
                    script,
                    "sh",
                    as_str(&parent_marker),
                    as_str(&child_marker),
                ],
            )
            .unwrap();

            let parent = ready_pid(&parent_marker);
            let child = ready_pid(&child_marker);
            assert_eq!(parent, run.pgid);
            assert_ne!(child, parent);
            assert_eq!(
                live_identity(parent).unwrap().expect("live parent").pgid,
                run.pgid
            );
            let witness = live_identity(child)
                .unwrap()
                .expect("live TERM-ignoring child");
            assert_eq!(witness.pgid, run.pgid);
            let expected = if cancelled {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::TimedOut
            };
            let outcome = run.wait_for_exit(Duration::from_millis(40), || cancelled);
            assert_eq!(outcome.unwrap_err().kind(), expected);

            let cleanup = run
                .stop(Some(witness))
                .expect("reap leader and empty process group");
            assert_success(run.output(cleanup.status).unwrap());
            assert!(
                cleanup.witness_alive_after_grace,
                "child did not survive SIGTERM"
            );
            assert!(cleanup.sent_sigkill, "live child required SIGKILL");
            poll(WAIT, || Ok((!exists(child)?).then_some(()))).expect("child PID is gone");
            assert!(!exists(parent).unwrap() && !exists(-run.pgid).unwrap());
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum DescendantEscapeObservation {
        EscapedProcessGroup,
        ForkDenied,
    }

    // Seatbelt has no setsid filter. Denying fork blocks all subprocesses.
    // This bounded probe measures group escape and supplies no descendant-lifetime proof.
    const ESCAPE_SCRIPT: &str = r#"
use POSIX qw(setsid _exit);
use Errno qw(EPERM EACCES);
my ($marker, $token) = @ARGV;
my $child = fork();
if (!defined($child)) {
    my $errno = 0 + $!;
    die "fork failed: $!" unless $errno == EPERM || $errno == EACCES;
    print STDERR "fork denied: $!\n";
    exit 42;
}
if ($child) { sleep 3; _exit(0); }
$SIG{ALRM} = 'DEFAULT';
alarm 3;
defined(setsid()) or die "setsid: $!";
my $grandchild = fork();
defined($grandchild) or die "second fork: $!";
_exit(0) if $grandchild;
alarm 3;
open(my $file, '>', $marker) or die "open marker: $!";
my $pgid = getpgrp(0);
for (my $beat = 1; ; ++$beat) {
    my $line = "$token $$ $pgid $beat\n";
    (syswrite($file, $line) // 0) == length($line) or die "write marker: $!";
    select(undef, undef, undef, 0.025);
}
"#;

    struct EscapeProbe {
        run: SandboxRun,
        identity: Option<ProcessIdentity>,
        finished: bool,
    }

    impl EscapeProbe {
        fn remove_detached(&self, identity: ProcessIdentity) -> io::Result<()> {
            if live_identity(identity.pid)? == Some(identity) {
                // The PID still has its recorded start time and detached group.
                signal_result(unsafe { libc::kill(identity.pid, libc::SIGKILL) })?;
            }
            poll(WAIT, || Ok((!exists(identity.pid)?).then_some(())))
        }
    }

    impl Drop for EscapeProbe {
        fn drop(&mut self) {
            if self.finished {
                return;
            }
            if !self.run.settled {
                let _ = self.run.signal(libc::SIGKILL);
                self.run.may_signal = false;
                let _ = self.run.settle();
            }
            // Failure before registration leaves no safe PID to signal. Wait out the alarm.
            if !self
                .identity
                .is_some_and(|identity| self.remove_detached(identity).is_ok())
            {
                thread::sleep(ALARM_BOUND);
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct Heartbeat {
        pid: pid_t,
        pgid: pid_t,
        count: u64,
    }

    fn read_heartbeat(path: &Path, token: &str) -> io::Result<Option<Heartbeat>> {
        let Some(contents) = read_marker(path)? else {
            return Ok(None);
        };
        let Some((complete, _)) = contents.rsplit_once('\n') else {
            return Ok(None);
        };
        let fields: Vec<_> = complete
            .lines()
            .next_back()
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        if let [recorded, pid, pgid, count] = fields.as_slice() {
            if *recorded == token {
                if let (Ok(pid), Ok(pgid), Ok(count)) = (pid.parse(), pgid.parse(), count.parse()) {
                    if pid > 1 && pgid > 1 && count > 0 {
                        return Ok(Some(Heartbeat { pid, pgid, count }));
                    }
                }
            }
        }
        Err(io::Error::other("invalid detached child heartbeat"))
    }

    fn observe_escape(allow_process_fork: bool) -> DescendantEscapeObservation {
        let fixture = Fixture::new();
        fixture.probe();
        let marker = fixture.cwd.join("heartbeat");
        // The private tempfile directory name supplies a fresh random token for each run.
        let token = fixture.cwd.file_name().unwrap().to_str().unwrap();
        let library_perl = match fs::canonicalize("/Library/Perl") {
            Ok(path) => Some(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => panic!("resolve Perl library root: {error}"),
        };
        let perl_roots: Vec<_> = library_perl.as_deref().into_iter().map(as_str).collect();
        let spec = DarwinSandboxProfileSpec {
            read_only_roots: &perl_roots,
            writable_roots: &[as_str(&fixture.cwd)],
            allow_process_fork,
            ..Default::default()
        };
        let run = SandboxRun::spawn(
            &spec,
            &fixture.cwd,
            "/usr/bin/perl",
            &["-e", ESCAPE_SCRIPT, "--", as_str(&marker), token],
        )
        .expect("spawn bounded Perl probe");
        let mut probe = EscapeProbe {
            run,
            identity: None,
            finished: false,
        };
        if !allow_process_fork {
            probe
                .run
                .wait_for_exit(WAIT, || false)
                .expect("fork denial exits promptly");
            let status = probe
                .run
                .stop(None)
                .expect("empty fork-denied group")
                .status;
            let output = probe.run.output(status).unwrap();
            assert_eq!(output.status.code(), Some(42), "{output:?}");
            assert_denied(output, "fork denied:");
            assert!(!marker.exists());
            probe.finished = true;
            return DescendantEscapeObservation::ForkDenied;
        }

        let before =
            poll(WAIT, || read_heartbeat(&marker, token)).expect("detached child heartbeat");
        let identity = live_identity(before.pid)
            .unwrap()
            .expect("live detached child");
        assert_eq!(identity.pgid, before.pgid);
        assert_ne!(identity.pgid, probe.run.pgid);
        probe.identity = Some(identity);

        let cleanup = probe.run.stop(None).expect("empty original process group");
        assert!(!exists(-probe.run.pgid).unwrap());
        let baseline = read_heartbeat(&marker, token)
            .unwrap()
            .expect("heartbeat after cleanup");
        poll(WAIT, || {
            let heartbeat = read_heartbeat(&marker, token)?.expect("registered heartbeat");
            assert_eq!(
                (heartbeat.pid, heartbeat.pgid),
                (identity.pid, identity.pgid)
            );
            assert_eq!(live_identity(heartbeat.pid)?, Some(identity));
            Ok((heartbeat.count > baseline.count).then_some(()))
        })
        .unwrap_or_else(|error| {
            let output = probe.run.output(cleanup.status).unwrap();
            panic!("heartbeat did not advance after group cleanup: {error}; {output:?}");
        });

        probe
            .remove_detached(identity)
            .expect("detached child PID is gone");
        probe.finished = true;
        DescendantEscapeObservation::EscapedProcessGroup
    }

    #[test]
    fn macos_darwin_containment_records_setsid_double_fork_escape_probe() {
        assert_eq!(
            observe_escape(true),
            DescendantEscapeObservation::EscapedProcessGroup
        );
        assert_eq!(
            observe_escape(false),
            DescendantEscapeObservation::ForkDenied
        );
    }
}
