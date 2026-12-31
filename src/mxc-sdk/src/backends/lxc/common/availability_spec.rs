// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::io;
use std::sync::Arc;

#[test]
fn only_a_clean_exit_means_available() {
    assert!(available_from(LxcLsOutcome::ExitedSuccess));
    assert!(!available_from(LxcLsOutcome::ExitedFailure));
    assert!(!available_from(LxcLsOutcome::NotFound(Arc::new(
        io::Error::from_raw_os_error(libc::ENOENT)
    ))));
    assert!(!available_from(LxcLsOutcome::SpawnFailed(Arc::new(
        io::Error::from_raw_os_error(libc::EAGAIN)
    ))));
    #[cfg(target_os = "linux")]
    assert!(!available_from(LxcLsOutcome::ProtectionFailed(Arc::new(
        io::Error::from_raw_os_error(libc::EPERM)
    ))));
    assert!(!available_from(LxcLsOutcome::TimedOut));
}

#[test]
fn a_missing_tool_is_unavailable_but_a_failed_probe_is_not() {
    assert_eq!(
        tooling_from(LxcLsOutcome::ExitedSuccess),
        LxcTooling::Available
    );
    assert_eq!(
        tooling_from(LxcLsOutcome::NotFound(Arc::new(
            io::Error::from_raw_os_error(libc::ENOENT)
        ))),
        LxcTooling::Unavailable
    );
    assert_eq!(
        tooling_from(LxcLsOutcome::ExitedFailure),
        LxcTooling::Unavailable
    );
    assert_eq!(
        tooling_from(LxcLsOutcome::TimedOut),
        LxcTooling::ProbeFailed
    );
    assert_eq!(
        tooling_from(LxcLsOutcome::SpawnFailed(Arc::new(
            io::Error::from_raw_os_error(libc::EAGAIN)
        ))),
        LxcTooling::ProbeFailed
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        tooling_from(LxcLsOutcome::ProtectionFailed(Arc::new(
            io::Error::from_raw_os_error(libc::EPERM)
        ))),
        LxcTooling::ProbeFailed
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::mxc_common::test_seccomp::deny_syscall;
    use crate::v1::{
        self, configs::LxcConfig, ContainerRequest, Containment, NetworkAction,
        NetworkEgressPolicy, NetworkIngressPolicy, NetworkPolicy,
    };
    use nix::errno::Errno;
    use nix::sys::signal::{killpg, pthread_sigmask, SigSet, SigmaskHow, Signal};
    use nix::sys::wait::{waitid, Id, WaitPidFlag, WaitStatus};
    use nix::unistd::Pid;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const FIXTURE_ENV: &str = "MXC_LXC_AVAILABILITY_TEST_DIRECTORY";

    #[test]
    fn protection_eperm_is_not_a_missing_or_timed_out_tool() {
        with_isolated_probe(|directory| {
            enable_unprivileged_seccomp();
            deny_syscall(libc::SYS_close_range, Errno::EPERM)
                .expect("make close_range fail with EPERM");
            assert_tool_can_still_run(directory);
            assert_probe_protection_failure(directory, libc::EPERM);
        });
    }

    #[test]
    fn fallback_enoent_is_not_a_missing_executable() {
        with_isolated_probe(|directory| {
            enable_unprivileged_seccomp();
            deny_syscall(libc::SYS_close_range, Errno::ENOSYS)
                .expect("emulate a kernel without close_range");
            deny_directory_opens().expect("make the descriptor-directory open fail with ENOENT");
            assert_tool_can_still_run(directory);
            assert_probe_protection_failure(directory, libc::ENOENT);
        });
    }

    #[test]
    fn a_truly_missing_tool_remains_unavailable() {
        with_isolated_probe(|directory| {
            fs::remove_file(directory.join("bin").join("lxc-ls"))
                .expect("remove the previously working fake lxc-ls");
            assert_eq!(
                tooling_from(probe_lxc_tooling_for_execution()),
                LxcTooling::Unavailable,
                "lxc-ls absent from the isolated PATH must remain unavailable"
            );
        });
    }

    fn assert_probe_protection_failure(directory: &Path, expected_errno: i32) {
        let outcome = probe_lxc_tooling_for_execution();
        assert_sdk_protection_failure(expected_errno);
        let (classification, actual_errno) = match &outcome {
            LxcLsOutcome::ProtectionFailed(error) => ("ProtectionFailed", error.raw_os_error()),
            LxcLsOutcome::NotFound(error) => ("NotFound", error.raw_os_error()),
            LxcLsOutcome::SpawnFailed(error) => ("SpawnFailed", error.raw_os_error()),
            LxcLsOutcome::ExitedSuccess => ("ExitedSuccess", None),
            LxcLsOutcome::ExitedFailure => ("ExitedFailure", None),
            LxcLsOutcome::TimedOut => ("TimedOut", None),
        };
        assert_eq!(
            classification, "ProtectionFailed",
            "existing lxc-ls with descriptor protection errno={expected_errno} returned \
             {classification} with errno={actual_errno:?}"
        );
        assert_eq!(
            actual_errno,
            Some(expected_errno),
            "existing lxc-ls must retain descriptor protection errno={expected_errno}"
        );
        assert_eq!(
            tooling_from(outcome),
            LxcTooling::ProbeFailed,
            "descriptor protection errno={expected_errno} must be a failed probe, \
             not an unavailable tool"
        );
        assert!(
            !directory.join("tool-ran").exists(),
            "lxc-ls ran despite descriptor protection errno={expected_errno}"
        );
    }

    fn assert_sdk_protection_failure(expected_errno: i32) {
        let request = ContainerRequest {
            containment: Containment::Lxc(LxcConfig::default()),
            network: Some(NetworkPolicy {
                egress: Some(NetworkEgressPolicy {
                    default: Some(NetworkAction::Deny),
                    ..Default::default()
                }),
                ingress: Some(NetworkIngressPolicy {
                    default: Some(NetworkAction::Deny),
                    host_loopback: Some(NetworkAction::Deny),
                }),
                ..Default::default()
            }),
            ..ContainerRequest::new("true")
        };
        let error = match v1::spawn(request, Default::default()) {
            Err(error) => error,
            Ok(mut process) => {
                let _ = process.kill();
                let _ = process.wait();
                panic!(
                    "the public SDK launched a workload despite descriptor protection \
                     errno={expected_errno}"
                );
            }
        };
        let diagnosis = format!(
            "{} {}",
            error.message,
            error.remediation.as_deref().unwrap_or_default()
        )
        .to_ascii_lowercase();
        let os_cause = io::Error::from_raw_os_error(expected_errno)
            .to_string()
            .to_ascii_lowercase();
        let native_code = expected_errno.to_string();
        assert!(
            diagnosis.contains("descriptor")
                && diagnosis.contains("protect")
                && (error.native_code.as_deref() == Some(native_code.as_str())
                    || diagnosis.contains(&os_cause))
                && !diagnosis.contains("install")
                && !diagnosis.contains("retry")
                && !diagnosis.contains("try again"),
            "lxc-ls descriptor protection errno={expected_errno} must reach the public SDK \
             with its OS cause and a protection diagnosis, not installation/retry advice: {error:?}"
        );
    }

    fn assert_tool_can_still_run(directory: &Path) {
        let status = Command::new("lxc-ls")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("the fault filter must permit ordinary fake-tool spawning");
        assert!(
            status.success(),
            "the fault filter prevented the existing fake lxc-ls from running: {status}"
        );
        assert_and_clear_tool_invocation(directory);
    }

    fn assert_and_clear_tool_invocation(directory: &Path) {
        let marker = directory.join("tool-ran");
        assert_eq!(
            fs::read_to_string(&marker).expect("fake lxc-ls must record its invocation"),
            "--version\n",
            "the existing fake lxc-ls must actually run with --version"
        );
        fs::remove_file(marker).expect("clear the successful control invocation");
    }

    fn enable_unprivileged_seccomp() {
        // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments and changes only this subprocess.
        let result = unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        assert_eq!(
            result,
            0,
            "enable unprivileged fault injection: {}",
            io::Error::last_os_error()
        );
    }

    fn deny_directory_opens() -> io::Result<()> {
        let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
            code: code as u16,
            jt: 0,
            jf,
            k,
        };
        let flags_offset = std::mem::offset_of!(libc::seccomp_data, args) as u32
            + 2 * std::mem::size_of::<u64>() as u32;

        // Return ENOENT for openat directory requests without denying ordinary setup files.
        let program = [
            instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
            instruction(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                3,
                libc::SYS_openat as u32,
            ),
            instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, flags_offset),
            instruction(
                libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K,
                1,
                libc::O_DIRECTORY as u32,
            ),
            instruction(
                libc::BPF_RET | libc::BPF_K,
                0,
                libc::SECCOMP_RET_ERRNO | libc::ENOENT as u32,
            ),
            instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let filter = libc::sock_fprog {
            len: program.len() as u16,
            filter: program.as_ptr().cast_mut(),
        };

        // SAFETY: the kernel copies the filter while both stack allocations remain valid.
        let installed = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_TSYNC,
                &filter as *const libc::sock_fprog,
            )
        };
        match installed {
            0 => Ok(()),
            -1 => Err(io::Error::last_os_error()),
            _ => Err(io::ErrorKind::ResourceBusy.into()),
        }
    }

    fn with_isolated_probe(test_probe: impl FnOnce(&Path)) {
        if let Some(directory) = std::env::var_os(FIXTURE_ENV) {
            let directory = PathBuf::from(directory);
            assert!(
                matches!(probe_lxc_ls(), LxcLsOutcome::ExitedSuccess),
                "the existing fake lxc-ls must succeed before fault injection"
            );
            assert_and_clear_tool_invocation(&directory);
            test_probe(&directory);
            return;
        }

        let fixture = tempfile::tempdir_in(".").expect("create isolated probe fixture");
        let directory = fixture
            .path()
            .canonicalize()
            .expect("absolute fixture path");
        let tools = directory.join("bin");
        fs::create_dir(&tools).expect("create isolated probe PATH");
        let tool = tools.join("lxc-ls");

        // Record the arguments using shell built-ins without another executable on PATH.
        fs::write(
            &tool,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$MXC_LXC_AVAILABILITY_TEST_DIRECTORY/tool-ran\"\n",
        )
        .expect("write fake lxc-ls");
        fs::set_permissions(tool, fs::Permissions::from_mode(0o755))
            .expect("make fake lxc-ls executable");

        let log_path = directory.join("probe.log");
        let log = fs::File::create(&log_path).expect("create isolated probe log");
        let thread = std::thread::current();
        let test_name = thread.name().expect("fully qualified libtest name");
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command
            .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .env(FIXTURE_ENV, &directory)
            .env("PATH", &tools)
            .stdout(log.try_clone().expect("clone isolated probe log"))
            .stderr(log)
            .process_group(0);

        // Block signals before libtest creates its worker in the isolated process.
        let mut original_mask = SigSet::empty();
        pthread_sigmask(
            SigmaskHow::SIG_BLOCK,
            Some(&SigSet::all()),
            Some(&mut original_mask),
        )
        .expect("block signals while spawning the isolated probe");
        let child = command.spawn();
        pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&original_mask), None)
            .expect("restore the parent test thread's signal mask");
        let mut child = child.expect("spawn isolated probe");
        let process_group = Pid::from_raw(child.id() as i32);
        let started = Instant::now();
        let exit_poll_flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;

        while matches!(
            waitid(Id::Pid(process_group), exit_poll_flags)
                .expect("observe the isolated probe without reaping"),
            WaitStatus::StillAlive
        ) {
            if started.elapsed() >= Duration::from_secs(15) {
                let _ = killpg(process_group, Signal::SIGKILL);
                child.wait().expect("reap hung isolated probe");
                panic!(
                    "isolated lxc-ls probe did not finish within 15 seconds:\n{}",
                    fs::read_to_string(log_path).expect("read isolated probe log")
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let _ = killpg(process_group, Signal::SIGKILL);
        let status = child.wait().expect("reap isolated probe");
        assert!(
            status.success(),
            "isolated lxc-ls probe exited with {status}:\n{}",
            fs::read_to_string(log_path).expect("read isolated probe log")
        );
    }
}
