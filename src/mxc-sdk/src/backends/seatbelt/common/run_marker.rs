// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Finds and kills processes belonging to one Seatbelt run.
//!
//! Each run's profile denies every Mach service name under the reserved
//! prefix except a few random ones (the markers). Every process in the run
//! inherits the profile, even after `setsid()`, so the host can find them with
//! `sandbox_check_by_audit_token`: a member allows every marker and denies
//! random names under the prefix (the controls) that never appear in any
//! profile. No such service exists, so the markers grant nothing.
//!
//! Another MXC run's profile denies this run's markers, so runs never match
//! each other. Processes that started before this run are never checked.
//!
//! This is best effort: a process scan cannot prove that none are left.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::mem::MaybeUninit;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::seatbelt_policy::RUN_MARKER_NAME_PREFIX;

#[link(name = "proc")]
unsafe extern "C" {
    fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
    fn proc_pidinfo(
        pid: libc::c_int,
        flavor: libc::c_int,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_signal_with_audittoken(token: *mut AuditToken, signal: libc::c_int) -> libc::c_int;
}

// Private libsystem_sandbox interface, present since OS X 10.9.
unsafe extern "C" {
    fn sandbox_check_by_audit_token(
        token: AuditToken,
        operation: *const libc::c_char,
        filter_type: libc::c_int,
        ...
    ) -> libc::c_int;
    static SANDBOX_CHECK_NO_REPORT: libc::c_int;
}

const SANDBOX_FILTER_NONE: libc::c_int = 0;
const SANDBOX_FILTER_GLOBAL_NAME: libc::c_int = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct AuditToken {
    val: [u32; 8],
}

impl AuditToken {
    pub(super) fn pid(&self) -> libc::pid_t {
        self.val[5] as libc::pid_t
    }
}

pub(super) struct ProcessIdentity {
    pub(super) token: AuditToken,
    pub(super) unique_id: u64,
    pub(super) parent_unique_id: u64,
}

#[repr(C)]
struct ProcUniqueIdentifierInfo {
    uuid: [u8; 16],
    unique_id: u64,
    parent_unique_id: u64,
    id_version: i32,
    original_parent_id_version: i32,
    reserved: [u64; 2],
}

#[repr(C)]
struct ProcBsdInfoWithUniqueId {
    bsd: libc::proc_bsdinfo,
    identity: ProcUniqueIdentifierInfo,
}

const PROC_PID_UNIQUE_IDENTIFIER_INFO: libc::c_int = 17;
const PROC_PID_BSD_INFO_WITH_UNIQUE_ID: libc::c_int = 18;
const INCLUDE_EXITING: u64 = 1;

struct ProcessExitState {
    unique_id: u64,
    exited: bool,
}

// Only a profile with a pattern that splits random names can match by
// mistake, with a chance of at most about 1 in 65 million.
const MARKER_COUNT: usize = 8;
const CONTROL_COUNT: usize = 24;

#[cfg(test)]
thread_local! {
    static UNAVAILABLE_EXIT_PROBE: std::cell::Cell<Option<libc::pid_t>> =
        const { std::cell::Cell::new(None) };
}

type PendingExits = HashMap<(libc::pid_t, u64), Option<u32>>;

pub(super) struct RunMarker {
    rules: String,
    markers: Vec<CString>,
    controls: Vec<CString>,
    // Every process with this ID or lower existed before the run.
    newest_before_run: u64,
    // Shared with the executor's stop-signal thread. None means no token has accepted SIGKILL.
    pending_exits: Mutex<PendingExits>,
}

impl RunMarker {
    pub(super) fn new() -> std::io::Result<Self> {
        let mut nonces = HashSet::new();
        while nonces.len() < MARKER_COUNT + CONTROL_COUNT {
            nonces.insert(random_nonce()?);
        }
        let mut markers: Vec<String> = nonces.into_iter().collect();
        let controls = markers.split_off(MARKER_COUNT);
        Self::with_nonces(&markers, &controls)
    }

    fn with_nonces(markers: &[String], controls: &[String]) -> std::io::Result<Self> {
        let names = |nonces: &[String]| {
            nonces
                .iter()
                .map(|nonce| {
                    CString::new(format!("{RUN_MARKER_NAME_PREFIX}{nonce}"))
                        .map_err(std::io::Error::other)
                })
                .collect::<std::io::Result<Vec<_>>>()
        };
        // The deny comes first so that the allow wins for this run's markers.
        let rules = format!(
            "\n;; --- run marker: lets MXC find this run's processes; grants nothing ---\n\
             (deny mach-lookup (global-name-prefix \"{RUN_MARKER_NAME_PREFIX}\"))\n\
             (allow mach-lookup (global-name-regex #\"^{}({})$\"))\n",
            RUN_MARKER_NAME_PREFIX.replace('.', "\\."),
            markers.join("|")
        );
        Ok(Self {
            rules,
            markers: names(markers)?,
            controls: names(controls)?,
            newest_before_run: newest_unique_id()?,
            pending_exits: Mutex::new(PendingExits::new()),
        })
    }

    /// Rules to append after the rest of the profile.
    pub(super) fn profile_rules(&self) -> String {
        self.rules.clone()
    }

    fn is_member(&self, token: AuditToken) -> bool {
        let allows = |name: &CString| {
            // SAFETY: the token is passed by value, and the variadic argument is
            // the NUL-terminated name that `SANDBOX_FILTER_GLOBAL_NAME` expects.
            unsafe {
                sandbox_check_by_audit_token(
                    token,
                    c"mach-lookup".as_ptr(),
                    SANDBOX_FILTER_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT,
                    name.as_ptr(),
                ) == 0
            }
        };
        // SAFETY: the token is passed by value and no filter argument is needed.
        let sandboxed = unsafe {
            sandbox_check_by_audit_token(token, std::ptr::null(), SANDBOX_FILTER_NONE) == 1
        };
        sandboxed && self.markers.iter().all(allows) && !self.controls.iter().any(allows)
    }

    /// Sends termination signals without waiting for them to take effect.
    pub(super) fn kill_members(&self, timeout: Duration) -> std::io::Result<()> {
        self.clean_up_members(timeout, false, list_all_pids, process_exit_state, signal)
    }

    /// Stops and kills remaining members and observes their exit.
    /// A successful scan still cannot rule out unidentified members.
    pub(super) fn kill_and_wait_for_members(&self, timeout: Duration) -> std::io::Result<()> {
        self.clean_up_members(
            timeout,
            true,
            list_all_pids,
            |pid| {
                #[cfg(test)]
                if UNAVAILABLE_EXIT_PROBE.get() == Some(pid) {
                    return Err(std::io::Error::other("member exit probe unavailable"));
                }
                process_exit_state(pid)
            },
            signal,
        )
    }

    fn pending_exits(&self) -> MutexGuard<'_, PendingExits> {
        self.pending_exits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn clean_up_members(
        &self,
        timeout: Duration,
        observe_exits: bool,
        mut list_pids: impl FnMut() -> std::io::Result<Vec<libc::pid_t>>,
        mut observe_exit: impl FnMut(libc::pid_t) -> std::io::Result<Option<ProcessExitState>>,
        mut send_signal: impl FnMut(AuditToken, libc::c_int) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        const CLEAN_SCANS: usize = 2;
        const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(10);
        const DISCOVERY_INTERVAL: Duration = Duration::from_millis(100);

        let mut next_discovery = Instant::now();
        let deadline = next_discovery + timeout;
        let mut failed_signals = HashSet::new();
        let mut clean_scans = 0;
        let mut first_error = None;
        let last_probe_error = loop {
            let mut pending_exits = self.pending_exits();
            let mut probe_error = None;
            if observe_exits && !pending_exits.is_empty() {
                clean_scans = 0;
                pending_exits.retain(|&(pid, unique_id), _| match observe_exit(pid) {
                    Ok(current) => {
                        current.is_some_and(|state| state.unique_id == unique_id && !state.exited)
                    }
                    Err(error) => {
                        probe_error.get_or_insert(error);
                        true
                    }
                });
            }
            // While exits are pending, poll those identities without a system-wide scan each time.
            let scan_due =
                !observe_exits || pending_exits.is_empty() || Instant::now() >= next_discovery;
            let mut found_new_member = false;
            if scan_due {
                found_new_member = self.scan_and_signal_members(
                    list_pids()?,
                    &mut send_signal,
                    &mut pending_exits,
                    &mut failed_signals,
                    &mut first_error,
                );
                next_discovery = Instant::now() + DISCOVERY_INTERVAL;
                if !found_new_member && (!observe_exits || pending_exits.is_empty()) {
                    clean_scans += 1;
                } else {
                    clean_scans = 0;
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() && (observe_exits || found_new_member) {
                break probe_error;
            }
            if clean_scans == CLEAN_SCANS {
                return first_error.map_or(Ok(()), Err);
            }
            let wait_for_exit = observe_exits && !pending_exits.is_empty();
            // Let the stop-signal thread scan and signal members while wait sleeps.
            drop(pending_exits);
            if wait_for_exit {
                std::thread::sleep(EXIT_POLL_INTERVAL.min(remaining));
            } else {
                std::thread::yield_now();
            }
            if observe_exits && Instant::now() >= deadline {
                break probe_error;
            }
        };
        Err(first_error.or(last_probe_error).unwrap_or_else(|| {
            let message = if observe_exits {
                "Seatbelt: could not verify member exits before the cleanup deadline"
            } else {
                "Seatbelt: the run kept starting processes after cleanup began"
            };
            std::io::Error::new(std::io::ErrorKind::TimedOut, message)
        }))
    }

    fn scan_and_signal_members(
        &self,
        pids: Vec<libc::pid_t>,
        mut send_signal: impl FnMut(AuditToken, libc::c_int) -> std::io::Result<()>,
        pending_exits: &mut PendingExits,
        failed_signals: &mut HashSet<(libc::pid_t, u64)>,
        first_error: &mut Option<std::io::Error>,
    ) -> bool {
        // SAFETY: `getpid` has no preconditions.
        let current_pid = unsafe { libc::getpid() };
        let mut found = Vec::new();
        for pid in pids {
            if pid <= 0 || pid == current_pid {
                continue;
            }
            let (token, unique_id) = match process_identity(pid) {
                Ok(Some(identity)) => (identity.token, identity.unique_id),
                Ok(None) => continue,
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            };
            let identity = (pid, unique_id);
            if unique_id <= self.newest_before_run
                || pending_exits.get(&identity) == Some(&Some(token.val[7]))
                || failed_signals.contains(&identity)
                || !self.is_member(token)
            {
                continue;
            }
            // Stop all before killing any, so none can react to another's death.
            if let Some(error) = send_signal(token, libc::SIGSTOP)
                .err()
                .filter(|error| error.raw_os_error() != Some(libc::ESRCH))
            {
                first_error.get_or_insert(error);
            }
            found.push((token, identity));
        }

        let found_new_member = !found.is_empty();
        for (token, identity) in found {
            match send_signal(token, libc::SIGKILL) {
                Ok(()) => {
                    pending_exits.insert(identity, Some(token.val[7]));
                }
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {
                    // An exec can invalidate the token without ending the process.
                    pending_exits.insert(identity, None);
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                    failed_signals.insert(identity);
                }
            }
        }
        found_new_member
    }
}

fn random_nonce() -> std::io::Result<String> {
    let mut bytes = [0u8; 4];
    getrandom::getrandom(&mut bytes).map_err(|error| {
        std::io::Error::other(format!("Seatbelt: failed to create a run marker: {error}"))
    })?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The newest process ID that macOS has handed out. These IDs only increase
/// and survive `exec` and `setsid()`.
fn newest_unique_id() -> std::io::Result<u64> {
    Ok(list_all_pids()?
        .into_iter()
        .filter_map(|pid| process_identity(pid).ok().flatten())
        .map(|identity| identity.unique_id)
        .max()
        .unwrap_or(0))
}

pub(super) fn signal(mut token: AuditToken, signal: libc::c_int) -> std::io::Result<()> {
    // SAFETY: libproc checks the token's pid version when it looks up the
    // process, so a reused pid is never signalled.
    let error = unsafe { proc_signal_with_audittoken(&mut token, signal) };
    if error == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(error))
    }
}

/// The process's audit token and the never-reused unique IDs of it and its parent.
pub(super) fn process_identity(pid: libc::pid_t) -> std::io::Result<Option<ProcessIdentity>> {
    // SAFETY: this flavor writes a ProcUniqueIdentifierInfo record.
    let info = unsafe {
        read_process_info::<ProcUniqueIdentifierInfo>(pid, PROC_PID_UNIQUE_IDENTIFIER_INFO, 0)
    }?;
    Ok(info.map(|info| {
        let mut token = AuditToken { val: [0; 8] };
        token.val[5] = pid as u32;
        token.val[7] = info.id_version as u32;
        ProcessIdentity {
            token,
            unique_id: info.unique_id,
            parent_unique_id: info.parent_unique_id,
        }
    }))
}

fn process_exit_state(pid: libc::pid_t) -> std::io::Result<Option<ProcessExitState>> {
    // Live lookup loses processes before file teardown. With INCLUDE_EXITING,
    // the PID remains discoverable until reaped, and SZOMB means it is waitable.
    // SAFETY: this flavor writes a ProcBsdInfoWithUniqueId record.
    let info = unsafe {
        read_process_info::<ProcBsdInfoWithUniqueId>(
            pid,
            PROC_PID_BSD_INFO_WITH_UNIQUE_ID,
            INCLUDE_EXITING,
        )
    }?;
    Ok(info.map(|info| ProcessExitState {
        unique_id: info.identity.unique_id,
        exited: info.bsd.pbi_status == libc::SZOMB,
    }))
}

/// # Safety
/// `T` must match the C record for `flavor` and accept every value it can return.
unsafe fn read_process_info<T>(
    pid: libc::pid_t,
    flavor: libc::c_int,
    arg: u64,
) -> std::io::Result<Option<T>> {
    let mut info = MaybeUninit::<T>::uninit();
    let size = libc::c_int::try_from(std::mem::size_of::<T>())
        .map_err(|_| std::io::Error::other("macOS process record is too large"))?;
    // SAFETY: the buffer is writable for `size` bytes and matches `flavor`.
    let copied = unsafe { proc_pidinfo(pid, flavor, arg, info.as_mut_ptr().cast(), size) };
    if copied == 0 {
        let error = std::io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ESRCH) => Ok(None),
            _ => Err(error),
        };
    }
    if copied != size {
        return Err(std::io::Error::other(format!(
            "macOS returned a truncated process record for pid {pid}"
        )));
    }
    // SAFETY: libproc wrote the entire record of the requested type.
    Ok(Some(unsafe { info.assume_init() }))
}

fn list_all_pids() -> std::io::Result<Vec<libc::pid_t>> {
    const ATTEMPTS: usize = 8;

    // libproc returns 0, not -1, on failure. The list always includes this
    // process, so 0 can only mean failure.
    let listing_failed = || {
        let error = std::io::Error::last_os_error();
        std::io::Error::new(
            error.kind(),
            format!("Seatbelt: failed to list processes: {error}"),
        )
    };
    // SAFETY: a null buffer asks libproc for the current process count.
    let count = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return Err(listing_failed());
    }
    let mut capacity = count as usize + 128;
    for _ in 0..ATTEMPTS {
        let mut pids = vec![0; capacity];
        let buffer_size = pids
            .len()
            .checked_mul(std::mem::size_of::<libc::pid_t>())
            .and_then(|size| libc::c_int::try_from(size).ok())
            .ok_or_else(|| std::io::Error::other("macOS process list is too large"))?;
        // SAFETY: `pids` is writable for exactly `buffer_size` bytes.
        let listed =
            unsafe { proc_listallpids(pids.as_mut_ptr().cast::<libc::c_void>(), buffer_size) };
        if listed <= 0 {
            return Err(listing_failed());
        }
        // A full buffer may have dropped processes; retry with more room.
        if (listed as usize) < capacity {
            pids.truncate(listed as usize);
            return Ok(pids);
        }
        capacity *= 2;
    }
    Err(std::io::Error::other(
        "Seatbelt: the process list kept growing while it was being read",
    ))
}

#[cfg(test)]
pub(super) fn with_unobservable_member_exit<T>(pid: libc::pid_t, wait: impl FnOnce() -> T) -> T {
    // Wait for the PID to leave live discovery so wait must use the retained identity.
    let deadline = Instant::now() + Duration::from_secs(5);
    while process_identity(pid)
        .expect("observe test member")
        .is_some()
    {
        assert!(Instant::now() < deadline, "test member did not exit");
        std::thread::sleep(Duration::from_millis(10));
    }
    let previous = UNAVAILABLE_EXIT_PROBE.replace(Some(pid));
    let result = wait();
    UNAVAILABLE_EXIT_PROBE.set(previous);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};

    fn sandboxed_sleep(rules: &str) -> Child {
        let profile = format!("(version 1)\n(allow default)\n{rules}");
        Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/sleep", "30"])
            .spawn()
            .expect("start sandbox-exec")
    }

    fn token(child: &Child) -> AuditToken {
        process_identity(child.id() as libc::pid_t)
            .unwrap()
            .expect("process is running")
            .token
    }

    fn wait_until_sandboxed(child: &Child) {
        let deadline = Instant::now() + Duration::from_secs(5);
        // SAFETY: the token is passed by value and no filter argument is needed.
        while unsafe {
            sandbox_check_by_audit_token(token(child), std::ptr::null(), SANDBOX_FILTER_NONE)
        } != 1
        {
            assert!(
                Instant::now() < deadline,
                "sandbox-exec never applied its profile"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn cleanup_observes_member_exit_without_killing_other_runs() {
        // Markers end in 0 and controls in f, so a profile that denies names
        // ending in 8-f allows every marker and denies every control.
        let markers: Vec<String> = (0..MARKER_COUNT).map(|i| format!("{i:07x}0")).collect();
        let controls: Vec<String> = (0..CONTROL_COUNT).map(|i| format!("{i:07x}f")).collect();
        let rules = RunMarker::with_nonces(&markers, &controls)
            .unwrap()
            .profile_rules();
        let older = sandboxed_sleep(&rules);
        wait_until_sandboxed(&older);

        let run = RunMarker::with_nonces(&markers, &controls).unwrap();
        let member = sandboxed_sleep(&rules);
        let split_regex_run = sandboxed_sleep(&format!(
            "(deny mach-lookup (global-name-regex #\"[89a-f]$\"))\n{}",
            RunMarker::new().unwrap().profile_rules()
        ));
        let lookalike = sandboxed_sleep(
            "(allow mach-lookup (global-name-prefix \"com.microsoft.mxc.run.\"))\n\
             (deny mach-lookup (global-name-regex #\"\\.control$\"))\n",
        );
        let mut others = [
            (older, "a process that started before the run"),
            (split_regex_run, "another run with a split-regex profile"),
            (lookalike, "a wildcard profile"),
        ];
        wait_until_sandboxed(&member);
        for (child, _) in &others {
            wait_until_sandboxed(child);
        }

        let result = run.kill_and_wait_for_members(Duration::from_secs(5));
        let mut member = member;
        let member_status = member.try_wait().unwrap();
        let survivors: Vec<bool> = others
            .iter_mut()
            .map(|(child, _)| child.try_wait().unwrap().is_none())
            .collect();
        for (child, _) in &mut others {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = member.kill();
        let _ = member.wait();

        result.unwrap();
        assert!(
            member_status.is_some_and(|status| !status.success()),
            "cleanup returned before the member was killed"
        );
        for ((_, what), running) in others.iter().zip(survivors) {
            assert!(running, "{what} was killed as part of this run");
        }
    }

    #[test]
    fn cleanup_retries_a_member_after_a_rejected_kill_signal() {
        use crate::mxc_common::sandbox_process::{wait_with_timeout, WaitError};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::process::ExitStatusExt;
        use std::process::Stdio;

        let run = RunMarker::new().unwrap();
        let profile = format!("(version 1)\n(allow default)\n{}", run.profile_rules());
        let mut member = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &profile,
                "/bin/sh",
                "-c",
                "echo ready; read -r line; exec /bin/sleep 30",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start sandboxed member");
        let mut ready = String::new();
        BufReader::new(member.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        let mut exec_gate = member.stdin.take();
        let mut rejected = false;
        let kill_result = run.clean_up_members(
            Duration::from_secs(5),
            false,
            list_all_pids,
            process_exit_state,
            |token, signum| {
                if let Some(mut input) =
                    exec_gate.take_if(|_| token.val[5] == member.id() && signum == libc::SIGSTOP)
                {
                    writeln!(input, "exec")?;
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while process_identity(member.id() as libc::pid_t)?
                        .is_none_or(|current| current.token.val[7] == token.val[7])
                    {
                        if Instant::now() >= deadline {
                            return Err(std::io::Error::other("test member did not exec"));
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }

                let result = signal(token, signum);
                if token.val[5] == member.id() && signum == libc::SIGKILL {
                    rejected |= result
                        .as_ref()
                        .is_err_and(|error| error.raw_os_error() == Some(libc::ESRCH));
                }
                result
            },
        );
        let wait_result = run.kill_and_wait_for_members(Duration::from_secs(5));
        let member_status = wait_with_timeout(&mut member, Some(Duration::from_secs(2)));
        let _ = member.kill();
        let _ = member.wait();

        assert!(rejected, "macOS must reject the stale kill token");
        kill_result.expect("kill must retry a stale token without a hard failure");
        wait_result.expect("wait must observe the member's exit after retrying the signal");
        let status = member_status.unwrap_or_else(|error| match error {
            WaitError::Timeout => panic!("member did not exit"),
            WaitError::Io(error) => panic!("wait for member failed: {error}"),
        });
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn cleanup_waits_for_exit_after_member_leaves_live_lookup() {
        let run = RunMarker::new().unwrap();
        let mut member = sandboxed_sleep(&run.profile_rules());
        wait_until_sandboxed(&member);
        let kill_result = std::thread::scope(|scope| {
            scope
                .spawn(|| run.kill_members(Duration::from_secs(5)))
                .join()
                .unwrap()
        });

        let mut probes_after_live_lookup = 0;
        let result = run.clean_up_members(
            Duration::from_secs(5),
            true,
            list_all_pids,
            |pid| {
                let mut state = process_exit_state(pid)?
                    .ok_or_else(|| std::io::Error::other("unreaped test member disappeared"))?;
                if process_identity(pid)?.is_none() {
                    probes_after_live_lookup += 1;
                    if probes_after_live_lookup <= 2 {
                        // Simulate file teardown after live lookup loses the PID.
                        state.exited = false;
                    }
                }
                Ok(Some(state))
            },
            signal,
        );
        let status = member.try_wait();
        let _ = member.kill();
        let _ = member.wait();

        kill_result.expect("kill the member");
        result.expect("wait for the member to become waitable");
        assert!(
            probes_after_live_lookup > 2,
            "cleanup returned during delayed teardown"
        );
        assert!(status.unwrap().is_some_and(|status| !status.success()));
    }

    #[test]
    fn pending_member_exit_is_not_inferred_from_a_signal() {
        let run = RunMarker::new().unwrap();
        // Use our own identity to simulate a known member that has not exited.
        // The cleanup scan never signals the caller.
        let pid = unsafe { libc::getpid() };
        let ProcessIdentity {
            token, unique_id, ..
        } = process_identity(pid).unwrap().unwrap();
        run.pending_exits()
            .insert((pid, unique_id), Some(token.val[7]));

        let error = run.kill_and_wait_for_members(Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(run.pending_exits().contains_key(&(pid, unique_id)));

        let error = run
            .clean_up_members(
                Duration::ZERO,
                true,
                list_all_pids,
                |_| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
                signal,
            )
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(run.pending_exits().contains_key(&(pid, unique_id)));

        let mut first_probe = true;
        run.clean_up_members(
            Duration::from_secs(5),
            true,
            list_all_pids,
            |_| {
                if std::mem::replace(&mut first_probe, false) {
                    Err(std::io::Error::from_raw_os_error(libc::EPERM))
                } else {
                    Ok(Some(ProcessExitState {
                        unique_id: unique_id + 1,
                        exited: false,
                    }))
                }
            },
            signal,
        )
        .expect("a later successful probe can prove exit despite an earlier error");
        assert!(run.pending_exits().is_empty());
    }

    #[test]
    fn pending_exits_throttle_discovery_until_two_clean_scans() {
        let run = RunMarker::new().unwrap();
        run.pending_exits().insert((1, 42), Some(1));
        let scans = std::cell::RefCell::new(Vec::new());
        run.clean_up_members(
            Duration::from_secs(5),
            true,
            || {
                scans.borrow_mut().push(Instant::now());
                Ok(Vec::new())
            },
            |_| {
                Ok(Some(ProcessExitState {
                    unique_id: 42,
                    exited: scans.borrow().len() >= 2,
                }))
            },
            |_, _| panic!("no processes to signal"),
        )
        .expect("exit confirmation and two clean scans");

        let scans = scans.into_inner();
        assert_eq!(scans.len(), 4, "two pending scans and two clean scans");
        assert!(
            scans[1].duration_since(scans[0]) >= Duration::from_millis(100),
            "discovery rescanned too soon with an exit still pending"
        );
    }

    #[test]
    fn list_all_pids_includes_this_process() {
        // SAFETY: `getpid` has no preconditions.
        let current_pid = unsafe { libc::getpid() };
        assert!(list_all_pids().unwrap().contains(&current_pid));
    }
}
