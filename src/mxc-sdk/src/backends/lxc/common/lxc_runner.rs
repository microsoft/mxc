// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::collections::HashSet;
use std::fmt::Write;
use std::net::Ipv4Addr;
use std::sync::{LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::mxc_common::host_is_canonical_loopback;
use crate::mxc_common::logger::Logger;
use crate::mxc_common::models::{
    ContainerPolicy, ExecutionRequest, FailurePhase, LifecycleConfig, LxcConfig, NetworkAction,
    ScriptResponse,
};
use crate::mxc_common::proxy_env::{apply_proxy_env, proxy_url_has_credentials, redact_proxy_url};
use crate::mxc_common::sandbox_process::{SandboxBackend, SandboxProcess, StdioMode};
use crate::mxc_common::script_runner::ScriptRunner;
use crate::mxc_common::validator::{
    validate_common, validate_network_policy_support, NetworkPolicySupport,
};

#[cfg(target_os = "linux")]
use crate::mxc_common::interruptible_reader::{wrap_pipe, InterruptibleReader, ReadCanceller};
#[cfg(target_os = "linux")]
use crate::mxc_common::sandbox_process::{
    boxed_closer, cancel_and_join_discard, duplicate_and_take_native_stdio, spawn_discard,
    take_boxed_read, take_boxed_write, wait_with_timeout, NativeStdio, PtySize, StreamCloser,
    WaitError,
};
#[cfg(target_os = "linux")]
use crate::mxc_pty::{LivePty, PtySize as UnixPtySize};

use crate::lxc_common::availability::LxcLsOutcome;
use crate::lxc_common::filesystem_mounts;
use crate::lxc_common::loopback_relay::LoopbackRelay;
use crate::lxc_common::lxc_bindings::{lxc_tool, LxcContainer, StartNetwork};
use crate::lxc_common::network_ingress::IngressManager;
use crate::lxc_common::network_iptables::{
    needs_network, plan_network, EgressHookPoint, NetworkIptablesManager,
};
use crate::lxc_common::signal_cleanup;

const HOSTS_PIN_MARKER: &str = "#mxc-proxy-pin";

/// `PATH` for the contained child, from schema 0.9.
///
/// The script runs with `lxc-attach` in clear-env mode, which supplies a small
/// baseline of its own. Setting `PATH` explicitly makes command resolution the
/// same on every distribution instead of depending on the liblxc default, and
/// names the `sbin` directories so tools kept there resolve on RHEL too.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// `TERM` for the contained child. Curses-based tools error out when it is
/// unset; it does not make a tool believe it has a terminal, which is `isatty`.
const DEFAULT_TERM: &str = "xterm-256color";

/// The directory the child is actually started in, if any.
///
/// [`LxcContainer::attach_run`] wraps the command in a `cd` for exactly this
/// value and [`default_env`] points `HOME` at it, so the two cannot name
/// different directories — `lxc-attach` starts at the container root, so a
/// relative `process.cwd` would otherwise leave `HOME` naming a different
/// directory than the one the child landed in. Normalizing against the
/// container root is what makes them agree for every supported contract.
///
/// A policy grant is deliberately *not* consulted: with `process.cwd` omitted
/// the child starts at the container root, so treating a grant as the start
/// directory would put `HOME` somewhere it never went.
fn start_directory(request: &ExecutionRequest) -> Option<String> {
    Some(request.working_directory.as_str())
        .filter(|dir| !dir.is_empty())
        .map(crate::mxc_common::models::sandbox_absolute_path)
}

/// The default environment, from schema 0.9: `PATH`, `TERM`, and -- when one
/// resolves -- `HOME`.
///
/// `HOME` names the directory the child actually runs in, so it is a path the
/// container has rather than a host path that was never mounted. With no start
/// directory it is left unset: a policy grant can bind a host path over the
/// container's `/tmp`, and a reused container keeps whatever its image left
/// there, so a `/tmp` fallback would not be a private home.
fn default_env(request: &ExecutionRequest) -> Vec<(String, String)> {
    let mut entries = vec![("PATH".to_string(), DEFAULT_PATH.to_string())];

    if let Some(home) = start_directory(request) {
        entries.push(("HOME".to_string(), home));
    }

    entries.push(("TERM".to_string(), DEFAULT_TERM.to_string()));
    entries
}

/// The entries the child should get, as `KEY=VALUE` strings.
///
/// The state dispatch and overlay merge are shared; see
/// [`crate::mxc_common::default_env::resolve_env`]. Below 0.9 the caller's entries are
/// passed through untouched and the `lxc-attach` baseline is the only default.
/// A runtime proxy replaces whatever proxy variables the caller set.
fn resolved_env(request: &ExecutionRequest) -> Vec<String> {
    let mut env = crate::mxc_common::default_env::resolve_env(request, || default_env(request));
    apply_proxy_env(&mut env, &request.policy.network_proxy);
    env
}

/// The `/etc/hosts` rewrites are short shell commands and must not inherit the script timeout.
const HOSTS_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

// lxcbr0 answers router solicitation in about a second while its DHCP lease
// arrives around nine, and the bridge NATs IPv4 only.  Reading the IPv6
// address as readiness starts the workload with no route to anything.
fn first_routable_ipv4(lxc_info_addresses: &str) -> Option<Ipv4Addr> {
    lxc_info_addresses
        .lines()
        .filter_map(|line| line.trim().parse::<Ipv4Addr>().ok())
        .find(|address| {
            !address.is_loopback()
                && !address.is_unspecified()
                && !address.is_link_local()
                && !address.is_multicast()
                && !address.is_broadcast()
        })
}

#[derive(Clone, Copy)]
enum ContainerRelease {
    Destroy,
    Stop,
}

impl ContainerRelease {
    fn verb(self) -> &'static str {
        match self {
            ContainerRelease::Destroy => "destroy",
            ContainerRelease::Stop => "stop",
        }
    }
}

/// The container names this process holds a live sandbox on; another process,
/// including an `lxc-exec` run, can still take the same one.
static LIVE_CONTAINER_NAMES: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

const GENERATED_NAME_ATTEMPTS: usize = 8;

fn lock_live_container_names() -> std::sync::MutexGuard<'static, HashSet<String>> {
    LIVE_CONTAINER_NAMES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

#[derive(Debug)]
struct ContainerNameClaim {
    name: String,
}

impl ContainerNameClaim {
    fn acquire(name: &str) -> Option<Self> {
        let mut live = lock_live_container_names();
        if !live.insert(name.to_owned()) {
            return None;
        }
        Some(Self {
            name: name.to_owned(),
        })
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for ContainerNameClaim {
    fn drop(&mut self) {
        lock_live_container_names().remove(&self.name);
    }
}

pub struct LxcScriptRunner {
    config: LxcConfig,
    container_id: String,
    destroy_on_exit: bool,
    cleanup_policy: bool,
}

impl LxcScriptRunner {
    pub fn new(config: &LxcConfig, container_id: &str, lifecycle: &LifecycleConfig) -> Self {
        Self {
            config: config.clone(),
            container_id: container_id.to_string(),
            destroy_on_exit: lifecycle.destroy_on_exit,
            cleanup_policy: !lifecycle.preserve_policy,
        }
    }

    fn resolve_container_name(&self) -> String {
        if self.container_id.is_empty() {
            format!("mxc-{}", uuid_simple())
        } else {
            self.container_id.clone()
        }
    }

    fn claim_container_name(&self) -> Result<ContainerNameClaim, ScriptResponse> {
        if self.container_id.is_empty() {
            return self.claim_generated_name();
        }
        ContainerNameClaim::acquire(&self.container_id).ok_or_else(|| {
            ScriptResponse::failed(
                FailurePhase::LaunchFailed,
                &format!(
                    "LXC: container '{}' is already in use by a run in this process. LXC reads a \
                     run's network section only when the container starts, so a second run would \
                     stop the first one's workload to restart it under its own policy. Let the \
                     first run finish, or give this one its own containerId.",
                    self.container_id
                ),
            )
        })
    }

    fn claim_generated_name(&self) -> Result<ContainerNameClaim, ScriptResponse> {
        // A generated name carries the low 32 bits of the clock, and two runs
        // starting together can read the same value.
        for _ in 0..GENERATED_NAME_ATTEMPTS {
            if let Some(claim) = ContainerNameClaim::acquire(&self.resolve_container_name()) {
                return Ok(claim);
            }
        }
        Err(ScriptResponse::failed(
            FailurePhase::LaunchFailed,
            "LXC: could not find a free container name for this run; every generated name was \
             already in use by another run in this process. Retry, or set containerId to a name \
             of your own.",
        ))
    }

    fn wait_for_network(container_name: &str, timeout: Duration, logger: &mut Logger) -> bool {
        let start = Instant::now();
        let deadline = start + timeout;
        let poll_interval = Duration::from_millis(500);
        #[cfg(target_os = "linux")]
        let cancelled = signal_cleanup::watchdog_installed()
            .then_some(signal_cleanup::startup_cancelled as fn() -> bool);
        #[cfg(not(target_os = "linux"))]
        let cancelled: Option<fn() -> bool> = None;

        let _ = writeln!(logger, "Waiting for container network to initialize...");

        while Instant::now() < deadline {
            let mut command = lxc_tool("lxc-info");
            command.arg("-n").arg(container_name).arg("-iH");
            #[cfg(target_os = "linux")]
            let output =
                super::lxc_spawn::capture_lxc_tool_output(&mut command, deadline, cancelled);
            #[cfg(not(target_os = "linux"))]
            let output = command.output();

            if let Ok(out) = output {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Some(address) = first_routable_ipv4(&stdout) {
                    let _ = writeln!(
                        logger,
                        "Container network ready (IP: {}, waited {:.1}s)",
                        address,
                        start.elapsed().as_secs_f64()
                    );
                    return true;
                }
            }

            if cancelled.is_some_and(|cancelled| cancelled()) {
                return false;
            }
            thread::sleep(poll_interval.min(deadline.saturating_duration_since(Instant::now())));
        }

        let _ = writeln!(
            logger,
            "Warning: container network not ready after {:.1}s",
            timeout.as_secs_f64()
        );
        false
    }

    fn release_kind(&self, container_created: bool) -> ContainerRelease {
        if self.destroy_on_exit || container_created {
            ContainerRelease::Destroy
        } else {
            ContainerRelease::Stop
        }
    }

    fn report_release_failure(
        release: ContainerRelease,
        result: Result<(), String>,
        logger: &mut Logger,
    ) {
        let Err(e) = result else {
            return;
        };
        let _ = writeln!(
            logger,
            "Warning: failed to {} container: {}",
            release.verb(),
            e
        );
    }

    fn release_after_failure(
        &self,
        container: &LxcContainer,
        container_created: bool,
        logger: &mut Logger,
    ) {
        let release = self.release_kind(container_created);
        let result = match release {
            ContainerRelease::Destroy => container.destroy(),
            ContainerRelease::Stop => container.stop(),
        };
        Self::report_release_failure(release, result, logger);
    }

    /// Release a sandbox whose workload never got a handle to own its cleanup,
    /// reporting whatever it could not release.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn abandon_prepared(&self, prepared: &mut PreparedSandbox, logger: &mut Logger) -> Vec<String> {
        prepared.relay = None;

        // Namespace-scoped chains come out before the container does.
        let mut failures = prepared.remove_in_container_state(self.cleanup_policy, logger);

        let release = self.release_kind(prepared.container_created);
        let result = match release {
            ContainerRelease::Destroy => prepared.container.destroy(),

            // Already down, and `lxc-stop` against a container that is not
            // running reports a failure with nothing behind it.
            ContainerRelease::Stop if prepared.force_stopped => Ok(()),

            ContainerRelease::Stop => prepared.container.stop(),
        };
        match &result {
            Ok(()) => {
                prepared.released = matches!(release, ContainerRelease::Destroy);
                prepared.note_namespace_gone();
            }
            Err(e) => {
                failures.push(format!("failed to {} container: {}", release.verb(), e));
            }
        }
        Self::report_release_failure(release, result, logger);
        failures
    }

    #[cfg(test)]
    fn set_up_network_rules(
        &self,
        container_name: &str,
        hook_point: EgressHookPoint,
        netns_pid: Option<u32>,
        policy: &ContainerPolicy,
        logger: &mut Logger,
    ) -> Result<(NetworkIptablesManager, Option<IngressManager>), String> {
        let mut fw_manager = NetworkIptablesManager::new(container_name, hook_point);
        Self::egress_apply_outcome(fw_manager.apply_firewall_rules(policy, logger))?;
        fw_manager.set_preserve_policy(!self.cleanup_policy);

        let mut ingress_manager = None;
        if let Some(pid) = netns_pid {
            let mut mgr = IngressManager::new(container_name, pid);
            Self::ingress_apply_outcome(mgr.apply_firewall_rules(policy, logger))?;
            mgr.set_preserve_policy(!self.cleanup_policy);
            ingress_manager = Some(mgr);
        }

        Ok((fw_manager, ingress_manager))
    }

    #[cfg(test)]
    fn egress_apply_outcome(result: Result<bool, String>) -> Result<(), String> {
        match result {
            Ok(true) => Ok(()),
            Ok(false) => Err("Failed to apply network firewall rules.".to_string()),
            Err(e) => Err(format!("Network policy error: {}", e)),
        }
    }

    #[cfg(test)]
    fn ingress_apply_outcome(result: Result<bool, String>) -> Result<(), String> {
        match result {
            Ok(true) => Ok(()),
            Ok(false) => Err("Failed to apply inbound network firewall rules.".to_string()),
            Err(e) => Err(format!("Inbound network policy error: {}", e)),
        }
    }

    fn enforce_network_readiness<P, R>(
        &self,
        container_name: &str,
        container_created: bool,
        timeout: Duration,
        logger: &mut Logger,
        readiness_probe: P,
        mut release_container: R,
    ) -> Option<ScriptResponse>
    where
        P: FnOnce(&str, Duration, &mut Logger) -> bool,
        R: FnMut(ContainerRelease) -> Result<(), String>,
    {
        if readiness_probe(container_name, timeout, logger) {
            return None;
        }

        let release = self.release_kind(container_created);
        Self::report_release_failure(release, release_container(release), logger);

        Some(ScriptResponse::failed(
            FailurePhase::PostLaunchFailed,
            &format!(
                "Container did not receive an IPv4 address within {:.0}s; \
                 check that lxc-net/dnsmasq is running and able to assign one. \
                 A bridge offering only IPv6 leaves the container unable to reach \
                 the IPv4 destinations its policy names.",
                timeout.as_secs_f64()
            ),
        ))
    }

    /// Everything that must succeed before a workload can launch; a failure
    /// releases whatever it had already acquired.
    fn prepare(
        &self,
        request: &ExecutionRequest,
        logger: &mut Logger,
    ) -> Result<PreparedSandbox, ScriptResponse> {
        self.validate_runner(request)?;
        let normalized;
        let request = match crate::mxc_common::filesystem_object::normalize_object_conflicts(
            &request.policy,
            logger,
        ) {
            Ok(Some(policy)) => {
                normalized = ExecutionRequest {
                    policy,
                    ..request.clone()
                };
                &normalized
            }
            Ok(None) => request,
            Err(error) => return Err(error.into_response()),
        };
        crate::mxc_common::filesystem_access::check_delegation(&request.policy)
            .map_err(|error| error.into_response())?;

        if self.config.distribution.is_empty() || self.config.release.is_empty() {
            // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
            return Err(ScriptResponse::error(
                "LXC distribution and release are required \
                 (e.g., \"distribution\": \"alpine\", \"release\": \"3.23\")",
            ));
        }

        let name_claim = self.claim_container_name()?;
        let container_name = name_claim.name().to_owned();

        // The policy lowers to the same rules with or without a container, so
        // one that cannot be programmed is refused before a container exists.
        if let Err(msg) = NetworkIptablesManager::validate_egress_lowering(&request.policy) {
            // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
            return Err(ScriptResponse::error(&msg));
        }

        match crate::lxc_common::availability::probe_lxc_tooling_for_execution() {
            LxcLsOutcome::ExitedSuccess => {}
            LxcLsOutcome::ExitedFailure => {
                // SDK v2: unavailable (backend_unavailable). See docs/development/plans/sdk-v2-error-codes.md.
                return Err(ScriptResponse::error(LXC_TOOLING_UNAVAILABLE));
            }
            LxcLsOutcome::NotFound(error) => {
                return Err(ScriptResponse::error(&format!(
                    "{LXC_TOOLING_UNAVAILABLE}  lxc-ls: {error}"
                )));
            }
            #[cfg(target_os = "linux")]
            LxcLsOutcome::ProtectionFailed(error) => {
                return Err(ScriptResponse::failed(
                    FailurePhase::LaunchFailed,
                    &format!(
                        "LXC: file descriptor protection failed before running \
                         `lxc-ls --version`: {error}"
                    ),
                ));
            }
            LxcLsOutcome::SpawnFailed(error) => {
                return Err(ScriptResponse::failed(
                    FailurePhase::LaunchFailed,
                    &format!("LXC: could not run the tooling probe (`lxc-ls --version`): {error}"),
                ));
            }
            LxcLsOutcome::TimedOut => {
                return Err(ScriptResponse::failed(
                    FailurePhase::LaunchFailed,
                    "LXC: probing the LXC tooling (`lxc-ls --version`) timed out",
                ));
            }
        }

        if self.destroy_on_exit {
            signal_cleanup::set_active(&container_name);
        }
        let _ = writeln!(logger, "Container name: {}", container_name);
        let _ = writeln!(
            logger,
            "Distribution: {}:{}",
            self.config.distribution, self.config.release
        );

        if request.experimental_enabled {
            if let Some(ref test) = request.test_feature {
                let _ = writeln!(
                    logger,
                    "Experimental feature 'test' applied: {}",
                    test.message
                );
            }
        }

        let container = LxcContainer::new(&container_name, None);
        let mut container_created = false;

        if !container.is_defined() {
            let _ = writeln!(logger, "Creating LXC container...");
            if let Err(e) = container.create(&self.config.distribution, &self.config.release) {
                return Err(ScriptResponse::failed(
                    FailurePhase::LaunchFailed,
                    &format!("Failed to create container: {}", e),
                ));
            }
            let _ = writeln!(logger, "Container created successfully.");
            container_created = true;
        } else {
            let _ = writeln!(logger, "Container already exists, reusing.");
        }

        if let Err(e) =
            filesystem_mounts::configure_filesystem_mounts(&container, &request.policy, logger)
        {
            if self.destroy_on_exit || container_created {
                let _ = container.destroy();
            }
            return Err(ScriptResponse::failed(
                FailurePhase::LaunchFailed,
                &format!("Failed to configure filesystem: {}", e),
            ));
        }

        // LXC reads the network section only at start.  A container an earlier
        // run left running is still on that run's topology.
        if container.is_running() {
            let _ = writeln!(
                logger,
                "Container already running; stopping it so this run's network policy applies."
            );
            if let Err(e) = container.stop() {
                if self.destroy_on_exit || container_created {
                    let _ = container.destroy();
                }
                return Err(ScriptResponse::failed(
                    FailurePhase::LaunchFailed,
                    &format!(
                        "Failed to stop a container left running by an earlier run: {}. \
                         Its network policy is the earlier run's, so the script was not run.",
                        e
                    ),
                ));
            }
        }

        let plan = plan_network(&request.policy);

        let network = if plan.omits_interface() {
            let _ = writeln!(
                logger,
                "Policy permits no network; starting the container with no interface."
            );
            StartNetwork::NoInterface
        } else {
            StartNetwork::FromContainerConfig
        };

        let resolver = match container.prepare_and_start(network, || {
            let resolver =
                crate::lxc_common::network_startup::configure(&container, &request.policy, logger)
                    .map_err(|error| {
                        format!("Failed to configure container network startup: {error}")
                    })?;
            let _ = writeln!(logger, "Starting LXC container...");
            Ok(resolver)
        }) {
            Ok(resolver) => resolver,
            Err(error) => {
                self.release_after_failure(&container, container_created, logger);
                return Err(ScriptResponse::failed(
                    FailurePhase::LaunchFailed,
                    &format!("Failed to start container: {error}"),
                ));
            }
        };
        let _ = writeln!(logger, "Container started successfully.");

        if let Some(resolver) = resolver {
            if let Err(error) =
                crate::lxc_common::network_resolver::configure(&container, &resolver)
            {
                self.release_after_failure(&container, container_created, logger);
                return Err(ScriptResponse::failed(
                    FailurePhase::PostLaunchFailed,
                    &error,
                ));
            }
        }

        let needs_network = needs_network(&request.policy);

        if needs_network {
            let ipv4_addresses = match container.config_value("lxc.net.0.ipv4.address") {
                Ok(addresses) => addresses,
                Err(error) => {
                    self.release_after_failure(&container, container_created, logger);
                    return Err(ScriptResponse::failed(
                        FailurePhase::PostLaunchFailed,
                        &error,
                    ));
                }
            };
            let ipv6_addresses = match container.config_value("lxc.net.0.ipv6.address") {
                Ok(addresses) => addresses,
                Err(error) => {
                    self.release_after_failure(&container, container_created, logger);
                    return Err(ScriptResponse::failed(
                        FailurePhase::PostLaunchFailed,
                        &error,
                    ));
                }
            };
            if !ipv4_addresses.is_empty() || ipv6_addresses.is_empty() {
                let timeout = Duration::from_secs(30);
                if let Some(response) = self.enforce_network_readiness(
                    &container_name,
                    container_created,
                    timeout,
                    logger,
                    Self::wait_for_network,
                    |release| match release {
                        ContainerRelease::Destroy => container.destroy(),
                        ContainerRelease::Stop => container.stop(),
                    },
                ) {
                    return Err(response);
                }
            }
        }

        // The init PID names the container's network namespace.
        let netns_pid = container.init_pid();
        let Some(hook_point) = egress_hook_point(netns_pid, plan.installs_firewall()) else {
            self.release_after_failure(&container, container_created, logger);
            return Err(ScriptResponse::failed(
                FailurePhase::PostLaunchFailed,
                "Failed to discover the container init PID; cannot manage its network \
                 namespace or the startup firewall. The script was not run.",
            ));
        };

        if let Some(pid) = netns_pid {
            let _ = writeln!(logger, "Container init PID: {}", pid);
            if self.destroy_on_exit {
                signal_cleanup::set_active_pid(pid);
            }
        }

        // A reused container can carry a pin left by an older run.
        let stale_pin_error = Self::clear_stale_hosts_pin(container_created, |command| {
            container
                .attach_capture(command, "/", &[], true, Some(HOSTS_COMMAND_TIMEOUT))
                .map_err(|e| e.to_string())
        });
        if let Err(reason) = stale_pin_error {
            self.release_after_failure(&container, container_created, logger);
            return Err(ScriptResponse::failed(
                FailurePhase::PostLaunchFailed,
                &format!(
                    "Failed to clear a stale network proxy pin from the container's \
                     /etc/hosts: {}. The script was not run, because it could have resolved \
                     the pinned hostname to an address this policy did not authorize.",
                    reason
                ),
            ));
        }

        // `script_timeout == 0` means "no timeout" per the SDK contract.
        let timeout = if request.script_timeout == 0 {
            None
        } else {
            Some(Duration::from_millis(u64::from(request.script_timeout)))
        };
        let exec_env = resolved_env(request);

        let relay = match &request.policy.network_proxy.address {
            Some(address) if request.policy.runtime_network_proxy_specified => {
                let started = netns_pid
                    .ok_or_else(|| "the container's init PID is not known".to_string())
                    .and_then(|pid| LoopbackRelay::start(pid, address.host(), address.port()));
                match started {
                    Ok(relay) => Some(relay),
                    Err(e) => {
                        self.release_after_failure(&container, container_created, logger);
                        return Err(ScriptResponse::failed(
                            FailurePhase::PostLaunchFailed,
                            &format!(
                                "LXC: cannot relay runtimeConfig.networkProxy into the container: \
                             {}. The script was not run.",
                                e
                            ),
                        ));
                    }
                }
            }
            _ => None,
        };

        let mut fw_manager = NetworkIptablesManager::new(&container_name, hook_point);
        let mut ingress_manager = None;
        if plan.installs_firewall() {
            let ipv6 = match crate::lxc_common::network_startup::installed_ipv6(&container) {
                Ok(ipv6) => ipv6,
                Err(error) => {
                    self.release_after_failure(&container, container_created, logger);
                    return Err(ScriptResponse::failed(
                        FailurePhase::PostLaunchFailed,
                        &error,
                    ));
                }
            };
            fw_manager.record_startup_rules(ipv6);
            fw_manager.set_preserve_policy(!self.cleanup_policy);
            if let Some(pid) = netns_pid {
                let mut manager = IngressManager::new(&container_name, pid);
                manager.record_startup_rules(ipv6);
                manager.set_preserve_policy(!self.cleanup_policy);
                ingress_manager = Some(manager);
            }
        }

        Ok(PreparedSandbox {
            fw_manager,
            ingress_manager,
            container,
            container_created,
            relay,
            released: false,
            force_stopped: false,
            stop_failed: false,
            script_code: request.script_code.clone(),
            start_directory: start_directory(request).unwrap_or_default(),
            exec_env,
            timeout,
            _name_claim: name_claim,
        })
    }

    fn run_internal(&self, request: &ExecutionRequest, logger: &mut Logger) -> ScriptResponse {
        let mut prepared = match self.prepare(request, logger) {
            Ok(prepared) => prepared,
            Err(response) => return response,
        };

        let _ = writeln!(logger, "Executing script inside container...");

        // The `true` forces `--clear-env`, without which an empty env list lets
        // `lxc-attach` inherit the host environment and its proxy credentials.
        let result = prepared.container.attach_run(
            &prepared.script_code,
            &prepared.start_directory,
            &prepared.exec_env,
            true,
            prepared.timeout,
        );

        let response = match result {
            Ok((exit_code, stdout, stderr)) => ScriptResponse {
                exit_code,
                standard_out: stdout,
                standard_err: stderr,
                error_message: String::new(),
                ..Default::default()
            },
            Err(e) => ScriptResponse::error(&format!("Execution failed: {}", e)),
        };

        prepared.tear_down(self.cleanup_policy, self.destroy_on_exit, logger);

        response
    }

    fn hosts_read_prologue() -> String {
        // Check for a marker before opening the redirect. A marker-free file
        // must not be rewritten. `grep` status 1 means no match, while a
        // missing tool or unreadable file must fail before launching the script.
        format!(
            "if [ -h /etc/hosts ]; then \
             printf 'mxc: refusing to rewrite /etc/hosts: it is a symbolic link\\n' >&2; \
             exit 4; \
             fi; \
             kept=''; \
             if [ -e /etc/hosts ]; then \
             if grep -q '{marker}' /etc/hosts 2>/dev/null; then :; \
             else \
             status=$?; \
             if [ \"$status\" -gt 1 ]; then \
             printf 'mxc: refusing to rewrite /etc/hosts: reading it exited %s\\n' \
             \"$status\" >&2; \
             exit \"$status\"; \
             fi; \
             exit 0; \
             fi; \
             kept=$(grep -v '{marker}' /etc/hosts 2>/dev/null); \
             status=$?; \
             if [ \"$status\" -gt 1 ]; then \
             printf 'mxc: refusing to rewrite /etc/hosts: reading it exited %s\\n' \
             \"$status\" >&2; \
             exit \"$status\"; \
             fi; \
             else exit 0; \
             fi; ",
            marker = HOSTS_PIN_MARKER
        )
    }

    fn build_hosts_unpin_command() -> String {
        format!(
            "{}{{ if [ -n \"$kept\" ]; then printf '%s\\n' \"$kept\"; fi; }} > /etc/hosts",
            Self::hosts_read_prologue()
        )
    }

    fn clear_stale_hosts_pin(
        container_created: bool,
        attach: impl FnOnce(&str) -> Result<(i32, String, String), String>,
    ) -> Result<(), String> {
        if container_created {
            return Ok(());
        }
        let (code, _, stderr) = attach(&Self::build_hosts_unpin_command())?;
        if code != 0 {
            return Err(Self::hosts_command_failure(code, &stderr));
        }
        Ok(())
    }

    fn hosts_command_failure(exit_code: i32, stderr: &str) -> String {
        let detail = stderr.trim();
        if detail.is_empty() {
            return format!("clearing /etc/hosts exited with {}", exit_code);
        }
        format!("clearing /etc/hosts exited with {}: {}", exit_code, detail)
    }
}

/// A started container with its network policy in place, ready to launch a
/// workload, plus everything whose teardown outlives that launch.
struct PreparedSandbox {
    fw_manager: NetworkIptablesManager,
    ingress_manager: Option<IngressManager>,
    container: LxcContainer,

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    container_created: bool,

    /// Carries the runtime proxy's loopback port into the container, and holds
    /// the container's network namespace open until it is dropped.
    relay: Option<LoopbackRelay>,

    released: bool,

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    force_stopped: bool,

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    stop_failed: bool,

    script_code: String,
    start_directory: String,
    exec_env: Vec<String>,
    timeout: Option<Duration>,

    /// Keeps this sandbox's container out of reach of a second one in this
    /// process.
    _name_claim: ContainerNameClaim,
}

impl PreparedSandbox {
    /// Remove chains addressed through the container's init PID while it is up.
    fn remove_in_container_state(
        &mut self,
        cleanup_policy: bool,
        logger: &mut Logger,
    ) -> Vec<String> {
        let mut failures = Vec::new();

        if self.stop_failed {
            // Hooked chains are still around a workload that may be running, so
            // taking them out would leave it with no enforcement at all. Ones
            // that were never hooked filter nothing and come out below.
            let hooked = self.fw_manager.is_hooked();
            let failure = if hooked {
                self.retain_rules_past_drop();
                "the container could not be stopped, so its firewall rules were left in \
                 place rather than removed around a workload that may still be running"
            } else {
                "the container could not be stopped, so it may still be running"
            };

            let _ = writeln!(logger, "Warning: {}", failure);
            failures.push(failure.to_string());

            if hooked {
                return failures;
            }
        }

        // These chains are addressed by the container's init PID, so they have
        // to come out before the container does.
        if self.fw_manager.rules_applied() && cleanup_policy {
            let _ = self.fw_manager.remove_firewall_rules(logger);
            if self.fw_manager.rules_applied() {
                let failure = format!(
                    "failed to remove the egress firewall chain {}",
                    self.fw_manager.chain_name()
                );
                let _ = writeln!(logger, "Warning: {}", failure);
                failures.push(failure);
            }
        }
        if let Some(mgr) = &mut self.ingress_manager {
            if mgr.rules_applied() && cleanup_policy {
                let _ = mgr.remove_firewall_rules(logger);
                if mgr.rules_applied() {
                    let failure = format!(
                        "failed to remove the ingress firewall chain {}",
                        mgr.chain_name()
                    );
                    let _ = writeln!(logger, "Warning: {}", failure);
                    failures.push(failure);
                }
            }
        }

        failures
    }

    /// Run the completion-path release — rules, then container —
    /// repeating only the steps an earlier call failed to complete.
    fn tear_down(
        &mut self,
        cleanup_policy: bool,
        destroy_on_exit: bool,
        logger: &mut Logger,
    ) -> Vec<String> {
        let mut failures = Vec::new();
        self.relay = None;

        // Destroying takes the network namespace down with it. Chains that
        // were never hooked live on the host and still have to come out below.
        let destroying = destroy_on_exit && !self.released;
        let skipped_in_container = destroying && self.fw_manager.is_hooked();
        if !skipped_in_container {
            failures.extend(self.remove_in_container_state(cleanup_policy, logger));
        }

        if destroying {
            let _ = writeln!(logger, "Destroying container...");
            match self.container.destroy() {
                Ok(()) => {
                    self.released = true;
                    self.note_namespace_gone();
                }
                Err(e) => {
                    // The container outlived the destroy, so the chains skipped
                    // above are still filtering a workload that may be alive.
                    if skipped_in_container {
                        self.retain_rules_past_drop();
                    }

                    let failure = format!("failed to destroy container: {}", e);
                    let _ = writeln!(logger, "Warning: {}", failure);
                    failures.push(failure);
                }
            }
        }

        failures
    }

    /// Keep the installed rules in place when the managers go away, for a
    /// container that may still be running behind them.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn retain_rules_past_drop(&mut self) {
        self.fw_manager.set_preserve_policy(true);
        if let Some(mgr) = &mut self.ingress_manager {
            mgr.set_preserve_policy(true);
        }
    }

    /// Kill every process in the container, which is the only way to reach a
    /// workload that lives in its PID namespace.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn force_stop(&mut self) -> Result<(), String> {
        if self.force_stopped {
            return Ok(());
        }
        if let Err(e) = self.container.stop() {
            self.stop_failed = true;
            return Err(e);
        }
        self.stop_failed = false;
        self.force_stopped = true;
        self.note_namespace_gone();

        Ok(())
    }

    /// Give up the state that needed the container, now that it is gone.
    fn note_namespace_gone(&mut self) {
        // These chains went down with the network namespace, and the init PID
        // that addressed them can be recycled into another namespace, where the
        // same chain name may belong to a later run.
        if self.fw_manager.is_hooked() {
            self.fw_manager.forget();
        }
        if let Some(mgr) = &mut self.ingress_manager {
            mgr.forget();
        }
    }
}

pub const LXC_INHERIT_STDIO_UNSUPPORTED: &str =
    "LXC: inherited stdio is not available from the in-process sandbox API. LXC gives a workload \
     the host's own stdin/stdout/stderr by allocating a pty and bridging it, which runs the \
     script to completion and cannot hand back a live handle; it also reads the host's stdin and \
     installs a process-wide window-size handler, neither of which a library may do to its \
     caller. Use pipes, request a caller-owned PTY, or run the lxc-exec binary.";

pub const LXC_STREAMING_LINUX_ONLY: &str = "LXC: sandboxes can only be launched on Linux.";

pub const LXC_TOOLING_UNAVAILABLE: &str =
    "LXC: the LXC runtime is not available on this host — `lxc-ls --version` did not run. \
     Install the LXC tools (e.g. apt install lxc) and make sure they are on PATH, or select \
     a backend this host can provide.";

fn unsupported_network_proxy(policy: &ContainerPolicy) -> Option<&'static str> {
    if policy.network_proxy.is_enabled() && !policy.runtime_network_proxy_specified {
        Some("network.proxy")
    } else {
        None
    }
}

fn lxc_network_policy_support() -> NetworkPolicySupport {
    NetworkPolicySupport::EGRESS_DEFAULT
        | NetworkPolicySupport::EGRESS_RULES
        | NetworkPolicySupport::INGRESS_DEFAULT
        | NetworkPolicySupport::HOST_LOOPBACK
        | NetworkPolicySupport::RUNTIME_PROXY
}

impl LxcScriptRunner {
    fn validate_runtime_proxy(&self, policy: &ContainerPolicy) -> Result<(), ScriptResponse> {
        if let Some(address) = &policy.network_proxy.address {
            if !host_is_canonical_loopback(address.host()) {
                // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
                return Err(ScriptResponse::error(&format!(
                    "LXC: runtimeConfig.networkProxy host '{}' must be localhost, 127.0.0.1, or \
                     ::1. The proxy is relayed into the container at the same loopback address \
                     and port.",
                    address.host()
                )));
            }
            let url = address.to_url();
            if proxy_url_has_credentials(&url) {
                // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
                return Err(ScriptResponse::error(&format!(
                    "LXC: runtimeConfig.networkProxy must not carry credentials ('{}'). LXC \
                     passes the proxy URL to lxc-attach as a --set-var command-line argument, \
                     and process arguments are world-readable through /proc/<pid>/cmdline.",
                    redact_proxy_url(&url)
                )));
            }
        }
        if policy.network_egress.as_ref().is_some_and(|egress| {
            egress.default != NetworkAction::Deny
                || !egress.allow.is_empty()
                || !egress.deny.is_empty()
        }) {
            // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
            return Err(ScriptResponse::error(
                "LXC: runtimeConfig.networkProxy cannot be combined with network.egress rules or \
                 default='allow'. The relayed proxy port is the container's only outbound path. \
                 Use network.egress.default='deny' with no rules, or remove the proxy.",
            ));
        }
        Ok(())
    }
}

impl ScriptRunner for LxcScriptRunner {
    fn validate_runner(&self, request: &ExecutionRequest) -> Result<(), ScriptResponse> {
        crate::mxc_common::filesystem_resolve::validate_mount_paths(&request.policy)
            .map_err(|message| ScriptResponse::rejected(&message))?;
        if request.policy.runtime_network_proxy_specified {
            self.validate_runtime_proxy(&request.policy)?;
        }
        if let Some(field) = unsupported_network_proxy(&request.policy) {
            // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
            return Err(ScriptResponse::error(&format!(
                "LXC: {field} is not supported and cannot be enforced; \
                 remove the proxy request."
            )));
        }
        validate_network_policy_support(request, lxc_network_policy_support())?;
        Ok(())
    }

    fn execute(&mut self, request: &ExecutionRequest, logger: &mut Logger) -> ScriptResponse {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run_internal(request, logger)
        })) {
            Ok(r) => r,
            Err(_) => ScriptResponse::error("Unknown error during LXC script execution."),
        }
    }
}

/// LXC's handle-based execution path, serving pipes and caller-owned PTYs.
///
/// [`StdioMode::Inherit`] is refused, so wrapping this in
/// [`crate::mxc_common::sandbox_process::Runner`] compiles but fails at run time;
/// `lxc-exec` stays on [`ScriptRunner`] for its host-attached PTY bridge.
impl SandboxBackend for LxcScriptRunner {
    fn network_policy_support(&self) -> NetworkPolicySupport {
        lxc_network_policy_support()
    }

    fn validate(&self, request: &ExecutionRequest) -> Result<(), ScriptResponse> {
        ScriptRunner::validate_runner(self, request)
    }

    fn spawn(
        &mut self,
        request: &ExecutionRequest,
        logger: &mut Logger,
        stdio: StdioMode,
    ) -> Result<Box<dyn SandboxProcess>, ScriptResponse> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.spawn_internal(request, logger, stdio)
        })) {
            Ok(r) => r,
            Err(_) => Err(ScriptResponse::error(
                "Unknown error during LXC sandbox launch.",
            )),
        }
    }
}

impl LxcScriptRunner {
    fn spawn_internal(
        &self,
        request: &ExecutionRequest,
        logger: &mut Logger,
        stdio: StdioMode,
    ) -> Result<Box<dyn SandboxProcess>, ScriptResponse> {
        match stdio {
            StdioMode::Inherit => {
                // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
                return Err(ScriptResponse::error(LXC_INHERIT_STDIO_UNSUPPORTED));
            }
            StdioMode::MergedPipes => {
                return Err(ScriptResponse::rejected(
                    "LXC does not support merged-stdio spawning",
                ));
            }
            StdioMode::Pty(_) | StdioMode::Pipes => {}
        }
        validate_common(request)?;
        SandboxBackend::validate(self, request)?;

        self.launch_streaming(request, logger, stdio)
    }

    #[cfg(target_os = "linux")]
    fn launch_streaming(
        &self,
        request: &ExecutionRequest,
        logger: &mut Logger,
        stdio: StdioMode,
    ) -> Result<Box<dyn SandboxProcess>, ScriptResponse> {
        let mut prepared = self.prepare(request, logger)?;

        let _ = writeln!(logger, "Launching script inside container...");

        // The `true` forces `--clear-env`, without which an empty env list lets
        // `lxc-attach` inherit the host environment and its proxy credentials.
        let started = Instant::now();
        let launched = match stdio {
            StdioMode::Pipes => prepared
                .container
                .attach_spawn(
                    &prepared.script_code,
                    &prepared.start_directory,
                    &prepared.exec_env,
                    true,
                )
                .map(|child| (child, None)),
            StdioMode::Pty(size) => prepared
                .container
                .attach_spawn_pty(
                    &prepared.script_code,
                    &prepared.start_directory,
                    &prepared.exec_env,
                    true,
                    UnixPtySize {
                        rows: size.rows,
                        cols: size.cols,
                        pixel_width: size.pixel_width,
                        pixel_height: size.pixel_height,
                    },
                )
                .map(|(child, pty)| (child, Some(pty))),
            StdioMode::Inherit | StdioMode::MergedPipes => {
                unreachable!("inherited and merged stdio are rejected before launch")
            }
        };

        let (mut child, pty) = match launched {
            Ok(launched) => launched,
            Err(e) => {
                let cleanup = self.abandon_prepared(&mut prepared, logger);
                return Err(ScriptResponse::failed(
                    FailurePhase::LaunchFailed,
                    &launch_failure_message(&format!("Execution failed: {}", e), &cleanup),
                ));
            }
        };

        let (stdin, child_stdout, child_stderr) = match stdio {
            StdioMode::Pipes => (child.stdin.take(), child.stdout.take(), child.stderr.take()),
            StdioMode::Pty(_) => (None, None, None),
            StdioMode::Inherit | StdioMode::MergedPipes => {
                unreachable!("inherited and merged stdio are rejected before launch")
            }
        };

        // Wrap the pipe reads so the caller can abandon a stream a backgrounded
        // descendant is holding open without killing the workload.
        let wrapped = (wrap_pipe(child_stdout), wrap_pipe(child_stderr));
        let (stdout, stdout_canceller, stderr, stderr_canceller) = match wrapped {
            (Ok((out, out_canceller)), Ok((err, err_canceller))) => {
                (out, out_canceller, err, err_canceller)
            }
            (out_result, err_result) => {
                // The workload is already running and no handle exists to own
                // its cleanup, so it comes down here.
                if prepared.force_stop().is_err() {
                    let _ = child.kill();
                }
                let _ = child.wait();
                let cleanup = self.abandon_prepared(&mut prepared, logger);

                let error = out_result.err().or(err_result.err());
                return Err(ScriptResponse::failed(
                    FailurePhase::PostLaunchFailed,
                    &launch_failure_message(
                        &format!(
                            "Failed to wrap the lxc-attach stdio pipes: {}",
                            error.map_or_else(|| "unknown error".to_string(), |e| e.to_string())
                        ),
                        &cleanup,
                    ),
                ));
            }
        };

        Ok(Box::new(LxcSandboxProcess::new(LxcChild {
            child,
            stdin,
            stdout,
            stderr,
            stdout_canceller,
            stderr_canceller,
            pty,
            timeout: prepared.timeout,
            started,
            timed_out: false,
            termination_error: None,
            prepared,
            cleanup_policy: self.cleanup_policy,
            destroy_on_exit: self.destroy_on_exit,
        })))
    }

    /// Stub for the workspace-wide clippy lane that runs on Windows.
    #[cfg(not(target_os = "linux"))]
    fn launch_streaming(
        &self,
        _request: &ExecutionRequest,
        _logger: &mut Logger,
        _stdio: StdioMode,
    ) -> Result<Box<dyn SandboxProcess>, ScriptResponse> {
        // SDK v2: unavailable (backend_unavailable). See docs/development/plans/sdk-v2-error-codes.md.
        Err(ScriptResponse::error(LXC_STREAMING_LINUX_ONLY))
    }
}

/// A launched workload: the host-side `lxc-attach` process, its parent-side
/// pipe ends, and the prepared sandbox torn down once it is done.
#[cfg(target_os = "linux")]
struct LxcChild {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: Option<InterruptibleReader>,
    stderr: Option<InterruptibleReader>,

    /// Cancellers for the stdout/stderr reads, kept so the closers can still be
    /// minted after the stream is taken.
    stdout_canceller: Option<ReadCanceller>,
    stderr_canceller: Option<ReadCanceller>,
    pty: Option<LivePty>,

    timeout: Option<Duration>,
    started: Instant,
    timed_out: bool,
    termination_error: Option<String>,
    prepared: PreparedSandbox,
    cleanup_policy: bool,
    destroy_on_exit: bool,
}

#[cfg(target_os = "linux")]
impl LxcChild {
    fn terminate(&mut self) -> std::io::Result<()> {
        // Killed first so the reap, and the stream drains waiting on it, are
        // never parked behind a stop that is slow or wedged. The workload is
        // orphaned for as long as the stop takes, with its chains still up.
        let _ = self.child.kill();

        // `lxc-attach` is a host process while the workload runs in the
        // container's PID namespace under container init, so nothing aimed at
        // the host process or its group reaches the workload; only stopping the
        // container does.
        self.prepared.force_stop().map_err(std::io::Error::other)
    }
}

/// A running LXC sandbox exposed as a [`SandboxProcess`].
#[cfg(target_os = "linux")]
struct LxcSandboxProcess {
    inner: LxcChild,
    teardown_done: bool,
    teardown_failures: Vec<String>,
}

#[cfg(target_os = "linux")]
impl LxcSandboxProcess {
    fn new(inner: LxcChild) -> Self {
        Self {
            inner,
            teardown_done: false,
            teardown_failures: Vec::new(),
        }
    }

    fn run_teardown(&mut self) {
        if self.teardown_done {
            return;
        }

        // A failed destroy leaks a root-owned container, and neither `wait` nor
        // `Drop` has the caller's logger to report it through.
        let mut logger = Logger::new(crate::mxc_common::logger::Mode::Buffer);
        self.teardown_failures = self.inner.prepared.tear_down(
            self.inner.cleanup_policy,
            self.inner.destroy_on_exit,
            &mut logger,
        );

        // `tear_down` repeats only the steps an earlier call could not finish,
        // so latching unconditionally would strand the container on one
        // failure.
        self.teardown_done = self.teardown_failures.is_empty();
    }
}

#[cfg(target_os = "linux")]
impl SandboxProcess for LxcSandboxProcess {
    fn warnings(&self) -> Vec<String> {
        self.teardown_failures.clone()
    }

    fn take_native_stdio(&mut self) -> std::io::Result<Option<NativeStdio>> {
        use std::os::fd::AsFd;

        if let Some(pty) = self.inner.pty.as_ref() {
            let stdio = pty.take_native_stdio()?;
            return Ok(Some(NativeStdio {
                stdin: Some(stdio.stdin),
                stdout: Some(stdio.stdout),
                stderr: None,
            }));
        }
        let stdio = duplicate_and_take_native_stdio(
            &mut self.inner.stdin,
            &mut self.inner.stdout,
            &mut self.inner.stderr,
            |stream| stream.as_fd().try_clone_to_owned(),
            InterruptibleReader::try_clone_owned_fd,
            InterruptibleReader::try_clone_owned_fd,
        )?;
        if stdio.is_some() {
            self.inner.stdout_canceller.take();
            self.inner.stderr_canceller.take();
        }
        Ok(stdio)
    }

    fn take_stdin(&mut self) -> Option<Box<dyn std::io::Write + Send>> {
        take_boxed_write(&mut self.inner.stdin)
    }

    fn is_pty(&self) -> bool {
        self.inner.pty.is_some()
    }

    fn pty_clone_reader(&self) -> std::io::Result<Box<dyn std::io::Read + Send>> {
        self.inner
            .pty
            .as_ref()
            .ok_or_else(|| std::io::Error::other("LXC process has no PTY"))?
            .try_clone_reader()
    }

    fn pty_clone_reader_with_closer(
        &self,
    ) -> std::io::Result<crate::mxc_common::sandbox_process::PtyReaderWithCloser> {
        let (reader, closer) = self
            .inner
            .pty
            .as_ref()
            .ok_or_else(|| std::io::Error::other("LXC process has no PTY"))?
            .try_clone_reader_with_canceller()?;
        Ok((reader, Some(Box::new(closer))))
    }

    fn pty_take_writer(&self) -> std::io::Result<Box<dyn std::io::Write + Send>> {
        self.inner
            .pty
            .as_ref()
            .ok_or_else(|| std::io::Error::other("LXC process has no PTY"))?
            .take_writer()
    }

    fn pty_resize(&self, size: PtySize) -> std::io::Result<()> {
        self.inner
            .pty
            .as_ref()
            .ok_or_else(|| std::io::Error::other("LXC process has no PTY"))?
            .resize(UnixPtySize {
                rows: size.rows,
                cols: size.cols,
                pixel_width: size.pixel_width,
                pixel_height: size.pixel_height,
            })
    }

    fn pty_size(&self) -> std::io::Result<PtySize> {
        let size = self
            .inner
            .pty
            .as_ref()
            .ok_or_else(|| std::io::Error::other("LXC process has no PTY"))?
            .size();
        Ok(PtySize {
            rows: size.rows,
            cols: size.cols,
            pixel_width: size.pixel_width,
            pixel_height: size.pixel_height,
        })
    }

    fn take_stdout(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        take_boxed_read(&mut self.inner.stdout)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        take_boxed_read(&mut self.inner.stderr)
    }

    fn stdout_closer(&self) -> Option<Box<dyn StreamCloser>> {
        boxed_closer(&self.inner.stdout_canceller)
    }

    fn stderr_closer(&self) -> Option<Box<dyn StreamCloser>> {
        boxed_closer(&self.inner.stderr_canceller)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        if let Some(error) = self.inner.termination_error.as_ref() {
            return Err(std::io::Error::other(error.clone()));
        }
        if self.inner.timed_out {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "LXC: script timed out",
            ));
        }
        if let Some(status) = self.inner.child.try_wait()? {
            return Ok(Some(status.code().unwrap_or(-1)));
        }
        if self
            .inner
            .timeout
            .is_some_and(|timeout| self.inner.started.elapsed() >= timeout)
        {
            if let Err(error) = self.kill_for_timeout() {
                let error = format!(
                    "LXC: script timed out, and the container could not be stopped, so the \
                     workload may still be running: {error}"
                );
                self.inner.termination_error = Some(error.clone());
                return Err(std::io::Error::other(error));
            }
            self.inner.timed_out = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "LXC: script timed out",
            ));
        }
        Ok(None)
    }

    /// Always `0` — the workload runs in the container's PID namespace, and the
    /// host-side `lxc-attach` pid is not a handle that reaches it.
    fn id(&self) -> u32 {
        0
    }

    fn kill(&mut self) -> std::io::Result<()> {
        // Only a clean teardown releases the container, so a failed one leaves
        // this latch open and still reaches the stop below.
        if self.teardown_done {
            return Ok(());
        }
        self.inner.terminate()
    }

    fn kill_for_timeout(&mut self) -> std::io::Result<()> {
        const REAP_TIMEOUT: Duration = Duration::from_secs(5);

        self.kill()?;
        match wait_with_timeout(&mut self.inner.child, Some(REAP_TIMEOUT)) {
            Ok(_) => {
                self.inner.timed_out = true;
                Ok(())
            }
            Err(WaitError::Timeout) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "LXC: killed attach process did not become reapable within 5 seconds",
            )),
            Err(WaitError::Io(error)) => Err(error),
        }
    }

    fn wait(&mut self) -> std::io::Result<i32> {
        // Close our copy of any not-taken stdin so the child sees EOF.
        self.inner.stdin.take();
        if let Some(pty) = self.inner.pty.as_ref() {
            pty.close_writer();
        }

        // Drain (and discard) any not-taken stdout/stderr concurrently so the
        // child can't block on a full pipe (taken streams are the caller's
        // responsibility).
        let stdout_thread = spawn_discard(self.inner.stdout.take());
        let stderr_thread = spawn_discard(self.inner.stderr.take());
        let (pty_thread, pty_canceller, pty_setup_error) = match self.inner.pty.as_ref() {
            Some(pty) => match pty.take_unclaimed_reader() {
                Ok(Some((reader, canceller))) => {
                    (spawn_discard(Some(reader)), Some(canceller), None)
                }
                Ok(None) => (None, None, None),
                Err(error) => (None, None, Some(error)),
            },
            None => (None, None, None),
        };

        let remaining_timeout = self
            .inner
            .timeout
            .map(|timeout| timeout.saturating_sub(self.inner.started.elapsed()));
        let result = if let Some(error) = pty_setup_error {
            let _ = self.kill();
            let _ = wait_with_timeout(&mut self.inner.child, Some(Duration::from_secs(5)));
            Err(std::io::Error::other(format!(
                "LXC: failed to prepare PTY output draining: {error}"
            )))
        } else if let Some(error) = self.inner.termination_error.as_ref() {
            Err(std::io::Error::other(error.clone()))
        } else if self.inner.timed_out {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "LXC: script timed out",
            ))
        } else {
            match wait_with_timeout(&mut self.inner.child, remaining_timeout) {
                Ok(status) => Ok(status.code().unwrap_or(-1)),
                Err(WaitError::Timeout) => {
                    // Stopping the container releases the pipe write ends a
                    // backgrounded descendant would otherwise hold past the
                    // deadline, so the drains below can finish.
                    if let Err(error) = self.kill_for_timeout() {
                        let error = format!(
                            "LXC: script timed out, and the container could not be stopped, so \
                             the workload may still be running: {error}"
                        );
                        self.inner.termination_error = Some(error.clone());
                        Err(std::io::Error::other(error))
                    } else {
                        self.inner.timed_out = true;
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "LXC: script timed out",
                        ))
                    }
                }
                Err(WaitError::Io(error)) => {
                    // The workload may still be running, and teardown is about to
                    // release the container it is running in.
                    let _ = self.kill();
                    let _ = self.inner.child.wait();
                    Err(std::io::Error::other(format!("LXC: wait failed: {error}")))
                }
            }
        };

        cancel_and_join_discard(stdout_thread, &self.inner.stdout_canceller);
        cancel_and_join_discard(stderr_thread, &self.inner.stderr_canceller);
        if let Some(pty) = self.inner.pty.as_ref() {
            pty.finish_native_bridge();
        }
        cancel_and_join_discard(pty_thread, &pty_canceller);
        self.run_teardown();
        result
    }
}

#[cfg(target_os = "linux")]
impl Drop for LxcSandboxProcess {
    fn drop(&mut self) {
        // Kill and reap before teardown: a sandbox abandoned without a wait
        // would otherwise have its container destroyed while its workload was
        // still running in it, and the host-side `lxc-attach` would be left
        // unreaped.
        let _ = self.kill();
        let _ = self.inner.child.wait();
        self.run_teardown();
    }
}

fn uuid_simple() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:08x}", (t & 0xFFFF_FFFF) as u32)
}

/// Where egress rules attach, or `None` when a firewall is needed and the
/// container's network namespace cannot be found.
fn egress_hook_point(netns_pid: Option<u32>, installs_firewall: bool) -> Option<EgressHookPoint> {
    match netns_pid {
        Some(pid) => Some(EgressHookPoint::ContainerNetns(pid)),
        None if installs_firewall => None,
        None => Some(EgressHookPoint::Unhooked),
    }
}

/// The launch error, plus anything the cleanup behind it could not release.
///
/// No handle exists on these paths, so `warnings` is never called and a leaked
/// root-owned container has nowhere else to surface.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn launch_failure_message(reason: &str, cleanup_failures: &[String]) -> String {
    if cleanup_failures.is_empty() {
        return reason.to_string();
    }
    format!(
        "{} Cleanup after the failure did not finish: {}.",
        reason,
        cleanup_failures.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mxc_common::logger::Mode;
    use crate::mxc_common::models::ContainerPolicy;

    fn validating_runner() -> LxcScriptRunner {
        LxcScriptRunner::new(
            &LxcConfig::default(),
            "validate-test",
            &LifecycleConfig::default(),
        )
    }

    fn request_with_policy(policy: ContainerPolicy) -> ExecutionRequest {
        ExecutionRequest {
            policy,
            ..Default::default()
        }
    }

    #[test]
    fn filesystem_parent_components_are_rejected_by_both_validation_paths() {
        let runner = validating_runner();
        for field in ["readwritePaths", "readonlyPaths", "deniedPaths"] {
            for path in [
                "/work/secret/..",
                "/work/a/../b/../",
                "/work/./secret/../public",
            ] {
                let mut policy = ContainerPolicy::default();
                match field {
                    "readwritePaths" => policy.readwrite_paths.push(path.into()),
                    "readonlyPaths" => policy.readonly_paths.push(path.into()),
                    _ => policy.denied_paths.push(path.into()),
                }
                let request = request_with_policy(policy);
                for result in [
                    ScriptRunner::validate_runner(&runner, &request),
                    SandboxBackend::validate(&runner, &request),
                ] {
                    let error = result.expect_err("parent components must be rejected");
                    assert!(error.error_message.contains(field), "{error:?}");
                    assert!(error.error_message.contains("'..'"), "{error:?}");
                    assert_eq!(
                        error.failure_phase,
                        crate::mxc_common::models::FailurePhase::Rejected
                    );
                }
            }
        }
    }

    fn egress_policy_for_tests() -> ContainerPolicy {
        ContainerPolicy {
            network_egress: Some(NetworkEgressPolicy {
                allow: vec![crate::mxc_common::models::NetworkRule {
                    to: vec![crate::mxc_common::models::NetworkPeer {
                        cidr: "192.0.2.10/32".parse().expect("test CIDR"),
                        except: Vec::new(),
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn a_failed_egress_apply_tears_down_its_debris_even_under_preserve_policy() {
        let fake = crate::lxc_common::network_iptables::test_firewall::install();

        // Succeed through both chain creations, then refuse the first rule and
        // every command the rollback uses to undo it, so the chains survive the
        // failed apply and teardown has something left to remove.
        fake.script_results(vec![
            Ok(()),
            Ok(()),
            Ok(()),
            Err("append refused".to_string()),
            Err("flush refused".to_string()),
            Err("delete refused".to_string()),
            Err("flush refused".to_string()),
            Err("delete refused".to_string()),
        ]);

        let runner = LxcScriptRunner::new(
            &LxcConfig::default(),
            "preserve-rollback-test",
            &LifecycleConfig {
                preserve_policy: true,
                ..LifecycleConfig::default()
            },
        );
        let policy = egress_policy_for_tests();
        let mut logger = Logger::new(Mode::Buffer);

        let outcome = runner.set_up_network_rules(
            "preserve-rollback-test",
            EgressHookPoint::Unhooked,
            None,
            &policy,
            &mut logger,
        );
        let failure = outcome.err();

        assert!(
            failure.is_some(),
            "a firewall apply whose rule append fails must report failure; output={failure:?}"
        );

        let issued = fake.issued();
        let chain_deletes = issued
            .iter()
            .filter(|cmd| cmd.iter().any(|arg| arg == "-X"))
            .count();
        assert!(
            chain_deletes > 2,
            "input=preservePolicy=true, rule append and rollback both refused; \
             expected the surviving chains to be deleted again after the rollback's \
             own two attempts failed, because preservePolicy preserves a policy and \
             not the debris of one that never applied; \
             chain deletes={chain_deletes}; output={issued:?}"
        );
    }

    /// No other validation layer refuses an unnamed image, so `prepare` must.
    #[test]
    fn prepare_refuses_an_unnamed_image_before_touching_lxc() {
        let runner = LxcScriptRunner::new(
            &LxcConfig::default(),
            "prepare-image-test",
            &LifecycleConfig::default(),
        );
        let mut logger = Logger::new(Mode::Buffer);

        let refusal = runner
            .prepare(&ExecutionRequest::default(), &mut logger)
            .err()
            .expect("an empty distribution and release cannot name an image to create");

        assert!(
            refusal.error_message.contains("distribution and release"),
            "the refusal must name the missing fields; got: {:?}",
            refusal.error_message
        );
        assert!(
            !logger.get_buffer().contains("Creating LXC container"),
            "the refusal must land before any container work"
        );
    }

    #[test]
    fn prepare_refuses_a_retired_proxy_url_carrying_credentials() {
        let runner = LxcScriptRunner::new(
            &LxcConfig {
                distribution: "alpine".to_string(),
                release: "3.23".to_string(),
            },
            "prepare-proxy-test",
            &LifecycleConfig::default(),
        );
        let request = request_with_policy(ContainerPolicy {
            network_proxy: ProxyConfig {
                address: Some(ProxyAddress::from_url(
                    "http://user:hunter2@proxy.example.com:3128",
                    "proxy.example.com".to_string(),
                    3128,
                )),
            },
            ..Default::default()
        });
        let mut logger = Logger::new(Mode::Buffer);

        let refusal = runner
            .prepare(&request, &mut logger)
            .err()
            .expect("retired proxy URLs must not reach lxc-attach");

        assert!(
            refusal.error_message.contains("network.proxy"),
            "the refusal must name the retired field; got: {:?}",
            refusal.error_message
        );
        assert!(
            !refusal.error_message.contains("hunter2"),
            "the refusal must not repeat the secret it is refusing; got: {:?}",
            refusal.error_message
        );
    }

    #[test]
    fn tear_down_removes_the_rules_before_it_releases_the_container() {
        let _fake = crate::lxc_common::network_iptables::test_firewall::install();
        let mut prepared = prepared_with_applied_rules("tear-down-order");
        let mut logger = Logger::new(Mode::Buffer);

        prepared.tear_down(true, true, &mut logger);

        let log = logger.get_buffer();
        let removed = log
            .find("Removing iptables")
            .unwrap_or_else(|| panic!("the applied chain must be removed; log: {log:?}"));
        let released = log
            .find("Destroying container")
            .unwrap_or_else(|| panic!("destroyOnExit must release the container; log: {log:?}"));
        assert!(
            removed < released,
            "rules must come out of the namespace before the container that owns \
             it is released; log: {log:?}"
        );
    }

    /// A step that succeeded must not run twice, and one that failed must be
    /// retried — that retry is what lets a later teardown finish a release this
    /// one could not.
    #[test]
    fn tear_down_repeats_only_the_steps_that_failed() {
        let _fake = crate::lxc_common::network_iptables::test_firewall::install();
        let mut prepared = prepared_with_applied_rules("tear-down-idempotent");

        let mut first = Logger::new(Mode::Buffer);
        prepared.tear_down(true, true, &mut first);
        let mut second = Logger::new(Mode::Buffer);
        prepared.tear_down(true, true, &mut second);

        assert!(
            first.get_buffer().contains("Removing iptables"),
            "the first pass must remove the applied chain; log: {:?}",
            first.get_buffer()
        );
        assert!(
            !second.get_buffer().contains("Removing iptables"),
            "the chain came out on the first pass, so the second must leave it \
             alone; log: {:?}",
            second.get_buffer()
        );

        // The fixture names a container that was never created, so destroying
        // it fails on both attempts.
        assert!(
            second.get_buffer().contains("Destroying container"),
            "a destroy that failed must be retried; log: {:?}",
            second.get_buffer()
        );
    }

    #[test]
    fn a_container_that_would_not_stop_keeps_its_firewall_rules() {
        let fake = crate::lxc_common::network_iptables::test_firewall::install();
        let mut prepared = prepared_with_applied_rules("stop-refused");
        apply_hooked_egress_rules(&mut prepared, 4242);

        // The fixture names a container that was never created, so `lxc-stop`
        // has nothing to stop and reports the failure this test needs.
        prepared
            .force_stop()
            .expect_err("a container that does not exist cannot be stopped");

        let issued_before = fake.issued().len();
        let mut logger = Logger::new(Mode::Buffer);
        let failures = prepared.remove_in_container_state(true, &mut logger);

        assert_eq!(
            fake.issued().len(),
            issued_before,
            "the workload may still be running behind these rules, so removing them would \
             leave it egressing unfiltered; issued {:?}",
            fake.issued()
        );
        assert!(
            prepared.fw_manager.rules_applied(),
            "the rules must stay owned so a later teardown can still remove them"
        );
        assert!(
            failures.iter().any(|f| f.contains("could not be stopped")),
            "a caller sampling warnings must learn the rules were left behind; got {failures:?}"
        );
    }

    /// Install a hooked egress chain on a prepared sandbox, so the
    /// netns-scoped state has something to forget. Ingress is left alone: its
    /// manager drives `nsenter` through a runner the iptables fake does not
    /// intercept, so its own module owns that coverage.
    fn apply_hooked_egress_rules(prepared: &mut PreparedSandbox, netns_pid: u32) {
        let policy = egress_policy_for_tests();
        let mut logger = Logger::new(Mode::Buffer);

        prepared.fw_manager = NetworkIptablesManager::new(
            prepared.container.name(),
            EgressHookPoint::ContainerNetns(netns_pid),
        );
        prepared
            .fw_manager
            .apply_firewall_rules(&policy, &mut logger)
            .expect("the fake firewall accepts every command");
    }

    #[test]
    fn a_destroyed_container_takes_its_chains_out_of_later_removals() {
        let _fake = crate::lxc_common::network_iptables::test_firewall::install();
        let mut prepared = prepared_with_applied_rules("namespace-gone");
        apply_hooked_egress_rules(&mut prepared, 4242);

        assert!(
            prepared.fw_manager.rules_applied(),
            "precondition: the chain is installed in the container netns"
        );

        prepared.note_namespace_gone();

        assert!(
            !prepared.fw_manager.rules_applied(),
            "the netns took the chain with it, so its dead init PID must never be nsentered"
        );
    }

    #[test]
    fn abandoning_a_stopped_sandbox_forgets_the_chains_its_namespace_took() {
        let _fake = crate::lxc_common::network_iptables::test_firewall::install();

        // `preserve_policy` keeps the explicit removal from running, so the
        // only thing that can clear the chain here is the release itself.
        let runner = LxcScriptRunner::new(
            &LxcConfig::default(),
            "abandon-stopped",
            &LifecycleConfig {
                destroy_on_exit: false,
                preserve_policy: true,
            },
        );
        let mut prepared = prepared_with_applied_rules("abandon-stopped");
        apply_hooked_egress_rules(&mut prepared, 4242);

        // The state the wrap-pipe failure path reaches: the container was
        // stopped before the sandbox was abandoned, so `lxc-stop` must not be
        // issued against it a second time.
        prepared.force_stopped = true;

        let mut logger = Logger::new(Mode::Buffer);
        let failures = runner.abandon_prepared(&mut prepared, &mut logger);

        assert!(
            !prepared.fw_manager.rules_applied(),
            "releasing a stopped container must give up its netns chains, or a later drop \
             nsenters an init PID that is dead"
        );
        assert!(
            failures.is_empty(),
            "a container that was already stopped is released cleanly; got {failures:?}"
        );
    }

    #[test]
    fn a_failed_release_reaches_the_caller_rather_than_only_the_log() {
        let _fake = crate::lxc_common::network_iptables::test_firewall::install();
        let runner = LxcScriptRunner::new(
            &LxcConfig::default(),
            "abandon-failed",
            &LifecycleConfig::default(),
        );
        let mut prepared = prepared_with_applied_rules("abandon-failed");

        let mut logger = Logger::new(Mode::Buffer);
        let failures = runner.abandon_prepared(&mut prepared, &mut logger);

        assert!(
            failures.iter().any(|f| f.contains("destroy container")),
            "no handle exists on a failed launch, so a container that could not be destroyed \
             has to travel back with the error; got {failures:?}"
        );
        assert!(
            launch_failure_message("Execution failed: no", &failures).contains("destroy container"),
            "the launch error must carry the cleanup failure"
        );
    }

    #[test]
    fn a_container_that_would_not_be_destroyed_keeps_its_rules_through_the_drop() {
        let fake = crate::lxc_common::network_iptables::test_firewall::install();
        let mut prepared = prepared_with_applied_rules("destroy-refused-drop");
        apply_hooked_egress_rules(&mut prepared, 4242);

        // The fixture names a container that was never created, so the destroy
        // fails and leaves one that may still be running the workload.
        let mut logger = Logger::new(Mode::Buffer);
        let failures = prepared.tear_down(true, true, &mut logger);

        assert!(
            failures.iter().any(|f| f.contains("destroy container")),
            "a leaked root-owned container has to reach the caller; got {failures:?}"
        );

        let issued_before = fake.issued().len();
        drop(prepared);

        assert_eq!(
            fake.issued().len(),
            issued_before,
            "the container survived the destroy, so dropping the sandbox must not strip the \
             chains still filtering it; issued {:?}",
            fake.issued()
        );
    }

    #[test]
    fn a_container_that_would_not_stop_is_reported_even_with_nothing_hooked() {
        let fake = crate::lxc_common::network_iptables::test_firewall::install();
        let mut prepared = prepared_with_applied_rules("stop-refused-unhooked");

        assert!(
            !prepared.fw_manager.is_hooked(),
            "precondition: the fixture's chain is on the host, not in a netns"
        );

        prepared
            .force_stop()
            .expect_err("a container that does not exist cannot be stopped");

        let issued_before = fake.issued().len();
        let mut logger = Logger::new(Mode::Buffer);
        let failures = prepared.remove_in_container_state(true, &mut logger);

        assert!(
            failures.iter().any(|f| f.contains("could not be stopped")),
            "a container left running has to reach the caller whether or not anything was \
             hooked, and it is what keeps teardown retryable; got {failures:?}"
        );
        assert!(
            fake.issued().len() > issued_before,
            "an unhooked chain filters nothing, so it still comes out; issued {:?}",
            fake.issued()
        );
    }

    #[test]
    fn host_chains_survive_a_container_that_is_gone() {
        let fake = crate::lxc_common::network_iptables::test_firewall::install();
        let mut prepared = prepared_with_applied_rules("unhooked-survives");

        assert!(
            !prepared.fw_manager.is_hooked() && prepared.fw_manager.rules_applied(),
            "precondition: the fixture's chain is on the host, not in a netns"
        );

        prepared.note_namespace_gone();

        assert!(
            prepared.fw_manager.rules_applied(),
            "an unhooked chain lives on the host and outlives the container, so forgetting it \
             would leak host firewall state"
        );

        let issued_before = fake.issued().len();
        let mut logger = Logger::new(Mode::Buffer);
        prepared.remove_in_container_state(true, &mut logger);

        assert!(
            fake.issued().len() > issued_before,
            "a host chain must still be removed after the container is gone; issued {:?}",
            fake.issued()
        );
    }

    #[test]
    fn a_container_that_would_not_stop_keeps_its_rules_through_the_drop() {
        let fake = crate::lxc_common::network_iptables::test_firewall::install();
        let mut prepared = prepared_with_applied_rules("stop-refused-drop");
        apply_hooked_egress_rules(&mut prepared, 4242);

        prepared
            .force_stop()
            .expect_err("a container that does not exist cannot be stopped");

        let mut logger = Logger::new(Mode::Buffer);
        prepared.remove_in_container_state(true, &mut logger);

        let issued_before = fake.issued().len();
        drop(prepared);

        assert_eq!(
            fake.issued().len(),
            issued_before,
            "the workload may still be running behind these chains, so dropping the sandbox \
             must not remove them either; issued {:?}",
            fake.issued()
        );
    }

    /// A sandbox whose egress chain is installed, for the teardown tests. The
    /// container name is unique per process so the release cannot reach a real
    /// container on a host that has LXC installed.
    fn prepared_with_applied_rules(tag: &str) -> PreparedSandbox {
        let name = format!("mxc-{}-{}-{}", tag, std::process::id(), uuid_simple());
        let runner =
            LxcScriptRunner::new(&LxcConfig::default(), &name, &LifecycleConfig::default());
        let policy = egress_policy_for_tests();
        let mut logger = Logger::new(Mode::Buffer);

        let (fw_manager, ingress_manager) = runner
            .set_up_network_rules(&name, EgressHookPoint::Unhooked, None, &policy, &mut logger)
            .expect("the fake firewall accepts every command");
        assert!(
            fw_manager.rules_applied(),
            "the fixture must have rules for teardown to remove"
        );

        PreparedSandbox {
            fw_manager,
            ingress_manager,
            container: LxcContainer::new(&name, Some("/var/lib/lxc")),
            container_created: false,
            relay: None,
            released: false,
            force_stopped: false,
            stop_failed: false,
            script_code: "true".to_string(),
            start_directory: String::new(),
            exec_env: Vec::new(),
            timeout: None,
            _name_claim: ContainerNameClaim::acquire(&name)
                .expect("the fixture builds a name no other sandbox can be holding"),
        }
    }

    #[test]
    fn proxy_is_refused_before_container_creation() {
        let mut policy = egress_policy_for_tests();
        policy.network_proxy.address = Some(crate::mxc_common::models::ProxyAddress::new(
            "127.0.0.1".into(),
            8080,
        ));
        let runner = runner_for_guard_tests("network.proxy");
        let mut logger = Logger::new(Mode::Buffer);
        let response = runner.run_internal(&request_with_policy(policy), &mut logger);
        assert!(response.error_message.contains("network.proxy"));
        assert!(!logger.get_buffer().contains("Creating LXC container"));
    }

    #[test]
    fn a_request_with_no_network_section_is_accepted() {
        assert!(validating_runner()
            .validate_runner(&request_with_policy(ContainerPolicy::default()))
            .is_ok());
    }

    #[test]
    fn a_directional_network_section_is_accepted() {
        let policy = ContainerPolicy {
            network_egress: Some(NetworkEgressPolicy::default()),
            ..Default::default()
        };

        assert!(validating_runner()
            .validate_runner(&request_with_policy(policy))
            .is_ok());
    }

    #[test]
    fn a_missing_init_pid_stops_a_run_that_needs_a_firewall() {
        assert!(egress_hook_point(None, true).is_none());
    }

    #[test]
    fn a_missing_init_pid_does_not_stop_a_run_with_no_firewall() {
        assert!(matches!(
            egress_hook_point(None, false),
            Some(EgressHookPoint::Unhooked)
        ));
    }

    /// `process.env` resolution, which schema 0.9 gave a default block.
    mod env {
        use super::*;
        fn request() -> ExecutionRequest {
            ExecutionRequest::default()
        }

        fn value<'a>(entries: &'a [String], key: &str) -> Option<&'a str> {
            entries
                .iter()
                .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        }

        /// A direct typed SDK request that named no contract takes the current
        /// behavior.
        #[test]
        fn a_direct_sdk_request_gets_the_default_block() {
            let r = ExecutionRequest::default();
            assert_eq!(value(&resolved_env(&r), "PATH"), Some(DEFAULT_PATH));
        }

        #[test]
        fn an_omitted_env_gets_the_default_block() {
            let mut r = request();
            r.env = None;
            r.working_directory = "/workspace".into();
            let entries = resolved_env(&r);
            assert_eq!(value(&entries, "PATH"), Some(DEFAULT_PATH));
            assert_eq!(value(&entries, "HOME"), Some("/workspace"));
            assert_eq!(value(&entries, "TERM"), Some(DEFAULT_TERM));
        }

        #[test]
        fn the_default_path_covers_sbin() {
            for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
                assert!(
                    DEFAULT_PATH.split(':').any(|entry| entry == dir),
                    "{dir} must be on the default PATH"
                );
            }
        }

        #[test]
        fn an_explicitly_empty_env_stays_empty() {
            let mut r = request();
            r.env = Some(vec![]);
            assert!(resolved_env(&r).is_empty());
        }

        #[test]
        fn a_supplied_env_is_used_verbatim() {
            let mut r = request();
            r.env = Some(vec!["FOO=bar".into()]);
            assert_eq!(resolved_env(&r), vec!["FOO=bar".to_string()]);
        }

        #[test]
        fn inherit_default_env_layers_over_the_default_block() {
            let mut r = request();
            r.env = Some(vec!["FOO=bar".into(), "PATH=/only/mine".into()]);
            r.inherit_default_env = true;
            let entries = resolved_env(&r);

            assert_eq!(value(&entries, "FOO"), Some("bar"));
            assert_eq!(value(&entries, "TERM"), Some(DEFAULT_TERM));
            // Replaced, not appended: `lxc-attach` takes the last -v for a
            // name, so a duplicate would silently depend on ordering.
            assert_eq!(value(&entries, "PATH"), Some("/only/mine"));
            assert_eq!(
                entries.iter().filter(|kv| kv.starts_with("PATH=")).count(),
                1
            );
        }

        #[test]
        fn home_follows_the_directory_the_child_starts_in() {
            let mut r = request();
            r.env = None;
            r.working_directory = "/workspace".into();
            assert_eq!(value(&resolved_env(&r), "HOME"), Some("/workspace"));
        }

        #[test]
        fn a_relative_start_directory_is_anchored_to_the_container_root() {
            for (cwd, expected) in [
                ("work", "/work"),
                ("./work", "/work"),
                ("a/../b", "/b"),
                ("/x/../y/./z", "/y/z"),
            ] {
                let mut r = request();
                r.env = None;
                r.working_directory = cwd.into();
                assert_eq!(value(&resolved_env(&r), "HOME"), Some(expected));
                assert_eq!(start_directory(&r).as_deref(), Some(expected));
            }
        }

        /// A policy grant is not a working directory: with `process.cwd`
        /// omitted the child starts at the container root, so a granted host
        /// directory -- which may not even be mounted -- must not become its
        /// `HOME`.
        #[test]
        fn a_policy_grant_alone_does_not_become_home() {
            let mut r = request();
            r.env = None;
            r.working_directory = String::new();
            // A real directory, so the shared resolver's `is_dir` probe would
            // accept it if `HOME` consulted the policy.
            r.policy.readwrite_paths = vec![std::env::temp_dir().display().to_string()];

            assert_eq!(value(&resolved_env(&r), "HOME"), None);
            assert_eq!(start_directory(&r), None);
        }

        /// `HOME` and the directory handed to `attach_run` come from one
        /// resolution, so they cannot name different directories.
        #[test]
        fn home_and_the_attach_directory_agree() {
            for cwd in ["", "/workspace", "work", "./work", "a/../b", "/x/../y/./z"] {
                let mut r = request();
                r.env = None;
                r.working_directory = cwd.into();
                assert_eq!(
                    value(&resolved_env(&r), "HOME"),
                    start_directory(&r).as_deref(),
                    "HOME must name the directory the child starts in (cwd {cwd:?})"
                );
            }
        }

        #[test]
        fn a_caller_entry_without_a_value_is_dropped_by_the_merge() {
            let mut r = request();
            r.env = Some(vec!["FEATURE_FLAG".into(), "FOO=bar".into()]);

            // Verbatim: carried through, dropped when `lxc-attach` args build.
            assert!(resolved_env(&r).contains(&"FEATURE_FLAG".to_string()));

            r.inherit_default_env = true;
            let inherited = resolved_env(&r);
            assert!(!inherited.iter().any(|kv| kv.starts_with("FEATURE_FLAG")));
            assert_eq!(value(&inherited, "FOO"), Some("bar"));
        }
    }

    #[test]
    fn uuid_simple_is_8_chars() {
        let id = uuid_simple();
        assert_eq!(id.len(), 8);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn resolve_container_name_uses_config() {
        let config = LxcConfig::default();
        let lifecycle = LifecycleConfig::default();
        let runner = LxcScriptRunner::new(&config, "my-test", &lifecycle);
        assert_eq!(runner.resolve_container_name(), "my-test");
    }

    #[test]
    fn resolve_container_name_generates_when_empty() {
        let config = LxcConfig::default();
        let lifecycle = LifecycleConfig::default();
        let runner = LxcScriptRunner::new(&config, "", &lifecycle);
        let name = runner.resolve_container_name();
        assert!(name.starts_with("mxc-"));
    }

    fn runner_named(container_id: &str) -> LxcScriptRunner {
        LxcScriptRunner::new(
            &LxcConfig::default(),
            container_id,
            &LifecycleConfig::default(),
        )
    }

    #[test]
    fn a_container_a_live_sandbox_is_using_is_refused_to_the_next_one() {
        let runner = runner_named("mxc-identity-collision-test");

        let held = runner
            .claim_container_name()
            .expect("the first sandbox takes a container no other one is using");
        let refusal = runner
            .claim_container_name()
            .expect_err("a second sandbox on the same container must be refused");

        assert!(
            refusal
                .error_message
                .contains("mxc-identity-collision-test"),
            "the refusal must name the container the caller asked for, got: {}",
            refusal.error_message
        );
        assert!(
            refusal.error_message.contains("containerId"),
            "the refusal must name the field the caller can change, got: {}",
            refusal.error_message
        );

        drop(held);
        runner
            .claim_container_name()
            .expect("the container is free again once the first sandbox is gone");
    }

    #[test]
    fn prepare_refuses_a_container_another_live_sandbox_is_using() {
        let config = LxcConfig {
            distribution: "alpine".to_string(),
            release: "3.23".to_string(),
        };
        let lifecycle = LifecycleConfig::default();
        let first = LxcScriptRunner::new(&config, "mxc-prepare-collision-test", &lifecycle);
        let second = LxcScriptRunner::new(&config, "mxc-prepare-collision-test", &lifecycle);

        let _held = first
            .claim_container_name()
            .expect("the first sandbox takes a container no other one is using");

        let mut logger = Logger::new(Mode::Buffer);
        let refusal = second
            .prepare(&streamable_request(), &mut logger)
            .err()
            .expect("a second sandbox on a live container must be refused");

        assert!(
            refusal.error_message.contains("mxc-prepare-collision-test"),
            "the refusal must name the container the caller asked for, got: {}",
            refusal.error_message
        );

        let log = logger.get_buffer();
        assert!(
            !log.contains("Container name:"),
            "the refusal must land before any container work, or this run stops the \
             live sandbox's container to apply its own network policy"
        );
        assert!(
            !log.contains("Creating LXC container"),
            "the refusal must land before container creation"
        );
    }

    #[test]
    fn concurrent_sandboxes_that_name_no_container_get_different_ones() {
        let runner = runner_named("");

        let first = runner.claim_container_name().expect("a generated name");
        let second = runner.claim_container_name().expect("a generated name");

        assert_ne!(
            first.name(),
            second.name(),
            "two live sandboxes cannot share a container, so the generator must not \
             hand the same name to both"
        );
    }

    #[test]
    fn a_sandbox_that_never_launched_leaves_its_container_free() {
        let runner = LxcScriptRunner::new(
            &LxcConfig {
                distribution: "alpine".to_string(),
                release: "3.23".to_string(),
            },
            "mxc-identity-release-test",
            &LifecycleConfig::default(),
        );
        let request = request_with_proxy_url("******proxy.example.com:8080");
        let mut logger = Logger::new(Mode::Buffer);

        runner
            .prepare(&request, &mut logger)
            .err()
            .expect("a proxy URL carrying a password must not become an lxc-attach argument");

        runner
            .claim_container_name()
            .expect("a refused prepare must not go on holding the container");
    }

    /// The streaming handle owns the prepared sandbox, so this is also what
    /// frees the container for a caller who drops a sandbox without waiting.
    #[test]
    fn a_prepared_sandbox_gives_its_container_back_when_it_drops() {
        let _fake = crate::lxc_common::network_iptables::test_firewall::install();
        let prepared = prepared_with_applied_rules("identity-drop");
        let runner = runner_named(prepared._name_claim.name());

        runner
            .claim_container_name()
            .expect_err("the prepared sandbox is still holding its container");

        drop(prepared);
        runner
            .claim_container_name()
            .expect("a finished sandbox must give its container back");
    }

    #[test]
    fn a_failed_hosts_command_reports_a_reason_it_can_actually_supply() {
        let reason = LxcScriptRunner::hosts_command_failure(1, "");
        assert!(
            reason.contains('1'),
            "the reason must name the exit code: {reason}"
        );
        assert!(!reason.trim_end().ends_with(':'));
        assert_eq!(reason.trim_end(), reason);
    }

    /// A symlinked `/etc/hosts` and an unreadable one differ only in what the
    /// helper says on stderr.
    #[test]
    fn a_failed_hosts_command_carries_the_helpers_own_diagnosis() {
        let reason = LxcScriptRunner::hosts_command_failure(
            4,
            "mxc: refusing to rewrite /etc/hosts: it is a symbolic link\n",
        );

        assert!(
            reason.contains("it is a symbolic link"),
            "the reason must carry what the helper reported; got: {reason:?}"
        );
        assert!(
            reason.contains('4'),
            "the reason must still name the exit code; got: {reason:?}"
        );
        assert_eq!(
            reason.trim_end(),
            reason,
            "the helper's trailing newline must not survive into the reason; got: {reason:?}"
        );
    }

    #[test]
    fn new_containers_do_not_attach_to_check_for_stale_hosts_pins() {
        LxcScriptRunner::clear_stale_hosts_pin(true, |_| {
            panic!("a newly created container has no previous MXC pin")
        })
        .expect("new containers need no migration");
    }

    #[test]
    fn reused_containers_attach_to_check_for_stale_hosts_pins() {
        let mut attached = false;
        LxcScriptRunner::clear_stale_hosts_pin(false, |command| {
            attached = true;
            assert!(command.contains(HOSTS_PIN_MARKER));
            Ok((0, String::new(), String::new()))
        })
        .expect("a successful attach check should clear the pin");
        assert!(attached);
    }

    #[test]
    fn reused_containers_refuse_failed_unpins() {
        let mut calls = 0;
        for result in [
            Ok((4, String::new(), "symbolic link".to_string())),
            Err("attach failed".to_string()),
        ] {
            let outcome = LxcScriptRunner::clear_stale_hosts_pin(false, |command| {
                calls += 1;
                assert!(command.contains(HOSTS_PIN_MARKER));
                result
            });
            match calls {
                1 => assert!(outcome.unwrap_err().contains("symbolic link")),
                2 => assert_eq!(outcome, Err("attach failed".to_string())),
                _ => unreachable!(),
            }
        }
        assert_eq!(calls, 2, "failed unpins must reach the container");
    }

    #[test]
    fn the_hosts_unpin_command_removes_the_marker_without_writing_a_new_one() {
        let command = LxcScriptRunner::build_hosts_unpin_command();

        assert!(
            command.contains(&format!("grep -q '{}'", HOSTS_PIN_MARKER))
                && command.contains(&format!("grep -v '{}'", HOSTS_PIN_MARKER)),
            "the command must filter out every marked line; got: {command}"
        );

        assert_eq!(
            command.matches(HOSTS_PIN_MARKER).count(),
            2,
            "the marker should appear only in the probe and filter; got: {command}"
        );
    }

    #[test]
    fn the_hosts_unpin_command_rewrites_the_file_in_place_rather_than_replacing_it() {
        let command = LxcScriptRunner::build_hosts_unpin_command();

        assert!(
            command.contains("> /etc/hosts"),
            "the command must rewrite the existing file; got: {command}"
        );
        assert!(
            !command.contains("mv "),
            "the command must not replace the inode; got: {command}"
        );
    }

    #[test]
    fn the_hosts_commands_stage_nothing_in_a_container_writable_directory() {
        let command = LxcScriptRunner::build_hosts_unpin_command();
        for scratch in ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/"] {
            assert!(
                !command.contains(scratch),
                "the command must not stage under {scratch:?}, got: {command}"
            );
        }
        assert_eq!(command.matches("> /etc/hosts").count(), 1);
    }

    #[test]
    fn the_hosts_commands_build_their_content_before_truncating_the_target() {
        let command = LxcScriptRunner::build_hosts_unpin_command();
        let capture = command
            .find("kept=$(")
            .unwrap_or_else(|| panic!("the command must stage into a variable; got: {command}"));
        let redirect = command
            .find("> /etc/hosts")
            .unwrap_or_else(|| panic!("the command must target /etc/hosts; got: {command}"));
        assert!(capture < redirect);
        assert!(!command[redirect..].contains("grep"));
    }

    use crate::mxc_common::models::{
        NetworkEgressPolicy, NetworkIngressPolicy, NetworkRule, ProxyAddress, ProxyConfig,
    };

    fn request_with_proxy_url(url: &str) -> ExecutionRequest {
        let mut request = ExecutionRequest::default();
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::from_url(
                url,
                "proxy.example.com".to_string(),
                8080,
            )),
        };
        request
    }

    /// A runner named for the test that uses it, because a container name two
    /// live sandboxes share is refused.
    fn runner_for_guard_tests(tag: &str) -> LxcScriptRunner {
        let config = LxcConfig {
            distribution: "alpine".to_string(),
            release: "3.23".to_string(),
        };
        LxcScriptRunner::new(
            &config,
            &format!("mxc-guard-test-{tag}"),
            &LifecycleConfig::default(),
        )
    }

    fn runner_for_network_readiness_tests(destroy_on_exit: bool) -> LxcScriptRunner {
        let config = LxcConfig {
            distribution: "alpine".to_string(),
            release: "3.23".to_string(),
        };
        let lifecycle = LifecycleConfig {
            destroy_on_exit,
            ..LifecycleConfig::default()
        };
        LxcScriptRunner::new(&config, "mxc-network-test", &lifecycle)
    }

    struct ReadinessFailure {
        response: ScriptResponse,
        destroyed: bool,
        stopped: bool,
    }

    fn fail_network_readiness(
        runner: &LxcScriptRunner,
        container_created: bool,
    ) -> ReadinessFailure {
        let mut logger = Logger::new(Mode::Buffer);
        let mut destroyed = false;
        let mut stopped = false;
        let response = runner
            .enforce_network_readiness(
                "mxc-network-test",
                container_created,
                Duration::from_secs(1),
                &mut logger,
                |_name, _timeout, _logger| false,
                |release| {
                    match release {
                        ContainerRelease::Destroy => destroyed = true,
                        ContainerRelease::Stop => stopped = true,
                    }
                    Ok(())
                },
            )
            .expect("a failing readiness probe should return an error response");
        ReadinessFailure {
            response,
            destroyed,
            stopped,
        }
    }

    fn egress_only_directional_request() -> ExecutionRequest {
        let mut request = ExecutionRequest::default();
        request.policy.network_mode_specified = true;
        request.policy.network_egress = Some(NetworkEgressPolicy::default());
        request.policy.network_ingress = Some(NetworkIngressPolicy::default());
        request
    }

    #[test]
    fn an_egress_only_directional_config_passes_validation() {
        let runner = runner_for_guard_tests("directional-egress");

        assert!(
            runner
                .validate_runner(&egress_only_directional_request())
                .is_ok(),
            "a directional config stating only network.egress must reach the backend; rejecting it \
             here would make every directional egress policy unusable on LXC"
        );
    }

    #[test]
    fn claiming_only_the_egress_bits_would_reject_an_egress_only_config() {
        let egress_bits_only =
            NetworkPolicySupport::EGRESS_DEFAULT | NetworkPolicySupport::EGRESS_RULES;

        assert!(
            validate_network_policy_support(&egress_only_directional_request(), egress_bits_only)
                .is_err(),
            "expected the two-bit claim to reject an egress-only config; if this now passes, \
             the directional posture is no longer all-or-nothing and lxc_network_policy_support \
             can drop the ingress bits"
        );
    }

    fn runtime_proxy_request(host: &str) -> ExecutionRequest {
        let mut request = egress_only_directional_request();
        request.policy.runtime_network_proxy_specified = true;
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::new(host.to_string(), 3128)),
        };
        request
    }

    #[test]
    fn a_loopback_runtime_proxy_passes_validation() {
        let runner = runner_for_guard_tests("runtime-proxy");

        let result = runner.validate_runner(&runtime_proxy_request("127.0.0.1"));

        assert!(
            result.is_ok(),
            "got: {:?}",
            result.err().map(|r| r.error_message)
        );
    }

    #[test]
    fn a_directly_built_wildcard_runtime_proxy_is_refused() {
        let runner = runner_for_guard_tests("runtime-proxy-wildcard");

        for host in ["0.0.0.0", "::", "[::]"] {
            let response = runner
                .validate_runner(&runtime_proxy_request(host))
                .expect_err("a wildcard host is not a loopback endpoint the relay can serve");

            assert!(
                response
                    .error_message
                    .contains("must be localhost, 127.0.0.1, or ::1"),
                "host {host}, got: {}",
                response.error_message
            );
        }
    }

    #[test]
    fn a_runtime_proxy_is_accepted_on_a_preserved_container() {
        let lifecycle = LifecycleConfig {
            preserve_policy: true,
            destroy_on_exit: false,
        };
        let runner = LxcScriptRunner::new(&LxcConfig::default(), "runtime-proxy-kept", &lifecycle);

        let result = runner.validate_runner(&runtime_proxy_request("127.0.0.1"));

        assert!(
            result.is_ok(),
            "got: {:?}",
            result.err().map(|r| r.error_message)
        );
    }

    #[test]
    fn a_runtime_proxy_is_refused_alongside_egress_rules() {
        let runner = runner_for_guard_tests("runtime-proxy-egress");
        let mut request = runtime_proxy_request("127.0.0.1");
        request.policy.network_egress = Some(NetworkEgressPolicy {
            default: NetworkAction::Allow,
            ..NetworkEgressPolicy::default()
        });

        let response = runner.validate_runner(&request).expect_err(
            "with a runtime proxy, the relayed port is the container's only outbound path",
        );

        assert!(
            response.error_message.contains("network.egress"),
            "got: {}",
            response.error_message
        );
    }

    #[test]
    fn a_runtime_proxy_is_refused_alongside_an_egress_allow_rule() {
        let runner = runner_for_guard_tests("runtime-proxy-egress-allow-rule");
        let mut request = runtime_proxy_request("127.0.0.1");
        request.policy.network_egress = Some(NetworkEgressPolicy {
            default: NetworkAction::Deny,
            allow: vec![NetworkRule::default()],
            deny: Vec::new(),
        });

        let response = runner
            .validate_runner(&request)
            .expect_err("an allow rule would open a path besides the relayed proxy port");

        assert!(
            response.error_message.contains("network.egress"),
            "got: {}",
            response.error_message
        );
    }

    #[test]
    fn a_runtime_proxy_carrying_credentials_is_refused() {
        let runner = runner_for_guard_tests("runtime-proxy-credentials");
        let mut request = runtime_proxy_request("127.0.0.1");
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::from_url(
                "http://user:secret@127.0.0.1:3128",
                "127.0.0.1".to_string(),
                3128,
            )),
        };

        let response = runner
            .validate_runner(&request)
            .expect_err("credentials would be visible in /proc/<pid>/cmdline");

        assert!(
            response.error_message.contains("credentials")
                && !response.error_message.contains("secret"),
            "got: {}",
            response.error_message
        );
    }

    #[test]
    fn a_directly_built_request_with_proxy_credentials_is_refused() {
        let runner = runner_for_guard_tests("credentials-refused");
        let request = request_with_proxy_url("http://alice:hunter2@proxy.example.com:8080");
        let mut logger = Logger::new(crate::mxc_common::logger::Mode::Buffer);

        let response = runner.run_internal(&request, &mut logger);

        assert!(
            response.error_message.contains("network.proxy"),
            "the runner must refuse a retired proxy URL even when the parser \
             never saw the request, got: {}",
            response.error_message
        );
    }

    #[test]
    fn the_runner_refusal_does_not_echo_the_password() {
        let runner = runner_for_guard_tests("password-not-echoed");
        let request = request_with_proxy_url("http://alice:hunter2@proxy.example.com:8080");
        let mut logger = Logger::new(crate::mxc_common::logger::Mode::Buffer);

        let response = runner.run_internal(&request, &mut logger);

        assert!(
            !response.error_message.contains("hunter2"),
            "the password leaked into the refusal: {}",
            response.error_message
        );
        assert!(
            !response.error_message.contains("alice:hunter2"),
            "the userinfo leaked into the refusal: {}",
            response.error_message
        );
        assert!(
            !logger.get_buffer().contains("hunter2"),
            "the password leaked into the log buffer"
        );
    }

    #[test]
    fn a_credential_free_legacy_proxy_is_still_refused() {
        let runner = runner_for_guard_tests("credential-free");
        let request = request_with_proxy_url("http://proxy.example.com:8080");
        let mut logger = Logger::new(crate::mxc_common::logger::Mode::Buffer);

        let response = runner.run_internal(&request, &mut logger);

        assert!(
            response.error_message.contains("network.proxy"),
            "a proxy URL without userinfo is still retired, got: {}",
            response.error_message
        );
    }

    #[test]
    fn the_legacy_proxy_refusal_happens_before_any_container_work() {
        let runner = runner_for_guard_tests("refusal-ordering");
        let request = request_with_proxy_url("http://alice:hunter2@proxy.example.com:8080");
        let mut logger = Logger::new(crate::mxc_common::logger::Mode::Buffer);

        let _ = runner.run_internal(&request, &mut logger);

        let log = logger.get_buffer();
        assert!(
            !log.contains("Container name:"),
            "the guard must return before the runner starts container work, log was: {log}"
        );
        assert!(
            !log.contains("Creating LXC container"),
            "the guard must return before container creation, log was: {log}"
        );
    }

    // `lxc-info -iH` prints one address per line, in whatever order the
    // container acquired them.
    #[test]
    fn an_ipv6_address_alone_is_not_readiness() {
        assert_eq!(
            first_routable_ipv4("fc42:5009:ba4b:5ab0:247d:98ff:fecf:c8b7\n"),
            None,
            "a SLAAC address arrives seconds before the DHCP lease; accepting it \
             starts the workload with no route to an IPv4 destination"
        );
    }

    #[test]
    fn an_ipv4_address_is_readiness() {
        assert_eq!(
            first_routable_ipv4("10.0.3.201\n"),
            Some(Ipv4Addr::new(10, 0, 3, 201))
        );
    }

    #[test]
    fn a_dual_stack_container_is_ready_on_its_ipv4_address() {
        let both = "fc42:5009:ba4b:5ab0:247d:98ff:fecf:c8b7\n10.0.3.201\n";

        assert_eq!(
            first_routable_ipv4(both),
            Some(Ipv4Addr::new(10, 0, 3, 201)),
            "the IPv4 address must be found whatever order lxc-info lists it in"
        );
    }

    #[test]
    fn no_address_is_not_readiness() {
        for empty in ["", "\n", "   \n"] {
            assert_eq!(first_routable_ipv4(empty), None, "input was {empty:?}");
        }
    }

    #[test]
    fn an_unusable_ipv4_address_is_not_readiness() {
        // 169.254/16 is what the container assigns itself when DHCP never answers.
        for unusable in [
            "127.0.0.1\n",
            "0.0.0.0\n",
            "169.254.13.7\n",
            "224.0.0.5\n",
            "239.1.2.3\n",
            "255.255.255.255\n",
        ] {
            assert_eq!(
                first_routable_ipv4(unusable),
                None,
                "{unusable:?} reaches nothing off the container"
            );
        }
    }

    #[test]
    fn a_usable_address_is_still_found_beside_an_unusable_one() {
        assert_eq!(
            first_routable_ipv4("127.0.0.1\n10.0.3.201\n"),
            Some(Ipv4Addr::new(10, 0, 3, 201))
        );
        assert_eq!(
            first_routable_ipv4("224.0.0.5\n255.255.255.255\n10.0.3.201\n"),
            Some(Ipv4Addr::new(10, 0, 3, 201)),
            "an unusable address listed first must not end the wait"
        );
    }

    #[test]
    fn network_readiness_timeout_returns_the_fail_closed_error_response() {
        let runner = runner_for_network_readiness_tests(false);
        let response = fail_network_readiness(&runner, false).response;

        assert!(
            response
                .error_message
                .contains("Container did not receive an IPv4 address within 1s"),
            "the fail-closed readiness timeout message changed unexpectedly: {}",
            response.error_message
        );
        assert!(
            response.standard_err.is_empty(),
            "the message belongs in the error envelope, not repeated in stderr"
        );
    }

    #[test]
    fn network_readiness_timeout_preserves_a_reused_container_when_destroy_on_exit_is_false() {
        let runner = runner_for_network_readiness_tests(false);
        let destroyed = fail_network_readiness(&runner, false).destroyed;

        assert!(
            !destroyed,
            "a reused container should be preserved on readiness timeout when destroyOnExit=false"
        );
    }

    #[test]
    fn network_readiness_timeout_stops_a_reused_container_when_destroy_on_exit_is_false() {
        let runner = runner_for_network_readiness_tests(false);
        let stopped = fail_network_readiness(&runner, false).stopped;

        assert!(
            stopped,
            "a reused container this run started must be stopped on readiness timeout, \
             not left running without the rules the policy asked for"
        );
    }

    #[test]
    fn network_readiness_timeout_does_not_stop_a_container_it_destroys() {
        let runner = runner_for_network_readiness_tests(true);
        let ReadinessFailure {
            destroyed, stopped, ..
        } = fail_network_readiness(&runner, false);

        assert!(destroyed, "destroyOnExit=true must destroy the container");
        assert!(
            !stopped,
            "destroying the container already removes it; stopping it as well would act on a \
             container that no longer exists"
        );
    }

    #[test]
    fn a_failed_release_is_reported_rather_than_discarded() {
        let runner = runner_for_network_readiness_tests(false);
        let mut logger = Logger::new(Mode::Buffer);

        let _ = runner.enforce_network_readiness(
            "mxc-network-test",
            false,
            Duration::from_secs(1),
            &mut logger,
            |_name, _timeout, _logger| false,
            |_release| Err("lxc-stop exited 1".to_string()),
        );

        assert!(
            logger.get_buffer().contains("lxc-stop exited 1"),
            "a container still running because its stop failed is the fail-open this guard \
             exists to prevent, and it must be named in the log rather than discarded: {}",
            logger.get_buffer()
        );
    }

    #[test]
    fn network_readiness_timeout_destroys_newly_created_container_even_when_destroy_on_exit_is_false(
    ) {
        let runner = runner_for_network_readiness_tests(false);
        let destroyed = fail_network_readiness(&runner, true).destroyed;

        assert!(
            destroyed,
            "a newly created container must be destroyed on readiness timeout even when destroyOnExit=false"
        );
    }

    #[test]
    fn network_readiness_timeout_destroys_a_reused_container_when_destroy_on_exit_is_true() {
        let runner = runner_for_network_readiness_tests(true);
        let destroyed = fail_network_readiness(&runner, false).destroyed;

        assert!(
            destroyed,
            "a reused container must be destroyed on readiness timeout when destroyOnExit=true"
        );
    }

    /// A policy whose `except` entry is malformed, so lowering refuses it.
    fn request_with_unlowerable_egress() -> ExecutionRequest {
        use crate::mxc_common::models::{NetworkAction, NetworkCidr, NetworkPeer, NetworkRule};

        let mut request = ExecutionRequest::default();
        request.policy.network_egress = Some(NetworkEgressPolicy {
            default: NetworkAction::Deny,
            allow: vec![NetworkRule {
                to: vec![NetworkPeer {
                    cidr: NetworkCidr {
                        address: "10.0.0.0".parse().expect("literal"),
                        prefix_length: 8,
                    },
                    except: vec![NetworkCidr {
                        address: "10.10.0.0".parse().expect("literal"),
                        prefix_length: 40,
                    }],
                }],
                ports: Vec::new(),
            }],
            deny: Vec::new(),
        });
        request
    }

    #[test]
    fn an_egress_policy_that_cannot_be_lowered_is_refused_before_a_container_exists() {
        let mut logger = Logger::new(Mode::Buffer);

        let response = runner_for_guard_tests("unlowerable-egress")
            .run_internal(&request_with_unlowerable_egress(), &mut logger);

        assert_ne!(
            response.exit_code, 0,
            "input=allow.to=[{{cidr:10.0.0.0/8, except:[10.10.0.0/40]}}]; expected a refusal; output={response:?}"
        );
        assert!(
            response
                .error_message
                .contains("wider than its address family"),
            "expected the lowering's refusal rather than a container failure, got: {response:?}"
        );
        assert!(
            !logger.get_buffer().contains("Creating LXC container"),
            "the refusal must land before the container is created; log={}",
            logger.get_buffer()
        );
    }

    /// A request with a script, so nothing but the checks under test refuses it.
    fn streamable_request() -> ExecutionRequest {
        ExecutionRequest {
            script_code: "echo hello".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn inherited_stdio_is_refused_rather_than_given_a_pty() {
        let mut logger = Logger::new(Mode::Buffer);

        let refusal = validating_runner()
            .spawn(&streamable_request(), &mut logger, StdioMode::Inherit)
            .err()
            .expect("the library path has no pty to hand a workload");

        assert_eq!(refusal.error_message, LXC_INHERIT_STDIO_UNSUPPORTED);
        assert!(
            !logger.get_buffer().contains("Container name:"),
            "the refusal must land before a container is named"
        );
    }

    #[test]
    fn a_request_the_backend_cannot_honor_is_refused_before_anything_launches() {
        let request = ExecutionRequest {
            script_code: "echo hello".to_string(),
            ..request_with_proxy_url("http://proxy.example.com:8080")
        };
        let mut logger = Logger::new(Mode::Buffer);

        let refusal = validating_runner()
            .spawn(&request, &mut logger, StdioMode::Pipes)
            .err()
            .expect("LXC has no surface for the retired network.proxy");

        assert!(
            refusal.error_message.contains("network.proxy"),
            "got: {}",
            refusal.error_message
        );
        assert!(
            !logger.get_buffer().contains("Container name:"),
            "validation must run before the container is named"
        );
    }

    #[test]
    fn an_empty_script_is_refused_by_the_shared_checks() {
        let mut logger = Logger::new(Mode::Buffer);

        let refusal = validating_runner()
            .spawn(&ExecutionRequest::default(), &mut logger, StdioMode::Pipes)
            .err()
            .expect("there is nothing to run");

        assert!(
            refusal
                .error_message
                .contains("Script content must not be empty"),
            "expected the shared refusal, got: {refusal:?}"
        );
    }

    // SDK v2: refusals report policy_validation. See docs/development/plans/sdk-v2-error-codes.md.
    #[test]
    fn a_policy_this_backend_cannot_enforce_reports_backend_error() {
        use crate::mxc_common::mxc_error::MxcErrorCode;

        let mut runtime_proxy = runtime_proxy_request("10.0.0.1");
        runtime_proxy.script_code = "echo hello".to_string();

        for (what, runner, request) in [
            (
                "runtimeConfig.networkProxy",
                runner_for_guard_tests("refusal-phase"),
                runtime_proxy,
            ),
            (
                "network.proxy",
                runner_for_guard_tests("refusal-phase"),
                request_with_proxy_url("http://proxy.example.com:8080"),
            ),
            (
                "unlowerable network.egress",
                runner_for_guard_tests("refusal-phase"),
                request_with_unlowerable_egress(),
            ),
            (
                "no distribution or release",
                validating_runner(),
                ExecutionRequest::default(),
            ),
        ] {
            let refusal = runner
                .prepare(&request, &mut Logger::new(Mode::Buffer))
                .err()
                .unwrap_or_else(|| panic!("input={what}; expected a refusal"));

            assert_eq!(
                refusal.failure_phase.error_code(),
                MxcErrorCode::BackendError,
                "input={what}; output={refusal:?}"
            );
        }
    }
    /// A container another live sandbox holds is contention, not a refusal: the
    /// same request succeeds once the first run finishes.
    #[test]
    fn a_container_another_run_holds_is_a_launch_fault() {
        let runner = runner_named("mxc-claim-phase-test");
        let _held = runner
            .claim_container_name()
            .expect("the first sandbox takes a container no other one is using");

        let refusal = runner
            .claim_container_name()
            .expect_err("a second sandbox on a live container must be refused");

        assert_eq!(refusal.failure_phase, FailurePhase::LaunchFailed);
        assert_eq!(refusal.exit_code, -1);
    }

    #[test]
    fn a_container_that_never_got_an_address_is_a_post_launch_fault() {
        let runner = runner_for_network_readiness_tests(false);
        let response = fail_network_readiness(&runner, false).response;

        assert_eq!(
            response.failure_phase,
            FailurePhase::PostLaunchFailed,
            "the container started; it was the sandbox network that never came up"
        );
    }

    /// Only reachable off Linux, where the backend does not exist at all.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn a_host_that_cannot_run_lxc_is_blamed_instead_of_the_request() {
        let refusal = validating_runner()
            .launch_streaming(
                &streamable_request(),
                &mut Logger::new(Mode::Buffer),
                StdioMode::Pipes,
            )
            .err()
            .expect("LXC sandboxes only launch on Linux");

        assert_eq!(refusal.exit_code, -1);
        assert_eq!(refusal.error_message, LXC_STREAMING_LINUX_ONLY);
    }

    #[test]
    fn both_runner_personalities_declare_the_same_network_support() {
        let runner = validating_runner();

        assert_eq!(
            SandboxBackend::network_policy_support(&runner),
            lxc_network_policy_support(),
            "a policy accepted on one path and refused on the other would enforce differently \
             depending on which API the caller reached for"
        );
    }
}

#[cfg(all(test, unix))]
mod hosts_command_execution {
    use super::*;
    use std::path::{Path, PathBuf};

    const ORIGINAL: &str = "127.0.0.1 localhost\n::1 ip6-localhost\n10.0.0.9 build.internal\n";

    struct Scratch {
        dir: PathBuf,
    }

    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "mxc-hosts-{}-{}-{}",
                tag,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("the system clock should be after the unix epoch")
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).expect("the scratch directory should be creatable");
            Self { dir }
        }

        fn hosts(&self) -> PathBuf {
            self.dir.join("hosts")
        }

        fn write_hosts(&self, contents: &str) {
            std::fs::write(self.hosts(), contents).expect("the fixture should be writable");
        }

        fn read_hosts(&self) -> String {
            std::fs::read_to_string(self.hosts()).expect("the fixture should be readable")
        }

        fn path_with_failing_grep(&self, status: i32) -> String {
            use std::os::unix::fs::PermissionsExt;

            let bin = self.dir.join("bin");
            std::fs::create_dir_all(&bin).expect("the shim directory should be creatable");
            let grep = bin.join("grep");
            std::fs::write(&grep, format!("#!/bin/sh\nexit {status}\n"))
                .expect("the shim should be writable");
            std::fs::set_permissions(&grep, std::fs::Permissions::from_mode(0o755))
                .expect("the shim should be executable");

            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            )
        }

        fn path_with_failing_filter(&self) -> String {
            use std::os::unix::fs::PermissionsExt;

            let bin = self.dir.join("bin");
            std::fs::create_dir_all(&bin).expect("the shim directory should be creatable");
            let grep = bin.join("grep");
            std::fs::write(
                &grep,
                "#!/bin/sh\nif [ \"$1\" = -q ]; then exit 0; fi\nexit 2\n",
            )
            .expect("the shim should be writable");
            std::fs::set_permissions(&grep, std::fs::Permissions::from_mode(0o755))
                .expect("the shim should be executable");

            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            )
        }

        fn path_without_grep(&self) -> String {
            let empty = self.dir.join("empty");
            std::fs::create_dir_all(&empty).expect("the empty directory should be creatable");
            empty.display().to_string()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn retarget(command: &str, hosts: &Path) -> String {
        command.replace(
            "/etc/hosts",
            hosts.to_str().expect("the scratch path should be utf-8"),
        )
    }

    fn run(command: &str, path: Option<&str>) -> i32 {
        let mut shell = std::process::Command::new("/bin/sh");
        shell.arg("-c").arg(command);
        if let Some(path) = path {
            shell.env("PATH", path);
        }
        shell
            .output()
            .expect("/bin/sh should be executable")
            .status
            .code()
            .expect("the shell should exit rather than be signalled")
    }

    fn unpin(hosts: &Path) -> String {
        retarget(&LxcScriptRunner::build_hosts_unpin_command(), hosts)
    }

    #[test]
    fn marker_free_hosts_is_not_rewritten_on_reuse() {
        let scratch = Scratch::new("nomarker");
        scratch.write_hosts(ORIGINAL);
        let file = std::fs::File::options()
            .write(true)
            .open(scratch.hosts())
            .expect("fixture file should open");
        let original_time = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        file.set_modified(original_time)
            .expect("fixture timestamp should be settable");

        assert_eq!(run(&unpin(&scratch.hosts()), None), 0);
        assert_eq!(scratch.read_hosts(), ORIGINAL);
        assert_eq!(
            std::fs::metadata(scratch.hosts())
                .expect("fixture should still exist")
                .modified()
                .expect("timestamp should be readable"),
            original_time,
            "a marker-free file must not be rewritten"
        );
    }

    #[test]
    fn missing_hosts_file_is_not_created_on_reuse() {
        let scratch = Scratch::new("missing");
        assert_eq!(run(&unpin(&scratch.hosts()), None), 0);
        assert!(!scratch.hosts().exists());
    }

    #[test]
    fn a_missing_grep_while_unpinning_leaves_the_file_byte_for_byte_as_it_was() {
        let scratch = Scratch::new("nogrep");
        scratch.write_hosts(ORIGINAL);
        let path = scratch.path_without_grep();

        let code = run(&unpin(&scratch.hosts()), Some(&path));

        assert_eq!(
            scratch.read_hosts(),
            ORIGINAL,
            "a missing grep truncated the file"
        );
        assert_ne!(code, 0, "a missing grep must fail the command");
    }

    #[test]
    fn a_failed_read_while_unpinning_leaves_the_file_byte_for_byte_as_it_was() {
        let scratch = Scratch::new("failunpin");
        scratch.write_hosts(ORIGINAL);
        let path = scratch.path_with_failing_grep(2);

        let code = run(&unpin(&scratch.hosts()), Some(&path));

        assert_eq!(
            scratch.read_hosts(),
            ORIGINAL,
            "a failed read emptied the file it could not read"
        );
        assert_ne!(code, 0, "a failed read must fail the unpin");
    }

    #[test]
    fn a_failed_filter_after_a_matching_probe_does_not_truncate_hosts() {
        let scratch = Scratch::new("failedfilter");
        let original = format!("{ORIGINAL}10.0.0.4 proxy.example.com {HOSTS_PIN_MARKER}\n");
        scratch.write_hosts(&original);
        let path = scratch.path_with_failing_filter();

        assert_ne!(run(&unpin(&scratch.hosts()), Some(&path)), 0);
        assert_eq!(scratch.read_hosts(), original);
    }

    #[test]
    fn unpinning_a_file_of_nothing_but_previous_pins_leaves_it_empty() {
        let scratch = Scratch::new("allmarked");
        scratch.write_hosts(&format!("10.0.0.4 proxy.example.com {HOSTS_PIN_MARKER}\n"));

        let code = run(&unpin(&scratch.hosts()), None);
        let after = scratch.read_hosts();

        assert_eq!(
            code, 0,
            "a file of only stale pins should still be clearable"
        );
        assert_eq!(after.trim(), "", "the stale pin should be removed");
    }

    #[test]
    fn unpinning_removes_the_pin_and_keeps_everything_else() {
        let scratch = Scratch::new("unpin");
        scratch.write_hosts(&format!(
            "{ORIGINAL}10.0.0.5 proxy.example.com {HOSTS_PIN_MARKER}\n"
        ));

        let code = run(&unpin(&scratch.hosts()), None);
        let after = scratch.read_hosts();

        assert_eq!(code, 0, "unpinning a readable file should succeed");
        assert!(
            !after.contains(HOSTS_PIN_MARKER),
            "the pin survived the unpin; file is now:\n{after}"
        );
        for line in ORIGINAL.lines() {
            assert!(
                after.contains(line),
                "the unpin dropped {line:?}; file is now:\n{after}"
            );
        }
    }

    #[test]
    fn unpinning_refuses_a_dangling_symlink_instead_of_creating_its_target() {
        let scratch = Scratch::new("dangling");
        let target = scratch.dir.join("attacker-named");
        std::os::unix::fs::symlink(&target, scratch.hosts())
            .expect("the scratch symlink should be creatable");

        let code = run(&unpin(&scratch.hosts()), None);

        assert_ne!(code, 0, "writing through a symlink should be refused");
        assert!(
            !target.exists(),
            "the refused unpin still created {}",
            target.display()
        );
    }

    #[test]
    fn unpinning_refuses_a_symlink_rather_than_emptying_its_target() {
        let scratch = Scratch::new("unpinsymlink");
        let target = scratch.dir.join("elsewhere");
        std::fs::write(&target, ORIGINAL).expect("the target should be writable");
        std::os::unix::fs::symlink(&target, scratch.hosts())
            .expect("the scratch symlink should be creatable");

        let code = run(&unpin(&scratch.hosts()), None);

        assert_ne!(code, 0, "writing through a symlink should be refused");
        assert_eq!(
            std::fs::read_to_string(&target).expect("the target should still be readable"),
            ORIGINAL,
            "the refused unpin still emptied the symlink target"
        );
    }

    #[test]
    fn the_symlink_refusal_says_why() {
        let scratch = Scratch::new("symlinkmsg");
        let target = scratch.dir.join("elsewhere");
        std::os::unix::fs::symlink(&target, scratch.hosts())
            .expect("the scratch symlink should be creatable");

        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(unpin(&scratch.hosts()))
            .output()
            .expect("/bin/sh should be executable");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("symbolic link"),
            "the refusal named no reason; stderr was:\n{stderr}"
        );
    }
}
