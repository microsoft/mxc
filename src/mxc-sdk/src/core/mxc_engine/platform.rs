// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host platform support detection — the Rust port of the SDK's
//! `getPlatformSupport`.
//!
//! Reports whether MXC can run on the current host and which containment
//! backends are available. This lets callers stop depending on the TypeScript
//! SDK for platform discovery.
//!
//! This host probing lives in the engine alongside the backend dispatch in
//! `dispatch.rs`, so both the public SDK and the executor binaries can share a
//! single implementation.

use serde::Serialize;

#[cfg(target_os = "linux")]
use crate::backend_modules::ibackend::BackendContainer;
#[cfg(target_os = "linux")]
use crate::bwrap_common::bwrap_container::BwrapContainer;
#[cfg(target_os = "linux")]
use crate::lxc_common::lxc_backend::LxcBackend;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::mxc_common::models::ContainmentBackend;

/// Whether the host can enforce Bubblewrap proxy-only egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProxyEnforcement {
    Supported,
    Unsupported,
}

/// Bubblewrap host network capability, with the reason when it is unsupported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BubblewrapNetworkSupport {
    pub proxy_enforcement: ProxyEnforcement,
    pub warnings: Vec<String>,
}

/// Platform support information — the Rust analogue of the SDK
/// `PlatformSupport` type.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformSupport {
    /// Whether MXC is supported on the current host.
    pub is_supported: bool,

    /// Why the platform is unsupported, when `is_supported` is false.
    pub reason: Option<String>,

    /// Backends the host supports.
    /// This includes if all pre-requisits are installed and
    /// if a simple workload can be launched.
    pub available_methods: Vec<String>,

    /// Bubblewrap host network capability. `None` off Linux, and when
    /// `bubblewrap` itself is unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bubblewrap_network: Option<BubblewrapNetworkSupport>,
}

#[cfg(target_os = "windows")]
struct WindowsPlatformAvailability {
    process_container: bool,
    wslc: bool,
    isolation_session: bool,
    microvm: bool,
}

#[cfg(target_os = "windows")]
fn windows_platform_support_with(availability: WindowsPlatformAvailability) -> PlatformSupport {
    let mut available_methods = Vec::new();
    for (backend, available) in [
        (
            ContainmentBackend::ProcessContainer,
            availability.process_container,
        ),
        (ContainmentBackend::Wslc, availability.wslc),
        (
            ContainmentBackend::IsolationSession,
            availability.isolation_session,
        ),
        (ContainmentBackend::MicroVm, availability.microvm),
    ] {
        if available {
            available_methods.push(backend.wire_name().to_string());
        }
    }
    let is_supported = !available_methods.is_empty();
    PlatformSupport {
        is_supported,
        reason: (!is_supported).then(|| {
            "No supported Windows containment backend is available; ProcessContainer requires PSEC"
                .to_string()
        }),
        available_methods,
        ..Default::default()
    }
}

/// Detect MXC support on the current host.
///
/// Mirrors the SDK's `getPlatformSupport`, restricted to the backends the
/// `mxc-sdk` library can actually run. On Linux both `bubblewrap` and `lxc` are
/// reported when present, and either one alone makes the host supported. On
/// Windows the native capability probe supplies isolation and UI capabilities,
/// `wslc` is reported when its runtime is available, and `microvm` is reported
/// when its development JSON backend is available. The broader host-capability
/// set (backends the host can run but the SDK cannot launch) is reported separately by
/// [`available_backends`](crate::v1::available_backends).
///
/// Every probe here answers "is the tooling usable", not "may this process use
/// it" — see [`PlatformSupport::available_methods`].
pub fn platform_support() -> PlatformSupport {
    #[cfg(target_os = "macos")]
    {
        if crate::seatbelt_common::seatbelt_runner::sandbox_init_available() {
            PlatformSupport {
                is_supported: true,
                available_methods: vec![ContainmentBackend::Seatbelt.wire_name().to_string()],
                ..Default::default()
            }
        } else {
            PlatformSupport {
                reason: Some(
                    "Seatbelt could not be found on this installation of macOS. Your macOS install might be incomplete. (sandbox_init not found)".to_string(),
                ),
                ..Default::default()
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        // To store results
        let mut unavalible_reason = String::new();
        let mut avalible_methods: Vec<String> = Vec::new();

        // Check Bubblewrap
        let bwrap_container = BwrapContainer {};
        let can_bwrap_run = bwrap_container.can_be_used_on_host();
        if let Err(error) = can_bwrap_run {
            let error_message = format!("Bubblewrap is unavalible because: {error}");
            unavalible_reason.push_str(&error_message);
        } else {
            avalible_methods.push(ContainmentBackend::Bubblewrap.wire_name().to_string());
        }

        // Check LXC
        let lxc_container = LxcBackend {};
        let can_lxc_run = lxc_container.can_be_used_on_host();
        if let Err(error) = can_lxc_run {
            let error_message = format!("Lxc is unavalible because: {error}");
            unavalible_reason.push_str(&error_message);
        } else {
            avalible_methods.push(ContainmentBackend::Lxc.wire_name().to_string());
        }

        let is_supported = !avalible_methods.is_empty();

        PlatformSupport {
            is_supported,
            reason: (!is_supported).then_some(unavalible_reason),
            available_methods: avalible_methods,
            bubblewrap_network: None,
        }
    }

    #[cfg(target_os = "windows")]
    {
        // `windows_sandbox` is a host-capability backend the SDK can't launch,
        // so it is reported by `available_backends()` rather than here.
        windows_platform_support_with(WindowsPlatformAvailability {
            process_container: crate::process_container_common::base_container_runner::BaseContainerRunner::is_base_container_api_present(),
            wslc: wslc_available(),
            isolation_session: isolation_session_present(),
            microvm: crate::mxc_engine::probe::microvm_host_available(),
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PlatformSupport {
            reason: Some("MXC is not supported on this platform".to_string()),
            ..Default::default()
        }
    }
}

/// Whether this host can run the WSL Container backend, probing the WSLC
/// runtime the same way the runner's preflight does. Always `false` when the
/// backend isn't compiled in, so the caller needs no `cfg` of its own.
#[cfg(target_os = "windows")]
fn wslc_available() -> bool {
    #[cfg(feature = "wslc")]
    {
        crate::wslc_common::is_available()
    }
    #[cfg(not(feature = "wslc"))]
    {
        false
    }
}

/// Read-only activation probe of the in-process IsolationSession service.
///
/// Reports whether the isolation-session backend's OS-side service is
/// available on this host. Exposed from the engine so `wxc` reaches the
/// isolation-session backend through `mxc_engine` rather than depending on
/// `isolation_session_common` directly.
///
/// Delegates to the backend's own availability probe — the same one
/// [`available_backends`](crate::mxc_engine::available_backends) consults — so the CLI
/// `--probe` surface and the Rust SDK surface can never disagree about this
/// host.
#[cfg(all(target_os = "windows", feature = "isolation_session"))]
pub fn isolation_session_available() -> bool {
    crate::isolation_session_common::availability::is_isolation_session_available()
}

/// Whether this host has the IsolationSession backend. Always `false` when the
/// backend isn't compiled in, so the caller needs no `cfg` of its own.
#[cfg(target_os = "windows")]
fn isolation_session_present() -> bool {
    #[cfg(feature = "isolation_session")]
    {
        isolation_session_available()
    }
    #[cfg(not(feature = "isolation_session"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::platform_support;
    use crate::mxc_engine::backend_registry::{self, CANONICAL_BACKEND_NAMES};

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_support_uses_native_psec_availability() {
        use crate::process_container_common::test_env::CaptureCapabilityGuard;

        for available in [false, true] {
            let _guard = CaptureCapabilityGuard::set(available, false);
            let support = platform_support();
            assert_eq!(
                support
                    .available_methods
                    .iter()
                    .any(|method| method == "processcontainer"),
                available
            );
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_support_requires_an_available_backend() {
        use super::{windows_platform_support_with, WindowsPlatformAvailability};

        let cases: &[(bool, bool, bool, bool, &[&str])] = &[
            (false, false, false, false, &[]),
            (true, false, false, false, &["processcontainer"]),
            (false, true, false, false, &["wslc"]),
            (false, false, true, false, &["isolation_session"]),
            (false, false, false, true, &["microvm"]),
            (
                true,
                true,
                true,
                true,
                &["processcontainer", "wslc", "isolation_session", "microvm"],
            ),
        ];
        for &(process_container, wslc, isolation_session, microvm, expected) in cases {
            let support = windows_platform_support_with(WindowsPlatformAvailability {
                process_container,
                wslc,
                isolation_session,
                microvm,
            });
            assert_eq!(support.available_methods, expected);
            assert_eq!(support.is_supported, !expected.is_empty());
            if expected.is_empty() {
                assert!(support
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("PSEC")));
            } else {
                assert_eq!(support.reason, None);
            }
        }
    }

    /// `bubblewrap_network` is a Linux-only fact. Off Linux the field must be
    /// *absent* rather than `unsupported`, which would claim the host was
    /// evaluated and found wanting. Nothing else pins the non-Linux shape.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_hosts_report_no_bubblewrap_network() {
        let support = platform_support();
        assert!(
            support.bubblewrap_network.is_none(),
            "bubblewrap_network must be absent off Linux, got: {:?}",
            support.bubblewrap_network
        );

        let json = serde_json::to_string(&support).expect("PlatformSupport serializes");
        assert!(
            !json.contains("bubblewrapNetwork"),
            "the field must be omitted from the wire form off Linux, got: {json}"
        );
    }

    fn all_containment_names() -> Vec<String> {
        backend_registry::all_containment_names()
    }

    /// Guards the reported string literals against drift from canonical runtime
    /// backend names.
    #[test]
    fn reported_method_names_match_the_containment_wire_names() {
        for (backend, expected) in CANONICAL_BACKEND_NAMES {
            assert_eq!(backend.wire_name(), *expected, "{backend:?}");
        }
    }

    /// Exercises the live per-target arm, catching a typo'd literal (e.g.
    /// `"wsb"`) that the assertions above would miss.
    #[test]
    fn every_reported_method_is_a_real_wire_name() {
        #[cfg(target_os = "linux")]
        if !crate::linux_host_tests::enabled() {
            return;
        }

        let known = all_containment_names();
        for method in platform_support().available_methods {
            assert!(
                known.contains(&method),
                "reported method {method:?} is not a Containment wire name"
            );
        }
    }
}
