// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[cfg(target_os = "linux")]
#[path = "support/linux_host_tests.rs"]
mod linux_host_tests;

use mxc_sdk::v1::platform_support;

#[test]
fn platform_support_reports_host() {
    #[cfg(target_os = "linux")]
    if !linux_host_tests::enabled() {
        return;
    }

    let support = platform_support();
    assert_eq!(support.is_supported, !support.available_methods.is_empty());
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        support.reason.is_some(),
        !support.is_supported,
        "{support:?}"
    );
    #[cfg(target_os = "linux")]
    {
        let both_available = ["bubblewrap", "lxc"].into_iter().all(|backend| {
            support
                .available_methods
                .iter()
                .any(|method| method == backend)
        });
        if both_available {
            assert_eq!(support.reason.as_deref(), Some(""), "{support:?}");
        } else {
            assert!(
                support
                    .reason
                    .as_deref()
                    .is_some_and(|reason| !reason.trim().is_empty()),
                "a Linux host must explain why a backend is unavailable: {support:?}"
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn platform_support_macos_is_seatbelt() {
    let support = platform_support();
    assert_eq!(support.available_methods, vec!["seatbelt".to_string()]);
}

#[test]
fn bubblewrap_network_types_are_reachable_from_the_facade() {
    #[cfg(target_os = "linux")]
    if !linux_host_tests::enabled() {
        return;
    }

    use mxc_sdk::v1::{BubblewrapNetworkSupport, ProxyEnforcement};

    let network: Option<BubblewrapNetworkSupport> = platform_support().bubblewrap_network;
    if let Some(network) = network {
        assert!(
            network.proxy_enforcement == ProxyEnforcement::Supported
                || !network.warnings.is_empty(),
            "an unsupported result must carry the reason (fail-closed contract)"
        );
    }
}
