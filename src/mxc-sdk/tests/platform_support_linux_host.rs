// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(target_os = "linux")]

#[path = "support/linux_host_tests.rs"]
mod linux_host_tests;

use std::process::Command;

#[test]
fn platform_support_reports_installed_linux_backends() {
    if !linux_host_tests::enabled() {
        return;
    }

    let Ok(scenario) = std::env::var("MXC_PLATFORM_SUPPORT_TEST_SCENARIO") else {
        let status = Command::new("bash")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/support/linux-platform-support-host.sh"
            ))
            .arg(std::env::current_exe().expect("locate the platform-support test executable"))
            .args([
                "--exact",
                "platform_support_reports_installed_linux_backends",
                "--nocapture",
            ])
            .status()
            .expect("run the Linux platform-support package fixture");
        assert!(
            status.success(),
            "Linux platform-support fixture failed: {status}"
        );
        return;
    };

    let expected: &[&str] = match scenario.as_str() {
        "neither" | "missing-proxy-tools" => &[],
        "bubblewrap" => &["bubblewrap"],
        "lxc" => &["lxc"],
        "both" => &["bubblewrap", "lxc"],
        _ => panic!("unknown platform-support scenario: {scenario}"),
    };
    let mut support = mxc_sdk::v1::platform_support();
    support.available_methods.sort();

    assert_eq!(
        support.available_methods, expected,
        "Incorrect backend availability for {scenario}: {support:?}"
    );
    assert_eq!(
        support.is_supported,
        !expected.is_empty(),
        "Incorrect support flag for {scenario}: {support:?}"
    );
    if expected.is_empty() {
        assert!(
            support
                .reason
                .as_deref()
                .is_some_and(|reason| !reason.trim().is_empty()),
            "An unsupported host must explain why: {scenario}: {support:?}"
        );
    } else {
        assert!(
            support.reason.is_none(),
            "A supported host must not report a failure reason: {scenario}: {support:?}"
        );
    }
    if scenario == "missing-proxy-tools" {
        assert!(
            support
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("slirp4netns")),
            "Missing proxy tooling must be observable: {support:?}"
        );
    }
}
