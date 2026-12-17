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
        "neither" | "missing-proxy-tools" | "failed-lxc-probe" => &[],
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
    let reason = support
        .reason
        .as_deref()
        .unwrap_or_else(|| panic!("Missing Linux discovery reason for {scenario}: {support:?}"))
        .to_ascii_lowercase();
    if scenario == "both" {
        assert_eq!(reason, "", "{support:?}");
    }
    assert_eq!(
        reason.contains("(bwrap) is not installed"),
        !expected.contains(&"bubblewrap") && scenario != "missing-proxy-tools",
        "Incorrect missing-Bubblewrap diagnostic for {scenario}: {support:?}"
    );
    assert_eq!(
        reason.contains("either lxc-ls is"),
        !expected.contains(&"lxc") && scenario != "failed-lxc-probe",
        "Incorrect missing-LXC diagnostic for {scenario}: {support:?}"
    );
    assert_eq!(
        reason.contains("unable to spawn an lxc container"),
        scenario == "failed-lxc-probe",
        "Incorrect failed-LXC-probe diagnostic for {scenario}: {support:?}"
    );
    if scenario == "missing-proxy-tools" {
        assert!(
            reason.contains("slirp4netns"),
            "Missing proxy tooling must be observable: {support:?}"
        );
    }
}
