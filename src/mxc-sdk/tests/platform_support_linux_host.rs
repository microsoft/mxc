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

    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../sdk/linux-platform-support-host.sh"
    );
    let result = std::panic::catch_unwind(|| {
        // Register cache-restored package files with APT before removing them.
        let status = Command::new("bash")
            .arg(script)
            .args(["true", "true", "true"])
            .status()
            .expect("register cached Linux containment packages with APT");
        assert!(
            status.success(),
            "Failed to register cached Linux containment packages with APT: {status}"
        );

        for (scenario, packages) in [
            ("neither", ["false", "false", "false"]),
            ("bubblewrap", ["false", "true", "true"]),
            ("lxc", ["true", "false", "false"]),
            ("both", ["true", "true", "true"]),
            ("missing-proxy-tools", ["false", "true", "false"]),
        ] {
            let status = Command::new("bash")
                .arg(script)
                .args(packages)
                .status()
                .expect("run the Linux platform-support package setup");
            assert!(
                status.success(),
                "Linux platform-support package setup failed for {scenario}: {status}"
            );

            let status = Command::new(
                std::env::current_exe().expect("locate the platform-support test executable"),
            )
            .args([
                "--exact",
                "platform_support_matches_linux_host_scenario",
                "--ignored",
                "--nocapture",
            ])
            .env("MXC_PLATFORM_SUPPORT_TEST_SCENARIO", scenario)
            .status()
            .expect("run the Linux platform-support assertions");
            assert!(
                status.success(),
                "Linux platform-support assertions failed for {scenario}: {status}"
            );
        }
    });

    let status = Command::new("bash")
        .arg(script)
        .args(["true", "true", "true"])
        .status()
        .expect("restore the installed Linux containment packages and LXC service");
    assert!(
        status.success(),
        "Failed to restore the installed Linux containment packages and LXC service: {status}"
    );
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

#[test]
#[ignore]
fn platform_support_matches_linux_host_scenario() {
    if !linux_host_tests::enabled() {
        return;
    }

    let scenario = std::env::var("MXC_PLATFORM_SUPPORT_TEST_SCENARIO")
        .expect("Linux platform-support assertions require a scenario");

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
        matches!(scenario.as_str(), "neither" | "lxc"),
        "Incorrect missing-Bubblewrap diagnostic for {scenario}: {support:?}"
    );
    assert_eq!(
        reason.contains("slirp4netns"),
        scenario == "missing-proxy-tools",
        "Incorrect missing-proxy-tools diagnostic for {scenario}: {support:?}"
    );
    assert_eq!(
        reason.contains("lxc-ls"),
        !expected.contains(&"lxc"),
        "Incorrect missing-LXC diagnostic for {scenario}: {support:?}"
    );
}
