// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(target_os = "linux")]

#[path = "support/linux_host_tests.rs"]
mod linux_host_tests;

use std::process::Command;

#[test]
fn platform_support_reports_stalled_linux_container_timeouts() {
    if !linux_host_tests::enabled() {
        return;
    }

    assert!(
        nix::unistd::geteuid().is_root(),
        "Linux container timeout tests must run as root"
    );

    let test_executable =
        std::env::current_exe().expect("locate the platform-support test executable");
    let fixtures = test_executable
        .parent()
        .expect("locate the test dependencies directory")
        .parent()
        .expect("locate the Cargo profile directory")
        .join("examples");

    for (backend, fixture, tool) in [
        ("bubblewrap", "bwrap_timeout", "bwrap"),
        ("lxc", "lxc_create_timeout", "lxc-create"),
    ] {
        let tools = tempfile::tempdir().expect("create the timeout fixture directory");
        std::fs::copy(fixtures.join(fixture), tools.path().join(tool)).expect(
            "copy the timeout fixture; build with cargo build -p mxc-sdk \
             --example bwrap_timeout --example lxc_create_timeout",
        );
        let path = std::env::join_paths(std::iter::once(tools.path().to_path_buf()).chain(
            std::env::split_paths(
                &std::env::var_os("PATH").expect("read the host executable search path"),
            ),
        ))
        .expect("prepend the timeout fixture directory to PATH");

        let output = Command::new(&test_executable)
            .args([
                "--exact",
                "platform_support_reports_a_stalled_backend_timeout",
                "--ignored",
                "--nocapture",
            ])
            .env("PATH", path)
            .env("MXC_PLATFORM_SUPPORT_TIMEOUT_BACKEND", backend)
            .output()
            .expect("run the isolated platform-support timeout assertions");
        assert!(
            output.status.success(),
            "{backend} discovery did not report the expected container timeout\n\
             --- stdout ---\n{}\n--- stderr ---\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        if backend == "bubblewrap" {
            assert_eq!(
                std::fs::read_to_string(tools.path().join("bwrap.started"))
                    .expect("the Bubblewrap fixture must record workload startup"),
                "started",
                "Bubblewrap timed out before the fixture reached workload execution"
            );
        }

        let pid = std::fs::read_to_string(tools.path().join(format!("{tool}.pid")))
            .expect("the stalled container fixture must have been started")
            .parse::<i32>()
            .expect("read the fixture process ID");
        assert_eq!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None),
            Err(nix::errno::Errno::ESRCH),
            "{backend} discovery left the stalled container fixture running"
        );
        assert!(
            !tools.path().join(format!("{tool}.completed")).exists(),
            "{backend} discovery waited for the full 62-second sleep instead of timing out"
        );
    }
}

#[test]
#[ignore]
fn platform_support_reports_a_stalled_backend_timeout() {
    let backend = std::env::var("MXC_PLATFORM_SUPPORT_TIMEOUT_BACKEND")
        .expect("the timeout test driver must select a backend");
    let expected_diagnostic = match backend.as_str() {
        "bubblewrap" => {
            "Bubblewrap is unavalible because: test container timed out after 60 seconds"
        }
        "lxc" => "Lxc is unavalible because: test container timed out after 60 seconds",
        _ => panic!("unknown platform-support timeout backend: {backend}"),
    };

    let support = mxc_sdk::v1::platform_support();
    assert!(
        !support.available_methods.contains(&backend),
        "{backend} was reported available despite its stalled container: {support:?}"
    );
    let reason = support
        .reason
        .as_deref()
        .expect("platform support must explain why the backend timed out");
    assert!(
        reason.contains(expected_diagnostic),
        "{backend} discovery must report a container timeout, not an unrelated failure: {support:?}"
    );
}
