// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::backend_modules::bubblewrap::common::bwrap_container::BwrapContainer;
use crate::backend_modules::ibackend::BackendContainer;
use crate::backend_modules::lxc::common::lxc_container::LxcContainer;
use std::collections::BTreeSet;

fn expected_backends() -> BTreeSet<String> {
    std::env::var("MXC_PLATFORM_SUPPORT_TEST_BACKENDS")
        .expect(
            "root-CI tests require MXC_PLATFORM_SUPPORT_TEST_BACKENDS; empty means neither backend",
        )
        .split(',')
        .filter(|backend| !backend.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn bubblewrap_probe_matches_configured_backends() {
    if !crate::linux_host_tests::enabled() {
        return;
    }

    let expected = expected_backends();
    let result = BwrapContainer {}.can_be_used_on_host();

    assert_eq!(
        result.is_ok(),
        expected.contains("bubblewrap"),
        "Bubblewrap usability disagrees with MXC_PLATFORM_SUPPORT_TEST_BACKENDS={expected:?}: {result:?}"
    );
}

#[test]
fn lxc_probe_matches_configured_backends() {
    if !crate::linux_host_tests::enabled() {
        return;
    }

    let expected = expected_backends();
    let result = LxcContainer {}.can_be_used_on_host();

    assert_eq!(
        result.is_ok(),
        expected.contains("lxc"),
        "LXC usability disagrees with MXC_PLATFORM_SUPPORT_TEST_BACKENDS={expected:?}: {result:?}"
    );
}

#[test]
fn public_report_matches_configured_backends() {
    if !crate::linux_host_tests::enabled() {
        return;
    }

    let expected = expected_backends();
    let mut report = crate::v1::platform_support();
    report.available_methods.sort();

    assert_eq!(
        report.available_methods,
        expected.iter().cloned().collect::<Vec<_>>(),
        "Available methods disagree with MXC_PLATFORM_SUPPORT_TEST_BACKENDS={expected:?}; reason={:?}",
        report.reason
    );
    assert_eq!(
        report.is_supported,
        !expected.is_empty(),
        "Support flag disagrees with MXC_PLATFORM_SUPPORT_TEST_BACKENDS={expected:?}; reason={:?}",
        report.reason
    );

    if expected.is_empty() {
        assert!(
            report
                .reason
                .as_deref()
                .is_some_and(|reason| !reason.trim().is_empty()),
            "An unsupported host must explain why; MXC_PLATFORM_SUPPORT_TEST_BACKENDS={expected:?}; reason={:?}",
            report.reason
        );
    }
}
