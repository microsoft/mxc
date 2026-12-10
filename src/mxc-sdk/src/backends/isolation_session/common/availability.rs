// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! IsolationSession host-availability probe.
//!
//! Available when `IsoSessionOps` activates and reports a feature level above
//! zero for `LocalAgentUser`, which the lifecycle requires. No build number is
//! consulted.

use std::sync::OnceLock;

use crate::isolation_session_bindings::bindings::{IsoSessionFeature, IsoSessionOps};
use windows_core::HRESULT;

use super::{error::map_lifecycle_error, owned_thread, use_new_implementation};

static AVAILABLE_LEGACY: OnceLock<bool> = OnceLock::new();
static AVAILABLE_NEW: OnceLock<bool> = OnceLock::new();

/// Reports whether the default implementation is available.
pub fn is_isolation_session_available() -> bool {
    is_isolation_session_available_for(None).unwrap_or(false)
}

/// Checks availability without elevation and caches the result per implementation for this process.
/// `None` uses the default implementation.
/// Returns an error if new is requested without the `isosession-new` build feature.
pub(crate) fn is_isolation_session_available_for(
    selection: Option<bool>,
) -> Result<bool, crate::Error> {
    let (cache, probe): (_, fn() -> Result<i32, HRESULT>) =
        if use_new_implementation(selection).map_err(map_lifecycle_error)? {
            (&AVAILABLE_NEW, probe_feature_level_new)
        } else {
            (&AVAILABLE_LEGACY, probe_feature_level_legacy)
        };
    if let Some(available) = cache.get() {
        return Ok(*available);
    }
    let probed = owned_thread::Impersonation::of_this_thread()
        .and_then(|impersonation| owned_thread::call(&impersonation, || Ok(probe())));
    Ok(match probed {
        Ok(level) => *cache.get_or_init(|| available_from(level)),
        // The probe did not run, so there is no answer to cache.
        Err(_) => false,
    })
}

/// Split from the feature-level probes so the decision is testable without
/// COM/WinRT. A failed probe or a zero level means not available.
fn available_from(probe: Result<i32, HRESULT>) -> bool {
    matches!(probe, Ok(level) if level > 0)
}

#[cfg(feature = "isosession-test-support")]
fn report_probe(implementation: &str) {
    if std::env::var_os("MXC_TEST_EXPECT_ISOLATION_SESSION_IMPL").is_some() {
        // The nightly validation script reads this line to confirm which probe ran.
        eprintln!("IsolationSession availability probe: {implementation}");
    }
}

fn probe_feature_level_legacy() -> Result<i32, HRESULT> {
    #[cfg(feature = "isosession-test-support")]
    report_probe("legacy");
    let ops = IsoSessionOps::new().map_err(|e| e.code())?;
    ops.GetFeatureLevel(IsoSessionFeature::LocalAgentUser)
        .map_err(|e| e.code())
}

fn probe_feature_level_new() -> Result<i32, HRESULT> {
    #[cfg(feature = "isosession-test-support")]
    report_probe("new");
    let ops = IsoSessionOps::new().map_err(|e| e.code())?;
    ops.GetFeatureLevel(IsoSessionFeature::LocalAgentUser)
        .map_err(|e| e.code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, REGDB_E_CLASSNOTREG};

    #[test]
    fn availability_and_request_probe_use_the_selected_cache() {
        use crate::mxc_common::models::ExecutionRequest;

        // Re-run this test alone by its test-thread name so both caches start empty.
        const CHILD: &str = "MXC_ISOLATION_SESSION_CACHE_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let thread = std::thread::current();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", thread.name().unwrap(), "--nocapture"])
                .env(CHILD, "1")
                .env_remove("MXC_TEST_USE_NEW_ISOSESSION")
                .env_remove("MXC_TEST_EXPECT_ISOLATION_SESSION_IMPL")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let available = is_isolation_session_available();
        assert_eq!(AVAILABLE_LEGACY.get(), Some(&available));
        assert_eq!(AVAILABLE_NEW.get(), None);

        let request = ExecutionRequest {
            use_new_isosession: Some(true),
            ..Default::default()
        };
        let result = crate::mxc_engine::probe_execution_request(Some(&request));
        if cfg!(feature = "isosession-new") {
            let output = result.unwrap();
            assert_eq!(
                AVAILABLE_NEW.get(),
                Some(&output.probes.isolation_session_available)
            );
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.code, crate::ErrorCode::BackendError);
            assert!(error.message.contains("isosession-new"));
            assert!(error
                .remediation
                .as_deref()
                .is_some_and(|remedy| remedy.contains("--features isosession-new")));
            assert!(error.operation.is_none());
            assert!(error.native_code.is_none());
            assert_eq!(AVAILABLE_NEW.get(), None);
        }
        assert_eq!(AVAILABLE_LEGACY.get(), Some(&available));
    }

    #[test]
    fn availability_needs_a_positive_feature_level() {
        assert!(available_from(Ok(1)));
        assert!(!available_from(Ok(0)));
        // Pins the predicate as `> 0` rather than `!= 0`.
        assert!(!available_from(Ok(-1)));
        assert!(!available_from(Err(CLASS_E_CLASSNOTAVAILABLE)));
        assert!(!available_from(Err(REGDB_E_CLASSNOTREG)));
        assert!(!available_from(Err(HRESULT(0x8000_4005u32 as i32))));
    }
}
