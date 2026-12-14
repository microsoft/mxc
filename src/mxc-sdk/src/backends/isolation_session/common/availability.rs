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

use super::{owned_thread, use_new_implementation};

static AVAILABLE_LEGACY: OnceLock<bool> = OnceLock::new();
static AVAILABLE_NEW: OnceLock<bool> = OnceLock::new();

/// Reports whether the default implementation is available.
pub fn is_isolation_session_available() -> bool {
    is_isolation_session_available_for(None)
}

/// Checks availability without elevation and caches the result per implementation for this process.
/// `None` uses the default implementation.
pub(crate) fn is_isolation_session_available_for(selection: Option<bool>) -> bool {
    let (cache, probe): (_, fn() -> Result<i32, HRESULT>) = if use_new_implementation(selection) {
        (&AVAILABLE_NEW, probe_feature_level_new)
    } else {
        (&AVAILABLE_LEGACY, probe_feature_level_legacy)
    };
    if let Some(available) = cache.get() {
        return *available;
    }
    let probed = owned_thread::Impersonation::of_this_thread()
        .and_then(|impersonation| owned_thread::call(&impersonation, || Ok(probe())));
    match probed {
        Ok(level) => *cache.get_or_init(|| available_from(level)),
        // The probe did not run, so there is no answer to cache.
        Err(_) => false,
    }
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

        let available = is_isolation_session_available();
        let default_is_new = use_new_implementation(None);
        let (selected, other) = if default_is_new {
            (&AVAILABLE_NEW, &AVAILABLE_LEGACY)
        } else {
            (&AVAILABLE_LEGACY, &AVAILABLE_NEW)
        };
        assert_eq!(selected.get(), Some(&available));
        assert_eq!(other.get(), None);

        let request = ExecutionRequest {
            use_new_isosession: Some(!default_is_new),
            ..Default::default()
        };
        let output = crate::mxc_engine::probe_execution_request(Some(&request)).unwrap();
        assert_eq!(
            other.get(),
            Some(&output.probes.isolation_session_available)
        );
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
