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

/// The host's answer is cached per implementation for the process; never requires elevation.
/// Each branch is written out in full so the new path can change without touching the legacy path.
pub fn is_isolation_session_available() -> bool {
    if use_new_implementation(None) {
        if let Some(available) = AVAILABLE_NEW.get() {
            return *available;
        }
        let probed = owned_thread::Impersonation::of_this_thread().and_then(|impersonation| {
            owned_thread::call(&impersonation, || Ok(probe_feature_level_new()))
        });
        match probed {
            Ok(level) => *AVAILABLE_NEW.get_or_init(|| available_from(level)),
            // The probe did not run, so there is no answer to cache.
            Err(_) => false,
        }
    } else {
        if let Some(available) = AVAILABLE_LEGACY.get() {
            return *available;
        }
        let probed = owned_thread::Impersonation::of_this_thread().and_then(|impersonation| {
            owned_thread::call(&impersonation, || Ok(probe_feature_level_legacy()))
        });
        match probed {
            Ok(level) => *AVAILABLE_LEGACY.get_or_init(|| available_from(level)),
            // The probe did not run, so there is no answer to cache.
            Err(_) => false,
        }
    }
}

/// Split from the feature-level probes so the decision is testable without
/// COM/WinRT. A failed probe or a zero level means not available.
fn available_from(probe: Result<i32, HRESULT>) -> bool {
    matches!(probe, Ok(level) if level > 0)
}

fn probe_feature_level_legacy() -> Result<i32, HRESULT> {
    let ops = IsoSessionOps::new().map_err(|e| e.code())?;
    ops.GetFeatureLevel(IsoSessionFeature::LocalAgentUser)
        .map_err(|e| e.code())
}

fn probe_feature_level_new() -> Result<i32, HRESULT> {
    let ops = IsoSessionOps::new().map_err(|e| e.code())?;
    ops.GetFeatureLevel(IsoSessionFeature::LocalAgentUser)
        .map_err(|e| e.code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, REGDB_E_CLASSNOTREG};

    #[test]
    fn availability_fills_only_the_selected_cache() {
        let available = is_isolation_session_available();
        let (selected, other) = if use_new_implementation(None) {
            (&AVAILABLE_NEW, &AVAILABLE_LEGACY)
        } else {
            (&AVAILABLE_LEGACY, &AVAILABLE_NEW)
        };
        assert_eq!(selected.get(), Some(&available));
        assert_eq!(other.get(), None);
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
