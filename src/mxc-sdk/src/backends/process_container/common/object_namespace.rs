// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

//! BaseNamedObjects isolation prefix for one ProcessContainer launch.
//!
//! The prefix is a single path component. Kernel32 treats a backslash as a
//! directory separator and would no longer treat the value as one directory
//! name. Package-SID checks live here so every CI lane can reject a grant to
//! Everyone or All Application Packages without a Windows token.

/// `PROC_THREAD_BNOISOLATION_ATTRIBUTE::IsolationPrefix` length, in UTF-16
/// code units, including the terminating NUL.
pub const BNO_ISOLATION_PREFIX_CHARS: usize = 0x88;

const PREFIX_LABEL: &str = "MXC";

/// Build the isolation prefix for `nonce`.
///
/// The result is `MXC` plus 32 lowercase hex digits, NUL terminated, and the
/// rest of the buffer is zero. `nonce` is 16 bytes so the text form cannot
/// exceed the fixed buffer.
#[must_use]
pub fn bno_isolation_prefix(nonce: &[u8; 16]) -> [u16; BNO_ISOLATION_PREFIX_CHARS] {
    let mut prefix = [0u16; BNO_ISOLATION_PREFIX_CHARS];
    let mut index = 0;
    for byte in PREFIX_LABEL.bytes() {
        prefix[index] = u16::from(byte);
        index += 1;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in nonce {
        prefix[index] = u16::from(HEX[usize::from(byte >> 4)]);
        prefix[index + 1] = u16::from(HEX[usize::from(byte & 0x0f)]);
        index += 2;
    }
    prefix
}

/// Whether `sddl` is an AppContainer package SID rather than a well-known group.
///
/// Package SIDs use authority 15, base RID 2, and at least two further
/// sub-authorities. `S-1-15-2-1` and `S-1-15-2-2` are All Application Packages
/// and All Restricted Application Packages. Those groups are not one container.
#[must_use]
pub fn is_container_package_sid(sddl: &str) -> bool {
    let Some(rest) = sddl.strip_prefix("S-1-15-2-") else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') || rest.ends_with('-') {
        return false;
    }
    let mut rid_count = 0u32;
    for part in rest.split('-') {
        if part.is_empty()
            || !part.bytes().all(|byte| byte.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return false;
        }
        rid_count += 1;
    }
    rid_count >= 2
}

#[cfg(test)]
mod tests {
    use super::{bno_isolation_prefix, is_container_package_sid, BNO_ISOLATION_PREFIX_CHARS};

    #[test]
    fn prefix_is_one_mxc_component() {
        let nonce = [0xab; 16];
        let prefix = bno_isolation_prefix(&nonce);
        let text: String = prefix
            .iter()
            .take_while(|unit| **unit != 0)
            .map(|unit| char::from_u32(u32::from(*unit)).unwrap())
            .collect();
        assert_eq!(text, "MXCabababababababababababababababab");
        assert_eq!(text.len() + 1, 36);
        assert!(text.len() < BNO_ISOLATION_PREFIX_CHARS);
        assert!(!text.contains('\\'));
        assert!(!text.contains('/'));
        assert!(prefix[text.len()..].iter().all(|unit| *unit == 0));
    }

    #[test]
    fn different_nonces_do_not_share_a_prefix() {
        let mut first = [0u8; 16];
        let mut second = [0u8; 16];
        second[15] = 1;
        assert_ne!(bno_isolation_prefix(&first), bno_isolation_prefix(&second));
        first[0] = 1;
        assert_ne!(bno_isolation_prefix(&first), bno_isolation_prefix(&second));
    }

    #[test]
    fn package_sid_check_rejects_well_known_groups() {
        assert!(!is_container_package_sid(""));
        assert!(!is_container_package_sid("S-1-1-0"));
        assert!(!is_container_package_sid("S-1-5-18"));
        assert!(!is_container_package_sid("S-1-5-21-1-2-3-1001"));
        assert!(!is_container_package_sid("S-1-15-2-1"));
        assert!(!is_container_package_sid("S-1-15-2-2"));
        assert!(!is_container_package_sid("S-1-15-2-01-2"));
        assert!(!is_container_package_sid("S-1-15-3-1-2"));
        assert!(is_container_package_sid("S-1-15-2-111-222"));
        assert!(is_container_package_sid(
            "S-1-15-2-1863292447-292567789-2056933036-3428571917-2804216747-1332442306-1234567890-4242424242"
        ));
    }
}
