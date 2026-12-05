// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::ffi::{CStr, CString};

const NETWORK: &str = include_str!("../../../mxc-sdk/tests/fixtures/diagnostics/verbose-v5.json");

#[test]
fn diagnostics_ffi_initializes_outputs_and_owns_results_and_errors() {
    let invalid_utf8 = [0xffu8, 0];
    let malformed = CString::new("INPUT_SECRET_MARKER").unwrap();
    for (input, expected) in [
        (ptr::null(), MXC_STATUS_NULL_ARGUMENT),
        (invalid_utf8.as_ptr().cast(), MXC_STATUS_INVALID_UTF8),
        (malformed.as_ptr(), MXC_STATUS_MALFORMED_REQUEST),
    ] {
        let mut output = ptr::dangling_mut();
        let mut error = MxcErrorDetail::none();
        let status =
            unsafe { mxc_parse_verbose_logging_document_json(input, &mut output, &mut error) };
        assert_eq!(status, expected);
        assert!(output.is_null());
        let message = unsafe { CStr::from_ptr(error.message_utf8) }
            .to_str()
            .unwrap();
        assert!(!message.contains("INPUT_SECRET_MARKER"));
        unsafe {
            mxc_error_detail_free(&mut error);
            mxc_error_detail_free(&mut error);
        }
        assert!(error.message_utf8.is_null());
        assert_eq!(
            unsafe { mxc_parse_verbose_logging_document_json(input, &mut output, ptr::null_mut()) },
            expected,
        );
    }
    let mut error = MxcErrorDetail::none();
    assert_eq!(
        unsafe {
            mxc_parse_verbose_logging_document_json(ptr::null(), ptr::null_mut(), &mut error)
        },
        MXC_STATUS_NULL_ARGUMENT,
    );
    assert!(error.message_utf8.is_null());

    let input = CString::new(NETWORK).unwrap();
    for _ in 0..3 {
        let mut output = ptr::null_mut();
        let status = unsafe {
            mxc_parse_verbose_logging_document_json(input.as_ptr(), &mut output, &mut error)
        };
        assert_eq!(status, MXC_STATUS_SUCCESS);
        assert!(error.message_utf8.is_null());
        let json = unsafe { CStr::from_ptr(output) }.to_str().unwrap();
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(value["signatures"][0]["count"], "9007199254740993");
        assert_eq!(value["summary"]["totalOccurrences"], "18446744073709551615");
        assert_eq!(value["summary"]["overflowOccurrences"], "9007199254740993");
        assert_eq!(
            value["summary"]["actionableOverflowOccurrences"],
            "18446744073709551615"
        );
        assert_eq!(
            value["signatures"][0]["signature"]["reason"],
            "intentionalNetworkPolicyDeny"
        );
        unsafe { mxc_string_free(output) };
    }
}

#[test]
fn diagnostics_ffi_does_not_expose_untrusted_parser_error_text() {
    let marker = "UNTRUSTED_DIAGNOSTIC";
    let control = serde_json::to_string(&format!("{marker}\n\u{1b}[31m")).unwrap();
    let oversized_name = format!("{marker}{}", "x".repeat(1024 * 1024));
    for json in [
        NETWORK.replacen("\"intentionalNetworkPolicyDeny\"", &control, 1),
        NETWORK.replacen("\"version\"", &format!("\"{oversized_name}\""), 1),
    ] {
        let input = CString::new(json).unwrap();
        let mut output = ptr::dangling_mut();
        let mut error = MxcErrorDetail::none();
        let status = unsafe {
            mxc_parse_verbose_logging_document_json(input.as_ptr(), &mut output, &mut error)
        };
        assert_eq!(status, MXC_STATUS_MALFORMED_REQUEST);
        assert!(output.is_null());
        let message = unsafe { CStr::from_ptr(error.message_utf8) }.to_bytes();
        assert!(message.len() <= 512);
        assert!(message.iter().all(|byte| (0x20..=0x7e).contains(byte)));
        assert!(!std::str::from_utf8(message).unwrap().contains(marker));
        assert!(error.operation_utf8.is_null());
        assert!(error.native_code_utf8.is_null());
        assert!(error.remediation_utf8.is_null());
        assert!(error.details_json_utf8.is_null());
        unsafe { mxc_error_detail_free(&mut error) };
    }
}
