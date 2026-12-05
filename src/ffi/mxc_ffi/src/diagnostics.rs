// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;

/// Parse a verbose capture document without performing file I/O or backend work.
///
/// Successful output contains normalized JSON with decimal-string counters.
/// Release it with [`mxc_string_free`], and error detail with [`mxc_error_detail_free`].
///
/// # Safety
/// - `document_json_utf8` must be null or a valid NUL-terminated C string.
/// - `out_json` must point to fresh writable pointer-sized storage.
/// - `error` must be null or point to fresh writable [`MxcErrorDetail`] storage.
#[no_mangle]
pub unsafe extern "C" fn mxc_parse_verbose_logging_document_json(
    document_json_utf8: *const c_char,
    out_json: *mut *mut c_char,
    error: *mut MxcErrorDetail,
) -> i32 {
    if !out_json.is_null() {
        // SAFETY: the caller guarantees writable pointer-sized storage.
        unsafe { *out_json = ptr::null_mut() };
    }
    if !error.is_null() {
        // SAFETY: the caller guarantees fresh writable detail storage.
        unsafe { ptr::write(error, MxcErrorDetail::none()) };
    }
    if out_json.is_null() {
        return MXC_STATUS_NULL_ARGUMENT;
    }
    let outcome = catch_unwind(|| {
        if document_json_utf8.is_null() {
            return Err((
                MXC_STATUS_NULL_ARGUMENT,
                MxcErrorDetail::from_message("verbose logging JSON pointer is null"),
            ));
        }
        // SAFETY: the entry point requires a valid C string, borrowed synchronously.
        let json = unsafe { cstr_to_str(document_json_utf8) }.ok_or_else(|| {
            (
                MXC_STATUS_INVALID_UTF8,
                MxcErrorDetail::from_message("verbose logging JSON is not UTF-8"),
            )
        })?;
        mxc_sdk::__ffi::parse_verbose_logging_document_json(json)
            .map(|output| alloc_cstring(output.as_bytes()))
            .map_err(json_error)
    })
    .unwrap_or_else(|panic| {
        report_panic("mxc_parse_verbose_logging_document_json", &*panic);
        Err((
            MXC_STATUS_PANIC,
            MxcErrorDetail::from_message("the mxc diagnostics reader panicked"),
        ))
    });
    write_json_outcome(outcome, out_json, error)
}
