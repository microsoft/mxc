// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
//
// Fuzz the external request boundary for Bubblewrap procfs selection.
// External JSON must never be able to set the internal `mount_procfs` field
// regardless of what environment variables appear in `process.env`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mxc_sdk::mxc_common::config_parser::load_mxc_request_from_json;
use mxc_sdk::mxc_common::logger::{Logger, Mode};
use mxc_sdk::mxc_common::state_aware_request::MxcRequest;

fuzz_target!(|data: &[u8]| {
    let Ok(json) = std::str::from_utf8(data) else {
        return;
    };
    let mut logger = Logger::new(Mode::Buffer);
    if let Ok(MxcRequest::OneShot(request)) = load_mxc_request_from_json(json, &mut logger) {
        assert_eq!(request.mount_procfs, None);
    }
});
