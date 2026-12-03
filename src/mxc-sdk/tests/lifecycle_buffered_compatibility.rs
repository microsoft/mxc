// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[test]
fn buffered_lifecycle_compatibility_names_return_the_same_error() {
    let buffered = mxc_sdk::__ffi::execute_lifecycle_buffered_json("not json", false)
        .err()
        .expect("invalid JSON must fail");
    let compatible = mxc_sdk::__ffi::execute_lifecycle_capture_json("not json", false)
        .err()
        .expect("invalid JSON must fail");
    assert_eq!(buffered, compatible);

    let buffered = mxc_sdk::mxc_engine::exec_state_aware_buffered_json("not json", false)
        .err()
        .expect("invalid JSON must fail");
    let compatible = mxc_sdk::mxc_engine::exec_state_aware_capture_json("not json", false)
        .err()
        .expect("invalid JSON must fail");
    assert_eq!(buffered, compatible);
}
