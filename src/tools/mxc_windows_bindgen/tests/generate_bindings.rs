// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::path::Path;

#[test]
fn generate_bindings() {
    let filters = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = filters.join("../../..");
    windows_bindgen::builder()
        .filter_file(filters.join("runtime.txt"))
        .output(root.join("src/mxc-sdk/src/windows/bindings.rs"))
        .write();
    windows_bindgen::builder()
        .filter_file(filters.join("build.txt"))
        .dead_code()
        .output(root.join("src/mxc-sdk/build/windows/bindings.rs"))
        .write();
    windows_bindgen::builder()
        .filter_file(filters.join("isolation-session.txt"))
        .output(root.join("src/mxc-sdk/src/backends/isolation_session/bindings/bindings.rs"))
        .write();
    windows_bindgen::builder()
        .filter_file(filters.join("test-proxy.txt"))
        .dead_code()
        .output(root.join("src/testing/wxc_test_proxy/src/windows/bindings.rs"))
        .write();
}
