// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::Write;

pub fn enabled() -> bool {
    let opted_in = std::env::var("ENABLE_HOST_CHANGING_TESTS").as_deref() == Ok("1");

    if cfg!(target_os = "linux") && opted_in {
        return true;
    }

    writeln!(
        std::io::stderr(),
        "SKIP: Linux platform-support tests require ENABLE_HOST_CHANGING_TESTS=1 on Linux."
    )
    .expect("write the host-changing test skip reason");
    false
}
