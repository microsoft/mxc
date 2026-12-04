// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::Write;
use std::process::Command;

pub fn enabled() -> bool {
    let opted_in = std::env::var("MXC_PLATFORM_SUPPORT_HOST_TESTS").as_deref() == Ok("1");

    if cfg!(target_os = "linux") && opted_in {
        let uid = Command::new("id")
            .arg("-u")
            .output()
            .expect("read the effective UID before running host-changing tests");
        assert!(
            uid.status.success(),
            "id -u failed before host-changing tests: {}",
            String::from_utf8_lossy(&uid.stderr)
        );
        if uid.stdout == b"0\n" {
            return true;
        }
    }

    writeln!(
        std::io::stderr(),
        "SKIP: Linux platform-support tests require MXC_PLATFORM_SUPPORT_HOST_TESTS=1 and root on Linux."
    )
    .expect("write the host-changing test skip reason");
    false
}
