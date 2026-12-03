// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::Write;
use std::process::Command;

pub fn enabled() -> bool {
    let ci = std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
        || std::env::var("TF_BUILD").as_deref() == Ok("True");

    if ci {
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
        "SKIP: Linux platform-support tests change the host and require root in CI."
    )
    .expect("write the host-changing test skip reason");
    false
}
