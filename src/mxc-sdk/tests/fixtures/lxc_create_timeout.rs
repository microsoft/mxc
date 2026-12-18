// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Used to verify platform_support for lxc exits after 20 seconds.
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("5.0.3");
    } else {
        let executable = std::env::current_exe().expect("locate the timeout fixture");
        std::fs::write(
            executable.with_extension("pid"),
            std::process::id().to_string(),
        )
        .expect("record the timeout fixture process");
        std::thread::sleep(std::time::Duration::from_secs(22));
        std::fs::write(executable.with_extension("completed"), b"")
            .expect("record completion of the full 22-second sleep");
    }
}
