// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Used to verify platform_support times out a stalled bwrap workload.
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("bubblewrap 0.5.0");
    } else {
        let executable = std::env::current_exe().expect("locate the timeout fixture");
        std::fs::write(
            executable.with_extension("pid"),
            std::process::id().to_string(),
        )
        .expect("record the timeout fixture process");
        #[cfg(target_os = "linux")]
        {
            use std::io::{Read, Write};

            let arguments: Vec<_> = std::env::args().collect();
            let argument = |flag: &str| {
                arguments
                    .windows(2)
                    .find(|pair| pair[0] == flag)
                    .expect("MXC must supply the Bubblewrap startup arguments")[1]
                    .as_str()
            };
            let mut info = std::fs::OpenOptions::new()
                .write(true)
                .open(format!("/proc/self/fd/{}", argument("--info-fd")))
                .expect("open the Bubblewrap child-information pipe");
            let mut gate = std::fs::File::open(format!("/proc/self/fd/{}", argument("--block-fd")))
                .expect("open the Bubblewrap workload startup gate");
            let namespace = std::fs::File::open(format!("/proc/self/fd/{}", argument("--userns")))
                .expect("open the Bubblewrap workload user namespace");
            let mut started = std::fs::File::create(executable.with_extension("started"))
                .expect("create the workload-started marker");

            // SAFETY: this standalone fixture is single-threaded when it forks.
            match unsafe { nix::unistd::fork() }.expect("start the workload fixture") {
                nix::unistd::ForkResult::Parent { child } => {
                    writeln!(info, r#"{{"child-pid":{child}}}"#)
                        .expect("publish the Bubblewrap child process ID");
                    assert_eq!(
                        nix::sys::wait::waitpid(child, None)
                            .expect("wait for the workload fixture"),
                        nix::sys::wait::WaitStatus::Exited(child, 0),
                        "the workload fixture failed before completing its sleep"
                    );
                }
                nix::unistd::ForkResult::Child => {
                    nix::sched::setns(&namespace, nix::sched::CloneFlags::CLONE_NEWUSER)
                        .expect("enter the Bubblewrap workload user namespace");
                    nix::unistd::setgid(nix::unistd::Gid::from_raw(
                        argument("--gid").parse().expect("read the workload GID"),
                    ))
                    .expect("set the Bubblewrap workload GID");
                    nix::unistd::setuid(nix::unistd::Uid::from_raw(
                        argument("--uid").parse().expect("read the workload UID"),
                    ))
                    .expect("set the Bubblewrap workload UID");
                    nix::sys::prctl::set_no_new_privs()
                        .expect("prevent the workload from gaining privileges");

                    let header = [0x2008_0522_u32, 0];
                    let capabilities = [0_u32; 6];

                    // SAFETY: capset reads a version-3 header and two zeroed capability records.
                    let capset_result = unsafe {
                        libc::syscall(libc::SYS_capset, header.as_ptr(), capabilities.as_ptr())
                    };
                    assert_eq!(
                        capset_result,
                        0,
                        "clear the workload capabilities: {}",
                        std::io::Error::last_os_error()
                    );

                    gate.read_exact(&mut [0])
                        .expect("wait for MXC to release the workload");
                    started
                        .write_all(b"started")
                        .expect("record that the workload was released");
                    std::thread::sleep(std::time::Duration::from_secs(62));
                    std::process::exit(0);
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        std::thread::sleep(std::time::Duration::from_secs(62));

        std::fs::write(executable.with_extension("completed"), b"")
            .expect("record completion of the full 62-second sleep");
    }
}
