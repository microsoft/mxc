// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::{self, ErrorKind};
use std::time::{Duration, Instant};

pub fn observe_workload_timeout(mut try_wait: impl FnMut() -> io::Result<Option<i32>>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match try_wait() {
            Err(error) if error.kind() == ErrorKind::TimedOut => return,
            Ok(None) => {
                assert!(Instant::now() < deadline, "workload did not time out");
                std::thread::sleep(Duration::from_millis(1));
            }
            result => panic!("expected a workload timeout, got {result:?}"),
        }
    }
}

pub fn assert_one_test_passed(output: std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed"),
        "fixture exited {}:\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn deny_syscall(syscall: libc::c_long) {
    filter_syscall(syscall, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
}

pub fn filter_syscall(syscall: libc::c_long, action: u32) {
    let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };
    let program = [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            1,
            syscall as u32,
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, action),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };

    // SAFETY: seccomp copies the filter and its initialized instructions.
    let installed = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &filter as *const libc::sock_fprog,
        )
    };
    assert_eq!(installed, 0, "{}", io::Error::last_os_error());
}
