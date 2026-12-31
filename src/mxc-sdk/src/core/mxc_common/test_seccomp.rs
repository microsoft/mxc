// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io;

use nix::errno::Errno;

/// Return the specified error for this syscall in every thread of the test subprocess.
pub(crate) fn deny_syscall(syscall: libc::c_long, error: Errno) -> io::Result<()> {
    let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };

    // Load the syscall number and skip the error return for every other syscall.
    let program = [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            1,
            syscall as u32,
        ),
        instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            libc::SECCOMP_RET_ERRNO | error as u32,
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };

    // SAFETY: the filter and the program it points to outlive the call, which copies them.
    let installed = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &filter as *const libc::sock_fprog,
        )
    };
    match installed {
        0 => Ok(()),
        -1 => Err(io::Error::last_os_error()),

        // TSYNC returns the ID of a thread that could not accept the filter.
        _ => Err(io::ErrorKind::ResourceBusy.into()),
    }
}
