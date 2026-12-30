// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::close_nonstandard_fds_on_exec;
use crate::mxc_common::test_seccomp::deny_syscall;
use nix::errno::Errno;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::Command;

#[test]
fn lxc_tools_inherit_only_standard_streams_on_older_kernels() -> io::Result<()> {
    const INPUT: &[u8] = b"from stdin\n";

    for error in [Errno::ENOSYS, Errno::EINVAL] {
        let (stdin, mut writer) = io::pipe()?;
        writer.write_all(INPUT)?;
        drop(writer);

        let mut command = Command::new("/bin/sh");

        // List the shell's descriptors to exclude the directory opened by ls.
        command.env_clear().stdin(stdin).args([
            "-ec",
            r#"read -r line; /bin/ls -1 /proc/$$/fd; printf '%s\n' "$line" >&2"#,
        ]);

        // SAFETY: The child uses only stack storage and system calls before exec.
        unsafe {
            command.pre_exec(move || {
                for _ in 0..128 {
                    nix::unistd::dup(libc::STDIN_FILENO)?;
                }
                nix::sys::prctl::set_no_new_privs()?;
                deny_syscall(libc::SYS_close_range, error)?;
                close_nonstandard_fds_on_exec()
            });
        }

        let output = command
            .output()
            .unwrap_or_else(|err| panic!("could not launch with close_range={error:?}: {err}"));
        assert!(
            output.status.success() && output.stdout == b"0\n1\n2\n" && output.stderr == INPUT,
            "close_range={error:?}: expected only descriptors 0, 1, and 2 on stdout \
             and the input line on stderr, got {output:?}"
        );
    }
    Ok(())
}
