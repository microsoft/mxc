// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::os::fd::RawFd;

use nix::fcntl::{fcntl, FcntlArg, FdFlag};

pub(crate) fn set_cloexec(fd: RawFd) -> nix::Result<()> {
    let flags = FdFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFD)?);
    fcntl(fd, FcntlArg::F_SETFD(flags | FdFlag::FD_CLOEXEC))?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) enum FdState {
    Open,
    Closed,
}

/// Walk the child's descriptors after fork without allocating or taking locks.
#[cfg(target_os = "linux")]
pub(crate) fn for_each_open_fd(
    mut visit: impl FnMut(RawFd) -> nix::Result<FdState>,
) -> nix::Result<()> {
    use std::ffi::CStr;
    use std::mem::offset_of;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use nix::errno::Errno;
    use nix::fcntl::{open, AtFlags, OFlag};
    use nix::sys::stat::{fstatat, Mode};
    use nix::unistd::{lseek, Whence};

    const RECORD_LENGTH: usize = offset_of!(libc::dirent64, d_reclen);
    const NAME: usize = offset_of!(libc::dirent64, d_name);

    let directory = open(
        c"/proc/self/fd",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;

    // SAFETY: open returned a new descriptor owned by this walk.
    let directory = unsafe { OwnedFd::from_raw_fd(directory) };
    let mut listing = [0_u8; 1024];
    loop {
        // SAFETY: the buffer is writable for the byte count passed to getdents64.
        let length = Errno::result(unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                directory.as_raw_fd(),
                listing.as_mut_ptr(),
                listing.len(),
            )
        })?;
        if length == 0 {
            return Ok(());
        }

        let mut closed = false;
        let mut entries = &listing[..length as usize];
        while !entries.is_empty() {
            // Each directory record includes its name and padding in its length.
            let size = u16::from_ne_bytes([entries[RECORD_LENGTH], entries[RECORD_LENGTH + 1]]);
            let (entry, rest) = entries
                .split_at_checked(usize::from(size))
                .ok_or(Errno::EIO)?;
            entries = rest;
            let name = CStr::from_bytes_until_nul(entry.get(NAME..).ok_or(Errno::EIO)?)
                .map_err(|_| Errno::EIO)?;
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let fd = name
                .to_str()
                .ok()
                .and_then(|name| name.parse::<RawFd>().ok())
                .ok_or(Errno::EIO)?;
            if fd == directory.as_raw_fd() {
                continue;
            }
            match visit(fd) {
                Ok(FdState::Open) => {}
                Ok(FdState::Closed) => closed = true,

                // A syscall filter can return EBADF for a descriptor that is still open.
                Err(Errno::EBADF) => {
                    let link = fstatat(
                        Some(directory.as_raw_fd()),
                        name,
                        AtFlags::AT_SYMLINK_NOFOLLOW,
                    );
                    match link {
                        Err(Errno::ENOENT) => closed = true,
                        Ok(_) => return Err(Errno::EBADF),
                        Err(error) => return Err(error),
                    }
                }
                Err(error) => return Err(error),
            }
        }

        // Closing descriptors changes the listing, but changing their flags does not.
        if closed {
            lseek(directory.as_raw_fd(), 0, Whence::SeekSet)?;
        }
    }
}
