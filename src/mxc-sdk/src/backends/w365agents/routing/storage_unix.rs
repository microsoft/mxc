// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::{error, root_path, Identity, MxcError};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Component;

pub(crate) struct Directory {
    handle: File,
    parents: Vec<File>,
}

fn io_error(error_value: std::io::Error) -> MxcError {
    error("routing_state_io", error_value)
}

fn name(value: &std::ffi::OsStr) -> Result<CString, MxcError> {
    CString::new(value.as_bytes()).map_err(|_| error("routing_state_path", "NUL in state path"))
}

impl Directory {
    pub(crate) fn root(create: bool) -> Result<Option<Self>, MxcError> {
        let path = root_path()?;
        let components = path
            .components()
            .skip(1)
            .map(|component| match component {
                Component::Normal(value) => Ok(value),
                _ => Err(error(
                    "routing_state_path",
                    "unsupported directory component",
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let length = components.len();
        let directory = Self {
            handle: std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(Self::directory_flags() | Self::search_flag())
                .open("/")
                .map_err(io_error)?,
            parents: Vec::new(),
        };
        Self::walk(directory, &components, length - 1, length - 3, create)
    }

    pub(crate) fn session(
        &self,
        identity: &Identity,
        create: bool,
    ) -> Result<Option<Self>, MxcError> {
        let directory = Self {
            handle: self.handle.try_clone().map_err(io_error)?,
            parents: self
                .parents
                .iter()
                .map(File::try_clone)
                .collect::<Result<_, _>>()
                .map_err(io_error)?,
        };
        Self::walk(
            directory,
            &[identity.pool_id.as_ref(), identity.session_id.as_ref()],
            0,
            0,
            create,
        )
    }

    fn search_flag() -> i32 {
        #[cfg(target_os = "linux")]
        {
            libc::O_PATH
        }
        #[cfg(not(target_os = "linux"))]
        {
            libc::O_SEARCH
        }
    }

    fn directory_flags() -> i32 {
        libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
    }

    fn walk(
        mut directory: Self,
        components: &[&std::ffi::OsStr],
        private_from: usize,
        retain_from: usize,
        create: bool,
    ) -> Result<Option<Self>, MxcError> {
        for (index, component) in components.iter().enumerate() {
            let component = name(component)?;
            let private = index >= private_from;
            // All operations stay relative to held directory descriptors.
            let created = create
                && unsafe {
                    libc::mkdirat(directory.handle.as_raw_fd(), component.as_ptr(), 0o700)
                } == 0;
            if create
                && !created
                && std::io::Error::last_os_error().kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(io_error(std::io::Error::last_os_error()));
            }
            if created {
                #[cfg(feature = "test-support")]
                if private_from == 0 {
                    super::initialization_gate("MXC_W365_TEST_STATE_DIRECTORY_CREATE_GATE")?;
                }
                Self::repair_mode(&directory.handle, &component)?;
                #[cfg(feature = "test-support")]
                if private_from != 0 {
                    if let Some(gate) = std::env::var_os("MXC_W365_TEST_STATE_ROOT_CREATE_GATE") {
                        let gate = std::path::PathBuf::from(gate);
                        std::fs::write(gate.with_extension("ready"), []).map_err(io_error)?;
                        let deadline =
                            std::time::Instant::now() + std::time::Duration::from_secs(15);
                        while gate.try_exists().map_err(io_error)? {
                            if std::time::Instant::now() >= deadline {
                                return Err(error(
                                    "routing_state_io",
                                    "fixture root sync gate timed out",
                                ));
                            }
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                    }
                }
                Self::sync(&directory.handle, "parent")?;
            }
            let fd = unsafe {
                libc::openat(
                    directory.handle.as_raw_fd(),
                    component.as_ptr(),
                    Self::directory_flags()
                        | if private || created {
                            libc::O_RDONLY
                        } else {
                            Self::search_flag()
                        },
                )
            };
            if fd < 0 {
                let e = std::io::Error::last_os_error();
                return if !create && e.kind() == std::io::ErrorKind::NotFound {
                    Ok(None)
                } else {
                    Err(io_error(e))
                };
            }
            let handle = unsafe { File::from_raw_fd(fd) };
            let metadata = handle.metadata().map_err(io_error)?;
            // A private base entry can be an earlier incomplete creation only where
            // this caller can create entries. Search-only system ancestors are unrelated.
            if index >= retain_from
                || created
                || (metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.mode() & 0o077 == 0
                    && Self::can_create_in(&directory.handle)?)
            {
                directory
                    .parents
                    .push(directory.handle.try_clone().map_err(io_error)?);
            }
            directory.handle = handle;
            if private
                && (metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0)
            {
                return Err(error(
                    "routing_state_permissions",
                    "directory is not owner-only",
                ));
            }
            #[cfg(target_os = "macos")]
            {
                if created {
                    acl::clear(&directory.handle)?;
                }
                if private {
                    acl::validate(&directory.handle)?;
                }
            }
        }
        Ok(Some(directory))
    }

    fn repair_mode(parent: &File, component: &CString) -> Result<(), MxcError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            // O_PATH works even when umask removed owner read/search bits. Follow only
            // this pinned descriptor via procfs, not the replaceable directory name.
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    component.as_ptr(),
                    Self::directory_flags() | libc::O_PATH,
                )
            };
            if fd < 0 {
                return Err(io_error(std::io::Error::last_os_error()));
            }
            let handle = unsafe { File::from_raw_fd(fd) };
            if handle.metadata().map_err(io_error)?.uid() != unsafe { libc::geteuid() } {
                return Err(error(
                    "routing_state_permissions",
                    "new directory changed owner",
                ));
            }
            std::fs::set_permissions(
                format!("/proc/self/fd/{}", handle.as_raw_fd()),
                std::fs::Permissions::from_mode(0o700),
            )
            .map_err(io_error)
        }
        #[cfg(not(target_os = "linux"))]
        {
            if unsafe {
                libc::fchmodat(
                    parent.as_raw_fd(),
                    component.as_ptr(),
                    0o700,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(io_error(std::io::Error::last_os_error()));
            }
            Ok(())
        }
    }

    fn can_create_in(directory: &File) -> Result<bool, MxcError> {
        if unsafe {
            libc::faccessat(
                directory.as_raw_fd(),
                c".".as_ptr(),
                libc::W_OK | libc::X_OK,
                libc::AT_EACCESS,
            )
        } == 0
        {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EACCES | libc::EROFS) => Ok(false),
            _ => Err(io_error(error)),
        }
    }

    fn sync(handle: &File, phase: &str) -> Result<(), MxcError> {
        #[cfg(feature = "test-support")]
        if let Ok(value) = std::env::var("MXC_W365_TEST_STATE_SYNC_FAIL") {
            let target = value.strip_prefix("parent:");
            let matches_parent = if phase == "parent" {
                target
                    .map(|path| {
                        let target = std::fs::metadata(path).map_err(io_error)?;
                        let held = handle.metadata().map_err(io_error)?;
                        Ok::<_, MxcError>(target.dev() == held.dev() && target.ino() == held.ino())
                    })
                    .transpose()?
                    .unwrap_or(false)
            } else {
                false
            };
            if value == "1" || value.split(',').any(|value| value == phase) || matches_parent {
                return Err(error(
                    "routing_state_io",
                    format!("fixture {phase} directory sync failure"),
                ));
            }
        }
        // Search-only descriptors cannot be synced; reopen the held directory, not its path.
        let fd = unsafe {
            libc::openat(
                handle.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        unsafe { File::from_raw_fd(fd) }
            .sync_all()
            .map_err(|e| error("routing_state_io", format!("{phase} directory sync: {e}")))
    }

    fn file(&self, value: &str, flags: i32) -> Result<Option<File>, MxcError> {
        self.open_file(value, flags, false)
    }

    fn open_file(
        &self,
        value: &str,
        flags: i32,
        existing_lock: bool,
    ) -> Result<Option<File>, MxcError> {
        let component = name(value.as_ref())?;
        let fd = unsafe {
            libc::openat(
                self.handle.as_raw_fd(),
                component.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                0o600,
            )
        };
        if fd < 0 {
            let error_value = std::io::Error::last_os_error();
            if existing_lock && error_value.kind() == std::io::ErrorKind::AlreadyExists {
                return self.file(value, libc::O_RDWR);
            }
            return if error_value.kind() == std::io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(io_error(error_value))
            };
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if flags & libc::O_EXCL != 0 {
            #[cfg(feature = "test-support")]
            super::namespace_initialization_gate(value)?;
            if unsafe { libc::fchmod(fd, 0o600) } != 0 {
                return Err(io_error(std::io::Error::last_os_error()));
            }
            #[cfg(target_os = "macos")]
            acl::clear(&file)?;
        }
        let metadata = file.metadata().map_err(io_error)?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(error(
                "routing_state_permissions",
                "file is not a private regular file",
            ));
        }
        #[cfg(target_os = "macos")]
        acl::validate(&file)?;
        Ok(Some(file))
    }

    pub(crate) fn read(&self, name: &str) -> Result<Option<File>, MxcError> {
        self.file(name, libc::O_RDONLY)
    }

    pub(crate) fn create(&self, name: &str) -> Result<File, MxcError> {
        // Existing routing entries may belong to a creator whose parent sync failed or is pending.
        for parent in &self.parents {
            Self::sync(parent, "parent")?;
        }
        self.file(name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?
            .ok_or_else(|| error("routing_state_write", "temporary file parent is missing"))
    }

    pub(crate) fn lock(&self, name: &str, exclusive: bool, wait: bool) -> Result<File, MxcError> {
        let file = match self.file(name, libc::O_RDWR)? {
            Some(file) => file,
            None => self
                .open_file(name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, true)?
                .ok_or_else(|| error("routing_state_lock", "lock parent is missing"))?,
        };
        super::lock_file(file, exclusive, wait)
    }

    pub(crate) fn reclaim(
        self,
        root: &Self,
        identity: &Identity,
        lock: File,
    ) -> Result<(), MxcError> {
        let pool_name = name(identity.pool_id.as_ref())?;
        let session_name = name(identity.session_id.as_ref())?;
        let fd = unsafe {
            libc::openat(
                root.handle.as_raw_fd(),
                pool_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        let pool = unsafe { File::from_raw_fd(fd) };
        // The caller holds the namespace exclusively; no opener can retain the old lock.
        drop(lock);
        self.remove("connection.lock")?;
        if unsafe { libc::unlinkat(pool.as_raw_fd(), session_name.as_ptr(), libc::AT_REMOVEDIR) }
            != 0
        {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        Self::sync(&pool, "removal")?;
        let result = unsafe {
            libc::unlinkat(
                root.handle.as_raw_fd(),
                pool_name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        };
        if result != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOTEMPTY) {
                return Err(io_error(e));
            }
        }
        Self::sync(&root.handle, "removal")
    }

    pub(crate) fn publish(&self, source: &str, destination: &str) -> Result<(), MxcError> {
        let source = name(source.as_ref())?;
        let destination = name(destination.as_ref())?;
        let result = unsafe {
            libc::renameat(
                self.handle.as_raw_fd(),
                source.as_ptr(),
                self.handle.as_raw_fd(),
                destination.as_ptr(),
            )
        };
        if result != 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        self.confirm_publication()
    }

    pub(crate) fn confirm_publication(&self) -> Result<(), MxcError> {
        Self::sync(&self.handle, "publication")
    }

    pub(crate) fn remove(&self, value: &str) -> Result<(), MxcError> {
        let phase = if value.starts_with("connection.") && value.ends_with(".tmp") {
            "temporary cleanup"
        } else {
            "removal"
        };
        let value = name(value.as_ref())?;
        if unsafe { libc::unlinkat(self.handle.as_raw_fd(), value.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(io_error(e));
            }
        }
        Self::sync(&self.handle, phase)
    }
}

#[cfg(target_os = "macos")]
mod acl {
    use super::{error, io_error, AsRawFd, File, MetadataExt, MxcError};
    use libc::{c_int, c_void};
    use std::ptr::NonNull;

    const ACL_TYPE_EXTENDED: c_int = 0x100;
    const ACL_FIRST_ENTRY: c_int = 0;

    // Darwin's <sys/acl.h> APIs are not exposed by the libc crate.
    unsafe extern "C" {
        fn acl_init(count: c_int) -> *mut c_void;
        fn acl_free(acl: *mut c_void) -> c_int;
        fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
        fn acl_set_fd_np(fd: c_int, acl: *mut c_void, kind: c_int) -> c_int;
        fn acl_get_entry(acl: *mut c_void, id: c_int, entry: *mut *mut c_void) -> c_int;
    }

    struct Acl(NonNull<c_void>);

    impl Drop for Acl {
        fn drop(&mut self) {
            // This allocation belongs to libc, and entries borrow it only within validate.
            unsafe { acl_free(self.0.as_ptr()) };
        }
    }

    pub(super) fn clear(file: &File) -> Result<(), MxcError> {
        if file.metadata().map_err(io_error)?.uid() != unsafe { libc::geteuid() } {
            return Err(error(
                "routing_state_permissions",
                "new state object is not owned by the current user",
            ));
        }
        let acl = Acl(NonNull::new(unsafe { acl_init(0) })
            .ok_or_else(|| io_error(std::io::Error::last_os_error()))?);
        // Change only the newly created object held by this descriptor.
        if unsafe { acl_set_fd_np(file.as_raw_fd(), acl.0.as_ptr(), ACL_TYPE_EXTENDED) } != 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(super) fn validate(file: &File) -> Result<(), MxcError> {
        let raw = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
        let Some(acl) = NonNull::new(raw).map(Acl) else {
            let error = std::io::Error::last_os_error();
            // With a valid descriptor, ENOENT means the object has no extended ACL.
            return if error.raw_os_error() == Some(libc::ENOENT) {
                Ok(())
            } else {
                Err(io_error(error))
            };
        };
        let mut entry = std::ptr::null_mut();
        if unsafe { acl_get_entry(acl.0.as_ptr(), ACL_FIRST_ENTRY, &mut entry) } == 0 {
            return Err(error(
                "routing_state_permissions",
                "private state objects must not have extended ACL entries",
            ));
        }
        let error = std::io::Error::last_os_error();
        // Darwin reports EINVAL when an ACL has no first entry.
        if error.raw_os_error() == Some(libc::EINVAL) {
            Ok(())
        } else {
            Err(io_error(error))
        }
    }
}
