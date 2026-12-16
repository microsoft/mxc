// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::{error, root_path, Identity, MxcError};
use crate::mxc_common::filesystem_security::{
    lock_owner_only_directory_path, open_owner_only_directory_path, owner_is_current_user,
    set_current_user_owner, set_owner_only_dacl, LockedDirectoryPath,
};
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

pub(crate) struct Directory(LockedDirectoryPath);

fn failure(value: impl std::fmt::Display) -> MxcError {
    error("routing_state_io", value)
}

impl Directory {
    fn check_owner(directory: &LockedDirectoryPath, create: bool) -> Result<(), MxcError> {
        if create {
            set_current_user_owner(directory.path()).map_err(failure)
        } else if owner_is_current_user(directory.path()).map_err(failure)? {
            Ok(())
        } else {
            Err(error(
                "routing_state_permissions",
                "directory is not owned by the current user",
            ))
        }
    }

    pub(crate) fn root(create: bool) -> Result<Option<Self>, MxcError> {
        let root = root_path()?;
        if !create && !root.try_exists().map_err(failure)? {
            return Ok(None);
        }
        let base = root
            .ancestors()
            .nth(3)
            .ok_or_else(|| failure("invalid state root"))?;
        // root_path canonicalized the trusted existing prefix. Create only its absent
        // tail with relative, no-reparse opens, just like the protected hierarchy.
        let existing = base
            .ancestors()
            .find_map(|ancestor| match ancestor.try_exists() {
                Ok(true) => Some(Ok(ancestor)),
                Ok(false) => None,
                Err(e) => Some(Err(failure(e))),
            })
            .transpose()?
            .ok_or_else(|| failure("state base has no existing ancestor"))?;
        let mut components: Vec<_> = base
            .strip_prefix(existing)
            .map_err(failure)?
            .iter()
            .collect();
        let private_from = components.len() + 2;
        components.extend(["Microsoft", "MXC", "w365"].map(std::ffi::OsStr::new));
        let open = if create {
            lock_owner_only_directory_path
        } else {
            open_owner_only_directory_path
        };
        let directory = open(existing, &components, private_from).map_err(failure)?;
        Self::check_owner(&directory, create)?;
        Ok(Some(Self(directory)))
    }

    pub(crate) fn session(
        &self,
        identity: &Identity,
        create: bool,
    ) -> Result<Option<Self>, MxcError> {
        let path = self
            .0
            .path()
            .join(&identity.pool_id)
            .join(&identity.session_id);
        if !create && !path.try_exists().map_err(failure)? {
            return Ok(None);
        }
        let open = if create {
            lock_owner_only_directory_path
        } else {
            open_owner_only_directory_path
        };
        let pool = open(self.0.path(), &[identity.pool_id.as_ref()], 0).map_err(failure)?;
        Self::check_owner(&pool, create)?;
        let directory = open(pool.path(), &[identity.session_id.as_ref()], 0).map_err(failure)?;
        Self::check_owner(&directory, create)?;
        Ok(Some(Self(directory)))
    }

    fn file(&self, name: &str, create: bool, write: bool) -> Result<Option<File>, MxcError> {
        let path = self.0.path().join(name);
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(write)
            .create_new(create)
            .share_mode(
                FILE_SHARE_READ.0
                    | if name.ends_with(".lock") {
                        FILE_SHARE_WRITE.0
                    } else {
                        0
                    },
            )
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
        let file = match options.open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e)
                if create
                    && name.ends_with(".lock")
                    && e.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                return self.file(name, false, true);
            }
            Err(e) => return Err(failure(e)),
        };
        if create {
            #[cfg(feature = "test-support")]
            super::namespace_initialization_gate(name)?;
            set_owner_only_dacl(&path, false).map_err(failure)?;
            set_current_user_owner(&path).map_err(failure)?;
        }
        let metadata = file.metadata().map_err(failure)?;
        if !metadata.is_file()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
            || !owner_is_current_user(&path).map_err(failure)?
            || !crate::mxc_common::filesystem_security::file_is_owner_only(&file, &path)
                .map_err(failure)?
        {
            return Err(error("routing_state_permissions", "file is not owner-only"));
        }
        Ok(Some(file))
    }

    pub(crate) fn read(&self, name: &str) -> Result<Option<File>, MxcError> {
        self.file(name, false, false)
    }

    pub(crate) fn create(&self, name: &str) -> Result<File, MxcError> {
        self.file(name, true, true)?
            .ok_or_else(|| failure("temporary file parent is missing"))
    }

    pub(crate) fn lock(&self, name: &str, exclusive: bool, wait: bool) -> Result<File, MxcError> {
        let file = match self.file(name, false, true)? {
            Some(file) => file,
            None => self.create(name)?,
        };
        super::lock_file(file, exclusive, wait)
    }

    pub(crate) fn reclaim(
        self,
        root: &Self,
        identity: &Identity,
        lock: File,
    ) -> Result<(), MxcError> {
        let pool = open_owner_only_directory_path(root.0.path(), &[identity.pool_id.as_ref()], 0)
            .map_err(failure)?;
        let session_path = self.0.path().to_path_buf();
        drop(lock);
        self.remove("connection.lock")?;
        // Directory handles deliberately disallow delete sharing. Retain the parent
        // while closing every session handle, then close the pool before removing it.
        drop(self);
        std::fs::remove_dir(session_path).map_err(failure)?;
        let pool_path = pool.path().to_path_buf();
        drop(pool);
        match std::fs::remove_dir(pool_path) {
            Ok(()) => Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::DirectoryNotEmpty
                    || e.raw_os_error()
                        == Some(windows::Win32::Foundation::ERROR_SHARING_VIOLATION.0 as i32) =>
            {
                Ok(())
            }
            Err(e) => Err(failure(e)),
        }
    }
    pub(crate) fn publish(&self, source: &str, destination: &str) -> Result<(), MxcError> {
        let wide = |name: &str| {
            self.0
                .path()
                .join(name)
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect::<Vec<_>>()
        };
        let source = wide(source);
        let destination = wide(destination);
        unsafe {
            MoveFileExW(
                PCWSTR(source.as_ptr()),
                PCWSTR(destination.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        }
        .map_err(failure)
    }

    pub(crate) fn remove(&self, name: &str) -> Result<(), MxcError> {
        match std::fs::remove_file(self.0.path().join(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(failure(e)),
        }
    }

    pub(crate) fn confirm_publication(&self) -> Result<(), MxcError> {
        // MoveFileExW above publishes with WRITE_THROUGH; there is no deferred
        // directory-sync failure for a matching Windows record to recover from.
        Ok(())
    }
}
