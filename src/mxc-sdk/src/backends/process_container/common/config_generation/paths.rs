// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::fs;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
};

use crate::mxc_common::filesystem_canonical::{
    canonicalize_allowing_absent_tail, canonicalize_path, PathCanonical,
};
use crate::process_container_common::policy_restriction::literal_path;

pub(super) fn local_literal(path: &str) -> Option<String> {
    if path.len() > 32_767 {
        return None;
    }
    let literal = literal_path(path).ok()?;
    if !literal.is_ascii()
        || literal.starts_with('\\')
        || literal.contains(['<', '>', '"', '|', '~'])
    {
        return None;
    }
    for part in literal[3..].split('\\') {
        let name = part.split('.').next()?.trim_end().to_ascii_uppercase();
        if matches!(
            name.as_str(),
            "CON" | "NUL" | "PRN" | "AUX" | "CONIN$" | "CONOUT$"
        ) || (name.len() == 4
            && (name.starts_with("COM") || name.starts_with("LPT"))
            && name.as_bytes()[3].is_ascii_digit())
        {
            return None;
        }
    }
    Some(literal)
}

fn ordinary_components(path: &str, allow_missing: bool) -> bool {
    let root = [path.as_bytes()[0] as u16, b':' as u16, b'\\' as u16, 0];
    // Only inspect fixed local drives; a capture is not authority to contact a network share.
    if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != 3 {
        return false;
    }
    for part in Path::new(path)
        .ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        match fs::symlink_metadata(part) {
            Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0 => (),
            Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => break,
            _ => return false,
        }
    }
    true
}

pub(super) fn policy_path_key(path: &str) -> Option<String> {
    let literal = local_literal(path)?;
    if !ordinary_components(&literal, true) {
        return None;
    }
    match canonicalize_allowing_absent_tail(&literal) {
        PathCanonical::Canonical(path) if path.eq_ignore_ascii_case(&literal) => {
            Some(literal.to_ascii_lowercase())
        }
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStatus {
    volume: u32,
    index: u64,
    pub(super) is_directory: bool,
}

pub(super) fn file_status(spelling: &str) -> Option<FileStatus> {
    let path = spelling.trim_end_matches('\\');
    if !ordinary_components(path, false)
        || !matches!(canonicalize_path(path), PathCanonical::Canonical(p) if p.eq_ignore_ascii_case(path))
    {
        return None;
    }
    // Open directories as well as files, without requesting data or following a final link.
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .ok()?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.ok()?;
    let metadata = file.metadata().ok()?;
    // A directory lookup must never grant content access to a file of the same name.
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || (!metadata.is_dir()
            && (!metadata.is_file() || info.nNumberOfLinks != 1 || spelling.ends_with('\\')))
    {
        return None;
    }
    Some(FileStatus {
        volume: info.dwVolumeSerialNumber,
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        is_directory: metadata.is_dir(),
    })
}
