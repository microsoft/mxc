// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(all(target_os = "windows", target_env = "msvc"))]

fn u16_at(bytes: &[u8], offset: usize) -> usize {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap()) as usize
}

fn u32_at(bytes: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
}

#[test]
fn com_activation_imports_are_delayed() {
    let image = std::fs::read(env!("CARGO_BIN_EXE_wxc-exec")).expect("read built executor");
    assert_eq!(&image[..2], b"MZ");
    let pe = u32_at(&image, 0x3c);
    assert_eq!(&image[pe..pe + 4], b"PE\0\0");
    let optional = pe + 24;
    let directories = optional
        + match u16_at(&image, optional) {
            0x10b => 96,  // PE32
            0x20b => 112, // PE32+
            magic => panic!("unexpected PE optional header: {magic:#x}"),
        };
    let section_table = optional + u16_at(&image, pe + 20);
    let sections = &image[section_table..section_table + u16_at(&image, pe + 6) * 40];
    let file_offset = |rva: usize| {
        let section = sections
            .chunks_exact(40)
            .find(|section| {
                let start = u32_at(section, 12);
                rva >= start && rva - start < u32_at(section, 16)
            })
            .expect("import data must belong to a file-backed PE section");
        u32_at(section, 20) + rva - u32_at(section, 12)
    };
    let imported_dlls = |directory: usize, descriptor_size: usize, name_offset: usize| {
        let rva = u32_at(&image, directories + directory * 8);
        if rva == 0 {
            return Vec::new();
        }
        image[file_offset(rva)..]
            .chunks_exact(descriptor_size)
            .map(|descriptor| u32_at(descriptor, name_offset))
            .take_while(|name| *name != 0)
            .map(|name| {
                let bytes = &image[file_offset(name)..];
                let end = bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .expect("DLL name terminator");
                std::str::from_utf8(&bytes[..end])
                    .expect("ASCII DLL name")
                    .to_ascii_lowercase()
            })
            .collect::<Vec<_>>()
    };

    // IMAGE_IMPORT_DESCRIPTOR and IMAGE_DELAYLOAD_DESCRIPTOR have different layouts.
    let eager = imported_dlls(1, 20, 12);
    let delayed = imported_dlls(13, 32, 4);
    for dll in [
        "ole32.dll",
        "combase.dll",
        "api-ms-win-core-winrt-l1-1-0.dll",
    ] {
        assert!(
            !eager.iter().any(|name| name == dll),
            "{dll} must not eagerly load COM at executable startup"
        );
    }
    assert!(delayed.iter().any(|name| name == "ole32.dll"));
    assert!(
        !delayed.iter().any(|name| name == "ws2_32.dll"),
        "Winsock must remain eagerly loaded for W365 executor execution"
    );
    #[cfg(feature = "isolation_session")]
    assert!(
        delayed
            .iter()
            .any(|name| name == "api-ms-win-core-winrt-l1-1-0.dll"),
        "IsolationSession WinRT activation must remain available through delay loading"
    );
}
