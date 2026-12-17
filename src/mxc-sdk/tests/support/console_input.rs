// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Typing into the console this process is attached to.

#![allow(dead_code)]

use std::os::windows::io::AsRawHandle;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Console::{
    WriteConsoleInputW, INPUT_RECORD, INPUT_RECORD_0, KEY_EVENT, KEY_EVENT_RECORD,
    KEY_EVENT_RECORD_0, LEFT_CTRL_PRESSED,
};

/// Panics if the console reports fewer keys written than typed, as with
/// Ctrl+S when `ENABLE_LINE_INPUT` is set.
pub fn type_text(text: &str) {
    let input = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .unwrap();
    let records: Vec<_> = text
        .encode_utf16()
        .map(|character| {
            let control = matches!(character, 1..=12 | 14..=26);
            INPUT_RECORD {
                EventType: KEY_EVENT as u16,
                Event: INPUT_RECORD_0 {
                    KeyEvent: KEY_EVENT_RECORD {
                        bKeyDown: true.into(),
                        wRepeatCount: 1,
                        wVirtualKeyCode: match character {
                            _ if control => 0x40 + character,
                            13 | 32 => character,
                            45 => 0xbd,
                            48..=57 | 65..=90 | 97..=122 => {
                                (character as u8).to_ascii_uppercase() as u16
                            }
                            _ => 0,
                        },
                        wVirtualScanCode: if character == 13 { 0x1c } else { 0 },
                        uChar: KEY_EVENT_RECORD_0 {
                            UnicodeChar: character,
                        },
                        dwControlKeyState: if control { LEFT_CTRL_PRESSED } else { 0 },
                    },
                },
            }
        })
        .collect();
    let mut written = 0;
    // SAFETY: `input`, `records` and `written` outlive the call.
    unsafe {
        WriteConsoleInputW(HANDLE(input.as_raw_handle()), &records, &mut written).unwrap();
    }
    assert_eq!(written as usize, records.len());
}
