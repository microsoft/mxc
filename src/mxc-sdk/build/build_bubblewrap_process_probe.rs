// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::path::PathBuf;

pub(crate) fn run() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("CARGO_CFG_TARGET_OS")? != "linux" {
        return Ok(());
    }
    let source = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?)
        .join("src/backends/bubblewrap/common/process_probe.c");
    let executable = PathBuf::from(std::env::var("OUT_DIR")?).join("mxc-process-probe");
    println!("cargo:rerun-if-changed={}", source.display());

    let output = cc::Build::new()
        .opt_level(2)
        .warnings(true)
        .extra_warnings(true)
        .warnings_into_errors(true)
        .try_get_compiler()?
        .to_command()
        .args(["-std=c11", "-fPIE", "-pie"])
        .arg(&source)
        .arg("-o")
        .arg(&executable)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "could not build Bubblewrap process probe ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    println!(
        "cargo:rustc-env=MXC_BWRAP_PROCESS_PROBE={}",
        executable.display()
    );
    Ok(())
}
