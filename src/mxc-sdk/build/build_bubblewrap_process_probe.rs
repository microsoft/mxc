// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::path::{Path, PathBuf};

pub(crate) fn run() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("CARGO_CFG_TARGET_OS")? != "linux" {
        return Ok(());
    }
    let package = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let output = PathBuf::from(std::env::var("OUT_DIR")?);
    let source = package.join("src/backends/bubblewrap/common/process_probe.c");
    let executable = output.join("mxc-process-probe.so");
    compile(&source, &executable, &["-fPIC", "-shared"])?;
    let fixture = output.join("mxc-preload-fixture.so");
    compile(
        &package.join("tests/support/bubblewrap_preload.c"),
        &fixture,
        &["-fPIC", "-shared"],
    )?;
    println!(
        "cargo:rustc-env=MXC_BWRAP_PROCESS_PROBE={}",
        executable.display()
    );
    println!(
        "cargo:rustc-env=MXC_BWRAP_PRELOAD_FIXTURE={}",
        fixture.display()
    );
    Ok(())
}

fn compile(
    source: &Path,
    destination: &Path,
    flags: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed={}", source.display());

    let output = cc::Build::new()
        .opt_level(2)
        .warnings(true)
        .extra_warnings(true)
        .try_get_compiler()?
        .to_command()
        .arg("-std=c11")
        .args(flags)
        .arg(source)
        .arg("-o")
        .arg(destination)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "could not build {} ({}): {}",
            source.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    for warning in String::from_utf8_lossy(&output.stderr).lines() {
        println!("cargo:warning={warning}");
    }
    Ok(())
}
