// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Subprocess helper for offline development-contract lifecycle fixtures.

use mxc_sdk::mxc_common::mxc_error::MxcError;
use mxc_sdk::v1::{dev, Error, WaitResult};
use serde_json::{json, Value};

fn run() -> Result<Value, MxcError> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let root = std::env::var_os("MXC_W365_TEST_STATE_ROOT");
    let user_data_fixture = args.len() == 3
        && args[2] == "--user-data-fixture"
        && root.is_none()
        && std::env::var_os(if cfg!(windows) {
            "LOCALAPPDATA"
        } else {
            "HOME"
        })
        .is_some_and(|base| std::path::Path::new(&base).is_absolute());
    if (args.len() != 2 && !user_data_fixture)
        || std::env::var_os("MXC_W365_TEST_PORT").is_none()
        || !(user_data_fixture
            || root.is_some_and(|root| std::path::Path::new(&root).is_absolute()))
    {
        return Err(MxcError::policy_validation(
            "offline fixture requires <phase> <request.json>, a private state root and loopback transport",
        ));
    }
    let source = std::fs::read_to_string(&args[1])
        .map_err(|error| MxcError::backend_error(format!("fixture request: {error}")))?;
    // This helper is single-threaded here; never change the test runner's umask.
    #[cfg(unix)]
    if std::env::var("MXC_W365_TEST_UMASK").as_deref() == Ok("0400") {
        unsafe { libc::umask(0o400) };
    }
    let options = dev::JsonOptions { experimental: true };
    let result = match args[0].as_str() {
        "provision" => dev::provision_container_json(&source, options),
        "start" => dev::start_container_json(&source, options),
        "stop" => dev::stop_container_json(&source, options),
        "deprovision" => dev::deprovision_container_json(&source, options),
        "exec" => {
            let output =
                dev::run_in_container_json(&source, options).map_err(Error::into_mxc_error)?;
            let WaitResult::Exited(code) = output.outcome else {
                return Err(MxcError::backend_error("fixture execution did not exit"));
            };
            return Ok(json!({"exitCode":code, "stdout":output.stdout, "stderr":output.stderr}));
        }
        _ => return Err(MxcError::policy_validation("unknown offline fixture phase")),
    }
    .map_err(Error::into_mxc_error)?;
    serde_json::from_str(&result)
        .map_err(|error| MxcError::backend_error(format!("fixture result: {error}")))
}

fn main() {
    match run() {
        Ok(value) => println!("{value}"),
        Err(error) => {
            println!(
                "{}",
                json!({"error":{"message":error.message,"details":error.details}})
            );
            std::process::exit(1);
        }
    }
}
