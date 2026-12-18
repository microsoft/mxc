use crate::backend_modules::ibackend::BackendContainer;
use crate::lxc_common::availability;
use crate::lxc_common::lxc_runner::LxcScriptRunner;
use crate::mxc_common::config_parser::{load_one_shot_request_from_contract, ExactOneShotContract};
use crate::mxc_common::container_probe;
use crate::mxc_common::logger::{Logger, Mode};
use crate::mxc_common::sandbox_process::{SandboxBackend, StdioMode};
use std::io::Write;

pub struct LxcBackend {}

impl BackendContainer for LxcBackend {
    fn can_be_used_on_host(&self) -> Result<(), String> {
        let mut logger = Logger::new(Mode::Buffer);
        logger.log_line("Checking lxc version");
        let is_lxc_avalible = availability::is_lxc_available_with_reason();
        if is_lxc_avalible != availability::LxcTooling::Available {
            if is_lxc_avalible == availability::LxcTooling::Unavailable {
                return Err("Either lxc-ls is unavalible or it returned an error".to_string());
            } else if is_lxc_avalible == availability::LxcTooling::ProbeFailed {
                return Err("Unable to spawn an lxc container.".to_string());
            }
        }

        let request = serde_json::from_value(serde_json::json!({
            "version": "1.0.0",
            "containerId": format!("lxc-hello-world-test-{}", uuid::Uuid::new_v4()),
            "containment": "lxc",
            "lifecycle": {
                "destroyOnExit": true,
                "preservePolicy": false
            },
            "process": {
                "commandLine": "true",
                "timeout": 0,
                "cwd": "/"
            },
            "lxc": {
                "distribution": "ubuntu",
                "release": "jammy"
            }
        }))
        .map_err(|error| error.to_string())?;

        if !nix::unistd::geteuid().is_root() {
            logger.log_line(
                "Unable to verify if the host can run an lxc container.  Please re-run with root to test.",
            );
            return Ok(());
        }

        logger.log_line("Creating and starting a simple container.");
        let request = load_one_shot_request_from_contract(
            ExactOneShotContract::V1_0(Box::new(request)),
            &mut logger,
        )
        .map_err(|error| error.to_string())?;

        let mut warnings = Vec::new();
        let outcome = container_probe::with_timeout(|| {
            let mut runner = LxcScriptRunner::new(
                &request.lxc_config,
                &request.container_id,
                &request.lifecycle,
            );

            let mut process = runner
                .spawn(&request, &mut logger, StdioMode::Pipes)
                .map_err(|response| {
                    log_cleanup_warnings(response.warnings());
                    response.error_message
                })?;
            let outcome = process.wait().map_err(|error| error.to_string());
            warnings = process.warnings();
            outcome
        });

        let mut failures = match outcome {
            Ok(0) => Vec::new(),
            Ok(exit_code) => vec![format!("test container exited with code {exit_code}")],
            Err(error) => vec![error],
        };
        log_cleanup_warnings(&warnings);
        failures.extend(warnings);
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }
}

fn log_cleanup_warnings(warnings: &[String]) {
    for warning in warnings {
        let _ = writeln!(std::io::stderr().lock(), "Warning: {warning}");
    }
}
