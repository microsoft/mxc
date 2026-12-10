use crate::backend_modules::ibackend::BackendContainer;
use crate::bwrap_common::bwrap_runner::BubblewrapScriptRunner;
use crate::bwrap_common::bwrap_version;
use crate::bwrap_common::proxy_network;
use crate::mxc_common::config_parser::{load_one_shot_request_from_contract, ExactOneShotContract};
use crate::mxc_common::logger::{Logger, Mode};
use crate::mxc_common::sandbox_process::{SandboxBackend, StdioMode};
use crate::sandbox::{MxcProcess, WaitResult};

pub struct BwrapContainer {}

impl BackendContainer for BwrapContainer {
    // Check that everything is installed.
    fn can_be_used_on_host(&self) -> Result<(), String> {
        let mut logger = Logger::new(Mode::Buffer);
        logger.log_line("Checking bwrap version");
        let seccomp_and_version = bwrap_version::probe_bwrap();
        if let Err(error) = seccomp_and_version {
            return Err(error.to_string());
        }

        proxy_network::probe_proxy_enforcement()?;

        // set up to launch a simple container.
        let request = serde_json::from_str(
            r#"{
                "version": "1.0.0",
                "containerId": "bwrap-hello-world-test",
                "containment": "bubblewrap",
                "process": {
                    "commandLine": "Inside a bubblewrap container!",
                    "timeout": 10000,
                    "cwd": "/"
                }
            }"#,
        )
        .map_err(|error| error.to_string())?;
        let request = load_one_shot_request_from_contract(
            ExactOneShotContract::V1_0(Box::new(request)),
            &mut logger,
        )
        .map_err(|error| error.to_string())?;

        let mut runner = BubblewrapScriptRunner::new();
        let result = runner.spawn(&request, &mut logger, StdioMode::Pipes);
        let outcome = MxcProcess::new(result.map_err(|response| response.error_message)?)
            .wait()
            .map_err(|error| error.to_string())?;

        match outcome {
            WaitResult::Exited(0) => Ok(()),
            WaitResult::Exited(exit_code) => {
                Err(format!("test container exited with code {exit_code}"))
            }
            WaitResult::TimedOut => Err("test container timed out".to_string()),
        }
    }
}
