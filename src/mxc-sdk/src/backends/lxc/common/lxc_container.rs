use crate::backend_modules::ibackend::BackendContainer;
use crate::lxc_common::availability;
use crate::lxc_common::lxc_runner::LxcScriptRunner;
use crate::mxc_common::config_parser::{load_one_shot_request_from_contract, ExactOneShotContract};
use crate::mxc_common::logger::{Logger, Mode};
use crate::mxc_common::script_runner::ScriptRunner;

pub struct LxcContainer {}

impl BackendContainer for LxcContainer {
    fn can_be_used_on_host(&self) -> Result<(), String> {
        println!("Checking lxc version");
        let is_lxc_avalible = availability::is_lxc_available_with_reason();
        if is_lxc_avalible != availability::LxcTooling::Available {
            if is_lxc_avalible == availability::LxcTooling::Unavailable {
                return Err("LXC is unavalible".to_string());
            } else if is_lxc_avalible == availability::LxcTooling::ProbeFailed {
                return Err("LXC probe failed".to_string());
            }
        }

        let mut logger = Logger::new(Mode::Buffer);
        let request = serde_json::from_str(
            r#"{
                "version": "1.0.0",
                "containment": "lxc",
                "lifecycle": {
                    "destroyOnExit": true,
                    "preservePolicy": false
                },
                "process": {
                    "commandLine": "echo hello world; echo waiting 5 seconds; sleep 5; echo done",
                    "cwd": "/"
                },
                "lxc": {
                    "distribution": "ubuntu",
                    "release": "jammy"
                }
            }"#,
        )
        .map_err(|error| error.to_string())?;

        if !nix::unistd::geteuid().is_root() {
            println!("Unable to verify if the host can run an lxc container.  Please re-run with root to test.");
            return Ok(());
        }

        println!("Creating and starting a simple container.");
        let request = load_one_shot_request_from_contract(
            ExactOneShotContract::V1_0(Box::new(request)),
            &mut logger,
        )
        .map_err(|error| error.to_string())?;

        let mut runner = LxcScriptRunner::new(
            &request.lxc_config,
            &request.container_id,
            &request.lifecycle,
        );

        let response = runner.run(&request, &mut logger);
        if !response.error_message.is_empty() {
            return Err(response.error_message);
        }
        if response.exit_code != 0 {
            return Err(format!(
                "test container exited with code {}",
                response.exit_code
            ));
        }
        Ok(())
    }
}
