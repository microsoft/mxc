// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `ScriptRunner` impl for `IsolationSessionRunner`. Runs the full
//! provision → start → exec → stop → deprovision lifecycle in a single
//! process.

use std::fmt::Write;
use std::io::IsTerminal;

use crate::mxc_common::logger::Logger;
use crate::mxc_common::models::{ExecutionRequest, FailurePhase, ScriptResponse};
use crate::mxc_common::script_runner::{RunCancellation, ScriptRunner};
use crate::mxc_common::state_aware_backend::ExecOutcome;
use crate::mxc_common::validator::{validate_network_policy_support, NetworkPolicySupport};

use super::error::IsolationSessionError;
use super::manager::{self, log_sandbox_torn_down, IsolationSessionManager, TeardownOutcome};
use super::policy::{reject_unhonorable_environment, validate_provision_policy};
use super::process_options::{build_process_options, ProcessOptions};
use super::IsolationSessionRunner;

/// Refuses the `lifecycle` settings the backend cannot honor.
///
/// Value-based rather than presence-based (unlike `ui`), because the defaults
/// genuinely match the behavior: the in-proc API exposes no session-lifetime
/// knob, so one-shot always stops the session and removes the agent user —
/// exactly what `destroyOnExit: true` asks for. Only the values the
/// backend cannot deliver are refused:
///
/// * `destroyOnExit: false` asks the session to outlive the run. It cannot.
/// * `preservePolicy: true` asks for filesystem/network policy to be retained
///   past the run. This backend installs no persistent filesystem or network
///   enforcement — filesystem policy is refused outright, and the accepted
///   network policy is an acknowledgment of an unrestricted posture rather than
///   anything applied — so there is nothing to retain.
fn reject_unsupported_lifecycle(request: &ExecutionRequest) -> Result<(), ScriptResponse> {
    if !request.lifecycle.destroy_on_exit {
        // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
        return Err(ScriptResponse::error(
            "lifecycle.destroyOnExit=false is not supported by the isolation session backend; \
             the session is always stopped and the agent user removed",
        ));
    }
    if request.lifecycle.preserve_policy {
        // SDK v2: rejected (policy_validation). See docs/development/plans/sdk-v2-error-codes.md.
        return Err(ScriptResponse::error(
            "lifecycle.preservePolicy=true is not supported by the isolation session backend; \
             it installs no persistent filesystem or network enforcement, so there is none \
             to preserve",
        ));
    }
    Ok(())
}

impl ScriptRunner for IsolationSessionRunner {
    fn cancellation(&self) -> Option<RunCancellation> {
        Some(self.cancellation.clone())
    }

    fn validate_runner(&self, request: &ExecutionRequest) -> Result<(), ScriptResponse> {
        // One-shot runs the full provision → start → exec → stop →
        // deprovision lifecycle in a single process, so provision-phase
        // semantics apply to the whole call. The one-shot surface takes no
        // backend configuration, so there is nothing backend-specific to
        // validate here — only the cross-cutting stable-surface policy.
        reject_unsupported_lifecycle(request)?;
        validate_provision_policy(request).map_err(ScriptResponse::from)?;
        validate_network_policy_support(
            request,
            NetworkPolicySupport::EGRESS_DEFAULT
                | NetworkPolicySupport::INGRESS_DEFAULT
                | NetworkPolicySupport::HOST_LOOPBACK,
        )?;
        reject_unhonorable_environment(request).map_err(ScriptResponse::from)?;
        Ok(())
    }

    fn execute(&mut self, request: &ExecutionRequest, logger: &mut Logger) -> ScriptResponse {
        self.cancellation.begin();
        let response = self.create_user_and_run_session(request, logger);
        self.cancellation.complete();
        response
    }
}

impl IsolationSessionRunner {
    fn create_user_and_run_session(
        &self,
        request: &ExecutionRequest,
        logger: &mut Logger,
    ) -> ScriptResponse {
        if self.cancellation.check().is_err() {
            return IsolationSessionError::Cancelled.into();
        }
        // Detect at runtime whether wxc-exec's stdout is a TTY. This flips
        // the backend into ConPTY mode (`InteractiveConsole = true`) and
        // adjusts the redirect flags (no separate stderr in ConPTY mode —
        // the OS API merges it into stdout). The check sees the handle
        // wxc-exec was given by its immediate parent: ConPTY when the parent
        // attached a pseudo-terminal, a pipe when the parent redirected
        // stdio, and a console when launched directly from a shell.
        let interactive = std::io::stdout().is_terminal();
        let options = build_process_options(request, interactive);

        let _ = writeln!(
            logger,
            "Isolation Session: process={}",
            options.process_path
        );
        let _ = writeln!(logger, "Isolation Session: arguments={}", options.arguments);
        let _ = writeln!(logger, "Isolation Session: interactive={}", interactive);

        // Provision returns the OS-assigned account name plus a manager
        // already pegged to it. Taking the manager from `add_user` is what
        // keeps a freshly-minted agent user from being stranded: a separate
        // `new()` would activate the service a second time, and a failure
        // there would leave an account that can no longer be removed.
        // One-shot takes no backend config, so there is no caller-supplied
        // `appId`. Passing `None` selects the default registration, which the
        // in-proc client resolves to the calling process's PFN when packaged
        // (or leaves empty when unpackaged).
        let manager = match manager::add_user(request.use_new_isosession, None) {
            Ok((_provisioned, manager)) => {
                let _ = writeln!(logger, "Isolation Session: agent user provisioned");
                manager
            }
            Err(e) => return e.into(),
        };

        match run_session(&*manager, &options, &self.cancellation, logger) {
            Ok(outcome) => completed_response(outcome, options.timeout_ms),
            Err(error) => error.into(),
        }
    }
}

// Runs start -> exec -> stop -> deprovision, checking for Ctrl-C 
// cancellation between each step.
fn run_session(
    manager: &dyn IsolationSessionManager,
    options: &ProcessOptions,
    cancellation: &RunCancellation,
    logger: &mut Logger,
) -> Result<ExecOutcome, IsolationSessionError> {
    // Checks if Ctrl+C has been fired. We want to clean up if this returns
    // an error.
    let check_cancellation = || {
        cancellation
            .check()
            .map_err(|_| IsolationSessionError::Cancelled)
    };

    let pre_start_cancel_check = check_cancellation();
    let session_start_attempted = pre_start_cancel_check.is_ok();

    let result = pre_start_cancel_check.and_then(|()| {
        manager.start_session()?;
        check_cancellation()?;
        
        manager.create_process(options, Some(logger), Some(cancellation))
    });

    cleanup_agent_resources(manager, session_start_attempted, logger);
    result
}

// Stops the session (if a start was attempted) and deprovisions the agent 
// user.
fn cleanup_agent_resources(
    manager: &dyn IsolationSessionManager,
    session_start_attempted: bool,
    logger: &mut Logger,
) {
    let session_stopped = session_start_attempted.then(|| {
        let result = manager.stop_session();
        if let Err(e) = &result {
            let _ = writeln!(logger, "Warning: stop_session failed: {}", e);
        }
        result.is_ok()
    });

    let agent_user_deprovisioned = manager.deprovision_agent_user();
    if let Err(e) = &agent_user_deprovisioned {
        let _ = writeln!(logger, "Warning: deprovision_agent_user failed: {}", e);
    }
    
    log_sandbox_torn_down(
        logger,
        "one_shot",
        TeardownOutcome {
            session_stopped,
            agent_user_deprovisioned: Some(agent_user_deprovisioned.is_ok()),
        },
    );
}

/// The response for a completed run, so a workload that failed or timed out is
/// told apart from the sandbox failing around it.
fn completed_response(outcome: ExecOutcome, timeout_ms: u32) -> ScriptResponse {
    match outcome {
        ExecOutcome::Exited(0) => ScriptResponse {
            exit_code: 0,
            ..Default::default()
        },
        ExecOutcome::Exited(exit_code) => ScriptResponse {
            exit_code,
            failure_phase: FailurePhase::ProcessExited,
            ..Default::default()
        },
        ExecOutcome::TimedOut => ScriptResponse::failed(
            FailurePhase::Timeout,
            &format!("script timed out after {timeout_ms}ms"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{error::lifecycle_err, process::ClosingProcess};
    use super::*;
    use crate::mxc_common::logger::Mode;
    use crate::mxc_common::models::{
        ContainerPolicy, LifecycleConfig, NetworkAction, NetworkEgressPolicy, NetworkIngressPolicy,
    };
    use crate::mxc_common::state_aware_backend::ExecHandle;
    use std::{cell::RefCell, sync::Arc};

    struct TestManager {
        signal: RunCancellation,
        interrupt_at: &'static str,
        start_and_stop_fail: bool,
        steps: RefCell<Vec<&'static str>>,
    }

    impl TestManager {
        fn step(&self, name: &'static str) {
            self.steps.borrow_mut().push(name);
            if self.interrupt_at == name {
                self.signal.request();
            }
        }
    }

    impl IsolationSessionManager for TestManager {
        fn start_session(&self) -> Result<(), IsolationSessionError> {
            self.step("start");
            if self.start_and_stop_fail {
                Err(lifecycle_err("start failed"))
            } else {
                Ok(())
            }
        }

        fn create_process(
            &self,
            _: &ProcessOptions,
            _: Option<&mut Logger>,
            cancellation: Option<&RunCancellation>,
        ) -> Result<ExecOutcome, IsolationSessionError> {
            self.step("exec");
            cancellation
                .unwrap()
                .check()
                .map_err(|_| IsolationSessionError::Cancelled)?;
            Ok(ExecOutcome::Exited(3))
        }

        fn stop_session(&self) -> Result<(), IsolationSessionError> {
            self.step("stop");
            if self.start_and_stop_fail {
                Err(lifecycle_err("stop failed"))
            } else {
                Ok(())
            }
        }

        fn deprovision_agent_user(&self) -> Result<(), IsolationSessionError> {
            self.step("remove");
            Ok(())
        }

        fn pty_process(
            &self,
            _: &ProcessOptions,
            _: Option<&Logger>,
        ) -> Result<Arc<ClosingProcess>, IsolationSessionError> {
            unreachable!()
        }

        fn piped_exec_handle(
            &self,
            _: &ProcessOptions,
            _: u32,
            _: Option<&Logger>,
        ) -> Result<ExecHandle, IsolationSessionError> {
            unreachable!()
        }
    }

    #[test]
    fn interruptions_clean_up_in_order_without_replacing_a_known_result() {
        let options = build_process_options(&ExecutionRequest::default(), false);
        for (interrupt_at, start_and_stop_fail, expected, observed) in [
            ("provision", false, &["remove"][..], true),
            ("start", false, &["start", "stop", "remove"], true),
            ("exec", false, &["start", "exec", "stop", "remove"], true),
            ("stop", false, &["start", "exec", "stop", "remove"], false),
            ("start", true, &["start", "stop", "remove"], false),
        ] {
            let manager = TestManager {
                signal: RunCancellation::default(),
                interrupt_at,
                start_and_stop_fail,
                steps: RefCell::default(),
            };
            if interrupt_at == "provision" {
                manager.signal.request();
            }
            let mut logger = Logger::new(Mode::Buffer);
            let result = run_session(&manager, &options, &manager.signal, &mut logger);
            assert_eq!(
                manager.steps.into_inner(),
                expected,
                "interrupt at {interrupt_at}"
            );
            assert_eq!(manager.signal.was_cancelled(), observed);
            if start_and_stop_fail {
                assert!(result.unwrap_err().to_string().contains("start failed"));
                assert!(logger.get_buffer().contains("stop failed"));
            } else if observed {
                assert!(matches!(result, Err(IsolationSessionError::Cancelled)));
            } else {
                assert_eq!(result.unwrap(), ExecOutcome::Exited(3));
            }
        }
    }

    #[test]
    fn request_before_provision_needs_no_windows_session() {
        let mut runner = IsolationSessionRunner::new();
        let signal = runner.cancellation().unwrap();
        signal.request();
        let request = ExecutionRequest {
            script_code: "cmd.exe /c exit 0".into(),
            ..canonical_request()
        };
        let response = runner.run(&request, &mut Logger::new(Mode::Buffer));
        assert_eq!(response.error_message, "execution cancelled");
        assert!(signal.was_cancelled());
        assert!(!signal.request(), "run did not complete");
    }

    #[test]
    fn completed_runs_distinguish_exit_from_timeout() {
        let ok = completed_response(ExecOutcome::Exited(0), 5_000);
        assert_eq!((ok.exit_code, ok.failure_phase), (0, FailurePhase::None));

        let exited = completed_response(ExecOutcome::Exited(-1), 5_000);
        assert_eq!(
            (exited.exit_code, exited.failure_phase),
            (-1, FailurePhase::ProcessExited)
        );

        let timed_out = completed_response(ExecOutcome::TimedOut, 5_000);
        assert_eq!(timed_out.failure_phase, FailurePhase::Timeout);
        assert_eq!(timed_out.error_message, "script timed out after 5000ms");
    }

    #[test]
    fn validate_runner_one_shot_rejects_default_network() {
        // No user, but the default (absent → `Block`) network is not the
        // canonical unrestricted-network acknowledgment, so one-shot provision
        // refuses it (one-shot runs the full lifecycle, so provision rules
        // apply).
        let runner = IsolationSessionRunner::new();
        let req = ExecutionRequest::default();
        let resp = runner.validate_runner(&req).unwrap_err();
        assert!(
            resp.error_message.contains("network"),
            "got {}",
            resp.error_message
        );
    }

    // ====== lifecycle (value-based: defaults match actual behavior) ======

    fn canonical_request() -> ExecutionRequest {
        ExecutionRequest {
            policy: ContainerPolicy {
                network_egress: Some(NetworkEgressPolicy {
                    default: NetworkAction::Allow,
                    ..Default::default()
                }),
                network_ingress: Some(NetworkIngressPolicy {
                    default: NetworkAction::Allow,
                    host_loopback: NetworkAction::Allow,
                }),
                network_specified: true,
                network_mode_specified: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn validate_runner_one_shot_rejects_destroy_on_exit_false() {
        // The in-proc API has no session-lifetime knob; one-shot always tears
        // the session down, so this asks for something the backend cannot do.
        let runner = IsolationSessionRunner::new();
        let req = ExecutionRequest {
            lifecycle: LifecycleConfig {
                destroy_on_exit: false,
                preserve_policy: false,
            },
            ..canonical_request()
        };
        let resp = runner.validate_runner(&req).unwrap_err();
        assert!(
            resp.error_message.contains("lifecycle.destroyOnExit=false"),
            "got {}",
            resp.error_message
        );
    }

    #[test]
    fn validate_runner_one_shot_rejects_preserve_policy_true() {
        let runner = IsolationSessionRunner::new();
        let req = ExecutionRequest {
            lifecycle: LifecycleConfig {
                destroy_on_exit: true,
                preserve_policy: true,
            },
            ..canonical_request()
        };
        let resp = runner.validate_runner(&req).unwrap_err();
        assert!(
            resp.error_message.contains("lifecycle.preservePolicy=true"),
            "got {}",
            resp.error_message
        );
    }

    #[test]
    fn validate_runner_refuses_an_unsupported_one_shot_lifecycle() {
        let runner = IsolationSessionRunner::new();
        for lifecycle in [
            LifecycleConfig {
                destroy_on_exit: false,
                preserve_policy: false,
            },
            LifecycleConfig {
                destroy_on_exit: true,
                preserve_policy: true,
            },
        ] {
            let req = ExecutionRequest {
                lifecycle,
                ..canonical_request()
            };
            let resp = runner.validate_runner(&req).unwrap_err();
            assert_eq!(resp.exit_code, -1);
        }
    }

    #[test]
    fn validate_runner_one_shot_accepts_default_lifecycle() {
        // `destroyOnExit: true` (the default) is exactly what the backend does,
        // so it must not be refused — the gate is value-based for this reason.
        let runner = IsolationSessionRunner::new();
        runner.validate_runner(&canonical_request()).unwrap();
    }

    #[test]
    fn validate_runner_one_shot_rejects_supplied_ui() {
        let runner = IsolationSessionRunner::new();
        let mut req = canonical_request();
        req.policy.ui_specified = true;
        let resp = runner.validate_runner(&req).unwrap_err();
        assert!(
            resp.error_message.contains("UI policy is not supported"),
            "got {}",
            resp.error_message
        );
    }

    // ====== process.env ======

    const ENV_REFUSAL: &str = "process.env without process.inheritDefaultEnv=true is not supported";

    #[test]
    fn validate_runner_one_shot_rejects_env_without_inherit_default_env() {
        let runner = IsolationSessionRunner::new();
        let req = ExecutionRequest {
            env: Some(vec!["FOO=bar".to_string()]),
            ..canonical_request()
        };
        let resp = runner.validate_runner(&req).unwrap_err();
        assert!(
            resp.error_message.contains(ENV_REFUSAL),
            "got {}",
            resp.error_message
        );
    }

    #[test]
    fn validate_runner_one_shot_accepts_env_with_inherit_default_env() {
        let runner = IsolationSessionRunner::new();
        let req = ExecutionRequest {
            env: Some(vec!["FOO=bar".to_string()]),
            inherit_default_env: true,
            ..canonical_request()
        };
        runner.validate_runner(&req).unwrap();
    }

    #[test]
    fn validate_runner_one_shot_reports_other_refusals_before_the_environment() {
        let runner = IsolationSessionRunner::new();
        let env = Some(vec!["FOO=bar".to_string()]);

        let mut with_ui = ExecutionRequest {
            env: env.clone(),
            ..canonical_request()
        };
        with_ui.policy.ui_specified = true;
        let resp = runner.validate_runner(&with_ui).unwrap_err();
        assert!(
            resp.error_message.contains("UI policy is not supported"),
            "got {}",
            resp.error_message
        );

        let with_default_network = ExecutionRequest {
            env,
            ..Default::default()
        };
        let resp = runner.validate_runner(&with_default_network).unwrap_err();
        assert!(
            resp.error_message.contains("the network is unrestricted"),
            "got {}",
            resp.error_message
        );
    }
}
