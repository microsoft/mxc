// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `ScriptRunner` impl for `IsolationSessionRunner`. Runs the full
//! provision → start → exec → stop → deprovision lifecycle in a single
//! process.

use std::fmt::Write;
use std::io::IsTerminal;

use crate::mxc_common::logger::Logger;
use crate::mxc_common::models::{ExecutionRequest, FailurePhase, ScriptResponse};
use crate::mxc_common::script_runner::ScriptRunner;
use crate::mxc_common::state_aware_backend::ExecOutcome;
use crate::mxc_common::validator::{validate_network_policy_support, NetworkPolicySupport};

use super::manager::{self, log_sandbox_torn_down, TeardownOutcome};
use super::policy::{reject_unhonorable_environment, validate_provision_policy};
use super::process_options::build_process_options;
use super::{use_new_implementation, IsolationSessionRunner};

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
        use_new_implementation(request.use_new_isosession)?;
        Ok(())
    }

    fn execute(&mut self, request: &ExecutionRequest, logger: &mut Logger) -> ScriptResponse {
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

        if let Err(e) = manager.start_session() {
            // Provision succeeded; start did not. Clean up. stop_session
            // is a no-op on an unstarted session.
            let stopped = manager.stop_session().is_ok();
            let deprovisioned = manager.deprovision_agent_user().is_ok();
            log_sandbox_torn_down(
                logger,
                "one_shot",
                TeardownOutcome {
                    session_stopped: Some(stopped),
                    agent_user_deprovisioned: Some(deprovisioned),
                },
            );
            return e.into();
        }

        let exec_outcome = match manager.create_process(&options, Some(logger)) {
            Ok(exec_outcome) => exec_outcome,
            Err(e) => {
                let stopped = manager.stop_session().is_ok();
                let deprovisioned = manager.deprovision_agent_user().is_ok();
                log_sandbox_torn_down(
                    logger,
                    "one_shot",
                    TeardownOutcome {
                        session_stopped: Some(stopped),
                        agent_user_deprovisioned: Some(deprovisioned),
                    },
                );
                return e.into();
            }
        };

        let mut outcome = TeardownOutcome::default();
        match manager.stop_session() {
            Ok(()) => outcome.session_stopped = Some(true),
            Err(e) => {
                outcome.session_stopped = Some(false);
                let _ = writeln!(logger, "Warning: stop_session failed: {}", e);
            }
        }
        match manager.deprovision_agent_user() {
            Ok(()) => outcome.agent_user_deprovisioned = Some(true),
            Err(e) => {
                outcome.agent_user_deprovisioned = Some(false);
                let _ = writeln!(logger, "Warning: deprovision_agent_user failed: {}", e);
            }
        }
        log_sandbox_torn_down(logger, "one_shot", outcome);

        // Output already streamed live to wxc-exec's stdio via relay
        // threads in `create_process` — captured fields intentionally
        // empty (same pattern as AppContainer).
        completed_response(exec_outcome, options.timeout_ms)
    }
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
    use super::*;
    use crate::mxc_common::models::{
        ContainerPolicy, LifecycleConfig, NetworkAction, NetworkEgressPolicy, NetworkIngressPolicy,
    };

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
    fn validate_runner_checks_new_implementation_build_requirement() {
        let runner = IsolationSessionRunner::new();
        let mut request = canonical_request();
        request.use_new_isosession = Some(true);
        let result = runner.validate_runner(&request);
        if cfg!(feature = "isosession-new") {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(error.error_message.contains("--features isosession-new"));
        }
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
