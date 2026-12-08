// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ProcessContainer-specific configuration types and wire mapping.

/// How denial capture handles ungranted access checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaptureDenialsMode {
    /// Keep the access denied and record the denial.
    #[default]
    Block,
    /// Allow the access and record what would have been denied.
    Allow,
}

/// ProcessContainer denial-capture settings.
///
/// Its presence enables capture: the runner records the sandboxed process's
/// ungranted access attempts and writes a JSON denials document, reported
/// through
/// [`ExecutionMetadata::capture_denials`](crate::v1::ExecutionMetadata::capture_denials).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaptureDenials {
    /// How each ungranted access check is handled while it is recorded.
    pub mode: CaptureDenialsMode,
    /// Absolute path for the JSON denials document.
    ///
    /// The runner stamps a per-run identifier into the file stem
    /// (`denials.json` -> `denials.<run-id>.json`) and reports the actual path.
    /// When `None`, a managed per-run temporary file is used. The parent
    /// directory must already exist.
    pub output_path: Option<String>,
    /// Preserve the sealed ETL trace and report its path in output metadata.
    /// With `output_path` set, MXC moves the trace next to the report and
    /// doesn't delete it there. A trace left in MXC's retained-trace folder 7 or
    /// more days old may be deleted when any later ProcessContainer capture
    /// starts, including one with `retain_etl` set to `false`; move it elsewhere
    /// to keep it longer.
    pub retain_etl: bool,
}

/// ProcessContainer settings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessContainerConfig {
    /// Enable deny-and-record AppContainer learning mode.
    pub learning_mode: bool,
    /// Additional AppContainer capability names.
    pub capabilities: Vec<String>,
    /// Optional denial-capture settings.
    pub capture_denials: Option<CaptureDenials>,
    /// Optional BaseProcessContainer user-interface settings.
    pub ui: Option<ProcessContainerUi>,
    /// Optional ProcessContainer-specific filesystem settings.
    pub filesystem: Option<ProcessContainerFilesystem>,
    /// Optional ProcessContainer-specific network settings.
    pub network: Option<ProcessContainerNetwork>,
}

impl Default for ProcessContainerConfig {
    fn default() -> Self {
        Self {
            learning_mode: false,
            capabilities: Vec::new(),
            capture_denials: None,
            ui: Some(ProcessContainerUi::default()),
            filesystem: None,
            network: None,
        }
    }
}

/// ProcessContainer-specific filesystem settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessContainerFilesystem {
    /// Paths that may be enumerated without granting file-content reads.
    pub enumerate_paths: Vec<String>,
}

/// ProcessContainer-specific network settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessContainerNetwork {
    /// Package family name or AppContainer profile authorized as proxy peer.
    pub allowed_proxy_peer: Option<String>,
}

/// BaseProcessContainer user-interface settings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessContainerUi {
    /// Desktop-resource isolation level.
    pub isolation: ProcessContainerUiIsolation,
    /// Permit desktop system control.
    pub desktop_system_control: bool,
    /// System-settings access level.
    pub system_settings: ProcessContainerSystemSettings,
    /// Permit Input Method Editor access.
    pub ime: bool,
}

impl Default for ProcessContainerUi {
    fn default() -> Self {
        Self {
            isolation: ProcessContainerUiIsolation::Container,
            desktop_system_control: false,
            system_settings: ProcessContainerSystemSettings::None,
            ime: false,
        }
    }
}

/// System-settings access level for BaseProcessContainer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessContainerSystemSettings {
    /// Permit system parameter and display-setting changes.
    All,
    /// Permit system parameter changes only.
    Parameters,
    /// Permit display-setting changes only.
    Display,
    /// Block system parameter and display-setting changes.
    #[default]
    None,
}

/// Desktop-resource isolation level for BaseProcessContainer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessContainerUiIsolation {
    Desktop,
    Handles,
    Atoms,
    #[default]
    Container,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mxc_common::models::{
        CaptureDenialsMode as RuntimeCaptureDenialsMode, ContainmentBackend,
    };
    use crate::policy::{
        build_request_with_containment, ContainerPolicy, Containment, NetworkAction,
        NetworkEgressPolicy, NetworkIngressPolicy, NetworkPolicy, NetworkRuntimeConfig,
    };

    const TEST_COMMAND: &str = "echo hello";

    fn policy_with_network(network: Option<NetworkPolicy>) -> ContainerPolicy {
        ContainerPolicy {
            network,
            ..ContainerPolicy::default()
        }
    }

    #[test]
    fn maps_backend_specific_config() {
        let output_path = std::env::temp_dir()
            .join("mxc-phase13-process-container-denials.json")
            .to_string_lossy()
            .into_owned();
        let process_container = ProcessContainerConfig {
            learning_mode: true,
            capabilities: vec!["registryRead".to_string()],
            capture_denials: Some(CaptureDenials {
                mode: CaptureDenialsMode::Allow,
                output_path: Some(output_path.clone()),
                retain_etl: true,
            }),
            ui: Some(ProcessContainerUi {
                isolation: ProcessContainerUiIsolation::Atoms,
                desktop_system_control: true,
                system_settings: ProcessContainerSystemSettings::Parameters,
                ime: true,
            }),
            filesystem: Some(ProcessContainerFilesystem {
                enumerate_paths: vec!["C:\\tools".to_string()],
            }),
            network: None,
        };

        let request = build_request_with_containment(
            &policy_with_network(None),
            &Containment::ProcessContainer(process_container),
            TEST_COMMAND,
            Some("sdk-test"),
        )
        .expect("ProcessContainer request should build");

        let inner = &request.inner;
        assert_eq!(
            inner.source_contract,
            Some(crate::mxc_contract::ContractVersion::V1_0_0)
        );
        assert_eq!(inner.containment, ContainmentBackend::ProcessContainer);
        assert!(!inner.policy.least_privilege_mode);
        assert!(inner
            .policy
            .capabilities
            .iter()
            .any(|capability| capability == "registryRead"));
        assert!(inner
            .policy
            .capabilities
            .iter()
            .any(|capability| capability == "permissiveLearningMode"));
        assert!(!inner
            .policy
            .capabilities
            .iter()
            .any(|capability| capability == "learningModeLogging"));
        assert_eq!(inner.policy.base_process_ui.isolation, "atoms");
        assert!(inner.policy.base_process_ui.desktop_system_control);
        assert_eq!(inner.policy.base_process_ui.system_settings, "parameters");
        assert!(inner.policy.base_process_ui.ime);
        assert_eq!(inner.policy.enumerate_paths, vec!["C:\\tools"]);
        assert_eq!(inner.policy.allowed_proxy_peer, None);
        assert_eq!(
            inner
                .policy
                .capture_denials
                .as_ref()
                .map(|capture| capture.mode),
            Some(RuntimeCaptureDenialsMode::Allow)
        );
        assert_eq!(
            inner
                .policy
                .capture_denials
                .as_ref()
                .and_then(|capture| capture.output_path.as_deref()),
            Some(output_path.as_str())
        );
        assert!(inner
            .policy
            .capture_denials
            .as_ref()
            .is_some_and(|capture| capture.retain_etl));
    }

    #[test]
    fn maps_directional_network_config() {
        let network = NetworkPolicy {
            egress: Some(NetworkEgressPolicy {
                default: Some(NetworkAction::Deny),
                ..Default::default()
            }),
            ingress: Some(NetworkIngressPolicy {
                default: Some(NetworkAction::Allow),
                host_loopback: Some(NetworkAction::Deny),
            }),
            runtime_config: Some(NetworkRuntimeConfig {
                network_proxy: Some("http://127.0.0.1:8080".to_string()),
            }),
        };
        let process_container = ProcessContainerConfig {
            network: Some(ProcessContainerNetwork {
                allowed_proxy_peer: Some("Contoso.Proxy_123".to_string()),
            }),
            ..Default::default()
        };

        let request = build_request_with_containment(
            &policy_with_network(Some(network)),
            &Containment::ProcessContainer(process_container),
            TEST_COMMAND,
            None,
        )
        .expect("directional network request should build");

        assert_eq!(
            request
                .inner
                .policy
                .network_egress
                .as_ref()
                .map(|egress| egress.default),
            Some(crate::mxc_common::models::NetworkAction::Deny)
        );
        assert_eq!(
            request
                .inner
                .policy
                .network_ingress
                .as_ref()
                .map(|ingress| (ingress.default, ingress.host_loopback)),
            Some((
                crate::mxc_common::models::NetworkAction::Allow,
                crate::mxc_common::models::NetworkAction::Deny
            ))
        );
        assert_eq!(
            request
                .inner
                .policy
                .network_proxy
                .address
                .as_ref()
                .and_then(|address| address.original_url.as_deref()),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            request.inner.policy.allowed_proxy_peer.as_deref(),
            Some("Contoso.Proxy_123")
        );
    }

    /// The builder carries only the caller's capabilities. The ProcessContainer
    /// backend derives `internetClient` and `privateNetworkClientServer` from
    /// the normalized directional network policy, so a request built here and
    /// an SDK-emitted exact document share one derivation.
    #[test]
    fn directional_network_leaves_capability_derivation_to_the_backend() {
        let network = NetworkPolicy {
            egress: Some(NetworkEgressPolicy {
                default: Some(NetworkAction::Allow),
                ..Default::default()
            }),
            ingress: Some(NetworkIngressPolicy {
                default: Some(NetworkAction::Allow),
                ..Default::default()
            }),
            ..Default::default()
        };

        let request = build_request_with_containment(
            &policy_with_network(Some(network)),
            &Containment::ProcessContainer(ProcessContainerConfig {
                capabilities: vec!["registryRead".to_string()],
                ..ProcessContainerConfig::default()
            }),
            TEST_COMMAND,
            None,
        )
        .expect("directional network request should build");

        assert_eq!(request.inner.policy.capabilities, ["registryRead"]);
        assert!(request.inner.policy.network_egress.is_some());
        assert!(request.inner.policy.network_ingress.is_some());
    }

    #[test]
    fn maps_capture_defaults_without_manufacturing_optional_values() {
        let process_container = ProcessContainerConfig {
            capture_denials: Some(CaptureDenials::default()),
            ..Default::default()
        };

        let request = build_request_with_containment(
            &policy_with_network(None),
            &Containment::ProcessContainer(process_container),
            TEST_COMMAND,
            None,
        )
        .expect("v1 request should build");

        let capture = request.inner.policy.capture_denials.as_ref().unwrap();
        assert_eq!(capture.mode, RuntimeCaptureDenialsMode::Block);
        assert_eq!(capture.output_path, None);
        assert!(!capture.retain_etl);
    }

    #[test]
    fn process_container_defaults_do_not_enable_capture_denials() {
        let contract: crate::mxc_contract::published::v0_9_0_alpha::OneShotRequest =
            serde_json::from_value(serde_json::json!({
                "version": "0.9.0-alpha",
                "containment": "processcontainer",
                "process": { "commandLine": TEST_COMMAND },
            }))
            .expect("schema 0.9 request should parse");
        let mut logger =
            crate::mxc_common::logger::Logger::new(crate::mxc_common::logger::Mode::Buffer);
        let request = crate::mxc_common::config_parser::load_one_shot_request_from_contract(
            crate::mxc_common::config_parser::ExactOneShotContract::V0_9(Box::new(contract)),
            &mut logger,
        )
        .expect("default ProcessContainer should remain valid for schema 0.9");

        assert!(request.policy.capture_denials.is_none());
        assert!(!request
            .policy
            .capabilities
            .iter()
            .any(|capability| capability == "learningModeLogging"));
    }
}
