// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::mxc_common::config_contract_adapters::dev::common::{
    convert_filesystem, convert_network, convert_process, convert_runtime_config, convert_telemetry,
};
use crate::mxc_common::wire;
use crate::mxc_contract::dev as contract;

fn convert_containment(value: contract::OneShotContainment) -> wire::Containment {
    match value {
        contract::OneShotContainment::Process => wire::Containment::Process,
        contract::OneShotContainment::ProcessContainer => wire::Containment::ProcessContainer,
        contract::OneShotContainment::Lxc => wire::Containment::Lxc,
        contract::OneShotContainment::Bubblewrap => wire::Containment::Bubblewrap,
        contract::OneShotContainment::Seatbelt => wire::Containment::Seatbelt,
        contract::OneShotContainment::Vm => wire::Containment::Vm,
        contract::OneShotContainment::WindowsSandbox => wire::Containment::WindowsSandbox,
        contract::OneShotContainment::Microvm => wire::Containment::Microvm,
        contract::OneShotContainment::Hyperlight => wire::Containment::Hyperlight,
        contract::OneShotContainment::Wslc => wire::Containment::Wslc,
        contract::OneShotContainment::IsolationSession => wire::Containment::IsolationSession,
    }
}

fn convert_lifecycle(value: contract::Lifecycle) -> wire::Lifecycle {
    let contract::Lifecycle {
        destroy_on_exit,
        preserve_policy,
    } = value;
    wire::Lifecycle {
        destroy_on_exit: destroy_on_exit.into_option(),
        preserve_policy: preserve_policy.into_option(),
    }
}

fn convert_clipboard(value: contract::UiClipboard) -> wire::ClipboardPolicy {
    match value {
        contract::UiClipboard::None => wire::ClipboardPolicy::None,
        contract::UiClipboard::Read => wire::ClipboardPolicy::Read,
        contract::UiClipboard::Write => wire::ClipboardPolicy::Write,
        contract::UiClipboard::All => wire::ClipboardPolicy::All,
    }
}

fn convert_ui(value: contract::Ui) -> wire::Ui {
    let contract::Ui {
        disable,
        clipboard,
        injection,
    } = value;
    wire::Ui {
        disable: disable.into_option(),
        clipboard: clipboard.into_option().map(convert_clipboard),
        injection: injection.into_option(),
    }
}

fn convert_capture_denials_mode(value: contract::CaptureDenialsMode) -> wire::CaptureDenialsMode {
    match value {
        contract::CaptureDenialsMode::Block => wire::CaptureDenialsMode::Block,
        contract::CaptureDenialsMode::Allow => wire::CaptureDenialsMode::Allow,
    }
}

fn convert_capture_denials(value: contract::CaptureDenials) -> wire::CaptureDenials {
    let contract::CaptureDenials {
        mode,
        output_path,
        retain_etl,
    } = value;
    wire::CaptureDenials {
        mode: mode.into_option().map(convert_capture_denials_mode),
        output_path: output_path.into_option(),
        retain_etl: retain_etl.into_option(),
    }
}

fn convert_process_container(value: contract::ProcessContainer) -> wire::ProcessContainer {
    let contract::ProcessContainer {
        least_privilege,
        learning_mode,
        capabilities,
        capture_denials,
        ui,
        filesystem,
        network,
        services,
    } = value;
    wire::ProcessContainer {
        least_privilege: least_privilege.into_option(),
        learning_mode: learning_mode.into_option(),
        capabilities: capabilities.into_option().map(|capabilities| {
            capabilities
                .into_iter()
                .map(contract::ProcessContainerCapability::into_inner)
                .collect()
        }),
        capture_denials: capture_denials.into_option().map(convert_capture_denials),
        ui: ui.into_option().map(convert_process_container_ui),
        filesystem: filesystem
            .into_option()
            .map(convert_process_container_filesystem),
        network: network.into_option().map(convert_process_container_network),
        services: services
            .into_option()
            .map(|services| wire::ProcessContainerServices {
                enumerate_visible: services.enumerate_visible.into_option(),
            }),
    }
}

fn convert_process_container_filesystem(
    value: contract::ProcessContainerFilesystem,
) -> wire::ProcessContainerFilesystem {
    let contract::ProcessContainerFilesystem { enumerate_paths } = value;
    wire::ProcessContainerFilesystem {
        enumerate_paths: enumerate_paths.into_option(),
    }
}

fn convert_process_container_network(
    value: contract::ProcessContainerNetwork,
) -> wire::ProcessContainerNetwork {
    let contract::ProcessContainerNetwork { allowed_proxy_peer } = value;
    wire::ProcessContainerNetwork {
        allowed_proxy_peer: allowed_proxy_peer.into_option(),
    }
}

fn convert_process_container_ui_isolation(
    value: contract::ProcessContainerUiIsolation,
) -> wire::UiIsolation {
    match value {
        contract::ProcessContainerUiIsolation::Container => wire::UiIsolation::Container,
        contract::ProcessContainerUiIsolation::Desktop => wire::UiIsolation::Desktop,
        contract::ProcessContainerUiIsolation::Handles => wire::UiIsolation::Handles,
        contract::ProcessContainerUiIsolation::Atoms => wire::UiIsolation::Atoms,
    }
}

fn convert_process_container_ui_system_settings(
    value: contract::ProcessContainerUiSystemSettings,
) -> wire::UiSystemSettings {
    match value {
        contract::ProcessContainerUiSystemSettings::None => wire::UiSystemSettings::None,
        contract::ProcessContainerUiSystemSettings::Parameters => {
            wire::UiSystemSettings::Parameters
        }
        contract::ProcessContainerUiSystemSettings::Display => wire::UiSystemSettings::Display,
        contract::ProcessContainerUiSystemSettings::All => wire::UiSystemSettings::All,
    }
}

fn convert_process_container_ui(value: contract::ProcessContainerUi) -> wire::BaseProcessUi {
    let contract::ProcessContainerUi {
        isolation,
        desktop_system_control,
        system_settings,
        ime,
    } = value;
    wire::BaseProcessUi {
        isolation: isolation
            .into_option()
            .map(convert_process_container_ui_isolation),
        desktop_system_control: desktop_system_control.into_option(),
        system_settings: system_settings
            .into_option()
            .map(convert_process_container_ui_system_settings),
        ime: ime.into_option(),
    }
}

fn convert_lxc(value: contract::Lxc) -> wire::Lxc {
    let contract::Lxc {
        distribution,
        release,
    } = value;
    wire::Lxc {
        distribution: Some(distribution),
        release: Some(release),
    }
}

fn convert_seatbelt(value: contract::Seatbelt) -> wire::Seatbelt {
    let contract::Seatbelt {
        profile_override,
        gui_access,
        nested_pty,
        keychain_access,
        extra_mach_lookups,
        custom_io_kits,
        custom_mach_registers,
        custom_mach_lookups,
        custom_posix_shm,
        capture_denials,
    } = value;
    wire::Seatbelt {
        profile_override: profile_override.into_option(),
        gui_access: gui_access.into_option(),
        nested_pty: nested_pty.into_option(),
        keychain_access: keychain_access.into_option(),
        extra_mach_lookups: extra_mach_lookups.into_option(),
        custom_io_kits: custom_io_kits
            .into_option()
            .map(convert_seatbelt_custom_rules),
        custom_mach_registers: custom_mach_registers
            .into_option()
            .map(convert_seatbelt_custom_mach_registers),
        custom_mach_lookups: custom_mach_lookups
            .into_option()
            .map(convert_seatbelt_custom_rules),
        custom_posix_shm: custom_posix_shm
            .into_option()
            .map(convert_seatbelt_custom_posix_shm),
        capture_denials: capture_denials
            .into_option()
            .map(convert_seatbelt_capture_denials),
    }
}

fn convert_seatbelt_custom_rules(
    value: contract::SeatbeltCustomRules,
) -> wire::SeatbeltCustomRules {
    let contract::SeatbeltCustomRules {
        default,
        allow,
        deny,
    } = value;
    wire::SeatbeltCustomRules {
        default: default.into_option().map(convert_seatbelt_custom_default),
        allow: allow.into_option(),
        deny: deny.into_option(),
    }
}

fn convert_seatbelt_custom_default(
    value: contract::SeatbeltCustomDefault,
) -> wire::SeatbeltCustomDefault {
    match value {
        contract::SeatbeltCustomDefault::Allow => wire::SeatbeltCustomDefault::Allow,
        contract::SeatbeltCustomDefault::Deny => wire::SeatbeltCustomDefault::Deny,
    }
}

fn convert_seatbelt_custom_posix_shm(
    value: contract::SeatbeltCustomPosixShm,
) -> wire::SeatbeltCustomPosixShm {
    let contract::SeatbeltCustomPosixShm {
        default,
        read,
        read_write,
        create,
        own,
        deny,
    } = value;
    wire::SeatbeltCustomPosixShm {
        default: default.into_option().map(convert_seatbelt_posix_shm_access),
        read: read.into_option(),
        read_write: read_write.into_option(),
        create: create.into_option(),
        own: own.into_option(),
        deny: deny.into_option(),
    }
}

fn convert_seatbelt_posix_shm_access(
    value: contract::SeatbeltPosixShmAccess,
) -> wire::SeatbeltPosixShmAccess {
    match value {
        contract::SeatbeltPosixShmAccess::Deny => wire::SeatbeltPosixShmAccess::Deny,
        contract::SeatbeltPosixShmAccess::Read => wire::SeatbeltPosixShmAccess::Read,
        contract::SeatbeltPosixShmAccess::ReadWrite => wire::SeatbeltPosixShmAccess::ReadWrite,
        contract::SeatbeltPosixShmAccess::Create => wire::SeatbeltPosixShmAccess::Create,
        contract::SeatbeltPosixShmAccess::Own => wire::SeatbeltPosixShmAccess::Own,
    }
}

fn convert_seatbelt_custom_mach_registers(
    value: contract::SeatbeltCustomMachRegisters,
) -> wire::SeatbeltCustomMachRegisters {
    let contract::SeatbeltCustomMachRegisters { global, local } = value;
    wire::SeatbeltCustomMachRegisters {
        global: global.into_option().map(convert_seatbelt_custom_rules),
        local: local.into_option().map(convert_seatbelt_custom_rules),
    }
}

fn convert_seatbelt_capture_denials(
    value: contract::SeatbeltCaptureDenials,
) -> wire::SeatbeltCaptureDenials {
    let contract::SeatbeltCaptureDenials {
        mode,
        output_path,
        retain_etl,
    } = value;
    wire::SeatbeltCaptureDenials {
        mode: mode.into_option().map(convert_capture_denials_mode),
        output_path: output_path.into_option(),
        retain_etl: retain_etl.into_option(),
    }
}

fn convert_test(value: contract::TestFeature) -> wire::TestFeature {
    let contract::TestFeature { message } = value;
    wire::TestFeature {
        message: message.into_option(),
    }
}

fn convert_windows_sandbox(value: contract::OneShotWindowsSandbox) -> wire::WindowsSandbox {
    let contract::OneShotWindowsSandbox {
        idle_timeout,
        idle_timeout_ms,
        daemon_pipe_name,
    } = value;
    wire::WindowsSandbox {
        idle_timeout: idle_timeout.into_option(),
        idle_timeout_ms: idle_timeout_ms.into_option(),
        daemon_pipe_name: daemon_pipe_name.into_option(),
    }
}

fn convert_protocol(value: contract::TransportProtocol) -> wire::TransportProtocol {
    match value {
        contract::TransportProtocol::Tcp => wire::TransportProtocol::Tcp,
    }
}

fn convert_wslc_port_mapping(value: contract::PortMapping) -> wire::PortMapping {
    let contract::PortMapping {
        windows_port,
        container_port,
        protocol,
    } = value;
    wire::PortMapping {
        windows_port: windows_port.get(),
        container_port: container_port.get(),
        protocol: protocol.into_option().map(convert_protocol),
    }
}

fn convert_wslc_named_volume(value: contract::NamedVolume) -> wire::NamedVolume {
    let contract::NamedVolume {
        name,
        container_path,
        read_only,
        owner,
    } = value;
    wire::NamedVolume {
        name,
        container_path,
        read_only: read_only.into_option(),
        owner: owner.into_option().map(|owner| (owner.uid, owner.gid)),
    }
}

fn convert_wslc(value: contract::OneShotWslc) -> wire::Wslc {
    let contract::OneShotWslc {
        target_os,
        image,
        image_tar_path,
        cpu_count,
        memory_mb,
        gpu,
        storage_path,
        port_mappings,
        named_volumes,
    } = value;
    wire::Wslc {
        provision: None,
        target_os: target_os.into_option(),
        image: image.into_option(),
        image_tar_path: image_tar_path.into_option(),
        cpu_count: cpu_count.into_option(),
        memory_mb: memory_mb.into_option(),
        gpu: gpu.into_option(),
        storage_path: storage_path.into_option(),
        port_mappings: port_mappings.into_option().map(|mappings| {
            mappings
                .into_iter()
                .map(convert_wslc_port_mapping)
                .collect()
        }),
        named_volumes: named_volumes
            .into_option()
            .map(|volumes| volumes.into_iter().map(convert_wslc_named_volume).collect()),
    }
}

pub(super) fn into_common_request_ir(
    request: contract::OneShotRequest,
) -> crate::mxc_common::common_request_ir::CommonRequestIR {
    let contract::OneShotRequest {
        schema,
        comment,
        version: _,
        container_id,
        containment,
        lifecycle,
        process,
        filesystem,
        fallback: _,
        network,
        lxc,
        process_container,
        ui,
        seatbelt,
        runtime_config,
        telemetry,
        test,
        windows_sandbox,
        wslc,
        hyperlight,
        microvm,
    } = request;
    crate::mxc_common::common_request_ir::CommonRequestIR {
        schema: schema.into_option(),
        comment: comment.into_option(),
        source_contract: crate::mxc_contract::ContractVersion::V1_1_0Alpha,
        phase: None,
        sandbox_id: None,
        container_id: container_id.into_option(),
        containment: containment.into_option().map(convert_containment),
        process: Some(convert_process(process)),
        lifecycle: lifecycle.into_option().map(convert_lifecycle),
        process_container: process_container
            .into_option()
            .map(convert_process_container),
        lxc: lxc.into_option().map(convert_lxc),
        wslc: wslc.into_option().map(convert_wslc),
        filesystem: filesystem.into_option().map(convert_filesystem),
        network: network.into_option().map(convert_network),
        runtime_config: runtime_config.into_option().map(convert_runtime_config),
        telemetry: telemetry.into_option().map(convert_telemetry),
        ui: ui.into_option().map(convert_ui),
        seatbelt: seatbelt.into_option().map(convert_seatbelt),
        test_feature: test.into_option().map(convert_test),
        windows_sandbox: windows_sandbox.into_option().map(convert_windows_sandbox),
        hyperlight: hyperlight.into_option().map(convert_hyperlight),
        microvm: microvm.into_option().map(|config| wire::MicroVm {
            image: config.image.into_inner(),
            memory_mib: config
                .provision
                .into_option()
                .and_then(|provision| provision.memory_mib.into_option()),
        }),
    }
}

fn convert_hyperlight(value: contract::OneShotHyperlight) -> wire::Hyperlight {
    let contract::OneShotHyperlight { runtime } = value;
    wire::Hyperlight {
        runtime: runtime.into_option().map(|runtime| match runtime {
            contract::HyperlightRuntime::Agent => {
                crate::mxc_common::models::HyperlightRuntime::Agent
            }
            contract::HyperlightRuntime::Python => {
                crate::mxc_common::models::HyperlightRuntime::Python
            }
            contract::HyperlightRuntime::PythonShell => {
                crate::mxc_common::models::HyperlightRuntime::PythonShell
            }
            contract::HyperlightRuntime::Node => crate::mxc_common::models::HyperlightRuntime::Node,
            contract::HyperlightRuntime::Bash => crate::mxc_common::models::HyperlightRuntime::Bash,
            contract::HyperlightRuntime::DotnetJit => {
                crate::mxc_common::models::HyperlightRuntime::DotnetJit
            }
        }),
    }
}

#[cfg(test)]
#[path = "one_shot_tests/mod.rs"]
mod tests;
