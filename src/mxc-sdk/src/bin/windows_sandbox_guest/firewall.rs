// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest firewall lockdown via `netsh`.
//!
//! After the host connections are established, we lock down the sandbox's
//! firewall so untrusted scripts have zero network access.

use std::net::IpAddr;

use anyhow::{Context, Result};
use tokio::process::Command;

/// Pre-authorise the agent by program path before bind so an inbound firewall
/// prompt cannot block unattended runs. [`lockdown`] replaces this temporary
/// rule after the host connects.
pub async fn pre_authorize() -> Result<()> {
    run_netsh(&["advfirewall", "set", "allprofiles", "state", "on"])
        .await
        .context("enable firewall profiles before binding")?;
    let exe = std::env::current_exe().context("resolve guest executable path")?;
    let program = exe.to_string_lossy();

    run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=WxcAgentPreAuth",
        "dir=in",
        "action=allow",
        "protocol=TCP",
        "profile=any",
        "enable=yes",
        &format!("program={}", program),
    ])
    .await
    .context("add pre-authorization inbound allow rule")?;

    Ok(())
}

/// Restrict traffic to the established host connection and block everything
/// else. The outbound rule uses the listener's source port so scripts cannot
/// open new connections to arbitrary host services.
pub async fn lockdown(host_ip: IpAddr, listen_port: u16) -> Result<()> {
    let host = host_ip.to_string();
    let port = listen_port.to_string();
    let exe = std::env::current_exe().context("resolve private controller image")?;
    let program = format!("program={}", exe.display());

    run_netsh(&["advfirewall", "firewall", "delete", "rule", "name=all"])
        .await
        .context("delete existing rules")?;

    run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=WxcAgentIn",
        "dir=in",
        "action=allow",
        "protocol=TCP",
        "profile=any",
        "enable=yes",
        &program,
        &format!("localport={}", port),
        &format!("remoteip={}", host),
    ])
    .await
    .context("add inbound allow rule")?;

    run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=WxcAgentOut",
        "dir=out",
        "action=allow",
        "protocol=TCP",
        "profile=any",
        "enable=yes",
        &program,
        &format!("localport={}", port),
        &format!("remoteip={}", host),
    ])
    .await
    .context("add outbound allow rule")?;

    run_netsh(&[
        "advfirewall",
        "set",
        "allprofiles",
        "firewallpolicy",
        "blockinbound,blockoutbound",
    ])
    .await
    .context("set default block policy")?;

    run_netsh(&["advfirewall", "set", "allprofiles", "state", "on"])
        .await
        .context("enable every firewall profile")?;
    verify_policy(host_ip, listen_port)
}

fn matches_single_address(configured: &str, expected: IpAddr) -> bool {
    let address = match expected {
        IpAddr::V4(_) => configured
            .strip_suffix("/255.255.255.255")
            .or_else(|| configured.strip_suffix("/32"))
            .unwrap_or(configured),
        IpAddr::V6(_) => configured.strip_suffix("/128").unwrap_or(configured),
    };
    address
        .parse::<IpAddr>()
        .is_ok_and(|address| address == expected)
}

fn verify_policy(host: IpAddr, port: u16) -> Result<()> {
    use anyhow::ensure;
    use windows::core::{w, BSTR, PCWSTR};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, NetFwPolicy2, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
        NET_FW_MODIFY_STATE_OK, NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN,
        NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
        SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };

    struct Service(SC_HANDLE);
    impl Drop for Service {
        fn drop(&mut self) {
            if let Err(error) = unsafe { CloseServiceHandle(self.0) } {
                eprintln!("[guest] close firewall service query handle: {error}");
            }
        }
    }
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }
    // SAFETY: all service handles are owned; COM objects are used on this thread
    // and dropped before the matching CoUninitialize.
    unsafe {
        let manager = Service(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .context("query firewall service manager")?,
        );
        for name in [w!("BFE"), w!("MpsSvc")] {
            let service = Service(
                OpenServiceW(manager.0, name, SERVICE_QUERY_STATUS)
                    .context("open firewall service status")?,
            );
            let mut status = SERVICE_STATUS::default();
            QueryServiceStatus(service.0, &mut status).context("query firewall service status")?;
            ensure!(
                status.dwCurrentState == SERVICE_RUNNING,
                "firewall service is not running"
            );
        }
        CoInitializeEx(None, COINIT_MULTITHREADED)
            .ok()
            .context("initialize firewall policy query")?;
        let _com = Com;
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
            .context("open effective firewall policy")?;
        ensure!(
            policy.LocalPolicyModifyState()? == NET_FW_MODIFY_STATE_OK,
            "firewall policy modifications are overridden"
        );
        for profile in [
            NET_FW_PROFILE2_DOMAIN,
            NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE2_PUBLIC,
        ] {
            ensure!(
                policy.get_FirewallEnabled(profile)?.as_bool(),
                "firewall profile is disabled"
            );
            ensure!(
                policy.get_DefaultInboundAction(profile)? == NET_FW_ACTION_BLOCK,
                "effective inbound default is not block"
            );
            ensure!(
                policy.get_DefaultOutboundAction(profile)? == NET_FW_ACTION_BLOCK,
                "effective outbound default is not block"
            );
            ensure!(
                !policy.get_BlockAllInboundTraffic(profile)?.as_bool(),
                "firewall blocks authenticated management traffic"
            );
            ensure!(
                policy.get_ExcludedInterfaces(profile)?.is_empty(),
                "effective firewall excludes an interface"
            );
        }
        let rules = policy.Rules()?;
        ensure!(
            rules.Count()? == 2,
            "unexpected effective firewall rules remain"
        );
        let program = std::env::current_exe()?.to_string_lossy().into_owned();
        let expected_port = port.to_string();
        for (name, direction) in [
            ("WxcAgentIn", NET_FW_RULE_DIR_IN),
            ("WxcAgentOut", NET_FW_RULE_DIR_OUT),
        ] {
            let rule = rules.Item(&BSTR::from(name))?;
            ensure!(
                rule.Enabled()?.as_bool()
                    && rule.Action()? == NET_FW_ACTION_ALLOW
                    && rule.Direction()? == direction
                    && rule.Protocol()? == 6
                    && rule.Profiles()? == NET_FW_PROFILE2_ALL.0
                    && rule
                        .ApplicationName()?
                        .to_string()
                        .eq_ignore_ascii_case(&program)
                    && rule.LocalPorts()? == expected_port.as_str()
                    && matches_single_address(&rule.RemoteAddresses()?.to_string(), host),
                "effective management rule {name} differs from the required restriction"
            );
        }
    }
    Ok(())
}

/// Run a `netsh` command, returning an error if it exits non-zero.
async fn run_netsh(args: &[&str]) -> Result<()> {
    let output =
        Command::new(mxc_sdk::mxc_common::system_dir::system_directory().join("netsh.exe"))
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .await
            .with_context(|| format!("spawn netsh {:?}", args))?;

    if !output.status.success() {
        anyhow::bail!(
            "netsh {:?} exited with {}: {}",
            args,
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(2048)
                .collect::<String>()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_address_must_be_one_exact_host() {
        let host = "192.0.2.7".parse().unwrap();
        for address in ["192.0.2.7", "192.0.2.7/32", "192.0.2.7/255.255.255.255"] {
            assert!(matches_single_address(address, host));
        }
        for address in ["*", "192.0.2.0/24", "192.0.2.7,192.0.2.8", "192.0.2.8"] {
            assert!(!matches_single_address(address, host));
        }
    }
}
