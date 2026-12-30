// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Policy validation for the WSLc backend.
//!
//! WSLc honours a richer policy surface than IsolationSession, and each field
//! is bound to the phase where the daemon can actually apply it. Anything the
//! daemon cannot honour at a given phase is rejected (a `policy_validation`
//! envelope) rather than silently ignored:
//!
//! | Field                       | provision                    | start / stop / deprovision | exec                       |
//! |-----------------------------|------------------------------|----------------------------|----------------------------|
//! | `readwrite` / `readonly`    | honoured (volume mounts)     | rejected (immutable)       | rejected (immutable)       |
//! | `denied_paths`              | rejected if overlapping [^1] | rejected                   | rejected                   |
//! | `ui`                        | rejected (no UI primitive)   | rejected                   | rejected                   |
//! | `network.egress.*`          | honoured ([`network_mode`])  | rejected (immutable)       | rejected (immutable)       |
//! | `network.ingress.*`         | honoured ([`network_mode`])  | rejected (immutable)       | rejected (immutable)       |
//! | `runtimeConfig.networkProxy` | honoured ([`network_mode`]) | rejected                   | honoured (must match provision) |
//!
//! [^1]: a standalone `denied_path` is honoured by container isolation (unlisted
//! host paths are simply never mounted); only a denied path nested under a
//! mounted `rw`/`ro` parent is rejected, because WSLc has no overlay primitive
//! to mask a subtree of a mounted volume.
//!
//! Egress rules, mixed postures, port mappings without bridged networking and
//! a `networkProxy` with egress denied run behind the built-in proxy.
//!
//! Checks run filesystem → ui → network, so a request that trips several gets a
//! stable message rather than one that depends on field order (asserted by
//! tests). [`reject_ui_policy`] applies to both one-shot and state-aware validation.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::mxc_common::error::WxcError;
use crate::mxc_common::models::{
    ExecutionRequest, NetworkAction, NetworkCidr, NetworkEgressPolicy, NetworkPeer, NetworkPort,
    NetworkProtocol, PortMapping,
};
use crate::mxc_common::mxc_error::MxcError;
use crate::mxc_common::validator::NetworkPolicySupport;

use crate::wslc_common::image::RegistryAccess;
use crate::wslc_common::policy_mapping::validate_denied_path_overlap;
use crate::wslc_common::process_env::EnvScope;
use crate::wslc_gateway_policy as gateway;

const ERR_FILESYSTEM_IMMUTABLE: &str =
    "filesystem policy (readwritePaths / readonlyPaths / deniedPaths and processContainer.filesystem.enumeratePaths) is bound to the provision \
     phase and cannot be changed by the WSLc backend after provisioning";
const ERR_ENUMERATE_PATHS: &str =
    "processContainer.filesystem.enumeratePaths is not supported by the WSLc backend";
const ERR_NETWORK_IMMUTABLE: &str =
    "network mode is bound to the provision phase and cannot be changed by the WSLc backend after \
     provisioning";
const ERR_PROXY_AT_PHASE: &str =
    "runtimeConfig.networkProxy is only honoured on the provision and exec phases by the WSLc \
     backend";
const ERR_PROXY_URL_TOO_LONG: &str = "WSLc: runtimeConfig.networkProxy must not exceed 8192 bytes";
const ERR_PROXY_MISMATCH: &str =
    "WSLc: runtimeConfig.networkProxy on exec must match the proxy set at provision; omit it to \
     use the provisioned proxy";
const ERR_PROXY_URL_FORM: &str =
    "WSLc: runtimeConfig.networkProxy requires a proxy url reachable from inside the container; \
     a host-loopback proxy is not reachable from the container's own network namespace";
const ERR_PROXY_WITH_RULES: &str =
    "WSLc: runtimeConfig.networkProxy cannot be combined with egress filtering rules \
     (network.egress allow/deny); the proxy decides where traffic goes. Remove the rules or the \
     proxy";
const ERR_PROXY_WITH_EGRESS_ALLOW: &str =
    "WSLc: runtimeConfig.networkProxy with network.egress.default 'allow' requires bridged \
     networking. Set network.ingress.default and network.ingress.hostLoopback to 'allow', or set \
     network.egress.default to 'deny' so traffic leaves only through the proxy";
const ERR_PROXY_NOT_URL: &str =
    "WSLc: runtimeConfig.networkProxy requires a URL-backed proxy address";
const ERR_PROXY_LOOPBACK: &str =
    "WSLc: a runtimeConfig.networkProxy on Windows loopback must use 127.0.0.1 or localhost; \
     the built-in proxy relays only to Windows 127.0.0.1";
const ERR_UI_POLICY: &str =
    "WSLc: the ui section is not supported. The backend has no mechanism to enforce UI \
     restrictions on a container, so no ui posture is truthful here. Omitting the ui section is \
     accepted but applies no restriction — it is not the lockdown the schema's default implies. \
     Use a backend that enforces UI policy if you need one";
const ERR_PROXY_CREDENTIALS_IN_ARGV: &str =
    "WSLc: runtimeConfig.networkProxy must not carry credentials when \
     process.env is supplied without process.inheritDefaultEnv. That combination replaces the \
     container image's environment, which WSLc performs by prefixing the command line with \
     'env -i NAME=VALUE', so the proxy URL becomes a process argument readable through \
     /proc/<pid>/cmdline for the lifetime of the command. Set process.inheritDefaultEnv to keep \
     the URL out of the command line, use a proxy that needs no inline credentials, or supply \
     them to the proxy itself";

pub(crate) fn network_policy_support() -> NetworkPolicySupport {
    NetworkPolicySupport::EGRESS_DEFAULT
        | NetworkPolicySupport::EGRESS_RULES
        | NetworkPolicySupport::INGRESS_DEFAULT
        | NetworkPolicySupport::HOST_LOOPBACK
        | NetworkPolicySupport::RUNTIME_PROXY
}

/// How a container is networked.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// No network at all.
    #[default]
    None,
    /// The session's NAT network, unfiltered.
    Bridged,
    /// An internal network whose only way out is the built-in proxy.
    Proxied(ProxiedEgress),
}

impl NetworkMode {
    /// Whether the built-in proxy needs the session to reach Windows loopback.
    pub fn session_host_loopback(&self) -> bool {
        match self {
            NetworkMode::Proxied(proxied) => {
                proxied.host_loopback
                    || matches!(
                        proxied.custom_proxy,
                        Some(CustomProxy {
                            host: CustomProxyHost::Address(None),
                            ..
                        })
                    )
            }
            NetworkMode::None | NetworkMode::Bridged => false,
        }
    }

    /// An image pull runs on the host's network, so only egress that
    /// defaults to allow may trigger one.
    pub fn registry_access(&self) -> RegistryAccess {
        match self {
            NetworkMode::None => RegistryAccess::Denied,
            NetworkMode::Bridged => RegistryAccess::Allowed,
            NetworkMode::Proxied(proxied) if proxied.egress.default == gateway::Action::Allow => {
                RegistryAccess::Allowed
            }
            NetworkMode::Proxied(_) => RegistryAccess::Denied,
        }
    }
}

/// Egress filtering for [`NetworkMode::Proxied`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxiedEgress {
    pub egress: gateway::Egress,
    /// Relay `host.wslc.internal` to Windows loopback.
    pub host_loopback: bool,
    /// Where the built-in proxy relays instead of filtering itself.
    pub custom_proxy: Option<CustomProxy>,
    /// Parts of the policy that have no effect behind the proxy.
    pub warnings: Vec<String>,
}

impl ProxiedEgress {
    pub(crate) fn warning_lines(&self) -> impl Iterator<Item = String> + '_ {
        self.warnings
            .iter()
            .map(|warning| format!("WARNING: WSLc: {warning}"))
    }
}

/// A `runtimeConfig.networkProxy` behind the built-in proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomProxy {
    /// The configured URL.
    pub url: String,
    pub host: CustomProxyHost,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomProxyHost {
    /// Resolved on Windows when the built-in proxy starts.
    Name(String),
    /// `None` is Windows 127.0.0.1.
    Address(Option<Ipv4Addr>),
}

/// Choose how a container is networked, rejecting what the chosen mode cannot
/// enforce. Port mappings are their own grant, so an otherwise isolated
/// container with them is proxied rather than unnetworked.
pub(crate) fn network_mode(
    request: &ExecutionRequest,
    port_mappings: &[PortMapping],
) -> Result<NetworkMode, MxcError> {
    let egress = request.policy.network_egress.clone().unwrap_or_default();
    let ingress = request.policy.network_ingress.clone().unwrap_or_default();
    let proxy = request.policy.network_proxy.is_enabled();
    check_port_mapping_addresses(port_mappings, ingress.default)?;
    let has_port_mappings = !port_mappings.is_empty();

    // Nothing reaches a container with no network, so ingress and deny
    // rules are already enforced.
    if egress.default == NetworkAction::Deny
        && egress.allow.is_empty()
        && ingress.default == NetworkAction::Deny
        && ingress.host_loopback == NetworkAction::Deny
    {
        if !proxy && !has_port_mappings {
            return Ok(NetworkMode::None);
        }
    } else if egress.default == NetworkAction::Allow
        && egress.allow.is_empty()
        && egress.deny.is_empty()
        && ingress.default == NetworkAction::Allow
        && ingress.host_loopback == NetworkAction::Allow
    {
        return Ok(NetworkMode::Bridged);
    }

    let host_loopback = ingress.host_loopback == NetworkAction::Allow;
    let custom_proxy = if proxy {
        if !egress.allow.is_empty() || !egress.deny.is_empty() {
            return Err(MxcError::policy_validation(ERR_PROXY_WITH_RULES));
        }
        if egress.default == NetworkAction::Allow {
            return Err(MxcError::policy_validation(ERR_PROXY_WITH_EGRESS_ALLOW));
        }
        Some(custom_proxy(request)?)
    } else {
        None
    };
    let mut proxied = proxied_egress(&egress)?;
    proxied.host_loopback = host_loopback;
    proxied.custom_proxy = custom_proxy;
    Ok(NetworkMode::Proxied(proxied))
}

/// Reject WSLC port mappings the WSLC runtime cannot apply, and mappings
/// that overlap on a Windows port and address.
///
/// The JSON contract already rejects a zero port and a non-TCP protocol, but a
/// caller building the runtime config directly bypasses it, and the daemon
/// would apply any other protocol as TCP.
pub(crate) fn validate_port_mappings(
    field_path: &str,
    mappings: &[PortMapping],
) -> Result<(), MxcError> {
    let malformed = |message: String| WxcError::ConfigParse(message).into_state_aware();
    for (index, mapping) in mappings.iter().enumerate() {
        for (name, port) in [
            ("windowsPort", mapping.windows_port),
            ("containerPort", mapping.container_port),
        ] {
            if port == 0 {
                return Err(malformed(format!(
                    "{field_path}[{index}]: '{name}' must be > 0"
                )));
            }
        }
        if mapping.protocol != "tcp" {
            return Err(malformed(format!(
                "{field_path}[{index}]: 'protocol' must be 'tcp', got '{}'",
                mapping.protocol
            )));
        }
    }

    // `0.0.0.0` covers every IPv4 address.
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut by_address: HashMap<(u16, IpAddr), usize> = HashMap::new();
    let mut first_ipv4: HashMap<u16, usize> = HashMap::new();
    for (later, mapping) in mappings.iter().enumerate() {
        let port = mapping.windows_port;
        let address = mapping.effective_windows_address();
        let overlapping = if address == any {
            first_ipv4.get(&port)
        } else {
            by_address
                .get(&(port, address))
                .or_else(|| by_address.get(&(port, any)).filter(|_| address.is_ipv4()))
        };
        if let Some(&earlier) = overlapping {
            let other_address = mappings[earlier].effective_windows_address();
            // SDK v2: policy_validation. See docs/development/plans/sdk-v2-error-codes.md.
            return Err(malformed(format!(
                "{field_path}[{later}]: windowsPort {port} on {address} overlaps \
                 {field_path}[{earlier}] on {other_address}"
            )));
        }
        by_address.insert((port, address), later);
        if address.is_ipv4() {
            first_ipv4.entry(port).or_insert(later);
        }
    }
    Ok(())
}

/// Reject a mapping WSLC can't serve on its Windows address, and one that
/// exposes the workload beyond loopback without `ingress.default` 'allow'.
fn check_port_mapping_addresses(
    mappings: &[PortMapping],
    ingress: NetworkAction,
) -> Result<(), MxcError> {
    for mapping in mappings {
        let address = mapping.effective_windows_address();
        let rejected = |reason: &str| {
            MxcError::policy_validation(format!(
                "WSLc: port mapping windowsPort {} on {address} {reason}",
                mapping.windows_port
            ))
        };
        match address {
            IpAddr::V4(v4) if v4 == Ipv4Addr::LOCALHOST => {}
            IpAddr::V6(v6) if v6.is_loopback() => {}
            IpAddr::V4(v4) if v4.is_loopback() => {
                return Err(rejected(
                    "isn't supported: WSLC forwards only 127.0.0.1 on Windows loopback",
                ));
            }
            IpAddr::V4(v4) if v4.is_multicast() || v4.is_broadcast() => {
                return Err(rejected("isn't supported: use a unicast address"));
            }
            IpAddr::V6(_) => {
                return Err(rejected(
                    "isn't supported: WSLC doesn't forward IPv6 addresses other than ::1",
                ));
            }
            IpAddr::V4(_) if ingress != NetworkAction::Allow => {
                return Err(rejected(
                    "requires network.ingress.default 'allow', since it accepts connections \
                     from beyond this machine",
                ));
            }
            IpAddr::V4(_) => {}
        }
    }
    Ok(())
}

fn custom_proxy(request: &ExecutionRequest) -> Result<CustomProxy, MxcError> {
    let invalid = |reason: &str| {
        MxcError::policy_validation(format!("WSLc: runtimeConfig.networkProxy {reason}"))
    };
    let url =
        exec_proxy_url(request).ok_or_else(|| MxcError::policy_validation(ERR_PROXY_NOT_URL))?;
    let parsed = url::Url::parse(url).map_err(|_| invalid("is not a valid URL"))?;
    let port = parsed
        .port_or_known_default()
        .filter(|&port| port != 0)
        .ok_or_else(|| invalid("must name a port"))?;
    if port == 53 {
        return Err(invalid(
            "can't use port 53, where the built-in proxy serves DNS",
        ));
    }
    let host = match parsed.host() {
        Some(url::Host::Ipv4(ip)) => CustomProxyHost::Address(relayed_proxy_address(ip)?),
        Some(url::Host::Domain(name)) => match name.parse::<Ipv4Addr>() {
            Ok(ip) => CustomProxyHost::Address(relayed_proxy_address(ip)?),
            Err(_) if name.eq_ignore_ascii_case("localhost") => {
                CustomProxyHost::Address(relayed_proxy_address(Ipv4Addr::LOCALHOST)?)
            }
            Err(_) => CustomProxyHost::Name(name.to_string()),
        },
        Some(url::Host::Ipv6(_)) => {
            return Err(invalid(
                "must use a hostname or an IPv4 address; the built-in proxy carries IPv4 only",
            ))
        }
        None => return Err(invalid("must name a host")),
    };
    if matches!(host, CustomProxyHost::Address(_)) && parsed.scheme() == "https" {
        return Err(invalid(
            "with an IP address or loopback host must use http://. The workload reaches it at \
             the built-in proxy's address, which the proxy's certificate can't name; use the \
             proxy's hostname for https://",
        ));
    }
    Ok(CustomProxy {
        url: url.to_string(),
        host,
        port,
    })
}

/// The address the built-in proxy relays a custom proxy at; `None` is
/// Windows 127.0.0.1, the only loopback address WSL relays to.
pub(crate) fn relayed_proxy_address(ip: Ipv4Addr) -> Result<Option<Ipv4Addr>, MxcError> {
    if ip == Ipv4Addr::LOCALHOST {
        return Ok(None);
    }
    if ip.is_loopback() || ip.is_unspecified() {
        return Err(MxcError::policy_validation(ERR_PROXY_LOOPBACK));
    }
    if gateway::GATEWAY_SUBNETS.contains(ip) {
        return Err(MxcError::policy_validation(format!(
            "WSLc: runtimeConfig.networkProxy address {ip} is inside {}, which the built-in \
             proxy reserves for its own networks",
            gateway::GATEWAY_SUBNETS
        )));
    }
    if let Some(range) = gateway::ALWAYS_DENIED.iter().find(|c| c.contains(ip)) {
        return Err(MxcError::policy_validation(format!(
            "WSLc: runtimeConfig.networkProxy address {ip} is inside {range}, which the built-in \
             proxy never relays to"
        )));
    }
    Ok(Some(ip))
}

/// Lower egress rules to the proxy's TCP-only rules.
fn proxied_egress(egress: &NetworkEgressPolicy) -> Result<ProxiedEgress, MxcError> {
    let mut allow = Vec::with_capacity(egress.allow.len());
    for rule in &egress.allow {
        if rule.ports.is_empty() {
            return Err(MxcError::policy_validation(
                "WSLc: network.egress.allow supports only protocol 'tcp', and an entry without \
                 ports allows every protocol; the built-in proxy carries TCP only. Use \"ports\": \
                 [{\"protocol\": \"tcp\"}] to allow every TCP port",
            ));
        }
        if let Some(port) = rule
            .ports
            .iter()
            .find(|p| p.protocol != NetworkProtocol::Tcp)
        {
            return Err(MxcError::policy_validation(format!(
                "WSLc: network.egress.allow supports only protocol 'tcp' (got '{}'); the \
                 built-in proxy carries TCP only",
                protocol_name(port.protocol)
            )));
        }
        let to = targets(&rule.to)?;
        if let Some(target) = to
            .iter()
            .find(|t| gateway::GATEWAY_SUBNETS.contains_network(&t.cidr))
        {
            return Err(MxcError::policy_validation(format!(
                "WSLc: network.egress.allow target {} is inside {}, which the built-in proxy \
                 reserves for its own networks",
                target.cidr,
                gateway::GATEWAY_SUBNETS
            )));
        }
        allow.push(gateway::Rule {
            to,
            ports: port_ranges(&rule.ports)?,
        });
    }

    let mut deny = Vec::with_capacity(egress.deny.len());
    let mut warnings = Vec::new();
    for rule in &egress.deny {
        let to = targets(&rule.to)?;
        let (tcp, other): (Vec<NetworkPort>, Vec<NetworkPort>) = rule
            .ports
            .iter()
            .cloned()
            .partition(|p| matches!(p.protocol, NetworkProtocol::Tcp | NetworkProtocol::Any));
        for port in &other {
            warnings.push(format!(
                "network.egress.deny entry for '{}' has no effect: the built-in proxy carries \
                 TCP only",
                protocol_name(port.protocol)
            ));
        }
        if !rule.ports.is_empty() && tcp.is_empty() {
            continue;
        }
        deny.push(gateway::Rule {
            to,
            ports: port_ranges(&tcp)?,
        });
    }

    Ok(ProxiedEgress {
        egress: gateway::Egress {
            default: match egress.default {
                NetworkAction::Allow => gateway::Action::Allow,
                NetworkAction::Deny => gateway::Action::Deny,
            },
            allow,
            deny,
        },
        host_loopback: false,
        custom_proxy: None,
        warnings,
    })
}

fn protocol_name(protocol: NetworkProtocol) -> &'static str {
    match protocol {
        NetworkProtocol::Tcp => "tcp",
        NetworkProtocol::Udp => "udp",
        NetworkProtocol::Icmp => "icmp",
        NetworkProtocol::Any => "any",
    }
}

/// An empty `to` matches every IPv4 destination.
fn targets(to: &[NetworkPeer]) -> Result<Vec<gateway::Target>, MxcError> {
    if to.is_empty() {
        return Ok(vec![gateway::Target {
            cidr: gateway::Cidr::new(std::net::Ipv4Addr::UNSPECIFIED, 0),
            except: Vec::new(),
        }]);
    }
    to.iter()
        .map(|peer| {
            Ok(gateway::Target {
                cidr: ipv4_cidr(&peer.cidr)?,
                except: peer
                    .except
                    .iter()
                    .map(ipv4_cidr)
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
}

fn ipv4_cidr(cidr: &NetworkCidr) -> Result<gateway::Cidr, MxcError> {
    match cidr.address {
        IpAddr::V4(address) if cidr.prefix_length <= 32 => {
            Ok(gateway::Cidr::new(address, cidr.prefix_length))
        }
        IpAddr::V4(address) => Err(MxcError::policy_validation(format!(
            "WSLc: network.egress CIDR {address}/{} has an invalid prefix length",
            cidr.prefix_length
        ))),
        IpAddr::V6(address) => Err(MxcError::policy_validation(format!(
            "WSLc: network.egress CIDR {address}/{} is IPv6; the built-in proxy supports IPv4 \
             only",
            cidr.prefix_length
        ))),
    }
}

/// TCP port ranges; `None` matches every port.
fn port_ranges(ports: &[NetworkPort]) -> Result<Option<Vec<gateway::PortRange>>, MxcError> {
    let mut ranges = Vec::with_capacity(ports.len());
    let mut every_port = ports.is_empty();
    for port in ports {
        match (port.port, port.end_port) {
            (Some(0), _) | (_, Some(0)) => {
                return Err(MxcError::policy_validation(
                    "WSLc: network.egress port values must be between 1 and 65535",
                ));
            }
            (None, Some(end)) => {
                return Err(MxcError::policy_validation(format!(
                    "WSLc: network.egress endPort {end} needs a matching port"
                )));
            }
            (Some(start), Some(end)) if end < start => {
                return Err(MxcError::policy_validation(format!(
                    "WSLc: network.egress port range {start}-{end} ends before it starts"
                )));
            }
            (Some(start), end) => ranges.push(gateway::PortRange {
                start,
                end: end.unwrap_or(start),
            }),
            (None, None) => every_port = true,
        }
    }
    Ok((!every_port).then_some(ranges))
}

/// Validate the request for the provision phase. `rw` / `ro` paths become
/// volume mounts; [`network_mode`] checks the network policy.
pub(crate) fn validate_provision_policy(request: &ExecutionRequest) -> Result<(), MxcError> {
    if !request.policy.enumerate_paths.is_empty() {
        return Err(MxcError::policy_validation(ERR_ENUMERATE_PATHS));
    }
    validate_denied_path_overlap(
        &request.policy.readwrite_paths,
        &request.policy.readonly_paths,
        &request.policy.denied_paths,
    )
    .map_err(MxcError::policy_validation)?;
    reject_ui_policy(request)?;
    reject_non_url_proxy(request)
}

/// Validate the request for start / stop / deprovision. These phases carry no
/// applicable policy: filesystem and network mode are fixed at provision and
/// the proxy is an exec-time concern. A UI policy is never supported.
pub(crate) fn validate_post_provision_policy(request: &ExecutionRequest) -> Result<(), MxcError> {
    reject_filesystem_policy(request)?;
    reject_ui_policy(request)?;
    reject_post_provision_network_mode(request)?;
    if request.policy.network_proxy.is_enabled() {
        return Err(MxcError::policy_validation(ERR_PROXY_AT_PHASE));
    }
    Ok(())
}

/// Validate the request for the exec phase. Filesystem, network mode and `ui`
/// are rejected; the cooperative proxy is honoured and must be in `url` form so
/// a routable value reaches the container.
pub(crate) fn validate_exec_policy(request: &ExecutionRequest) -> Result<(), MxcError> {
    reject_filesystem_policy(request)?;
    reject_ui_policy(request)?;
    reject_post_provision_network_mode(request)?;
    reject_non_url_proxy(request)?;
    reject_proxy_credentials_in_argv(request)?;
    Ok(())
}

/// The proxy must be a URL so a routable value reaches the container.
fn reject_non_url_proxy(request: &ExecutionRequest) -> Result<(), MxcError> {
    if !request.policy.network_proxy.is_enabled() {
        return Ok(());
    }
    let url =
        exec_proxy_url(request).ok_or_else(|| MxcError::policy_validation(ERR_PROXY_URL_FORM))?;
    check_proxy_url_len(url).map_err(MxcError::policy_validation)
}

/// Upper bound on a proxy URL. The daemon copies it into several environment
/// variables after the IPC frame-size check, so this bounds that expansion.
const MAX_PROXY_URL_BYTES: usize = 8192;

fn check_proxy_url_len(url: &str) -> Result<(), &'static str> {
    if url.len() > MAX_PROXY_URL_BYTES {
        return Err(ERR_PROXY_URL_TOO_LONG);
    }
    Ok(())
}

/// Refuse a credential-bearing proxy URL for a request that replaces the image
/// environment.
///
/// [`EnvScope::Replace`] carries every entry as a command-line argument, and
/// `apply_cooperative_proxy_env` puts the configured URL among them, so the
/// credential would be readable through `/proc/<pid>/cmdline` while the command
/// runs. The other scopes leave the entries with the SDK's environment setter,
/// which argv never sees.
pub(crate) fn reject_proxy_credentials_in_argv(request: &ExecutionRequest) -> Result<(), MxcError> {
    match exec_proxy_url(request) {
        Some(url) if exposes_proxy_credentials(EnvScope::of(request), url) => {
            Err(MxcError::policy_validation(ERR_PROXY_CREDENTIALS_IN_ARGV))
        }
        _ => Ok(()),
    }
}

fn exposes_proxy_credentials(scope: EnvScope, url: &str) -> bool {
    scope == EnvScope::Replace && crate::mxc_common::proxy_env::proxy_url_has_credentials(url)
}

/// The proxy URL an exec runs under: its own, or the one the container was
/// provisioned with when it names none. A proxied container reaches only its
/// provisioned proxy. The daemon calls this because only it holds the
/// provisioned URL; the error is a rejection message that never repeats
/// either URL.
pub fn resolve_exec_proxy<'a>(
    provisioned: Option<&'a str>,
    requested: Option<&'a str>,
    scope: EnvScope,
    proxied: bool,
) -> Result<Option<&'a str>, &'static str> {
    if (proxied || provisioned.is_some()) && requested.is_some() && provisioned != requested {
        return Err(ERR_PROXY_MISMATCH);
    }
    let url = requested.or(provisioned);
    if let Some(url) = url {
        check_proxy_url_len(url)?;
        if exposes_proxy_credentials(scope, url) {
            return Err(ERR_PROXY_CREDENTIALS_IN_ARGV);
        }
    }
    Ok(url)
}

/// The routable proxy URL to inject at exec, or `None` when the proxy is
/// disabled or specified without an original URL.
/// Borrows from the request so presence validation does not allocate.
pub(crate) fn exec_proxy_url(request: &ExecutionRequest) -> Option<&str> {
    if !request.policy.network_proxy.is_enabled() {
        return None;
    }
    request
        .policy
        .network_proxy
        .address
        .as_ref()
        .and_then(|addr| addr.original_url.as_deref())
}

fn reject_filesystem_policy(request: &ExecutionRequest) -> Result<(), MxcError> {
    if !request.policy.readwrite_paths.is_empty()
        || !request.policy.readonly_paths.is_empty()
        || !request.policy.enumerate_paths.is_empty()
        || !request.policy.denied_paths.is_empty()
    {
        return Err(MxcError::policy_validation(ERR_FILESYSTEM_IMMUTABLE));
    }
    Ok(())
}

/// Reject any supplied UI policy: WSLc cannot enforce UI restrictions.
pub(crate) fn reject_ui_policy(request: &ExecutionRequest) -> Result<(), MxcError> {
    if request.policy.ui_specified {
        return Err(MxcError::policy_validation(ERR_UI_POLICY));
    }
    Ok(())
}

/// Reject any network *mode* field supplied after provision: the posture is
/// bound to the provision phase. Presence, not value — an explicit
/// `egress.default: "deny"` must still be rejected.
/// The cooperative proxy is a separate exec-time concern handled by the callers.
fn reject_post_provision_network_mode(request: &ExecutionRequest) -> Result<(), MxcError> {
    if request.policy.network_mode_specified
        || request.policy.network_egress.is_some()
        || request.policy.network_ingress.is_some()
    {
        return Err(MxcError::policy_validation(ERR_NETWORK_IMMUTABLE));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mxc_common::models::{
        ContainerPolicy, NetworkEgressPolicy, NetworkIngressPolicy, ProxyAddress, ProxyConfig,
        UiPolicy,
    };
    use crate::mxc_common::mxc_error::MxcErrorCode;

    fn request_with_policy(policy: ContainerPolicy) -> ExecutionRequest {
        ExecutionRequest {
            policy,
            ..Default::default()
        }
    }

    fn url_proxy() -> ProxyConfig {
        ProxyConfig {
            address: Some(ProxyAddress::from_url(
                "http://127.0.0.1:8888",
                "127.0.0.1".to_string(),
                8888,
            )),
        }
    }

    fn non_url_proxy() -> ProxyConfig {
        ProxyConfig {
            address: Some(ProxyAddress::new("127.0.0.1".to_string(), 8888)),
        }
    }

    fn credential_proxy() -> ProxyConfig {
        ProxyConfig {
            address: Some(ProxyAddress::from_url(
                "http://alice:hunter2@proxy.example:8080",
                "proxy.example".to_string(),
                8080,
            )),
        }
    }

    fn credential_proxy_request(
        env: Option<Vec<&str>>,
        inherit_default_env: bool,
    ) -> ExecutionRequest {
        ExecutionRequest {
            policy: ContainerPolicy {
                network_proxy: credential_proxy(),
                ..Default::default()
            },
            env: env.map(|e| e.into_iter().map(String::from).collect()),
            inherit_default_env,
            ..Default::default()
        }
    }

    fn assert_policy_validation(err: MxcError, needle: &str) {
        assert_eq!(err.code, MxcErrorCode::PolicyValidation);
        assert!(
            err.message.contains(needle),
            "expected {:?} in {:?}",
            needle,
            err.message
        );
    }

    fn parsed(source: &str) -> ExecutionRequest {
        let request = crate::mxc_common::config_parser::load_mxc_request_from_json(
            source,
            &mut crate::mxc_common::logger::Logger::new(crate::mxc_common::logger::Mode::Buffer),
        )
        .unwrap();
        match request {
            crate::mxc_common::state_aware_request::MxcRequest::OneShot(request) => request,
            crate::mxc_common::state_aware_request::MxcRequest::StateAware(request) => {
                request.into_request()
            }
        }
    }

    #[test]
    fn every_directional_posture_is_provisioned() {
        for egress in ["allow", "deny"] {
            for ingress in ["allow", "deny"] {
                for loopback in ["allow", "deny"] {
                    let source = format!(
                        r#"{{"version":"0.9.0-alpha","phase":"provision","containment":"wslc","network":{{"egress":{{"default":"{egress}"}},"ingress":{{"default":"{ingress}","hostLoopback":"{loopback}"}}}}}}"#
                    );
                    let request = parsed(&source);
                    validate_provision_policy(&request).unwrap();
                    let mode = network_mode(&request, &[]).unwrap();
                    match (egress, ingress, loopback) {
                        ("deny", "deny", "deny") => assert_eq!(mode, NetworkMode::None),
                        ("allow", "allow", "allow") => assert_eq!(mode, NetworkMode::Bridged),
                        _ => assert!(matches!(mode, NetworkMode::Proxied(_)), "{source}"),
                    }
                    assert_eq!(
                        mode.registry_access() == RegistryAccess::Allowed,
                        egress == "allow",
                        "{source}"
                    );
                }
            }
        }
        let defaults =
            parsed(r#"{"version":"0.9.0-alpha","phase":"provision","containment":"wslc"}"#);
        validate_provision_policy(&defaults).unwrap();
        assert_eq!(network_mode(&defaults, &[]).unwrap(), NetworkMode::None);
    }

    #[test]
    fn provision_rejects_enumerate_paths() {
        let request = request_with_policy(ContainerPolicy {
            enumerate_paths: vec!["C:\\tools".to_string()],
            ..Default::default()
        });

        assert_policy_validation(
            validate_provision_policy(&request).unwrap_err(),
            ERR_ENUMERATE_PATHS,
        );
    }

    #[test]
    fn runtime_proxy_only_exec_inherits_mode_and_retains_guest_routable_url() {
        let request = parsed(
            r#"{"version":"0.9.0-alpha","phase":"exec","sandboxId":"wslc:0123456789abcdef0123456789abcdef","process":{"commandLine":"echo"},"runtimeConfig":{"networkProxy":"http://proxy.example:8080"}}"#,
        );
        assert!(!request.policy.network_specified);
        assert!(!request.policy.network_mode_specified);
        assert!(request.policy.runtime_network_proxy_specified);
        assert!(request.policy.network_egress.is_none());
        assert!(request.policy.network_ingress.is_none());
        crate::mxc_common::validator::validate_state_aware_network_policy_support(
            &request,
            network_policy_support(),
        )
        .unwrap();
        validate_exec_policy(&request).unwrap();
        assert_eq!(exec_proxy_url(&request), Some("http://proxy.example:8080"));

        for network in [r#"{}"#, r#"{"egress":{"default":"deny"}}"#] {
            let source = format!(
                r#"{{"version":"0.9.0-alpha","phase":"exec","sandboxId":"wslc:0123456789abcdef0123456789abcdef","process":{{"commandLine":"echo"}},"network":{network},"runtimeConfig":{{"networkProxy":"http://proxy.example:8080"}}}}"#
            );
            assert_policy_validation(
                validate_exec_policy(&parsed(&source)).unwrap_err(),
                "network mode",
            );
        }
    }

    #[test]
    fn a_bridged_proxy_is_cooperative_and_an_isolated_one_is_relayed() {
        let bridged = parsed(
            r#"{"version":"0.9.0-alpha","containment":"wslc","process":{"commandLine":"echo"},"network":{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}},"runtimeConfig":{"networkProxy":"http://proxy.example:8080"}}"#,
        );
        assert_eq!(network_mode(&bridged, &[]).unwrap(), NetworkMode::Bridged);
        assert_eq!(exec_proxy_url(&bridged), Some("http://proxy.example:8080"));
        let isolated = parsed(
            r#"{"version":"0.9.0-alpha","containment":"wslc","process":{"commandLine":"echo"},"runtimeConfig":{"networkProxy":"http://proxy.example:8080"}}"#,
        );
        let NetworkMode::Proxied(proxied) = network_mode(&isolated, &[]).unwrap() else {
            panic!("an isolated proxy must be relayed by the built-in proxy");
        };
        assert!(proxied.custom_proxy.is_some());
    }

    #[test]
    fn egress_rules_are_advertised_but_proxy_peer_identity_is_not() {
        assert!(network_policy_support().contains(NetworkPolicySupport::EGRESS_RULES));
        assert!(!network_policy_support().contains(NetworkPolicySupport::PROXY_PEER_IDENTITY));
    }

    #[test]
    fn provision_accepts_rw_ro_and_network_mode() {
        let req = request_with_policy(ContainerPolicy {
            readwrite_paths: vec!["C:\\src".to_string()],
            readonly_paths: vec!["C:\\data".to_string()],
            network_egress: Some(NetworkEgressPolicy {
                default: NetworkAction::Allow,
                ..Default::default()
            }),
            network_ingress: Some(NetworkIngressPolicy {
                default: NetworkAction::Allow,
                host_loopback: NetworkAction::Allow,
            }),
            ..Default::default()
        });
        validate_provision_policy(&req).unwrap();
    }

    #[test]
    fn provision_accepts_standalone_denied_path() {
        let directory = tempfile::tempdir_in(".").unwrap();
        let root = std::env::current_dir().unwrap().join(directory.path());
        let mounted = root.join("mounted");
        let denied = root.join("denied");
        std::fs::create_dir(&mounted).unwrap();
        std::fs::create_dir(&denied).unwrap();

        let req = request_with_policy(ContainerPolicy {
            readwrite_paths: vec![mounted.to_string_lossy().into_owned()],
            denied_paths: vec![denied.to_string_lossy().into_owned()],
            ..Default::default()
        });
        validate_provision_policy(&req).unwrap();
    }

    #[test]
    fn provision_rejects_denied_nested_under_mount() {
        let req = request_with_policy(ContainerPolicy {
            readwrite_paths: vec!["C:\\src".to_string()],
            denied_paths: vec!["C:\\src\\secret".to_string()],
            ..Default::default()
        });
        assert_policy_validation(validate_provision_policy(&req).unwrap_err(), "deniedPaths");
    }

    #[test]
    fn provision_accepts_a_url_proxy_and_rejects_any_other() {
        for network in [
            r#""network":{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}},"#,
            "",
        ] {
            let req = parsed(&format!(
                r#"{{"version":"1.1.0-alpha","phase":"provision","containment":"wslc",{network}"runtimeConfig":{{"networkProxy":"http://proxy.example:8080"}}}}"#
            ));
            validate_provision_policy(&req).unwrap();
        }
        let req = request_with_policy(ContainerPolicy {
            network_proxy: non_url_proxy(),
            ..Default::default()
        });
        assert_policy_validation(validate_provision_policy(&req).unwrap_err(), "url");
    }

    #[test]
    fn a_proxy_url_longer_than_the_limit_is_rejected() {
        let at_limit = format!(
            "http://p.example:8080/{}",
            "a".repeat(MAX_PROXY_URL_BYTES - 22)
        );
        assert_eq!(at_limit.len(), MAX_PROXY_URL_BYTES);
        let over_limit = format!("{at_limit}a");
        assert_eq!(
            resolve_exec_proxy(None, Some(&at_limit), EnvScope::Merge, false),
            Ok(Some(at_limit.as_str()))
        );
        assert_eq!(
            resolve_exec_proxy(None, Some(&over_limit), EnvScope::Merge, false),
            Err(ERR_PROXY_URL_TOO_LONG)
        );
        assert_eq!(
            resolve_exec_proxy(Some(&over_limit), None, EnvScope::Merge, false),
            Err(ERR_PROXY_URL_TOO_LONG)
        );

        let exec = |url: &str| {
            parsed(&format!(
                r#"{{"version":"0.9.0-alpha","phase":"exec","sandboxId":"wslc:0123456789abcdef0123456789abcdef","process":{{"commandLine":"echo"}},"runtimeConfig":{{"networkProxy":"{url}"}}}}"#
            ))
        };
        validate_exec_policy(&exec(&at_limit)).unwrap();
        assert_policy_validation(
            validate_exec_policy(&exec(&over_limit)).unwrap_err(),
            "8192 bytes",
        );
    }

    #[test]
    fn an_exec_runs_under_its_own_or_the_provisioned_proxy_but_not_a_different_one() {
        let provisioned = Some("http://proxy.example:8080");
        for requested in [None, provisioned] {
            assert_eq!(
                resolve_exec_proxy(provisioned, requested, EnvScope::Merge, false),
                Ok(provisioned)
            );
        }
        assert_eq!(
            resolve_exec_proxy(None, provisioned, EnvScope::Merge, false),
            Ok(provisioned)
        );
        assert_eq!(
            resolve_exec_proxy(
                provisioned,
                Some("http://other.example:8080"),
                EnvScope::Merge,
                false
            ),
            Err(ERR_PROXY_MISMATCH)
        );
        assert_eq!(
            resolve_exec_proxy(None, provisioned, EnvScope::Merge, true),
            Err(ERR_PROXY_MISMATCH)
        );
        assert_eq!(
            resolve_exec_proxy(provisioned, None, EnvScope::Merge, true),
            Ok(provisioned)
        );
    }

    #[test]
    fn a_replaced_environment_refuses_a_credential_bearing_provisioned_proxy() {
        let url = credential_proxy().address.unwrap().original_url.unwrap();
        assert_eq!(
            resolve_exec_proxy(Some(&url), None, EnvScope::Replace, false),
            Err(ERR_PROXY_CREDENTIALS_IN_ARGV)
        );
        assert_eq!(
            resolve_exec_proxy(Some(&url), None, EnvScope::Merge, false),
            Ok(Some(url.as_str()))
        );
    }

    // ---- post-provision (start / stop / deprovision) ----

    #[test]
    fn post_provision_accepts_empty_policy() {
        validate_post_provision_policy(&ExecutionRequest::default()).unwrap();
    }

    #[test]
    fn post_provision_rejects_filesystem() {
        let req = request_with_policy(ContainerPolicy {
            readwrite_paths: vec!["C:\\src".to_string()],
            ..Default::default()
        });
        assert_policy_validation(
            validate_post_provision_policy(&req).unwrap_err(),
            "provision phase",
        );
    }

    #[test]
    fn post_provision_rejects_network_mode_by_presence() {
        // Even an explicit directional deny (equal to the default) must be
        // rejected post-provision: presence, not value, is what matters.
        let req = request_with_policy(ContainerPolicy {
            network_mode_specified: true,
            ..Default::default()
        });
        assert_policy_validation(
            validate_post_provision_policy(&req).unwrap_err(),
            "network mode",
        );
    }

    #[test]
    fn post_provision_rejects_proxy() {
        let req = request_with_policy(ContainerPolicy {
            network_proxy: url_proxy(),
            ..Default::default()
        });
        assert_policy_validation(
            validate_post_provision_policy(&req).unwrap_err(),
            "exec phase",
        );
    }

    // ---- exec ----

    #[test]
    fn exec_accepts_url_proxy() {
        let req = request_with_policy(ContainerPolicy {
            network_proxy: url_proxy(),
            ..Default::default()
        });
        validate_exec_policy(&req).unwrap();
        assert_eq!(exec_proxy_url(&req), Some("http://127.0.0.1:8888"));
    }

    #[test]
    fn exec_rejects_non_url_proxy() {
        let req = request_with_policy(ContainerPolicy {
            network_proxy: non_url_proxy(),
            ..Default::default()
        });
        assert_policy_validation(validate_exec_policy(&req).unwrap_err(), "url");
        assert!(exec_proxy_url(&req).is_none());
    }

    #[test]
    fn exec_rejects_filesystem() {
        let req = request_with_policy(ContainerPolicy {
            readonly_paths: vec!["C:\\data".to_string()],
            ..Default::default()
        });
        assert_policy_validation(validate_exec_policy(&req).unwrap_err(), "provision phase");
    }

    #[test]
    fn exec_rejects_network_mode_by_presence() {
        let req = request_with_policy(ContainerPolicy {
            network_mode_specified: true,
            ..Default::default()
        });
        assert_policy_validation(validate_exec_policy(&req).unwrap_err(), "network mode");
    }

    #[test]
    fn exec_accepts_proxy_only_network_block() {
        // A proxy-only network block sets `network_specified` but not
        // `network_mode_specified`, so exec still honours the cooperative proxy.
        let req = request_with_policy(ContainerPolicy {
            network_specified: true,
            network_proxy: url_proxy(),
            ..Default::default()
        });
        validate_exec_policy(&req).unwrap();
        assert_eq!(exec_proxy_url(&req), Some("http://127.0.0.1:8888"));
    }

    #[test]
    fn exec_accepts_empty_policy() {
        validate_exec_policy(&ExecutionRequest::default()).unwrap();
        assert!(exec_proxy_url(&ExecutionRequest::default()).is_none());
    }

    // ---- ui (rejected on every phase) ----

    #[test]
    fn every_phase_rejects_supplied_ui() {
        let req = request_with_policy(ContainerPolicy {
            ui_specified: true,
            ..Default::default()
        });
        for (phase, result) in [
            ("provision", validate_provision_policy(&req)),
            ("post_provision", validate_post_provision_policy(&req)),
            ("exec", validate_exec_policy(&req)),
        ] {
            let err = result.expect_err(&format!("{phase} must reject a supplied ui"));
            assert_policy_validation(err, "ui section is not supported");
        }
    }

    /// A value-based check would let the most restrictive request a caller can
    /// write through unenforced, since that is also the default.
    #[test]
    fn provision_rejects_lockdown_equivalent_ui() {
        let req = request_with_policy(ContainerPolicy {
            ui: UiPolicy::default(),
            ui_specified: true,
            ..Default::default()
        });
        assert_policy_validation(
            validate_provision_policy(&req).unwrap_err(),
            "ui section is not supported",
        );
    }

    #[test]
    fn absent_ui_is_accepted_on_every_phase() {
        let req = ExecutionRequest::default();
        assert!(!req.policy.ui_specified);
        validate_provision_policy(&req).unwrap();
        validate_post_provision_policy(&req).unwrap();
        validate_exec_policy(&req).unwrap();
    }

    // ---- rejection ordering ----
    //
    // filesystem -> ui -> network. Pinned so reordering the validator bodies is
    // caught.

    #[test]
    fn filesystem_error_takes_precedence_over_ui() {
        let req = request_with_policy(ContainerPolicy {
            readwrite_paths: vec!["C:\\src".to_string()],
            ui_specified: true,
            ..Default::default()
        });
        assert_policy_validation(
            validate_post_provision_policy(&req).unwrap_err(),
            "provision phase",
        );
        assert_policy_validation(validate_exec_policy(&req).unwrap_err(), "provision phase");
    }

    #[test]
    fn ui_error_takes_precedence_over_network() {
        let req = request_with_policy(ContainerPolicy {
            ui_specified: true,
            network_egress: Some(NetworkEgressPolicy {
                default: NetworkAction::Allow,
                allow: vec![Default::default()],
                ..Default::default()
            }),
            network_proxy: url_proxy(),
            ..Default::default()
        });
        for (phase, result) in [
            ("provision", validate_provision_policy(&req)),
            ("post_provision", validate_post_provision_policy(&req)),
            ("exec", validate_exec_policy(&req)),
        ] {
            let err = result.expect_err(&format!("{phase} must reject"));
            assert_policy_validation(err, "ui section is not supported");
        }
    }

    #[test]
    fn a_replaced_environment_refuses_a_credential_bearing_proxy_url() {
        let request = credential_proxy_request(Some(vec!["FOO=bar"]), false);

        let err = reject_proxy_credentials_in_argv(&request).unwrap_err();
        assert_policy_validation(err.clone(), "must not carry credentials");
        assert!(
            !err.message.contains("hunter2"),
            "the rejection must not repeat the password: {:?}",
            err.message
        );
    }

    #[test]
    fn an_environment_the_sdk_applies_accepts_a_credential_bearing_proxy_url() {
        // These reach the container through the SDK's environment setter, which
        // never puts a value on the command line.
        for (env, inherit_default_env) in [
            (None, false),
            (None, true),
            (Some(vec!["FOO=bar"]), true),
            (Some(vec![]), true),
        ] {
            let request = credential_proxy_request(env, inherit_default_env);
            assert!(reject_proxy_credentials_in_argv(&request).is_ok());
        }
    }

    #[test]
    fn a_replaced_environment_accepts_a_proxy_url_without_credentials() {
        let request = ExecutionRequest {
            policy: ContainerPolicy {
                network_proxy: url_proxy(),
                ..Default::default()
            },
            env: Some(vec!["FOO=bar".to_string()]),
            ..Default::default()
        };

        assert!(reject_proxy_credentials_in_argv(&request).is_ok());
    }

    #[test]
    fn the_exec_phase_refuses_a_credential_bearing_proxy_url_in_a_replaced_environment() {
        let request = credential_proxy_request(Some(vec!["FOO=bar"]), false);

        assert_policy_validation(
            validate_exec_policy(&request).unwrap_err(),
            "must not carry credentials",
        );
    }

    // ---- network modes ----

    fn one_shot(network: &str) -> ExecutionRequest {
        parsed(&format!(
            r#"{{"version":"0.9.0-alpha","containment":"wslc","process":{{"commandLine":"echo"}},"network":{network}}}"#
        ))
    }

    fn mode(network: &str) -> Result<NetworkMode, MxcError> {
        network_mode(&one_shot(network), &[])
    }

    fn mapping(address: Option<&str>) -> PortMapping {
        PortMapping {
            windows_port: 8080,
            container_port: 80,
            protocol: "tcp".to_string(),
            windows_address: address.map(|address| address.parse().unwrap()),
        }
    }

    fn mappings_if(present: bool) -> Vec<PortMapping> {
        if present {
            vec![mapping(None)]
        } else {
            Vec::new()
        }
    }

    fn proxied(network: &str) -> ProxiedEgress {
        match mode(network).unwrap() {
            NetworkMode::Proxied(proxied) => proxied,
            other => panic!("{network} gave {other:?}"),
        }
    }

    #[test]
    fn the_proxy_is_used_only_for_postures_the_sdk_cannot_express() {
        assert_eq!(mode("{}").unwrap(), NetworkMode::None);
        let ingress_only = proxied(
            r#"{"egress":{"deny":[{"to":[{"cidr":"10.0.0.0/8"}]}]},"ingress":{"default":"allow"}}"#,
        );
        assert!(
            ingress_only.warnings.is_empty(),
            "{:?}",
            ingress_only.warnings
        );
        assert_eq!(
            mode(r#"{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}}"#)
                .unwrap(),
            NetworkMode::Bridged
        );

        let open = proxied(r#"{"egress":{"default":"allow"},"ingress":{"default":"allow"}}"#);
        assert_eq!(open.egress.default, gateway::Action::Allow);
        assert!(open.egress.allow.is_empty() && open.egress.deny.is_empty());
        assert!(!open.host_loopback);
        assert!(open.warnings.is_empty(), "{:?}", open.warnings);

        let filtered = proxied(
            r#"{"egress":{"allow":[{"to":[{"cidr":"192.0.2.0/24","except":["192.0.2.8/29"]}],"ports":[{"protocol":"tcp","port":8000,"endPort":8010},{"protocol":"tcp","port":443}]}]}}"#,
        );
        assert_eq!(filtered.egress.default, gateway::Action::Deny);
        assert_eq!(
            filtered.egress.allow,
            vec![gateway::Rule {
                to: vec![gateway::Target {
                    cidr: "192.0.2.0/24".parse().unwrap(),
                    except: vec!["192.0.2.8/29".parse().unwrap()],
                }],
                ports: Some(vec![
                    gateway::PortRange {
                        start: 8000,
                        end: 8010
                    },
                    gateway::PortRange {
                        start: 443,
                        end: 443
                    },
                ]),
            }]
        );
    }

    #[test]
    fn port_mappings_are_proxied_unless_bridged() {
        let with_mappings = |network: &str| network_mode(&one_shot(network), &[mapping(None)]);
        for network in [
            "{}",
            r#"{"egress":{"deny":[{"to":[{"cidr":"10.0.0.0/8"}]}]}}"#,
        ] {
            let NetworkMode::Proxied(p) = with_mappings(network).unwrap() else {
                panic!("{network} was not proxied");
            };
            assert_eq!(p.egress.default, gateway::Action::Deny);
            assert!(p.egress.allow.is_empty());
        }
        let NetworkMode::Proxied(p) = with_mappings(r#"{"ingress":{"default":"allow"}}"#).unwrap()
        else {
            panic!("ingress-only was not proxied");
        };
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        assert!(matches!(
            with_mappings(r#"{"egress":{"allow":[{"ports":[{"protocol":"tcp","port":443}]}]}}"#)
                .unwrap(),
            NetworkMode::Proxied(_)
        ));
        assert_eq!(
            with_mappings(r#"{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}}"#)
                .unwrap(),
            NetworkMode::Bridged
        );
    }

    fn port_mapping(windows_port: u16, container_port: u16) -> PortMapping {
        PortMapping {
            windows_port,
            container_port,
            protocol: "tcp".to_string(),
            windows_address: None,
        }
    }

    fn port_mapping_on(address: &str, windows_port: u16, container_port: u16) -> PortMapping {
        PortMapping {
            windows_address: Some(address.parse().unwrap()),
            ..port_mapping(windows_port, container_port)
        }
    }

    #[test]
    fn port_mapping_messages_name_the_caller_supplied_field_path() {
        for field_path in ["wslc.portMappings", "wslc.provision.portMappings"] {
            for (mapping, name) in [
                (port_mapping(0, 80), "windowsPort"),
                (port_mapping(8080, 0), "containerPort"),
            ] {
                let zero = validate_port_mappings(field_path, &[mapping]).unwrap_err();
                assert!(
                    zero.to_string()
                        .ends_with(&format!("{field_path}[0]: '{name}' must be > 0")),
                    "{zero}"
                );
            }

            let duplicate =
                validate_port_mappings(field_path, &[port_mapping(80, 8080), port_mapping(80, 81)])
                    .unwrap_err();
            assert!(
                duplicate.to_string().ends_with(&format!(
                    "{field_path}[1]: windowsPort 80 on 127.0.0.1 overlaps {field_path}[0] on \
                     127.0.0.1"
                )),
                "{duplicate}"
            );
        }
    }

    #[test]
    fn mappings_overlap_on_the_same_address_or_under_ipv4_any() {
        for (first, second) in [
            (None, Some("127.0.0.1")),
            (None, Some("::ffff:127.0.0.1")),
            (Some("192.168.1.5"), Some("192.168.1.5")),
            (Some("0.0.0.0"), None),
            (Some("192.168.1.5"), Some("0.0.0.0")),
            (Some("::1"), Some("::1")),
        ] {
            let mapping = |address: Option<&str>, container_port| match address {
                Some(address) => port_mapping_on(address, 8080, container_port),
                None => port_mapping(8080, container_port),
            };
            let error = validate_port_mappings(
                "wslc.portMappings",
                &[mapping(first, 80), mapping(second, 81)],
            )
            .expect_err("overlapping mappings must be rejected");
            assert!(error.to_string().contains("overlaps"), "{error}");
        }
    }

    #[test]
    fn an_overlap_names_the_first_overlapping_mapping() {
        let mappings = [
            port_mapping_on("0.0.0.0", 9090, 80),
            port_mapping_on("::1", 8080, 81),
            port_mapping_on("192.168.1.5", 8080, 82),
            port_mapping_on("192.168.1.6", 8080, 83),
            port_mapping_on("0.0.0.0", 8080, 84),
        ];
        let error = validate_port_mappings("wslc.portMappings", &mappings).unwrap_err();
        assert!(
            error.to_string().ends_with(
                "wslc.portMappings[4]: windowsPort 8080 on 0.0.0.0 overlaps \
                 wslc.portMappings[2] on 192.168.1.5"
            ),
            "{error}"
        );
    }

    #[test]
    fn mappings_on_distinct_addresses_may_share_a_windows_port() {
        let mappings = [
            port_mapping(8080, 80),
            port_mapping_on("192.168.1.5", 8080, 81),
            port_mapping_on("::1", 8080, 80),
        ];
        assert!(validate_port_mappings("wslc.portMappings", &mappings).is_ok());
        let any_and_ipv6_loopback = [
            port_mapping_on("0.0.0.0", 8080, 80),
            port_mapping_on("::1", 8080, 81),
        ];
        assert!(validate_port_mappings("wslc.portMappings", &any_and_ipv6_loopback).is_ok());
    }

    #[test]
    fn a_zero_port_outranks_an_earlier_duplicate() {
        let mappings = [
            port_mapping(8080, 80),
            port_mapping(8080, 81),
            port_mapping(0, 82),
        ];
        let error = validate_port_mappings("wslc.portMappings", &mappings).unwrap_err();
        assert!(
            error
                .to_string()
                .ends_with("wslc.portMappings[2]: 'windowsPort' must be > 0"),
            "{error}"
        );
    }

    #[test]
    fn distinct_host_ports_and_an_empty_list_are_accepted() {
        assert!(validate_port_mappings("wslc.portMappings", &[]).is_ok());
        assert!(validate_port_mappings(
            "wslc.portMappings",
            &[port_mapping(8080, 80), port_mapping(8081, 80)]
        )
        .is_ok());
    }

    #[test]
    fn a_protocol_the_daemon_cannot_carry_is_rejected() {
        // The daemon wire format drops the protocol and the worker rebuilds
        // every mapping as TCP, so anything else would be applied as something
        // the caller did not ask for.
        for protocol in ["udp", "UDP", "Tcp", "sctp", ""] {
            let mapping = PortMapping {
                windows_port: 8080,
                container_port: 80,
                protocol: protocol.to_string(),
                windows_address: None,
            };
            let error = validate_port_mappings("wslc.portMappings", &[mapping])
                .expect_err("only 'tcp' is applicable");
            assert!(
                error.to_string().contains("'protocol' must be 'tcp'"),
                "{error}"
            );
        }
    }

    #[test]
    fn windows_addresses_are_checked_against_ingress() {
        let proxied_ingress = r#"{"ingress":{"default":"allow"}}"#;
        let bridged_ingress = r#"{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}}"#;
        let with = |network: &str, address: &str| {
            network_mode(&one_shot(network), &[mapping(Some(address))])
        };

        for address in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(with("{}", address).is_ok(), "{address}");
        }
        for address in ["192.0.2.10", "0.0.0.0", "::ffff:192.0.2.10"] {
            assert_policy_validation(with("{}", address).unwrap_err(), "ingress.default 'allow'");
            assert!(matches!(
                with(proxied_ingress, address).unwrap(),
                NetworkMode::Proxied(_)
            ));
            assert_eq!(
                with(bridged_ingress, address).unwrap(),
                NetworkMode::Bridged
            );
        }
        for (address, needle) in [
            ("127.0.0.2", "127.0.0.1"),
            ("224.0.0.1", "unicast"),
            ("255.255.255.255", "unicast"),
            ("::", "IPv6"),
            ("2001:db8::1", "IPv6"),
        ] {
            assert_policy_validation(with(proxied_ingress, address).unwrap_err(), needle);
        }
    }

    #[test]
    fn host_loopback_enables_session_loopback() {
        for (network, mappings) in [
            (r#"{"ingress":{"hostLoopback":"allow"}}"#, false),
            (r#"{"ingress":{"hostLoopback":"allow"}}"#, true),
            (
                r#"{"egress":{"default":"allow"},"ingress":{"hostLoopback":"allow"}}"#,
                false,
            ),
            (
                r#"{"egress":{"allow":[{"to":[{"cidr":"192.0.2.0/24"}],"ports":[{"protocol":"tcp"}]}]},"ingress":{"default":"allow","hostLoopback":"allow"}}"#,
                false,
            ),
        ] {
            let mode = network_mode(&one_shot(network), &mappings_if(mappings)).unwrap();
            assert!(mode.session_host_loopback(), "{network}");
            let NetworkMode::Proxied(p) = mode else {
                panic!("{network} was not proxied");
            };
            assert!(p.host_loopback);
        }
        let proxied = proxy_mode(
            r#"{"ingress":{"hostLoopback":"allow"}}"#,
            "http://proxy.example:8080",
            false,
        )
        .unwrap();
        assert!(proxied.session_host_loopback());

        for network in [
            "{}",
            r#"{"egress":{"default":"allow"},"ingress":{"default":"allow"}}"#,
            r#"{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}}"#,
        ] {
            assert!(!mode(network).unwrap().session_host_loopback(), "{network}");
        }
    }

    fn proxy_mode(network: &str, url: &str, port_mappings: bool) -> Result<NetworkMode, MxcError> {
        let mut request = one_shot(network);
        request.policy.network_proxy = ProxyConfig {
            address: Some(ProxyAddress::from_url(url, String::new(), 0)),
        };
        network_mode(&request, &mappings_if(port_mappings))
    }

    #[test]
    fn a_custom_proxy_is_relayed_through_the_built_in_proxy() {
        for (url, host, port) in [
            (
                "http://proxy.example:8080",
                CustomProxyHost::Name("proxy.example".to_string()),
                8080,
            ),
            (
                "https://Proxy.Example:8443",
                CustomProxyHost::Name("proxy.example".to_string()),
                8443,
            ),
            (
                "http://192.0.2.10:3128",
                CustomProxyHost::Address(Some(Ipv4Addr::new(192, 0, 2, 10))),
                3128,
            ),
            (
                "socks5://192.0.2.10:1080",
                CustomProxyHost::Address(Some(Ipv4Addr::new(192, 0, 2, 10))),
                1080,
            ),
            (
                "http://127.0.0.1:8888",
                CustomProxyHost::Address(None),
                8888,
            ),
            (
                "http://localhost:8888",
                CustomProxyHost::Address(None),
                8888,
            ),
        ] {
            for (network, mappings) in [
                ("{}", false),
                ("{}", true),
                (r#"{"ingress":{"default":"allow"}}"#, false),
            ] {
                let NetworkMode::Proxied(p) = proxy_mode(network, url, mappings).unwrap() else {
                    panic!("{url} with {network} was not proxied");
                };
                assert_eq!(p.egress.default, gateway::Action::Deny);
                assert!(!p.host_loopback);
                assert_eq!(
                    NetworkMode::Proxied(p.clone()).session_host_loopback(),
                    host == CustomProxyHost::Address(None)
                );
                assert_eq!(
                    p.custom_proxy,
                    Some(CustomProxy {
                        url: url.to_string(),
                        host: host.clone(),
                        port,
                    })
                );
            }
        }
    }

    #[test]
    fn the_proxy_rejects_what_it_cannot_enforce() {
        for (network, url, needle) in [
            (
                r#"{"egress":{"allow":[{"to":[{"cidr":"192.0.2.0/24"}],"ports":[{"protocol":"tcp"}]}]}}"#,
                "http://proxy.example:8080",
                "cannot be combined with egress filtering rules",
            ),
            (
                r#"{"egress":{"default":"allow"},"ingress":{"default":"allow"}}"#,
                "http://proxy.example:8080",
                "requires bridged networking",
            ),
            ("{}", "https://192.0.2.10:443", "must use http://"),
            ("{}", "https://localhost:8443", "must use http://"),
            ("{}", "http://[2001:db8::1]:8080", "IPv4 only"),
            ("{}", "http://proxy.example:53", "port 53"),
            ("{}", "http://127.0.0.2:8888", "127.0.0.1 or localhost"),
            ("{}", "http://0.0.0.0:8888", "127.0.0.1 or localhost"),
            (
                "{}",
                "http://10.231.1.254:3128",
                "reserves for its own networks",
            ),
            ("{}", "http://169.254.169.254:8080", "inside 169.254.0.0/16"),
            ("{}", "http://0.1.2.3:8080", "inside 0.0.0.0/8"),
            ("{}", "http://224.0.0.1:8080", "inside 224.0.0.0/4"),
            ("{}", "http://255.255.255.255:8080", "inside 240.0.0.0/4"),
        ] {
            assert_policy_validation(proxy_mode(network, url, false).unwrap_err(), needle);
        }
        let mut non_url = one_shot("{}");
        non_url.policy.network_proxy = non_url_proxy();
        assert_policy_validation(network_mode(&non_url, &[]).unwrap_err(), "URL-backed");
        for (network, needle) in [
            (
                r#"{"egress":{"allow":[{"ports":[{"protocol":"udp","port":53}]}]}}"#,
                "only protocol 'tcp' (got 'udp')",
            ),
            (
                r#"{"egress":{"allow":[{"ports":[{"protocol":"any"}]}]}}"#,
                "(got 'any')",
            ),
            (
                r#"{"egress":{"allow":[{"to":[{"cidr":"192.0.2.0/24"}]}]}}"#,
                "an entry without ports allows every protocol",
            ),
            (
                r#"{"egress":{"allow":[{"to":[{"cidr":"2001:db8::/32"}],"ports":[{"protocol":"tcp"}]}]}}"#,
                "is IPv6",
            ),
            (
                r#"{"egress":{"default":"allow","deny":[{"to":[{"cidr":"::/0"}]}]}}"#,
                "is IPv6",
            ),
            (
                r#"{"egress":{"allow":[{"to":[{"cidr":"10.231.1.0/24"}],"ports":[{"protocol":"tcp"}]}]}}"#,
                "reserves for its own networks",
            ),
        ] {
            assert_policy_validation(mode(network).unwrap_err(), needle);
        }
    }

    #[test]
    fn deny_rules_keep_only_their_tcp_entries() {
        let p = proxied(
            r#"{"egress":{"default":"allow","deny":[{"ports":[{"protocol":"udp","port":53}]},{"to":[{"cidr":"10.0.0.0/8"}],"ports":[{"protocol":"icmp"},{"protocol":"any","port":22}]},{"to":[{"cidr":"10.231.0.0/16"}]}]}}"#,
        );
        assert_eq!(p.warnings.len(), 2, "{:?}", p.warnings);
        assert_eq!(
            p.egress.deny,
            vec![
                gateway::Rule {
                    to: vec![gateway::Target {
                        cidr: "10.0.0.0/8".parse().unwrap(),
                        except: vec![],
                    }],
                    ports: Some(vec![gateway::PortRange { start: 22, end: 22 }]),
                },
                gateway::Rule {
                    to: vec![gateway::Target {
                        cidr: "10.231.0.0/16".parse().unwrap(),
                        except: vec![],
                    }],
                    ports: None,
                },
            ]
        );

        let everywhere = proxied(r#"{"egress":{"allow":[{"ports":[{"protocol":"tcp"}]}]}}"#);
        assert_eq!(
            everywhere.egress.allow[0],
            gateway::Rule {
                to: vec![gateway::Target {
                    cidr: "0.0.0.0/0".parse().unwrap(),
                    except: vec![],
                }],
                ports: None,
            }
        );
    }
}
