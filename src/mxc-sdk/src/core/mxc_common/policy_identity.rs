// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Canonical policy identity — a stable hash of the *effective* enforcement
//! policy for a run.
//!
//! [`policy_hash`] answers "which policy is this sandbox running under?" with a
//! value that is:
//!
//! * **stable** across formatting, key ordering, and base64-vs-file input, so
//!   two runs of the same policy produce the same hash;
//! * **sensitive** to every enforcement-relevant field, so changing one
//!   `readwritePaths` entry changes it;
//! * **insensitive** to things that do not change enforcement (telemetry
//!   settings, backend authorization, dry-run, testing flags);
//! * **free of credential material**, so it cannot be used as a confirmation
//!   oracle against a secret embedded in a config.
//!
//! The value is emitted on the `mxc.PolicyHash` audit record.
//!
//! # What is hashed
//!
//! An explicit **allow-list** projection of [`ExecutionRequest`], not the whole
//! struct. An allow-list is deliberate: a field added to the model later is
//! excluded until someone opts it in, which fails safe (a missing field
//! weakens sensitivity) rather than unsafe (an accidentally-hashed secret is a
//! disclosure risk that cannot be undone once hashes are in logs).
//!
//! To stop that safety property from silently rotting into a coverage gap,
//! [`policy_projection`] **exhaustively destructures** `ExecutionRequest`.
//! Adding a field is a compile error until it is classified as hashed or
//! explicitly excluded with a reason.
//!
//! # What is excluded, and why
//!
//! | Excluded | Reason |
//! |---|---|
//! | `script_code` | The command line is *what runs*, not the policy under which it runs; it also routinely embeds credentials (`curl -H "Authorization: …"`). |
//! | `env` | Environment variables are the classic secret carrier. |
//! | `telemetry`, internal `test_feature` | No enforcement effect. |
//! | `network_proxy.original_url` | A proxy URL can embed `user:password@`. The host and port *are* hashed. |
//! | `capture_denials.output_path` | Only decides where the diagnostic JSON deliverable is written; not enforcement. `capture_denials.mode` remains hashed. |
//! | `dry_run` | Invocation mode, not policy. |
//! | `use_new_isosession` | Selects the IsolationSession backend implementation, not the sandbox policy. |
//! | `experimental_enabled` | Authorizes selecting an experimental backend; it does not change the selected backend's enforcement. |
//! | `source_contract` | Contract attribution used only for diagnostics and telemetry. |
//! | `requested_sandbox_kind` | Caller-requested containment used only for telemetry attribution. |
//!
//! WSLC and Windows Sandbox configuration is hashed at the `wslc` and
//! `windowsSandbox` root keys.
//!
//! In Seatbelt `captureDenials` `"allow"` mode, the hash also covers whether
//! `keychainAccess` and each `ui` field were written, because an omitted
//! setting reports access instead of denying it.
//!
//! `ContainerPolicy::network_proxy` is `#[serde(skip)]`, so the proxy's
//! credential-bearing URL cannot reach the hash through the blanket policy
//! serialization even by accident; the enforcement-relevant parts (enabled,
//! host, port) are added back explicitly.
//!
//! # Residual disclosure property (accepted, documented)
//!
//! The hash is deterministic and unkeyed, so it is a **confirmation oracle for
//! the fields it covers**: a reader who already knows every hashed field but one
//! can brute-force the remaining one. In practice that means someone holding the
//! log can test a guess at, say, a single `readwritePaths` entry — but only if
//! they already know the container id, working directory, timeout, capability
//! list, network policy, and every other path exactly. This is deliberately
//! accepted:
//!
//! * the alternative (a keyed digest) needs a machine-local secret whose
//!   storage, rotation, and failure modes are out of scope for a local
//!   diagnostic log;
//! * the fields covered are the operator's own policy, already visible to anyone
//!   who can read the config the log sits next to;
//! * the genuinely sensitive inputs — command line, environment, tokens, proxy
//!   userinfo — are excluded from the hash entirely, so no oracle exists for
//!   them at any difficulty.
//!
//! Do not add a low-entropy secret to the projection without switching to a
//! keyed construction first.

use std::net::{IpAddr, Ipv4Addr};

use serde_json::{Map, Value};

use crate::mxc_common::hashing::sha256_hex;
use crate::mxc_common::models::{
    ExecutionRequest, IsolationSessionProvisionConfig, MicroVmProvisionConfig, PortMapping,
    WslcProvisionConfig, WslcProvisionSessionConfig,
};
use crate::mxc_common::state_aware_operation::{StateAwareOperation, StateAwareProvision};

/// Algorithm tag prefixed to the hex digest, so the algorithm can change
/// without breaking a consumer that only does equality comparison.
const ALGORITHM_TAG: &str = "sha256";

/// Compute the canonical policy hash for `request`, formatted as
/// `"sha256:<64 lowercase hex chars>"`.
///
/// Call this **after** every mutation that changes enforcement (CLI command
/// override, `--audit`'s permissive-learning-mode injection, capability
/// injection), so the hash describes what actually ran rather than what was
/// requested.
pub fn policy_hash(request: &ExecutionRequest) -> String {
    let canonical = canonical_json(&policy_projection(request));
    hash_canonical_json(&canonical)
}

/// Hash the declared lifecycle policy without resolving the session's CPU, memory, or GPU settings.
pub fn state_aware_policy_hash(
    request: &ExecutionRequest,
    backend: &str,
    operation: &StateAwareOperation,
) -> String {
    let mut projection = policy_projection(request);
    if let Value::Object(root) = &mut projection {
        root.insert("containment".into(), Value::String(backend.to_string()));
        root.insert(
            "stateAware".into(),
            serde_json::json!({
                "backend": backend,
                "phase": operation.phase().as_str(),
                "config": state_aware_config_projection(operation),
            }),
        );
    }
    hash_canonical_json(&canonical_json(&projection))
}

fn state_aware_config_projection(operation: &StateAwareOperation) -> Value {
    match operation {
        StateAwareOperation::Provision(StateAwareProvision::IsolationSession(Some(
            IsolationSessionProvisionConfig { app_id },
        ))) => {
            let mut config = Map::new();
            if let Some(app_id) = app_id {
                config.insert("appId".into(), Value::String(app_id.clone()));
            }
            Value::Object(config)
        }
        StateAwareOperation::Provision(StateAwareProvision::Wslc(Some(WslcProvisionConfig {
            image,
            image_tar_path,
            session_id,
            port_mappings,
        }))) => {
            let mut config = Map::new();
            if let Some(image) = image {
                config.insert("image".into(), Value::String(image.clone()));
            }
            if let Some(image_tar_path) = image_tar_path {
                config.insert("imageTarPath".into(), Value::String(image_tar_path.clone()));
            }

            // Session IDs are capabilities, so record their presence without their values.
            if session_id.is_some() {
                config.insert("joinsNamedSession".into(), Value::Bool(true));
            }

            // A forwarded host port is policy, so it belongs in the identity.
            if let Some(port_mappings) = port_mappings {
                let mappings = port_mappings
                    .iter()
                    .map(|mapping| {
                        let mut entry = Map::new();
                        entry.insert("windowsPort".into(), Value::from(mapping.windows_port));
                        entry.insert("containerPort".into(), Value::from(mapping.container_port));
                        entry.insert("protocol".into(), Value::String(mapping.protocol.clone()));
                        if let Some(address) = hashed_windows_address(mapping) {
                            entry.insert("windowsAddress".into(), Value::String(address.to_string()));
                        }
                        Value::Object(entry)
                    })
                    .collect();
                config.insert("portMappings".into(), Value::Array(mappings));
            }
            Value::Object(config)
        }
        StateAwareOperation::Provision(StateAwareProvision::MicroVm(Some(
            MicroVmProvisionConfig { image, memory_mib },
        ))) => {
            let mut config = Map::new();
            config.insert("image".into(), Value::String(image.clone()));
            if let Some(memory_mib) = memory_mib {
                config.insert("memoryMib".into(), Value::from(*memory_mib));
            }
            Value::Object(config)
        }
        StateAwareOperation::Provision(
            StateAwareProvision::IsolationSession(None)
            | StateAwareProvision::WindowsSandbox
            | StateAwareProvision::MicroVm(None)
            | StateAwareProvision::Wslc(None)
            // Pool/account coordinates are not containment policy.
            | StateAwareProvision::W365Agents(_),
        ) => Value::Null,

        StateAwareOperation::ProvisionSession(Some(WslcProvisionSessionConfig {
            cpu_count,
            memory_mb,
            gpu,
        })) => {
            let mut config = Map::new();
            if let Some(cpu_count) = cpu_count {
                config.insert("cpuCount".into(), Value::from(*cpu_count));
            }
            if let Some(memory_mb) = memory_mb {
                config.insert("memoryMb".into(), Value::from(*memory_mb));
            }
            if let Some(gpu) = gpu {
                config.insert("gpu".into(), Value::Bool(*gpu));
            }
            Value::Object(config)
        }
        StateAwareOperation::ProvisionSession(None) => Value::Null,

        // Sandbox and session IDs are not policy and can contain account
        // identities.
        StateAwareOperation::Start {
            sandbox_id: _excluded_sandbox_id,
        }
        | StateAwareOperation::Exec {
            sandbox_id: _excluded_sandbox_id,
        }
        | StateAwareOperation::Stop {
            sandbox_id: _excluded_sandbox_id,
        }
        | StateAwareOperation::Deprovision {
            sandbox_id: _excluded_sandbox_id,
        } => Value::Null,
        StateAwareOperation::DeprovisionSession {
            session_id: _excluded_session_id,
        } => Value::Null,
    }
}

fn hash_canonical_json(canonical: &str) -> String {
    let digest = sha256_hex(canonical.as_bytes());
    let mut out = String::with_capacity(ALGORITHM_TAG.len() + 1 + digest.len());
    out.push_str(ALGORITHM_TAG);
    out.push(':');
    out.push_str(&digest);
    out
}

/// Build the allow-listed projection of the request that the hash covers.
///
/// `ExecutionRequest` is **exhaustively destructured** (no `..`), so adding a
/// field to the model is a compile error here until it is either hashed or
/// bound to a named `_excluded_*` local with a reason. That is the tripwire
/// that keeps the allow-list from silently falling behind the model.
fn policy_projection(request: &ExecutionRequest) -> Value {
    let ExecutionRequest {
        // External contract provenance is diagnostics/telemetry attribution,
        // not enforcement.
        source_contract: _excluded_source_contract,
        // Requested containment is telemetry attribution, not the resolved policy.
        requested_sandbox_kind: _excluded_requested_sandbox_kind,
        container_id,
        working_directory,
        script_timeout,
        containment,
        lifecycle,
        policy,
        lxc_config,
        wslc,
        seatbelt,
        windows_sandbox,
        hyperlight,
        microvm_image,
        microvm_memory_mib,
        // Telemetry settings do not affect enforcement.
        telemetry: _excluded_telemetry,
        // A placeholder feature with no enforcement effect.
        test_feature: _excluded_test_feature,
        // Backend selection authorization is not an enforcement decision.
        experimental_enabled: _excluded_experimental_authorization,
        use_new_isosession: _,
        // --- deliberately excluded; see the module docs ---
        // The command line is what runs, not the policy it runs under, and it
        // routinely embeds credentials.
        script_code: _excluded_command_line,
        // Environment variables are the classic secret carrier.
        env: _excluded_environment,
        // Whether the default environment is merged is process launch
        // behavior, not an enforcement decision.
        inherit_default_env: _excluded_environment_mode,
        // Invocation modes, not policy.
        dry_run: _excluded_dry_run,
    } = request;

    let mut root = Map::new();
    if let Some(image) = microvm_image {
        let mut config = serde_json::json!({"image": image});
        if let Some(memory) = microvm_memory_mib {
            config["provision"] = serde_json::json!({"memoryMib": memory});
        }
        root.insert("microvm".into(), config);
    }

    root.insert(
        "containment".into(),
        Value::String(containment.wire_name().to_string()),
    );
    root.insert("containerId".into(), Value::String(container_id.clone()));
    root.insert(
        "workingDirectory".into(),
        Value::String(working_directory.clone()),
    );
    root.insert(
        "scriptTimeout".into(),
        Value::Number((*script_timeout).into()),
    );
    root.insert(
        "lifecycle".into(),
        serde_json::to_value(lifecycle).unwrap_or(Value::Null),
    );
    // `ContainerPolicy` serialization already omits `network_proxy`
    // (`#[serde(skip)]`), so no credential-bearing proxy URL can reach the hash
    // through this line.
    //
    // `captureDenials.outputPath` is stripped: it only controls where the
    // diagnostic JSON deliverable is written and has no effect on enforcement.
    // Hashing it would perturb the policy identity across otherwise-identical
    // runs whose only difference is the output-file location — an operator
    // moving the diagnostic file has not changed the policy the sandbox ran
    // under. `captureDenials.mode` DOES stay hashed: it decides whether each
    // recorded access is blocked or allowed, which is an enforcement change.
    let mut policy_value = serde_json::to_value(policy).unwrap_or(Value::Null);
    if let Value::Object(policy_map) = &mut policy_value {
        if let Some(Value::Object(cd)) = policy_map.get_mut("capture_denials") {
            cd.remove("output_path");
        }
    }
    root.insert("policy".into(), policy_value);
    root.insert("proxy".into(), proxy_projection(request));
    root.insert(
        "lxc".into(),
        serde_json::to_value(lxc_config).unwrap_or(Value::Null),
    );
    let mut seatbelt_value = serde_json::to_value(seatbelt).unwrap_or(Value::Null);
    if let Value::Object(seatbelt_map) = &mut seatbelt_value {
        if let Some(Value::Object(cd)) = seatbelt_map.get_mut("captureDenials") {
            cd.remove("output_path");
        }
        hash_omitted_custom_defaults_as_deny(seatbelt_map);
        // In allow mode, an omitted setting reports instead of denying.
        if seatbelt_capture_allows(seatbelt) {
            let ui = policy.ui_fields_specified;
            seatbelt_map.insert(
                "settingsWritten".into(),
                serde_json::json!({
                    "keychainAccess": seatbelt.as_ref().is_some_and(|c| c.keychain_access_specified),
                    "uiDisable": ui.disable,
                    "uiClipboard": ui.clipboard,
                    "uiInjection": ui.injection,
                }),
            );
        }
    }
    root.insert("seatbelt".into(), seatbelt_value);
    let wslc = wslc.clone().map(|mut config| {
        for mapping in &mut config.port_mappings {
            mapping.windows_address = hashed_windows_address(mapping);
        }
        config
    });
    root.insert(
        "wslc".into(),
        serde_json::to_value(wslc).unwrap_or(Value::Null),
    );
    root.insert(
        "windowsSandbox".into(),
        serde_json::to_value(windows_sandbox).unwrap_or(Value::Null),
    );
    // The guest runtime picks the image the sandbox boots. Hashed as the
    // effective value whenever the backend is Hyperlight, so an omitted
    // section and an explicit default are one policy; other backends carry
    // no key and hash as they did before the section existed.
    if *containment == crate::mxc_common::models::ContainmentBackend::Hyperlight {
        root.insert(
            "hyperlight".into(),
            serde_json::to_value(hyperlight.clone().unwrap_or_default()).unwrap_or(Value::Null),
        );
    }

    Value::Object(root)
}

/// A mapping's Windows address, or `None` for the default `127.0.0.1`, so an
/// omitted and an explicit loopback address hash as one policy.
fn hashed_windows_address(mapping: &PortMapping) -> Option<IpAddr> {
    let address = mapping.effective_windows_address();
    (address != IpAddr::V4(Ipv4Addr::LOCALHOST)).then_some(address)
}

/// An omitted Seatbelt custom-list `default` denies, so hash it like `"deny"`.
fn hash_omitted_custom_defaults_as_deny(seatbelt: &mut serde_json::Map<String, Value>) {
    let mut blocks = Vec::new();
    for (key, value) in seatbelt.iter_mut() {
        match key.as_str() {
            "customIoKits" | "customMachLookups" | "customPosixShm" => blocks.push(value),
            "customMachRegisters" => {
                if let Some(scopes) = value.as_object_mut() {
                    blocks.extend(scopes.values_mut());
                }
            }
            _ => {}
        }
    }
    for block in blocks {
        if let Some(default) = block.get_mut("default").filter(|d| d.is_null()) {
            *default = Value::from("Deny");
        }
    }
}

fn seatbelt_capture_allows(seatbelt: &Option<crate::mxc_common::models::SeatbeltConfig>) -> bool {
    seatbelt
        .as_ref()
        .and_then(|c| c.capture_denials.as_ref())
        .is_some_and(|cd| cd.mode == crate::mxc_common::models::CaptureDenialsMode::Allow)
}

/// The enforcement-relevant, non-credential parts of the proxy configuration:
/// whether a proxy is in force, its host, and its port. The original URL is
/// deliberately dropped because it can carry `user:password@` userinfo.
fn proxy_projection(request: &ExecutionRequest) -> Value {
    let proxy = &request.policy.network_proxy;
    let mut out = Map::new();
    out.insert("enabled".into(), Value::Bool(proxy.is_enabled()));
    match &proxy.address {
        Some(addr) => {
            out.insert("address".into(), Value::String(addr.address.clone()));
            out.insert("port".into(), Value::Number(addr.port.into()));
        }
        None => {
            out.insert("address".into(), Value::Null);
            out.insert("port".into(), Value::Null);
        }
    }
    Value::Object(out)
}

/// Render `value` as canonical JSON: object keys sorted lexicographically at
/// every depth, array order preserved (array order is semantically meaningful
/// for path lists), and no insignificant whitespace.
///
/// Only the *container* kinds are walked by hand, and only to pin key ordering:
/// `serde_json::Map` is a `BTreeMap` unless the `preserve_order` feature is on,
/// so its iteration order is usually already sorted — but a feature flag flipped
/// by an unrelated crate in the dependency graph must not silently change every
/// hash MXC has ever emitted. Scalars are handed straight to `serde_json`, so
/// string escaping and number formatting are not reimplemented here.
///
/// Writes into a single growing `Vec<u8>` buffer and converts to `String`
/// exactly once at the end, rather than allocating (and immediately
/// discarding) a separate `String` per object key and per scalar value —
/// which this hash computation used to do at every level of every request's
/// policy tree.
fn canonical_json(value: &Value) -> String {
    let mut out = Vec::new();
    write_canonical(value, &mut out);
    // `write_canonical` only ever appends JSON structural bytes (all ASCII)
    // and `serde_json`'s own string/number encoding, both of which are
    // guaranteed valid UTF-8.
    String::from_utf8(out).expect("canonical JSON writer only ever emits valid UTF-8")
}

fn write_canonical(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_scalar(key.as_str(), out);
                out.push(b':');
                // A key present in `keys` is by construction present in `map`.
                if let Some(child) = map.get(*key) {
                    write_canonical(child, out);
                }
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out);
            }
            out.push(b']');
        }
        // Null / Bool / Number / String have no ordering concern, so there is
        // nothing to hand-roll: `serde_json` already renders them canonically.
        scalar => write_scalar(scalar, out),
    }
}

/// Serialize any `serde_json::Serialize` scalar (a `&str` object key or a
/// non-container `Value`) directly into `out`. Serializing a `&str` renders
/// identically to serializing the equivalent `Value::String`, so object keys
/// need no intermediate `Value` wrapper. Writing to a `Vec<u8>` is infallible
/// (the only failure mode of `serde_json`'s writer is an I/O error, which
/// cannot occur for an in-memory buffer).
fn write_scalar<T: serde::Serialize + ?Sized>(value: &T, out: &mut Vec<u8>) {
    serde_json::to_writer(out, value).expect("serializing a scalar value to JSON is infallible");
}

/// Render a sandbox identity so it is safe to write to a diagnostic log file.
///
/// Three distinct hazards are handled:
///
/// 1. **IsolationSession identities.** The state-aware `iso:` payload carries
///    the OS account name used to address later lifecycle phases. Even though
///    the payload is encoded, it is reversible and must not reach diagnostics.
/// 2. **UPN-shaped identities.** For Entra sandboxes the `provisionId` is the
///    user's UPN. A UPN must never be written to a file routinely attached to a
///    bug report.
/// 3. **Caller-supplied identities.** On the ProcessContainer path the identity
///    is the AppContainer profile name, i.e. the config's `containerId`. That is
///    a config value and is handled by [`crate::mxc_common::audit::sanitize_identity`].
///
/// For (1) and (2), this function emits bounded constant markers and **no
/// account-derived value at all**.
///
/// > A truncated SHA-256 of a UPN was considered and rejected. A UPN is
/// > low-entropy and enumerable within a tenant, so an unsalted digest is
/// > trivially reversed by dictionary attack — it is pseudonymisation, not
/// > redaction, and would have made the log's privacy posture look stronger than
/// > it is. A keyed HMAC would work but needs a machine-local secret whose own
/// > storage, rotation, and failure modes are out of scope here. The cost of the
/// > marker is that Entra sandboxes have **no MXC-side join key** in the local
/// > log; the OS-side `Microsoft.Windows.IsolationSession` records still carry
/// > the real `provisionId` for anyone who legitimately needs to correlate.
pub fn redact_identity(identity: &str) -> String {
    if is_upn_shaped(identity) {
        return ENTRA_UPN_MARKER.to_string();
    }
    if identity.starts_with("iso:") {
        return ISOLATION_SESSION_MARKER.to_string();
    }
    crate::mxc_common::audit::sanitize_identity(identity).to_string()
}

/// Marker written in place of an IsolationSession state-aware identity.
pub const ISOLATION_SESSION_MARKER: &str = "isolation-session";

/// Marker written in place of a UPN-derived identity. Bounded and constant, so
/// it discloses only the *kind* of identity, never the account.
pub const ENTRA_UPN_MARKER: &str = "entra-upn";

/// Whether `identity` looks like a UPN (or a `<prefix>:<upn>` sandbox id).
///
/// An `@` is the discriminator: none of the identity shapes MXC mints itself
/// (`wxc-<token>`, `wsb:<hex>`) contains one, and every UPN
/// does.
fn is_upn_shaped(identity: &str) -> bool {
    identity.contains('@')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mxc_common::models::{ContainmentBackend, ProxyAddress};

    fn request() -> ExecutionRequest {
        let mut r = ExecutionRequest {
            source_contract: Some(crate::mxc_contract::ContractVersion::V0_9_0Alpha),
            container_id: "test".to_string(),
            script_code: "echo hello".to_string(),
            working_directory: "C:\\work".to_string(),
            script_timeout: 30,
            containment: ContainmentBackend::ProcessContainer,
            ..Default::default()
        };
        r.policy.readwrite_paths.push("C:\\tmp".to_string());
        r.policy.readonly_paths.push("C:\\ro".to_string());
        r
    }

    #[test]
    fn hash_is_prefixed_and_hex() {
        let h = policy_hash(&request());
        let Some(hex) = h.strip_prefix("sha256:") else {
            panic!("missing algorithm tag: {h}");
        };
        assert_eq!(hex.len(), 64, "got: {h}");
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "not lowercase hex: {h}"
        );
    }

    #[test]
    fn identical_policies_hash_identically() {
        assert_eq!(policy_hash(&request()), policy_hash(&request()));
    }

    #[test]
    fn services_policy_changes_identity_without_changing_omitted_projection() {
        let mut request = request();
        let baseline = policy_hash(&request);
        assert!(policy_projection(&request)["policy"]
            .get("services")
            .is_none());
        request.policy.services = Some(crate::mxc_common::models::ProcessContainerServicesPolicy {
            enumerate_visible: None,
        });
        let empty = policy_hash(&request);
        request.policy.services.as_mut().unwrap().enumerate_visible = Some(false);
        let disabled = policy_hash(&request);
        request.policy.services.as_mut().unwrap().enumerate_visible = Some(true);
        let enabled = policy_hash(&request);
        assert_ne!(baseline, disabled);
        assert_ne!(baseline, enabled);
        assert_ne!(empty, enabled);
        assert_ne!(disabled, enabled);
    }

    #[test]
    fn services_omission_preserves_identity_across_contracts() {
        let mut hashes = Vec::new();
        for version in ["0.9.0-alpha", "1.0.0", "1.1.0-alpha"] {
            let json = format!(
                r#"{{"version":"{version}","containment":"processcontainer","process":{{"commandLine":"echo hi"}}}}"#
            );
            let crate::mxc_common::state_aware_request::MxcRequest::OneShot(request) =
                crate::mxc_common::config_parser::load_mxc_request_from_json(
                    &json,
                    &mut crate::mxc_common::logger::Logger::new(
                        crate::mxc_common::logger::Mode::Buffer,
                    ),
                )
                .unwrap()
            else {
                panic!("expected create-and-run request")
            };
            hashes.push(policy_hash(&request));
        }
        assert!(hashes.windows(2).all(|pair| pair[0] == pair[1]));
    }

    #[test]
    fn source_contract_attribution_does_not_change_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.source_contract = None;
        assert_eq!(baseline, policy_hash(&changed));
    }

    #[test]
    fn creation_memory_is_hashed_at_its_permanent_optional_location() {
        let mut request = request();
        request.microvm_image = Some("docker.io/library/python:3.12-alpine".to_owned());
        let absent = policy_projection(&request);
        assert_eq!(
            absent["microvm"],
            serde_json::json!({"image":"docker.io/library/python:3.12-alpine"})
        );
        request.microvm_memory_mib = Some(512);
        let explicit = policy_projection(&request);
        assert_eq!(
            explicit["microvm"],
            serde_json::json!({
                "image":"docker.io/library/python:3.12-alpine","provision":{"memoryMib":512}
            })
        );
        assert_ne!(absent, explicit);
    }

    #[test]
    fn backend_policy_uses_root_keys() {
        let mut request = request();
        let wslc = crate::mxc_common::models::WslcConfig {
            image: "python:3.12".to_string(),
            ..Default::default()
        };
        let windows_sandbox = crate::mxc_common::models::WindowsSandboxConfig {
            idle_timeout_ms: 1_000,
            ..Default::default()
        };
        request.wslc = Some(wslc.clone());
        request.windows_sandbox = Some(windows_sandbox.clone());

        let Value::Object(projection) = policy_projection(&request) else {
            panic!("policy projection must be an object");
        };
        assert_eq!(
            projection.get("wslc"),
            Some(&serde_json::to_value(wslc).expect("WSLC config must serialize"))
        );
        assert_eq!(
            projection.get("windowsSandbox"),
            Some(
                &serde_json::to_value(windows_sandbox)
                    .expect("Windows Sandbox config must serialize")
            )
        );
        assert_eq!(
            projection
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([
                "containerId",
                "containment",
                "lifecycle",
                "lxc",
                "policy",
                "proxy",
                "scriptTimeout",
                "seatbelt",
                "windowsSandbox",
                "workingDirectory",
                "wslc",
            ])
        );
    }

    #[test]
    fn hyperlight_runtime_hashes_as_its_effective_value() {
        use crate::mxc_common::models::{ContainmentBackend, HyperlightConfig, HyperlightRuntime};
        let mut omitted = request();
        omitted.containment = ContainmentBackend::Hyperlight;
        let mut explicit_default = omitted.clone();
        explicit_default.hyperlight = Some(HyperlightConfig::default());
        let mut node = omitted.clone();
        node.hyperlight = Some(HyperlightConfig {
            runtime: HyperlightRuntime::Node,
        });
        assert_eq!(policy_hash(&omitted), policy_hash(&explicit_default));
        assert_ne!(policy_hash(&omitted), policy_hash(&node));

        let Value::Object(projection) = policy_projection(&request()) else {
            panic!("policy projection must be an object");
        };
        assert!(!projection.contains_key("hyperlight"));
    }

    #[test]
    fn changing_a_readwrite_path_changes_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.policy.readwrite_paths[0] = "C:\\other".to_string();
        assert_ne!(baseline, policy_hash(&changed));
    }

    #[test]
    fn adding_a_denied_path_changes_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.policy.denied_paths.push("C:\\secret".to_string());
        assert_ne!(baseline, policy_hash(&changed));
    }

    #[test]
    fn adding_an_enumerate_path_changes_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.policy.enumerate_paths.push("C:\\tools".to_string());
        assert_ne!(baseline, policy_hash(&changed));
    }

    #[test]
    fn changing_the_network_policy_changes_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.policy.network_egress = Some(crate::mxc_common::models::NetworkEgressPolicy {
            default: crate::mxc_common::models::NetworkAction::Allow,
            ..Default::default()
        });
        assert_ne!(baseline, policy_hash(&changed));

        changed.policy.network_egress = None;
        changed.policy.network_ingress = Some(crate::mxc_common::models::NetworkIngressPolicy {
            default: crate::mxc_common::models::NetworkAction::Allow,
            ..Default::default()
        });
        assert_ne!(baseline, policy_hash(&changed));
    }

    #[test]
    fn changing_the_containment_backend_changes_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.containment = ContainmentBackend::Lxc;
        assert_ne!(baseline, policy_hash(&changed));
    }

    #[test]
    fn changing_the_proxy_port_changes_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.policy.network_proxy.address =
            Some(ProxyAddress::new("localhost".to_string(), 8080));
        let with_8080 = policy_hash(&changed);
        assert_ne!(baseline, with_8080);

        changed.policy.network_proxy.address =
            Some(ProxyAddress::new("localhost".to_string(), 9090));
        assert_ne!(with_8080, policy_hash(&changed));
    }

    /// `captureDenials.outputPath` decides where the diagnostic JSON file is
    /// written and has no effect on enforcement. It must not perturb the
    /// policy identity: moving the output file is a diagnostic-plumbing
    /// change, not a policy change.
    #[test]
    fn capture_denials_output_path_does_not_change_the_hash() {
        use crate::mxc_common::models::{CaptureDenialsConfig, CaptureDenialsMode};

        let mut baseline = request();
        baseline.policy.capture_denials = Some(CaptureDenialsConfig {
            mode: CaptureDenialsMode::Block,
            output_path: None,
            ..Default::default()
        });
        let base = policy_hash(&baseline);

        for path in [
            Some("C:\\logs\\denials.json".to_string()),
            Some("D:\\other\\denials.json".to_string()),
            None,
        ] {
            let mut changed = baseline.clone();
            if let Some(cd) = changed.policy.capture_denials.as_mut() {
                cd.output_path = path;
            }
            assert_eq!(
                base,
                policy_hash(&changed),
                "output_path controls diagnostic plumbing only and must not enter the hash"
            );
        }
    }

    /// `captureDenials.mode` decides whether each recorded access is blocked
    /// or allowed, which is an enforcement decision. Changing it MUST change
    /// the hash — this is the other half of the finding-3 contract.
    #[test]
    fn capture_denials_mode_changes_the_hash() {
        use crate::mxc_common::models::{CaptureDenialsConfig, CaptureDenialsMode};

        let mut baseline = request();
        baseline.policy.capture_denials = Some(CaptureDenialsConfig {
            mode: CaptureDenialsMode::Block,
            output_path: Some("C:\\logs\\denials.json".to_string()),
            ..Default::default()
        });
        let block_hash = policy_hash(&baseline);

        let mut allow = baseline.clone();
        if let Some(cd) = allow.policy.capture_denials.as_mut() {
            cd.mode = CaptureDenialsMode::Allow;
        }
        let allow_hash = policy_hash(&allow);
        assert_ne!(
            block_hash, allow_hash,
            "capture_denials.mode is an enforcement decision and MUST enter the hash"
        );
    }

    #[test]
    fn seatbelt_capture_denials_output_path_does_not_change_the_hash() {
        use crate::mxc_common::models::{CaptureDenialsConfig, CaptureDenialsMode, SeatbeltConfig};

        let with_path = |output_path: Option<&str>, mode| {
            let mut r = request();
            r.seatbelt = Some(SeatbeltConfig {
                capture_denials: Some(CaptureDenialsConfig {
                    mode,
                    output_path: output_path.map(str::to_string),
                    ..Default::default()
                }),
                ..Default::default()
            });
            policy_hash(&r)
        };
        let base = with_path(None, CaptureDenialsMode::Block);
        assert_eq!(
            base,
            with_path(Some("/tmp/denials.json"), CaptureDenialsMode::Block)
        );
        assert_ne!(base, with_path(None, CaptureDenialsMode::Allow));
    }

    #[test]
    fn seatbelt_allow_mode_hashes_whether_settings_were_written() {
        use crate::mxc_common::models::{CaptureDenialsConfig, CaptureDenialsMode, SeatbeltConfig};

        let hash = |mode, keychain: bool, clipboard: bool| {
            let mut r = request();
            r.policy.ui_fields_specified.clipboard = clipboard;
            r.seatbelt = Some(SeatbeltConfig {
                keychain_access_specified: keychain,
                capture_denials: Some(CaptureDenialsConfig {
                    mode,
                    ..Default::default()
                }),
                ..Default::default()
            });
            policy_hash(&r)
        };
        let omitted = hash(CaptureDenialsMode::Allow, false, false);
        assert_ne!(omitted, hash(CaptureDenialsMode::Allow, true, false));
        assert_ne!(omitted, hash(CaptureDenialsMode::Allow, false, true));
        assert_eq!(
            hash(CaptureDenialsMode::Block, false, false),
            hash(CaptureDenialsMode::Block, true, true)
        );
    }

    #[test]
    fn seatbelt_omitted_custom_default_hashes_like_deny() {
        use crate::mxc_common::models::{
            SeatbeltConfig, SeatbeltCustomDefault, SeatbeltCustomMachRegisters,
            SeatbeltCustomPosixShm, SeatbeltCustomRules, SeatbeltPosixShmAccess,
        };

        let hash = |rules: Option<SeatbeltCustomDefault>, shm| {
            let rules = SeatbeltCustomRules {
                default: rules,
                ..Default::default()
            };
            let mut r = request();
            r.seatbelt = Some(SeatbeltConfig {
                custom_io_kits: Some(rules.clone()),
                custom_mach_lookups: Some(rules.clone()),
                custom_mach_registers: Some(SeatbeltCustomMachRegisters {
                    global: Some(rules.clone()),
                    local: Some(rules),
                }),
                custom_posix_shm: Some(SeatbeltCustomPosixShm {
                    default: shm,
                    ..Default::default()
                }),
                ..Default::default()
            });
            policy_hash(&r)
        };
        let omitted = hash(None, None);
        let deny = Some(SeatbeltCustomDefault::Deny);
        assert_eq!(omitted, hash(deny, Some(SeatbeltPosixShmAccess::Deny)));
        assert_ne!(omitted, hash(Some(SeatbeltCustomDefault::Allow), None));
        assert_ne!(omitted, hash(None, Some(SeatbeltPosixShmAccess::Read)));
    }

    #[test]
    fn telemetry_settings_do_not_change_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.requested_sandbox_kind = Some("process");
        assert_eq!(baseline, policy_hash(&changed));
        changed.telemetry = Some(crate::mxc_common::models::TelemetryConfig {
            enabled: Some(true),
        });
        assert_eq!(
            baseline,
            policy_hash(&changed),
            "telemetry does not affect enforcement and must not perturb the policy identity"
        );
    }

    #[test]
    fn credential_bearing_fields_do_not_change_the_hash() {
        let baseline = policy_hash(&request());

        // A proxy URL that embeds userinfo must not become a confirmation
        // oracle: only host + port are hashed.
        let mut with_userinfo = request();
        with_userinfo.policy.network_proxy.address = Some(ProxyAddress::from_url(
            "http://user:hunter2@localhost:8080",
            "localhost".to_string(),
            8080,
        ));
        let mut without_userinfo = request();
        without_userinfo.policy.network_proxy.address =
            Some(ProxyAddress::new("localhost".to_string(), 8080));
        assert_eq!(
            policy_hash(&with_userinfo),
            policy_hash(&without_userinfo),
            "the proxy URL's userinfo must not reach the hash"
        );

        // Environment variables and the command line routinely carry secrets.
        let mut with_secrets = request();
        with_secrets.env = Some(vec!["API_KEY=hunter2".to_string()]);
        with_secrets.inherit_default_env = true;
        with_secrets.script_code = "curl -H 'Authorization: Bearer hunter2'".to_string();
        assert_eq!(
            baseline,
            policy_hash(&with_secrets),
            "env, environment mode, and command line are excluded from the policy identity"
        );
    }

    #[test]
    fn invocation_modes_do_not_change_the_hash() {
        let baseline = policy_hash(&request());
        let mut changed = request();
        changed.dry_run = true;
        changed.use_new_isosession = Some(true);
        changed.experimental_enabled = true;
        assert_eq!(baseline, policy_hash(&changed));
    }

    #[test]
    fn backend_authorization_does_not_change_the_policy_hash() {
        for backend in [
            ContainmentBackend::ProcessContainer,
            ContainmentBackend::Wslc,
            ContainmentBackend::Lxc,
            ContainmentBackend::Vm,
            ContainmentBackend::MicroVm,
            ContainmentBackend::Hyperlight,
            ContainmentBackend::WindowsSandbox,
            ContainmentBackend::IsolationSession,
            ContainmentBackend::Seatbelt,
            ContainmentBackend::Bubblewrap,
        ] {
            let mut changed = request();
            changed.containment = backend;
            let baseline = policy_hash(&changed);
            changed.experimental_enabled = true;
            assert_eq!(
                baseline,
                policy_hash(&changed),
                "backend authorization must not change {} policy identity",
                changed.containment.wire_name()
            );
            assert!(policy_projection(&changed)
                .get("experimentalEnabled")
                .is_none());
        }
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_depth() {
        let value: Value =
            serde_json::from_str(r#"{"b":1,"a":{"z":[3,1,2],"y":true}}"#).expect("valid JSON");
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"y":true,"z":[3,1,2]},"b":1}"#
        );
    }

    #[test]
    fn canonical_json_preserves_array_order() {
        // Path lists are order-bearing in the policy, so reordering them is a
        // real change and must produce a different canonical form.
        let a: Value = serde_json::from_str(r#"["x","y"]"#).expect("valid JSON");
        let b: Value = serde_json::from_str(r#"["y","x"]"#).expect("valid JSON");
        assert_ne!(canonical_json(&a), canonical_json(&b));
    }

    #[test]
    fn canonical_json_escapes_strings() {
        let value = Value::String("quote\" and \\ backslash".to_string());
        let rendered = canonical_json(&value);
        assert_eq!(rendered, r#""quote\" and \\ backslash""#);
        // Round-trips, so the canonical form is still parseable JSON.
        let reparsed: Value = serde_json::from_str(&rendered).expect("valid JSON");
        assert_eq!(reparsed, value);
    }

    #[test]
    fn mxc_minted_identities_pass_through_unredacted() {
        for id in ["wsb:deadbeef", "CLI", ""] {
            assert_eq!(redact_identity(id), id);
        }
    }

    #[test]
    fn isolation_session_identities_never_reach_the_log() {
        for id in [
            "iso:wxc-abcd1234",
            "iso:eyJhZ2VudFVzZXJOYW1lIjoid3hjLWFiY2QxMjM0In0",
        ] {
            assert_eq!(redact_identity(id), ISOLATION_SESSION_MARKER);
        }
    }

    #[test]
    fn upn_shaped_identities_never_reach_the_log() {
        for upn in [
            "alice@contoso.com",
            "iso:alice@contoso.com",
            "BOB@Contoso.OnMicrosoft.com",
        ] {
            let redacted = redact_identity(upn);
            assert_eq!(redacted, ENTRA_UPN_MARKER, "got: {redacted}");
        }
    }

    /// The marker must be constant, so it cannot be reversed by dictionary
    /// attack the way a truncated unsalted digest of a low-entropy UPN could.
    #[test]
    fn the_upn_marker_carries_no_account_derived_entropy() {
        assert_eq!(
            redact_identity("alice@contoso.com"),
            redact_identity("bob@fabrikam.com"),
            "distinct accounts must render identically; any per-account value \
             would be a reversible pseudonym"
        );
    }

    /// A caller-supplied `containerId` becomes the sandbox identity on the
    /// ProcessContainer path, so it must be redacted rather than echoed into a
    /// record — even when it happens to look like an opaque token, since
    /// character/length checks alone cannot prove it wasn't chosen by the
    /// caller (e.g. `alice`, `ticket-1234`).
    #[test]
    fn caller_supplied_identities_are_redacted() {
        for id in ["C:\\Users\\alice\\ticket-1234", "alice", "ticket-1234"] {
            assert_eq!(
                redact_identity(id),
                crate::mxc_common::audit::REDACTED_IDENTITY
            );
        }
    }

    #[test]
    fn wslc_backend_policy_changes_the_hash() {
        let mut baseline = request();
        baseline.containment = ContainmentBackend::Wslc;
        let before = policy_hash(&baseline);

        let mut changed = baseline.clone();
        changed.wslc = Some(crate::mxc_common::models::WslcConfig {
            image: "python:3.12".to_string(),
            gpu: true,
            ..Default::default()
        });
        assert_ne!(before, policy_hash(&changed));

        let mut more = changed.clone();
        if let Some(cfg) = more.wslc.as_mut() {
            cfg.memory_mb = Some(4096);
        }
        assert_ne!(policy_hash(&changed), policy_hash(&more));
    }

    #[test]
    fn only_a_non_default_windows_address_changes_the_wslc_hash() {
        let with_address = |address: Option<&str>| {
            let mut request = request();
            request.containment = ContainmentBackend::Wslc;
            request.wslc = Some(crate::mxc_common::models::WslcConfig {
                image: "alpine:latest".to_string(),
                port_mappings: vec![PortMapping {
                    windows_port: 8080,
                    container_port: 80,
                    protocol: "tcp".to_string(),
                    windows_address: address.map(|a| a.parse().unwrap()),
                }],
                ..Default::default()
            });
            policy_hash(&request)
        };
        let loopback = with_address(None);
        assert_eq!(loopback, with_address(Some("127.0.0.1")));
        assert_eq!(loopback, with_address(Some("::ffff:127.0.0.1")));
        assert_ne!(loopback, with_address(Some("192.168.1.10")));
        assert_ne!(loopback, with_address(Some("0.0.0.0")));
    }

    #[test]
    fn only_a_non_default_windows_address_changes_the_wslc_provision_hash() {
        let hash = |address: Option<&str>| {
            let address = address
                .map(|a| format!(r#","windowsAddress":"{a}""#))
                .unwrap_or_default();
            let json = provision_json(
                "wslc",
                &format!(
                    r#","wslc":{{"provision":{{"portMappings":[{{"windowsPort":8080,"containerPort":80{address}}}]}}}}"#
                ),
            );
            let parsed = parse_state_aware(&json);
            state_aware_policy_hash(parsed.request(), "wslc", parsed.operation())
        };
        let loopback = hash(None);
        assert_eq!(loopback, hash(Some("127.0.0.1")));
        assert_eq!(loopback, hash(Some("::ffff:127.0.0.1")));
        assert_ne!(loopback, hash(Some("192.168.1.10")));
        assert_ne!(loopback, hash(Some("0.0.0.0")));
    }

    #[test]
    fn state_aware_session_hash_preserves_exact_sizing_shape() {
        let request = request();
        let sizing = |cpu_count, memory_mb, gpu| {
            Some(WslcProvisionSessionConfig {
                cpu_count,
                memory_mb,
                gpu,
            })
        };
        let mut hashes = std::collections::HashSet::new();
        for (config, expected_config) in [
            (None, Value::Null),
            (sizing(None, None, None), serde_json::json!({})),
            (
                sizing(Some(4), None, None),
                serde_json::json!({"cpuCount": 4}),
            ),
            (
                sizing(Some(8), None, None),
                serde_json::json!({"cpuCount": 8}),
            ),
            (
                sizing(None, Some(4), None),
                serde_json::json!({"memoryMb": 4}),
            ),
            (
                sizing(None, Some(4096), None),
                serde_json::json!({"memoryMb": 4096}),
            ),
            (
                sizing(None, None, Some(false)),
                serde_json::json!({"gpu": false}),
            ),
            (
                sizing(None, None, Some(true)),
                serde_json::json!({"gpu": true}),
            ),
            (
                sizing(Some(4), Some(4), Some(true)),
                serde_json::json!({"cpuCount": 4, "memoryMb": 4, "gpu": true}),
            ),
        ] {
            let operation = StateAwareOperation::ProvisionSession(config);
            assert_eq!(
                state_aware_config_projection(&operation),
                expected_config,
                "{operation:?}"
            );
            let hash = state_aware_policy_hash(&request, "wslc", &operation);
            assert_eq!(
                hash,
                expected_state_aware_hash(&request, "wslc", "provision-session", expected_config),
                "{operation:?}"
            );
            assert!(
                hashes.insert(hash),
                "absent, empty and supplied sizing fields must stay distinct, even when two \
                 fields carry the same value: {operation:?}"
            );
        }
    }

    #[test]
    fn state_aware_session_hash_excludes_the_session_id() {
        let request = request();
        for session_id in ["wslcsess:aaaa", "wslcsess:bbbb"] {
            let operation = StateAwareOperation::DeprovisionSession {
                session_id: session_id.into(),
            };
            assert_eq!(
                state_aware_policy_hash(&request, "wslc", &operation),
                expected_state_aware_hash(&request, "wslc", "deprovision-session", Value::Null),
                "the session id must not enter the policy identity"
            );
        }
    }

    #[test]
    fn joining_a_session_is_recorded_without_distinguishing_which_session() {
        let base = request();
        let joined = |session_id: Option<&str>| {
            state_aware_policy_hash(
                &base,
                "wslc",
                &StateAwareOperation::Provision(StateAwareProvision::Wslc(Some(
                    WslcProvisionConfig {
                        image: Some("alpine:latest".to_string()),
                        session_id: session_id.map(str::to_string),
                        ..Default::default()
                    },
                ))),
            )
        };

        let implicit = joined(None);
        let named = joined(Some("wslcsess:aaaa"));
        assert_ne!(
            implicit, named,
            "a sandbox sized by the host defaults must not share an identity with one whose \
             sizing was chosen by another request"
        );
        assert_eq!(
            named,
            joined(Some("wslcsess:bbbb")),
            "the session id is a bearer capability and must not reach the identity"
        );
    }

    #[test]
    fn an_unnamed_session_leaves_the_provision_identity_untouched() {
        let base = request();
        let hash = |config: WslcProvisionConfig| {
            state_aware_policy_hash(
                &base,
                "wslc",
                &StateAwareOperation::Provision(StateAwareProvision::Wslc(Some(config))),
            )
        };

        assert_eq!(
            hash(WslcProvisionConfig {
                image: Some("alpine:latest".to_string()),
                ..Default::default()
            }),
            hash(WslcProvisionConfig {
                image: Some("alpine:latest".to_string()),
                session_id: None,
                ..Default::default()
            })
        );
    }

    fn parse_state_aware(
        json: &str,
    ) -> crate::mxc_common::state_aware_request::ParsedStateAwareRequest {
        let mut logger =
            crate::mxc_common::logger::Logger::new(crate::mxc_common::logger::Mode::Buffer);
        let parsed =
            crate::mxc_common::config_parser::load_mxc_request_from_json(json, &mut logger)
                .expect("accepted exact state-aware request");
        let crate::mxc_common::state_aware_request::MxcRequest::StateAware(parsed) = parsed else {
            panic!("expected state-aware request");
        };
        parsed
    }

    fn parsed_state_aware_hash(json: &str, backend: &str) -> String {
        let parsed = parse_state_aware(json);
        state_aware_policy_hash(parsed.request(), backend, parsed.operation())
    }

    #[test]
    fn state_aware_backend_authorization_does_not_change_the_policy_hash() {
        for backend in ["isolation_session", "wslc", "windows_sandbox"] {
            let mut parsed = parse_state_aware(&provision_json(backend, ""));
            let baseline = state_aware_policy_hash(parsed.request(), backend, parsed.operation());
            parsed.set_experimental_enabled(true);
            assert_eq!(
                baseline,
                state_aware_policy_hash(parsed.request(), backend, parsed.operation()),
                "state-aware authorization must not change {backend} policy identity"
            );
        }
    }

    fn provision_json(backend: &str, extra_fields: &str) -> String {
        let network = if backend == "isolation_session" {
            r#","network":{"egress":{"default":"allow"},"ingress":{"default":"allow","hostLoopback":"allow"}}"#
        } else {
            ""
        };
        format!(
            r#"{{"version":"{}","phase":"provision","containment":"{backend}"{network}{extra_fields}}}"#,
            if backend == "isolation_session" {
                "0.9.0-alpha"
            } else {
                "1.1.0-alpha"
            }
        )
    }

    // Preserve the historical stateAware envelope independently of the typed
    // projection. Each caller supplies explicit expected phase/config values,
    // never values read back from the operation under test.
    fn expected_state_aware_hash(
        request: &ExecutionRequest,
        backend: &str,
        phase: &str,
        config: Value,
    ) -> String {
        let mut expected = policy_projection(request);
        expected["containment"] = serde_json::json!(backend);
        expected["stateAware"] = serde_json::json!({
            "backend": backend,
            "phase": phase,
            "config": config,
        });
        hash_canonical_json(&canonical_json(&expected))
    }

    #[test]
    fn state_aware_provision_hash_preserves_exact_config_shape() {
        let mut hashes = std::collections::HashSet::new();
        for (backend, payload, expected_config) in [
            ("isolation_session", None, Value::Null),
            ("isolation_session", Some("{}"), serde_json::json!({})),
            (
                "isolation_session",
                Some(r#"{"appId":""}"#),
                serde_json::json!({"appId": ""}),
            ),
            (
                "isolation_session",
                Some(r#"{"appId":"Contoso.App"}"#),
                serde_json::json!({"appId": "Contoso.App"}),
            ),
            ("windows_sandbox", None, Value::Null),
            ("wslc", None, Value::Null),
            ("wslc", Some("{}"), serde_json::json!({})),
            (
                "wslc",
                Some(r#"{"image":""}"#),
                serde_json::json!({"image": ""}),
            ),
            (
                "wslc",
                Some(r#"{"imageTarPath":""}"#),
                serde_json::json!({"imageTarPath": ""}),
            ),
            (
                "wslc",
                Some(r#"{"image":"","imageTarPath":""}"#),
                serde_json::json!({"image": "", "imageTarPath": ""}),
            ),
            (
                "wslc",
                Some(r#"{"image":"alpine:latest"}"#),
                serde_json::json!({"image": "alpine:latest"}),
            ),
            (
                "wslc",
                Some(r#"{"imageTarPath":"C:\\images\\custom.tar"}"#),
                serde_json::json!({"imageTarPath": "C:\\images\\custom.tar"}),
            ),
            (
                "wslc",
                Some(r#"{"image":"alpine:latest","imageTarPath":"C:\\images\\custom.tar"}"#),
                serde_json::json!({
                    "image": "alpine:latest",
                    "imageTarPath": "C:\\images\\custom.tar",
                }),
            ),
            (
                "wslc",
                Some(r#"{"portMappings":[]}"#),
                serde_json::json!({"portMappings": []}),
            ),
            (
                "wslc",
                Some(r#"{"portMappings":[{"windowsPort":8080,"containerPort":80}]}"#),
                serde_json::json!({
                    "portMappings": [
                        {"windowsPort": 8080, "containerPort": 80, "protocol": "tcp"},
                    ],
                }),
            ),
            (
                "wslc",
                Some(r#"{"portMappings":[{"windowsPort":8081,"containerPort":80}]}"#),
                serde_json::json!({
                    "portMappings": [
                        {"windowsPort": 8081, "containerPort": 80, "protocol": "tcp"},
                    ],
                }),
            ),
            (
                "wslc",
                Some(r#"{"portMappings":[{"windowsPort":8080,"containerPort":81}]}"#),
                serde_json::json!({
                    "portMappings": [
                        {"windowsPort": 8080, "containerPort": 81, "protocol": "tcp"},
                    ],
                }),
            ),
            (
                "wslc",
                Some(
                    r#"{"image":"alpine:latest","portMappings":[{"windowsPort":8080,"containerPort":80}]}"#,
                ),
                serde_json::json!({
                    "image": "alpine:latest",
                    "portMappings": [
                        {"windowsPort": 8080, "containerPort": 80, "protocol": "tcp"},
                    ],
                }),
            ),
        ] {
            let backend_section = match (backend, payload) {
                (_, None) => String::new(),
                ("isolation_session", Some(payload)) => {
                    format!(r#","isolationSession":{{"provision":{payload}}}"#)
                }
                ("wslc", Some(payload)) => {
                    format!(r#","wslc":{{"provision":{payload}}}"#)
                }
                ("windows_sandbox", Some(_)) => unreachable!(),
                _ => unreachable!(),
            };
            let json = provision_json(backend, &backend_section);
            let parsed = parse_state_aware(&json);
            assert_eq!(
                state_aware_config_projection(parsed.operation()),
                expected_config,
                "{json}"
            );
            let hash = state_aware_policy_hash(parsed.request(), backend, parsed.operation());
            assert_eq!(
                hash,
                expected_state_aware_hash(parsed.request(), backend, "provision", expected_config),
                "{json}"
            );
            assert!(
                hashes.insert(hash),
                "absent, empty and supplied provision fields must stay distinct: {json}"
            );
        }
    }

    #[test]
    fn state_aware_hash_uses_each_operations_phase() {
        let request = request();
        let mut hashes = std::collections::HashSet::new();
        for (operation, expected_phase) in [
            (
                StateAwareOperation::ProvisionSession(None),
                "provision-session",
            ),
            (
                StateAwareOperation::Provision(StateAwareProvision::Wslc(None)),
                "provision",
            ),
            (
                StateAwareOperation::Start {
                    sandbox_id: "wslc:deadbeef".into(),
                },
                "start",
            ),
            (
                StateAwareOperation::Exec {
                    sandbox_id: "wslc:deadbeef".into(),
                },
                "exec",
            ),
            (
                StateAwareOperation::Stop {
                    sandbox_id: "wslc:deadbeef".into(),
                },
                "stop",
            ),
            (
                StateAwareOperation::Deprovision {
                    sandbox_id: "wslc:deadbeef".into(),
                },
                "deprovision",
            ),
            (
                StateAwareOperation::DeprovisionSession {
                    session_id: "wslcsess:deadbeef".into(),
                },
                "deprovision-session",
            ),
        ] {
            let hash = state_aware_policy_hash(&request, "wslc", &operation);
            assert_eq!(
                hash,
                expected_state_aware_hash(&request, "wslc", expected_phase, Value::Null)
            );
            assert!(hashes.insert(hash), "phase must affect the policy hash");
        }
    }

    #[test]
    fn state_aware_hash_ignores_empty_non_policy_fields_through_public_parser() {
        for backend in ["isolation_session", "windows_sandbox", "wslc"] {
            let baseline = parsed_state_aware_hash(&provision_json(backend, ""), backend);
            for extra_fields in [
                r#","telemetry":{}"#.to_string(),
                r#","_comment":{"user":{"CLIENTSECRET":"ignored"},"UPN":"alice@example.test"}"#
                    .to_string(),
            ] {
                assert_eq!(
                    baseline,
                    parsed_state_aware_hash(&provision_json(backend, &extra_fields), backend),
                    "{backend}: {extra_fields}"
                );
            }
            if backend == "isolation_session" {
                assert_eq!(
                    baseline,
                    parsed_state_aware_hash(
                        &provision_json(backend, r#","isolationSession":{}"#),
                        backend
                    ),
                    "{backend}: an empty backend section is not a provision config"
                );
            } else if backend == "wslc" {
                assert_eq!(
                    baseline,
                    parsed_state_aware_hash(&provision_json(backend, r#","wslc":{}"#), backend),
                    "{backend}: an empty backend section is not a provision config"
                );
            }
        }

        for phase in ["start", "exec", "stop", "deprovision"] {
            let process = if phase == "exec" {
                r#","process":{"commandLine":"echo hello"}"#
            } else {
                ""
            };
            let source = |extra_fields: &str| {
                format!(
                    r#"{{"version":"1.1.0-alpha","phase":"{phase}","sandboxId":"wsb:deadbeef"{process}{extra_fields}}}"#
                )
            };
            assert_eq!(
                parsed_state_aware_hash(&source(""), "windows_sandbox"),
                parsed_state_aware_hash(&source(r#","telemetry":{}"#), "windows_sandbox"),
                "{phase}: empty telemetry does not affect policy identity"
            );
        }
    }

    #[test]
    fn state_aware_hash_excludes_credentials_and_unverified_ids() {
        let baseline = parse_state_aware(
            r#"{
                "version":"0.9.0-alpha",
                "phase":"exec",
                "sandboxId":"wslc:0123456789abcdef0123456789abcdef",
                "process":{"commandLine":"echo hello"},
                "runtimeConfig":{"networkProxy":"http://localhost:8080"}
            }"#,
        );
        let mut changed = parse_state_aware(
            r#"{
                "version":"0.9.0-alpha",
                "phase":"exec",
                "sandboxId":"wslc:alice@example.test",
                "process":{
                    "commandLine":"echo synthetic-command-secret",
                    "env":["API_KEY=synthetic-environment-secret"]
                },
                "runtimeConfig":{"networkProxy":"http://localhost:8080"},
                "telemetry":{"enabled":true},
                "_comment":{"user":{"wamToken":"synthetic-comment-secret"}}
            }"#,
        );
        changed.set_dry_run(true);
        assert_eq!(
            state_aware_policy_hash(baseline.request(), "wslc", baseline.operation()),
            state_aware_policy_hash(changed.request(), "wslc", changed.operation()),
            "command, env, telemetry, comments, dry-run and unverified IDs are excluded"
        );
    }
}
