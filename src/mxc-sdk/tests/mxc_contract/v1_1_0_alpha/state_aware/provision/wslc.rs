// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::state_aware::common::{
    assert_invalid as assert_invalid_request, assert_valid as assert_valid_request,
};
use mxc_sdk::mxc_contract::dev::WslcProvisionRequest;

fn assert_valid(json: &str) {
    assert_valid_request::<WslcProvisionRequest>(json);
}

fn assert_invalid(json: &str) {
    assert_invalid_request::<WslcProvisionRequest>(json);
}

fn request_with_additional_fields(additional_fields: &str) -> String {
    format!(
        r#"{{
            "version": "1.1.0-alpha",
            "phase": "provision",
            "containment": "wslc",
            {additional_fields}
        }}"#
    )
}

fn request_with_containment_value(containment: &str) -> String {
    format!(
        r#"{{
            "version": "1.1.0-alpha",
            "phase": "provision",
            "containment": {containment}
        }}"#
    )
}

#[test]
fn accepts_minimal_provision_request() {
    assert_valid(
        r#"{
            "version": "1.1.0-alpha",
            "phase": "provision",
            "containment": "wslc"
        }"#,
    );
}

#[test]
fn accepts_provision_request_with_optional_fields() {
    assert_valid(
        r#"{
            "$schema": "https://example.com/provision.schema.json",
            "_comment": "WSLC provision",
            "version": "1.1.0-alpha",
            "phase": "provision",
            "containment": "wslc",
            "filesystem": {
                "readwritePaths": ["C:\\rw"],
                "readonlyPaths": ["C:\\ro"],
                "deniedPaths": ["C:\\denied"]
            },
            "network": {
                "egress": {"default": "deny"},
                "ingress": {"default": "deny", "hostLoopback": "deny"}
            },
            "telemetry": {
                "enabled": true
            },
            "wslc": {
                "provision": {
                    "image": "alpine:latest",
                    "imageTarPath": "C:\\images\\alpine.tar"
                }
            }
        }"#,
    );
}

#[test]
fn accepts_empty_optional_objects() {
    for field in [
        r#""filesystem": {}"#,
        r#""network": {}"#,
        r#""telemetry": {}"#,
        r#""wslc": {}"#,
        r#""wslc": {"provision": {}}"#,
    ] {
        assert_valid(&request_with_additional_fields(field));
    }
}

#[test]
fn accepts_telemetry_enabled_values() {
    for enabled in [true, false] {
        assert_valid(&request_with_additional_fields(&format!(
            r#""telemetry": {{"enabled": {enabled}}}"#
        )));
    }
}

#[test]
fn accepts_provision_string_values() {
    for (field, value) in [
        ("image", r#""""#),
        ("image", r#""alpine:latest""#),
        ("imageTarPath", r#""""#),
        ("imageTarPath", r#""C:\\images\\alpine.tar""#),
    ] {
        assert_valid(&request_with_additional_fields(&format!(
            r#""wslc": {{"provision": {{"{field}": {value}}}}}"#
        )));
    }
}

#[test]
fn accepts_provision_port_mappings() {
    for mappings in [
        "[]",
        r#"[{"windowsPort": 8080, "containerPort": 80}]"#,
        r#"[{"windowsPort": 8080, "containerPort": 80, "protocol": "tcp"}]"#,
        r#"[{"windowsPort": 8080, "containerPort": 80}, {"windowsPort": 8443, "containerPort": 443}]"#,
        r#"[{"windowsPort": 65535, "containerPort": 1}]"#,
        r#"[{"windowsPort": 8080, "containerPort": 80, "windowsAddress": "192.168.1.10"}]"#,
        r#"[{"windowsPort": 8080, "containerPort": 80, "windowsAddress": "::1"}]"#,
    ] {
        assert_valid(&request_with_additional_fields(&format!(
            r#""wslc": {{"provision": {{"portMappings": {mappings}}}}}"#
        )));
    }
}

#[test]
fn accepts_port_mappings_alongside_image_selection() {
    assert_valid(&request_with_additional_fields(
        r#""wslc": {"provision": {
            "image": "alpine:latest",
            "imageTarPath": "C:\\images\\alpine.tar",
            "portMappings": [{"windowsPort": 8080, "containerPort": 80}]
        }}"#,
    ));
}

#[test]
fn rejects_port_mappings_missing_required_ports() {
    for mapping in [r#"{"containerPort": 80}"#, r#"{"windowsPort": 8080}"#, "{}"] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""wslc": {{"provision": {{"portMappings": [{mapping}]}}}}"#
        )));
    }
}

#[test]
fn rejects_zero_and_out_of_range_ports() {
    for value in ["0", "65536", "-1", "1.5"] {
        for field in ["windowsPort", "containerPort"] {
            let other = if field == "windowsPort" {
                "containerPort"
            } else {
                "windowsPort"
            };
            assert_invalid(&request_with_additional_fields(&format!(
                r#""wslc": {{"provision": {{"portMappings": [{{"{field}": {value}, "{other}": 80}}]}}}}"#
            )));
        }
    }
}

#[test]
fn rejects_non_tcp_port_mapping_protocol() {
    for protocol in [r#""udp""#, r#""TCP""#, r#""sctp""#, r#""""#, "123", "true"] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""wslc": {{"provision": {{"portMappings": [
                {{"windowsPort": 8080, "containerPort": 80, "protocol": {protocol}}}
            ]}}}}"#
        )));
    }
}

#[test]
fn rejects_invalid_port_mappings_container_types() {
    for value in [r#""8080:80""#, "123", "true", "{}"] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""wslc": {{"provision": {{"portMappings": {value}}}}}"#
        )));
    }
    for item in ["123", "true", r#""8080:80""#, "[]"] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""wslc": {{"provision": {{"portMappings": [{item}]}}}}"#
        )));
    }
}

#[test]
fn rejects_null_port_mapping_fields() {
    for field in [
        r#""wslc": {"provision": {"portMappings": null}}"#,
        r#""wslc": {"provision": {"portMappings": [null]}}"#,
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": null, "containerPort": 80}]}}"#,
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": 8080, "containerPort": null}]}}"#,
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": 8080, "containerPort": 80, "protocol": null}]}}"#,
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": 8080, "containerPort": 80, "windowsAddress": null}]}}"#,
    ] {
        assert_invalid(&request_with_additional_fields(field));
    }
}

#[test]
fn rejects_non_ip_port_mapping_windows_addresses() {
    for address in [r#""""#, r#""localhost""#, r#""192.168.1.10:80""#, "123"] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""wslc": {{"provision": {{"portMappings": [
                {{"windowsPort": 8080, "containerPort": 80, "windowsAddress": {address}}}
            ]}}}}"#
        )));
    }
}

#[test]
fn rejects_unknown_and_duplicate_port_mapping_fields() {
    for field in [
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": 8080, "containerPort": 80, "unknownField": true}]}}"#,
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": 8080, "containerPort": 80, "hostPort": 90}]}}"#,
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": 8080, "windowsPort": 8081, "containerPort": 80}]}}"#,
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": 8080, "containerPort": 80, "containerPort": 81}]}}"#,
        r#""wslc": {"provision": {"portMappings": [], "portMappings": []}}"#,
    ] {
        assert_invalid(&request_with_additional_fields(field));
    }
}

#[test]
fn accepts_runtime_config() {
    for field in [
        r#""runtimeConfig": {}"#,
        r#""runtimeConfig": {"networkProxy": "http://proxy.example:8080"}"#,
    ] {
        assert_valid(&request_with_additional_fields(field));
    }
}

#[test]
fn rejects_invalid_runtime_config() {
    for field in [
        r#""runtimeConfig": null"#,
        r#""runtimeConfig": {"networkProxy": null}"#,
        r#""runtimeConfig": {"networkProxy": 8080}"#,
        r#""runtimeConfig": {"unknownField": true}"#,
        r#""runtimeConfig": {}, "runtimeConfig": {}"#,
    ] {
        assert_invalid(&request_with_additional_fields(field));
    }
}

#[test]
fn phase_accepts_exact_and_escaped_spelling() {
    for phase in ["provision", "provis\\u0069on"] {
        assert_valid(&format!(
            r#"{{
                "version": "1.1.0-alpha",
                "phase": "{phase}",
                "containment": "wslc"
            }}"#
        ));
    }
}

#[test]
fn rejects_other_phases() {
    for phase in ["start", "exec", "stop", "deprovision"] {
        assert_invalid(&format!(
            r#"{{
                "version": "1.1.0-alpha",
                "phase": "{phase}",
                "containment": "wslc"
            }}"#
        ));
    }
}

#[test]
fn containment_accepts_exact_and_escaped_spelling() {
    for containment in ["wslc", "ws\\u006cc"] {
        assert_valid(&request_with_containment_value(&format!(
            r#""{containment}""#
        )));
    }
}

#[test]
fn rejects_other_containment_values() {
    for containment in ["isolation_session", "windows_sandbox", "vm", "unknown"] {
        assert_invalid(&request_with_containment_value(&format!(
            r#""{containment}""#
        )));
    }
}

#[test]
fn rejects_non_string_containment_field() {
    for containment in ["123", "true", "false", "[]", "{}"] {
        assert_invalid(&request_with_containment_value(containment));
    }
}

#[test]
fn rejects_missing_required_fields() {
    for json in [
        r#"{"phase":"provision","containment":"wslc"}"#,
        r#"{"version":"1.1.0-alpha","containment":"wslc"}"#,
        r#"{"version":"1.1.0-alpha","phase":"provision"}"#,
    ] {
        assert_invalid(json);
    }
}

#[test]
fn rejects_null_required_fields() {
    for json in [
        r#"{"version":null,"phase":"provision","containment":"wslc"}"#,
        r#"{"version":"1.1.0-alpha","phase":null,"containment":"wslc"}"#,
        r#"{"version":"1.1.0-alpha","phase":"provision","containment":null}"#,
    ] {
        assert_invalid(json);
    }
}

#[test]
fn rejects_non_string_phase_field() {
    for phase in ["123", "true", "false", "[]", "{}"] {
        assert_invalid(&format!(
            r#"{{
                "version": "1.1.0-alpha",
                "phase": {phase},
                "containment": "wslc"
            }}"#
        ));
    }
}

#[test]
fn rejects_null_optional_fields() {
    for field in [
        r#""$schema": null"#,
        r#""filesystem": null"#,
        r#""filesystem": {"readwritePaths": null}"#,
        r#""filesystem": {"readonlyPaths": null}"#,
        r#""filesystem": {"deniedPaths": null}"#,
        r#""network": null"#,
        r#""network": {"defaultPolicy": null}"#,
        r#""telemetry": null"#,
        r#""telemetry": {"enabled": null}"#,
        r#""wslc": null"#,
        r#""wslc": {"provision": null}"#,
        r#""wslc": {"provision": {"image": null}}"#,
        r#""wslc": {"provision": {"imageTarPath": null}}"#,
        r#""wslc": {"provision": {"portMappings": null}}"#,
    ] {
        assert_invalid(&request_with_additional_fields(field));
    }
}

#[test]
fn rejects_legacy_experimental_wrapper() {
    assert_invalid(&request_with_additional_fields(r#""experimental": {}"#));
}

#[test]
fn rejects_unknown_fields_at_each_object_level() {
    for field in [
        r#""unknownField": true"#,
        r#""filesystem": {"unknownField": true}"#,
        r#""network": {"unknownField": true}"#,
        r#""telemetry": {"unknownField": true}"#,
        r#""wslc": {"unknownField": true}"#,
        r#""wslc": {"provision": {"unknownField": true}}"#,
        r#""wslc": {"provision": {"portMappings": [{"windowsPort": 1, "containerPort": 2, "unknownField": true}]}}"#,
    ] {
        assert_invalid(&request_with_additional_fields(field));
    }
}

#[test]
fn rejects_other_wslc_phase_keys() {
    for phase in ["start", "exec", "stop", "deprovision"] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""wslc": {{"{phase}": {{}}}}"#
        )));
    }
}

#[test]
fn rejects_forbidden_fields() {
    for field in [
        r#""process": {"commandLine": "echo"}"#,
        r#""lifecycle": {}"#,
        r#""containerId": "container-id""#,
        r#""sandboxId": "sandbox-id""#,
        r#""correlationVector": "vector""#,
        r#""processContainer": {}"#,
        r#""appContainer": {}"#,
        r#""lxc": {"distribution": "ubuntu", "release": "20.04"}"#,
        r#""fallback": {}"#,
        r#""ui": {}"#,
        r#""seatbelt": {}"#,
        r#""macos_sandbox": {}"#,
    ] {
        assert_invalid(&request_with_additional_fields(field));
    }
}

#[test]
fn rejects_foreign_backend_fields() {
    for field in [
        r#""test": {}"#,
        r#""windowsSandbox": {}"#,
        r#""isolationSession": {}"#,
        r#""seatbelt": {}"#,
        r#""macos_sandbox": {}"#,
    ] {
        assert_invalid(&request_with_additional_fields(field));
    }
}

#[test]
fn rejects_duplicate_fields() {
    for fields in [
        r#""$schema": "first", "$schema": "second""#,
        r#""_comment": "first", "_comment": "second""#,
        r#""version": "1.1.0-alpha""#,
        r#""phase": "provision""#,
        r#""containment": "wslc""#,
        r#""filesystem": {}, "filesystem": {}"#,
        r#""network": {}, "network": {}"#,
        r#""wslc": {}, "wslc": {}"#,
    ] {
        assert_invalid(&request_with_additional_fields(fields));
    }
}

#[test]
fn rejects_duplicate_nested_fields() {
    for field in [
        r#""filesystem": {"readwritePaths": [], "readwritePaths": []}"#,
        r#""network": {"defaultPolicy": "block", "defaultPolicy": "allow"}"#,
        r#""telemetry": {}, "telemetry": {}"#,
        r#""wslc": {"provision": {}, "provision": {}}"#,
        r#""wslc": {"provision": {"image": "a", "image": "b"}}"#,
        r#""wslc": {"provision": {"imageTarPath": "a", "imageTarPath": "b"}}"#,
        r#""wslc": {"provision": {"portMappings": [], "portMappings": []}}"#,
    ] {
        assert_invalid(&request_with_additional_fields(field));
    }
}

#[test]
fn rejects_invalid_version_field() {
    for version in [
        r#""0.9.0-alpha""#,
        r#""0.9.0""#,
        r#""invalid""#,
        "123",
        "true",
        "[]",
        "{}",
    ] {
        assert_invalid(&format!(
            r#"{{
                "version": {version},
                "phase": "provision",
                "containment": "wslc"
            }}"#
        ));
    }
}

#[test]
fn rejects_unknown_phase_value() {
    assert_invalid(
        r#"{
            "version": "1.1.0-alpha",
            "phase": "restart",
            "containment": "wslc"
        }"#,
    );
}

#[test]
fn rejects_non_string_schema_field() {
    for value in ["123", "true", "[]", "{}"] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""$schema": {value}"#
        )));
    }
}

#[test]
fn rejects_invalid_optional_object_types() {
    // Positional-array rejection is intentionally out of scope.
    for value in [r#""invalid""#, "123", "true"] {
        for field in [
            format!(r#""filesystem": {value}"#),
            format!(r#""network": {value}"#),
            format!(r#""telemetry": {value}"#),
            format!(r#""wslc": {value}"#),
            format!(r#""wslc": {{"provision": {value}}}"#),
        ] {
            assert_invalid(&request_with_additional_fields(&field));
        }
    }
}

#[test]
fn rejects_invalid_filesystem_field_types() {
    for path_field in ["readwritePaths", "readonlyPaths", "deniedPaths"] {
        for value in [r#""path""#, "123", "true", "{}"] {
            assert_invalid(&request_with_additional_fields(&format!(
                r#""filesystem": {{"{path_field}": {value}}}"#
            )));
        }

        for item in ["123", "true", "[]", "{}"] {
            assert_invalid(&request_with_additional_fields(&format!(
                r#""filesystem": {{"{path_field}": [{item}]}}"#
            )));
        }
    }
}

#[test]
fn rejects_invalid_network_field_types() {
    for field in [
        r#""defaultPolicy": 123"#,
        r#""enforcementMode": true"#,
        r#""allowedHosts": "host""#,
        r#""blockedHosts": {}"#,
        r#""allowLocalNetwork": "true""#,
        r#""proxy": "proxy""#,
    ] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""network": {{{field}}}"#
        )));
    }
}

#[test]
fn rejects_non_string_provision_fields() {
    for field in ["image", "imageTarPath"] {
        for value in ["123", "true", "false", "[]", "{}"] {
            assert_invalid(&request_with_additional_fields(&format!(
                r#""wslc": {{"provision": {{"{field}": {value}}}}}"#
            )));
        }
    }
}

#[test]
fn rejects_non_boolean_telemetry_enabled() {
    for value in ["123", r#""true""#, "[]", "{}"] {
        assert_invalid(&request_with_additional_fields(&format!(
            r#""telemetry": {{"enabled": {value}}}"#
        )));
    }
}

#[test]
fn accepts_comment_value_types() {
    for comment in [
        r#""comment""#,
        r#"{"purpose":"test"}"#,
        r#"["first",2,false]"#,
        "42",
        "true",
        "null",
    ] {
        assert_valid(&request_with_additional_fields(&format!(
            r#""_comment": {comment}"#
        )));
    }
}
