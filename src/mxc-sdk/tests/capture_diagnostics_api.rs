// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use mxc_sdk::v1::{
    diagnostics::{
        parse_verbose_logging_document, AccessType, ConfigurationRecommendation,
        NetworkDecisionReason, ResourceType, VerboseLoggingOutcomeReason, VerboseLoggingProvider,
    },
    ErrorCode,
};

const V3: &str = include_str!("fixtures/diagnostics/verbose-v3.json");
const V4: &str = include_str!("fixtures/diagnostics/verbose-v4.json");
const V5: &str = include_str!("fixtures/diagnostics/verbose-v5.json");
const V6: &str = include_str!("fixtures/diagnostics/verbose-v6.json");

#[test]
fn reads_versioned_artifacts_without_losing_classifications_or_optional_fields() {
    let legacy = parse_verbose_logging_document(V3).unwrap();
    assert_eq!(legacy.version(), 3);
    let signature = legacy.signatures()[0].signature();
    assert_eq!(
        signature.reason(),
        VerboseLoggingOutcomeReason::ComActivation
    );
    assert_eq!(signature.access_type(), None);
    assert_eq!(signature.event_name(), None);
    assert_eq!(signature.network_endpoint(), None);
    assert_eq!(
        signature.properties(),
        [
            ("Name".into(), "first".into()),
            ("Name".into(), "second\0value".into())
        ]
    );
    assert!(legacy.summary().aggregate_groups_truncated());

    let scoped = parse_verbose_logging_document(V4).unwrap();
    let signature = scoped.signatures()[0].signature();
    assert_eq!(scoped.version(), 4);
    assert_eq!(
        signature.reason(),
        VerboseLoggingOutcomeReason::SchemaUnavailable
    );
    assert_eq!(signature.event_name(), Some("NetworkDecisionV1"));
    assert_eq!(signature.configuration_recommendation(), None);

    let network = parse_verbose_logging_document(V5).unwrap();
    let signature = network.signatures()[0].signature();
    assert_eq!(
        signature.reason(),
        VerboseLoggingOutcomeReason::IntentionalNetworkPolicyDeny
    );
    assert_eq!(
        signature.network_decision_reason(),
        Some(NetworkDecisionReason::AuthoredExplicitDeny)
    );
    assert_eq!(
        signature.configuration_recommendation(),
        Some(ConfigurationRecommendation::ReviewEgressDeny)
    );
    let endpoint = signature.network_endpoint().unwrap();
    assert_eq!(
        (
            endpoint.protocol(),
            endpoint.remote_address(),
            endpoint.remote_port()
        ),
        ("tcp", "203.0.113.10", Some(443))
    );
    assert_eq!(network.signatures()[0].count(), 9_007_199_254_740_993);
    assert_eq!(network.summary().total_occurrences(), u64::MAX);
    assert_eq!(
        network.summary().overflow_occurrences(),
        9_007_199_254_740_993
    );
    assert_eq!(
        network.summary().actionable_overflow_occurrences(),
        u64::MAX
    );
    assert!(network.summary().processed_events_truncated());
    assert!(network.summary().actionable_limit_reached());

    let complete = parse_verbose_logging_document(V6).unwrap();
    assert_eq!(complete.version(), 6);
    assert_eq!(complete.signatures().len(), 18);
    let signature = complete.signatures()[0].signature();
    assert_eq!(signature.provider(), VerboseLoggingProvider::Seatbelt);
    assert_eq!(signature.access_type(), Some(AccessType::Read));
    assert_eq!(signature.resource_type(), Some(ResourceType::File));
    assert_eq!(signature.reason(), VerboseLoggingOutcomeReason::Actionable);
    let json: serde_json::Value = serde_json::from_str(V6).unwrap();
    for (group, original) in complete
        .signatures()
        .iter()
        .zip(json["signatures"].as_array().unwrap())
    {
        assert_eq!(
            group.signature().reason().as_str(),
            original["signature"]["reason"]
        );
    }
}

#[test]
fn rejects_invalid_artifacts_and_vocabulary_from_later_versions() {
    let mut invalid = vec![
        String::new(),
        "null".into(),
        "{}".into(),
        format!("{V6} trailing"),
        format!("{V6}\0"),
        V6.replace("\"version\": 6", "\"version\": 7"),
        V6.replace("\"version\": 6", "\"version\": 5"),
        V6.replace("\"actionable\"", "\"secret-unsupported-reason\""),
        V3.replace("\"comActivation\"", "\"schemaUnavailable\""),
        V4.replace("\"schemaUnavailable\"", "\"intentionalNetworkPolicyDeny\""),
        V3.replace("\"pid\": 42", "\"pid\": -1"),
        V3.replace("\"eventId\": 14", "\"eventId\": 65536"),
    ];
    let mut value: serde_json::Value = serde_json::from_str(V5).unwrap();
    value["signatures"][0]["signature"]["extra"] = true.into();
    invalid.push(value.to_string());
    value["signatures"][0]["signature"]
        .as_object_mut()
        .unwrap()
        .remove("extra");
    value["signatures"][0]
        .as_object_mut()
        .unwrap()
        .remove("count");
    invalid.push(value.to_string());
    for json in invalid {
        let error = parse_verbose_logging_document(&json).unwrap_err();
        assert_eq!(error.code, ErrorCode::MalformedRequest);
        assert!(!error.to_string().contains("secret-unsupported-reason"));
    }
}

#[test]
fn valid_empty_documents_keep_summary_flags() {
    let mut value: serde_json::Value = serde_json::from_str(V4).unwrap();
    value["signatures"] = serde_json::json!([]);
    let result = parse_verbose_logging_document(&value.to_string()).unwrap();
    assert!(result.signatures().is_empty());
    assert_eq!(result.summary().total_occurrences(), 1);
    assert!(result.summary().processed_events_truncated());
}

#[test]
fn preserves_counter_boundaries_and_normalizes_optional_nulls() {
    for count in [9_007_199_254_740_993_u64, u64::MAX] {
        let json = V5
            .replace("9007199254740993", &count.to_string())
            .replace("18446744073709551615", &count.to_string());
        let document = parse_verbose_logging_document(&json).unwrap();
        assert_eq!(document.signatures()[0].count(), count);
        assert_eq!(document.summary().total_occurrences(), count);
        assert_eq!(document.summary().overflow_occurrences(), count);
        assert_eq!(document.summary().actionable_overflow_occurrences(), count);
    }

    let mut value: serde_json::Value = serde_json::from_str(V5).unwrap();
    let signature = &mut value["signatures"][0]["signature"];
    for field in [
        "eventName",
        "accessType",
        "resourceType",
        "networkDecisionReason",
        "configurationRecommendation",
        "networkEndpoint",
    ] {
        signature[field] = serde_json::Value::Null;
    }
    let document = parse_verbose_logging_document(&value.to_string()).unwrap();
    let signature = document.signatures()[0].signature();
    assert_eq!(signature.event_name(), None);
    assert_eq!(signature.access_type(), None);
    assert_eq!(signature.resource_type(), None);
    assert_eq!(signature.network_decision_reason(), None);
    assert_eq!(signature.configuration_recommendation(), None);
    assert_eq!(signature.network_endpoint(), None);
}

#[test]
fn reads_all_access_resource_and_network_classifications() {
    let mut value: serde_json::Value = serde_json::from_str(V5).unwrap();
    for (access, resource, decision, recommendation) in [
        (
            "read",
            "file",
            "appIsolationMissingCapability",
            "addCapability",
        ),
        ("write", "ui", "directDefaultDeny", "addEgressAllow"),
        (
            "execute",
            "network",
            "authoredExplicitDeny",
            "reviewEgressDeny",
        ),
        (
            "unknown",
            "capability",
            "allowExclusion",
            "reviewAllowExclusion",
        ),
        ("unknown", "other", "proxyContainment", "useConfiguredProxy"),
    ] {
        let signature = &mut value["signatures"][0]["signature"];
        signature["accessType"] = access.into();
        signature["resourceType"] = resource.into();
        signature["networkDecisionReason"] = decision.into();
        signature["configurationRecommendation"] = recommendation.into();
        let document = parse_verbose_logging_document(&value.to_string()).unwrap();
        let signature = document.signatures()[0].signature();
        assert_eq!(signature.access_type().unwrap().as_str(), access);
        assert_eq!(signature.resource_type().unwrap().as_str(), resource);
        assert_eq!(
            signature.network_decision_reason().unwrap().as_str(),
            decision
        );
        assert_eq!(
            signature.configuration_recommendation().unwrap().as_str(),
            recommendation
        );
    }
}

#[test]
fn malformed_artifacts_return_bounded_input_free_errors() {
    let marker = "UNTRUSTED_DIAGNOSTIC";
    let control = serde_json::to_string(&format!("{marker}\n\u{1b}[31m")).unwrap();
    let oversized_name = format!("{marker}{}", "x".repeat(1024 * 1024));
    for json in [
        r#"{"version":7}"#.to_owned(),
        V6.replacen("\"actionable\"", &control, 1),
        V6.replacen("\"version\"", &format!("\"{oversized_name}\""), 1),
    ] {
        let error = parse_verbose_logging_document(&json).unwrap_err();
        assert_eq!(error.code, ErrorCode::MalformedRequest);
        assert!(error.message.len() <= 512);
        assert!(error
            .message
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte)));
        assert!(!error.message.contains(marker));
        assert!(!error.message.contains("line 0"));
        assert!(error.details.is_none());
        assert!(error.operation.is_none());
        assert!(error.native_code.is_none());
        assert!(error.remediation.is_none());
        assert!(std::error::Error::source(&error).is_none());
    }
    let syntax = parse_verbose_logging_document("{").unwrap_err();
    assert!(syntax.message.contains("at line 1"), "{syntax:?}");
}
