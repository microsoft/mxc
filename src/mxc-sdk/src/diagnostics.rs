// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Typed readers for verbose capture artifacts.

#![deny(missing_docs)]

use crate::learning_mode_core::{self as legacy, capture_diagnostics as capture};
use crate::mxc_engine::{Error, ErrorCode};

macro_rules! vocabulary {
    ($(#[$meta:meta])* $name:ident, $source:path, {$(
        $variant:ident => $value:literal, $description:literal;
    )+}) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $(#[doc = $description] $variant,)+
        }

        impl $name {
            /// Returns the exact value used in verbose artifact JSON.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value,)+ }
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str { self.as_str() }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl From<$source> for $name {
            fn from(value: $source) -> Self {
                use $source as Source;
                match value { $(Source::$variant => Self::$variant,)+ }
            }
        }
    };
}

vocabulary! {
    /// Classification of an observed event, distinct from its network decision.
    VerboseLoggingOutcomeReason, capture::CaptureVerboseLoggingOutcomeReason, {
        Actionable => "actionable", "The event produced an actionable denial candidate.";
        UnsupportedEventSchema => "unsupportedEventSchema", "No supported extractor exists, or validation within a supported extractor failed.";
        SchemaUnavailable => "schemaUnavailable", "The event schema could not be obtained.";
        EventPayloadMalformed => "eventPayloadMalformed", "The payload was malformed or conflicted with its schema.";
        DecoderLimitReached => "decoderLimitReached", "A decoder safety bound stopped processing.";
        UnsupportedPropertyEncoding => "unsupportedPropertyEncoding", "The decoder could not consume a property encoding.";
        MissingObjectType => "missingObjectType", "A required object-type value was absent, empty, or unparseable.";
        MissingObjectName => "missingObjectName", "A required object or resource name was absent, empty, or unparseable.";
        UnsupportedObjectType => "unsupportedObjectType", "The object category is outside the diagnostic model.";
        UnusableResourcePath => "unusableResourcePath", "The resource could not be converted to a usable path.";
        UnresolvedCapability => "unresolvedCapability", "The event lacked a usable capability denial.";
        ComActivation => "comActivation", "A classic COM activation was observed.";
        ComInterfaceCall => "comInterfaceCall", "A classic COM interface call was observed.";
        NotActionable => "notActionable", "The recognized event did not produce an actionable policy denial.";
        IntentionalNetworkPolicyDeny => "intentionalNetworkPolicyDeny", "The denial is attributable to authored network policy.";
        ProxyContainment => "proxyContainment", "The denial keeps traffic on the configured proxy path.";
        UnknownNetworkReason => "unknownNetworkReason", "The network reason could not be recognized or safely attributed.";
        IncompleteNetworkEndpoint => "incompleteNetworkEndpoint", "Endpoint information was insufficient for a structured result.";
    }
}

vocabulary! {
    /// Provider category retained by the capture artifact.
    VerboseLoggingProvider, capture::CaptureVerboseLoggingProvider, {
        KernelGeneral => "kernelGeneral", "Microsoft-Windows-Kernel-General.";
        PrivacyAuditingPermissiveLearningMode => "privacyAuditingPermissiveLearningMode", "Microsoft-Windows-Privacy-Auditing-PermissiveLearningMode.";
        LearningModeNetworkDecision => "learningModeNetworkDecision", "The Learning Mode network-decision provider.";
        Seatbelt => "seatbelt", "macOS Seatbelt reports from the unified log.";
    }
}

vocabulary! {
    /// Classified access attempted by an observed event.
    AccessType, legacy::AccessType, {
        Read => "read", "Read or query access.";
        Write => "write", "Write, create, modify, or delete access.";
        Execute => "execute", "Execute or traverse access.";
        Unknown => "unknown", "The access kind could not be determined.";
    }
}

vocabulary! {
    /// Classified resource observed in a capture signature.
    ResourceType, legacy::ResourceType, {
        File => "file", "A filesystem path.";
        Ui => "ui", "A user-interface resource.";
        Network => "network", "A network endpoint.";
        Capability => "capability", "A named operating-system capability.";
        Other => "other", "Another resource category.";
    }
}

vocabulary! {
    /// Reason-specific classification of a network decision.
    NetworkDecisionReason, capture::NetworkDecisionReason, {
        AppIsolationMissingCapability => "appIsolationMissingCapability", "Application isolation requires a missing capability.";
        DirectDefaultDeny => "directDefaultDeny", "The direct egress default denied the request.";
        AuthoredExplicitDeny => "authoredExplicitDeny", "An authored explicit deny matched.";
        AllowExclusion => "allowExclusion", "An exclusion from an allow rule matched.";
        ProxyContainment => "proxyContainment", "Traffic was constrained to the configured proxy.";
    }
}

vocabulary! {
    /// Existing capture advice; parsing never applies it.
    ConfigurationRecommendation, capture::ConfigurationRecommendation, {
        AddCapability => "addCapability", "Review adding the identified capability.";
        AddEgressAllow => "addEgressAllow", "Review adding the identified egress allow.";
        ReviewEgressDeny => "reviewEgressDeny", "Review the authored egress deny.";
        ReviewAllowExclusion => "reviewAllowExclusion", "Review the exclusion from an allow rule.";
        UseConfiguredProxy => "useConfiguredProxy", "Use the configured proxy path.";
    }
}

/// An owned, normalized verbose capture document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerboseLoggingDocument {
    version: u32,
    signatures: Vec<VerboseLoggingAggregate>,
    summary: VerboseLoggingDocumentSummary,
}

impl VerboseLoggingDocument {
    /// Returns the original artifact version, not the SDK API version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns retained aggregates in their original order.
    pub fn signatures(&self) -> &[VerboseLoggingAggregate] {
        &self.signatures
    }

    /// Returns the original accounting and truncation flags.
    pub fn summary(&self) -> &VerboseLoggingDocumentSummary {
        &self.summary
    }
}

/// An observed signature and its exact occurrence count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerboseLoggingAggregate {
    signature: VerboseLoggingSignature,
    count: u64,
}

impl VerboseLoggingAggregate {
    /// Returns the signature shared by the counted occurrences.
    pub fn signature(&self) -> &VerboseLoggingSignature {
        &self.signature
    }

    /// Returns the occurrence count, not a unique-denial count.
    pub fn count(&self) -> u64 {
        self.count
    }
}

/// One signature retained by a verbose artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerboseLoggingSignature {
    provider: VerboseLoggingProvider,
    provider_guid: String,
    event_id: u16,
    event_name: Option<String>,
    reason: VerboseLoggingOutcomeReason,
    pid: u32,
    access_type: Option<AccessType>,
    resource_type: Option<ResourceType>,
    network_decision_reason: Option<NetworkDecisionReason>,
    configuration_recommendation: Option<ConfigurationRecommendation>,
    network_endpoint: Option<NetworkEndpoint>,
    properties: Vec<(String, String)>,
}

impl VerboseLoggingSignature {
    /// Returns the provider category.
    pub fn provider(&self) -> VerboseLoggingProvider {
        self.provider
    }

    /// Returns the provider identifier; Seatbelt uses a bundle identifier.
    pub fn provider_guid(&self) -> &str {
        &self.provider_guid
    }

    /// Returns the provider-scoped event identifier.
    pub fn event_id(&self) -> u16 {
        self.event_id
    }

    /// Returns the optional schema name.
    pub fn event_name(&self) -> Option<&str> {
        self.event_name.as_deref()
    }

    /// Returns the typed event outcome.
    pub fn reason(&self) -> VerboseLoggingOutcomeReason {
        self.reason
    }

    /// Returns the retained process identifier, including zero.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns the optional access classification.
    pub fn access_type(&self) -> Option<AccessType> {
        self.access_type
    }

    /// Returns the optional resource classification.
    pub fn resource_type(&self) -> Option<ResourceType> {
        self.resource_type
    }

    /// Returns the optional reason-specific network classification.
    pub fn network_decision_reason(&self) -> Option<NetworkDecisionReason> {
        self.network_decision_reason
    }

    /// Returns existing advice without applying or inferring it.
    pub fn configuration_recommendation(&self) -> Option<ConfigurationRecommendation> {
        self.configuration_recommendation
    }

    /// Returns the endpoint when the artifact contains one.
    pub fn network_endpoint(&self) -> Option<&NetworkEndpoint> {
        self.network_endpoint.as_ref()
    }

    /// Returns ordered property pairs without collapsing repeated names.
    pub fn properties(&self) -> &[(String, String)] {
        &self.properties
    }
}

/// An endpoint retained without additional normalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkEndpoint {
    protocol: String,
    remote_address: String,
    remote_port: Option<u16>,
}

impl NetworkEndpoint {
    /// Returns the retained protocol string.
    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    /// Returns the retained remote address.
    pub fn remote_address(&self) -> &str {
        &self.remote_address
    }

    /// Returns the remote port when present.
    pub fn remote_port(&self) -> Option<u16> {
        self.remote_port
    }
}

/// Original capture accounting; parsing does not recompute these values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerboseLoggingDocumentSummary {
    inner: capture::CaptureVerboseLoggingDocumentSummary,
}

impl VerboseLoggingDocumentSummary {
    /// Returns all recorded occurrences, including overflow.
    pub fn total_occurrences(&self) -> u64 {
        self.inner.total_occurrences
    }

    /// Returns occurrences represented by overflow accounting.
    pub fn overflow_occurrences(&self) -> u64 {
        self.inner.overflow_occurrences
    }

    /// Returns actionable occurrences represented by overflow accounting.
    pub fn actionable_overflow_occurrences(&self) -> u64 {
        self.inner.actionable_overflow_occurrences
    }

    /// Returns whether aggregate groups were omitted.
    pub fn aggregate_groups_truncated(&self) -> bool {
        self.inner.aggregate_groups_truncated
    }

    /// Returns whether event processing was incomplete.
    pub fn processed_events_truncated(&self) -> bool {
        self.inner.processed_events_truncated
    }

    /// Returns whether the cap omitted at least one otherwise valid unique denial.
    ///
    /// Filling the output or observing duplicates does not set this flag. False
    /// does not prove completeness; verbose aggregate overflow is separate.
    pub fn actionable_limit_reached(&self) -> bool {
        self.inner.actionable_limit_reached
    }
}

/// Parse complete verbose capture JSON using its version-specific contract.
///
/// Supports artifact versions 3 through 6. Unknown fields, unsupported vocabulary,
/// and malformed input return [`ErrorCode::MalformedRequest`]. This performs no
/// file I/O, backend probing, or redaction of caller-supplied values.
/// Error messages contain only a fixed category and numeric location, never
/// input snippets; they are printable ASCII and at most 512 UTF-8 bytes.
///
/// ```
/// use mxc_sdk::v1::diagnostics::parse_verbose_logging_document;
/// let json = r#"{"version":6,"signatures":[],"summary":{"totalOccurrences":0,
/// "overflowOccurrences":0,"actionableOverflowOccurrences":0,
/// "aggregateGroupsTruncated":false,"processedEventsTruncated":false,
/// "actionableLimitReached":false}}"#;
/// let document = parse_verbose_logging_document(json)?;
/// assert!(document.signatures().is_empty());
/// # Ok::<(), mxc_sdk::v1::Error>(())
/// ```
pub fn parse_verbose_logging_document(json: &str) -> Result<VerboseLoggingDocument, Error> {
    let document = parse_document(json)?;
    Ok(VerboseLoggingDocument {
        version: document.version,
        signatures: document
            .signatures
            .into_iter()
            .map(|aggregate| {
                let signature = aggregate.signature;
                VerboseLoggingAggregate {
                    count: aggregate.count,
                    signature: VerboseLoggingSignature {
                        provider: signature.provider.into(),
                        provider_guid: signature.provider_guid,
                        event_id: signature.event_id,
                        event_name: signature.event_name,
                        reason: signature.reason.into(),
                        pid: signature.pid,
                        access_type: signature.access_type.map(Into::into),
                        resource_type: signature.resource_type.map(Into::into),
                        network_decision_reason: signature.network_decision_reason.map(Into::into),
                        configuration_recommendation: signature
                            .configuration_recommendation
                            .map(Into::into),
                        network_endpoint: signature.network_endpoint.map(|endpoint| {
                            NetworkEndpoint {
                                protocol: endpoint.protocol,
                                remote_address: endpoint.remote_address,
                                remote_port: endpoint.remote_port,
                            }
                        }),
                        properties: signature.properties,
                    },
                }
            })
            .collect(),
        summary: VerboseLoggingDocumentSummary {
            inner: document.summary,
        },
    })
}

fn parse_document(json: &str) -> Result<capture::CaptureVerboseLoggingDocument, Error> {
    capture::parse_supported_verbose_document(json.as_bytes()).map_err(|error| {
        // Serde messages can include property names or values from caller input.
        let category = match error.classify() {
            serde_json::error::Category::Io => "input",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Data => "contract",
            serde_json::error::Category::Eof => "incomplete input",
        };
        let message = format!("invalid verbose logging document ({category})");
        let message = if error.line() == 0 {
            message
        } else {
            format!(
                "{message} at line {}, column {}",
                error.line(),
                error.column()
            )
        };
        Error::new(ErrorCode::MalformedRequest, message)
    })
}

pub(crate) fn parse_transport_json(json: &str) -> Result<String, Error> {
    use serde::Serialize;

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Aggregate<'a> {
        signature: &'a capture::CaptureVerboseLoggingSignature,
        count: String,
    }

    let document = parse_document(json)?;
    // Keep counters as decimal strings before a JavaScript JSON decoder sees them.
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Flags {
        aggregate_groups_truncated: bool,
        processed_events_truncated: bool,
        actionable_limit_reached: bool,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct TransportSummary {
        total_occurrences: String,
        overflow_occurrences: String,
        actionable_overflow_occurrences: String,
        #[serde(flatten)]
        flags: Flags,
    }
    #[derive(Serialize)]
    struct TransportDocument<'a> {
        version: u32,
        signatures: Vec<Aggregate<'a>>,
        summary: TransportSummary,
    }
    let summary = document.summary;
    let output = TransportDocument {
        version: document.version,
        signatures: document
            .signatures
            .iter()
            .map(|group| Aggregate {
                signature: &group.signature,
                count: group.count.to_string(),
            })
            .collect(),
        summary: TransportSummary {
            total_occurrences: summary.total_occurrences.to_string(),
            overflow_occurrences: summary.overflow_occurrences.to_string(),
            actionable_overflow_occurrences: summary.actionable_overflow_occurrences.to_string(),
            flags: Flags {
                aggregate_groups_truncated: summary.aggregate_groups_truncated,
                processed_events_truncated: summary.processed_events_truncated,
                actionable_limit_reached: summary.actionable_limit_reached,
            },
        },
    };
    serde_json::to_string(&output).map_err(|_| {
        Error::new(
            ErrorCode::BackendError,
            "cannot serialize verbose logging diagnostics",
        )
    })
}
