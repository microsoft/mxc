// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Mxc.Sdk.V1;
using Xunit;

namespace Microsoft.Mxc.Sdk.Tests;

public class DiagnosticsTests
{
    private static string Fixture(int version)
    {
        using var stream = typeof(DiagnosticsTests).Assembly.GetManifestResourceStream(
            $"diagnostics.verbose-v{version}.json") ?? throw new InvalidOperationException("missing fixture");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    [Fact]
    public void NativeReaderPreservesVersionsPropertiesAndExactCounts()
    {
        var legacy = MxcDiagnostics.ParseVerboseLoggingDocument(Fixture(3));
        Assert.Equal(3u, legacy.Version);
        var signature = Assert.Single(legacy.Signatures).Signature;
        Assert.Equal(VerboseLoggingOutcomeReason.ComActivation, signature.Reason);
        Assert.Null(signature.AccessType);
        Assert.Null(signature.EventName);
        Assert.Null(signature.NetworkEndpoint);
        Assert.Equal(["Name", "Name"], signature.Properties.Select(pair => pair.Key));
        Assert.Equal("second\0value", signature.Properties[1].Value);

        var scoped = MxcDiagnostics.ParseVerboseLoggingDocument(Fixture(4));
        Assert.Equal(4u, scoped.Version);
        Assert.Equal(VerboseLoggingOutcomeReason.SchemaUnavailable, scoped.Signatures[0].Signature.Reason);
        Assert.Equal("NetworkDecisionV1", scoped.Signatures[0].Signature.EventName);
        Assert.Null(scoped.Signatures[0].Signature.NetworkEndpoint);

        var network = MxcDiagnostics.ParseVerboseLoggingDocument(Fixture(5));
        var group = Assert.Single(network.Signatures);
        Assert.Equal(9_007_199_254_740_993ul, group.Count);
        Assert.Equal(ulong.MaxValue, network.Summary.TotalOccurrences);
        Assert.Equal(9_007_199_254_740_993ul, network.Summary.OverflowOccurrences);
        Assert.Equal(ulong.MaxValue, network.Summary.ActionableOverflowOccurrences);
        Assert.True(network.Summary.ActionableLimitReached);
        Assert.Equal(NetworkDecisionReason.AuthoredExplicitDeny, group.Signature.NetworkDecisionReason);
        Assert.Equal(ConfigurationRecommendation.ReviewEgressDeny, group.Signature.ConfigurationRecommendation);
        Assert.Equal((ushort)443, group.Signature.NetworkEndpoint?.RemotePort);

        var complete = MxcDiagnostics.ParseVerboseLoggingDocument(Fixture(6));
        Assert.Equal(6u, complete.Version);
        Assert.Equal(18, complete.Signatures.Count);
        Assert.Equal(VerboseLoggingProvider.Seatbelt, complete.Signatures[0].Signature.Provider);
        Assert.Equal(AccessType.Read, complete.Signatures[0].Signature.AccessType);
        Assert.Equal(ResourceType.File, complete.Signatures[0].Signature.ResourceType);
        Assert.Equal(Enum.GetValues<VerboseLoggingOutcomeReason>().Order(),
            complete.Signatures.Select(x => x.Signature.Reason).Order());
    }

    [Fact]
    public void NativeReaderRejectsInvalidVersionedContent()
    {
        foreach (var json in new[]
        {
            "", "null", "{}", Fixture(6) + " trailing",
            Fixture(6).Replace("\"version\": 6", "\"version\": 7", StringComparison.Ordinal),
            Fixture(6).Replace("\"version\": 6", "\"version\": 5", StringComparison.Ordinal),
            Fixture(3).Replace("\"comActivation\"", "\"schemaUnavailable\"", StringComparison.Ordinal),
            Fixture(4).Replace("\"schemaUnavailable\"", "\"intentionalNetworkPolicyDeny\"", StringComparison.Ordinal),
            Fixture(6).Replace("\"actionable\"", "\"secret-unsupported-reason\"", StringComparison.Ordinal),
        })
        {
            var error = Assert.Throws<MxcException>(() => MxcDiagnostics.ParseVerboseLoggingDocument(json));
            Assert.Equal(ErrorCode.MalformedRequest, error.Code);
            Assert.DoesNotContain("secret-unsupported-reason", error.Message);
        }
        var value = JsonNode.Parse(Fixture(5))!;
        value["signatures"]![0]!["signature"]!["extra"] = true;
        Assert.Equal(ErrorCode.MalformedRequest,
            Assert.Throws<MxcException>(() => MxcDiagnostics.ParseVerboseLoggingDocument(value.ToJsonString())).Code);
    }

    [Fact]
    public void MarshalingValidationRejectsInvalidStringsBeforeNativeLoading()
    {
        Assert.Throws<ArgumentNullException>(() => MxcDiagnostics.ParseVerboseLoggingDocument(null!));
        foreach (var json in new[] { "{}\0trailing", "\uD800", "\uDC00" })
            Assert.Equal(ErrorCode.MalformedRequest,
                Assert.Throws<MxcException>(() => MxcDiagnostics.ParseVerboseLoggingDocument(json)).Code);
    }

    [Fact]
    public void TransportMappingRejectsMissingFieldsAndNumericEnumValues()
    {
        Assert.Equal(ErrorCode.BackendError,
            Assert.Throws<MxcException>(() => DiagnosticsJson.Parse("{}")).Code);
        var value = JsonNode.Parse(Fixture(5))!;
        value["signatures"]![0]!["signature"]!["reason"] = 0;
        Assert.Equal(ErrorCode.BackendError,
            Assert.Throws<MxcException>(() => DiagnosticsJson.Parse(value.ToJsonString())).Code);
    }
}
