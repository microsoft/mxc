// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text;
using System.Security.AccessControl;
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
        Assert.Equal(VerboseLoggingResourceType.File, complete.Signatures[0].Signature.ResourceType);
        Assert.Equal(Enum.GetValues<VerboseLoggingOutcomeReason>().Order(),
            complete.Signatures.Select(x => x.Signature.Reason).Order());
    }

    [Fact]
    public void NativeReaderPreservesFrameworkResourceTypeBindings()
    {
        if (OperatingSystem.IsWindows())
        {
            ResourceType resource = ResourceType.FileObject;
            Assert.Equal(System.Security.AccessControl.ResourceType.FileObject, resource);
        }
        var document = MxcDiagnostics.ParseVerboseLoggingDocument(Fixture(6));
        Assert.Equal(VerboseLoggingResourceType.File, document.Signatures[0].Signature.ResourceType);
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
            Assert.DoesNotContain("line 0", error.Message);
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
    public void NativeReaderPreservesUnicodeAndRejectsInvalidUtf8Transport()
    {
        const string text = "caf\u00e9 e\u0301 \u6f22\u5b57 \uD83D\uDE80";
        var json = Fixture(3).Replace("first", text, StringComparison.Ordinal);
        var document = MxcDiagnostics.ParseVerboseLoggingDocument(json);
        Assert.Equal(text, document.Signatures[0].Signature.Properties[0].Value);

        var invalid = Encoding.UTF8.GetBytes(json);
        invalid[Array.IndexOf(invalid, (byte)0xC3)] = 0xFF;
        var error = Assert.Throws<MxcException>(() => DiagnosticsJson.Parse(invalid));
        Assert.Equal(ErrorCode.BackendError, error.Code);
        Assert.Null(error.InnerException);
        Assert.Null(error.Details);
    }

    [Fact]
    public void NativeReaderPreservesCounterBoundariesAndNormalizesOptionalNulls()
    {
        foreach (var count in new[] { 9_007_199_254_740_993ul, ulong.MaxValue })
        {
            var text = count.ToString(System.Globalization.CultureInfo.InvariantCulture);
            var json = Fixture(5).Replace("9007199254740993", text, StringComparison.Ordinal)
                .Replace("18446744073709551615", text, StringComparison.Ordinal);
            var document = MxcDiagnostics.ParseVerboseLoggingDocument(json);
            Assert.Equal(count, document.Signatures[0].Count);
            Assert.Equal(count, document.Summary.TotalOccurrences);
            Assert.Equal(count, document.Summary.OverflowOccurrences);
            Assert.Equal(count, document.Summary.ActionableOverflowOccurrences);
        }

        var value = JsonNode.Parse(Fixture(5))!;
        foreach (var field in new[] { "eventName", "accessType", "resourceType",
            "networkDecisionReason", "configurationRecommendation", "networkEndpoint" })
            value["signatures"]![0]!["signature"]![field] = null;
        var signature = MxcDiagnostics.ParseVerboseLoggingDocument(value.ToJsonString()).Signatures[0].Signature;
        Assert.Null(signature.EventName);
        Assert.Null(signature.AccessType);
        Assert.Null(signature.ResourceType);
        Assert.Null(signature.NetworkDecisionReason);
        Assert.Null(signature.ConfigurationRecommendation);
        Assert.Null(signature.NetworkEndpoint);

        value["signatures"] = new JsonArray();
        var empty = MxcDiagnostics.ParseVerboseLoggingDocument(value.ToJsonString());
        Assert.Empty(empty.Signatures);
        Assert.Equal(ulong.MaxValue, empty.Summary.TotalOccurrences);
        Assert.True(empty.Summary.ActionableLimitReached);
    }

    [Fact]
    public void NativeReaderMapsAllAccessResourceAndNetworkClassifications()
    {
        var value = JsonNode.Parse(Fixture(5))!;
        var signatures = new List<VerboseLoggingSignature>();
        foreach (var (access, resource, decision, recommendation) in new[]
        {
            ("read", "file", "appIsolationMissingCapability", "addCapability"),
            ("write", "ui", "directDefaultDeny", "addEgressAllow"),
            ("execute", "network", "authoredExplicitDeny", "reviewEgressDeny"),
            ("unknown", "capability", "allowExclusion", "reviewAllowExclusion"),
            ("unknown", "other", "proxyContainment", "useConfiguredProxy"),
        })
        {
            var signature = value["signatures"]![0]!["signature"]!;
            signature["accessType"] = access;
            signature["resourceType"] = resource;
            signature["networkDecisionReason"] = decision;
            signature["configurationRecommendation"] = recommendation;
            signatures.Add(MxcDiagnostics.ParseVerboseLoggingDocument(value.ToJsonString()).Signatures[0].Signature);
        }
        Assert.Equal(Enum.GetValues<AccessType>().Order(),
            signatures.Select(x => x.AccessType!.Value).Distinct().Order());
        Assert.Equal(Enum.GetValues<VerboseLoggingResourceType>().Order(),
            signatures.Select(x => x.ResourceType!.Value).Order());
        Assert.Equal(Enum.GetValues<NetworkDecisionReason>().Order(),
            signatures.Select(x => x.NetworkDecisionReason!.Value).Order());
        Assert.Equal(Enum.GetValues<ConfigurationRecommendation>().Order(),
            signatures.Select(x => x.ConfigurationRecommendation!.Value).Order());
    }

    [Fact]
    public void TransportMappingRejectsMissingFieldsAndNumericEnumValues()
    {
        Assert.Equal(ErrorCode.BackendError,
            Assert.Throws<MxcException>(() => DiagnosticsJson.Parse("{}"u8)).Code);
        var value = JsonNode.Parse(Fixture(5))!;
        value["signatures"]![0]!["signature"]!["reason"] = 0;
        Assert.Equal(ErrorCode.BackendError,
            Assert.Throws<MxcException>(() => DiagnosticsJson.Parse(Encoding.UTF8.GetBytes(value.ToJsonString()))).Code);
    }

    [Fact]
    public void NativeReaderErrorsAreBoundedAndDoNotExposeInput()
    {
        const string marker = "UNTRUSTED_DIAGNOSTIC";
        var control = $"\"{JsonEncodedText.Encode(marker + "\n\u001b[31m")}\"";
        var oversizedName = marker + new string('x', 1024 * 1024);
        foreach (var json in new[]
        {
            Fixture(6).Replace("\"actionable\"", control, StringComparison.Ordinal),
            Fixture(6).Replace("\"version\"", $"\"{oversizedName}\"", StringComparison.Ordinal),
        })
        {
            var error = Assert.Throws<MxcException>(() => MxcDiagnostics.ParseVerboseLoggingDocument(json));
            Assert.Equal(ErrorCode.MalformedRequest, error.Code);
            Assert.InRange(Encoding.UTF8.GetByteCount(error.Message), 1, 512);
            Assert.All(error.Message, character => Assert.InRange(character, ' ', '~'));
            Assert.DoesNotContain(marker, error.Message);
            Assert.Null(error.InnerException);
            Assert.Null(error.Details);
            Assert.Null(error.Operation);
            Assert.Null(error.NativeCode);
            Assert.Null(error.Remediation);
        }
    }
}
