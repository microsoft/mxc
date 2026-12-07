// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Runtime.InteropServices;
using Microsoft.Mxc.Sdk.Native;

namespace Microsoft.Mxc.Sdk.V1;

/// <summary>Readers for existing verbose capture artifacts.</summary>
public static class MxcDiagnostics
{
    private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);

    static MxcDiagnostics() => NativeLibraryResolver.Initialize();

    /// <summary>Parse verbose artifact versions 3-6 through the matching native library.</summary>
    /// <remarks>
    /// Performs no file I/O, backend probing, or redaction of caller-supplied values.
    /// Malformed-input messages contain no input snippets, are printable ASCII,
    /// and are at most 512 UTF-8 bytes.
    /// </remarks>
    public static unsafe VerboseLoggingDocument ParseVerboseLoggingDocument(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        byte[] input;
        try
        {
            if (json.Contains('\0'))
                throw new EncoderFallbackException();
            input = new byte[checked(StrictUtf8.GetByteCount(json) + 1)];
            StrictUtf8.GetBytes(json, input);
        }
        catch (EncoderFallbackException)
        {
            throw new MxcException(ErrorCode.MalformedRequest,
                "verbose logging JSON contains NUL or invalid Unicode");
        }

        fixed (byte* pointer = input)
        {
            byte* output = null;
            MxcErrorDetail error = default;
            int status;
            try
            {
                status = NativeMethods.mxc_parse_verbose_logging_document_json(pointer, &output, &error);
            }
            catch (Exception failure) when (failure is
                DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                throw new MxcException(ErrorCode.BackendError,
                    "Install or rebuild the matching MXC native library to use the diagnostics reader.",
                    failure);
            }
            try
            {
                if (status != (int)ErrorCode.Success)
                    throw NativeError.ToException(status, error, "parsing verbose logging JSON failed");
                if (output is null)
                    throw new MxcException(ErrorCode.BackendError, "native diagnostics reader returned no JSON");
                return DiagnosticsJson.Parse(MemoryMarshal.CreateReadOnlySpanFromNullTerminated(output));
            }
            finally
            {
                try
                {
                    NativeMethods.mxc_string_free(output);
                }
                finally
                {
                    NativeMethods.mxc_error_detail_free(&error);
                }
            }
        }
    }
}

/// <summary>Classification of an observed event, distinct from its network decision.</summary>
public enum VerboseLoggingOutcomeReason
{
    Actionable,
    /// <summary>No supported extractor exists, or validation within a supported extractor failed.</summary>
    UnsupportedEventSchema,
    SchemaUnavailable,
    EventPayloadMalformed,
    DecoderLimitReached,
    UnsupportedPropertyEncoding,
    /// <summary>A required object-type value was absent, empty, or unparseable.</summary>
    MissingObjectType,
    /// <summary>A required object/resource-name value was absent, empty, or unparseable.</summary>
    MissingObjectName,
    UnsupportedObjectType,
    UnusableResourcePath,
    UnresolvedCapability,
    ComActivation,
    ComInterfaceCall,
    NotActionable,
    IntentionalNetworkPolicyDeny,
    ProxyContainment,
    UnknownNetworkReason,
    IncompleteNetworkEndpoint,
}

/// <summary>Provider category retained by the artifact.</summary>
public enum VerboseLoggingProvider
{
    KernelGeneral,
    PrivacyAuditingPermissiveLearningMode,
    LearningModeNetworkDecision,
    Seatbelt,
}

/// <summary>Classified access attempted by an observed event.</summary>
public enum AccessType { Read, Write, Execute, Unknown }

/// <summary>Classified resource observed in a signature.</summary>
public enum VerboseLoggingResourceType { File, Ui, Network, Capability, Other }

/// <summary>Reason-specific classification of a network decision.</summary>
public enum NetworkDecisionReason
{
    AppIsolationMissingCapability,
    DirectDefaultDeny,
    AuthoredExplicitDeny,
    AllowExclusion,
    ProxyContainment,
}

/// <summary>Existing capture advice; parsing never applies it.</summary>
public enum ConfigurationRecommendation
{
    AddCapability,
    AddEgressAllow,
    ReviewEgressDeny,
    ReviewAllowExclusion,
    UseConfiguredProxy,
}

/// <summary>An owned normalized artifact, retaining its original version.</summary>
public sealed class VerboseLoggingDocument
{
    public uint Version { get; }
    public IReadOnlyList<VerboseLoggingAggregate> Signatures { get; }
    public VerboseLoggingDocumentSummary Summary { get; }

    internal VerboseLoggingDocument(VerboseLoggingDocumentJson source)
    {
        if (source.Version is < 3 or > 6 || source.Signatures is null || source.Summary is null)
            throw new JsonException();
        Version = source.Version;
        Signatures = Array.AsReadOnly(source.Signatures.Select(group =>
            new VerboseLoggingAggregate(group ?? throw new JsonException())).ToArray());
        Summary = new(source.Summary);
    }
}

/// <summary>An observed signature and its exact occurrence count.</summary>
public sealed class VerboseLoggingAggregate
{
    public VerboseLoggingSignature Signature { get; }
    public ulong Count { get; }

    internal VerboseLoggingAggregate(VerboseLoggingAggregateJson source)
    {
        Signature = new(source.Signature ?? throw new JsonException());
        Count = source.Count;
    }
}

/// <summary>One signature retained by a verbose artifact.</summary>
public sealed class VerboseLoggingSignature
{
    public VerboseLoggingProvider Provider { get; }
    public string ProviderGuid { get; }
    public ushort EventId { get; }
    public string? EventName { get; }
    public VerboseLoggingOutcomeReason Reason { get; }
    public uint Pid { get; }
    public AccessType? AccessType { get; }
    public VerboseLoggingResourceType? ResourceType { get; }
    public NetworkDecisionReason? NetworkDecisionReason { get; }
    public ConfigurationRecommendation? ConfigurationRecommendation { get; }
    public NetworkEndpoint? NetworkEndpoint { get; }
    public IReadOnlyList<KeyValuePair<string, string>> Properties { get; }

    internal VerboseLoggingSignature(VerboseLoggingSignatureJson source)
    {
        Provider = source.Provider;
        ProviderGuid = source.ProviderGuid ?? throw new JsonException();
        EventId = source.EventId;
        EventName = source.EventName;
        Reason = source.Reason;
        Pid = source.Pid;
        AccessType = source.AccessType;
        ResourceType = source.ResourceType;
        NetworkDecisionReason = source.NetworkDecisionReason;
        ConfigurationRecommendation = source.ConfigurationRecommendation;
        NetworkEndpoint = source.NetworkEndpoint is { } endpoint ? new(endpoint) : null;
        if (source.Properties is null)
            throw new JsonException();
        Properties = Array.AsReadOnly(source.Properties.Select(pair =>
        {
            if (pair is null || pair.Length != 2 || pair[0] is null || pair[1] is null)
                throw new JsonException();
            return new KeyValuePair<string, string>(pair[0], pair[1]);
        }).ToArray());
    }
}

/// <summary>An endpoint retained without additional normalization.</summary>
public sealed class NetworkEndpoint
{
    public string Protocol { get; }
    public string RemoteAddress { get; }
    public ushort? RemotePort { get; }

    internal NetworkEndpoint(NetworkEndpointJson source)
    {
        Protocol = source.Protocol ?? throw new JsonException();
        RemoteAddress = source.RemoteAddress ?? throw new JsonException();
        RemotePort = source.RemotePort;
    }
}

/// <summary>Original accounting; parsing does not recompute counts or flags.</summary>
public sealed class VerboseLoggingDocumentSummary
{
    public ulong TotalOccurrences { get; }
    public ulong OverflowOccurrences { get; }
    public ulong ActionableOverflowOccurrences { get; }
    public bool AggregateGroupsTruncated { get; }
    public bool ProcessedEventsTruncated { get; }
    /// <summary>At least one otherwise valid unique denial was omitted because of the cap.</summary>
    /// <remarks>
    /// Filling the output or observing duplicates does not set this flag. False
    /// does not prove completeness; verbose aggregate overflow is separate.
    /// </remarks>
    public bool ActionableLimitReached { get; }

    internal VerboseLoggingDocumentSummary(VerboseLoggingSummaryJson source)
    {
        TotalOccurrences = source.TotalOccurrences;
        OverflowOccurrences = source.OverflowOccurrences;
        ActionableOverflowOccurrences = source.ActionableOverflowOccurrences;
        AggregateGroupsTruncated = source.AggregateGroupsTruncated;
        ProcessedEventsTruncated = source.ProcessedEventsTruncated;
        ActionableLimitReached = source.ActionableLimitReached;
    }
}

internal static class DiagnosticsJson
{
    internal static readonly JsonSerializerOptions Options = CreateOptions();

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(MxcJson.Options)
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        };
        options.Converters.Add(new JsonStringEnumConverter<VerboseLoggingOutcomeReason>(JsonNamingPolicy.CamelCase, false));
        options.Converters.Add(new JsonStringEnumConverter<VerboseLoggingProvider>(JsonNamingPolicy.CamelCase, false));
        options.Converters.Add(new JsonStringEnumConverter<AccessType>(JsonNamingPolicy.CamelCase, false));
        options.Converters.Add(new JsonStringEnumConverter<VerboseLoggingResourceType>(JsonNamingPolicy.CamelCase, false));
        options.Converters.Add(new JsonStringEnumConverter<NetworkDecisionReason>(JsonNamingPolicy.CamelCase, false));
        options.Converters.Add(new JsonStringEnumConverter<ConfigurationRecommendation>(JsonNamingPolicy.CamelCase, false));
        return options;
    }

    internal static VerboseLoggingDocument Parse(ReadOnlySpan<byte> json)
    {
        try
        {
            return new(MxcJson.Deserialize<VerboseLoggingDocumentJson>(json, Options) ?? throw new JsonException());
        }
        catch (JsonException)
        {
            throw new MxcException(ErrorCode.BackendError, "native diagnostics reader returned invalid JSON");
        }
    }
}

internal sealed class VerboseLoggingDocumentJson
{
    public required uint Version { get; init; }
    public required VerboseLoggingAggregateJson[] Signatures { get; init; }
    public required VerboseLoggingSummaryJson Summary { get; init; }
}

internal sealed class VerboseLoggingAggregateJson
{
    public required VerboseLoggingSignatureJson Signature { get; init; }
    [JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)]
    public required ulong Count { get; init; }
}

internal sealed class VerboseLoggingSignatureJson
{
    public required VerboseLoggingProvider Provider { get; init; }
    public required string ProviderGuid { get; init; }
    public required ushort EventId { get; init; }
    public string? EventName { get; init; }
    public required VerboseLoggingOutcomeReason Reason { get; init; }
    public required uint Pid { get; init; }
    public AccessType? AccessType { get; init; }
    public VerboseLoggingResourceType? ResourceType { get; init; }
    public NetworkDecisionReason? NetworkDecisionReason { get; init; }
    public ConfigurationRecommendation? ConfigurationRecommendation { get; init; }
    public NetworkEndpointJson? NetworkEndpoint { get; init; }
    public required string[][] Properties { get; init; }
}

internal sealed class NetworkEndpointJson
{
    public required string Protocol { get; init; }
    public required string RemoteAddress { get; init; }
    public ushort? RemotePort { get; init; }
}

internal sealed class VerboseLoggingSummaryJson
{
    [JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)]
    public required ulong TotalOccurrences { get; init; }
    [JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)]
    public required ulong OverflowOccurrences { get; init; }
    [JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)]
    public required ulong ActionableOverflowOccurrences { get; init; }
    public required bool AggregateGroupsTruncated { get; init; }
    public required bool ProcessedEventsTruncated { get; init; }
    public required bool ActionableLimitReached { get; init; }
}
