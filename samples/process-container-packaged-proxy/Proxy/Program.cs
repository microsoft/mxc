// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Buffers;
using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http.Features;

const string ModelHost = "model.mxc.invalid";
int proxyPort;
int modelPort;
try
{
    (proxyPort, modelPort) = ReadPorts(args);
}
catch (ArgumentException error)
{
    Console.Error.WriteLine(error.Message);
    return 2;
}

var builder = WebApplication.CreateSlimBuilder();
builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, proxyPort));
var app = builder.Build();

using var client = new HttpClient(new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    UseProxy = false,
})
{
    Timeout = Timeout.InfiniteTimeSpan,
};

app.Run(async context =>
{
    string rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? "";
    if (context.Request.Method == "CONNECT" ||
        context.Request.Headers.ContainsKey("Upgrade") ||
        !Uri.TryCreate(rawTarget, UriKind.Absolute, out Uri? target) ||
        target.Scheme != Uri.UriSchemeHttp ||
        !target.Host.Equals(ModelHost, StringComparison.OrdinalIgnoreCase) ||
        target.Port != modelPort ||
        target.UserInfo.Length != 0 ||
        !context.Request.Host.Host.Equals(ModelHost, StringComparison.OrdinalIgnoreCase) ||
        context.Request.Host.Port != modelPort)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsync("Only the configured model endpoint is permitted.");
        return;
    }

    var upstreamUri = new UriBuilder(Uri.UriSchemeHttp, IPAddress.Loopback.ToString(), modelPort)
    {
        Path = target.AbsolutePath,
        Query = target.Query,
    }.Uri;
    using var request = new HttpRequestMessage(new HttpMethod(context.Request.Method), upstreamUri);
    if (context.Request.ContentLength.HasValue || context.Request.Headers.ContainsKey("Transfer-Encoding"))
    {
        request.Content = new StreamContent(context.Request.Body);
    }

    var excludedRequestHeaders = ExcludedHeaders(context.Request.Headers.Connection);
    foreach (var header in context.Request.Headers)
    {
        if (excludedRequestHeaders.Contains(header.Key) || header.Key.Equals("Host", StringComparison.OrdinalIgnoreCase))
        {
            continue;
        }

        if (!request.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray()))
        {
            request.Content?.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
        }
    }

    try
    {
        using HttpResponseMessage response = await client.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, context.RequestAborted);
        context.Response.StatusCode = (int)response.StatusCode;
        var excludedResponseHeaders = ExcludedHeaders(response.Headers.Connection);
        CopyHeaders(response.Headers, context.Response.Headers, excludedResponseHeaders);
        CopyHeaders(response.Content.Headers, context.Response.Headers, excludedResponseHeaders);
        context.Features.Get<IHttpResponseBodyFeature>()?.DisableBuffering();
        await using Stream source = await response.Content.ReadAsStreamAsync(context.RequestAborted);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            int count;
            while ((count = await source.ReadAsync(buffer, context.RequestAborted)) != 0)
            {
                await context.Response.Body.WriteAsync(buffer.AsMemory(0, count), context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
    catch (HttpRequestException error)
    {
        app.Logger.LogError(error, "The model endpoint could not be reached.");
        if (!context.Response.HasStarted)
        {
            context.Response.StatusCode = StatusCodes.Status502BadGateway;
            await context.Response.WriteAsync("The model endpoint could not be reached.");
        }
        else
        {
            context.Abort();
        }
    }
});

await app.RunAsync();
return 0;

static (int ProxyPort, int ModelPort) ReadPorts(string[] args)
{
    int proxyPort = 18080;
    int modelPort = 18081;
    var seen = new HashSet<string>(StringComparer.Ordinal);
    for (int index = 0; index < args.Length; index++)
    {
        string name = args[index];
        if ((name != "--proxy-port" && name != "--model-port") || !seen.Add(name))
        {
            throw new ArgumentException($"Unknown or repeated option: {name}");
        }
        if (++index >= args.Length || !int.TryParse(args[index], out int port) || port is < 1 or > 65535)
        {
            throw new ArgumentException($"{name} must be followed by a port from 1 to 65535.");
        }
        if (name == "--proxy-port")
        {
            proxyPort = port;
        }
        else
        {
            modelPort = port;
        }
    }
    if (proxyPort == modelPort)
    {
        throw new ArgumentException("Proxy and model ports must differ.");
    }
    return (proxyPort, modelPort);
}

static HashSet<string> ExcludedHeaders(IEnumerable<string?> connectionValues)
{
    var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
        "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
    };
    foreach (string? value in connectionValues)
    {
        foreach (string name in (value ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            excluded.Add(name);
        }
    }
    return excluded;
}

static void CopyHeaders(HttpHeaders source, IHeaderDictionary destination, HashSet<string> excluded)
{
    foreach (var header in source)
    {
        if (!excluded.Contains(header.Key))
        {
            destination[header.Key] = header.Value.ToArray();
        }
    }
}
