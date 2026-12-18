# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

#Requires -Version 7.0
param([ValidateRange(1, 65535)][int]$Port = 18081)

$ErrorActionPreference = 'Stop'
$listener = [System.Net.HttpListener]::new()
$listener.Prefixes.Add("http://127.0.0.1:$Port/")
$listener.Start()
try {
    while ($listener.IsListening) {
        $context = $listener.GetContext()
        if ($context.Request.HttpMethod -eq 'GET' -and $context.Request.Url.AbsolutePath -eq '/v1/models') {
            $body = [Text.Encoding]::UTF8.GetBytes('{"data":[{"id":"mock-model"}]}')
            $context.Response.StatusCode = 200
            $context.Response.ContentType = 'application/json'
        }
        elseif ($context.Request.HttpMethod -eq 'POST' -and $context.Request.Url.AbsolutePath -eq '/v1/chat/completions') {
            $reader = [IO.StreamReader]::new($context.Request.InputStream)
            try { [void]$reader.ReadToEnd() } finally { $reader.Dispose() }
            $body = [Text.Encoding]::UTF8.GetBytes('{"choices":[{"message":{"role":"assistant","content":"mock-model-response"}}]}')
            $context.Response.StatusCode = 200
            $context.Response.ContentType = 'application/json'
        }
        else {
            $body = [Text.Encoding]::UTF8.GetBytes('not found')
            $context.Response.StatusCode = 404
        }
        $context.Response.ContentLength64 = $body.Length
        $context.Response.OutputStream.Write($body, 0, $body.Length)
        $context.Response.Close()
    }
}
finally {
    $listener.Close()
}
