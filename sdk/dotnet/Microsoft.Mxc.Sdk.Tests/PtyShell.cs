// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Mxc.Sdk.V1;
using Xunit;

namespace Microsoft.Mxc.Sdk.Tests;

/// <summary>
/// An interactive <c>cmd.exe</c> behind an isolation-session PTY, driven one
/// command line at a time.
/// </summary>
/// <remarks>
/// Every marker is typed as <c>%MXC_MARK%_...</c>, so the shell's output
/// contains it and the console's echo of the typed line does not.
/// </remarks>
internal sealed class PtyShell
{
    /// <summary>
    /// How long to wait for something that should already have happened, so a
    /// regression fails the test instead of hanging it.
    /// </summary>
    internal static readonly TimeSpan Bound = TimeSpan.FromSeconds(120);

    /// <summary>
    /// <c>/d</c> skips the host's AutoRun commands, and a fixed prompt keeps the
    /// working directory, which could name the agent account, out of the output.
    /// </summary>
    internal const string Command = "cmd.exe /d /k prompt $G";

    /// <summary>Prints the console's size as <c>MXC_&lt;rows&gt;x&lt;columns&gt;</c>.</summary>
    internal const string ConsoleSize =
        "powershell -NoProfile -Command \"Write-Host ('{0}_{1}x{2}' -f "
        + "$env:MXC_MARK, [Console]::WindowHeight, [Console]::WindowWidth)\"";

    // A sequence cut off by the end of the output received so far is removed
    // too, so its remainder cannot read as text.
    private static readonly Regex EscapeSequence =
        new(@"\x1b(?:\[[0-?]*[ -/]*(?:[@-~]|\z)|\][^\x07\x1b]*(?:\x07|\x1b\\|\x1b?\z)|.|\z)");
    private static readonly Regex Graphics = new(@"\x1b\[([0-?]*)m");

    private readonly StringBuilder _output = new();
    private readonly Stream _input;
    // Why the output stopped, once it has.
    private string? _end;
    private int _runs;

    internal PtyShell(MxcPtyProcess terminal)
    {
        Terminal = terminal;
        var output = terminal.Output;
        _input = terminal.Input;
        new Thread(() => Collect(output)) { IsBackground = true }.Start();
        Type("set MXC_MARK=MXC\r");
    }

    internal MxcPtyProcess Terminal { get; }

    /// <summary>The output received so far, escape sequences included.</summary>
    internal string Received
    {
        get
        {
            lock (_output)
            {
                return _output.ToString();
            }
        }
    }

    internal void Type(string text)
    {
        _input.Write(Encoding.UTF8.GetBytes(text));
        _input.Flush();
    }

    /// <summary>
    /// Runs <paramref name="command"/> and returns what it printed, without
    /// escape sequences.
    /// </summary>
    internal string Run(string command)
    {
        var run = ++_runs;
        Type($"echo %MXC_MARK%_{run}_BEGIN& {command} & echo %MXC_MARK%_{run}_END\r");
        var (begin, end) = ($"MXC_{run}_BEGIN", $"MXC_{run}_END");
        return WaitFor(end, output =>
        {
            var text = StripEscapes(output);
            var start = text.IndexOf(begin, StringComparison.Ordinal);
            if (start < 0)
            {
                return null;
            }
            start += begin.Length;
            var stop = text.IndexOf(end, start, StringComparison.Ordinal);
            return stop < 0 ? null : text[start..stop];
        });
    }

    /// <summary>
    /// Waits until <paramref name="find"/> matches the output received so far,
    /// and returns its result.
    /// </summary>
    internal string WaitFor(string what, Func<string, string?> find)
    {
        var waited = Stopwatch.StartNew();
        lock (_output)
        {
            while (true)
            {
                var text = _output.ToString();
                if (find(text) is { } found)
                {
                    return found;
                }
                var shown = text.Replace("\u001b", "\\e");
                if (_end is not null)
                {
                    Assert.Fail($"{what} did not arrive before {_end}; PTY output: {shown}");
                }
                var left = Bound - waited.Elapsed;
                if (left <= TimeSpan.Zero)
                {
                    Assert.Fail($"{what} did not arrive within {Bound}; PTY output: {shown}");
                }
                Monitor.Wait(_output, left);
            }
        }
    }

    /// <summary>Typed input reaches the shell: a variable it sets shows in later output.</summary>
    internal void AssertTypedInputArrives()
    {
        Type("set MXC_TYPED=reached\r");
        Assert.Contains("MXC_reached", Run("echo %MXC_MARK%_%MXC_TYPED%"));
    }

    /// <summary>
    /// Ends the shell with <paramref name="code"/>, keeping its input open
    /// until it exits: closing PTY input can end the console.
    /// </summary>
    internal Task<WaitResult> ExitAsync(int code)
    {
        Type($"exit /b {code}\r");
        var cancellation = TestContext.Current.CancellationToken;
        return Terminal.WaitAsync(cancellation).WaitAsync(Bound, cancellation);
    }

    internal static string StripEscapes(string output) => EscapeSequence.Replace(output, "");

    internal static bool ContainsWord(string text, string word) =>
        text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Contains(word);

    /// <summary>
    /// The foreground colour in force where <paramref name="text"/> first
    /// appears in <paramref name="output"/>, as an indexed colour.
    /// <see langword="null"/> is the default colour, or <paramref name="text"/>
    /// is missing.
    /// </summary>
    internal static int? ForegroundAt(string output, string text)
    {
        var at = output.IndexOf(text, StringComparison.Ordinal);
        if (at < 0)
        {
            return null;
        }
        int? foreground = null;
        foreach (Match graphics in Graphics.Matches(output[..at]))
        {
            // An empty parameter is 0, which resets every attribute.
            var codes = new Queue<int>(graphics.Groups[1].Value
                .Split(';')
                .Select(code => int.TryParse(code, out var value) ? value : 0));
            while (codes.TryDequeue(out var code))
            {
                switch (code)
                {
                    case 0 or 39:
                        foreground = null;
                        break;
                    case >= 30 and <= 37:
                        foreground = code - 30;
                        break;
                    case >= 90 and <= 97:
                        foreground = code - 90 + 8;
                        break;
                    case 38 or 48:
                        // An extended colour is 5;<index>, or
                        // 2;<red>;<green>;<blue>, which has no index.
                        codes.TryDequeue(out var kind);
                        int? colour = kind switch
                        {
                            5 when codes.TryDequeue(out var index) => index,
                            2 when codes.TryDequeue(out _)
                                && codes.TryDequeue(out _)
                                && codes.TryDequeue(out _) => -1,
                            _ => null,
                        };
                        if (code == 38)
                        {
                            foreground = colour;
                        }
                        break;
                }
            }
        }
        return foreground;
    }

    private void Collect(Stream output)
    {
        // StreamReader.Read may wait for its full count while the shell waits
        // for input, so decode each read as it returns.
        var decoder = Encoding.UTF8.GetDecoder();
        var bytes = new byte[4096];
        var chars = new char[Encoding.UTF8.GetMaxCharCount(bytes.Length)];
        var end = "the PTY output ended";
        try
        {
            int read;
            while ((read = output.Read(bytes, 0, bytes.Length)) > 0)
            {
                var decoded = decoder.GetChars(bytes, 0, read, chars, 0);
                lock (_output)
                {
                    _output.Append(chars, 0, decoded);
                    Monitor.PulseAll(_output);
                }
            }
        }
        catch (MxcException e)
        {
            end = $"reading the PTY output failed: {e}";
        }
        catch (ObjectDisposedException)
        {
            // The output was released, so nothing more arrives.
        }
        finally
        {
            lock (_output)
            {
                _end = end;
                Monitor.PulseAll(_output);
            }
        }
    }
}
