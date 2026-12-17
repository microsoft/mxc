// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// SDK end-to-end tests for the IsolationSession state-aware lifecycle.
//
// These tests invoke the real in-process mxc_ffi API and exercise the full lifecycle:
// provision -> start -> exec -> stop -> deprovision. The whole suite skips
// at module evaluation time when this host lacks IsolationSession runtime
// support (or when mxc_ffi was built without `--features isolation_session`),
// so the suite runs cleanly on any Windows host but only meaningfully on
// a host with IsolationSession runtime support.
//
// Build prerequisites:
//   - mxc_ffi.dll built with `--features isolation_session`

import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'os';
import {
  MxcError,
} from '@microsoft/mxc-sdk/v1';
import * as dev from '@microsoft/mxc-sdk/v1/dev';
import {
  spawnInContainer,
  spawnInContainerWithPty,
  spawnWithPty,
  runInContainer,
  provisionContainer,
  deprovisionContainer,
  startContainer,
  stopContainer,
  type MxcPtyProcess,
  type WaitResult,
} from '@microsoft/mxc-sdk/v1';
import {
  isolationSessionNetwork,
  probeIsolationSessionFeature,
  probeStateAwareRuntime,
  safeDeprovision,
  sandboxSkipReason,
} from './test-helpers.js';

/**
 * Builds a structurally valid `iso:` sandbox id for tests that need to get PAST
 * id decoding to reach the behaviour under test. The id format is
 * `iso:<base64url-nopad(JSON)>`; a bare string after the prefix does not
 * decodes.
 */
const wellFormedSandboxId = (agentUserName: string): string =>
  `iso:${Buffer.from(JSON.stringify({ version: 1, agentUserName }), 'utf8').toString('base64url')}`;

function readStreamText(stream: NodeJS.ReadableStream | null): Promise<string> {
  if (stream === null) {
    return Promise.resolve('');
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    stream.on('data', (chunk: Buffer | string) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    stream.once('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    stream.once('error', reject);
  });
}

/**
 * How long a PTY test waits for something that should already have happened,
 * so a regression fails the test instead of hanging it.
 */
const PTY_BOUND_MS = 120_000;

/**
 * `/d` skips the host's AutoRun commands, and a fixed prompt keeps the working
 * directory, which could name the agent account, out of the output.
 */
const PTY_SHELL = 'cmd.exe /d /k prompt $G';

/** Prints the console's size as `MXC_<rows>x<columns>`. */
const CONSOLE_SIZE = 'powershell -NoProfile -Command "Write-Host (\'{0}_{1}x{2}\' -f '
  + '$env:MXC_MARK, [Console]::WindowHeight, [Console]::WindowWidth)"';

// A sequence cut off by the end of the output received so far is removed too,
// so its remainder cannot read as text.
const ESCAPE_SEQUENCE = /\x1b(?:\[[0-?]*[ -\/]*(?:[@-~]|$)|\][^\x07\x1b]*(?:\x07|\x1b\\|\x1b?$)|.|$)/g;

const stripEscapes = (output: string): string => output.replace(ESCAPE_SEQUENCE, '');

const containsWord = (text: string, word: string): boolean => text.split(/\s+/).includes(word);

/**
 * The foreground colour in force where `text` first appears in `output`, as an
 * indexed colour. `undefined` is the default colour, or `text` is missing.
 */
function foregroundAt(output: string, text: string): number | undefined {
  const at = output.indexOf(text);
  if (at < 0) return undefined;
  let foreground: number | undefined;
  for (const [, parameters] of output.slice(0, at).matchAll(/\x1b\[([0-?]*)m/g)) {
    // An empty parameter is 0, which resets every attribute.
    const codes = parameters.split(';').map((code) => Number.parseInt(code, 10) || 0);
    for (let code = codes.shift(); code !== undefined; code = codes.shift()) {
      if (code === 0 || code === 39) {
        foreground = undefined;
      } else if (code >= 30 && code <= 37) {
        foreground = code - 30;
      } else if (code >= 90 && code <= 97) {
        foreground = code - 90 + 8;
      } else if (code === 38 || code === 48) {
        // An extended colour is 5;<index>, or 2;<red>;<green>;<blue>, which
        // has no index.
        const kind = codes.shift();
        let colour: number | undefined;
        if (kind === 5) colour = codes.shift();
        else if (kind === 2 && codes.splice(0, 3).length === 3) colour = -1;
        if (code === 38) foreground = colour;
      }
    }
  }
  return foreground;
}

/** `promise`, or a rejection naming `what` if it does not settle within the bound. */
async function bounded<T>(promise: Promise<T>, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} within ${PTY_BOUND_MS} ms`)), PTY_BOUND_MS);
  });
  try {
    return await Promise.race([promise, expired]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * An interactive `cmd.exe` behind an isolation-session PTY, driven one command
 * line at a time.
 *
 * Every marker is typed as `%MXC_MARK%_...`, so the shell's output contains it
 * and the console's echo of the typed line does not.
 */
class PtyShell {
  /** The output received so far, escape sequences included. */
  received = '';
  private exited = false;
  private waitFailure: { error: unknown } | undefined;
  /** Why the output stopped, once it has. */
  private outputEnd: string | undefined;
  /** The output stream has ended, whether or not the reason is known yet. */
  private outputStreamEnded = false;
  private readonly input: NodeJS.WritableStream;
  private readonly exit: Promise<WaitResult>;
  private readonly waiters = new Set<() => void>();
  private runs = 0;

  constructor(terminal: MxcPtyProcess) {
    const output = terminal.output;
    output.setEncoding('utf8');
    output.on('data', (chunk: string) => {
      this.received += chunk;
      this.notify();
    });
    const end = (why: string): void => {
      this.outputEnd ??= why;
      this.notify();
    };
    this.input = terminal.input;
    this.exit = terminal.wait();
    void this.exit.then(() => { this.exited = true; }, (error: unknown) => {
      this.waitFailure = { error };
      end(`waiting for the PTY process failed: ${String(error)}`);
    });
    // The SDK frees a process whose wait fails, which ends its output, before
    // it rejects the wait, so the end of output counts once the wait settles.
    output.once('end', () => {
      this.outputStreamEnded = true;
      void this.exit.then(() => end('the PTY output ended'), () => {});
    });
    output.once('error', (error: Error) => end(`reading the PTY output failed: ${error.message}`));
    this.type('set MXC_MARK=MXC\r');
  }

  /** Whether the shell has exited. Throws the error if waiting for it failed. */
  hasExited(): boolean {
    if (this.waitFailure !== undefined) throw this.waitFailure.error;
    return this.exited;
  }

  type(text: string): void {
    this.input.write(text);
  }

  private notify(): void {
    for (const check of [...this.waiters]) check();
  }

  /** Runs `command` and resolves with what it printed, without escape sequences. */
  run(command: string): Promise<string> {
    const run = ++this.runs;
    this.type(`echo %MXC_MARK%_${run}_BEGIN& ${command} & echo %MXC_MARK%_${run}_END\r`);
    const [begin, end] = [`MXC_${run}_BEGIN`, `MXC_${run}_END`];
    return this.waitFor(end, (output) => {
      const text = stripEscapes(output);
      const start = text.indexOf(begin);
      if (start < 0) return undefined;
      const stop = text.indexOf(end, start + begin.length);
      return stop < 0 ? undefined : text.slice(start + begin.length, stop);
    });
  }

  /** Resolves with what `find` returns once it matches the output received so far. */
  waitFor<T>(what: string, find: (output: string) => T | undefined): Promise<T> {
    return new Promise((resolve, reject) => {
      const check = (): void => {
        const found = find(this.received);
        if (found === undefined && this.outputEnd === undefined) return;
        this.waiters.delete(check);
        clearTimeout(timer);
        if (found !== undefined) {
          resolve(found);
        } else {
          reject(new Error(`${what} did not arrive before ${this.outputEnd}; `
            + `PTY output: ${JSON.stringify(this.received)}`));
        }
      };
      const timer = setTimeout(() => {
        this.waiters.delete(check);
        const ended = this.outputStreamEnded
          ? '; the PTY output ended, but waiting for the PTY process did not finish'
          : '';
        reject(new Error(`${what} did not arrive within ${PTY_BOUND_MS} ms${ended}; `
          + `PTY output: ${JSON.stringify(this.received)}`));
      }, PTY_BOUND_MS);
      this.waiters.add(check);
      check();
    });
  }

  /** Typed input reaches the shell: a variable it sets shows in later output. */
  async assertTypedInputArrives(): Promise<void> {
    this.type('set MXC_TYPED=reached\r');
    assert.match(await this.run('echo %MXC_MARK%_%MXC_TYPED%'), /MXC_reached/);
  }

  /**
   * Ends the shell with `code`, keeping its input open until it exits: closing
   * PTY input can end the console.
   */
  exitWith(code: number): Promise<WaitResult> {
    this.type(`exit /b ${code}\r`);
    return bounded(this.exit, 'waiting for the PTY process did not finish');
  }
}

const platformSkipReason =
  os.platform() !== 'win32' ? 'IsolationSession is Windows-only' : undefined;

// Host-dependent gate: adds the runtime probe (and the CI opt-out) on top of
// the platform check. `??` short-circuits, so the probe is never spawned on a
// non-Windows host.
const skipReason =
  platformSkipReason ?? sandboxSkipReason ?? (await probeStateAwareRuntime('isolation_session'));

// Gate for the policy-validation suite far below. Its rationale lives at that
// `describe`; what must stay HERE is the `await`.
//
// Every top-level `await` in this file has to happen before the first
// `describe` registers. `run-tests.js` runs the suite with `--test-force-exit`,
// and the runner force-exits once the tests it knows about have finished -- so
// a `describe` that registers after a later top-level await is silently
// dropped: no tests, no failure, exit 0. That is not hypothetical, it is what
// this line did when it sat next to its own `describe`, and it is invisible
// precisely where it matters most: CI sets `MXC_SKIP_OS_BUILD_DEPENDENT_TESTS`,
// which makes `skipReason` above short-circuit without awaiting, leaving this
// as the first suspension in the module.
const policyValidationSkipReason =
  platformSkipReason ?? (await probeIsolationSessionFeature());

describe('IsolationSession state-aware lifecycle E2E', { skip: skipReason }, () => {
  it('V1.Dev preserves lifecycle responses, captured exec, pipes, PTY, and caller ownership', async () => {
    const provision = JSON.stringify({
      version: '1.1.0-alpha', phase: 'provision', containment: 'isolation_session',
      network: isolationSessionNetwork,
    });
    const reply = (json: string): Record<string, unknown> => {
      const envelope: { result: Record<string, unknown> } = JSON.parse(json);
      assert.ok(envelope.result && typeof envelope.result === 'object');
      return envelope.result;
    };
    assert.deepStrictEqual(reply(await dev.validateProvisionJson(provision)), {});
    const provisioned = reply(await dev.provisionContainerJson(provision));
    const sandboxId = provisioned.sandboxId;
    assert.ok(typeof sandboxId === 'string' && sandboxId.length > 0);
    const phase = (name: string) => JSON.stringify({
      version: '1.0.0', phase: name, sandboxId,
    });
    const exec = (commandLine: string) => JSON.stringify({
      version: '1.1.0-alpha', phase: 'exec', sandboxId,
      process: { commandLine, timeout: 30000 },
    });
    let started = false;
    let workspace: string | undefined;
    try {
      const metadata = provisioned.metadata as Record<string, unknown>;
      assert.ok(metadata && typeof metadata.agentUserName === 'string');
      assert.ok(typeof metadata.agentUserSid === 'string' && metadata.agentUserSid.length > 0);
      assert.ok(typeof metadata.ephemeralWorkspacePath === 'string');
      workspace = metadata.ephemeralWorkspacePath;
      assert.ok(fs.existsSync(workspace));
      assert.deepStrictEqual(reply(await dev.validateStartJson(phase('start'))), {});
      assert.deepStrictEqual(reply(await dev.startContainerJson(phase('start'), { experimental: true })), {});
      started = true;

      const dryRunFile = path.join(workspace, 'dev-validation-must-not-run.txt');
      assert.deepStrictEqual(reply(await dev.validateProcessJson(exec(`echo MUST_NOT_RUN> "${dryRunFile}"`))), {});
      assert.ok(!fs.existsSync(dryRunFile));
      const captured = await dev.runInContainerJson(exec('echo DEV_EXEC_OUT & echo DEV_EXEC_ERR 1>&2 & exit /b 7'));
      assert.strictEqual(captured.exitCode, 7);
      assert.strictEqual(captured.timedOut, false);
      assert.match(captured.stdout, /DEV_EXEC_OUT/);
      assert.match(captured.stderr, /DEV_EXEC_ERR/);

      const pipe = await dev.spawnInContainerJson(
        exec('cmd.exe /v:on /c "set /p L= & echo DEV_PIPE:!L! & exit /b 9"'));
      try {
        assert.ok(pipe.standardInput);
        const output = readStreamText(pipe.standardOutput);
        const error = readStreamText(pipe.standardError);
        pipe.standardInput.end('ping-pong\r\n');
        const result = await pipe.wait();
        assert.strictEqual(result.exitCode, 9);
        assert.strictEqual(result.timedOut, false);
        assert.match(await output, /DEV_PIPE:ping-pong/);
        assert.strictEqual(await error, '');
      } finally {
        pipe.dispose();
      }

      const terminal = await dev.spawnInContainerWithPtyJson(exec('cmd.exe /q'), {
        experimental: true, size: { rows: 30, columns: 90 },
      });
      try {
        const output = readStreamText(terminal.output);
        terminal.resize({ rows: 40, columns: 100 });
        terminal.input.write('set MXC_DEV_MARK=OK\r\necho DEV_PTY_%MXC_DEV_MARK%\r\nexit /b 13\r\n');
        const result = await terminal.wait();
        assert.strictEqual(result.exitCode, 13);
        assert.strictEqual(result.timedOut, false);
        assert.match(await output, /DEV_PTY_OK/);
      } finally {
        terminal.dispose();
      }

      assert.deepStrictEqual(reply(await dev.validateStopJson(phase('stop'))), {});
      const stillOwned = await dev.runInContainerJson(exec('echo DEV_CALLER_OWNS_CONTAINER'));
      assert.strictEqual(stillOwned.exitCode, 0);
      assert.match(stillOwned.stdout, /DEV_CALLER_OWNS_CONTAINER/);
      assert.deepStrictEqual(reply(await dev.stopContainerJson(phase('stop'))), {});
      started = false;
      assert.deepStrictEqual(reply(await dev.validateDeprovisionJson(phase('deprovision'))), {});
    } finally {
      try {
        if (started) await dev.stopContainerJson(phase('stop'));
      } finally {
        assert.deepStrictEqual(reply(await dev.deprovisionContainerJson(phase('deprovision'))), {});
      }
    }
    assert.ok(workspace && !fs.existsSync(workspace));
    await assert.rejects(dev.startContainerJson(phase('start')),
      (error: unknown) => error instanceof MxcError && error.code === 'stale_id');
  });

  it('V1.Dev captured timeout returns partial output despite descendant-held pipes', { timeout: 30000 }, async () => {
    const { containerId } = await provisionContainer({
      containment: 'isolation_session', network: isolationSessionNetwork,
    });
    try {
      await startContainer(containerId);
      const started = performance.now();
      const result = await dev.runInContainerJson(JSON.stringify({
        version: '1.0.0', phase: 'exec', sandboxId: containerId,
        process: {
          commandLine: 'echo DEV_TIMEOUT_PARTIAL & start /b cmd.exe /c ping -n 60 127.0.0.1 >nul & ping -n 60 127.0.0.1 >nul',
          timeout: 750,
        },
      }));
      assert.strictEqual(result.timedOut, true);
      assert.match(result.stdout, /DEV_TIMEOUT_PARTIAL/);
      assert.ok(performance.now() - started < 10000, 'capture waited for a descendant-held pipe');
    } finally {
      await safeDeprovision(containerId);
    }
  });

  it('captures output, nonzero exits, concurrent large streams, and timeout', async () => {
    const { containerId } = await provisionContainer(
      { containment: 'isolation_session', network: isolationSessionNetwork },
    );
    try {
      await startContainer(containerId);
      const result = await runInContainer(containerId, {
        command: 'cmd /c "echo RUN_OUT& echo RUN_ERR 1>&2& exit /b 7"',
      });
      assert.strictEqual(result.exitCode, 7);
      assert.strictEqual(result.timedOut, false);
      assert.match(result.stdout, /RUN_OUT/);
      assert.match(result.stderr, /RUN_ERR/);
      assert.ok(Array.isArray(result.warnings));

      const count = 131072;
      const large = await runInContainer(containerId, {
        command: `powershell.exe -NoProfile -NonInteractive -Command "[Console]::Out.Write(('O' * ${count})); [Console]::Error.Write(('E' * ${count}))"`,
        timeoutMs: 30000,
      });
      assert.strictEqual(large.exitCode, 0);
      assert.strictEqual(large.timedOut, false);
      assert.strictEqual(large.stdout, 'O'.repeat(count));
      assert.strictEqual(large.stderr, 'E'.repeat(count));

      const timedOut = await runInContainer(containerId, {
        command: 'powershell.exe -NoProfile -NonInteractive -Command "[Console]::Out.WriteLine(\'BEFORE_TIMEOUT\'); Start-Sleep -Seconds 30"',
        timeoutMs: 2000,
      });
      assert.strictEqual(timedOut.timedOut, true);
      assert.strictEqual(timedOut.exitCode, -1);
      assert.match(timedOut.stdout, /BEFORE_TIMEOUT/);
      await stopContainer(containerId);
    } finally {
      await safeDeprovision(containerId);
    }
  });

  it('runs full lifecycle: provision -> start -> exec -> stop -> deprovision', async () => {
    const provisionResult = await provisionContainer(
      { containment: 'isolation_session', network: {
          egress: { default: 'allow' },
          ingress: { default: 'allow', hostLoopback: 'allow' },
        } },
    );
    const sandboxId = provisionResult.containerId;
    try {
      assert.ok(Array.isArray(provisionResult.warnings));
      assert.ok(
        sandboxId.startsWith('iso:'),
        `Expected sandboxId to start with 'iso:', got '${sandboxId}'`,
      );

      const metadata = provisionResult.metadata;
      assert.ok(metadata, 'provision result carries metadata');
      assert.ok(
        (metadata?.agentUserName?.length ?? 0) > 0,
        `metadata.agentUserName is non-empty: ${JSON.stringify(metadata)}`,
      );
      assert.ok(
        (metadata?.agentUserSid?.length ?? 0) > 0,
        `metadata.agentUserSid is non-empty: ${JSON.stringify(metadata)}`,
      );
      assert.ok(
        (metadata?.ephemeralWorkspacePath?.length ?? 0) > 0,
        `metadata.ephemeralWorkspacePath is non-empty: ${JSON.stringify(metadata)}`,
      );

      const started = await startContainer(sandboxId, {});
      assert.ok(Array.isArray(started.warnings));

      const result = await runInContainer(
        sandboxId,
        { command: 'cmd /c echo hello' },
      );

      assert.strictEqual(result.exitCode, 0, `exec exit code: stdout=${result.stdout}, stderr=${result.stderr}`);
      assert.ok(
        result.stdout.includes('hello'),
        `stdout did not contain 'hello': ${result.stdout}`,
      );

      const stopped = await stopContainer(sandboxId, undefined);
      assert.ok(Array.isArray(stopped.warnings));
    } finally {
      const deprovisioned = await deprovisionContainer(sandboxId);
      assert.ok(Array.isArray(deprovisioned.warnings));
    }
  });

  it('streams exec through MxcProcess', async () => {
    const provisionResult = await provisionContainer(
      { containment: 'isolation_session', network: isolationSessionNetwork },
    );
    const sandboxId = provisionResult.containerId;

    try {
      await startContainer(sandboxId, {});
      const sandboxProcess = await spawnInContainer(
        sandboxId,
        { command: 'cmd /c echo streamed' },
      );
      try {
        const stdout = readStreamText(sandboxProcess.standardOutput);
        const stderr = readStreamText(sandboxProcess.standardError);
        const result = await sandboxProcess.wait();
        assert.strictEqual(result.exitCode, 0);
        assert.strictEqual(result.timedOut, false);
        assert.ok((await stdout).includes('streamed'));
        assert.strictEqual(await stderr, '');
      } finally {
        sandboxProcess.dispose();
      }
      await stopContainer(sandboxId, undefined);
    } finally {
      await safeDeprovision(sandboxId);
    }
  });

  it('shares files with the session through the ephemeral workspace', async () => {
    const provisionResult = await provisionContainer(
      { containment: 'isolation_session', network: isolationSessionNetwork },
    );
    const sandboxId = provisionResult.containerId;
    const workspace = provisionResult.metadata?.ephemeralWorkspacePath;
    assert.ok(
      workspace && workspace.length > 0,
      `provision did not return an ephemeralWorkspacePath: ${JSON.stringify(provisionResult.metadata)}`,
    );
    // node:assert's `ok` does not narrow the type, so pin it explicitly for tsc.
    const ws = workspace as string;

    try {
      await startContainer(sandboxId, {});

      // Caller -> session: the test (the calling user) stages a file into the
      // shared workspace and the session reads it back. Proves the SDK surfaces
      // a *usable* path a consumer can share files through, not just a non-empty
      // string.
      fs.writeFileSync(path.join(ws, 'caller_to_session.txt'), 'from-caller', 'ascii');
      const readResult = await runInContainer(
        sandboxId,
        { command: `cmd /c type "${ws}\\caller_to_session.txt"` },
      );
      assert.strictEqual(
        readResult.exitCode,
        0,
        `read exit: stdout=${readResult.stdout}, stderr=${readResult.stderr}`,
      );
      assert.ok(
        readResult.stdout.includes('from-caller'),
        `session did not see the caller's file: ${readResult.stdout}`,
      );

      // Session -> caller: the session writes into its workspace and the caller
      // reads it back on the host.
      const writeResult = await runInContainer(
        sandboxId,
        { command: `cmd /c echo from-session> "${ws}\\session_to_caller.txt"` },
      );
      assert.strictEqual(
        writeResult.exitCode,
        0,
        `write exit: stdout=${writeResult.stdout}, stderr=${writeResult.stderr}`,
      );
      const backFile = path.join(ws, 'session_to_caller.txt');
      assert.ok(fs.existsSync(backFile), 'caller does not see the file the session wrote');
      assert.match(
        fs.readFileSync(backFile, 'ascii'),
        /from-session/,
        'caller could not read the session output',
      );

      await stopContainer(sandboxId, undefined);
    } finally {
      await safeDeprovision(sandboxId);
    }
  });

  it('exec surfaces a non-zero script exit as ExecResult.exitCode', async () => {
    const provisionResult = await provisionContainer(
      { containment: 'isolation_session', network: isolationSessionNetwork },
    );
    const sandboxId = provisionResult.containerId;

    try {
      await startContainer(sandboxId, {});

      const result = await runInContainer(
        sandboxId,
        { command: 'cmd /c exit 7' },
      );

      assert.strictEqual(result.exitCode, 7, `expected exit 7, got ${result.exitCode}`);

      await stopContainer(sandboxId, undefined);
    } finally {
      await safeDeprovision(sandboxId);
    }
  });
});

describe('IsolationSession PTY E2E', { skip: skipReason }, () => {
  it('spawnInContainerWithPty behaves as a terminal', async () => {
    const { containerId } = await provisionContainer({
      containment: 'isolation_session', network: isolationSessionNetwork,
    });
    try {
      await startContainer(containerId);
      const terminal = await spawnInContainerWithPty(
        containerId, { command: PTY_SHELL }, { size: { rows: 30, columns: 90 } });
      try {
        const shell = new PtyShell(terminal);
        await shell.assertTypedInputArrives();
        assert.strictEqual(shell.hasExited(), false, 'the output must arrive while the shell waits for input');

        let printed = await shell.run(CONSOLE_SIZE);
        assert.ok(containsWord(printed, 'MXC_30x90'), `the console did not have the spawn size: ${printed}`);

        terminal.resize({ rows: 40, columns: 120 });
        // Ask until the new size shows, rather than assuming the resize lands
        // before the next command runs.
        const resizing = performance.now();
        for (;;) {
          printed = await shell.run(CONSOLE_SIZE);
          if (containsWord(printed, 'MXC_40x120')) break;
          assert.ok(
            performance.now() - resizing < PTY_BOUND_MS,
            `the resize did not reach the shell: ${printed}`);
        }

        assert.match(await shell.run('echo %MXC_MARK%_stderr 1>&2'), /MXC_stderr/);

        // The shell reports the code points it received, and prints text built
        // from code points, so a conversion and its inverse cannot hide each
        // other.
        shell.type('set MXC_TEXT=été Ω ж\r');
        printed = await shell.run(
          'powershell -NoProfile -Command "Write-Host (\'MXC_\' + (([int[]][char[]]$env:MXC_TEXT) -join \'_\'))"');
        assert.ok(
          containsWord(printed, 'MXC_233_116_233_32_937_32_1078'),
          `non-ASCII input did not reach the shell intact: ${printed}`);
        assert.match(
          await shell.run('powershell -NoProfile -Command "Write-Host (\'MXC_\' + [char]0xE9 + \'t\' + '
            + '[char]0xE9 + \' \' + [char]0x3A9 + \' \' + [char]0x436)"'),
          /MXC_été Ω ж/);

        await shell.run(
          'powershell -NoProfile -Command "Write-Host ($env:MXC_MARK + \'_colour\') -ForegroundColor Red"');
        const foreground = foregroundAt(shell.received, 'MXC_colour');
        // -ForegroundColor Red asks for bright red, colour 9. How the console
        // sends brightness is not under test, so red, colour 1, also passes.
        assert.ok(foreground === 1 || foreground === 9, `the colour did not reach the PTY: ${foreground}`);

        shell.type('echo %MXC_MARK%_ping& ping -t 127.0.0.1\r');
        await shell.waitFor("ping's output", (output) => {
          const text = stripEscapes(output);
          const ping = text.indexOf('MXC_ping');
          return ping >= 0 && text.includes('127.0.0.1', ping) ? true : undefined;
        });
        shell.type('\x03');
        // ping -t runs until it is interrupted, so the shell running the next
        // command shows that Ctrl+C stopped ping and not the shell.
        await shell.run('echo %MXC_MARK%_continued');

        const result = await shell.exitWith(23);
        assert.strictEqual(result.timedOut, false);
        assert.strictEqual(result.exitCode, 23);
      } finally {
        terminal.dispose();
      }
      await stopContainer(containerId);
    } finally {
      await safeDeprovision(containerId);
    }
  });

  it('spawnWithPty supports interactive input', async () => {
    const terminal = await spawnWithPty({
      command: PTY_SHELL,
      containment: { type: 'isolation_session' },
      network: isolationSessionNetwork,
    });
    try {
      const shell = new PtyShell(terminal);
      await shell.assertTypedInputArrives();
      const result = await shell.exitWith(7);
      assert.strictEqual(result.timedOut, false);
      assert.strictEqual(result.exitCode, 7);
    } finally {
      terminal.dispose();
    }
  });

  it('spawnWithPty reports a timeout', async () => {
    // The wait includes the session's teardown, which could carry an early
    // report past a short timeout.
    const timeoutMs = 20_000;
    const spawned = performance.now();
    const terminal = await spawnWithPty({
      command: 'ping -t 127.0.0.1',
      containment: { type: 'isolation_session' },
      network: isolationSessionNetwork,
      timeoutMs,
    });
    try {
      // Taken so that waiting leaves it open: closing PTY input can end the
      // console before the deadline.
      void terminal.input;
      const result = await bounded(terminal.wait(), 'waiting for the PTY process did not finish');
      const elapsed = performance.now() - spawned;
      assert.strictEqual(result.timedOut, true);
      // The deadline starts after spawn begins, so an earlier report is not
      // the timeout.
      assert.ok(elapsed >= timeoutMs, `the timeout was reported ${elapsed} ms after spawn, before its deadline`);
    } finally {
      terminal.dispose();
    }
  });

  it('V1.Dev spawnWithPtyJson supports interactive input', async () => {
    const terminal = await dev.spawnWithPtyJson(JSON.stringify({
      version: '1.1.0-alpha',
      containment: 'isolation_session',
      network: isolationSessionNetwork,
      process: { commandLine: PTY_SHELL },
    }), { experimental: true });
    try {
      const shell = new PtyShell(terminal);
      await shell.assertTypedInputArrives();
      const result = await shell.exitWith(5);
      assert.strictEqual(result.timedOut, false);
      assert.strictEqual(result.exitCode, 5);
    } finally {
      terminal.dispose();
    }
  });
});

// Policy rejections are raised by MXC's own validation, before any
// IsolationSession API call: the dispatcher runs `validate_provision` ahead of
// `provision`, and `IsolationSessionRunner` is a stateless marker whose
// construction touches no WinRT. So these need an `mxc_ffi.dll` built with
// `--features isolation_session` (which CI builds) but *not* a host that can
// actually run isolation sessions.
//
// Keeping them out of the probe-gated suite above is deliberate. That suite is
// additionally gated on `sandboxSkipReason`, and both CI systems set
// `MXC_SKIP_OS_BUILD_DEPENDENT_TESTS=1`, so anything inside it never runs in
// CI. These assertions cover the full chain this feature depends on — Rust
// envelope serialisation → dispatcher → SDK parse → typed `MxcError` — which
// is exactly the path where drift would otherwise go unnoticed.
//
// The gate is therefore the platform check plus a feature-presence probe, and
// deliberately not the suite-wide `skipReason`: the runtime probe would skip
// these on every host without IsolationSession runtime support, which is the
// coverage loss this block exists to avoid. It is computed at the top of the
// file rather than here because its `await` must precede the first `describe`
// -- see the note there before moving it back.
describe('IsolationSession state-aware request validation', { skip: policyValidationSkipReason }, () => {
  // The TypeScript type makes `network` required (and pins its value) at
  // provision, but a plain-JS caller can bypass that. The exact contract must
  // still reject missing or non-canonical acknowledgments before backend
  // dispatch — the public boundary must not rely on the compile-time type.
  type UntypedProvision = (
    containment: 'isolation_session',
    config: unknown,
    options: unknown,
  ) => Promise<unknown>;
  const provisionUntyped = provisionContainer as unknown as UntypedProvision;

  it('exact contract rejects a provision that omits the network acknowledgment', async () => {
    await assert.rejects(
      () => provisionUntyped('isolation_session', {}, {}),
      (err: unknown) => err instanceof MxcError && err.code === 'malformed_request',
    );
  });

  it('exact contract rejects a provision with a non-canonical network (defaultPolicy=block)', async () => {
    await assert.rejects(
      () => provisionUntyped(
        'isolation_session',
        { network: { defaultPolicy: 'block' } },
        {},
      ),
      (err: unknown) => err instanceof MxcError && err.code === 'malformed_request',
    );
  });

  it('exact contract rejects a provision whose network omits allowLocalNetwork', async () => {
    await assert.rejects(
      () => provisionUntyped(
        'isolation_session',
        { network: { defaultPolicy: 'allow' } },
        {},
      ),
      (err: unknown) => err instanceof MxcError && err.code === 'malformed_request',
    );
  });

  // Full chain, negative case. An oversized appId is rejected by MXC's
  // own validation, before any IsolationSession API call is made. `operation`
  // and `nativeCode` describe a call that was in flight; none was, so they must
  // reach the caller absent rather than empty. This rejection also offers no
  // hint, so `remediation` is absent too.
  //
  // The canonical network acknowledgment is supplied so the only thing wrong
  // with this request is the appId; that keeps the assertion on the message
  // independent of the order in which the backend runs its validations.
  it('a policy rejection reaches the SDK with no failing-call detail', async () => {
    await assert.rejects(
      () => provisionContainer(
        { containment: 'isolation_session', network: isolationSessionNetwork, appId: 'x'.repeat(257) },
      ),
      (err: unknown) => {
        assert.ok(err instanceof MxcError, `expected MxcError, got ${String(err)}`);
        assert.strictEqual(err.code, 'policy_validation');
        assert.match(err.message, /appId/i, `expected the message to name appId: ${err.message}`);
        assert.strictEqual(err.operation, undefined, 'operation must be absent');
        assert.strictEqual(err.nativeCode, undefined, 'nativeCode must be absent');
        assert.strictEqual(err.remediation, undefined, 'remediation must be absent');
        return true;
      },
    );
  });

  // --- Exact-contract guard for UI policy ---------------------------------
  // `ui` is absent from every IsolationSession per-phase Config, so a
  // TypeScript caller cannot pass it. It is a cross-cutting field though, so a
  // plain-JS caller can still get it lifted to the top level of the envelope.
  // The recursively closed exact contract rejects it before backend dispatch
  // or OS access. Direct Rust tests retain the backend's presence-based
  // `policy_validation` coverage.
  type UntypedStart = (
    sandboxId: string,
    config: unknown,
    options: unknown,
  ) => Promise<unknown>;
  const startUntyped = startContainer as unknown as UntypedStart;

  it('exact contract rejects a provision that supplies a ui policy', async () => {
    await assert.rejects(
      () => provisionUntyped(
        'isolation_session',
        {
          network: isolationSessionNetwork,
          ui: { disable: true },
        },
        {},
      ),
      (err: unknown) => err instanceof MxcError && err.code === 'malformed_request',
    );
  });

  it('exact contract rejects a lockdown-equivalent ui policy too', async () => {
    // Structural rejection is presence-based, so even an empty object cannot
    // bypass the closed request shape.
    await assert.rejects(
      () => provisionUntyped(
        'isolation_session',
        {
          network: isolationSessionNetwork,
          ui: {},
        },
        {},
      ),
      (err: unknown) => err instanceof MxcError && err.code === 'malformed_request',
    );
  });

  it('exact contract rejects a ui policy on a post-provision phase', async () => {
    // No provision is needed: exact deserialization rejects `ui` before the
    // sandbox id is decoded or resolved against the OS service.
    await assert.rejects(
      () => startUntyped(
        wellFormedSandboxId('not-a-real-sandbox'),
        { ui: { disable: false, clipboard: 'all', injection: true } },
        {},
      ),
      (err: unknown) => err instanceof MxcError && err.code === 'malformed_request',
    );
  });

  it('rejects a structurally invalid sandboxId with malformed_id', async () => {
    // With no unknown request fields, exact parsing succeeds and the invalid id
    // reaches the sandbox-id decoder.
    await assert.rejects(
      () => startUntyped('iso:not-a-real-sandbox', {}, {}),
      (err: unknown) => err instanceof MxcError && err.code === 'malformed_id',
    );
  });

  it('rejects a sandboxId minted by a newer MXC with an actionable message', async () => {
    const payload = Buffer.from(
      JSON.stringify({ version: 9999, agentUserName: 'future' }),
      'utf8',
    ).toString('base64url');
    await assert.rejects(
      () => startUntyped(`iso:${payload}`, {}, {}),
      (err: unknown) =>
        err instanceof MxcError &&
        err.code === 'malformed_id' &&
        /newer MXC/.test(err.message),
    );
  });
});
