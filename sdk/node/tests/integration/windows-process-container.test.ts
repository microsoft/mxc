// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert';
import { ChildProcess, execFileSync } from 'child_process';
import { EventEmitter } from 'events';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  sdk,
  supportedVersions,
  sandboxSkipReason,
  createTempDir,
  createPrivateWindowsTempDir,
  withToolPaths,
  startTestProxy,
  pythonCommand,
  pythonSkipReason,
} from './test-helpers.js';

const proxyOriginUrl = process.env.MXC_TEST_PROXY_ORIGIN_URL;
const proxyExpectedBody = process.env.MXC_TEST_PROXY_EXPECTED_BODY;
const proxySkipReason = sandboxSkipReason ??
  (process.env.MXC_ENABLE_PROCESSCONTAINER_PROXY_TESTS === '1'
    ? (proxyOriginUrl && proxyExpectedBody ? undefined : 'Set MXC_TEST_PROXY_ORIGIN_URL and MXC_TEST_PROXY_EXPECTED_BODY')
    : 'Set MXC_ENABLE_PROCESSCONTAINER_PROXY_TESTS=1 to run ProcessContainer proxy tests');

for (const schemaVersion of supportedVersions) {
describe(`Windows Process Container (schema ${schemaVersion})`, {
  skip: os.platform() !== 'win32' ? 'Windows Process Container tests can only be ran on Windows' : undefined,
}, () => {
  let tempDir = '';

  afterEach(() => {
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
      tempDir = '';
    }
  });

  it('public capture returns typed verbose diagnostics while file access stays denied', { skip: sandboxSkipReason }, async () => {
    assert.ok(sdk.probe().probes.nativeCaptureAvailable, 'native ProcessContainer capture is required');
    tempDir = createPrivateWindowsTempDir('mxc-capture-diagnostics', import.meta.dirname);
    const secret = path.join(tempDir, 'private.txt');
    fs.writeFileSync(secret, 'MXC_CAPTURE_PRIVATE_CONTENT');
    const enumeratePaths = [];
    for (let ancestor = tempDir; ; ancestor = path.dirname(ancestor)) {
      enumeratePaths.push(ancestor);
      if (path.dirname(ancestor) === ancestor) break;
    }
    const result = await sdk.run({
      containment: {
        type: 'processcontainer',
        config: {
          captureDenials: { mode: 'block', outputPath: path.join(tempDir, 'denials.json') },
          filesystem: { enumeratePaths },
        },
      },
      command: 'cmd.exe /d /c type private.txt',
      workingDirectory: tempDir,
      timeoutMs: 30000,
    });
    assert.strictEqual(result.timedOut, false);
    assert.strictEqual(result.exitCode, 1);
    assert.ok(!result.stdout.includes('MXC_CAPTURE_PRIVATE_CONTENT'));
    assert.strictEqual(result.outputMetadata?.captureDenialsError, undefined);
    const capture = result.outputMetadata?.captureDenials;
    assert.ok(capture, 'capture metadata is required');
    const actionable = JSON.parse(fs.readFileSync(capture.outputPath, 'utf8'));
    const deniedPids = actionable.denials
      .filter((denial: { resource: string; accessType: string; resourceType: string }) =>
        denial.resource.toLowerCase() === secret.toLowerCase() &&
        denial.accessType === 'read' && denial.resourceType === 'file')
      .map((denial: { pid: number }) => denial.pid);
    assert.ok(deniedPids.length > 0, 'the private-file denial must be captured');
    assert.ok(deniedPids.every((pid: number) => pid > 0), 'file denials must retain their workload PID');
    const verbosePath = capture.outputPath.replace(/\.json$/i, '.verbose.json');
    const document = sdk.parseVerboseLoggingDocument(fs.readFileSync(verbosePath, 'utf8'));
    assert.ok(document.signatures.some(({ signature, count }) =>
      count > 0n && signature.reason === sdk.VerboseLoggingOutcomeReason.Actionable &&
      deniedPids.includes(signature.pid) &&
      signature.accessType === sdk.AccessType.Read && signature.resourceType === sdk.ResourceType.File),
    'the emitted artifact must contain an actionable file-read signature');
  });

  for (const [name, operation] of [['run', sdk.run]] as const) {
    it(`public ${name} captures output and the workload exit code`, { skip: sandboxSkipReason }, async () => {
      const result = await operation({
        containment: { type: 'processcontainer' },
        command: 'cmd.exe /c "echo PUBLIC_RUN_OK & echo PUBLIC_RUN_ERROR 1>&2 & exit /b 7"',
        timeoutMs: 30000,
      });
      assert.strictEqual(result.exitCode, 7);
      assert.strictEqual(result.timedOut, false);
      assert.ok(result.stdout.includes('PUBLIC_RUN_OK'));
      assert.ok(result.stderr.includes('PUBLIC_RUN_ERROR'));
      assert.ok(Array.isArray(result.warnings));
    });
  }

  for (const [name, operation] of [['spawn', sdk.spawn]] as const) {
    it(`public ${name} returns an SDK process with live standard streams`, { skip: sandboxSkipReason }, async () => {
      const handle = await operation({
        containment: { type: 'processcontainer' },
        command: 'cmd.exe /c "echo PUBLIC_SPAWN_OK & echo PUBLIC_SPAWN_ERROR 1>&2 & exit /b 9"',
        timeoutMs: 30000,
      });
      try {
        const stdout = handle.standardOutput;
        const stderr = handle.standardError;
        assert.ok(stdout);
        assert.ok(stderr);
        const read = async (stream: NodeJS.ReadableStream): Promise<string> => {
          let text = '';
          for await (const chunk of stream) text += chunk.toString();
          return text;
        };
        const output = read(stdout);
        const error = read(stderr);
        const result = await handle.wait();
        assert.strictEqual(result.exitCode, 9);
        assert.strictEqual(result.timedOut, false);
        assert.ok((await output).includes('PUBLIC_SPAWN_OK'));
        assert.ok((await error).includes('PUBLIC_SPAWN_ERROR'));
        assert.ok(Array.isArray(handle.warnings));
      } finally {
        handle.dispose();
      }
    });
  }

  it('public spawnWithPty supports interactive ProcessContainer I/O', { skip: sandboxSkipReason }, async () => {
    const secret = `PTY_SECRET_${process.pid}_${Date.now()}`;
    const terminal = await sdk.spawnWithPty({
      containment: { type: 'processcontainer' },
      command: 'cmd.exe',
      environment: { MXC_PTY_SECRET: secret },
      inheritDefaultEnvironment: true,
      timeoutMs: 30000,
    });
    try {
      assert.ok(terminal.id > 0);
      const output = (async (): Promise<string> => {
        let text = '';
        for await (const chunk of terminal.output) text += chunk.toString();
        return text;
      })();
      const executorCommandLine = execFileSync('powershell.exe', [
        '-NoProfile', '-Command',
        `(Get-CimInstance Win32_Process -Filter "ProcessId=${terminal.id}").CommandLine`,
      ], { encoding: 'utf8' }).trim();
      assert.match(executorCommandLine, /wxc-exec(\.exe)?"?\s+--config-env(\s+--experimental)?$/i);
      assert.ok(!executorCommandLine.includes('--config-base64'), executorCommandLine);
      assert.ok(!executorCommandLine.includes(secret), executorCommandLine);
      // Carets keep the echoed input from matching the expected output.
      terminal.input.write(
        'echo PUBLIC_PTY_%MXC_PTY_SECRET:~0,4%\r\n'
        + 'if defined MXC_CONFIG_BASE64 (echo REQUEST_LE^AKED) else (echo REQUEST_NOT_INHER^ITED)\r\n'
        + 'exit /b 13\r\n',
      );

      const result = await terminal.wait();
      const text = await output;
      assert.strictEqual(result.exitCode, 13, text);
      assert.strictEqual(result.timedOut, false);
      assert.ok(text.includes('PUBLIC_PTY_PTY_'), text);
      assert.ok(text.includes('REQUEST_NOT_INHERITED'), text);
      assert.ok(!text.includes('REQUEST_LEAKED'), text);
    } finally {
      terminal.dispose();
    }
  });

  it('should execute cmd.exe in process container', { skip: sandboxSkipReason }, async () => {
    const result = await sdk.runRequestForTest(
      'cmd.exe /c echo Container test successful',
      {},
      {},
      undefined,
      `test-1-${schemaVersion}`,
    );
    assert.strictEqual(result.exitCode, 0, `[${schemaVersion}] Expected exit 0: ${result.stderr}`);
    assert.ok(result.stdout.includes('Container test successful'));
  });

  it('should execute powershell 5.1 in process container', { skip: sandboxSkipReason }, async () => {
    const result = await sdk.runRequestForTest(
      "powershell.exe -NoProfile -Command Write-Output 'PowerShell test successful'",
      { ui: { disable: false } },
      {},
      undefined,
      `test-2-${schemaVersion}`,
    );
    assert.strictEqual(result.exitCode, 0, `[${schemaVersion}] Expected exit 0: ${result.stderr}`);
    assert.ok(result.stdout.includes('PowerShell test successful'));
  });

  it('should execute python in process container', { skip: sandboxSkipReason ?? pythonSkipReason }, async () => {
    const policy = withToolPaths({ ui: { disable: false } });
    const result = await sdk.runRequestForTest(
      `${pythonCommand} -c "print('Python test successful')"`,
      policy,
      {},
      undefined,
      `test-3-${schemaVersion}`,
    );
    assert.strictEqual(result.exitCode, 0, `[${schemaVersion}] Expected exit 0: ${result.stderr}`);
    assert.ok(result.stdout.includes('Python test successful'));
  });

  it('should allow writing to brokered readwrite path', { skip: sandboxSkipReason ?? pythonSkipReason }, async () => {
    tempDir = createTempDir();
    const testFile = path.join(tempDir, 'output.txt');
    const scriptFile = path.join(tempDir, 'write_test.py');
    fs.writeFileSync(scriptFile, `f = open(r'${testFile}', 'w')\nf.write('hello')\nf.close()\nprint('WRITE_OK')\n`);
    const policy = withToolPaths({
      ui: { disable: false },
      filesystem: { readwritePaths: [tempDir] },
    });
    const result = await sdk.runRequestForTest(
      `${pythonCommand} ${scriptFile}`,
      policy,
      {},
      tempDir,
      `test-4-${schemaVersion}`,
    );
    assert.strictEqual(result.exitCode, 0, `[${schemaVersion}] Expected exit 0: ${result.stderr}`);
    assert.ok(result.stdout.includes('WRITE_OK'));
    assert.ok(fs.existsSync(testFile), 'File should have been written to readwrite path');
  });

  it('should allow reading from brokered readonly path', { skip: sandboxSkipReason }, async () => {
    tempDir = createTempDir();
    fs.writeFileSync(path.join(tempDir, 'input.txt'), 'readonly test data');
    const inputFile = path.join(tempDir, 'input.txt');
    const policy = withToolPaths({
      filesystem: { readonlyPaths: [tempDir] },
    });
    const result = await sdk.runRequestForTest(
      `cmd.exe /c type ${inputFile}`,
      policy,
      {},
      tempDir,
      `test-5-${schemaVersion}`,
    );
    assert.strictEqual(result.exitCode, 0, `[${schemaVersion}] Expected exit 0: ${result.stderr}`);
    assert.ok(result.stdout.includes('readonly test data'));
  });

  it('public tool discovery allows tool reads but denies sibling private files', { skip: sandboxSkipReason }, async () => {
    tempDir = createPrivateWindowsTempDir('mxc-tool-discovery', import.meta.dirname);
    const systemDirectory = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32');

    const toolDirectory = path.join(tempDir, 'tools');
    const privateDirectory = path.join(tempDir, 'private');
    fs.mkdirSync(toolDirectory);
    fs.mkdirSync(privateDirectory);
    fs.writeFileSync(path.join(toolDirectory, 'pwsh.exe'), '');
    const toolFile = path.join(toolDirectory, 'tool-data.txt');
    const privateFile = path.join(privateDirectory, 'sentinel.txt');
    const toolData = 'MXC_DISCOVERED_TOOL_READ_OK';
    const privateData = 'MXC_PRIVATE_SIBLING_MUST_NOT_BE_READ';
    fs.writeFileSync(toolFile, toolData);
    fs.writeFileSync(privateFile, privateData);
    assert.strictEqual(fs.readFileSync(privateFile, 'utf8'), privateData);

    const readFile = (file: string, filesystem: Parameters<typeof sdk.run>[0]['filesystem'] = {}) => sdk.run({
      containment: { type: 'processcontainer' },
      command: `cmd.exe /d /c type "${file}"`,
      workingDirectory: systemDirectory,
      filesystem,
      timeoutMs: 30000,
    });
    const assertDenied = (result: Awaited<ReturnType<typeof readFile>>) => {
      assert.strictEqual(result.timedOut, false);
      assert.notStrictEqual(result.exitCode, 0, `Unexpected private-file access: ${result.stdout}`);
      assert.ok(!result.stdout.includes(privateData), 'Private sentinel contents escaped containment');
    };
    assertDenied(await readFile(privateFile));

    const discovered = sdk.policy.filesystem.getAvailableToolsPolicy({
      PATH: toolDirectory,
      SystemDrive: path.parse(tempDir).root.replace(/\\$/, ''),
    });
    assert.deepStrictEqual(discovered.readonlyPaths, [path.resolve(toolDirectory)]);
    const allowed = await readFile(toolFile, discovered);
    assert.strictEqual(allowed.timedOut, false);
    assert.strictEqual(allowed.exitCode, 0, allowed.stderr);
    assert.strictEqual(allowed.stdout.trim(), toolData);
    assertDenied(await readFile(privateFile, discovered));
  });

  it('should launch basic process container with valid version', { skip: sandboxSkipReason }, async () => {
    const result = await sdk.runRequestForTest(
      'cmd.exe /c echo version ok',
      {},
      {},
      undefined,
      `test-ver-${schemaVersion}`,
    );
    assert.strictEqual(result.exitCode, 0, `[${schemaVersion}] Expected exit 0: ${result.stderr}`);
    assert.ok(result.stdout.includes('version ok'));
  });

  describe('proxy end-to-end', { skip: proxySkipReason }, () => {
    let proxyProcess: ChildProcess | null = null;
    let originalMaxListeners: number;

    // Proxy tests can accumulate socket listeners when connections hang (e.g. BaseContainer proxy issues).
    // Raise the cap to avoid spurious MaxListenersExceededWarning noise in test output.
    before(() => {
      originalMaxListeners = EventEmitter.defaultMaxListeners;
      EventEmitter.defaultMaxListeners = 30;
    });
    after(() => {
      EventEmitter.defaultMaxListeners = originalMaxListeners;
    });

    afterEach(() => {
      if (proxyProcess) {
        proxyProcess.kill();
        proxyProcess = null;
      }
    });

    for (const [name, operation] of [['run', sdk.run]] as const) {
      it(`public ${name} routes traffic through an unpackaged proxy`, async () => {
        assert.ok(proxyExpectedBody);
        tempDir = createTempDir('mxc-proxy-test');
        const { port, proxyProcess: proc } = startTestProxy(tempDir);
        proxyProcess = proc;

        const script =
          `powershell.exe -NoProfile -Command "` +
          `$ErrorActionPreference = 'Stop'; ` +
          `$h = New-Object -ComObject WinHttp.WinHttpRequest.5.1; ` +
          `$h.SetTimeouts(5000,5000,5000,5000); ` +
          `$h.Open('GET','${proxyOriginUrl}',$false); ` +
          `$h.Send(); ` +
          `if ($h.Status -ne 200) { throw ('HTTP status ' + $h.Status) }; ` +
          `Write-Output ('PROXY_RESPONSE: ' + $h.ResponseText)"`;
        const result = await operation({
          command: script,
          containment: { type: 'processcontainer' },
          ui: { disable: false },
          timeoutMs: 30000,
          network: {
            egress: { default: 'deny' },
            ingress: { default: 'allow', hostLoopback: 'allow' },
            runtimeConfig: { networkProxy: `http://127.0.0.1:${port}` },
          },
        });

        assert.strictEqual(result.exitCode, 0, `[${schemaVersion}] Expected exit 0: ${result.stderr}`);
        assert.strictEqual(result.timedOut, false);
        assert.ok(result.stdout.includes('PROXY_RESPONSE: '), result.stdout);
        assert.ok(result.stdout.includes(proxyExpectedBody), result.stdout);
      });
    }
  });
});
}
