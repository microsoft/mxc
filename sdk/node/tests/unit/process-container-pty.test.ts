// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert';
import { once } from 'node:events';
import { describe, it } from 'node:test';
import type {
  IDisposable,
  IPty,
  IWindowsPtyForkOptions,
} from 'node-pty';
import {
  _setProcessContainerPtyDependencies,
  createNodePtyProcess,
  spawnProcessContainerWithPty,
  spawnProcessContainerWithPtyJson,
} from '../../src/bindings/process-container-pty.js';
import { spawnWithPtyJson } from '../../src/v1/dev/index.js';
import { spawnWithPty } from '../../src/v1/container.js';

class FakePty implements IPty {
  readonly pid = 42;
  readonly process = 'wxc-exec.exe';
  cols = 80;
  rows = 24;
  handleFlowControl = false;
  readonly writes: Array<string | Buffer> = [];
  readonly resizes: Array<[number, number]> = [];
  killCount = 0;
  pauseCount = 0;
  resumeCount = 0;

  private readonly dataListeners = new Set<(data: string) => unknown>();
  private readonly exitListeners =
    new Set<(event: { exitCode: number; signal?: number }) => unknown>();

  readonly onData = (listener: (data: string) => unknown): IDisposable => {
    this.dataListeners.add(listener);
    return { dispose: () => this.dataListeners.delete(listener) };
  };

  readonly onExit = (
    listener: (event: { exitCode: number; signal?: number }) => unknown,
  ): IDisposable => {
    this.exitListeners.add(listener);
    return { dispose: () => this.exitListeners.delete(listener) };
  };

  resize(columns: number, rows: number): void {
    this.cols = columns;
    this.rows = rows;
    this.resizes.push([columns, rows]);
  }

  clear(): void {}

  write(data: string | Buffer): void {
    this.writes.push(data);
  }

  kill(): void {
    this.killCount += 1;
  }

  pause(): void {
    this.pauseCount += 1;
  }

  resume(): void {
    this.resumeCount += 1;
  }

  emitData(data: string): void {
    for (const listener of this.dataListeners) listener(data);
  }

  exit(exitCode: number): void {
    for (const listener of this.exitListeners) listener({ exitCode });
  }
}

describe('ProcessContainer node-pty binding', () => {
  it('wraps IPty input, output, resize, wait, and kill operations', async () => {
    const pty = new FakePty();
    const terminal = createNodePtyProcess(pty);
    const output = once(terminal.output, 'data');

    assert.strictEqual(terminal.id, pty.pid);
    terminal.input.write('echo hello\r\n');
    pty.emitData('hello\r\n');
    terminal.resize({ rows: 40, columns: 120 });

    assert.strictEqual((await output)[0].toString(), 'hello\r\n');
    assert.deepStrictEqual(pty.writes, [Buffer.from('echo hello\r\n')]);
    assert.deepStrictEqual(pty.resizes, [[120, 40]]);

    terminal.kill();
    assert.strictEqual(pty.killCount, 1);
    pty.exit(7);
    assert.deepStrictEqual(await terminal.wait(), {
      exitCode: 7,
      timedOut: false,
    });
  });

  it('passes the exact one-shot request to wxc-exec through its environment', async () => {
    const pty = new FakePty();
    let executable = '';
    let args: string[] = [];
    let options: IWindowsPtyForkOptions | undefined;
    _setProcessContainerPtyDependencies({
      findExecutable: () => 'C:\\mxc\\wxc-exec.exe',
      loadNodePty: async () => ({
        spawn: (file, spawnArgs, spawnOptions) => {
          executable = file;
          args = [...spawnArgs];
          options = spawnOptions as IWindowsPtyForkOptions;
          return pty;
        },
      }) as typeof import('node-pty'),
    });

    const request = {
      version: '1.0.0',
      containment: 'processcontainer',
      process: {
        commandLine: 'cmd.exe',
        timeout: 5000,
      },
    } as const;

    process.env.MXC_PTY_PARENT_MARKER = 'kept';
    process.env.mxc_config_base64 = 'stale';
    try {
      const terminal = await spawnProcessContainerWithPty(
        request,
        true,
        30,
        100,
      );
      assert.strictEqual(executable, 'C:\\mxc\\wxc-exec.exe');
      assert.deepStrictEqual(args, ['--config-env', '--experimental']);
      const env = options?.env ?? {};
      assert.deepStrictEqual(
        JSON.parse(Buffer.from(env.MXC_CONFIG_BASE64 ?? '', 'base64').toString('utf8')),
        request,
      );
      assert.strictEqual(env.MXC_PTY_PARENT_MARKER, 'kept');
      assert.deepStrictEqual(
        Object.keys(env).filter((name) => name.toUpperCase() === 'MXC_CONFIG_BASE64'),
        ['MXC_CONFIG_BASE64'],
      );
      assert.strictEqual(options?.rows, 30);
      assert.strictEqual(options?.cols, 100);
      assert.strictEqual(options?.useConpty, true);
      terminal.dispose();
      pty.exit(0);
    } finally {
      delete process.env.MXC_PTY_PARENT_MARKER;
      delete process.env.mxc_config_base64;
      _setProcessContainerPtyDependencies();
    }
  });

  it('transports raw dev JSON byte-for-byte without stable mapping', async () => {
    const pty = new FakePty();
    let args: string[] = [];
    let env: NodeJS.ProcessEnv = {};
    _setProcessContainerPtyDependencies({
      findExecutable: () => 'C:\\mxc\\wxc-exec.exe',
      loadNodePty: async () => ({
        spawn: (_file, spawnArgs, spawnOptions) => {
          args = [...spawnArgs];
          env = (spawnOptions as IWindowsPtyForkOptions).env ?? {};
          return pty;
        },
      }) as typeof import('node-pty'),
    });
    const json = ' { "version":"1.1.0-alpha", "containment":"processcontainer", "process":{"commandLine":"cmd","timeout":1e3},"future":true } ';
    try {
      const terminal = process.platform === 'win32'
        ? await spawnWithPtyJson(json, {
          experimental: true, size: { rows: 30, columns: 90 },
        })
        : await spawnProcessContainerWithPtyJson(json, true, 30, 90);
      assert.strictEqual(
        Buffer.from(env.MXC_CONFIG_BASE64 ?? '', 'base64').toString('utf8'),
        json,
      );
      assert.deepStrictEqual(args, ['--config-env', '--experimental']);
      terminal.dispose();
      pty.exit(0);
    } finally {
      _setProcessContainerPtyDependencies();
    }
  });

  it('routes the historical appcontainer alias through wxc-exec unchanged', {
    skip: process.platform !== 'win32',
  }, async () => {
    const pty = new FakePty();
    let args: string[] = [];
    let env: NodeJS.ProcessEnv = {};
    _setProcessContainerPtyDependencies({
      findExecutable: () => 'C:\\mxc\\wxc-exec.exe',
      loadNodePty: async () => ({
        spawn: (_file, spawnArgs, spawnOptions) => {
          args = [...spawnArgs];
          env = (spawnOptions as IWindowsPtyForkOptions).env ?? {};
          return pty;
        },
      }) as typeof import('node-pty'),
    });
    const json = ' { "version":"0.9.0-alpha","containment":"appcontainer","process":{"commandLine":"cmd.exe","timeout":3000} } ';
    try {
      const terminal = await spawnWithPtyJson(json, {
        size: { rows: 25, columns: 80 },
      });
      assert.deepStrictEqual(args, ['--config-env']);
      assert.strictEqual(
        env.MXC_CONFIG_BASE64,
        Buffer.from(json, 'utf8').toString('base64'),
      );
      terminal.dispose();
      pty.exit(0);
    } finally {
      _setProcessContainerPtyDependencies();
    }
  });

  it('uses the same executor timeout outcome for typed and raw PTY calls', {
    skip: process.platform !== 'win32',
  }, async () => {
    const processes: FakePty[] = [];
    const requests: string[] = [];
    _setProcessContainerPtyDependencies({
      findExecutable: () => 'C:\\mxc\\wxc-exec.exe',
      loadNodePty: async () => ({
        spawn: (_file, _spawnArgs, spawnOptions) => {
          const encoded = (spawnOptions as IWindowsPtyForkOptions).env?.MXC_CONFIG_BASE64 ?? '';
          requests.push(Buffer.from(encoded, 'base64').toString('utf8'));
          const pty = new FakePty();
          processes.push(pty);
          return pty;
        },
      }) as typeof import('node-pty'),
    });
    const rawJson = '{"version":"1.0.0","containment":"processcontainer","process":{"commandLine":"cmd.exe","timeout":25}}';
    try {
      const typed = await spawnWithPty({
        containment: { type: 'processcontainer' },
        command: 'cmd.exe',
        timeoutMs: 25,
      });
      const raw = await spawnWithPtyJson(rawJson);
      assert.strictEqual(JSON.parse(requests[0]).process.timeout, 25);
      assert.strictEqual(requests[1], rawJson);
      processes.forEach((pty) => pty.exit(-1));
      const outcomes = await Promise.all([typed.wait(), raw.wait()]);
      assert.deepStrictEqual(outcomes, [
        { exitCode: -1, timedOut: false },
        { exitCode: -1, timedOut: false },
      ]);
      typed.dispose();
      raw.dispose();
    } finally {
      _setProcessContainerPtyDependencies();
    }
  });

  it('fails with remediation when wxc-exec is unavailable', async () => {
    _setProcessContainerPtyDependencies({
      findExecutable: () => null,
      loadNodePty: async () => assert.fail(
        'node-pty must not load without wxc-exec',
      ),
    });

    try {
      await assert.rejects(
        spawnProcessContainerWithPty(
          {
            version: '1.0.0',
            containment: 'processcontainer',
            process: { commandLine: 'cmd.exe' },
          },
          false,
          24,
          80,
        ),
        (error: unknown) =>
          error instanceof Error
          && error.message.includes('wxc-exec.exe was not found'),
      );
    } finally {
      _setProcessContainerPtyDependencies();
    }
  });
});
