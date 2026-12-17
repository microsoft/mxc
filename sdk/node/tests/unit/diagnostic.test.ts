// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { after, before, describe, it } from 'node:test';
import assert from 'node:assert';
import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const whoamiPath = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'whoami.exe');
const diagnosticUrl = new URL('../../src/diagnostic.js', import.meta.url).href;

// Script prefix: records every child_process launch in `launches`. Load the SDK
// with a dynamic import after it, so the SDK sees the wrapped functions.
const recordLaunches = `
  import childProcess from 'node:child_process';
  import { syncBuiltinESMExports } from 'node:module';
  const launches = [];
  for (const name of ['exec', 'execFile', 'execFileSync', 'execSync', 'fork', 'spawn', 'spawnSync']) {
    const original = childProcess[name];
    childProcess[name] = function (...args) {
      const launch = { name, file: String(args[0]) };
      launches.push(launch);
      launch.result = original.apply(this, args);
      return launch.result;
    };
  }
  syncBuiltinESMExports();
  const describeLaunches = () => launches.map(l => l.name + ' ' + l.file).join('; ');
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
`;

// Script part: runs a process that waits for a minute in place of whoami, so the
// lookup is still pending whenever the script checks it.
const slowLookup = `
  const recorded = childProcess.execFile;
  childProcess.execFile = function (file, args, ...rest) {
    return recorded.call(this, process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], ...rest);
  };
  syncBuiltinESMExports();
`;

describe('diagnostic logging', { skip: process.platform !== 'win32' }, () => {
  let dir: string;
  let env: NodeJS.ProcessEnv;
  let sidPipe: string;

  before(() => {
    // Stands in for e.g. Git for Windows' usr\bin\whoami.exe ahead of System32.
    // It can't run, so picking it loses the SID.
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-diag-'));
    fs.writeFileSync(path.join(dir, 'whoami.exe'), '');
    env = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (key.toUpperCase() !== 'PATH' && key !== 'MXC_DIAG_CONSOLE') env[key] = value;
    }
    env.PATH = `${dir};${process.env.PATH}`;

    const whoami = execFileSync(whoamiPath, ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' });
    const sid = /"(S-[\d-]+)"/.exec(whoami)?.[1];
    assert.ok(sid, whoami);
    sidPipe = `\\\\.\\pipe\\mxc-diagnostics-${sid}`;
  });

  after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  /** Runs `script` in a fresh Node process with launches recorded; it fails by throwing. */
  function runChild(script: string, extraEnv: NodeJS.ProcessEnv = {}): void {
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', recordLaunches + script], {
      encoding: 'utf8', timeout: 30_000, env: { ...env, ...extraEnv },
    });
    assert.ifError(result.error);
    assert.strictEqual(result.status, 0, result.stderr);
    assert.strictEqual(result.stderr, '');
  }

  for (const entry of ['v1/index.js', 'v1/dev/index.js']) {
    for (const enabled of [false, true]) {
      it(`importing ${entry} with diagnostics ${enabled ? 'on' : 'off'} starts no process`, () => {
        const url = new URL(`../../src/${entry}`, import.meta.url).href;
        runChild(`
          await import(${JSON.stringify(url)});
          const check = () => {
            if (launches.length) throw new Error('importing the SDK started: ' + describeLaunches());
          };
          check();
          // Also catch work the import schedules for later.
          process.once('exit', check);
        `, enabled ? { MXC_DIAG_CONSOLE: '1' } : {});
      });
    }
  }

  it('the first log looks up the SID once, in the background, and later logs reach the pipe', () => {
    runChild(`
      import net from 'node:net';
      let received = '';
      const server = net.createServer(socket => socket.on('data', data => { received += data; }));
      await new Promise((resolve, reject) => server.listen(process.env.TEST_PIPE, resolve).on('error', reject));
      const { diagLog, diagClose } = await import(${JSON.stringify(diagnosticUrl)});

      diagLog('first');
      const [lookup] = launches;
      if (launches.length !== 1 || lookup.file.toLowerCase() !== process.env.WHOAMI.toLowerCase()) {
        throw new Error('expected one launch of ' + process.env.WHOAMI + ', got: ' + describeLaunches());
      }
      // A synchronous API would hold up the caller's event loop.
      if (lookup.name !== 'execFile' && lookup.name !== 'spawn') {
        throw new Error('the lookup blocks the caller: ' + describeLaunches());
      }

      for (let i = 0; !received.includes('"[SDK] ready"'); i++) {
        if (i === 100) throw new Error('no message reached ' + process.env.TEST_PIPE);
        diagLog('ready');
        await sleep(50);
      }
      diagClose();
      server.close();
      if (launches.length !== 1) throw new Error('later logs started: ' + describeLaunches());
    `, { MXC_DIAG_CONSOLE: '1', TEST_PIPE: sidPipe, WHOAMI: whoamiPath });
  });

  it('closing before the lookup finishes stops it and leaves the pipe unopened', () => {
    runChild(slowLookup + `
      import net from 'node:net';
      import { once } from 'node:events';
      // A stopped lookup falls back to the name without the SID.
      let connected = false;
      const server = net.createServer(() => { connected = true; });
      await new Promise((resolve, reject) => server.listen(process.env.TEST_PIPE, resolve).on('error', reject));
      const { diagLog, diagClose } = await import(${JSON.stringify(diagnosticUrl)});

      diagLog('first');
      diagClose();
      const lookup = launches[0]?.result;
      if (!lookup?.killed) throw new Error('diagClose() left the lookup running');
      await once(lookup, 'close');
      await sleep(200);
      diagLog('after close');
      await sleep(200);
      server.close();
      if (connected) throw new Error('connected to ' + process.env.TEST_PIPE + ' after diagClose()');
      if (launches.length > 1) throw new Error('logs after diagClose() started: ' + describeLaunches());
    `, { MXC_DIAG_CONSOLE: '1', TEST_PIPE: '\\\\.\\pipe\\mxc-diagnostics' });
  });

  it('a pending lookup does not keep the process alive', () => {
    runChild(slowLookup + `
      const { diagLog } = await import(${JSON.stringify(diagnosticUrl)});

      diagLog('first');
      const lookup = launches[0]?.result;
      process.once('exit', () => {
        // Had the process waited for the lookup, the 3 s timeout would have killed it by now.
        const running = lookup?.exitCode === null && lookup.signalCode === null && !lookup.killed;
        lookup?.kill?.();
        if (!running) throw new Error('the process waited for the lookup to end');
      });
    `, { MXC_DIAG_CONSOLE: '1' });
  });
});
