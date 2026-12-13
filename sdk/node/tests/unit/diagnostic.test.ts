// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { it } from 'node:test';
import assert from 'node:assert';
import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

it('diagnostics never run a whoami found on PATH', { skip: process.platform !== 'win32' }, () => {
  // Stands in for e.g. Git for Windows' usr\bin\whoami.exe ahead of System32.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-diag-'));
  try {
    const marker = path.join(dir, 'ran.txt');
    fs.writeFileSync(path.join(dir, 'whoami.cmd'), `@echo ran> "${marker}"\r\n@echo whoami from PATH 1>&2\r\n`);
    const env: NodeJS.ProcessEnv = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (key.toUpperCase() !== 'PATH' && key !== 'MXC_DIAG_CONSOLE') env[key] = value;
    }
    env.PATH = `${dir};${process.env.PATH}`;

    const v1Url = new URL('../../src/v1/index.js', import.meta.url).href;
    const imported = spawnSync(process.execPath, ['--input-type=module', '-e', `
      await import(${JSON.stringify(v1Url)});
    `], { encoding: 'utf8', env, timeout: 30_000 });
    assert.ifError(imported.error);
    assert.strictEqual(imported.status, 0, imported.stderr);
    assert.strictEqual(imported.stderr, '');
    assert.ok(!fs.existsSync(marker), 'importing the SDK ran whoami from PATH');

    // With diagnostics on, the SDK must still find the user's SID for the pipe name.
    const whoami = execFileSync(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'whoami.exe'),
      ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' });
    const sid = /"(S-[\d-]+)"/.exec(whoami)?.[1];
    assert.ok(sid, whoami);
    const diagnosticUrl = new URL('../../src/diagnostic.js', import.meta.url).href;
    const logged = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import net from 'node:net';
      import { diagLog, diagClose } from ${JSON.stringify(diagnosticUrl)};
      let connected = false;
      const server = net.createServer(() => { connected = true; });
      await new Promise((resolve, reject) => server.listen(process.env.TEST_PIPE, resolve).on('error', reject));
      diagLog('x');
      await new Promise(resolve => setTimeout(resolve, 500));
      diagClose();
      server.close();
      if (!connected) throw new Error('no connection to ' + process.env.TEST_PIPE);
    `], {
      encoding: 'utf8', timeout: 30_000,
      env: { ...env, MXC_DIAG_CONSOLE: '1', TEST_PIPE: `\\\\.\\pipe\\mxc-diagnostics-${sid}` },
    });
    assert.ifError(logged.error);
    assert.strictEqual(logged.status, 0, logged.stderr);
    assert.strictEqual(logged.stderr, '');
    assert.ok(!fs.existsSync(marker), 'logging ran whoami from PATH');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
