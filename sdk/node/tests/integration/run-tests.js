import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';

const files = readdirSync('dist', { recursive: true })
  .filter(f => f.endsWith('.test.js'))
  .map(f => join('dist', f));

if (!files.length) {
  console.error('No test files found in dist/');
  process.exit(1);
}

execFileSync(process.execPath, [
  '--test', '--test-reporter', 'spec', '--test-force-exit', '--test-concurrency=1', ...files
], { stdio: 'inherit' });
