// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const { stripVTControlCharacters } = require('node:util');
const [ptyPath, pwsh, wxc, summary, answer, ...args] = process.argv.slice(2);
const prompt = 'MXC will run this test once with sandbox restrictions relaxed, then rerun it under the generated policy. The first run may read or change files the policy would block. Continue? [y/N]';

// Keep stdin and stderr on a private terminal, and keep the JSON summary off it.
const command = '$a = ConvertFrom-Json $env:GEN_TEST_ARGS; & $env:GEN_TEST_EXE @a > $env:GEN_TEST_SUMMARY; exit $LASTEXITCODE';
const terminal = require(ptyPath).spawn(pwsh, ['-NoProfile', '-NonInteractive', '-Command', command], {
  cols: 400, rows: 30,
  env: { ...process.env, GEN_TEST_EXE: wxc, GEN_TEST_ARGS: JSON.stringify(args), GEN_TEST_SUMMARY: summary },
});
let transcript = '';
let answered = false;
terminal.onData(data => {
  transcript += data;
  if (!answered && stripVTControlCharacters(transcript).includes(prompt)) {
    answered = true;
    terminal.write(answer + '\r');
  }
});
const timeout = setTimeout(() => {
  terminal.kill();
  console.error('Timed out waiting for the generation command:', stripVTControlCharacters(transcript));
  process.exit(1);
}, 120_000);
terminal.onExit(({ exitCode }) => {
  clearTimeout(timeout);
  console.error(stripVTControlCharacters(transcript));
  if (!answered) console.error('The expected permissive-run prompt was not shown.');
  process.exit(answered ? exitCode : 1);
});
