// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

export function linuxHostTestsEnabled(): boolean
{
  const ci = process.env.GITHUB_ACTIONS === 'true' || process.env.TF_BUILD === 'True';
  if (process.platform === 'linux' && ci && process.geteuid?.() === 0)
  {
    return true;
  }

  console.error('SKIP: Linux platform-support tests change the host and require root in CI.');
  return false;
}
