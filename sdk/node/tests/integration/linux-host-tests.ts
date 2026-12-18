// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

export function linuxHostTestsEnabled(): boolean
{
  const optedIn = process.env.ENABLE_HOST_CHANGING_TESTS === '1';
  if (process.platform === 'linux' && optedIn && process.geteuid?.() === 0)
  {
    return true;
  }

  console.error('SKIP: Linux platform-support tests require ENABLE_HOST_CHANGING_TESTS=1 and root on Linux.');
  return false;
}
