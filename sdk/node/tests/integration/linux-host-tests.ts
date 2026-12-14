// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

export function linuxHostTestsEnabled(): boolean
{
  const optedIn = process.env.MXC_PLATFORM_SUPPORT_HOST_TESTS === '1';
  if (process.platform === 'linux' && optedIn && process.geteuid?.() === 0)
  {
    return true;
  }

  console.error('SKIP: Linux platform-support tests require MXC_PLATFORM_SUPPORT_HOST_TESTS=1 and root on Linux.');
  return false;
}
