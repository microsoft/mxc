# Changelog

> **Audience:** MXC consumers

All notable changes to `@microsoft/mxc-sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `spawnWithPty` supports ProcessContainer requests.

### Changed

- `spawn` and `spawnInContainer` expose a writable `standardInput` for WSLC.
  Ending it gives the command end-of-file, and waiting ends an untaken stdin.
  `run` and `runInContainer` continue giving the command end-of-file. Killing a
  WSLC `spawnInContainer` command that is still running, or reaching its
  timeout, deletes its container about a minute later, because MXC does not
  signal a WSLC process that has stdin.
- Public operations, request/result types, discovery, and telemetry are
  exported only from `@microsoft/mxc-sdk/v1`.
- Creation uses `ContainerRequest` with Promise-returning `run` or `spawn`.
  Persistent operations use `provisionContainer`,
  `startContainer`, `stopContainer`, and `deprovisionContainer`.
  Use Promise-returning `spawnInContainer` for live execution or
  `runInContainer` for captured output in an existing container.
- Each operation takes its own options type. PTY operations take initial
  dimensions in those options and return SDK-owned terminal process handles.
- Backend discovery uses in-process `getAvailableBackends()` and returns
  `AvailableBackend[]`, including tiers, capabilities, and warnings.
- Telemetry consent uses `getTelemetryConsentStatus`,
  `requestTelemetryConsent`, and `withdrawTelemetryConsent`.
  Status queries return `TelemetryConsentStatus`.

### Fixed

- The SDK finds its executables and native library under Electron's
  `app.asar.unpacked`, including through `MXC_BIN_DIR`. Only paths inside an
  `.asar` archive are refused.

- Importing the SDK on Windows no longer runs `whoami`, so a different
  `whoami` earlier in `PATH` (such as Git for Windows' `usr\bin`) no longer
  prints errors to the host's stderr. With `MXC_DIAG_CONSOLE` enabled, the SDK
  runs `%SystemRoot%\System32\whoami.exe` rather than the first `whoami` on
  `PATH`.

- ProcessContainer rejects filesystem policy paths that are not fully qualified
  Windows paths, including relative denies that could leave files accessible
  through broader grants. This applies to all supported contracts and SDK V1,
  including dry runs. Policy paths are not resolved against `process.cwd`.
  See [filesystem policy](../../docs/schema.md#filesystem-policy).

- WSLC container lifecycle sandboxes with bridged networking each join a
  network of their own, so a sandbox can no longer connect to another
  sandbox's container address in the same session. Mapped ports stay
  reachable from other containers in the session, and outbound access, DNS,
  and port mappings from Windows are unchanged. A session now holds at most
  256 bridged sandboxes, a sandbox can't reach hosts at addresses in its
  session's networks (allocated from `10.231.0.0/16`), and bridged sandboxes
  need WSL 3.0.5. See
  [bridged networking](../../docs/backends/wslc/wslc-state-aware.md#bridged-networking).

- WSLC container lifecycle sandboxes accept the network policies create-and-run
  execution filters with the built-in proxy: mixed `egress`, `ingress`, and
  `hostLoopback` defaults, TCP egress CIDR and port rules, and port mappings on
  an otherwise isolated sandbox. Provisioning one creates the proxy and returns
  its policy warnings in `ProvisionResult.warnings`, and deprovisioning deletes
  it. Deprovisioning a sandbox whose proxy or network can't be deleted fails
  with `backend_error` and can be retried. Bridged containers, in create-and-run
  execution and container lifecycle operations, now reach TCP services on
  Windows `127.0.0.1` at `host.wslc.internal` on WSL 3.0.5 or later. See
  [built-in proxy](../../docs/backends/wslc/wslc-state-aware.md#built-in-proxy).

- Reading a process's `warnings` or output metadata no longer corrupts the
  native heap and crashes Node when the native side returns a value.

- On macOS, `getPlatformSupport()` retries after the native probe fails
  instead of reporting Seatbelt as unsupported for the rest of the process.

### Security

- `MXC_FFI_DIR` must be a fully qualified path; any other value fails native
  library loading. Any other `MXC_BIN_DIR` is ignored. On Windows, root-relative
  (`\dir`) and drive-relative (`C:dir`) paths are not fully qualified.

Entries below describe historical release APIs, not the current V1 surface.

## [0.9.0]

### Changed (breaking)

- Raised the raw exact-contract support floor to `0.9.0-alpha`; raw configs
  declaring earlier published alpha contracts are now rejected as unsupported.
- Removed `SandboxSpawnOptions.allowTestingFeatures` and its CLI forwarding.
  The `network.proxy.builtinTestServer` wire form it enabled was retired;
  use a caller-managed `runtimeConfig.networkProxy` with directional policy.

### Added

- Stable IsolationSession and WSLC one-shot and state-aware backends under the
  exact `0.9.0-alpha` contract. Neither backend requires
  `{ experimental: true }`.
- State-aware provision, start, stop, and deprovision calls run in-process
  through `mxc_ffi` rather than spawning `wxc-exec`.
- Native live, buffered, and dry-run exec support for IsolationSession and
  WSLC. WSLC exposes stdout/stderr, waiting, timeout, and cancellation, but no
  stdin because the WSLC SDK has no process-input API.
- Telemetry consent APIs: `queryTelemetryConsentAsync`,
  `requestTelemetryConsent`, and `withdrawTelemetryConsentAsync`. Applications
  supply the consent presenter; MXC persists its own user decision and applies
  administrative policy as an additional restriction.

### Changed (breaking)

- `execInSandbox` and `execInSandboxAsync` accept only sandbox ids whose
  backends expose native piped exec streams. Windows Sandbox remains available
  for provision, start, stop, and deprovision, but Node no longer exposes exec
  dry-run for a backend it cannot execute through those APIs.
- The minimum supported Node.js version is 24. On Windows, native stdio
  requires Node.js 24.21.0 or later within the Node.js 24 release line, or
  Node.js 26.8.0 or later. Node.js 26.8.0 or later is recommended.

## [0.7.0]

### Added (additive — no breaking changes)

- `getPlatformSupport()` now reports `uiCapabilities` on Windows when the
  native probe can determine which UI restrictions the host can enforce.
- **State-aware lifecycle support for `windows_sandbox`** (Windows-only,
  still experimental — every call must pass `{ experimental: true }`).
  The new `WindowsSandboxProvisionConfig` / `WindowsSandboxStartConfig` /
  `WindowsSandboxExecConfig` / `WindowsSandboxStopConfig` /
  `WindowsSandboxDeprovisionConfig` types are exported via
  `state-aware-types`; `provisionSandbox('windows_sandbox', …)` mints a
  `wsb:<8-hex>` sandboxId that the rest of the lifecycle (`startSandbox`
  / `execInSandbox` / `execInSandboxAsync` / `stopSandbox` /
  `deprovisionSandbox`) routes to the new host-side daemon. Filesystem
  policy (`readwritePaths` / `readonlyPaths` / `deniedPaths`) is honored
  at provision and is immutable thereafter; `network` / `ui` / Entra
  `user` bundles are not honored on this backend. See
  [`docs/backends/windows-sandbox/windows-sandbox.md`](../../docs/backends/windows-sandbox/windows-sandbox.md)
  for the full per-phase config matrix.

### Changed

- One-shot `windows_sandbox` calls now launch a fresh disposable VM per
  invocation instead of reusing a long-lived warm VM. Every call emits
  a one-line stderr WARNING calling out the model change and pointing at
  the state-aware lifecycle for warm reuse; set
  `WXC_WSB_ACK_ONESHOT_FRESH_VM=1` in the environment to suppress the
  warning after auditing. The legacy `experimental.windows_sandbox`
  `idleTimeoutMs` / `daemonPipeName` fields are still accepted by the
  parser for back-compat but no longer have any effect; setting them to
  a non-default value also emits a stderr WARNING.

## [0.3.0]

### ⚠️ Breaking changes

- **Network policy is now deny-by-default.** `wxc-exec` is the trust boundary
  and falls back to `block` whenever `network.defaultPolicy` is omitted,
  regardless of the declared schema version. Callers that previously relied on
  the implicit `allow` default must now set `defaultPolicy: 'allow'`
  explicitly (or accept the deny default and grant specific hosts via
  `allowedHosts`).
- The new `0.6.0-alpha` schema documents the new default; `0.5.0-alpha` and
  the stable `0.4.0-alpha` schemas are unchanged, but the Rust parser still
  applies deny-by-default to them at the trust boundary.

## [0.2.0]

### ⚠️ Breaking changes

- **Pure ESM.** The package is now published as ECMAScript Modules only
  (`"type": "module"` with an `exports` map and no CommonJS build).
  - CommonJS consumers can no longer use synchronous `require('@microsoft/mxc-sdk')`.
    Switch to `await import('@microsoft/mxc-sdk')` from a CJS context, or move
    your project to ESM.
  - TypeScript consumers should set `"module": "NodeNext"` (or `"ESNext"`) and
    `"moduleResolution": "NodeNext"` (or `"Bundler"`) to resolve the package's
    types via the `exports` conditions map.
- **Minimum Node.js version raised to 18.0.0.** Node 16 reached end-of-life in
  September 2023 and is no longer supported.
- The redundant `"main"` field has been removed from `package.json`. Resolution
  goes through the `"exports"` map.

### Added

- `"exports"` map exposing the package root and `./package.json` (the latter
  required for tooling that does `require.resolve('@microsoft/mxc-sdk/package.json')`).
- Source maps and declaration maps are now shipped alongside the JavaScript
  output for better consumer debugging and go-to-definition.

## [0.1.8]

Last CommonJS release. See git history for prior changes.
