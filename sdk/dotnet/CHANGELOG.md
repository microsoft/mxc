# Changelog

> **Audience:** MXC consumers

All notable changes to `Microsoft.Mxc.Sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- `MxcContainer.Spawn` / `SpawnAsync` and `MxcLifecycle.SpawnInContainer` /
  `SpawnInContainerAsync` expose a writable `StandardInput` for WSLC. Disposing
  it gives the command end-of-file, and waiting before taking it also gives the
  command end-of-file. `Run` and `RunInContainer` continue giving the command
  end-of-file. Killing a WSLC `SpawnInContainer` command that is still running,
  or reaching its timeout, deletes its container about a minute later, because
  MXC does not signal a WSLC process that has stdin.
- The managed V1 facade uses `MxcContainer` with `ContainerRequest` for
  complete requests, and `MxcLifecycle` with typed `ProvisionRequest`,
  `LifecycleContainmentKind`, `ContainerId`, and `ExecutionRequest` for
  persistent container operations.
  Provisioning selects its backend through the SDK-owned provision request;
  creation requests use the closed `Containment` choices.
- The injectable runner and lifecycle adapters are internal implementation and
  test seams, not part of the consumer API.
- `MxcLifecycle.ExecuteInContainerAttached` remains a private helper that
  forwards to the native attached-execution API; it is not publicly exposed.

### Fixed

- The SDK no longer prints a "Falling back to the default loader" warning when
  the host has already registered its own native library resolver for the SDK
  assembly. The host's resolver stays in use, as before.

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
  its policy warnings in `ProvisionResult.Warnings`, and deprovisioning deletes
  it. Deprovisioning a sandbox whose proxy or network can't be deleted fails
  with `backend_error` and can be retried. Bridged containers, in create-and-run
  execution and container lifecycle operations, now reach TCP services on
  Windows `127.0.0.1` at `host.wslc.internal` on WSL 3.0.5 or later. See
  [built-in proxy](../../docs/backends/wslc/wslc-state-aware.md#built-in-proxy).

- `MxcProcess.Kill`, `Dispose`, `Warnings`, and `OutputMetadata` return at once
  when a wait has already seen the process exit, or killed it at its timeout,
  and is finishing its cleanup, and cancelling `WaitAsync` returns at once
  during that cleanup. For a WSLC command that left a large amount of stdin
  unread, the cleanup can take about a minute. During it, `Kill` does nothing,
  `Warnings` returns the warnings from before the cleanup, `OutputMetadata` is
  null, and `TryGetExitCode` returns `false` for a process killed at its
  timeout. A `Dispose` during it releases the process when the cleanup
  completes, before the wait returns, without waiting for output a descendant
  process still holds open.

### Security

- On Windows, Release builds no longer search `PATH` or the working directory
  for `mxc_ffi`. On every platform, `MXC_FFI_DIR` and the checkout
  `src/target` search are Debug-only, and `MXC_FFI_DIR` must be an absolute
  path.

Entries below describe historical release APIs, not the current V1 surface.

## [0.9.0]

The state-aware lifecycle surface shipped in 0.8.0 was incomplete: it could
provision only a single implicit backend, and several phases had no way to
carry per-phase policy. Completing it required changing signatures that 0.8.0
had already published, so **the next release must be a minor bump (0.9.0), not
a 0.8.x patch**. Package versions are bumped in a dedicated release PR (see
"Update package versions to 0.8.0", #1006), not here.

### Added

- WSLC state-aware `ExecInSandbox` and `ExecInSandboxAsync` now return native
  stdout/stderr streams, typed timeout results, and process termination through
  the same `MxcSandboxProcess` surface as IsolationSession. WSLC does not expose
  stdin because its SDK has no process-input API.

### Removed

- `MxcSandboxProcess.WaitBlocking()` is no longer public. It bypassed the
  managed policy deadline, so calling it directly granted the workload a second
  full timeout budget (see "Fixed" below). Use `Wait()` / `WaitAsync()`, which
  enforce the deadline.
- `StartSandboxOptions` is replaced by `LifecycleOptions`, which every
  non-provision phase now shares.

### Changed (breaking)

- `MxcLifecycle.ProvisionSandbox` takes the backend as a required leading
  `LifecycleBackend` argument, and its options parameter widened from
  `ProvisionSandboxOptions` to the abstract `ProvisionOptions`.
  `ProvisionSandboxOptions` still exists and now derives from that base, so
  object initializers are unchanged — add the containment argument:

  ```csharp
  // 0.8.0
  MxcLifecycle.ProvisionSandbox(new ProvisionSandboxOptions { … });
  // 0.9.0
  MxcLifecycle.ProvisionSandbox(
      LifecycleBackend.IsolationSession,
      new ProvisionSandboxOptions { … });
  ```

- `StartSandbox`, `StopSandbox`, `DeprovisionSandbox`, and `ExecInSandbox`
  accept an optional trailing options argument. Source-compatible; existing
  call sites keep compiling. Because adding a parameter changes the emitted
  method signature, assemblies compiled against 0.8.0 must be recompiled
  rather than dropped in place.
- Non-exec phases reject `StateAwareExecOptions` instead of ignoring exec-only
  fields. Use `LifecycleOptions`.

### Deprecated

- `SandboxPolicy.CaptureDenials` now reports **MXC0001**. It is honored only by
  the compatibility overloads, which relocate it onto
  `ProcessContainerContainment.CaptureDenials`; the
  `Run(SandboxRequest)` / `Spawn(SandboxRequest)` paths ignore it. Set
  `ProcessContainerContainment.CaptureDenials` instead. Removed in 1.0.

### Fixed

- `Wait()` / `WaitAsync()` no longer grant a second full timeout budget. Once
  the managed deadline elapsed, the wait delegated to the native blocking wait,
  which takes no deadline and re-applies the policy timeout as a duration from
  that call — so a 1000 ms timeout could take ~2000 ms to return, with the
  control lock held throughout. The deadline path now terminates the workload
  and reaps it, reporting `TimedOut`.
- Malformed lifecycle sandbox ids are classified as `MalformedId` rather than
  `UnsupportedContainment` (an id with an empty prefix, such as `":payload"`)
  or throwing `NullReferenceException` (`default(SandboxId)`), matching the
  native parser.
