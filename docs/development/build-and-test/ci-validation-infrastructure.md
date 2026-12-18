# Validation (E2E) test infrastructure

> **Audience:** MXC developers

How MXC runs its backend end-to-end suites across real operating systems, what
each job covers today, and what to change when you need to add, remove, or
retire something.

This document describes the GitHub Actions validation matrix and CI-only Linux
platform-support tests.  Other PR-time build/lint/SDK validation is covered by
[`pull-requests.md`](pull-requests.md); the individual local test scripts are documented in
[`tests/scripts/README.md`](../../../tests/scripts/README.md).
Offline TLS fixture coverage in GitHub Actions and Azure build/SDK jobs is
also noted below.

Linux CI covers Ubuntu 24.04 and 26.04: x64/ARM64 builds and x64 .NET, Node SDK,
and LXC E2E tests. Shared binaries are published only from Ubuntu 24.04 to
preserve compatibility with the older supported host.

## At a glance

- Validation tests **never build from source**. They download the artifacts
  produced by `Build.Windows.Job.yml` / `Build.Linux.Job.yml` /
  `Build.MacOS.Job.yml`, and for ProcessContainer, IsolationSession, WSLC,
  and MicroVM the Windows SDK bundle from `Package.WindowsSdk.TestBundle.Job.yml`,
  in the same workflow run, so what gets tested is exactly what got built.

- The matrix is **declarative**. `scripts/ci/validation-test-matrix.json` is the
  only file you edit to change *what runs where*;
  `scripts/ci/resolve-validation-test-matrix.mjs` validates it and expands a
  plan into GitHub Actions matrices.
- Validation runs **on a schedule, not on PRs**.

### Offline TLS fixtures

W365 fixtures run against loopback TLS services. In GitHub Actions,
`W365.Fixture.Test.Job.yml` runs native engine and execution-example coverage
independently of binary production on Windows x64/ARM64, Ubuntu 24.04 and 26.04
x64/ARM64, and macOS 15 ARM64. Both `Build.yml` and the scheduled validation
workflow call it after the feed check. It requires ten scenarios on Windows
and nine on Linux/macOS, including explicitly enabled ignored cases. Every
required case must be discovered and pass; failure, cancellation or skips fail
the aggregate. Packaging and backend validation do not wait for it; see
[required status checks](pull-requests.md#required-status-checks).

Windows covers fresh executor processes and console input. Its independent
release workspace suites also retain their W365 cases. Azure runs native
fixtures in Windows/Linux x64 and macOS ARM64 build jobs, not cross-compiled
ARM64 jobs. The .NET and Node suites cover public Dev JSON APIs.

Rust, Node and .NET services listen on IPv4 and IPv6 loopback at one port and
verify certificate trust and the `localhost` hostname through both families.
Both .NET target frameworks execute the TLS checks. Fixtures need no live
tenant and do not establish live-service compatibility.

Native fixtures require `test-support` and the OpenSSL CLI on `PATH` or selected
by `MXC_W365_TEST_OPENSSL`. Libraries, executors and examples use isolated Cargo
output directories; they never replace shipping artifacts. Native debug jobs
cache `src/target/w365-fixture` separately from production output.

For Windows Node integration, `W365.Node.Fixture.Build.Job.yml` builds one
same-run Debug `test-support` DLL on `windows-latest`. Both Node versions use
`run-w365-node-fixture.ps1 -NativeDirectory` with that DLL; an unsuccessful
producer or missing library fails the job without rebuilding. Rerun the whole
workflow to recreate missing artifacts. Unix lanes retain native compilation.
The helper's `-BuildOnly` mode produces the isolated library; its default mode
still builds and runs fixtures locally and in Azure.

Run `node --test scripts/tests/w365-fixtures.test.js` for workflow and result-gate
regressions, also required by repository-consistency CI. See the
[W365 backend guide](../../backends/w365agents/w365agents-backend.md#offline-functional-fixtures)
for local fixture commands.

### Shared Windows builds

`Build.Windows.Shared.Job.yml` produces one Cargo snapshot per native
architecture. Artifact validation and the unfiltered release workspace suites
restore it before invoking Cargo. The suites build their module-lifetime example,
require its DLL and PDB, then run the x64 minimal-feature NVX gate. Unsuccessful
production results fail the workspace aggregate even with retained artifacts.
The x64 producer regenerates `hyperlight-host` assets after restoring dependencies
so warm caches do not leave missing surrogate files.

Workspace and artifact consumers keep separate target-scoped caches of compiled
external dependencies, not workspace crates or test executables. They restore
these before the production snapshot to retain test-only and minimal-feature
dependency variants. Packaged-crate verification extracts source separately
while retaining Cargo's workspace output directory.

Snapshots live one day. The Zstandard-compressed PAX archive preserves source
and build-output timestamps; its JSON metadata binds it to a SHA-256 checksum.
Restore validates the checksum and matching Git inputs before extracting.
It restores watched Git timestamps only for matching contents, never replacing
Git references or configuration. Upload does not recompress the archive.

Run `node --test scripts/tests/cargo-build-snapshot.test.js`; `tar` must support
Zstandard. The regression requires Cargo to reuse a restored build and checks
that a mismatched checkout or corrupt archive is rejected before overwriting
source or Git inputs. Repository-consistency CI runs it as well.

## Moving parts

| File | Role |
|------|------|
| `.github/workflows/Validation.Tests.Scheduled.yml` | Scheduled entry point. Builds artifacts, then calls the matrix job. |
| `.github/workflows/Validation.Tests.Matrix.Job.yml` | `workflow_call`-only. Resolves the plan and runs the per-family test jobs. |
| `.github/workflows/W365.Fixture.Test.Job.yml` | `workflow_call`-only. Runs native W365 loopback TLS fixtures independently of binary production and aggregates the host results. |
| `.github/workflows/Test.Windows.Job.yml` | `workflow_call`-only. Builds and runs the unfiltered Windows release workspace suites on x64 and ARM64 independently of artifact production. Called by PR and scheduled workflows. |
| `.github/workflows/Build.Windows.Shared.Job.yml` | Builds the production Windows workspace once per architecture and publishes a same-run Cargo snapshot consumed by Windows artifact validation and workspace tests. |
| `scripts/ci/cargo-build-snapshot.ps1` | Transfers tracked sources, native/host release outputs, and Cargo fingerprints in a compressed PAX archive with checksum-bound metadata. Validates before a single extraction and restores watched Git timestamps only when their contents match, without copying Git references or configuration. |
| `.github/workflows/Package.WindowsSdk.TestBundle.Job.yml` | `workflow_call`-only. Builds the Windows SDK test bundle natively on x64 and arm64 and uploads it as `windows-sdk-test-bundle-<target>`. |
| `scripts/ci/build-windows-sdk-test-bundle.ps1` | Builds the IsolationSession, ProcessContainer, and WSLC SDK test payloads and checks that each payload discovers its tests. |
| `scripts/ci/stage-isolation-session-test-helpers.ps1` | Inspects staged suites and copies the known helpers they dot-source; a required helper missing from the selected checkout fails packaging. |
| `scripts/ci/stage-nvx-validation-tests.ps1` | Stages the compiled Windows x64 SDK MicroVM tests, checks required test discovery, and verifies Microsoft signatures and integrity of the staged runtime without starting a VM. |
| `scripts/ci/Invoke-CratePackage.ps1 -VerifyMicrovmTests` | Extracts the `mxc-sdk` archive, requires its seven MicroVM fixtures, compiles `nvx_e2e`, and runs host-only signature and integrity validation with `microvm` on Windows x64. |
| `scripts/ci/validation-test-matrix.json` | The matrix: OS versions, backends, triggers, job staggering. |
| `scripts/ci/resolve-validation-test-matrix.mjs` | Matrix validator + plan expander. Emits the GitHub Actions matrices. |
| `scripts/ci/prepare-windows-host.ps1` | Per-backend Windows host preparation / prerequisite assertions, plus the `winget` repair and the workload-tooling install. Runs in Windows PowerShell, because it installs the `pwsh` the steps after it use. |
| `scripts/ci/prepare-linux-host.sh` | Per-backend Linux package install and service startup (distro-aware), plus the workload-interpreter inventory. |
| `scripts/ci/bwrap-root-ids.py` | Prepares and restores root UID/GID ranges and optional LXC mappings on disposable CI hosts. |
| `scripts/ci/prepare-macos-host.sh` | Per-backend macOS host preparation / prerequisite assertions. |
| `scripts/ci/run_backend_validation_tests.ps1` | Windows dispatcher: backend id → existing backend suite. Also points `TEMP` at the directory CI passes as `-TempDirectory`, so logs get collected. |
| `scripts/ci/run_backend_validation_tests.sh` | Linux/macOS dispatcher: backend id → existing backend suite. |

### Flow

```
Validation.Tests.Scheduled.yml
  └─ dependency-feed-check
      ├─ windows-build             →  Build.Windows.Shared.Job.yml (shared Cargo snapshot)
      │    ├─ windows              →  Build.Windows.Job.yml (validate and upload artifacts)
      │    └─ windows-workspace-tests → Test.Windows.Job.yml (parallel release suites)
      ├─ linux / macos             →  Build.*.Job.yml (upload artifacts)
      ├─ w365-fixture-tests        →  W365.Fixture.Test.Job.yml (parallel debug suites)
      ├─ windows-sdk-bundle         →  Package.WindowsSdk.TestBundle.Job.yml  (upload bundle)
      └─ test-nightly / test-weekly →  Validation.Tests.Matrix.Job.yml
            └─ resolve  →  resolve-validation-test-matrix.mjs --plan <plan>
                 ├─ windows job (matrix) → download artifact (+ SDK bundle for process/isolation-session/wslc) → prepare-windows-host.ps1 → run_backend_validation_tests.ps1
                 ├─ linux   job (matrix) → download artifact → prepare-linux-host.sh   → run_backend_validation_tests.sh
                 └─ macos   job (matrix) → download artifact → prepare-macos-host.sh  → run_backend_validation_tests.sh
```

An entry point **must** build the artifacts before calling the matrix job — the
test jobs only ever `download-artifact`.

## Jobs

### `Validation.Tests.Scheduled.yml` — "Scheduled Validation Tests"

| Job | What it does |
|-----|--------------|
| `dependency-feed-check` | Resolves the locked crate graph through the public `MxcDependencies` feed. Gates the builds. |
| `windows-build` | `Build.Windows.Shared.Job.yml` — x64 + arm64 production builds and same-run Cargo snapshots. Downstream jobs restore tracked source timestamps and release outputs before invoking Cargo. |
| `windows` | `Build.Windows.Job.yml` — restores shared builds, runs filesystem-probe tests and telemetry smoke tests, uploads `wxc-binaries-<target>` and the separate `telemetry-test-executor-<target>`. Then builds and checks the release `isolation-session-new-executor-<target>` for new-implementation command suites. Parallel telemetry-component jobs run default-feature release consent/policy tests. The `Windows validation` aggregate requires both groups to pass. The x64 release artifact also includes SDK MicroVM tests and the complete signed NVX bundle staged by `aci_edge_sandboxes`. |
| `windows-workspace-tests` | `Test.Windows.Job.yml` — requires the production build, then runs parallel x64 + arm64 unfiltered release workspace suites that build the module-lifetime fixture, with the required minimal-feature NVX module-lifetime scenario afterward. |
| `linux` | `Build.Linux.Job.yml` — x64 + arm64 release build, unit tests including Bubblewrap seccomp, argument generation, host tool lookup, version checks, and probe subprocess cleanup, native Bubblewrap filesystem-policy and denied-path masking suites, Bubblewrap SDK streaming/PTY tests, `wxc_e2e_tests`, Bubblewrap proxy-networking, workload-capability, and user-namespace-denial CLI tests, uploads `lxc-binaries-<target>`. |
| `macos` | `Build.MacOS.Job.yml` — arm64 release build, unit tests, Seatbelt SDK streaming/PTY tests, `wxc_e2e_tests`, uploads `mxc-binaries-aarch64-apple-darwin`. |
| `windows-sdk-bundle` | `Package.WindowsSdk.TestBundle.Job.yml` — uploads `windows-sdk-test-bundle-<target>` for x64 + arm64. |
| `test-nightly` | Calls the matrix job with `plan: nightly`. Runs on every schedule tick and on a `nightly` dispatch. |
| `test-weekly` | Calls the matrix job with `plan: weekly`. Runs only on the Sunday cron and on a `weekly` dispatch. |

Bubblewrap startup coverage injects network-rule installation failure in both
proxy-only and firewall-enforced modes. The scheduled CLI suite requires that
the workload never starts and the supervisor is reaped. The Linux build's
`streaming_bubblewrap` suite checks the setup diagnostic and absence of workload
file writes through SDK `run`, `spawn`, and `spawn_with_pty`.

### Bubblewrap lifecycle validation

The Linux build runs `streaming_bubblewrap` in strict mode on x64 and ARM64.
Scheduled validation runs the same shared scenarios from the staged
`mxc-filesystem-probe-tests` SDK library binary. Its three ignored entrypoints,
under `backend_modules::bubblewrap::common::identity::tests`, are:

| Entrypoint | Coverage |
|------------|----------|
| `unprivileged_sdk_wait_retires_the_namespace` | Namespace retirement, concurrent probes, fresh images and bounded drop. |
| `unprivileged_sdk_pidfd_policy_preserves_spawn` | Optional fallback, mandatory preparation, workload authorization and host-policy compatibility. |
| `unprivileged_sdk_pidfd_confirmation_failure_remains_an_error` | Persistent confirmation errors, late resource exhaustion and shared-TMPDIR isolation. |

**Prerequisites.** The dispatcher runs each entrypoint by exact name as an
unprivileged user with `MXC_BWRAP_TESTS_REQUIRE_EXECUTION=1`. The host needs
Bubblewrap, enabled unprivileged user namespaces, `/proc`, a shell and coreutils,
plus working seccomp notifications, pidfds, anonymous temporary files and sealed
memfds for resolver and fault-injection fixtures. Missing binaries, undiscovered tests
and unavailable prerequisites fail strict validation rather than skip coverage.
The observer and preload-constructor fixture are embedded in the SDK test
binaries. There is no observer sidecar to stage or chmod. Confirmation requires
a dynamically linked Bubblewrap whose loader permits the anonymous observer
library and a temporary filesystem that permits its executable mappings.
Staged execution requires neither a compiler nor development headers.

**Required assertions:**

- **Namespace retirement:** cancellation and launcher crashes must retire every
  descendant before terminal `wait()` returns, through both pipes and PTY.
  A descendant-held FIFO must report EOF immediately, without a grace period.
  Polling interrupted by `EINTR` must resume observation.

- **Admission:** failed preparation or authorization must reject startup without
  workload or preload-constructor writes, even when group termination is denied
  and caller positive-PID `kill` is fatal. Bubblewrap reads a complete filter
  from an unlinked file. Before authorization its shared position leaves only
  one byte readable, which Bubblewrap rejects as an incomplete instruction.
  Authorization rewinds the unchanged program without increasing its file size.
  An unrelated fork retaining descriptors cannot delay filter EOF.
  The final authorization is one readiness byte; a retained
  reader prevents SIGPIPE even after the child exits. A failed write must retain
  the gate writer through deferred launcher cleanup, because Bubblewrap also
  accepts gate EOF. A stopped namespace must reject that EOF even after the SDK
  process exits, without starting the workload or its preload constructor.
  No shell guard is required,
  and a separately granted PATH shell must work with `/bin/sh` denied.
  Startup must neither query pending signals nor restore a signal mask after
  publishing authorization, including when a concurrent waiter consumes a
  process-pending SIGPIPE. Caller-only fatal `socketpair` and `sendto` policies
  must preserve ordinary execution and confirmation.

- **Fallback versus failure:** denied observer execution
  (`EACCES`, `EPERM`, `ENOENT`, `ENOEXEC`, `SIGSYS`) and unavailable
  pidfd acquisition must preserve exit code 42, warn and leave confirmation
  false. A filesystem without anonymous temporary files must likewise preserve
  ordinary V1 execution without creating a named observer image or status file.
  A relocated SDK with a missing or nonexecutable sibling must retain
  confirmation. A previous sandbox must actually overwrite a writable sibling;
  that file must never execute or affect confirmation.
  Mandatory descriptor cleanup,
  timer and parent-death preparation failures must reject startup. Pidfd opening
  and subsequent timer disarm are acknowledged separately, so a fatal disarm
  cannot become optional fallback. Denying only `close_range`, unused memfd
  creation or image-sealing operations must preserve confirmation.

- **Host isolation:** fatal observer policies must not kill the SDK host or
  expose its copied memory. The observer clears the inherited environment,
  passes only its loader and control settings, and
  must not change descriptor flags before replacing SDK memory. Mapping and
  environment checks verify the fresh image. Dumpable-parent cases preserve
  the parent's dumpability with core limit 1, which also suppresses piped core
  collection. A prepared observer must survive the host's `SIGHUP`, `SIGINT`,
  `SIGQUIT` and `SIGTERM` handling without requiring a private process group.

- **Ownership and deadlines:** the owner retains process creation, channels and
  eventual reaping across suspended native calls. Startup must return within its
  deadline before held exec or timer operations are released; the released direct
  child must then be reaped. Pending preparation and deferred cleanup share an
  admission counter; suspended preparations retain capacity, and saturation fails with an
  explicit timeout. A batch of 32 suspended public spawns must return without
  creating more than 16 observers, reap them after release, and recover capacity.
  Prepared observers release capacity before network attachment or workload
  authorization: a seventeenth public spawn must succeed while sixteen healthy
  preparations are held at their authorization writes. Conversely, sixteen
  admitted observers suspended in native polling must retain deferred capacity
  after public wait times out, reject a seventeenth startup, and restore capacity
  only after release and actual reaping. Already-admitted work can enter deferred
  cleanup later; the threshold of sixteen prevents further admissions, not
  retention of those existing resources. Readiness is notification-driven, not
  fixed-interval polling. Killing an observer must report and reap its actual
  exit within two seconds while an unrelated fork still holds inherited
  descriptors. Dropping a probe blocked on its living caller must
  return within two seconds. Failed startup must also retain a launcher stopped
  beyond its two-second reap deadline, keep it unauthorized after resumption,
  and reap it after termination. If group termination fails, an already-exited
  launcher must not release a stopped namespace init. Retain the authorization
  writer until that namespace exits; if its PID is unknown, retain resources
  and capacity rather than authorize an unobserved namespace.
  An unprivileged failed startup shares one two-second deadline between
  launcher reaping and observer confirmation; the held-launcher and held-observer
  scenario must return within three seconds including startup overhead.
  Completion reporting must not panic when both futex wake and diagnostic
  writes are denied.

- **Image and terminal resources:** the SDK embeds its observer, writes an
  anonymous data file, closes its writable descriptor, and passes read-only
  library data to the approved Bubblewrap loader. It never executes a sibling
  path or gives a temporary file executable permissions. A fatal
  executable-temporary-file policy, default SIGXFSZ with `RLIMIT_FSIZE=4096`,
  and umask `0777` must preserve public V1 spawn and exit code 42. The file-size
  limit and an injected image-write `ENOSPC` must warn and leave confirmation
  false; the other two cases retain confirmation.
  The running image must have no writable alias. Concurrent launches must
  retain confirmation despite unrelated forks that do not exec.
  Replacing shared TMPDIR contents or TMPDIR itself must not replace the observer.
  Terminal wait must use preallocated resources when image creation, socketpair,
  polling or file-descriptor allocation is subsequently denied.

- **Confirmation errors:** injected `EPERM` or `SIGSYS` during observation after
  normal launcher exit or workload timeout must produce a persistent cleanup
  error through pipes and PTY, never an exit code, timeout result or confirmed
  tree. Root/watchdog timeouts must retain their V1 timeout result and error
  kind across repeated waits and exit polling when watchdog reaping fails.
  The support probe must report unsupported fatal policy safely rather than
  kill the test runner.

Build-time checks also compile the production C source without newer syscall
definitions and reject a dependency on glibc 2.38's C23 `strtol` symbol. The
embedded preload fixture has a successful control run before denied-startup
assertions. Linux source builds require a C11 compiler. Strict fixture compilation
uses `-Werror`; ordinary consumer builds report compiler warnings without making
them fatal.

Both the standalone bundle builder and the Azure two-branch package template use the shared helper stager. The Azure template loads it from its `self` checkout (`lock-check`), but resolves helper sources against the selected main or feature checkout. Older suites that do not dot-source `LoopbackAnchor.ps1` do not require or package it. Referencing suites must include it, including in the standalone builder's required-file check. Run `scripts/ci/test-isolation-session-test-helpers.ps1` for the offline staging regression checks.

The standalone bundle builder publishes the .NET tests for `net10.0`.
The Azure two-branch template evaluates the selected checkout's test project,
prefers `net10.0`, and falls back to `net8.0` for older branches. It fails if
neither framework is supported or project evaluation fails. Both builders
publish self-contained applications with the selected runtime, so validation
hosts need no installed .NET SDK or runtime. Runtime servicing requires
rebuilding the bundle.

Build artifacts are kept for 1 day — they exist only to feed these jobs. The
test jobs need the three builds; a failed SDK bundle fails the ProcessContainer,
IsolationSession, and WSLC jobs at their bundle download.

### `Validation.Tests.Matrix.Job.yml` — "Create Validation Test Matrix"

| Job | Runner | What it does |
|-----|--------|--------------|
| `resolve` | `ubuntu-latest` | Runs the resolver, emits one matrix per OS family plus `has_<family>` flags so an empty family is skipped rather than failing on an empty matrix. |
| `windows` | `A self-hosted 1ES Pool` | Download artifact (plus the SDK bundle for `process`, `isolation-session`, and `wslc`) → `prepare-windows-host.ps1 -Backend <backend id>` → `run_backend_validation_tests.ps1 -Backend <backend id>`. |
| `linux` | `A self-hosted 1ES Pool` | Download artifact → `prepare-linux-host.sh <backend id>` → `run_backend_validation_tests.sh <backend id>` (under `sudo` for LXC). |
| `macos` | GitHub-hosted `${{ matrix.runner }}` | Download artifact → `prepare-macos-host.sh <backend id>` → `chmod +x` → `run_backend_validation_tests.sh <backend id>`. |

LXC jobs temporarily configure unprivileged UID/GID mappings and restore the
original host configuration after testing, including when tests fail.

The mapping E2E exercises valid shifted maps, an identity GID map, a non-root
container UID mapped to host UID 0, and garbled native configuration.
Rejected cases must return an error without running the workload and retain a
stopped container.

Per-job display name: `<platform id>, <architecture>, <backend>` (macOS omits
the architecture). Job timeout 180 min; host prep 15 min (20 on Windows); the
test step 45 min on Linux, 120 for Windows IsolationSession, and 60 on other
Windows jobs and macOS, so a hung backend fails
while the log is still useful. Logs are
uploaded either way — see [Log collection](#log-collection).

## CI-only Linux platform-support tests

Linux Rust test jobs run the SDK and FFI suites without elevation, with
`MXC_PLATFORM_SUPPORT_HOST_TESTS=1` on the normal test command.
A temporary per-user LXC configuration uses the runner's subordinate UID/GID
ranges, and the SDK command runs in a delegated user scope.  The original
configuration and home permissions are restored when the command exits,
including on failure.
System-LXC networking fixtures remain in the privileged LXC E2E jobs.
The discovery fixture elevates itself and installs missing prerequisites once.
Each scenario hides the relevant backend or proxy executables in a private
mount namespace, while all available tools remain the real installed binaries.
Missing-package scenarios use private OverlayFS whiteouts so execution
actually returns `ENOENT`; Rust and .NET require the missing-tool diagnostic.
A separate `failed-lxc-probe` scenario deliberately returns `EACCES` and
requires the probe-failure diagnostic. All six scenarios remain distinct:
neither backend, Bubblewrap only, LXC only, both backends, missing proxy tools,
and failed LXC probing.
Exiting the scenario restores the original view without uninstalling packages,
changing host mounts or triggering replacement browser installations.
Test builds remain separate from published binary outputs.
The .NET Linux SDK test job also enables those package scenarios through its
existing test command.

Do not enable these tests on a development host.

## The catalog

`scripts/ci/validation-test-matrix.json` has two sections.

### `platforms`

Declares an OS image and, per architecture, the build it consumes, the host pool
it runs on, and **which backends that platform is capable of running in CI**. This is
a capability declaration, not a schedule.

| Field | Meaning |
|-------|---------|
| `id` | Stable key referenced by `triggers`. Also the value shown in job names. |
| `displayName` | Human label (emitted as `os_name`). |
| `family` | `windows` \| `linux` \| `macos` — selects the matrix job and the dispatcher. |
| `architectures.<x64\|arm64>.target` | Rust target triple. |
| `architectures.<…>.artifact` | Build artifact name to download. |
| `architectures.<…>.pool` | 1ES pool name (Windows/Linux). **An empty string means "declared but never scheduled"** — the entry stays documented but dormant. |
| `architectures.<…>.runner` | GitHub-hosted runner label (macOS only; required there). |
| `architectures.<…>.backends` | Backend ids this platform/arch can run. |

Current platforms:

| Platform id | Family | x64 pool | arm64 pool | Declared backends (x64) | Declared backends (arm64) |
|-------------|--------|----------|------------|--------------------------|------------|
| `windows-prerelease-process-container` | windows | `1es-mxc-windows-prerelease-t1-x64` | `1es-mxc-windows-prerelease-t1-arm64` | process, isolation-session, wslc, windows-sandbox, microvm | process, isolation-session |
| `windows-prerelease-isolation-session` | windows | `1es-mxc-e2e-win-prerelease-isolationsesh-x64` | `1es-mxc-e2e-win-prerelease-isosesh-arm64` | same as above | same as above |
| `windows-26h2` | windows | `1es-mxc-windows-26h2-pro-x64` | `1es-mxc-windows-26h2-pro-arm64` | process, isolation-session, wslc, windows-sandbox, microvm | process, isolation-session |
| `windows-prerelease-26h1` | windows | `1es-mxc-windows-prerelease-26h1-x64` | `1es-mxc-windows-prerelease-26h1-arm64` | process, isolation-session, wslc, windows-sandbox, microvm | process, isolation-session |
| `windows-25h2` | windows | `1es-mxc-e2e-windows-25h2-pro-x64` | `1es-mxc-e2e-windows-25h2-pro-arm64` | process, isolation-session, wslc, windows-sandbox, microvm | process, isolation-session |
| `windows-24h2` | windows | `1es-mxc-e2e-windows-24h2-pro-x64` | `1es-mxc-e2e-windows-24h2-pro-arm64` | process, isolation-session, wslc, windows-sandbox, microvm | process, isolation-session |
| `windows-23h2` | windows | `1es-mxc-e2e-windows-23h2-enterprise-x64` | *(dormant)* | wslc, windows-sandbox, microvm | — |
| `ubuntu-26.04` | linux | `1es-mxc-e2e-ubuntu-26.04-x64` | *(dormant)* | bubblewrap, lxc | — |
| `ubuntu-24.04` | linux | `1es-mxc-e2e-ubuntu-24.04-x64` | *(dormant)* | bubblewrap, lxc | — |
| `rhel-10` | linux | `1es-mxc-e2e-rhel-10-x64` | *(dormant)* | bubblewrap, lxc | — |
| `debian-13` | linux | `1es-mxc-e2e-debian-13-x64` | *(dormant)* | bubblewrap, lxc | — |
| `macos-27` | macos | — | runner `xcode-27` (public preview) | — | seatbelt |
| `macos-26` | macos | — | runner `macos-26` | — | seatbelt |
| `macos-15` | macos | — | runner `macos-15` | — | seatbelt |

ARM64 is declared throughout but dormant wherever CI cannot run it: no Azure VM SKU offers nested
virtualization on ARM CPUs yet, so only backends that don't require virtualization are supported. macOS is ARM64-only.

### Backend ids

A backend id is passed straight through: the matrix job hands it to the host-prep
script and then to the dispatcher, which has one `switch`/`case` per id. The
`process` case requires `wxc-exec --probe` to report an enabled native PSEC
contract, then runs a filesystem smoke test, public SDK streaming tests, and
the native network and policy suites against the downloaded artifacts.
The SDK suite requires the Dev policy-preparation test to be discovered
and executed. It checks preparation without workload writes, explicit caller
acceptance, strict creation with read-only enforcement, an unrelated writable
control, and changed-request reuse with the original inferred working directory.
The test supplies its own observations; injected native outcomes in the backend
tests cover refusal capture and native-attempt counts.
The Rust merged-pipes scenario covers typed and JSON extended spawning,
alternating stdout/stderr write order, stdin EOF, caller-owned native pipe
transfer, and output EOF while the process handle remains live. The bundle
builder requires discovery and the ProcessContainer dispatcher requires execution.
Unsupported-backend rejection runs in the same suite before any workload launch.
The network and policy suites delegate their focused loopback and enumeration
checks to standalone native runners. These retain the host controls and
enforcement assertions; enumeration also checks live request-probe agreement
and fixture security on supported and unsupported hosts.

The policy suite checks a readable file beneath a broad directory grant, an
absolute deny that blocks that file, and rejection of relative paths in every
ProcessContainer filesystem policy list before workload execution. Rejection
cases vary whether `process.cwd` is supplied and use a separate launcher
directory. An overlapping-list case checks that the diagnostic identifies the
invalid path after normalization removes duplicate entries.

The policy suite also runs the native CLI contract boundary cases, including
the six network-policy rejection shapes and a launched valid control for each
minimum/stable/development contract, and issue #694's DOS/NT final-path
regression. The SDK bundle builder compiles the
final-path fixture into `inproc/mxc-final-path-probe.exe`; validation passes it
explicitly and does not compile it on test hosts. Native UI coverage includes
permissive contained controls and policy permutations for clipboard, input
injection, system parameters, display-settings validation, and desktop control,
alongside the existing handle and atom isolation cases. Inconclusive host
operations are reported as skips, not passing policy assertions.

Service-enumeration cases check published-contract preservation and omitted,
empty, false, and true development policies. PSEC 1.3 hosts must allow listing
only for explicit true and deny management in every sandbox; older hosts must
reject any present services section before execution. Request-aware CLI probes
check each explicit shape's PSEC 1.3 gate, preserve host facts on rejection,
and launch no workload; they do not prove feature enablement or creation approval.

The published native access probe opens enumeration and management handles
without changing services. Management denial requires successful unsandboxed
SCM create and BITS configuration/start/stop access controls under the same
elevated identity, then `ERROR_ACCESS_DENIED` (5) inside. Missing tools or BITS,
other errors, and failed controls are not passing denial evidence.

Separate library regressions inject creation failure after accepting a services
PSEC 1.3 request and require HRESULT propagation without workload or retry.
They also check unchanged JSON for empty-observation preparation without host
serviceability, separately from nonempty candidate validation. Scheduled Node
V1.Dev tests cover executor-backed PTY refusal via output and exit status after
startup.

Record each real-host build, version-query result, and enforcement result.
Pre-1.3 hosts cannot establish positive enforcement; delivery requires a
services-enabled PSEC 1.3 run on an OS-team image. Feature-disabled coverage
remains unverified until the OS team supplies an image or supported provisioning
procedure. On that host, `-ServicesFeatureDisabled` requires explicit true to
fail creation despite advertised 1.3 support; it does not configure the host.
Neither skips nor injected failures prove OS enforcement. Use `-ServicesOnly`
for local services-only validation.

`tests/scripts/run_processcontainer_workload_tests.ps1` restores the application
workloads for manual native-PSEC use only. It is not included in this matrix or
called by the native policy suite.

`isolation-session` and `wslc` run every suite and report each one. For
`wslc` that is the command-line suite from the build artifact plus the .NET and
Node create-and-run and lifecycle suites and the ignored Rust `streaming_wslc`
tests from the SDK bundle. The .NET and Node suites skip unless
`MXC_ENABLE_WSLC_TESTS=1`, which the dispatcher sets, and a suite that executed
no tests is reported as a failure, so a WSLC host can never pass on skipped SDK
tests.

Before the Node lifecycle and .NET suites, the dispatcher stops every
`wslcsession.exe` on the host, including WSLC sessions MXC did not start, so a
session left by an earlier suite cannot hold its store. CI passes
`-AllowMachineMutation` to allow this; without it, both suites are skipped.

Every scheduled `isolation-session` job runs the same suites twice:
first with the legacy implementation, then with the new implementation.
The legacy command suites use the production executor; the new command suites
and their initial probe use the release `wxc-exec.exe` under `isolation-session-new`,
built with the production features plus `isosession-new` and no test controls.
A build-time `--experimental --use-new-isosession --probe` check verifies that
the feature is present. Telemetry and explicit implementation-selection checks
use the separate debug executor under `telemetry-test`; it prints extra warnings,
so the command suites do not use it.
Both passes run even if a suite fails in the first pass. Each pass
checks the set of local accounts before and after the suites. The uploaded
`mxc-test-temp/legacy` and `mxc-test-temp/new` directories contain separate
validation logs, SDK test results, and lifecycle telemetry traces.

The second pass adds `--experimental --use-new-isosession` to workload,
lifecycle, and probe commands, but not telemetry consent commands. The in-process Rust, .NET,
Node, and apartment tests use native payloads built with
`isosession-test-support,isosession-new`.
`isosession-test-support` enables the backend and its test controls without
enabling shared `test-support`. The combined native test library and telemetry
test executor also enable `test-support`. `isosession-new` separately permits
selection of the new implementation; test support alone does not permit it.
Production release builds do not enable the test-only consent and policy overrides.
In those tests and the telemetry test executor, each concrete manager checks
`MXC_TEST_EXPECT_ISOLATION_SESSION_IMPL` (`legacy` or `new`) when it activates.
Direct library tests set `MXC_TEST_USE_NEW_ISOSESSION=1` only in the new pass.
The command-line tests do the opposite: the legacy pass sets the variable but omits
the flag, and the new pass supplies the flag with the variable unset. This checks
that the executable's choice wins for `--probe`, create-and-run, and lifecycle operations.
Each pass's initial `--probe` check confirms that isolation sessions are
available. It cannot show which probe ran because both probes currently give
the same answer. Each pass therefore also runs `--probe` with the test executor
and requires exactly one line naming the expected probe.
The create-and-run workload must also return its expected exit code, 42.

The production executor stays built without `isosession-new`.
`tests/scripts/test_isolation_session_build_gate.ps1` verifies that it rejects
new-implementation probing, create-and-run execution, provisioning, and dry runs
of create-and-run and all supported lifecycle operations with a
missing-build-feature error. This check runs in both Windows build jobs and
once before the scheduled IsolationSession passes, even if the host cannot
run isolation sessions. Its output is saved in `build-feature-rejection.log`
under the validation results directory. A failed check is reported without
preventing either implementation pass from running.

The IsolationSession command-line suite also checks that piped and file stdin
reach the workload when stdout is a console. A workload reads one line and
returns a distinct exit code only if the line matches.

The Rust suite's `relayed_pipe_and_file_stdin_reach_eof_with_redirected_stdout`
test covers finite pipe/file stdin with stdout redirected to a file, through
both the create-and-run and lifecycle `Relayed` engine paths used by the CLI.
Child processes isolate these standard handles from the test runner. Each case
requires all four sorted lines and normal exit before the 15-second request
timeout. A separate 120-second watchdog bounds each child.

The SDK writer-drop EOF test also runs, covering caller-owned stdin rather
than the relay. Both tests share a direct `IsoSessionOps::BehaviorVersion()`
check. Below version 2, they print `SKIPPED` and return before creating a
sandbox; query errors fail.
Rust reports an early return as `ok`, not `ignored`. The nightly invocation uses
`--show-output` so the skip reason is visible; an `ok` result on an older host
does not establish EOF coverage. See the
[OS prerequisite](../architecture/backends/isolation-session/oneshot.md#os-api-dependency).

The suite also runs `isolation_session_post_exit_output.json`. A child waits
for the workload to exit, then writes numbered lines to stdout and stderr
for about 30 seconds. The test requires every line, both final markers, and
workload exit code 42. The streaming smoke test, by contrast, checks output
while the workload is still running.

Bubblewrap, LXC, Seatbelt, and WSLC also run the prebuilt
`mxc-filesystem-probe-tests` executable from their build artifact. These public
SDK regressions block each policy probe in a subprocess, require a bounded
path-specific rejection, and check that no workload ran. They cover both shared
validation and backend-specific deny/mount/overlap probes; WSLC also covers
container provisioning. LXC mount cases run as root against an empty, stopped
container in private storage and verify cleanup. The blocked-call hook is test-only. See
[filesystem probe request deadlines](pull-requests.md#filesystem-probe-request-deadlines)
for local commands and watchdog behavior.

LXC also runs prebuilt Rust regressions for startup cancellation, cleanup after
failed startup, long-running workloads, existing static networking,
cancellation during address acquisition, and delivery of SIGHUP, SIGINT and
SIGTERM to SDK streaming workloads whose host blocks them.  Each named
regression must be discoverable, and missing prerequisites fail the job.

Reservation activation coverage delays DHCP confirmation past three probes,
requires eventual workload execution, and rejects persistent address or lease
duration mismatches within the activation deadline. PR LXC E2E failures also
upload the recent `lxc-net` and dnsmasq journals. While one reservation keeps
receiving a wrong lease duration, the regression requires another container to
reserve an address, run its workload, and release its reservation without
waiting for the first reservation's activation deadline.

A network-manager fixture models a pending MAC rewrite for DHCP acquisition
interfaces created without an explicit MAC address. The reservation must
activate and the workload must run despite that host initialization behavior.

The PR LXC workflow captures DHCP/ARP packets and samples published reservations,
dnsmasq arguments and leases, container MAC/address settings, and host networking
once per second during the Rust network suites. Packet capture uses two rotating
5 MB files. A capability-suite failure triggers two parallel and two serial
diagnostic reruns on the same runner, each with its own capture directory.
The original failure remains a failed gate even if every diagnostic rerun passes.
Address regressions still run after a capability-suite failure. Failure artifacts
include these captures and the complete boot journal for `lxc-net` and dnsmasq.
Manual workflow dispatch with `reproduce_dhcp=true` runs the diagnostic reruns
and uploads their artifacts even when the initial tests pass.

Bubblewrap's build and scheduled validation run
`run_bwrap_capabilities_test.sh` as both root and an unprivileged user. The
isolated, firewall, and proxy cases require empty workload capability sets,
denied privileged socket creation and read-only bind remounts. The
network-enabled modes also require working supervisor-provided connectivity,
and a live blocked endpoint that stays blocked after the workload tries to
flush its firewall. Each case is repeated through a `bwrap` wrapper whose
seccomp filter refuses `capset` and the bounding-set drop; that launch must
fail without running the workload. The test's last line names the modes that
passed, and CI requires all three.
Root cases also require the configured UID/GID mappings, empty supplementary
groups, denial of root-only files and grants, and shifted ownership of newly
created files. The isolated root case is repeated without `CAP_KILL` in the
caller's capability sets; its grants must still be accepted. In the root
firewall and proxy cases, the script inspects the live process tree: the
network supervisor must stay root in the caller's user namespace;
slirp4netns must hold no capability other than `CAP_NET_BIND_SERVICE`, run
with no-new-privileges under a seccomp filter, and have its own mount
namespace; and the workload runs in its own user namespace as the mapped host
UID/GID. The launches must leave the caller's mount table unchanged.
Only the firewall case needs a non-loopback host IPv4 address
outside slirp's subnet; if unavailable, isolated and proxy cases still run,
then the script reports exit 77. A failed workload takes precedence over skips.

The root lanes also run `run_bwrap_dns_test.sh`,
`run_bwrap_resolver_isolation_test.sh`, and `run_bwrap_root_lifetime_test.sh`
as root; any nonzero exit, including a prerequisite skip, fails the job. The
resolver fixture copies root's allocation files into its private `/etc`,
launches once to learn the mapped workload owner, and gives that owner the
fixtures its cases write. The lifetime test ends root workloads in isolated
and firewall modes five ways: a normal exit that leaves a process running in
the background, the process timeout, `SIGTERM` and `SIGKILL` of `lxc-exec`,
and `SIGKILL` of `lxc-exec`'s whole process group. Each case runs as PID 1 of
its own PID namespace. Afterwards no
process in that namespace may still run as the workload's mapped host UID;
the kernel ends any that remain when the case exits, so the check never
touches other workloads that share that UID. Each case is repeated without
`CAP_KILL` in the caller's capability sets.

The root lanes use `bwrap-root-ids.py` only on their disposable CI hosts. The
Linux SDK integration jobs in GitHub Actions and Azure Pipelines also use it,
because they run the Node SDK suite, including its Bubblewrap tests, as root.
Those jobs also configure LXC, mapping its containers to the range the helper
reserved for root, which is the range MXC selects, so no second root range can
overlap it. They reserve the range before configuring LXC and restore it after
restoring LXC.
The helper reuses valid root allocations or selects free 65,536-ID blocks from
the host's `SUB_UID_MIN/MAX` and `SUB_GID_MIN/MAX` pools in `/etc/login.defs`,
excluding existing allocations, account UIDs, primary GIDs, and group GIDs.
An unsafe existing root allocation or exhausted pool fails setup.
The helper backs up both files before writing either one. Each of these jobs
restores the original contents, metadata, and file absence in an `always()`
cleanup step, including after test failures. A failed restoration retains the
backups and fails the job. Run `python3 scripts/ci/test_bwrap_root_ids.py` for
the selection and backup/restore fixtures; they never modify host configuration.
The allocation-file cases in
`src/mxc-sdk/tests/fixtures/bubblewrap/root_allocations.json` run against both
this helper and the runtime's `identity` unit tests to keep the two allocation
validators in agreement.

This CI provisioning is not for persistent hosts. Production and manual root
validation still require administrator-reserved ranges; see
[Bubblewrap root callers](../../backends/bwrap/bubblewrap-backend.md#root-callers).
`run_bwrap_identity_rejection_test.sh` writes fixed account databases and
allocation files in a private mount namespace, without editing host
configuration. A valid baseline must launch; each case then changes one
setting and must reject startup.
Further cases run a copy of `lxc-exec` that any identity can execute: with
mixed real and effective UIDs in both directions, and as root of a shifted and
of a single-ID user namespace. Each must reject startup with its diagnostic
and without running the workload.
It also places a `getent` shim first on `PATH`: a complete lookup must launch,
while a nonzero exit or output past the 64 KiB capture limit must reject
startup. `root_account_lookups_stop_at_the_validation_deadline` slows both
lookups and checks that `getent group` is stopped at the shared five-second
account-validation deadline.
The staged `mxc-filesystem-probe-tests` payload also runs the ignored
`backend_modules::bubblewrap::common::identity::tests::root_sdk_streaming_and_pty_use_mapped_identity`
case as root. It exercises public SDK pipes, PTY input/output and resizing,
and verifies that the SDK host's identity, groups, and user namespace stay
unchanged. It then repeats as a root caller whose primary GID is 1000 and
whose standard input is closed. A further subprocess observes a real workload
timeout, then denies `wait4` so the watchdog cannot confirm cleanup. Public
SDK wait must retain the legacy `TimedOut` result with process-tree
confirmation false. Both the build and scheduled validation
require these cases; missing prerequisites do not count as passing coverage.
The same payload runs `root_backend_hostname_pin_uses_mapped_identity` against
private mount fixtures. It checks hostname pins from private supervisor storage
through the backend's programmatic request path; request JSON still restricts
proxy hosts to loopback names and addresses. A `0600` hosts file must then
reject the launch. `root_resolver_inputs_use_mapped_identity` overlays `/etc`
in a private mount namespace so `/etc/resolv.conf` links to a fixture outside
`/etc`, whatever the host's resolver layout. Running without `CAP_KILL`, it
first makes that fixture a FIFO and launches once more than MXC has
filesystem probe workers in firewall mode; every launch must succeed and warn
that the resolver is not a regular file. It then makes the fixture readable
and `0600`; only the readable contents may reach the workload.
`root_missing_denied_path_overlay_uses_mapped_identity` denies a missing path
beneath a read-only grant under umask `077`, which makes MXC's private overlay
storage owner-only. With bwrap 0.11 or newer the workload must see an
empty, read-only mask and the host must stay unchanged; older bwrap must
reject the launch.
`root_launch_fails_closed_when_the_watchdog_cannot_open_the_sandbox` and
`root_launch_fails_closed_when_the_watchdog_cannot_signal_the_sandbox` run
without `CAP_KILL` under a seccomp filter that refuses `pidfd_open` or
`pidfd_send_signal`. Each launch must fail, its workload must not run, and no
process may remain as the mapped host UID. These cases, and the other root
cases that use private mounts, run as PID 1 of their own PID namespace, so any
process they leave behind ends with them.

ProcessContainer's required V1.Dev cases cover capture and bidirectional
pipes in Rust, .NET, and Node, plus Node's executor-backed PTY. Rust, .NET, and
Node direct PTY cases run in IsolationSession. Node's `dev.test.js` also runs
against Bubblewrap and Seatbelt in Linux and macOS PR integration jobs.

Inherited-stdio cases run the SDK in a child process and check that the
workload reads that process's stdin and writes to its stdout and stderr, for
the typed API and V1.Dev on `1.0.0` and `1.1.0-alpha`. ProcessContainer
requires the Rust, .NET, and Node cases. Bubblewrap and Seatbelt run the Rust
case in their streaming suites and the Node case in `dev.test.js`.

IsolationSession and WSLC require V1.Dev lifecycle, captured/piped exec,
validation, and cleanup cases. IsolationSession also covers existing-container
PTYs; its Rust and Node cases check partial capture on timeout with
descendant-held pipes. Its typed PTY cases in Rust, .NET, and Node check that
a shell in an existing container behaves as a terminal, and that a
create-and-run PTY takes input and reports its exit code and timeout.
WSLC also requires its stdin cases in Rust, .NET, and
Node: spawn gives the command a writable stdin pipe, and run gives it
end-of-file, for new and existing containers. Bundle discovery and runtime
result gates require the named scenarios to pass. A skipped Node suite lists no
test names, so the bundle checks that the Node WSLC test files still define
them.

An unwired backend fails loudly on purpose: adding it to a trigger produces a
red job ("write the tests or remove it"), never a green no-op. The dispatchers'
accepted-id lists (`ValidateSet` on Windows, the `case` arms on Unix) are what
catch a typo'd id in the catalog.

### `triggers`

Names the OS/backend pairs a plan runs. Entries are architecture-neutral:
expansion emits a job for every architecture of that platform that declares the
backend **and** has a non-empty pool.

| Plan | Wired to | Contents today |
|------|----------|----------------|
| `nightly` | scheduled Mon–Sun | All tests. |
| `weekly` | scheduled Sunday | empty |
| `pr` | *(nothing — `Build.yml` does not call the matrix job)* | empty; reserved for a potential future PR-time subset |
| `enabled` | *(nothing — resolvable locally only)* | reserved for testing this infrastructure and rapid iteration |

### `backendDelayedStart`

Optional. This section staggers the start of jobs
for a named backend instead of letting them all begin at once:

```json
"backendDelayedStart": [
  { "backend": "wslc", "seconds": 30 }
]
```

Every runner in a pool shares one egress address, so a backend whose setup
pulls down a large runtime or several container images concentrates all that
traffic into a burst the moment its jobs start together. Public registries
answer with rate limiting and stalled downloads.

`seconds` is the gap between consecutive jobs of that backend, counted per
backend and following the resolved job order. With the example entry above,
four WSLC jobs would start at 0, 30, 60, and 90 seconds.

Avoid long delays since idle runners might be harvested.

## Backend status

Snapshot of what the matrix actually proves today. Update this table as backends
get fixed or wired.

| Backend | Status | Notes |
|---------|--------|-------|
| ProcessContainer | ✅ Good | Requires native PSEC; verifies public SDK streaming, filesystem policy and aliases, CLI contract boundaries, DOS/NT final paths, egress/loopback/proxy rules, the functional UI matrix, HANDLES, and global atoms. Unsupported host capabilities must reject requests. Privilege removal uses a host-token control. Application workload tests remain manual-only. |
| Bubblewrap | ✅ Good | The scheduled CLI suite checks controlling-terminal isolation with private PTY fixtures, including redirected stdio. Private resolver fixtures check host IPC isolation, descriptor-backed snapshots, symlink layouts, filesystem-policy precedence, and nonregular-file rejection. The Linux build explicitly runs the resolver safety unit tests. It also checks SDK pipes under a controlling terminal, cancellation without parent-death protection, and private-PTY input/output and resizing. These checks do not require enabling legacy TIOCSTI. The scheduled CLI suite and the Linux build check that workloads cannot create user namespaces in isolated, firewall, and proxy modes, while threads and child processes still start. The proxy, firewall, and version-gate suites also run with host tools missing from `PATH`, so tool discovery and launch must find them in the standard system directories. |
| LXC | ✅ Good | Some networking tests fail on distros other than Ubuntu 24.04; seems to be an issue with MXC. The in-process streaming handle is covered at PR time by `lxc-e2e.yml` instead, because this matrix runs prebuilt binaries. |
| WSLC | ✅ Good | Might have to retry hung jobs - this is an issue with overzealous agent reclaiming. |
| IsolationSession | ✅ Good | Runs the one-shot and state-aware suites, isolated lifecycle ETW capture, the Rust SDK in-process and helper tests, the C# end-to-end tests, the Node SDK suite and the COM apartment probe. Fails when the host cannot run isolation sessions, when a suite executes nothing, or when the run changes the set of local accounts. |
| Windows Sandbox | ⛔ Blocked | Images don't support `Containers-DisposableClientVM` opt. feature |
| MicroVM | Experimental | Windows 25H2 x64 nightly; see [MicroVM validation](#microvm-validation). |
| Seatbelt | ✅ Good | Failures are genuine MXC bugs. |

### MicroVM validation

The nightly job runs the compiled tests from `mxc-sdk/tests/nvx_e2e.rs`.
They check executor configurations, captured and live JSON execution, lifecycle
operations, image selection, file access rules, and network address and port
rules. They also check that traffic through a proxy works while direct
connections are blocked.

Platform snapshot scenarios require parsed native `StartResult` diagnostics,
not just template files. MXC configures the native snapshot host for one virtual
processor and 256 MiB of memory; the crate and bundled native agent own template
creation and selection. Eligible CLI starts must report clone boot mode and a
stable template key and generation across fresh executor processes for each
tested configuration. Repeated public `v1::dev::run_json` and `spawn_json`
calls in one process check the guest's `/proc/cmdline` for the native template
parameter, `nvx_snapshot_tier=platform`. Guest output, the host CPU profile,
distinct CLI VM identities, and private guest-file sentinels check that each
request really runs in its own VM. Native capture diagnostics must show initial
capture followed by reuse without recapture in later processes. Concurrent first
requests exercise both template capture and image registration; later concurrent
requests must still clone the same template with the registry unreachable.

Explicit 256-MiB and 512-MiB requests exercise create-and-run execution and
lifecycle starts. Native diagnostics must report a clone for 256 MiB and a cold
boot with a memory-capacity reason for 512 MiB, without an initialization-fallback
warning. Guest kernel parameters prove the selected path, and guest-visible
memory must increase consistently with the requested capacity.

Lifecycle scenarios require provision and dry-run validation to leave templates
uncaptured, followed by a clone start and live and captured execs that preserve
guest state. The live VM's native `clone.json` lease must match the logged
template key and generation and remain unchanged across execs and adoption;
stop must release it and deprovision must remove the sandbox state.
Separate CLI processes provision, start, execute twice, stop,
and deprovision. A separate SDK helper stays alive after its handles close:
another process must fail to execute in that running clone while the helper
lives, then successfully adopt it and read the same guest state after the
helper exits. Different VM IDs can run concurrently; this does not imply
multiple processes can control one running cloned VM. The rejection assertion
uses failure and owner liveness, not withheld native error text.

An isolated SDK helper also stops and deprovisions a clone, checks release of its
lease and sandbox state, then starts and cleans up another clone from the same
template without exiting the owning SDK process.

An intentionally blocked template store must cold boot successfully and return
warnings to captured and streaming SDK callers. Lifecycle `start` must record a
redacted fallback diagnostic through the caller's configured logging without
adding a backend warning to its response envelope. These checks retain workload
exit codes, validation errors, cleanup, and credential redaction. Removing the
obstruction must allow the same process to capture templates and clone a later
request. Child helpers receive private `LOCALAPPDATA` directories without
changing the suite process's environment.

The isolated-console scenario interrupts first capture, startup, and execution.
Its helper clears inherited Ctrl-C ignoring before spawning the executor.
Each interruption must terminate the OpenVMM processes owned by that executor
and leave the state directory usable; it never relies on a whole-host VM count.

The network tests connect to servers controlled by the test. They check that
the servers are reachable before and after testing the restrictions, so an
unavailable server cannot be mistaken for a blocked connection. The host needs
an IPv4 route through a non-loopback interface to an address outside the guest
network, `10.0.0.0/24`.

Network and filesystem enforcement scenarios run through both captured SDK
execution and the executor. Every workload requires the guest platform-snapshot
parameter and rejects initialization fallback; executor cases also require native
clone diagnostics. Read/write/deny, TCP/UDP delivery, host-loopback, and proxy
assertions therefore cannot pass solely on a cold boot.

Regular Windows x64 PR builds remain host-only: they verify the signed bundle,
require staged test-name discovery (including snapshot and lifecycle tests),
and unpack the Rust crate package to check that its tests compile. Actual VM
scenarios run only in the scheduled Windows x64 job. Its dispatcher requires
completion markers for CLI and SDK snapshots, lifecycle adoption, fallback
warnings and lifecycle diagnostics, concurrent image reuse, and all three
interruption phases, as well as the existing execution and policy scenarios.
Missing markers, empty suites, skips, ignored tests, and filtered tests fail
the job.

`node --test scripts/tests/microvm-validation.test.js` runs host fixtures for
these gates, including negative cases that omit required discovered tests or
execution markers. The fixtures do not start VMs.

### ProcessContainer SDK streaming

Every scheduled `process` job downloads the architecture-matched Windows SDK
test bundle. The bundle contains native test executables, self-contained .NET
tests, and the Node SDK with its Node 24.21.0 runtime; validation hosts do not
compile or restore SDK dependencies.

The dispatcher explicitly runs the ignored Rust bidirectional-stdio and
V1.Dev creation/preparation tests. It also requires
`merged_pipes_processcontainer_keeps_other_output_handle_open`, which runs
the existing test executable as the sandbox workload, closes stdout or stderr,
and verifies that the other handle still writes to the combined pipe and reaches
EOF before sandbox cleanup. The preparation case
`dev_json_processcontainer_policy_feedback_restricts_current_request`
must pass and emit `MXC_POLICY_PREPARATION_STRICT_CREATE_OK:<version>` for
`0.9.0-alpha`, `1.0.0` and `1.1.0-alpha`. `--show-output` exposes those captured
success markers without changing the named-test pass gate. Missing markers,
empty selections and skipped required cases fail validation. The bundle
builder requires discovery of the same case and runs
`scripts/ci/test-policy-preparation-test-results.ps1` to check the result gate
offline; this check invokes no backend or workload.

The same case checks equivalent writable/read-only spellings, suppressed
authored grants and enumeration/deny overlap. Native deny and enumeration
cases must enforce the restricted policy when the public capability probe
advertises support; otherwise preparation must reject them before any workload
writes. The original read-only scenarios remain required on every PSEC host.

The dispatcher enables `MXC_E2E_PSEC_CAPABLE_HOST` for the .NET
`MxcProcessTests` and `DevEntryPointTests` and runs the Node public `run`,
`spawn`, and tool-discovery filesystem integration cases.
Bundle discovery and scheduled results require
`NativeMergedPipes_PreservesOrderAndStdinEof` in the existing .NET suite.
It calls the C ABI with merged stdio, transfers native pipe handles, checks
that stderr has no separate handle, verifies alternating stdout/stderr order
and stdin EOF, reads output EOF before waiting or freeing the sandbox, and
checks the exit code. Missing, skipped or failed execution fails validation;
the ignored Rust C ABI case is supplemental.
The same gates require
`SpawnWithExtendedOptions_MergedPipesPreservesOrderAndStdinEof` to exercise
the public .NET typed API and both supported JSON contracts with
`SpawnStdio.MergedPipes`. The managed test checks combined output, absent
stderr, stdin/output EOF, and exit status; undefined enum values and
unsupported backends are also rejected through both public entry points.
The .NET prepared-filesystem scenario creates an owner-only workspace beneath
a parent with inheritable AppContainer write access, so ambient grants cannot
bypass its read-only assertions during strict `run` and `spawn`.
The managed preparation tests verify owned candidate requests without
launching and lossless storage of native results. They launch no workload, so
they do not depend on this host opt-in and also run on every OS in the .NET SDK
job. Bundle discovery requires the native preparation fact and both native
storage theory rows. Scheduled validation rejects skipped `MxcProcessTests`
and requires the preparation fact and each storage theory's
`nativePreparation: True` row to pass; a pure-storage `False` row cannot satisfy
the native execution gate. Unrelated architecture-dependent skips in
`DevEntryPointTests` do not fail this gate.
The tool-discovery case uses a private fixture alongside the packaged Node
tests rather than under the host temporary directory. It uses a fake
`pwsh.exe`, applies the discovered policy through public `run`, and checks that
tool files are readable while a sibling private sentinel remains denied. It
also checks host readability and denial without a grant. The .NET suite checks
stdin, stdout, stderr, large output, cancellation, kill, and timeout behavior.
Required test names and methods must pass; empty selections and skipped
required cases fail the job even when the runner exits successfully.

### IsolationSession lifecycle telemetry

Every scheduled `isolation-session` job runs
`run_telemetry_etw_smoke_test.ps1 -IsolationSessionLifecycle -CheckKeywords -SkipClean` against
the architecture-matched telemetry test executor. That artifact is built with
an empty `MXC_TELEMETRY_COMPONENT_PATH` input, so the single registration
has no UTC routing. Consent management is exercised only in a temporary test
store; supported-contract Required collection ignores its state. Policy is
redirected to an isolated HKCU key; real user consent and HKLM policy are not
modified. The test mode also makes the build eligible for Required collection.

The Windows build job sets `MXC_TELEMETRY_TEST_KEYWORDS=1` only for this debug
`test-support` artifact. It uses real Measures/Usage and Critical Data/Performance
metadata while remaining local-only without provider-group routing. Release, non-Windows,
non-test-support and grouped builds reject this test setting.
All events use the same `Microsoft.MXC` registration and provider GUID.
Generated-group and registration tests separately check the shared WinExt
input, failure/retry, and cleanup. ETW capture verifies Required event metadata for all supported contracts,
not Microsoft ingestion or an MXC Required/Optional consent model.

The existing lifecycle suite runs provision, start, two successful execs, stop
and deprovision three times, once per `0.9.0-alpha`, `1.0.0`, and
`1.1.0-alpha`, with request telemetry disabled and each phase in a separate executor process. The local
ETW trace must contain one matching ExecutionStart/ExecutionEnd pair per
recorded PID, correct phase/backend/mode attribution, one session ID and CV
root throughout each lifecycle, and unique session IDs and roots across all
three lifecycles after cleanup. The test keeps every executor's process handle
open until it has checked the trace, so no two executors share a PID. Successful
deprovision must remove the isolated correlation records. Missing privileges,
unsupported hosts, incomplete scenarios and missing events fail the job.

Keyword checks read actual `System/Keywords` from decoded ETW, require
ProcessExited for each exec, and check Start, End, Error and ProcessExited
against the Required classification. Separate valid requests for the Windows-
unsupported Bubblewrap backend require failure pairs and Error for all three
contracts, including absent/denied consent and restrictive policy.
The same checks read `PartA_PrivTags`: the four Required events must carry Performance.
Supported contracts must emit only ExecutionStart, ExecutionEnd, Error and
ProcessExited; any other emitted event fails the trace oracle.
Missing, invalid or combined privacy tags and combined category masks fail.
The Windows build job also runs create-and-run requests with telemetry omitted and
these failure cases. Keyword-check mode fails rather than skips without
Administrator privileges.

ETL, decoded XML and the invocation manifest remain under the suite's redirected
TEMP for the normal log upload. The HKCU test key and process overrides are
restored even on failure. No telemetry uploader is started. The offline
`tests/scripts/test_telemetry_etw_assertions.ps1` regression checks the trace
oracle, release consent fixture defaults, and the scenario's requests through
real CLI/backend dry-run validation in each Windows build job. Its missing-network
control confirms that provision cannot silently inherit a permissive policy.
Trace fixtures follow `tracerpt` XML: TraceLogging event names are in
`RenderingInfo/Task`; `System/Task` contains the numeric task ID.

### IsolationSession Rust test concurrency

Tests in `src/mxc-sdk/tests/isolation_session.rs` that create sessions use
`#[serial_test::serial(isolation_session)]` to prevent independent tests from
overlapping, including under ordinary `cargo test`. Apply the same attribute to
new tests that create sessions. Policy-only tests remain parallel.

The lock is local to the test process. Cargo and the validation bundle run test
executables sequentially. The `concurrent_one_shot_runs_stay_isolated` test still
checks concurrent sessions within its own test; the lock keeps other tests out
while it runs.

## Host preparation

Preparation runs before the tests, keyed by the matrix backend id. A backend
with no prerequisites is an explicit no-op, so the step runs unconditionally for
every entry.

`prepare-windows-host.ps1`:

- `process` — no host mutation; the test requires the native probe to report
  PSEC.
- `microvm` — asserts the SDK test executable and signed NVX runtime files are
  in the artifact, adds a Defender exclusion for the binary directory, and
  requires the Windows Hypervisor Platform feature *and* a running hypervisor.
  The dispatcher runs the prebuilt SDK tests without Cargo and fails on missing
  VM completion markers, empty suites, skipped tests, or filtered tests.
- `wslc` — asserts `wslcsdk.dll` shipped, requires the WSL and
  VirtualMachinePlatform optional features to be baked into the image, then
  installs/updates the WSL runtime (including the pre-release ring) up to the
  minimum version parsed from `WSLC_SDK_VERSION` in
  `src/mxc-sdk/build/build_wslc_common.rs`.
- everything else — prints a "no prerequisites yet" line.

Windows optional features are **verified, never enabled**: turning one on needs a
reboot the job cannot take, so a mis-imaged pool fails here with a pointed
message instead of surfacing later as an opaque backend error.

The script does provision two things, for every backend rather than a particular
one: `Repair-Winget` re-registers the App Installer package when `winget` is on
`PATH` but cannot run, and `Install-WorkloadTooling` then installs `pwsh`,
`node`, `python`, `winapp`, and `openssl`
([below](#who-installs-what)).

Every run also opens with the host's Windows caption, release, build, and
edition. The matrix schedules by pool name, so that banner is the only evidence
in the log that a pool really booted the release it advertises. ProcessContainer
jobs require native PSEC and run `run_base_container_network_tests.ps1` after
the checked filesystem write/read smoke. Network cases verify omitted and explicit host-loopback
deny, allow with either ingress default, and successful proxy access paired with
denied direct access to other IPv4/IPv6 loopback endpoints. It retains stdout,
stderr, request JSON, and diagnostic logs under the job's temporary directory.
`run_processcontainer_policy_tests.ps1` also runs allowed and forbidden filesystem
operations, canonical/extended/available-8.3 aliases, unsupported-policy rejection
before workload execution, Win32k on/off controls, bidirectional atom isolation
with a shared-namespace control, and HANDLES access using the published UI probe
with an uncontained host-window control. Forbidden token privileges must be
absent, not merely disabled; that case reports an explicit skip if the host
token has none of the tested privileges. Denied paths, native enumeration, and
denial capture verify enforcement when advertised and fail-closed rejection
otherwise. Deterministic Rust tests also force each unsupported-capability
decision through selection, dispatch, and probing under the shared test lock.

`run_processcontainer_filesystem_matrix_test.ps1` runs last and covers filesystem
policy combinations: single-file grants, nested and duplicate read-only,
read-write, denied, and enumerate grants, Unicode/trailing-separator/case/long
path forms, absent grant targets, junctions and symbolic links to unlisted
targets, moves and deletes across grants, volume-root metadata, and a read-only
working directory. Every case runs before the suite reports its failures. CI
passes `-RequireSymlink`, so the host must be able to create symbolic links
(elevated or Developer Mode); local runs skip that check otherwise. CI also
passes `-RequireDeniedPaths` and `-RequireEnumeratePaths`, so a host whose PSEC
lacks denied-path or enumeration-only support fails those cases; local runs
skip them and list them in the summary.

The native network, policy, and filesystem matrix suites use Windows PowerShell 5.1 from
`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` for their contained
workloads, always with `-NoProfile -NonInteractive -ExecutionPolicy Bypass`.
They share `tests/scripts/lib/processcontainer_policy_probe.ps1`; Python and
Node are not prerequisites for any of them. The timeout grandchild is a
uniquely named copy of Windows PowerShell with its matching configuration.
Global-atom calls use the shipped `wxc-ui-probe` rather than compiling C# inside
the container. Win32k-disabled cases launch that native probe directly, without
a shell; `WIN32K --win32k-query=true` reads the process mitigation policy instead
of running the potentially blocking GUI-message probe.

The native policy suite snapshots fixture owner/DACL SDDL around every
container run, including rejected requests. It also covers overlapping path
grants with a deny-free sibling control. The main filesystem and
compatibility-consent workloads pause at a ready/release handshake so their
SDDL can also be checked while they are alive. It covers
learning-mode enforcement, explicit capture paths and warnings, expiry of
week-old retained ETLs, multiple
capabilities, environment/cwd/exit propagation, and timeout cleanup of a
ready-signalled grandchild. It independently queries Learning Mode NETWORK
source support. When the option-aware start export is present but NETWORK
support is false or cannot be queried, access-denial capture must still succeed
through the legacy access-only fallback when that lifecycle is available.
Hosts that do not need this fallback explicitly report the scenario as not
exercised; deterministic Rust export-selection tests cover both probe results
and missing exports. A copy of `cmd.exe` named `pwsh.exe` checks that an
intentional nonzero workload exit preserves its stderr without recommending
drive-root read grants. UI checks cover all four isolation values and use
uncontained positive controls for clipboard, desktop creation, and a no-op
mouse-speed setter. Clipboard tests run only for text-only clipboards; non-text
formats or an unavailable clipboard produce an explicit skip before any change.
Text is saved with `Get-Clipboard -Raw`, restored (or cleared when originally
empty) in `finally`, and read back for equality. Display-mode
changes, input injection, logoff, and IME behavioral controls remain deferred
because they lack safe, reliable runner controls.

Network cases additionally cover all three no-network spellings, the
deny/allow and allow/allow capability rows, proxy environment variables and
external bypass prevention, UDP/53 allow rules, and ICMP denial. External host
controls precede negative cases. Paired direct UDP/53 queries check DNS packet
enforcement without relying on the Windows resolver cache; they first require
a successful query to the same resolver from the host. Curl name resolution
without a UDP/53 rule is not used as a denial oracle or diagnostic gate because
host DNS Client behavior and address rotation cannot be attributed to the
contained process's UDP policy. The successful curl case with TCP/443 and
UDP/53 rules remains required.

`prepare-linux-host.sh`:

- `bubblewrap` — installs `bwrap`, `slirp4netns`, `util-linux`, and `iptables`
  (apt/dnf/yum/microdnf), verifies their required commands, and relaxes
  `kernel.apparmor_restrict_unprivileged_userns` (ephemeral CI hosts only).
- `lxc` — installs the LXC stack, reloads the AppArmor profile, starts and waits
  for `lxcbr0`, and moves the bridge into firewalld's trusted zone on a host
  running firewalld. On RHEL-likes it needs EPEL first, because Red Hat dropped
  LXC after RHEL 7 and ships no replacement. Without the zone assignment the
  default zone rejects the container's IPv4 DHCP, and a container holding only
  an IPv6 address fails every network test.

The historical Linux `microvm` preparation branch is not scheduled. The
Phase 1 NVX runtime supports only Windows x64.

Every install above goes through two shared helpers rather than its own
package-manager chain: `resolve_package_manager` picks the first of `apt-get`,
`dnf`, `yum`, or `microdnf` on the host and caches it, and `install_packages`
holds the single `case` that knows how each one is invoked. Supporting a new
distribution family is therefore one new arm in `install_packages`, not another
branch in every installer. `install_packages` returns the package manager's own
status rather than acting on it, so each caller decides what a failure means.

`prepare-macos-host.sh`:

- `seatbelt` — asserts `mxc-exec-mac` shipped. The sandbox is part of the OS, so
  there is nothing to install; the script exists so macOS has the same shape as
  the other two and a future prerequisite has an obvious home.

Every one of the three scripts also takes the workload-interpreter inventory
([below](#workload-interpreters)) before it dispatches on the backend id.

### Workload interpreters

Some suites do not just exercise MXC's primitives — they run *real programs*
inside the sandbox and assert on what those programs produce. Each preparation
script inventories those programs on the host up front, so a missing one is
reported once, as a preparation result, rather than repeatedly as a confusing
mid-suite failure.

#### The list

| Interpreter | Platforms | Version | Notes |
|-------------|-----------|---------|-------|
| `pwsh` | all | Latest | Installed per job on Windows — see below. The only entry whose absence fails a job, and only on Windows. |
| `git` | all | Latest | |
| `node`, `npm`, `npx` | all | Latest LTS | `npm` and `npx` arrive with Node. Installed per job on Windows. |
| `python`, `pip` | all | Latest stable | Windows tries `python` first, Unix `python3`. Installed per job on Windows. |
| `dotnet` | all | Latest LTS | Currently 10.x, from the `LTS` channel — resolved at image-build time, not pinned. |
| `az` | all | Latest | No ARM64 Windows build exists; ARM64 images get the x64 one under emulation. |
| `gh` | all | Latest | |
| `openssl` | all | Latest | On Windows, installed per job — see below. |
| `nuget` | Windows | Latest | Unix reaches NuGet through `dotnet nuget`, so looking for a binary there would warn forever. |
| `winapp` | Windows | Latest | The Windows App Development CLI. Installed per job — see below. |
| `winget` | Windows | Image | The only entry allowed to resolve inside `WindowsApps`. |
| `scoop`, `choco` | Windows | Latest | |
| `brew` | macOS | Latest | |

Nothing is pinned to an exact version: an image-provided entry is whatever was
current when the image was built, and a per-job install is whatever the source
offers that day — the LTS line for Node, and for Python the newest stable minor,
since Python publishes no LTS line of its own.

The list is **suite-agnostic by design** and is checked for every backend, not
only the ones whose suites need it today: it describes what a validation *host*
provides, not what any one suite consumes.

Each script carries its own copy — `Assert-WorkloadInterpreters` in
`prepare-windows-host.ps1`, `assert_workload_interpreters` in the two `.sh`
scripts — so the platform lists can diverge.

#### Missing means a warning, not a failure

Only `pwsh` on Windows is required; everything else warns, because suites are
expected to report their dependent cases as skipped rather than failing. Nothing
is required on Unix yet.

The cost is that an absent interpreter silently shrinks coverage while the job
still shows green. GitHub's pass/fail icon cannot express "passed, but with less
coverage than yesterday" — a future test-analysis portal is intended to surface
skip counts so that erosion is visible.

On Windows a command resolving under `WindowsApps` does not count. That is
normally a Microsoft Store `AppExecutionAlias` stub: a 0-byte redirect that
opens the Store rather than running. App Installer legitimately ships `winget`
that way, and a working alias is indistinguishable from a stub — both are 0-byte
reparse points — so `winget` alone opts out of the filter.

#### Who installs what

Every pool runs images pre-provisioned with programs installed by
`ubuntu-debian-provision.sh` / `rhel-provision.sh` for Linux and 
`windows-provision.ps1` for Windows. These scripts are located in the
`validation-provision-artifacts` branch in the ADO repo. On Windows that
script covers `dotnet`, `choco`, `scoop`, `az`, `gh` and `nuget`; `git` comes
from a separate image artifact.

During the start of a job, the installed programs are inventoried. On Linux and
macOS no job installs a workload interpreter. Windows installs five of them
through the repaired winget - `pwsh`, `node`, `python`, `openssl`, and `winapp`.

A backend's own prerequisites are separate and are still installed per job by
`prepare-linux-host.sh` — see [Host preparation](#host-preparation).

## Log collection

Every job uploads its logs whether it passed or failed, as
`logs-<plan>-<os>-<arch>-<backend>-<attempt>`, kept 7 days.

The catch is that `$env:TEMP` is not `$RUNNER_TEMP`. The Windows suites write their
scratch trees, transcripts, and results files under the user's temp directory
(`C:\Users\<user>\AppData\Local\Temp`), but `upload-artifact` reads from
`${{ runner.temp }}` (`C:\a\_work\_temp`). Anything left in the former is simply
never collected, which is why the artifact used to arrive nearly empty.

So the Windows run step passes `-TempDirectory $RUNNER_TEMP/mxc-test-temp` to
`run_backend_validation_tests.ps1`, which points `TEMP` and `TMP` there before it
dispatches. Parameter defaults, `[System.IO.Path]::GetTempPath()`, and child
processes all read those variables, so everything temp-rooted lands in the upload
directory without CI having to know a single filename. The upload takes that folder
and `mxc-ci.log`, not all of `$RUNNER_TEMP`, which the runner and the job's actions
also use.

Linux and macOS need none of this — those suites log to stdout, and the run
step tees that into `$RUNNER_TEMP/mxc-ci.log`.

The Windows SDK test bundle downloads under `artifacts/bin`, outside
`$RUNNER_TEMP`, so it is not uploaded again with the logs.

MicroVM validation writes `microvm-nvx.log` and `microvm-perf-results.json`
under the redirected temporary directory, so the normal Windows log upload
collects both. The signed NVX bundle stays under `artifacts/bin` and is not
uploaded again. The former standalone `microvm-e2e.yml` workflow is retired;
real VM execution is scheduled rather than run on each PR.

## Runbook

Always finish with a local resolve, which runs the full catalog validation:

```bash
node scripts/ci/resolve-validation-test-matrix.mjs --plan nightly
```

An invalid catalog fails here and in the `resolve` job — before any specialized
test runner is allocated.

### Schedule an existing backend on an existing OS

1. Add the backend id to that platform/arch's `backends` list in
   `validation-test-matrix.json` if it isn't already declared.
2. Add it to the platform's entry under the plan you want in `triggers`,
   creating the `{ "os": …, "backends": [] }` entry if the platform isn't listed.
3. Confirm the platform/arch has a non-empty `pool` (or `runner` on macOS) —
   otherwise it silently resolves to nothing.
4. Resolve locally and check the new combination appears.

### Stop running something

- **Temporarily, one backend:** remove it from the `triggers` entry. The
  platform keeps declaring the capability.
- **Temporarily, a whole platform/arch:** blank its `pool` (`""`). It stays
  documented but is never scheduled.
- **Permanently:** remove the trigger entry, then the `backends` entries, then
  the platform. If that leaves a backend id declared nowhere, decide whether to
  keep its dispatcher and host-prep branches (harmless) or delete them too.

### Add a new backend

1. **Catalog:** add the id to the `backends` list of every platform/arch that
   can run it. There is no separate registration step — the id *is* the
   dispatcher argument.
2. **Dispatcher:** add a case to `run_backend_validation_tests.ps1` (`ValidateSet` +
   `switch`) or `run_backend_validation_tests.sh` (`usage` + `case`), pointing at the
   suite. Until a suite exists, leave the explicit throw / `exit 2` so
   accidental activation fails loudly.
3. **Host prep:** add a branch to `prepare-windows-host.ps1` (`ValidateSet` +
   `switch`), `prepare-linux-host.sh`, or `prepare-macos-host.sh` (`usage` +
   `case`). Skip only if there is genuinely nothing to install or assert.
4. **Artifact:** make sure everything the suite needs is in the
   `Upload binaries` list of the relevant `Build.*.Job.yml`, and that the build
   enables the backend's cargo feature.
5. **Trigger:** add the OS/backend pair to a plan.

If two ids should run the same suite, give each its own `case` and have both
call a shared function so they can diverge later without workflow changes.

### Add a new OS image

1. Stand up the 1ES pool (Windows/Linux) with the required optional features
   already baked into the image — the jobs verify but never enable them.
2. Add a `platforms` entry: `id`, `displayName`, `family`, and per-architecture
   `target`, `artifact`, `pool`/`runner`, and `backends`.
3. For a new Linux distro, check that `prepare-linux-host.sh` handles its
   package manager and service layout. A new package-manager family needs one
   arm in `install_packages` and one entry in `resolve_package_manager`; a
   family whose package *names* differ also needs its column in the tables in
   `install_lxc` and `install_bubblewrap`.
4. Add it to a plan's `triggers`, then resolve locally.

### Wire an unwired backend to a suite

Replace the explicit failure in the dispatcher with the suite invocation, add
any host prerequisites, then add the OS/backend pair to a trigger. Always verify 
by testing it ahead of time. 

### Stagger a backend's job starts

Add or edit its `backendDelayedStart` entry in the catalog, then resolve
locally to confirm the offsets. Worth reaching for when a backend's setup is
network-heavy enough that concurrent jobs run into rate limits or stalled
downloads — and worth removing again once that pressure is gone.

### Collect a new log file

Have the suite write it under `$env:TEMP`. The dispatcher redirects that to the
upload directory, so nothing in CI needs to change. See
[Log collection](#log-collection).

### Change the schedule

Everything schedule-related lives in `Validation.Tests.Scheduled.yml`: the two
`cron` entries, the `if:` conditions on `test-nightly` / `test-weekly`, and the
`workflow_dispatch` `plan` choices. Keep the three in sync — a new plan needs a
cron *and* a job condition *and* a dispatch choice.

### Add a new plan

1. Add the key to `triggers` in the catalog. That is what defines the plan —
   `resolve-validation-test-matrix.mjs` derives its plan list from these keys,
   so it needs no edit.
2. Copy the `test-weekly` job for it, changing the cron and plan in its `if:`
   and its `plan` input, and add a `workflow_dispatch` choice if it should be
   runnable on demand.

### Enable ARM64

Set the ARM64 `pool` for the platform. That is the whole switch: an
architecture with an empty pool is skipped during expansion, so filling one in
is what puts its jobs in the matrix. Note that the resolver rejects
`microvm` on ARM64 outright (x64-only runtimes), and the WSLC
dispatcher still refuses non-x64.

## Testing Your Changes to the Validation Infrastructure

1. Select the tests in `scripts/ci/validation-test-matrix.json`. For a new plan,
   also update the workflow's dispatch choices and job conditions as described
   in [Add a new plan](#add-a-new-plan).
2. Push the branch containing your changes.
3. In **Actions > Scheduled Validation Tests > Run workflow**, select that
   branch and plan. Alternatively, with the GitHub CLI authenticated, replace
   `YOUR_BRANCH` below with the pushed branch:

```powershell
gh workflow run Validation.Tests.Scheduled.yml --repo microsoft/mxc `
  --ref YOUR_BRANCH -f plan=nightly
```

The existing entry point owns production snapshots, telemetry and artifact
gates, and the SDK bundle used by backend validation. Branch testing therefore
uses the same dependencies and result checks as scheduled runs.

## Important to Note

- **A green job does not prove a suite ran.** Several suites print `SKIPPED`
  and exit 0 on an unsupported host. A matrix entry asserts the host *should*
  support the backend, so a silent skip there is a coverage gap — check the
  `SKIPPED` line or the executed count in the log, not just the exit status.
- **Empty pool = invisible.** A trigger entry pointing at a platform whose pool
  is blank resolves to zero jobs and reports nothing. Resolve locally after any
  catalog edit.
- **All OS build jobs must pass** before validation testing happens. 
- **Artifacts live one day.** Re-running a test job long after the build has
  expired fails at download; re-run the whole workflow instead.

The Windows x64 MicroVM scheduled lane also runs Node and .NET development
JSON creation and lifecycle scenarios from the Windows SDK bundle, including
live streams and Node capture overflow followed by container reuse. These
managed scenarios discover their packaged NVX runtimes with `MXC_FFI_DIR` and
`ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR` cleared.
