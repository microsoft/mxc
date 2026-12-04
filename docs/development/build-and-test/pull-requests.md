# Pull request builds

> **Audience:** MXC developers

## GitHub Actions (automatic)

Every PR is validated automatically by the GitHub Actions workflows under
`.github/workflows/` (entry point: `Build.yml`). This is the primary PR signal —
it fans out to the reusable `Build.Windows.Job.yml`, `Build.Linux.Job.yml`, and
`Build.MacOS.Job.yml` workflows, which build and test on native Windows
x64/arm64, Linux x64/arm64, and macOS arm64 hosts, then runs the lint,
versioning, repository-consistency, and SDK jobs. Repository consistency also
checks that `mxc-sdk` is the only Rust release crate and has a valid package
name, version, description, repository, and license.

`Build.Windows.Shared.Job.yml` builds Windows production binaries once per
native architecture. Artifact validation and `Test.Windows.Job.yml` reuse its
same-run Cargo snapshots in parallel. The unfiltered release workspace suites
build their module-lifetime fixture, require its DLL and PDB, then run the
x64-only minimal-feature NVX gate. Production failures, cancellations and skips
fail the workspace aggregate, including reruns with retained artifacts.
See [shared Windows builds](ci-validation-infrastructure.md#shared-windows-builds)
for cache ownership, snapshot validation and local checks.

Telemetry-component checks run alongside artifact validation after production.
`windows / Windows validation` requires both artifact and telemetry validation
before npm packaging or scheduled backend validation. Packaging does not wait
for workspace or W365 fixture suites; those have separate required checks.

Native W365 TLS fixtures run independently on Windows, Linux and macOS.
`W365.Node.Fixture.Build.Job.yml` also builds one isolated Windows DLL for both
Node 24 and 26 integration lanes. Each runs the complete fixture and rejects an
unsuccessful producer; Unix lanes build their own fixtures. See
[offline TLS fixtures](ci-validation-infrastructure.md#offline-tls-fixtures)
for coverage, isolation, prerequisites and failure remedies.

### Required status checks

Merge workflow definitions before updating the repository ruleset. Require
these aggregate checks alongside the existing required checks:

- `windows-build / Shared Windows build`
- `windows / Windows validation`
- `windows-workspace-tests / Windows workspace tests`
- `w365-fixture-tests / W365 fixtures`

Until that update, a failed independent suite can fail the workflow without
being independently merge-blocking.

### Host-only validation

Windows builds first run host-only regression checks for loopback command
quoting and native-process output capture. These verify direct and
shell-wrapped launches, normal stdout/stderr capture, and prompt failure when
an exited process leaves a descendant holding an output handle. Result-gate
regressions also reject empty selections and skipped SDK streaming cases.
These checks do not require PSEC; scheduled ProcessContainer hosts execute the
prebuilt public SDK streaming tests from the Windows SDK test bundle.

The MicroVM infrastructure suite also packs real npm fixture archives and
checks their file lists and contents. It invokes the configured npm CLI
directly, resolving the Windows shim's prefix once rather than for every pack.
Each pack retains a 30-second subprocess budget, including initial resolution,
and failures report npm timing output. The watchdog owns the npm process,
not an intermediate command shell.

### Telemetry component build checks

`Build.Windows.Job.yml` runs native x64/ARM64 telemetry-component jobs alongside
artifact validation after shared production. They verify bundled signed-DLL
loading, empty-path builds and rejection of tampered DLLs, then run default-feature
release consent/policy suites once per architecture. The final
`windows / Windows validation` aggregate requires both telemetry and artifact
success, including rejection of failed, cancelled or skipped dependencies.
Telemetry checks are named `windows / Telemetry component (<arch>)`.

Run locally on Windows from the repository root:

```powershell
.\scripts\ci\check-telemetry-component.ps1
```

The script uses `src\target\telemetry-component-check` for its Cargo output,
removes the tampered copy, and restores the caller's environment.

### Native module lifetime regression

From `src`, run:

```text
cargo build --locked -p mxc-sdk --example module_lifetime_fixture
cargo test --locked -p mxc-sdk --test module_lifetime
```

The fixture runs the production filesystem probe until it times out. The test
then closes its library handle, releases the blocked operation, and checks that
the worker can finish. Removing the probe's module pin must fail this regression.
It runs in a subprocess so an unload
regression cannot crash the test runner. The full native Cargo test suites also
run this test in the independent Windows workspace suites and the macOS build.
Windows builds the fixture as part of its full workspace suite; macOS builds it
before its suite. Both Linux
matrix lanes explicitly build the fixture and run the test in their release
profile with the lane's target.

### Filesystem probe request deadlines

The Windows and Linux builds run public SDK requests with a blocked existence,
object-identity, or delegation probe. Separate cases let those checks finish,
then block Bubblewrap denied- or granted-path resolution, LXC rebound/denied-mount resolution,
or WSLC overlap canonicalization. Each must return a path-specific timeout
without executing the workload. WSLC coverage also calls container provisioning.
A separate process enforces a 15-second watchdog so a missing timeout fails
rather than hanging CI. Fault injection is compiled only under `cfg(test)`;
shipping libraries and executors contain no blocking-path switch.

Run locally from `src`:

```text
cargo test --locked -p mxc-sdk --lib filesystem_probe::launch_tests:: -- --ignored --skip lxc_mount_paths_reject_stalls
cargo test --locked -p mxc-sdk --lib --features wslc filesystem_probe::launch_tests:: -- --ignored
```

Use the first command on Linux (with Bubblewrap installed) and the second on
Windows. Run `lxc_mount_paths_reject_stalls` separately as root with the LXC
command-line tools installed. It creates an empty container without downloading
an image or starting a workload, uses private container storage, and verifies
timeout cleanup. The builds stage `mxc-filesystem-probe-tests` (`.exe` on Windows)
alongside the executor artifacts, but exclude it from the published npm SDK
package. Scheduled Bubblewrap, LXC, and WSLC suites
require this executable, verify the expected tests are present, and run their
backend's cases without rebuilding.

### .NET SDK validation

The SDK, behavioral tests, and Native AOT smoke test target `net8.0` and
`net10.0`; samples and the console driver target `net10.0`. Use the .NET 10 SDK
selected by the root `global.json`; its Microsoft.Testing.Platform runner
selection also applies to `dotnet test`. Windows test bundles explicitly
publish `net10.0`; the Azure two-branch template selects `net8.0` for older
checkouts that do not support `net10.0`.

The .NET SDK job builds and tests both frameworks on Windows, Linux, and macOS.
The Linux LXC and Bubblewrap regression checks and Windows optional-backend
checks run separately for each framework and reject empty test selections.
It installs the pinned Rust toolchain before building either framework.
It publishes and runs the reflection-free JSON Native AOT smoke test for
both .NET 8 and .NET 10, then packs the SDK and installs it into separate
temporary .NET 8 and .NET 10 applications outside the checkout. Each application
calls the platform and backend discovery APIs without `MXC_FFI_DIR` and checks
that its managed SDK assembly matches the package asset for its target
framework. An unsupported-host result is valid; native loading, interop, and
deserialization exceptions still fail the check. These package checks do not
require an available containment backend. Each consumer also checks that
execution fails when its packaged native library is removed.

From `sdk/dotnet`, run:

```text
dotnet build Microsoft.Mxc.Sdk.slnx -c Release
dotnet test --solution Microsoft.Mxc.Sdk.slnx -c Release --no-build
```

To run the same packed-SDK check as CI, use PowerShell 7 from any directory:

```powershell
& <repo>\scripts\ci\test-dotnet-package.ps1
```

First build the solution as above to restore its dependencies. The script
packs the SDK in Release configuration, runs both temporary consumers, and
removes their isolated package caches and output afterward. Use
`-Configuration Debug` to pack a Debug build instead. It temporarily clears
`MXC_FFI_DIR` and restores the caller's value when finished. The temporary
directory must be outside a checkout. Both .NET 8 and .NET 10 runtimes must be
installed.

### Local Node SDK package validation

From `sdk/node`, run `npm run typecheck` before pushing SDK changes. It builds
the SDK and unit tests, packs the SDK, installs it into an isolated temporary
integration project, and compiles every integration test. To repeat only the
packed-package check after building the SDK, run `npm run typecheck:integration`.
Neither command runs sandbox workloads.

The integration jobs install a packed SDK rather than building `sdk/node/dist`
in the checkout. Test-only private type imports must resolve from the installed
package, matching the runtime helpers. The isolated check prevents local
checkout build output from hiding missing package imports.

The Windows Node SDK integration jobs run Node.js 24.21.0 and 26.13.0 in
both GitHub Actions and Azure Pipelines.

### Linux LXC dispatch coverage

The primary Linux build runs pinned LXC discovery, engine dispatch, exact-JSON
FFI routing, and SDK-helper tests on x64 and arm64. These routing tests need
neither LXC nor root: the backend rejects their invalid configuration before
creating a container. The FFI pin selects
`extern_spawn_json_reaches_the_lxc_backend`, which exercises `mxc_spawn_json`.
Keep the workflow selector aligned when renaming the test; the step fails if a
pin runs no passing tests, even when Cargo exits successfully.

### LXC (`lxc-e2e.yml`)

A separate workflow, because the primary Linux lane does not install LXC and
does not run as root. It triggers on PRs targeting `main`, so a PR stacked on
another branch gets no LXC gating until it is retargeted — dispatch it manually
for a stacked head.

The Linux .NET SDK job also installs LXC and runs the public V1
`MxcContainerLxcE2ETests` as root. Keep its test filter aligned with the class
name; the job rejects an empty selection or a run without passing tests.

The Linux .NET SDK job also installs Bubblewrap and strictly runs
`MxcContainerBubblewrapE2ETests.Spawn_OutlivesTheThreadThatSpawnedIt`. The
backend availability gate turns a missing Bubblewrap prerequisite into a
failure, and the exact-method filter plus result-count check ensures the
regression itself ran and passed.

### WSLC gateway image

`wslc-gateway-image-check` rebuilds the committed WSLC gateway images on
Windows x64 and fails if they don't match the source. Regenerate them with
`scripts/build-wslc-gateway-image.ps1`; see
[WSLC gateway image](wslc-gateway-image.md).

### Local Windows SDK proxy checks

The Node, .NET, and Rust SDK tests can exercise ProcessContainer with an external
unpackaged, non-AppContainer proxy. The client uses egress deny, ingress allow,
and host loopback allow, with no `allowedProxyPeer`. WinHTTP uses the native
per-container proxy configuration without a workload-side proxy override.

Set `MXC_TEST_PROXY_ORIGIN_URL` to an HTTP origin reachable by the proxy and
`MXC_TEST_PROXY_EXPECTED_BODY` to a nonempty substring of its response. Use a
non-loopback origin for this WinHTTP scenario. Set
`MXC_ENABLE_PROCESSCONTAINER_PROXY_TESTS=1` for Node and .NET. Node starts the
package's `wxc-test-proxy.exe`; .NET and Rust require an already-running proxy at
`MXC_TEST_PROXY_URL`. Keep that proxy alive until both suites finish.

| Directory | Selector |
| --- | --- |
| `sdk/node/tests/integration` (after build) | `node --test --test-name-pattern="unpackaged proxy" dist/windows-process-container.test.js` |
| `sdk/dotnet` | `dotnet test Microsoft.Mxc.Sdk.Tests/Microsoft.Mxc.Sdk.Tests.csproj --filter FullyQualifiedName~MxcContainerProxyE2ETests` |
| `src` | `cargo test -p mxc-sdk --test streaming_processcontainer processcontainer_unpackaged_proxy_reaches_origin -- --ignored --test-threads=1` |

Select the current native build using `MXC_FFI_DIR` for Node and the managed
prebuilt-native MSBuild properties for .NET. These are opt-in host tests, not
substitutes for the PR build matrix.

### Local Windows capture diagnostics benchmark

From `src`, run:

```text
cargo test --release -p mxc-sdk --lib benchmark_high_cardinality_network_capture -- --ignored --nocapture
```

This opt-in benchmark exercises the production network extractor, bounded
aggregation, denial deduplication, v5 document construction, JSON writing, and
version-specific validation. It compares repeated signatures with changing
filter IDs and ephemeral local ports for connections to the same destination,
at 4,096, 100,000, and 1,000,000 events. It reports retained groups, output bytes,
post-TDH processing time, document construction/writing time, and average
version-dispatching validation versus direct v5 deserialization time.
It also checks denial and overflow accounting. Timings are measurements, not
CI pass/fail thresholds. This synthetic decoded-event workload excludes TDH
decoding, ETL I/O, and native trace stop/close, so it is not an end-to-end OS
capture or teardown measurement.

## Azure Pipelines (optional on PRs, required on `main`)

The ADO pipeline (`MXC-PR-Build`) is the Azure version of the PR pipeline. The official
and PR Azure pipelines share the same YAML core, so running `/azp run` on a PR before
check-in is a good way to confirm your change does not inadvertently break that core.
It runs automatically on merge to `main`.

Microsoft ADO policy disables automatic PR-build runs to prevent unreviewed
code (e.g. from external forks) from executing on internal pipeline agents.
A Microsoft reviewer with repo write access can manually trigger it on a PR by
commenting `/azp run` on the pull request. Use this when you want to run the Azure
build against a change before merge.

Pipeline status:
[MXC-PR-Build](https://microsoft.visualstudio.com/Dart/_build?definitionId=192146).

## Dependency feed check (`dependency-feed-check`)

`dependency-feed-check` verifies Rust, npm, and NuGet dependencies through the
public, anonymous-read **MxcDependencies** Azure Artifacts feed before the native
builds start. The three checks run independently; the existing required status
fails if any check fails, is cancelled, or skips.

- Cargo fetches the locked crates for all supported native targets using
  `.azure-pipelines/.cargo/config.public.toml`.
- The npm check downloads registry packages from every tracked `package-lock.json`,
  including optional packages for other operating systems and architectures. It
  verifies the locked SHA-512 hashes without installing packages or running
  lifecycle scripts. Lockfiles retain their public npm URLs; the check requests
  the corresponding tarballs through MxcDependencies, without using the npm cache.
- The NuGet check restores every tracked `.csproj` with .NET 8 and .NET 10 SDKs
  available. It uses `.azure-pipelines/.nuget/nuget.public.config` as its only
  package source, an empty packages directory, and no HTTP cache. It does not
  build projects or run backend tests.

A package absent from the feed fails the check even if it is available from the
public registry. Anonymous reads cannot save missing upstream packages. These
checks do not populate the feed or change the registries used by other jobs.
The feed must contain existing dependencies as well as newly introduced
versions; an unchanged dependency can fail if it has never been cached.

For a missing Cargo dependency, someone with Contributor access to the shine-oss
Mxc project must:

1. Run the [**MXC-Update-Feed-Dependencies**](https://dev.azure.com/shine-oss/mxc/_build?definitionId=33)
   pipeline in shine-oss using the **Run pipeline** button, with `prNumber` set to the PR's number.
2. Re-run the failed dependency feed check.

The seed pipeline currently handles Cargo only. For missing npm or NuGet
dependencies, ask a feed Contributor to cache the reported package versions
through an authenticated request to the MxcDependencies npm or NuGet endpoint, then
rerun the check. Upstream versions marked `Available in ...` are still in the
feed's waiting period: wait for availability or keep an already available
dependency version. Do not add a public-registry fallback to bypass the wait
or a missing package.

### Why two feeds

Official (signed) ADO builds use a *separate* internal feed, **Mxc-Azure-Feed**,
including the internal Rust toolchain and 1ES Rust tasks that the public feed
cannot serve. The GitHub check establishes availability in MxcDependencies; it
does not authenticate to or prove availability in the internal feed. Internal
feed permission, upstream, and network failures still need Azure validation.