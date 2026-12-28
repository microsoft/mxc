# Building and validating the Python SDK

> **Audience:** MXC developers

The Python SDK is in `sdk/python`; its public APIs are under `mxc.v1`,
`mxc.v1.aio`, and `mxc.v1.dev`. It uses the existing release-coupled `mxc_ffi`
C ABI, not executor subprocesses. No additional Rust implementation crate or
CPython extension is needed.

## Local development

Use Python 3.12 or later and the Rust toolchain pinned in `src/rust-toolchain.toml`.
Create/activate a virtual environment, then install the tooling:

```text
python -m pip install -c sdk/python/requirements-ci.txt build setuptools wheel pytest pytest-asyncio ruff mypy uv PyYAML packaging markdown-it-py
```

From `src`, build the native library:

```text
cargo build --locked --release -p mxc_ffi
```

On Windows, lifecycle testing additionally needs `isolation_session,wslc`
and the matching WSLC daemon:

```text
cargo build --locked --release -p mxc_ffi -p mxc-sdk --lib --bins --features isolation_session,wslc
```

From the repository root:

```text
python sdk/python/tools/stage_runtime.py --native-dir src/target/release
```

From `sdk/python`:

```text
python -m ruff check .
python -m ruff format --check .
python -m mypy
python tools/check_abi.py
python tools/generate_contract.py --check
python tools/sync_version.py --check
python tools/generate_reference.py --check
python -m pytest -q
```

The native tests use the staged library. An explicit `MXC_FFI_DIR` is useful
for selecting an isolated checkout build; it must contain the same product
version. Native modules stay loaded while handles and background calls exist.

`pytest -m "not native"` runs host-independent checks. Functional tests probe
backend availability and report platform skips honestly. Required backend
lanes set `MXC_PYTHON_BACKEND` and `MXC_PYTHON_REQUIRE_EXECUTION=1`; lifecycle
lanes also set `MXC_PYTHON_LIFECYCLE_BACKEND`. A required backend cannot skip.
The WSLC scenario uses explicit unrestricted networking to pull its image;
`MXC_WSLC_TEST_IMAGE` selects the fixture image.

For changes to the ABI, update private declarations and the matching tests.
`tools/check_abi.py` checks function signatures and result-structure field
layouts against the Rust sources. For product versions or SDK targets,
regenerate with `sync_version.py` and `generate_contract.py`. Public API changes
also require `generate_reference.py` and consumer examples.

## Wheel packaging and installed consumers

The CI packaging driver consumes existing native build outputs and verifies
their CPU architecture. It copies only the selected runtime, checks complete
WSLC payloads, and excludes the optional NVX bundle from the base wheel:

```text
python scripts/ci/package-python-sdk.py --target x86_64-pc-windows-msvc --native-dir src/target/release --output output/python-wheels --wheelhouse
python scripts/ci/check-python-release.py --wheels output/python-wheels/*.whl
python -m uv publish --no-config --dry-run --trusted-publishing never output/python-wheels/*.whl
python scripts/ci/test-python-wheel.py --wheel-directory output/python-wheels --offline --backend process
```

Supported targets are Windows x64/ARM64, Linux x64/ARM64, and macOS ARM64.
Windows ARM64 can be packaged on x64 after cross-compilation; native execution
requires an ARM64 host. Linux packages use `auditwheel` and `patchelf` to bundle
OpenSSL dependencies. The Ubuntu 24.04 artifacts require glibc 2.39; packaging
must fail rather than label a newer native requirement as compatible with an
older system. Azure cross-packaging selects ARM64 OpenSSL from the shared
`install-linux-arm64-tls.sh` helper through `AUDITWHEEL_LD_LIBRARY_PATH`.
macOS uses `delocate-wheel` and the Seatbelt minimum of macOS 15.

The installed consumer creates a fresh environment outside the checkout,
installs the wheel and offline test dependencies, and copies tests/fixtures
without copying Python sources or the checkout's pytest configuration.
It removes native/source overrides and asserts that imports come from the
installed environment. It also removes the packaged native library in a
separate process and requires a loading failure.
Consumer subprocesses use a 10-second WSLC daemon idle timeout and one-second
polling so warm daemons release installed files before temporary-directory
cleanup. These settings do not change the parent process or production defaults.

Required lanes inspect JUnit cases, not just exit status: empty, skipped,
failed, or renamed required scenarios fail. Tests exercise captured execution,
pipes, timeouts, cancellation, terminal I/O and cleanup through public APIs.
Lifecycle lanes additionally require the selected backend's full lifecycle.
The WSLC lane also requires interruption of a live execution while container
stop is pending.

## CI ownership

- GitHub: `Build.yml` calls `SDK.Python.Test.Job.yml`. Quality checks run on
  Python 3.12 and 3.14; native wheel jobs use the existing five build artifacts,
  with installed consumers on the matching native architectures.

- Scheduled GitHub validation reuses those wheels and offline dependencies
  in `Validation.Tests.Matrix.Job.yml`. ProcessContainer, IsolationSession,
  WSLC, MicroVM, Bubblewrap, LXC and Seatbelt hosts run required public Python scenarios.
  Native backend tests run before Python-only setup. Python validation still
  runs after native test failure when prerequisites succeeded; failures in
  either suite remain failures of the job.

- Azure: `Python_SDK` in `1ES.Build.Stages.yml` calls `SDK.Python.Job.yml` for
  quality, packaging, native consumers and the combined
  `mxc-python-sdk-package` release payload. Windows/Linux ARM64 are
  cross-packaged there; GitHub/native validation owns their execution coverage.

No Python packaging or validation job compiles native code. Native builds,
feature selection and signing remain in the existing native jobs.

The MicroVM host installs both matching wheels and requires a real
`mxc.v1.dev.run_json` execution with experimental authorization. The consumer
removes native and runtime-bundle overrides and checks the optional package is
under its installed environment. A missing, skipped, or failed execution fails
the lane; registration-only checks do not satisfy it.

## Optional runtime and release

Windows x64 builds also package the approved signed NVX bundle separately as
`microsoft-mxc-nvx-runtime-win-amd64`. Installing that package registers its
directory with the native runtime; its Python package version must exactly
match the SDK. It does not grant experimental authorization.

`check-python-release.py` requires five correctly tagged base wheels, one
separate runtime wheel, and one consistent package version. The manually
queued `1ES.Release.Python.yml` consumes only the official build payload and
uses the existing successful-source-build/tag gate before uploading.
Publishing tools are installed using the constraints included in that payload.
Uploads use pinned `uv`; validation checks package metadata and renders the
Markdown README without Docutils. The publisher reads the approved service
connection's `.pypirc` entry and passes credentials to uv through the subprocess
environment, not command-line arguments. Ambient publishing credentials and
index configuration cannot replace that entry.
Maintainers must configure PyPI project ownership and an approved
`TwineAuthenticate` upload service connection, then supply that connection and
its repository name when queuing the release. There is no embedded credential,
automatic publication, or release from unvalidated PR artifacts.
