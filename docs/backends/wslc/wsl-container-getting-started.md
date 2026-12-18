# WSLC Getting Started — Running Linux Containers from Windows via MXC

> **Audience:** MXC consumers

This guide walks you through setting up the WSL Container (WSLC) backend for
MXC, which lets you run Linux containers on Windows using the WSLC SDK.

> **Note:** WSLC is a stable v0.9 backend and does not require a runtime
> experimental opt-in. Rust/native builds still require the compile-time
> `wslc` feature and the external WSLC SDK/runtime prerequisites below.

## Prerequisites

| Requirement | Details |
|---|---|
| **Windows 10 1903 (build 18362.1049)+ on x64, or Windows 10 2004 (build 19041)+ on ARM64** | WSL 2's own [system requirements](https://learn.microsoft.com/windows/wsl/install-manual#step-2---check-requirements-for-running-wsl-2). MXC does not check the OS version itself — see [How an unsupported Windows version is reported](#how-an-unsupported-windows-version-is-reported) below. The WSL runtime package installs only on build 19041 and later, so in practice a 1903/1909 host still needs an upgrade to reach the WSL version below. |
| **WSL 3.0.5+** | The installed WSL runtime package must meet the WSLC minimum; see Step 1 below for installation |
| **WSLC SDK** | `wslcsdk.dll` is a separate client SDK and must be in the same directory as the running executable (`wxc-exec.exe`, or your own binary when using the Rust SDK) |
| **Container images** | Reachable from a registry, already cached, or supplied as a local tar |

### How an unsupported Windows version is reported

MXC deliberately carries **no minimum-Windows-version check** of its own. Hardcoded
build floors would duplicate requirements that WSL owns and revises, and the WSL
tooling already reports them, so MXC asks the WSLC SDK instead of the OS.

The single host gate is `WslcGetMissingComponents()`, called from
`wslc_common::is_available()` — which backs the `platform_support()` (Rust) /
`GetPlatformSupport()` (C#) and `available_backends()` probes — and again from
each backend preflight before a container is created.

On a host too old for WSL 2, the WSL runtime package cannot be installed, so that
call reports `WslPackage` (and usually `VirtualMachinePlatform`) missing. The
practical consequences are:

- the platform-support probes omit `wslc` from the available backends, and
- a WSLC run fails with the `WSLC runtime unavailable` error below, whose guidance
  points at `wsl --update`.

Running `wsl --update` on such a host is what surfaces the version verdict, from
WSL itself:

```text
Windows version 10.0.<build> does not support the packaged version of Windows Subsystem for Linux.
Install the required update via Windows update or via: <KB link>
For information please visit https://aka.ms/wslinstall
```

The WSLC SDK carries the same verdict as an HRESULT. `wslcsdk.dll` statically links
WSL's service-connect guard, which raises `WSL_E_OS_NOT_SUPPORTED` (`0x80040327`)
when the host is neither Windows 11 nor has the WSL support interface — or
`WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED` (`0x80040321`) when the legacy `lxss`
optional component is absent as well. Any SDK call that reaches the WSL service
can return it, so an unexpected `0x80040327` from a WSLC operation means the host
OS is below WSL 2's floor, not that WSL is merely uninstalled.

## Step 1 — Install WSL 3.0.5+

The WSLC SDK requires WSL version 3.0.5 or later. Update WSL to the latest
version:

```powershell
wsl --update
```

Verify your WSL version after updating:

```powershell
wsl --version
```

The WSL version should be **3.0.5.0 or later**. If `wsl --update`
does not bring you to the required version, build WSL from the `master`
branch:

```powershell
git clone https://github.com/microsoft/WSL.git
cd WSL
git checkout master
```

Follow the build instructions in the WSL repository README to build and install.

> **Note:** Building the WSL repo installs the **WSL runtime** (the system
> service). This is separate from `wslcsdk.dll`, which is the client SDK
> library. The DLL is bundled in the `mxc-sdk` package under `build/wslc_common/` and
> is automatically extracted when you build MXC with `--with-wslc` (Step 2).

## Step 2 — Build MXC with WSLC support

Build `wxc-exec.exe` with the `wslc` feature flag. This compiles the WSLC
backend and copies `wslcsdk.dll` next to the binary:

```powershell
cd <repo-root>
.\build.bat --with-wslc
```

Verify the binary starts without errors:

```powershell
.\src\target\x86_64-pc-windows-msvc\release\wxc-exec.exe --help
```

> **Note:** paths in this guide use the x64 target directory. On an ARM64 host
> `build.bat` targets `aarch64-pc-windows-msvc`, so substitute that directory.
> The WSLC scripts under `scripts\` and `tests\scripts\` pick the host-arch
> directory themselves.

> **Note:** `wxc-exec.exe` does **not** require `wslcsdk.dll` at startup. The
> DLL is loaded at runtime only when the WSLC backend is invoked. All other
> backends (Process Container, Windows Sandbox) work without it.

## Step 3 — Container images (optional pre-pull)

A run pulls its image on a cache miss, so you can skip straight to
Step 4. Pre-pulling is still worth doing in two cases: to keep the
download off the critical path of a later run, and to populate a cache
for a host that cannot reach a registry.

```powershell
cd <repo-root>
.\scripts\setup-wslc.ps1 -Image alpine:latest, python:3.12-alpine
```

Or pull a single image directly:

```powershell
.\src\target\x86_64-pc-windows-msvc\release\wxc-exec.exe `
    --setup-wslc --image alpine:latest
```

Repeat `--image` to pull several in one go, which opens each store once instead
of once per image:

```powershell
.\src\target\x86_64-pc-windows-msvc\release\wxc-exec.exe `
    --setup-wslc --image alpine:latest --image python:3.12-alpine
```

Pulled images persist in the cache until you remove them — pay the
cost once per image, not once per run.

> **Storage path consistency:** the cache lives under the WSLC
> `storage_path` (default `%TEMP%\mxc-wslc-sessions`). If your runtime
> configs override `wslc.storagePath`, pass the same
> value here with `-StoragePath` (or `--storage-path` on
> `wxc-exec.exe`), otherwise the runner will not find what you just
> pulled and will pull it again under its own path.

> **Container lifecycle operations use a different store.** The lifecycle
> daemon leases its store from a pool under
> `%LOCALAPPDATA%\mxc\wslc-store-slots` (or `%TEMP%\mxc\wslc-store-slots` when
> `%LOCALAPPDATA%` is unresolvable), which `-StoragePath` does not reach.
> Warm it with `setup-wslc.ps1 -DaemonSlots 1`, or `--wslc-daemon-slots 1` on
> `wxc-exec.exe`; both default to 0, and each slot warmed costs another pull
> and another multi-GiB store. See
> [the lifecycle guide](wslc-state-aware.md#image-store).

> **Bring-up reaches the network.** A cache miss makes the host fetch
> from the image's registry before the container starts. That fetch is
> outside the sandbox's own network policy, so a config declaring
> `network.egress.default: "deny"` is **refused** rather than pulled —
> warm the cache first, or set `wslc.imageTarPath`. A config that
> allows egress pulls on a miss.

### Limiting which registries a machine may use

An administrator can restrict runtime pulls to named registries with a
`REG_MULTI_SZ` value under the machine policy key:

```
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Mxc
    WslcAllowedImageRegistries  (REG_MULTI_SZ)
        docker.io
        mcr.microsoft.com
```

A reference with no registry (`alpine:latest`) resolves against
`docker.io`. With no value configured the machine is unmanaged and any
registry may be used. A value that exists but cannot be read permits
**nothing**, so a misconfigured policy denies rather than silently
falling open. The allowlist governs runtime pulls only; `--setup-wslc`
and `wslc.imageTarPath` are unaffected.

See [`wslc-registry-allowlist-policy.md`](wslc-registry-allowlist-policy.md)
for the full administrator reference, including deployment and verification.

### How long a pull may take

A single pull is bounded at 540 seconds; `MXC_WSLC_PULL_TIMEOUT_SECS`
overrides it.

An image pull during `provision` must also finish at least 60 seconds before
the client's daemon-call deadline, so that a slow registry causes a failed provision
rather than a timeout that abandons a container. Raising the budget past
540 seconds on that path therefore needs
`MXC_WSLC_DAEMON_CALL_TIMEOUT_SECS` (default 600) raised with it.

## Step 4 — Verify WSLC is working

Run the included hello world example config from the repo root:

```powershell
cd <repo-root>
.\src\target\x86_64-pc-windows-msvc\release\wxc-exec.exe --debug examples\wslc_hello_world.json
```

Expected output:

```
Hello from WSL Container!
Linux <hostname> 6.6.x-microsoft-standard-WSL2 ... x86_64 Linux
```

## Warming the cache

The day-to-day flow is a single command:

```powershell
.\src\target\x86_64-pc-windows-msvc\release\wxc-exec.exe my-config.json
```

The first run of a given image pays for its download; later runs read
it from the cache. To pay that cost ahead of time instead — or to
prepare a machine that will run offline — warm the cache first:

```powershell
.\scripts\setup-wslc.ps1 -Image <image>
```

### How warming works

A store is a directory holding a `storage.vhdx`, and the SDK offers no way to
write into one directly — a pull needs a live session. So warming opens a
short-lived WSLc session against each target store, pulls every requested image
into it, and releases it. The session is only a way to reach the file; what
persists is the VHDX, which a later run or a lifecycle daemon reads.

One session is opened per *store*, not per image, so warming three images into
two stores costs two sessions rather than six. Passing every image to one
invocation is therefore cheaper than invoking the tool once per image:

```powershell
.\scripts\setup-wslc.ps1 -Image alpine:latest, python:3.12-alpine -DaemonSlots 1
```

That warms two stores — the create-and-run store and lifecycle slot 0 — with
both images, booting two utility VMs in total.

## Usage

### TypeScript SDK

Create a V1 `ContainerRequest` with WSLC configuration and use `spawn`
for live output:

```typescript
import { spawn, type ContainerRequest } from '@microsoft/mxc-sdk/v1';

const request: ContainerRequest = {
  containment: {
    type: 'wslc',
    config: { image: 'python:3.12-alpine', cpuCount: 2, memoryMb: 1024 },
  },
  command: 'python3 -c "print(\'Hello from WSLC\')"',
  network: {
    egress: { default: 'allow' },
    ingress: { default: 'allow', hostLoopback: 'allow' },
  },
  timeoutMs: 30_000,
};

const child = await spawn(request);
try {
  child.standardOutput?.on('data', (data) => process.stdout.write(data));
  child.standardError?.on('data', (data) => process.stderr.write(data));
  console.log(await child.wait());
} finally {
  child.dispose();
}
```

Create-and-run WSLC execution uses separate stdout and stderr pipes, and a stdin
pipe only when started with stdin, and does not expose a caller-controlled PTY.
See [Sending input (stdin)](#sending-input-stdin) for how to give a command
input.

### Rust SDK

The Rust SDK (`mxc-sdk`) runs WSLC **in-process** — it does not spawn
`wxc-exec.exe`. Build the crate with its `wslc` feature, select the backend with
`Containment::Wslc`, and run the request directly:

```toml
# Cargo.toml
[target.'cfg(target_os = "windows")'.dependencies]
mxc-sdk = { path = "…/src/mxc-sdk", features = ["wslc"] }
```

```rust
use mxc_sdk::v1::{self, configs::WslcConfig, ContainerRequest, Containment};

let wslc = WslcConfig {
    image: "python:3.12-alpine".to_string(),
    cpu_count: Some(2),
    memory_mb: Some(1024),
    ..Default::default()
};
let request = ContainerRequest {
    containment: Containment::Wslc(wslc),
    ..ContainerRequest::new("python3 -c \"print('Hello from WSLC')\"")
};

// Run to completion, capturing output…
let output = v1::run(request.clone(), Default::default())?;
println!("{}", String::from_utf8_lossy(&output.stdout));

// …or stream it live (read stdout/stderr while it runs, kill it, wait).
let mut process = v1::spawn(request, Default::default())?;
let stdout = process.take_stdout().expect("stdout");
```

`WslcConfig` mirrors the `wslc` settings of the `1.0.0` contract below;
`WslcConfig::default()` matches the SDK default (`alpine:latest`). Settings
added in `1.1.0-alpha`, such as [named volumes](#named-volumes), are available
only through MXC request JSON. The typed request is validated by the same
native engine as executor requests.

Notes and limits:

- **Windows only.** Selecting `Containment::Wslc` on Linux/macOS, or without the
  `wslc` feature, fails with `ErrorCode::UnsupportedContainment`.
- **Stdin.** `v1::spawn` returns a writable stdin through
  `MxcProcess::take_stdin()`; drop it to give the command end-of-file.
  `v1::run` gives the command end-of-file. See
  [Sending input (stdin)](#sending-input-stdin).
- **No host pid.** The process runs inside the WSL VM, so `Sandbox::id()` is `0`;
  use `kill()` (which stops the container and everything in it) to terminate it.
- **Discovery.** `platform_support()` lists `"wslc"` in `available_methods` only
  when this host can actually run it (`wslcsdk.dll` loads and the WSLC runtime
  reports no missing components).

### Sending input (stdin)

Stdin is forwarded to create-and-run commands and to commands run in a
provisioned container (container lifecycle operations).

| Flow | Stdin |
|---|---|
| CLI: `wxc-exec` with a `wslc` config, or `wxc-exec --operation exec` | The executor's own stdin is forwarded when it is a pipe, a file, or `NUL`, for example `type input.txt \| wxc-exec.exe config.json` or `wxc-exec.exe config.json < input.txt`. A terminal is not forwarded: the command sees end-of-file at once, and the executor prints a warning to stderr. |
| Create-and-run from an SDK: `spawn` (Rust), `MxcContainer.Spawn` (.NET), `spawn` (Node) | The returned process exposes a writable stdin. Close it to give the command end-of-file. Waiting on the process closes a stdin the caller did not take. Once the command exits, or is killed, its stdin is closed, so a pending write fails rather than hangs. If forwarding written input fails for any other reason, `wait` reports the failure. |
| Lifecycle exec from an SDK: `spawn_in_container` (Rust), `MxcLifecycle.SpawnInContainer` (.NET), `spawnInContainer` (Node) | The returned process exposes a writable stdin. Close it to give the command end-of-file. |

The run-to-completion helpers (`run`, `run_in_container`, `Run`,
`RunInContainer`, `runInContainer`) take no input, so a command that reads
stdin sees end-of-file at once.

The executor reads its own stdin on a background thread as the command runs,
so a stdin that never closes does not delay a command that does not read it.
A command that exits before reading all its input is not an error. If reading
the executor's stdin fails while the command runs, the executor stops the
container before the command's stdin is closed, and reports the run as failed,
even when the run also timed out. If the stop cannot be confirmed, the command's
stdin stays open until the container is torn down, so the command never reads
the cut-short input as complete.

A command that exits while a large amount of its input is still unread (more
than the few hundred KiB the WSLc SDK buffers) completes late: the SDK reports
its exit 30 seconds or more after the command ends, and may drop output the
command wrote after its input backed up. When that happens the executor, or
the SDK process's warnings, report that output may be incomplete. Even a
command such as `head -n 1` that stops reading early is delayed this way, so
keep input to a command that may not read all of it small.

A `timeout` still ends a command that waits on a stdin that never closes.

See [exec stdin](wslc-state-aware.md#exec-stdin) for lifecycle-exec details.

## Configuration Reference

### JSON config

WSLC-specific settings go under `wslc` in the JSON config:

| Field | Type | Default | Description |
|---|---|---|---|
| `image` | string | `"alpine:latest"` | Container image (DockerHub, GHCR, MCR, etc.) |
| `targetOs` | string | `"linux"` | Container OS for create-and-run execution. Omit it or use `"linux"`; other values are rejected |
| `cpuCount` | number | Host default | Number of CPU cores for the container |
| `memoryMb` | number | Host default | Memory limit in MB |
| `gpu` | boolean | `false` | Enable GPU passthrough |
| `storagePath` | string | System default | Host path for container storage (VHD). Create-and-run execution only |
| `imageTarPath` | string | — | Path to a local tar file to import as the image |
| `portMappings` | array | `[]` | Host→container TCP forwards; each entry takes `windowsPort` and `containerPort` |
| `namedVolumes` | array | `[]` | Durable volumes kept in the `storagePath` store. Requires schema `1.1.0-alpha` and `storagePath`. Create-and-run execution only. See [Named volumes](#named-volumes) |

### `containerId` names the WSL session

A create-and-run request names its WSL session after the top-level
`containerId`. The field is optional: omit it and the run gets a generated
name of the form `mxc-wslc-<uuid>`, fresh on every run.

Supply your own only when you need a name you can recognise — two runs sharing
one `containerId` are not isolated from each other by the id alone.

### Port mappings

```json
"wslc": {
    "portMappings": [
        { "windowsPort": 8080, "containerPort": 80 }
    ]
}
```

TCP only — the WSLC SDK runtime returns `E_NOTIMPL` for UDP, so a `"udp"`
protocol is rejected. Two entries claiming the same `windowsPort` are also
rejected.

With the [built-in proxy](#built-in-proxy), including a policy that denies
everything else, the mapping is set on the proxy container, which relays it to
the workload's `containerPort`. Each mapping is reachable only on Windows
`127.0.0.1`, regardless of `network.ingress`, and the workload sees the proxy
container's address as the source. Each mapping accepts at most 512 open
connections; more wait until one closes.

The separate `provision` operation takes the same list under
`wslc.provision.portMappings`, which requires schema `1.1.0-alpha`:

```json
{
    "version": "1.1.0-alpha",
    "phase": "provision",
    "containment": "wslc",
    "wslc": {
        "provision": {
            "portMappings": [
                { "windowsPort": 8080, "containerPort": 80 }
            ]
        }
    }
}
```

The lifecycle daemon creates one container per sandbox, so a forward belongs
to the sandbox that declared it. The session-wide `cpuCount` / `memoryMb` /
`gpu` settings size the session rather than the sandbox, so a lifecycle caller
asks for them on a separate `provision-session` operation and then names the
returned session on each `provision`:

```json
{
    "version": "1.1.0-alpha",
    "phase": "provision-session",
    "containment": "wslc",
    "wslc": {
        "provisionSession": { "cpuCount": 4, "memoryMb": 8192 }
    }
}
```

```json
{
    "version": "1.1.0-alpha",
    "phase": "provision",
    "containment": "wslc",
    "wslc": {
        "provision": {
            "image": "alpine:latest",
            "sessionId": "wslcsess:0123456789abcdef0123456789abcdef"
        }
    }
}
```

Every sandbox in the session shares that VM, so `cpuCount: 4` means the VM has
four virtual CPUs rather than four per sandbox. Omitting `sessionId` joins an
implicit session shared by every request that names none, which is what a WSLC
`provision` has always done. Release the session with `deprovision-session`
once its sandboxes are gone; it is refused while any remain. See
[the lifecycle guide](wslc-state-aware.md#sessions).

`storagePath` is create-and-run-only
for a different reason: the daemon leases its store from a slot pool rather
than taking a caller-named path, so warming its cache is a separate step. See
[the lifecycle guide](wslc-state-aware.md#image-store).

### Named volumes

A create-and-run request can mount durable volumes that outlive the run, for
example a package cache or `node_modules` that later runs reuse. This setting
requires schema `1.1.0-alpha`, so send it as MXC request JSON: `wxc-exec`, or
the V1.Dev JSON entry points (`mxc_sdk::v1::dev::run_json` / `spawn_json` in
Rust, `V1.Dev` in .NET, `v1/dev` in Node). The typed `WslcConfig` does not
expose it.

```json
{
    "version": "1.1.0-alpha",
    "containment": "wslc",
    "process": { "commandLine": "sh -c 'echo run >> /state/log; cat /state/log'" },
    "network": { "egress": { "default": "allow" } },
    "wslc": {
        "image": "alpine:latest",
        "storagePath": "D:\\mxc\\wslc-store",
        "namedVolumes": [
            {
                "name": "state",
                "containerPath": "/state",
                "owner": { "uid": 1000, "gid": 1000 }
            },
            { "name": "seed", "containerPath": "/seed", "readOnly": true }
        ]
    }
}
```

Each run appends a line to `/state/log` and prints the whole file, so the
output grows by one line per run. The `egress` policy lets a fresh store pull
`alpine:latest`; omit it only if the image is already cached in the store or
supplied with `imageTarPath`.

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | string | — | At least two characters: a lowercase ASCII letter or digit, then lowercase letters, digits, `_`, `.`, or `-`. Windows device names such as `con` and `nul` are rejected. Identifies the volume within the store |
| `containerPath` | string | — | Canonical absolute mount path other than `/`: no empty, `.` or `..` segments and no trailing `/`. Two volumes cannot share a path |
| `readOnly` | boolean | `false` | Mount the volume read-only |
| `owner` | object | root | `uid` and `gid` of the volume's root directory, applied only when the volume is created |

Behavior and limits:

- **`storagePath` is required.** Volumes are stored in the session store at
  `storagePath`. Without it, the store would be under `%TEMP%`, where
  temporary-file cleanup could delete the volumes, so the request is rejected
  before a session is created. Choose a persistent directory, and use the same
  `storagePath` on every run that should see the same volumes.

- **Created on first use.** A volume that does not exist in the store is
  created when the run starts; later runs reuse it. A new volume starts with
  whatever the image has at `containerPath`. Changing `owner` later does not
  change an existing volume.

- **One live session per store.** Runs that share a `storagePath` must not
  overlap. A second live session fails with `the image store at ... is already
  held by another live session`. Serialize such runs, or give parallel runs
  separate stores. See [Troubleshooting](#troubleshooting).

- **Size.** Each volume is a dynamically expanding disk that can grow up to
  128 GiB. It uses host disk space only for the data written to it.

- **Create-and-run execution only.** Container lifecycle operations do not
  accept `namedVolumes`.

- **Cleanup.** MXC never deletes named volumes. Remove them by deleting the
  `storagePath` directory once no run is using it; this also removes the
  store's cached images.

### Image sources

> The store is consulted first in every case. A miss pulls from the
> registry, except with `imageTarPath`, which imports the tar instead.
> See [Step 3](#step-3--container-images-optional-pre-pull) for warming
> the cache ahead of time.

**1. From DockerHub (default registry):**

```json
"wslc": { "image": "alpine:latest" }
```

**2. From a custom registry (no auth):**

```json
"wslc": { "image": "ghcr.io/linuxserver/baseimage-alpine:3.21" }
```

Tested registries: DockerHub, `mcr.microsoft.com`, `ghcr.io`, `quay.io`.
Private registries needing credentials are not supported yet; pre-pull
those out of band or supply a tar.

**3. Import from a local tar file (never touches a registry):**

```json
"wslc": {
  "image": "my-image:latest",
  "imageTarPath": "C:\\path\\to\\image.tar"
}
```

Both `docker export` (rootfs) and `docker save` (image archive) formats are
supported — the format is auto-detected. Tar import happens on first use;
no separate `--setup-wslc` step is required.

### Network configuration

| Type | Exact policy | WSLC behavior |
|---|---|---|
| Bridged | Egress, ingress, and host-loopback defaults all `allow`, without egress rules | The container gets an address on a NAT network in the session VM. It can reach the internet, the local network, and TCP services on Windows `127.0.0.1` at `host.wslc.internal`, and [port mappings](#port-mappings) forward Windows ports into it. Nothing is filtered. With container lifecycle operations, each sandbox has a network of its own, so sandboxes in one session can't connect to each other's container addresses, though mapped ports stay reachable inside the session; see [Bridged networking](wslc-state-aware.md#bridged-networking). |
| Isolated | All three defaults omitted or `deny`, without egress allow rules, port mappings, or `runtimeConfig.networkProxy` | No networking. The container only has its own loopback interface. It can't reach anything outside itself, and nothing can reach it. |
| Built-in proxy | Any other combination | Egress filtered by the [built-in proxy](#built-in-proxy) |

> The removed legacy `allowOutbound` setting and JSON host-list fields are not
> accepted by any supported contract.

### Built-in proxy

MXC enforces egress rules and mixed defaults with a filtering proxy that runs
in a second container in the same session. The workload's only network is
internal and has no route out, so its traffic leaves only through the proxy.
This section describes create-and-run execution; container lifecycle
operations behave the same way, with the differences in
[Built-in proxy](wslc-state-aware.md#built-in-proxy).

Before the workload starts, MXC creates these in the run's session. `<key>`
is 16 hex digits derived from the session name.

| Object | Name | Role |
|---|---|---|
| Network | `mxc-wslc-gw-<key>-egress` (`10.231.0.0/24`) | NAT network the proxy reaches out through |
| Network | `mxc-wslc-gw-<key>-internal` (`10.231.1.0/24`) | Internal network with no route out |
| Container | `mxc-wslc-gw-<key>-gateway` | The proxy and DNS server, at `10.231.1.254` on the internal network |
| Container | `mxc-wslc-gw-<key>-workload` | The workload |

MXC doesn't modify the workload image. It configures the workload container
as follows:

- It joins only the internal network.
- `NET_RAW` is dropped, so the workload can't send raw frames to the proxy container.
- `HTTP_PROXY`/`HTTPS_PROXY` (and the lower-case forms) point at
  `http://10.231.1.254:3128`, or at the [custom proxy](#custom-proxy);
  `NO_PROXY` is empty, or `host.wslc.internal` with [host loopback](#host-loopback)
- `/etc/resolv.conf` is a read-only mount of a host temporary file naming
  `10.231.1.254`.
- Node is told to use the proxy: `NODE_USE_ENV_PROXY` is `1` (can be overwritten with `env`)

#### Filtering

- The proxy filters TCP by IPv4 CIDR and port. A `deny` rule wins over an
  `allow` rule; otherwise `network.egress.default` applies. Loopback,
  link-local, multicast, and `10.231.0.0/16` are always denied.

- Most HTTP clients use the proxy automatically through `HTTPS_PROXY` and
  `HTTP_PROXY`. Clients that ignore those variables need to be configured to use
  the proxy with `CONNECT`.

- The proxy forwards DNS when
  `network.egress.default` is `allow` or any `allow` rule exists; otherwise it
  refuses lookups, including hostnames in proxy requests. The proxy resolves
  hostnames itself and checks the resulting address.

- DNS is outside the egress rules. The proxy resolves names through the WSL
  and Windows resolvers, so a `deny` rule covering port 53 doesn't block
  lookups. Known issue: when `network.egress.default` is `allow` or any `allow` rule
  exists, a workload can send data out through DNS queries to any name, even
  when every TCP destination it reaches is filtered.

- Rejected with the proxy: `allow` entries for any protocol except `tcp`
  (including entries without `ports`, which cover every protocol; use
  `"ports": [{ "protocol": "tcp" }]` for every TCP port), IPv6
  CIDRs, and targets inside `10.231.0.0/16`. `deny` entries
  for `udp` or `icmp` have no effect, because only TCP leaves through the
  proxy, and log a warning.

- The workload accepts connections only through [port mappings](#port-mappings),
  which listen on Windows `127.0.0.1`, not a LAN address. So
  `network.ingress.default: "allow"` has no effect and logs a warning.

- The proxy image ships as `mxc-wslc-gateway.tar` beside the MXC binaries and
  is imported into the image store on first use. If the tar is missing or
  holds a different image than the MXC build expects, the run fails before any
  container starts; reinstall MXC.

- Denied requests and refused lookups appear in the run log as
  `[WSLC][gateway]` lines.

#### Host loopback

With `network.ingress.hostLoopback: "allow"`, the workload reaches TCP
services on Windows `127.0.0.1` at `host.wslc.internal`, on any port.

- `host.wslc.internal` resolves to `10.231.1.3`, which the proxy container
  relays to Windows. Requests through the proxy reach it too. Egress rules
  don't apply to it.

- Only Windows `127.0.0.1` is reachable, not other `127.0.0.0/8` addresses or `::1`.

- The proxy container is granted `NET_ADMIN` to add the relay address. If the
  `AllowWSLContainerPrivileged` policy forbids it, the run is rejected.

- With `hostLoopback: "deny"`, the proxy refuses lookups and requests for
  `host.wslc.internal`.

- Needs WSL 3.0.5 or later; on older runtimes, `hostLoopback: "allow"` fails
  with `backend_unavailable`.

#### Custom proxy

With `runtimeConfig.networkProxy`, `network.egress.default: "deny"`, and no
egress rules, the built-in proxy relays the workload to your proxy and
nothing else. Your proxy decides where traffic goes.

- The workload reaches your proxy at `10.231.1.254`, on your proxy's port.

- A hostname URL is passed to the workload unchanged. MXC resolves the
  hostname on Windows when the run starts, and the built-in proxy answers
  lookups for it with `10.231.1.254`. This is how to use an `https://` proxy:
  its certificate still matches the name.

- An IP address is replaced with `10.231.1.254` in the workload's proxy
  variables. For example, `http://192.0.2.10:8080` becomes
  `http://10.231.1.254:8080/`. Credentials are kept.

- A proxy on Windows loopback must use `http://127.0.0.1` or
  `http://localhost`. The built-in proxy relays to it through
  `host.wslc.internal`; the workload still can't reach `host.wslc.internal`
  unless [host loopback](#host-loopback) is allowed.

- Other DNS lookups are refused; your proxy resolves the hostnames it's sent.
  [Port mappings](#port-mappings) work as usual.

- Rejected: egress rules, `network.egress.default: "allow"` without bridged
  networking, `https://` with an IP address or `localhost`, IPv6 addresses,
  addresses inside `10.231.0.0/16`, link-local, multicast, broadcast, or
  reserved addresses, port 53, hostnames with no IPv4 address on Windows or
  that resolve to a rejected address, and other loopback addresses
  (`127.0.0.2`, `0.0.0.0`). If Windows can't resolve the hostname, the run
  fails as `backend_unavailable`.

#### Cleanup

- After the workload exits, times out, or is killed, MXC deletes both
  containers and both networks, then removes the `resolv.conf` temporary file.
  The run log ends with `[WSLC] Cleanup complete`, or `[WSLC] Cleanup failed:`
  and the reason.

- If MXC can't clean up (for example, its process is killed), the next proxied
  run in the same image store deletes the leftovers before it starts and
  reports the warning `Removed the built-in proxy left by an earlier run`. The
  orphaned `mxc-wslc-gw-*-resolv.conf` file stays in `%TEMP%`.

- MXC records the containers and networks it creates in
  `%LOCALAPPDATA%\Microsoft\MXC\wslc\stores\<store fingerprint>\<key>.json`
  (under `%TEMP%` when `LOCALAPPDATA` isn't set) and deletes only those.
  Before starting, it deletes every proxy recorded for the store, and every
  [lifecycle sandbox network](wslc-state-aware.md#bridged-networking) a
  daemon left recorded there. If the store still has a `mxc-wslc-gw-*`
  network that no record lists, or a container with this proxy's names, MXC
  can't prove it created it, so the run fails; delete it by hand or set a
  different `wslc.storagePath`.

- If cleanup fails, the error names the containers, networks, and record file
  to delete by hand.

- The proxy image stays in the image store, so later runs don't import it
  again.

### External network proxy (cooperative, unprivileged)

With [bridged](#network-configuration) networking, `runtimeConfig.networkProxy`
is cooperative: MXC gives the workload proxy settings, and clients that honor
them use your proxy. With any other policy, it goes through the built-in proxy
instead; see [Custom proxy](#custom-proxy).

- MXC sets `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy` and `https_proxy` to the
  URL, and `NO_PROXY`/`no_proxy` to `host.wslc.internal` (empty on WSL older
  than 3.0.5) so an image's `ENV NO_PROXY` can't bypass it. Caller-supplied
  values for these keys are dropped.

- Nothing is enforced. Clients that ignore the variables (raw sockets, some
  static binaries) connect directly, and the workload can change its own
  environment. To enforce the proxy, deny egress so the built-in proxy relays
  to it.

- The URL must be reachable from the container. `127.0.0.1` is the
  container's own loopback. For a proxy on Windows loopback, use a
  [custom proxy](#custom-proxy).

- Container lifecycle operations can set the proxy at provision (contract
  `1.1.0-alpha`) or on each `exec`.

This create-and-run example uses a proxy at `proxy.example:8080`:

```json
{
  "version": "1.0.0",
  "containment": "wslc",
  "process": { "commandLine": "wget -qO- http://example.com && echo OK" },
  "network": {
    "egress": { "default": "allow" },
    "ingress": { "default": "allow", "hostLoopback": "allow" }
  },
  "runtimeConfig": { "networkProxy": "http://proxy.example:8080" },
  "wslc": { "image": "alpine:latest" }
}
```

### Retired enforcement and inbound fields

Pre-v0.9 published contracts are immutable history but fail at exact-version
dispatch. In supported contracts, `network.enforcementMode`,
`network.allowLocalNetwork`, host lists, and `network.proxy` are unknown fields
and fail structural parsing; there is no legacy `"capabilities"` selector.
Use the directional all-allow or all-deny posture above. Inbound reachability
requires explicit host-to-container forwards through `wslc.portMappings`
(create-and-run execution) or `wslc.provision.portMappings` (container lifecycle operations);
`ingress.default: "allow"` alone does not create them.

### Filesystem mounts

Paths in `filesystem.readwritePaths` and `filesystem.readonlyPaths` are mounted
into the container. Host path `C:\workspace` becomes `/mnt/c/workspace` inside
the container.

Create-and-run execution and container lifecycle provisioning use the shared
[filesystem probe deadlines](../../schema.md#filesystem-probe-timeouts) for
object identity, delegation, and denied-path overlap checks. A stalled probe
rejects the request before volumes are created.

### Working directory (`process.cwd`)

Create-and-run execution takes `process.cwd` as a local Windows drive path and maps it the
same way: `C:\workspace` starts the process in `/mnt/c/workspace`. Grant the
directory in `filesystem` so it is mounted. A value that cannot be mapped —
a relative, drive-relative (`C:work`), UNC, or in-container path such as
`/workspace` — is **rejected** before the container is created. An omitted or
blank `cwd` leaves the container's default working directory in place.

Execution in an existing container (`exec`) takes the opposite form: an absolute in-container path such
as `/work`.

### Environment

From schema `0.9.0-alpha` `process.env` and `process.inheritDefaultEnv` combine
as below. The backend default is the **container image's own `ENV`** — MXC
neither authors nor enumerates it, so what those rows give you depends on the
image you chose:

| `process.env` | `inheritDefaultEnv` | MXC gives the child |
|---|---|---|
| omitted | ignored | the image's `ENV` |
| `[]` | `false` (default) | nothing |
| `[]` | `true` | the image's `ENV` |
| `["FOO=bar"]` | `false` (default) | only `FOO` |
| `["FOO=bar"]` | `true` | the image's `ENV`, plus `FOO`; a caller entry wins |

`inheritDefaultEnv` layers the supplied entries over the image's `ENV`, so
supplying none of them asks for that environment itself.

Below `0.9.0-alpha` an omitted and an empty `process.env` are treated alike, and
the caller's entries always layer over the image's `ENV`.

The table is what MXC supplies, which is not all the workload observes. The
command line runs under the image's `/bin/sh`, and a shell started without a
`PATH` falls back to a compiled-in one — on the Alpine images that is
`/sbin:/usr/sbin:/bin:/usr/bin`. So in the two replacing rows `ls` still
resolves, while an interpreter the image installed elsewhere (`python3` under
`/usr/local/bin`) does not. Such a workload needs `PATH` in `process.env` or
`inheritDefaultEnv`. The same shell also fabricates `PWD` and `SHLVL`, so no
row reads back as a truly empty environment from inside the container.

`WslcSetProcessSettingsEnvVariables` layers its entries over the image's `ENV`
and the SDK offers no call that clears it, so the two replacing rows launch the
workload through `env -i` instead. An entry naming no variable (`"FOO"` rather
than `"FOO=bar"`) is dropped, as it is on every other backend.

> **A replacing row puts every entry on the container's command line.** `env -i`
> takes them as arguments, so each `NAME=VALUE` is readable from inside the
> container through `/proc/<pid>/cmdline` for as long as the command runs, and
> appears wherever that container's process list is captured. The entries are
> not exposed to the Windows host — the container runs in its own WSL VM — and
> MXC does not log them. Pass a secret through `inheritDefaultEnv` instead,
> which hands it to the SDK's environment setter and keeps it off the command
> line, or supply it to the workload through a mounted file.

`runtimeConfig.networkProxy` and the [built-in proxy](#built-in-proxy) are an
exception to every row: its variables are injected, and any caller-supplied
proxy variable is scrubbed, whatever `process.env` asks for. Egress policy is enforced cooperatively through those
variables, so a verbatim environment cannot be used to opt out of it. Because
MXC injects the proxy URL itself, a replacing row cannot choose to keep it off
the command line — so a URL holding `user:pass@` credentials is rejected there
rather than exposed.

### `ui` is not supported

A `ui` section is **rejected** — the backend has no mechanism to enforce UI
restrictions on a container.

The check is on **presence, not value**. `ui`'s defaults are full lockdown, so
an explicitly supplied lockdown `ui` is indistinguishable *by value* from an
absent one — a value-based check would let the single most restrictive request
you can write through unenforced. Omit the section entirely.

### `lifecycle`: only `destroyOnExit: true` is supported

`lifecycle.destroyOnExit: true` (the default) is honored: it selects the SDK's
`WSLC_CONTAINER_FLAG_AUTO_REMOVE`, and teardown stops and deletes the container.

`lifecycle.destroyOnExit: false` is **rejected**. It asks for the container to
outlive the run, which create-and-run execution cannot deliver on this backend: the container is
scoped to a session this process owns, terminating that session at the end of
the run reaps the container regardless of the AutoRemove flag, and the WSLC SDK
has no cross-process re-attach. Use manual lifecycle operations if you need a
container to persist — its daemon holds the session open across phase processes.

`lifecycle.preservePolicy: true` is **rejected** — WSLC has no
policy-persistence primitive, so there is nothing for the flag to select.

Container lifecycle JSON requests differ: they reject the whole `lifecycle` section
at parse time, because a multi-invocation sandbox's lifetime is driven by the
explicit `provision` / `deprovision` phases rather than by per-run flags. The
session those sandboxes live in has its own pair, `provision-session` /
`deprovision-session`.

## Supported workloads

MXC's Linux container support is **language-agnostic**. The image defines the
capabilities, not MXC: any workload that runs on Linux, exits on its own, and
produces output via stdout/stderr is supported. That covers interpreted scripts
(`python:3.12`, `node:20`), compiled binaries (`golang:1.22`, `gcc:latest`),
shell automation (`alpine`, `ubuntu:22.04`), .NET on Linux, and private
registry images carrying your own toolchain.

Four workload shapes are not:

| Workload type | Why |
|---|---|
| Interactive processes (REPLs, shells) | Interactive terminal input is not forwarded; only piped or redirected input reaches the command (see [Sending input (stdin)](#sending-input-stdin)) |
| GUI applications (X11, Wayland) | No display server — MXC captures stdout/stderr only |
| Long-running daemons (web servers, databases) | MXC expects the process to exit within the configured timeout |
| Hardware access (USB, serial, Bluetooth) | The micro-VM does not expose host hardware beyond filesystem and network |

GPU compute is supported with `"gpu": true`, which passes through the host GPU
via the SDK's `ENABLE_GPU` container flag and requires a GPU-capable host.

### What the image must provide

MXC runs the workload's command line as `/bin/sh -c`, and a request that
supplies `process.env` without `inheritDefaultEnv` runs that shell through
`/usr/bin/env`. An image supplying neither path — `scratch` and most distroless
images — cannot be used.

## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `WSLC backend not compiled` | Binary built without `--features wslc` | Rebuild with `build.bat --with-wslc` |
| `WSLC runtime unavailable` **on a host below WSL 2's minimum Windows version** | The WSL runtime package cannot install on this OS, so it reports as missing — MXC does not distinguish the two cases | Run `wsl --update`; WSL reports the version verdict ("Windows version {} does not support the packaged version of Windows Subsystem for Linux"). Upgrade Windows — see [How an unsupported Windows version is reported](#how-an-unsupported-windows-version-is-reported) |
| HRESULT `0x80040327` (`WSL_E_OS_NOT_SUPPORTED`) from any WSLC call | The SDK reached WSL's service-connect guard on a host that is neither Windows 11 nor has the WSL support interface | Upgrade Windows. `0x80040321` (`WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED`) is the sibling code when the legacy `lxss` component is absent too |
| `Failed to load wslcsdk.dll` | DLL not in same directory as `wxc-exec.exe` | Copy `wslcsdk.dll` next to the binary |
| `WSLC runtime unavailable` | WSL runtime package is missing, older than 3.0.5, or the Virtual Machine Platform optional component is disabled | Update WSL with `wsl --update`, verify the installed version with `wsl --version`, and enable the Virtual Machine Platform optional component if required. The WSLC SDK DLL is a separate dependency and does not replace the WSL runtime package. |
| `WSLC runtime unavailable. Missing components: SdkNeedsUpdate` | The opposite direction: your installed WSL is **newer** than the WSLc SDK this MXC build ships (specified by `WSLC_SDK_VERSION` in `src/mxc-sdk/build/build_wslc_common.rs`) | Update MXC to a build that includes a newer SDK. Do **not** update WSL — it is already ahead, and updating it further will not clear this. |
| `WSLC image '<name>' is not cached, and this sandbox's egress default is deny` | A config with `network.egress.default` `deny` named an image the store does not have | Warm the cache with `--setup-wslc`, set `imageTarPath`, or allow egress. For a lifecycle operation the store is a daemon slot, so warm it with `setup-wslc.ps1 -DaemonSlots 1` |
| `WSLc store unavailable: the image store at <path> is already held by another live session` | Two processes reached the same store, which admits one live session | Wait for the holder to release it. A running `wxc-wslc-daemon.exe` releases its slot after `MXC_WSLC_DAEMON_IDLE_TIMEOUT_SECS` (default 300s); a create-and-run execution releases its store when the run ends |
| `WSLC image '<name>' cannot be pulled: '<host>' is not in the administrative registry allowlist` | Machine policy restricts which registries may be used | Use a permitted registry, set `imageTarPath`, or ask an administrator to widen `WslcAllowedImageRegistries` |
| `WSLC image '<name>' did not finish pulling within <n>s and was stopped` | The pull exceeded its budget and was aborted | Retry, raise `MXC_WSLC_PULL_TIMEOUT_SECS`, or warm the cache from a faster network |
| `WSLC image '<name>' did not finish pulling within <n>s. The transfer was abandoned` | The registry stopped responding, so the pull was given up on rather than ended | Retry, or warm the cache from a faster network. For a separate `provision` operation, raise `MXC_WSLC_DAEMON_CALL_TIMEOUT_SECS` alongside `MXC_WSLC_PULL_TIMEOUT_SECS`, since the pull must finish before the daemon-call deadline |
| `WSLC image '<name>' could not be pulled` with `repository does not exist or may require 'docker login'` | The reference is wrong, or the registry needs credentials MXC cannot supply | Fix the image name and tag. For a private registry, use `imageTarPath` or import the image out of band |
| `WSLC image '<name>' could not be pulled` with `no such host` or a connection error | This host cannot reach the registry | Restore network access, or warm the cache from a connected machine with `--setup-wslc` and match `storagePath`. `imageTarPath` removes the dependency entirely |
| `WSLC image '<name>' could not be pulled` with `HRESULT 0x8004060D` | Administrative policy on the host blocks the registry | Use a permitted registry, or supply the image with `imageTarPath` |
| Container exits with code -1 | Process failed or timed out | Check stderr output with `--debug` flag |

## Example Configs

- [`tests/examples/wslc_hello_world.json`](../../../tests/examples/wslc_hello_world.json) — Hello world with Alpine
- [`tests/configs/wslc_network_isolated.json`](../../../tests/configs/wslc_network_isolated.json) — Network isolation
- [`tests/configs/wslc_network_proxy.json`](../../../tests/configs/wslc_network_proxy.json) — In-container cooperative HTTP proxy (`runtimeConfig.networkProxy` at the container's `127.0.0.1`)
- [`tests/configs/wslc_custom_registry_ghcr.json`](../../../tests/configs/wslc_custom_registry_ghcr.json) — Pull from GitHub Container Registry
- [`tests/configs/wslc_custom_registry_quay.json`](../../../tests/configs/wslc_custom_registry_quay.json) — Pull from Quay.io
- [`tests/configs/wslc_tar_import_rootfs.json`](../../../tests/configs/wslc_tar_import_rootfs.json) — Import rootfs tar
- [`tests/configs/wslc_tar_import_docker_save.json`](../../../tests/configs/wslc_tar_import_docker_save.json) — Import Docker save archive
- [`tests/configs/wslc_timeout.json`](../../../tests/configs/wslc_timeout.json) — Execution timeout enforcement

## Maintaining the SDK bindings

The WSLC SDK FFI bindings (`wslcsdk_sys.rs`) are **generated by bindgen** from
the SDK header and committed to the repo. For how they work and the exact
procedure to follow on every SDK version bump, see
[WSLC SDK bindings runbook](../../development/build-and-test/wslc-sdk-bindings.md).
