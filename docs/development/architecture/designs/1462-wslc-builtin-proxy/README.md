# Feature design: WSLC built-in egress proxy

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1462](https://github.com/microsoft/mxc/issues/1462)
- **Contributor:** `@theelliotm`
- **Implementation PRs:** [#1679](https://github.com/microsoft/mxc/pull/1679) (SDK 3.0.5),
  [#1717](https://github.com/microsoft/mxc/pull/1717) (`runtimeConfig` contract),
  [#1719](https://github.com/microsoft/mxc/pull/1719) (daemon cooperative proxy),
  [#1740](https://github.com/microsoft/mxc/pull/1740) (controller image),
  [#1753](https://github.com/microsoft/mxc/pull/1753) (create-and-run egress).

WSLC networking today supports only all-allow (`BRIDGED`) or all-deny (`NONE`).
This design adds a per-container controller container that enforces TCP CIDR
and port rules, and lets `egress`, `ingress` and `hostLoopback` defaults be set
independently. It uses the existing network fields; see [`api.md`](api.md) for
SDK usage.

Built on the WSLC SDK networking support from Pierre and the WSLC team
(microsoft/WSL#42002) and host loopback support from
[@beena352](https://github.com/beena352) (microsoft/WSL#42087).

## Problem and scope

- **Problem:** WSLC callers can't grant partial network access. These are rejected today
  (`wslc/common/policy.rs`):
  - Egress allow/deny rules ("networking is all-or-nothing").
  - Mixed `egress`/`ingress`/`hostLoopback` defaults.
  - Port mappings without bridged networking.
  - `runtimeConfig.networkProxy` with isolated networking.

- With this feature, configs with CIDR rules, mixed defaults, egress deny plus `networkProxy`, or
  all-deny plus port mappings automatically use a built-in controller. __Configs
  that are valid today don't change.__

- **Example 1: CIDR allow-list.** A create-and-run workload may reach only
  `10.0.0.0/8` on TCP 443:

  ```json
  "network": {
    "egress": {
      "default": "deny",
      "allow": [{ "to": [{ "cidr": "10.0.0.0/8" }], "ports": [{ "protocol": "tcp", "port": 443 }] }]
    },
    "ingress": { "default": "deny", "hostLoopback": "deny" }
  }
  ```

  `curl https://10.1.2.3` succeeds. `curl https://1.1.1.1`, and any connection
  that bypasses the proxy variables, fails. The run deletes the controller and
  networks on exit.

- **Example 2: Windows loopback service plus an inbound port.** All egress
  denied, `hostLoopback: allow`, and `wslc.portMappings`
  `[{ "windowsPort": 18080, "containerPort": 8080, "protocol": "tcp" }]`.
  The workload reaches a Windows service on `127.0.0.1:5432` as
  `host.wslc.internal:5432`; Windows reaches the workload's server at
  `127.0.0.1:18080`. Everything else is denied.

- **Non-goals:**
  - Hostname filtering.
  - UDP (other than DNS) and ICMP egress in proxied mode.
  - UDP port mappings; the SDK still returns `E_NOTIMPL`.
  - Inbound `hostLoopback`; see [hostLoopback](#hostloopback).
  - Non-loopback `windowsAddress` on port mappings.
  - Changing `NONE` or `BRIDGED` behavior, other than the
    [host loopback behavior change](#enabling-host-loopback-in-wsl).

## Proposed behavior

### When the proxy is used

| Config | Network mode | Port mappings |
|---|---|---|
| Everything denied, no port mappings | `NONE` (unchanged) | n/a |
| Everything allowed, with or without the cooperative proxy | `BRIDGED` (unchanged) | On the workload, direct (unchanged) |
| Everything denied, with port mappings | Proxied (new) | On the controller, relayed to the workload |
| Mixed `egress`/`ingress`/`hostLoopback` defaults, egress CIDR rules, or egress deny plus `networkProxy` | Proxied (new) | On the controller, relayed to the workload |

- Configs that are valid today never use the proxy, and their port mappings
  behave as they do today.

- Proxied mode requires WSL 3.0.5 or later. `NONE` and `BRIDGED` keep
  today's minimum WSL version.

- Everything-denied configs with port mappings, rejected today, use proxied
  mode: a port mapping is its own grant, so the controller relays it while all
  other traffic stays denied.

- **NOTE:** Moving a config from `BRIDGED` to proxied mode immediately blocks its UDP
  (other than DNS) and ICMP traffic, even with `egress.default: allow`. __Document this.__

- Omitted fields keep their current WSLC defaults.

- Changed operations: create-and-run, provision, start, exec, stop and
  deprovision. Discovery is unchanged; validation is unchanged apart from the
  newly accepted values.

### Egress filtering

- The controller runs an HTTP CONNECT/HTTP proxy and a DNS forwarder.

- It checks the resolved destination IP and port against the egress default
  and the allow/deny rules. Deny wins.

- Allow rules must be TCP. Allow rules for `udp`, `icmp` or `any` are rejected
  because the controller can't carry that traffic. Deny rules for any protocol
  are accepted, since nothing but TCP and DNS leaves the workload. Deny rules
  for `udp` or `icmp` should warn that they effectively do nothing, currently.

- `egress.default: allow` permits all TCP. UDP (other than DNS) and ICMP stay
  blocked, unlike bridged mode.

- Programs that don't use a proxy fail closed: the workload has no other route.

- **Limits:** each listener accepts at most 512 connections; more wait in the
  kernel's queue. At most 256 UDP DNS queries are in flight; more are dropped
  and retried by the client. Request headers are limited to 16 KB and 10s,
  upstream connections to 30s, idle connections (except port mappings) to 10
  minutes, and DNS
  forwarding to 4s. Accept errors, including running out of descriptors, are
  retried rather than stopping the controller. The SDK has no per-container
  memory or CPU limit, only per session.

- The controller always denies `169.254.0.0/16` and its own network subnets,
  even when an allow rule or `egress.default: allow` covers them.

- The DNS forwarder runs only when `egress.default` is `allow`, an allow rule
  exists or `networkProxy` is set. Otherwise the controller refuses DNS, since
  query names can carry data out even when every destination is denied.

- **DNS is outside the egress rules.** The controller resolves names through
  Docker's resolver (`127.0.0.11`), WSL and Windows, which pick the server per
  name, so a deny rule covering UDP 53 doesn't block lookups. __Document
  this.__

### hostLoopback

`hostLoopback` covers connections made outbound from the container to the
Windows host's loopback (`127.0.0.1`), not the container's own loopback.

- **Outbound:** the container connects to a service bound to Windows
  `127.0.0.1` through `host.wslc.internal`. MXC sets that name on every
    session on WSL 3.0.5 or later; see
  [Enabling host loopback in WSL](#enabling-host-loopback-in-wsl).

- **Inbound:** WSLC has no inbound path from Windows other than declared port
  mappings. A port mapping is its own grant for one port, allowed independent
  of `hostLoopback`, like the `networkProxy` endpoint.

- **Granularity:** all TCP ports or none, as on every other backend. UDP to
  Windows loopback isn't relayed. Egress rules
  don't apply to host loopback: `127.0.0.1` in an egress rule is the
  container's own loopback, and rules don't accept hostnames.

- **Partial support:** on WSLC, `hostLoopback` acts as an egress control
  rather than an ingress one. `allow` opens outbound to every Windows loopback
  port; inbound stays limited to declared port mappings, since WSLC can't
  forward ports it doesn't know in advance. `BRIDGED` mode already behaves
  this way. Bubblewrap instead rejects `allow` because it can honor only one
  direction. __Document this in the WSLC guides.__

- **Only the controller reaches host loopback.** The workload has no route to
  any host address. With `allow`, the controller relays `host.wslc.internal`
  traffic; with `deny`, it refuses that name and the address it resolves to.
  It always refuses its own loopback and the rest of `169.254.0.0/16`. Egress
  rules can't override these results.

- Non-loopback Windows addresses (LAN, Hyper-V switch) are ordinary egress,
  governed by egress rules. They don't substitute for `hostLoopback`: services
  must bind a non-loopback address, which exposes them to the LAN.

### Port mappings

This section covers proxied mode only. In `BRIDGED` mode, port mappings stay
on the workload and don't pass through a controller.

- A port published on a container that is only on an internal network accepts
  connections but delivers no data. Port mappings are therefore set on the
  controller, which relays TCP to the workload's container port.

- Port mappings are inbound only. They don't give the workload access to
  Windows loopback services.

- A declared mapping on Windows `127.0.0.1` is allowed under any
  `hostLoopback` or `ingress.default` value. Any local Windows process can
  connect to it. A non-loopback `windowsAddress` would be LAN ingress,
  governed by `ingress.default`; it stays unexposed.

- UDP mappings stay rejected; the SDK still returns `E_NOTIMPL`.

- The workload sees the controller's IP as the source address.

- The controller listens only on its normal-network address, so the workload
  can't connect to it.

- Duplicate `windowsPort` values and UDP mappings stay rejected.

### Custom proxy

No other backend combines `runtimeConfig.networkProxy` with egress rules (see
[`schema.md`](../../../../schema.md) and the Bubblewrap
[proxy rules](../../../../backends/bwrap/bubblewrap-backend.md)). Proxied mode
follows the same rule. With a custom proxy, the controller's only egress is
the proxy endpoint, and the custom proxy decides the final destinations.

- **Egress deny plus `networkProxy`:** the controller forwards TCP only to the
  proxy's IP and port. Proxy credentials stay in the workload's environment.
  The controller doesn't run its own filtering proxy, so the custom proxy's
  port is free on the controller's address.

- **Proxy URL with a hostname:** the workload's proxy URL is passed through
  unchanged. MXC resolves the name on Windows before creating the controller
  and passes the first IPv4 answer in the controller's policy. The
  controller's DNS answers only that name (and `host.wslc.internal` with
  `hostLoopback: allow`), with the controller's own address,
  and the controller relays the proxy's port byte-for-byte to the resolved
  IP. It never resolves the name itself. TLS to an `https://` proxy therefore
  runs end to end and the certificate is checked against the proxy's name.

- **Proxy URL with an IP or loopback address:** the workload can't reach
  that address directly, so MXC replaces the URL's host with the controller's
  address. A certificate can't match the replaced host, so these URLs must
  use `http://`.

- **Measured with a prototype on WSL 3.0.5:** through the controller, curl
  reached an HTTPS proxy by its name with the certificate verified. Rewriting
  the URL to the controller's address failed with a certificate name mismatch,
  and `http://` to the TLS proxy failed.

- **`networkProxy` plus egress rules:** rejected.

- **`networkProxy` plus `egress.default: allow` in proxied mode:** rejected,
  like Bubblewrap. The controller forwards only to the custom proxy, so
  `allow` would behave like `deny`. `BRIDGED` with everything allowed plus the
  cooperative proxy is unchanged.

- **Loopback proxy URL:** the controller relays only to the proxy's port on
  Windows `127.0.0.1`, independent of `hostLoopback`. No other host-loopback
  port opens. This matches Bubblewrap, Seatbelt and ProcessContainer, and
  requires [host loopback in WSL](#enabling-host-loopback-in-wsl).

- **`hostLoopback: allow` with a custom proxy:** MXC sets `NO_PROXY` and
  `no_proxy` to `host.wslc.internal` instead of empty, so HTTP clients reach
  Windows loopback directly rather than through the custom proxy, which can't
  reach this host's loopback. This applies in proxied and `BRIDGED` modes.
  Other traffic still goes to the proxy.

- **Bridged mode is unchanged:** a loopback proxy URL there is the container's
  own loopback.

### Rejected requests

These are rejected before the workload is created:

- Non-TCP allow rules, `networkProxy` plus egress rules, and UDP port mappings.
- `networkProxy` plus `egress.default: allow` in proxied mode.
- A proxy hostname with no IPv4 answer on Windows.
- An `https://` `networkProxy` whose host is an IP address or loopback.
- Proxied `hostLoopback: allow` when `AllowWSLContainerPrivileged` is `0`; the
  error names the policy.
- Any proxied config on WSL older than 3.0.5; the error names the required
  version.
- Egress CIDRs entirely inside the controller's network subnets. CIDRs that
  only overlap them are accepted; the overlapping part stays denied.

## Execution and container lifecycle support

- **Buffered and streaming stdio:** supported for create-and-run and for exec
  in an existing container. Networking doesn't affect stdio.

- **PTY:** not applicable; WSLC doesn't support PTY.

- **Create-and-run:** each run already gets its own session, named from
  `containerId`. The run creates the networks, controller and workload, and
  deletes everything on exit.

- **Container lifecycle operations:**
  - `provision-session` and the implicit session: enable host loopback on WSL
    3.0.5 or later, like every session MXC creates. Containers with any
    `hostLoopback` value can share a session.
  - `provision`: creates the networks, then starts the controller and waits up
    to 20s for it to report ready, then creates the workload. If the
    controller reports a failure, exits or times out, MXC deletes what it
    created and returns its error. Network posture is fixed here. Starting the
    controller with the workload instead is a later change.
  - `start`: starts the workload. On WSL 3.0.5, starting a stopped container
    returns `E_ILLEGAL_METHOD_CALL` although it starts, so MXC accepts that
    error only when the container is then running.
  - `exec` in a proxied container: the daemon keeps the workload's proxy URL
    from `provision` and sets the proxy variables on every exec with
    `apply_cooperative_proxy_env`. This also applies when the exec replaces
    the environment, since the variables are added before the `env -i`
    command is built. An exec `networkProxy` must be omitted or match the
    provision value; any other value is rejected. Provision receives
    `networkProxy` through `runtimeConfig`; see
    [Contracts, APIs, and compatibility](#contracts-apis-and-compatibility).
  - `exec` credentials in a proxied container: `env -i` puts every variable
    in the command line, readable through `/proc/<pid>/cmdline`. Before
    injecting, the daemon checks the URL it will inject, whether from the
    exec or from `provision`. A replaced environment with a
    credential-bearing proxy URL is rejected.
  - `exec` in a `NONE` or `BRIDGED` container: a `BRIDGED` container keeps
    a `networkProxy` given at `provision` and injects it on every exec, with
    the same match rule; otherwise `networkProxy` is set per exec, as today.
  - `stop`: stops the workload. The controller runs until `deprovision`.
  - `deprovision`: deletes the workload, then the controller, then the
    networks.

- `lifecycle.destroyOnExit: false` stays unsupported.

## Backend applicability and availability

| Backend | Planned support | Required host features and how they are checked | What the probe/availability API reports |
| --- | --- | --- | --- |
| WSLC | Yes | WSL 3.0.5+ for in-SDK networking and host loopback (`WSLC_E_RUNTIME_UPDATE_NEEDED`); capability additions allowed for proxied `hostLoopback: allow` (`WSLC_E_CAPABILITY_ADDITIONS_DISABLED`) | WSLC available or unavailable, as today |

- WSLC can be available but unable to run proxied mode on WSL older than
  3.0.5, and proxied host loopback under the admin policy isn't reported.
  Both are detected when the session or controller is created, before the
  workload exists, and fail closed. A later change will report feature
  support from the detected WSL version.

- Unenforceable policy is rejected as listed in
  [Rejected requests](#rejected-requests).

## Contracts, APIs, and compatibility

- **Request fields:** no new fields for create-and-run. WSLC accepts values it
  rejects today. WSLC provision gains `runtimeConfig` (for `networkProxy`) in
  the development contract, as MicroVM provision has. SDKs send it once that
  contract is published.

- **Public APIs:** additive only: `runtimeConfig` on Node's WSLC provision
  `network`. Rust and .NET provision requests already carry it. See
  [`api.md`](api.md).

- **Runtime behavior:** changes.
  - Previously rejected configs are accepted.
  - On WSL 3.0.5 or later, where MXC enables session host loopback, existing
    all-allow `BRIDGED` configs gain outbound access to Windows loopback
    services. This will happen
    regardless when updating the WSL SDK in the future.
  - Moving a config to proxied mode blocks UDP (other than DNS) and ICMP.
  - No contract version change. Requests that are valid today behave the
    same, apart from the host loopback change above.

## Design and security

### Layout per container

- **Workload:** alone on its own internal network with the controller.
  `resolv.conf` points at the controller, and so does `HTTP(S)_PROXY`, either
  directly or through a custom proxy's name. The SDK has no DNS setting, so
  `resolv.conf` is a read-only file volume, which works for non-root users.

- **Controller:** on the workload's internal network and on its own normal
  network for outbound traffic.

- **Controller policy:** the image is static and has no policy built in.
  MXC renders the validated policy (CIDR and port rules, `hostLoopback`, port
  mappings and the proxy endpoint) as JSON in an environment variable on the
  controller's init process, set at creation. The policy is fixed for the
  container's lifetime, so it never changes while the controller runs.

```mermaid
flowchart LR
  W[Workload] -->|proxy and DNS| C[Controller]
  C -->|no networkProxy: CIDR and port filter| N[Destination]
  C -->|networkProxy: proxy endpoint only| P[Custom proxy] --> N
  C -->|hostLoopback allow| L[Windows 127.0.0.1 services]
  M[Windows 127.0.0.1 mapped port] -->|relay| C
  C -->|relay to container port| W
```

There is one controller per container, rather than one shared proxy, because:

- The WSLC SDK has no API to attach a network to a running container. Networks
  and port mappings are set only at container creation. Revisit this as WSLC
  adds APIs.

- Identifying traffic is trivial: one controller serves one container. This
  also covers containers managed through lifecycle operations.

### Relaying host loopback

With `hostLoopback: allow`, MXC builds the controller with host loopback
relaying. Otherwise none of it is set up.

- **Relay address:** the controller adds a second address on the workload's
  network and uses it only for host loopback. Its main address keeps DNS and
  the proxy, so no Windows port is shadowed. MXC picks the workload's,
  controller's and relay addresses (`WslcContainerNetwork.ipv4Address`), so
  Docker never assigns the relay address. The controller's DNS and proxy
  listen only on its main address, so the relay address carries TCP only.
  UDP to `host.wslc.internal`, including DNS, gets no answer.

- **Name lookup:** the controller's DNS answers `host.wslc.internal` with the
  relay address. With `deny`, it refuses the name, even when DNS allows all
  names. MXC doesn't edit the workload's `/etc/hosts`.

- **Relaying:** an nftables `redirect` in the controller's own network
  namespace sends TCP to the relay address, on every port, to a local relay.
  The relay reads the original port (`SO_ORIGINAL_DST`) and connects to the
  same port on `host.wslc.internal`. Programs that ignore the proxy variables
  work too. Proxy requests for `host.wslc.internal` go to the same place.
  Nothing is forwarded or routed.

- **Measured on WSL 3.0.5:** workloads reached Windows `127.0.0.1:53` and
  `:3128` (the controller's DNS and proxy ports) through the relay address,
  while the controller's main address still served its filtering proxy and
  didn't relay to Windows. Workloads without host loopback couldn't reach a
  relay address.

- **Capability:** the redirect needs `NET_ADMIN` in the controller, added
  through `ContainerSettings.CapabilityAdditions`. The workload never gets it.
  Capability additions are allowed unless the admin policy
  `AllowWSLContainerPrivileged` (`HKLM\Software\Policies\WSL`) is `0`. Then
  creating the controller fails with `WSLC_E_CAPABILITY_ADDITIONS_DISABLED`
  before the workload exists, and MXC returns an error naming the policy. No
  elevation is needed.

### Enabling host loopback in WSL

microsoft/WSL#42087 adds an optional session hostname for host loopback:
`WslcSetSessionSettingsHostLoopback` (C) and `SessionSettings.HostLoopback`
(C#).

- Disabled by default; a null or empty hostname keeps it disabled.

- Requires WSL 3.0.5 or later. Older runtimes fail session creation with
  `WSLC_E_RUNTIME_UPDATE_NEEDED`, so MXC sets it only on 3.0.5 or later. On
  older runtimes, `NONE` and `BRIDGED` sessions run as today without it, and
  proxied configs fail closed.

- The setting is session-wide: it opens every Windows loopback port to
  containers in the session that can route to it.

- MXC sets the hostname to `host.wslc.internal` on every session it creates,
  for create-and-run and the daemon alike. This grants no container more than
  its policy, because each controller enforces its own workload's
  `hostLoopback`:
  - `BRIDGED` containers can route to it, and their policy is already
    `hostLoopback: allow`.
  - Proxied workloads have no route; their controller relays or refuses
    host loopback traffic according to their policy.
  - `NONE` containers have no network.

- **Behavior change:** on WSL 3.0.5 or later, existing all-allow configs gain
  outbound access to Windows loopback services.

### Prototype results

A C# and Python prototype on WSL `main` (including microsoft/WSL#42002), then
on WSL 3.0.5, shows this layout enforces egress without VM root access or
added capabilities on the workload. Measurements used a session with host
loopback enabled and a server bound only to Windows `127.0.0.1:8097`. Workload
probes used direct TCP connections, ignoring the proxy variables.

| Target | Controller (normal network) | Workload, `deny` | Workload, `allow` |
|---|---|---|---|
| `host.wslc.internal` | Reached | Name refused | Reached through the controller |
| `169.254.73.249` (VM loopback relay gateway) | Not probed | Network unreachable | Network unreachable |
| Docker bridge gateway (the VM) | Not probed | Host unreachable | Not probed |
| Controller address, any port | n/a | Connection refused | Reached Windows loopback on that port |
| Windows non-loopback IP | Connection refused | Network unreachable | Network unreachable |

- The controller, on a user-created normal network, reaches Windows loopback
  through WSL's relay (`169.254.73.254`).

- The workload has no route to the VM or Windows, even with host loopback
  enabled for the session. Its only path out is the controller.

- WSL doesn't add `host.wslc.internal` to container `/etc/hosts`, so the
  controller's DNS answer decides the name.

- The controller refused the name to a workload whose DNS policy allows all
  names.

- Publishing a port on a container whose primary network is user-created
  works. Windows `127.0.0.1` reached the workload through the controller
  relay, and the controller saw `169.254.73.254` as the source. The workload
  couldn't reach the relay, the VM or Windows.

- Port mappings also work on a workload with `hostLoopback: allow`. That
  workload reached its own mapped port through Windows loopback.

- A second prototype used the ~600 KB controller image and only the
  WSLC .NET SDK. It passed every proxied, rejected and unchanged scenario in
  this spec, including 22 configs at once in one session, stop and start, and
  a controller exit that left the workload with no network access.

### Security

- Isolation changes. Proxied workloads have no direct routes; the controller
  is the only network path and the enforcement point.

- Proxied workloads run without `NET_RAW` in create-and-run and lifecycle
  operations, so raw sockets can't send packets to the controller outside
  the proxy. Container creation fails if the drop can't be applied.

- Only the controller gets `NET_ADMIN`, and only for `hostLoopback: allow`.

- Session host loopback is always on (WSL 3.0.5 or later). Each controller,
  not the session setting, is the per-workload `hostLoopback` gate.

- DNS is refused when nothing is allowed, so query names can't carry data out.

- **Subnets:** Docker's default subnets (`172.x`) can hide CIDR rules for the
  same range, so MXC gives each proxy's networks /24 subnets from
  `10.231.0.0/16`. The controller always denies them, and MXC rejects CIDRs
  entirely inside the /16. Create-and-run uses `10.231.0.0/24` (egress) and
  `10.231.1.0/24` (internal). The daemon allocates two free /24s per proxied
  container, skipping subnets used by the session's other networks, so a
  session holds up to 128 proxied containers. Bridged lifecycle sandboxes take
  one /24 each from the same range, which lowers that number. When none are
  free, provision fails with an error asking the caller to deprovision a
  container.

### Components

- `wslc/common/policy.rs`: add `EGRESS_RULES` support, classify
  None/Bridged/Proxied instead of rejecting, and add protocol and port-mapping
  checks. Replace `reject_port_mappings_without_bridged_network` with
  selecting proxied mode.

- `mxc_common/network_parser.rs`: WSLC branch for egress deny plus proxy.

- `wslc/common/policy_mapping.rs`: return the new mode from
  `map_network_policy`.

- `wslc/common/egress_gateway.rs`: controller settings and lifecycle,
  loading the controller image, rendering the controller policy environment
  variable, ownership records and deleting leftovers when a session starts.

- `wslc/gateway_policy.rs`: the controller policy type, shared with the
  controller binary.

- `wslc/common/container_steps.rs`: networks, environment, the workload's
  `resolv.conf` volume, port mappings, the session host loopback hostname and
  the controller's `NET_ADMIN`.

- `bin/wslc_daemon/session_manager.rs`: track the controller, networks and
  the workload's proxy URL in `ContainerEntry`. At exec admission, the daemon
  calls `resolve_exec_proxy` and injects the result.

- `wslc/common/state_aware.rs`: `exec_config` sends the exec's own proxy URL
  in `ExecConfig.network_proxy`, separate from its environment.

- `wslc/common/policy.rs`: `resolve_exec_proxy` requires the exec URL to be
  omitted or match the stored one, and rejects a credential-bearing URL when
  the exec replaces the environment.

- Controller binary `mxc-wslc-gateway`: a static Rust (musl) binary in the
  unpublished `src/tools/wslc_gateway` crate, packaged as an image tar. It
  includes `gateway_policy.rs` by path, so it doesn't link `mxc-sdk`. See
  [Controller image](#controller-image).

### Controller image

- **Image:** a single layer holding only the static controller binary, with
  no base image. The controller writes its nftables rules over netlink, so it
  needs no `nft` binary or libraries. The image is 700–800 KB, and a build
  step writes it with fixed timestamps and metadata, so the same binary always
  gives the same image ID.

- **Build:** the x86_64 and aarch64 controller tars are committed under
  `src/mxc-sdk/assets/`, so building `mxc-sdk` needs no musl toolchain or
  download. `scripts/build-wslc-gateway-image.ps1` cross-compiles the
  controller for Linux musl and regenerates the tars when its source changes. `mxc-sdk`'s build script picks
  the tar for the target architecture, compiles its image ID into the WSLC
  backend, and copies the tar next to the final binary, as it does for
  `wslcsdk.dll`. Building the controller in `build.rs` would need a nested
  Cargo build.

- **CI check:** `WSLC.Gateway.Image.Check.Job.yml` runs the script with
  `-Check`, rebuilding the images with the pinned toolchain and `--locked`,
  and fails if their IDs don't match the committed tars. Rebuilding the prototype from another
  directory gave identical IDs for both architectures.

- **Distribution:** the tar ships beside each binary that runs the WSLC
  backend: `wxc-exec.exe` and the daemon in releases, `mxc_ffi.dll` in the
  .NET and Node packages, and a Rust app's own executable. MXC finds it beside
  the loaded MXC module, like `wslcsdk.dll`. MXC never pulls the image:
  proxied mode exists for restricted egress, and a registry pull runs on the
  host's network outside any policy. The WSLC C SDK can't build images.
  MXC checks the loaded image ID, so a missing or wrong-architecture tar
  fails before the workload starts. Package verifiers check the tar is
  present for both architectures: NuGet today, with the npm package and
  release zips to be added.

- **Integrity:** WSLC doesn't verify image signatures. The image ID is the
  SHA-256 of the image config, which lists the SHA-256 of the controller's
  layer, so changing the controller changes the ID. WSLC checks the layer
  hash when it loads a tar. The expected ID is covered by the binary's
  Authenticode signature. When the store doesn't have that ID, MXC loads the
  tar with `WslcLoadSessionImageFromFile`, confirms the ID with
  `WslcListSessionImages`, and creates the controller from the ID, not a tag,
  so an image placed under the tag isn't used. A missing tar or a mismatched
  ID fails closed before any container exists.

- **Signing:** the controller binary isn't signed, like the Linux
  `lxc-exec` (ESRP signing runs only on Windows binaries), and signing would
  change the committed tars. The image ID in the signed Windows binaries
  covers it.

### Alternatives

- **One shared proxy:** not possible without attaching networks to running
  containers. __This can be re-evaluated as WSLC updates in the future.__

## Resource ownership and failure recovery

- **Owners:** the WSL service owns the session VM, networks and containers.
  MXC creates and deletes them in order. The caller owns the `ContainerId` for
  lifecycle operations.

- **Create order:** networks, then controller, then workload. On failure, MXC
  deletes what it created in reverse order and returns the original error
  plus any cleanup error.

- **One container operation at a time per session:** on WSL 3.0.5, creating
  and starting containers with volumes concurrently in one session sometimes
  fails with `E_UNEXPECTED`, and every proxied workload has a `resolv.conf`
  volume. Create-and-run has its own session. In the daemon, `provision`
  starts the controller on a thread of its own, like an image pull, and later
  commands for the same session wait until it is ready or has failed; other
  sessions' commands don't wait.

- **Delete order:** workload, then controller, then networks. Deleting a
  network fails while containers are attached.

- **Persistence:** networks and containers outlive the session. The store's
  `storage.vhdx` is mounted at `/var/lib/docker`, and every session that opens
  the store recovers its SDK-created networks and all containers
  (`RecoverExistingNetworks` and `RecoverExistingContainers` in WSL's
  `WSLCSession.cpp`).

- **Create-and-run:** the per-run session is terminated on exit.

- **Daemon:** `ContainerEntry` tracks the controller and networks.
  Deprovision, exec quarantine and `Worker::shutdown` delete them after the
  workload. If deprovision or quarantine can't delete them, the entry stays,
  with its workload marked deleted, until a later deprovision or shutdown
  deletes them; it doesn't count toward the idle watchdog. A
  resource it can't delete stays recorded, and the next session on that store
  deletes it when it boots.

- **Leftovers:** a crash leaves the workload, controller and networks in the
  store. A store admits one live session, so when MXC opens a session on a
  store (create-and-run or daemon), every proxy recorded for that store is a
  leftover. Before starting a proxy, MXC force-deletes the recorded workload
  and controller (ignoring not found), then the networks, which frees their
  names and subnets, and warns that it removed them. Containers go first
  because a network can't be deleted while one is attached
  (`ERROR_SHARING_VIOLATION`). MXC tries every resource even after one fails,
  keeps the failures in the record, and returns an error naming what to
  delete by hand.

- **Identifying leftovers:** the 3.0.5 SDK can't label containers, so MXC
  keeps an ownership record per proxy:
  `%LOCALAPPDATA%\Microsoft\MXC\wslc\stores\<store fingerprint>\<key>.json`,
  in an owner-only directory. The store fingerprint hashes the canonical store
  path, and the key hashes the session name (`containerId` for create-and-run,
  `sandboxId` for the daemon). Resources are named
  `mxc-wslc-gw-<key>-<role>`. MXC writes the record before creating them, and
  cleanup deletes only recorded names.

- **Unrecorded resources:** if the store has an `mxc-wslc-gw-` network or one
  of this proxy's containers without a record (a lost record or another tool
  sharing the store through `wslc.storagePath`), MXC refuses to start rather
  than reuse or delete it. The error asks the user to delete it by hand or set
  a different `wslc.storagePath`.

- **Controller exits during use:** the workload loses network access. MXC
  doesn't restart the controller; the caller must deprovision.

## Acceptance criteria and validation plan

Hosts: Windows x64 with WSL 3.0.5 or later (the nightly WSLC matrix). Suites:
`tests/scripts/run_wslc_all_tests.ps1` (Network Tests) and
`tests/scripts/run_wslc_state_aware_tests.ps1`, run by
`Validation.Tests.Scheduled.yml`. See the
[validation runbook](../../../build-and-test/ci-validation-infrastructure.md).

| Scenario | Expected result | Test |
|---|---|---|
| CIDR TCP allow rule | Allowed CIDR and port reached; others denied; direct connection without the proxy fails | Extend Network Tests (replaces `wslc_network_egress_rules_rejected.json`) |
| Deny rule inside an allow range | Deny wins | Extend Network Tests (replaces `wslc_network_egress_deny_rules_rejected.json`) |
| Mixed defaults, `egress.default: allow` | TCP works; UDP (other than DNS) and ICMP blocked | Proposed config |
| Every egress/ingress/hostLoopback default combination, and omitted ingress | All deny: `NONE`. All allow: `BRIDGED`. Others: proxied; `ingress.default: allow` warns it has no effect; `hostLoopback: allow` rejected until proxied host loopback lands | Extend the create-and-run mode unit test; the daemon PR replaces the lifecycle D rejection loop |
| Everything denied, with a port mapping | Windows `127.0.0.1:<port>` reaches the workload; workload egress and DNS refused | Proposed config |
| `hostLoopback: allow` / `deny` | Windows loopback services reached, including on the controller's DNS and proxy ports; UDP to `host.wslc.internal` gets no answer / name and relay address refused | Proposed config |
| Proxied `allow` and `deny` workloads in one daemon session | Only the `allow` workload reaches Windows loopback | Extend `run_wslc_state_aware_tests.ps1` |
| `BRIDGED` container, WSL 3.0.5 or later | Reaches a Windows loopback service through `host.wslc.internal` (measured on WSL 3.0.5, ARM64) | New `wslc_network_bridged_host_loopback.json`; extend `run_wslc_state_aware_tests.ps1` lifecycle P |
| Egress deny plus `networkProxy` (`http://` IP, hostname and loopback URL; `https://` hostname) | Only the proxy endpoint reached; the HTTPS proxy's certificate verified against its name; unresolvable hostname and `https://` IP or loopback URL rejected | Extend `run_wslc_proxy_test.ps1` |
| `networkProxy` plus `hostLoopback: allow`, proxied and `BRIDGED` | HTTP to a Windows loopback service through `host.wslc.internal` bypasses the proxy and succeeds; other HTTP goes through the proxy | Extend `run_wslc_proxy_test.ps1` |
| Egress allow, `ingress` or `hostLoopback` deny, plus `networkProxy` | Rejected; no container created. `BRIDGED` all-allow plus proxy unchanged | Extend `run_wslc_proxy_test.ps1` |
| Controller image tar missing, or its loaded ID doesn't match the expected ID | Fails before any container exists; the next proxied run succeeds | Network Tests |
| Proxied create fails after the controller starts (missing workload image) | Controller and networks deleted; the next proxied run succeeds | Extend Network Tests |
| Controller reports ready late, reports a setup failure, exits, or never reports ready | Waits for ready; otherwise returns the controller's error or a timeout, and no workload starts | Unit test of the readiness wait |
| Slow proxied provision in one daemon session | Other sessions' operations proceed; the same session's wait | Daemon worker unit test with a slow fake controller |
| Daemon session out of subnets, including subnets held by failed cleanups | Provision fails with the exhaustion error; once cleanup succeeds, the next provision allocates | Daemon worker unit test |
| More connections than the controller's limit | Extra connections wait and are served once a slot frees; the controller keeps running | Controller unit test |
| Committed controller tars rebuilt from source | Same image IDs | New CI check |
| Non-TCP allow rule, proxy plus rules, UDP mapping | Rejected; no container created | Proposed rejection configs |
| Lifecycle provision → start → exec → stop → start → exec → stop → deprovision (proxied) | Policy enforced on each exec; no controller or networks remain afterward; re-provision succeeds | Extend `run_wslc_state_aware_tests.ps1` |
| Proxied lifecycle exec without `networkProxy`, with merged and replaced environments | An allowed HTTPS request succeeds through the controller in both | Extend `run_wslc_state_aware_tests.ps1` |
| Provision with a credential-bearing proxy URL, then exec with a replaced environment and no `networkProxy` | Rejected; the error doesn't contain the password | Extend `run_wslc_state_aware_tests.ps1` |
| Workload, controller and networks left in a store (killed run or daemon) | Next session on that store deletes them; the next proxied run succeeds | Network Tests (killed run); extend `run_wslc_state_aware_tests.ps1` (daemon) |
| Controller stopped during a daemon lifecycle | The next exec has no network access; deprovision deletes everything | Extend `run_wslc_state_aware_tests.ps1` |
| `start` returns `E_ILLEGAL_METHOD_CALL` | Accepted only if the container is then running; otherwise the error is returned | Daemon unit test |
| Proxied container with a port mapping (lifecycles CP and CQ) | Another container can't claim its host port; deprovision releases it for reuse | Extend `run_wslc_state_aware_tests.ps1` |
| Configs valid today (`wslc_network_bridged/isolated/proxy*`, `wslc_port_mapping_*`) | Unchanged results | Existing tests |
| `BRIDGED` lifecycle provision without a proxy, then exec with `networkProxy` | Proxy variables injected, as today | Existing `run_wslc_state_aware_tests.ps1` lifecycle C |

- **Not testable in CI:** WSL older than 3.0.5, since CI installs at least the
  pinned version, and `AllowWSLContainerPrivileged=0`, which is host policy.
  Unit tests cover the error mapping.

- **CI checks replaced:** the two egress-rules rejection tests become
  acceptance tests; rejection coverage moves to the new rejection configs.
  The lifecycle D mixed-posture rejections in
  `run_wslc_state_aware_tests.ps1` become the default-combination checks
  above.

- SDK tests are listed in [`api.md`](api.md#validation-and-documentation).

## Delivery and documentation

Delivery order:

1. Controller binary and image: the Linux musl cross-build and image
   generator script, the committed tars and their CI check, the expected
   image ID and tar staging in `mxc-sdk`'s build script, the tar in every
   package that ships `wxc-exec.exe`, the daemon or `mxc_ffi.dll`.
2. Backend for create-and-run: policy classification, controller, networks,
   port mappings and leftover cleanup at session start.
3. Backend for lifecycle operations: daemon tracking, proxy variables on
   every exec, and cleanup.
4. Host loopback: session hostname and controller relay.
5. Docs and SDK tests; no API changes.

- **SDK pin:** [#1679](https://github.com/microsoft/mxc/pull/1679) pins
  `WSLC_SDK_VERSION` to 3.0.5, the first WSL version with both the network
  and host loopback APIs. CI installs WSL from the pin.

- **Contract:** `runtimeConfig` on WSLC provision goes first, in the
  development contract.

- **Docs:**
  - [`schema.md`](../../../../schema.md).
  - [WSLC getting started](../../../../backends/wslc/wsl-container-getting-started.md):
    network configuration, network proxy, port mappings, UDP/ICMP in proxied
    mode, DNS outside the egress rules, hostLoopback partial support, the
    behavior change and prerequisites.
  - [WSLC lifecycle](../../../../backends/wslc/wslc-state-aware.md): supported
    and rejected policy fields.

- **Cost:** one extra container and two networks per container, plus startup
  time, a 700–800 KB controller image tar per architecture in each package,
  and ~1.5 MB of committed tars in the repository.

## Open questions

None.

## Review checklist

- [ ] The issue has maintainer-applied `feature-accepted`; scope and contributor are agreed.
- [ ] One or two meaningful usage examples, non-goals, defaults, and failure behavior are clear.
- [ ] Every backend is considered, with explicit capability checks and probe/availability behavior.
- [ ] Execution modes and container lifecycle support are explicit; exclusions are explained.
- [ ] Resource ownership, partial failures, failed cleanup, and subsequent container creation are addressed.
- [ ] Security, contract/API compatibility, and any breaking changes are addressed.
- [ ] A separate API proposal is linked when public APIs change.
- [ ] Acceptance criteria and the CI plan cover observable behavior.
- [ ] Delivery and documentation changes are scoped; material questions are resolved.
- [ ] Answers are concise; diagrams explain the design without repeating the text.
- [ ] Maintainers have approved the spec and its status is Accepted before merge.
