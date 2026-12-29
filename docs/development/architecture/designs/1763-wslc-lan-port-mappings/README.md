# Feature design: WSLC port mappings on Windows LAN addresses

> **Audience:** MXC developers

- **Status:** Accepted
- **Issue:** [#1763](https://github.com/microsoft/mxc/issues/1763)
- **Contributor:** `@theelliotm`
- **Implementation PRs:** [#2051](https://github.com/microsoft/mxc/pull/2051).

WSLC port mappings listen only on Windows `127.0.0.1`. This design adds an
optional `windowsAddress` to each mapping so a container can be reached on a
Windows LAN address. A non-loopback address requires
`network.ingress.default: "allow"`. Loopback mappings remain supported without
it until V2. It extends the
[built-in proxy design](../1462-wslc-builtin-proxy/README.md#port-mappings),
which listed non-loopback addresses as a non-goal.

## Problem and scope

- **Problem:** a developer runs a server in a WSLC container on PC A and wants
  to test it from PC B or a phone on the same network. Only PC A can reach it,
  through `127.0.0.1`.

- **Example 1, one LAN address:** create-and-run with `egress.default: "deny"`,
  `ingress.default: "allow"` and
  `{ "windowsPort": 8080, "containerPort": 80, "windowsAddress": "192.168.1.20" }`.
  LAN clients reach the workload's port 80 at `192.168.1.20:8080`, subject to
  Windows Firewall. `127.0.0.1:8080` isn't mapped. Workload egress stays denied.

- **Example 2, every address:** lifecycle `provision` with
  `windowsAddress: "0.0.0.0"` and all-allow networking. While started, the
  sandbox is reachable on `127.0.0.1`, every Windows IPv4 address and the
  Hyper-V switch address. `stop` and deprovision release the port.

- **Non-goals:**
  - Filtering by client address. The address picks the network the port is
    exposed on, not which clients may connect.
  - Passing the real client address to the workload.
  - UDP mappings (the SDK still returns `E_NOTIMPL`).
  - IPv6 addresses other than `::1`; see [Address rules](#address-rules).
  - Hostnames or interface names.
  - Creating or changing Windows Firewall rules.
  - Typed SDK fields; the SDKs target contract `1.0.0`.
  - Requiring `ingress.default: "allow"` for loopback mappings. They remain
    supported without it until V2.

## Proposed behavior

### Field

`windowsAddress`, an optional string on each entry of `wslc.portMappings`
(create-and-run) and `wslc.provision.portMappings` (lifecycle), in the
`1.1.0-alpha` development contract only. It's an IP literal. Omitted means
`127.0.0.1`, as today. `null` is rejected by the schema.

### Address rules

The WSLC backend checks each address before creating any container:

| Address | Result |
|---|---|
| Omitted, `127.0.0.1`, `::1` | Loopback. Remains supported without `ingress.default: "allow"` until V2. |
| Other unicast IPv4, including private, public and Hyper-V switch addresses | Requires `ingress.default: "allow"`. |
| `0.0.0.0` | Every IPv4 address, including `127.0.0.1`. Requires `ingress.default: "allow"`. |
| Other `127.0.0.0/8` | Rejected: WSLC accepts it but doesn't forward it. |
| Multicast, broadcast (`255.255.255.255`) | Rejected. |
| IPv6 other than `::1`, including `::` | Rejected: on WSL 3.0.5 the Windows listener accepts the connection but no data reaches the container. |
| Not an IP literal | Rejected by the contract parser. |

- IPv4-mapped IPv6 literals (`::ffff:a.b.c.d`) are treated as their IPv4
  address.

- An address that is valid but isn't on any Windows interface fails when
  WSLC binds the mapping (`0x80072741`, "The requested address is not
  valid in its context"). MXC returns that error with the mapping named. MXC
  doesn't pre-check interfaces, since they can change before creation.

### Overlap

The duplicate-`windowsPort` rule becomes an overlap rule. Two TCP mappings
overlap when they have the same `windowsPort` and either the same address or
one is `0.0.0.0` and the other is IPv4 (omitted counts as `127.0.0.1`;
addresses are compared after normalization). Overlapping mappings are
rejected. Mappings on different addresses may share a `windowsPort`, and
several mappings may share a `containerPort`. Across sandboxes, see
[shadowing](#design-and-security).

### Network modes

`windowsAddress` works in every mode that accepts port mappings:

- **Bridged** (all allow): set on the workload, as today.
- **Proxied:** set on the controller, which relays to the workload's
  `containerPort`, as today.
- **Everything denied:** `ingress.default` is `deny`, so only loopback
  mappings are accepted until V2. A mapping already selects proxied mode here.

The two warnings that `ingress.default: "allow"` has no effect are removed.

### Unchanged

- Requests without `windowsAddress`, including all published contracts.
- `hostLoopback`, egress rules and `runtimeConfig.networkProxy`.
- Policy identity of requests without an address, for create-and-run and
  lifecycle. Both hash the normalized address and omit `127.0.0.1`, so
  omitted, `127.0.0.1` and `::ffff:127.0.0.1` match.

## Execution and container lifecycle support

Port mappings belong to the container, so the address applies to every
process in it.

| Mode | Support |
|---|---|
| Run-to-completion, buffered output | Yes |
| Live stdio streaming | Yes |
| Interactive PTY | Not applicable; WSLC doesn't support PTY |
| Lifecycle `provision` | Yes, through `wslc.provision.portMappings`. Proxied sandboxes bind here and hold the port until deprovision. |
| Lifecycle `start`, `stop` | Bridged sandboxes bind at `start` and release at `stop`; another process can take the port while stopped. |
| Lifecycle `exec`, `deprovision` | Unchanged |

The daemon protocol version is bumped so an older daemon can't drop the
address and silently listen on `127.0.0.1`.

## Backend applicability and availability

| Backend | Planned support | Required host features and how they are checked | What the probe/availability API reports |
|---|---|---|---|
| WSLC | Yes | WSL 3.0.5 or later, the existing floor; its SDK already takes the address. Interface availability is checked by WSLC at creation. | Unchanged |
| Other backends | Not applicable; the field is under `wslc` | None | Unchanged |

- WSL older than 3.0.5 is unsupported. MXC doesn't add a version check for
  this field, and its behavior on older runtimes isn't validated.

- No experimental change: WSLC isn't experimental, so the field takes effect
  in `1.1.0-alpha` requests.

- Unenforceable requests fail before any container is created, as described in
  [Address rules](#address-rules).

## Contracts, APIs, and compatibility

- **Request fields:** yes. `windowsAddress` is added to the `1.1.0-alpha`
  WSLC `PortMapping`. Published contracts don't change.
- **Public APIs:** no. No typed SDK changes; V1.Dev JSON callers can send it.
- **Compatibility:** requests that are valid today keep working the same way.
  `ingress.default: "allow"` no longer logs a warning in proxied mode, because
  it now has an effect.

## Design and security

```mermaid
flowchart LR
  C[LAN client] -->|Windows Firewall| L["WSLC listener on windowsAddress:windowsPort<br/>(shared COM Surrogate, dllhost.exe)"]
  L --> V[Session VM port]
  V -->|BRIDGED| W[Workload containerPort]
  V -->|Proxied| G[Controller] --> W
```

- **Changed components:**
  - Contract and adapters: carry the address string.
  - `mxc_common` validator: parses the IP and checks overlap.
  - WSLC policy: address rules and the ingress gate.
  - SDK mapping setup: owns one address per mapping until container create.
  - Daemon protocol and policy identity: carry the address.

- **Exposure:** a non-loopback address exposes the workload to any machine
  that can reach it, so it requires `ingress.default: "allow"`. Loopback
  mappings expose it to every local Windows process; V2 gates them too.

- **Windows Firewall:** the listener belongs to WSLC's shared COM Surrogate
  (`dllhost.exe`), which serves every WSLC session for the user. Inbound
  connections from other machines need a Windows Firewall allow rule. On the
  first non-loopback listen, Windows may prompt for "COM Surrogate"; the
  answer becomes a rule for every `dllhost.exe`. MXC doesn't add rules. The
  guide shows a rule limited to the port and network profile.

- **Other sandboxes:** a sandbox whose egress allows the host's address can
  reach a LAN mapping owned by another WSLC session. This needs explicit
  egress: `egress.default: "allow"`, a rule covering the address, or a proxy.
  An egress `deny` entry for the host address blocks it in proxied mode.

- **Shadowing:** across containers, `0.0.0.0:P` and a specific LAN address on
  `P` can be mapped in either order, and the specific mapping receives that
  address's connections. `127.0.0.1` and `0.0.0.0` on one port fail with
  `WSAEADDRINUSE` in either order. This is WSLC's socket behavior; MXC
  doesn't track ports across sandboxes. Use a specific address when this
  matters.

- **Client address:** the workload sees the WSLC relay or the controller as
  the source, never the LAN client. A workload that must tell addresses apart
  needs a separate `containerPort` for each.

- **Alternative:** a listen address on `network.ingress`. Rejected: one
  address can't serve several mappings on different networks, and ingress
  rules describe sources, not where a port is exposed.

## Resource ownership and failure recovery

No new resources. WSLC owns the Windows listener and releases it when the
container stops, as for loopback mappings today.

- **Bind failure:** create-and-run and proxied `provision` fail and use their
  existing cleanup. Nothing is left; the next run is unaffected. A bridged
  sandbox fails `start` and is kept, as for any failed start; retry `start` or
  deprovision.
- **Address removed after creation** (Wi-Fi disconnect, DHCP change): MXC
  doesn't watch for address changes. Re-create or re-provision to bind the
  new address.
- **Cleanup failure:** unchanged. The error names what remains, which stays
  recorded and is retried at the next session start on that store. If that
  also fails, the error gives manual cleanup steps. A remaining controller
  keeps its listener until it's deleted.

## Acceptance criteria and validation plan

Hosts: the nightly WSLC hosts (Windows x64, WSL 3.0.5 or later) running
`tests/scripts/run_wslc_all_tests.ps1` (Built-in Proxy Tests) and
`tests/scripts/run_wslc_state_aware_tests.ps1` from
`Validation.Tests.Scheduled.yml`. Tests use the host's first non-loopback,
non-link-local IPv4 address and connect from the same host. Configs that
need it are written at test time with that address.

`Send-WslcMappedPort` and `Invoke-WslcMappedRun` take endpoints of address,
Windows port and expected container port. Omitted and loopback mappings keep
the LAN-unreachable check.

| Scenario | Expected result | Test |
|---|---|---|
| Proxied, `ingress.default: allow`, egress deny, mapping on host IPv4 | Reached on the host address; not on `127.0.0.1`; workload egress denied | Extend Built-in Proxy Tests |
| `BRIDGED`, mapping on `0.0.0.0` | Reached on `127.0.0.1` and the host address | Extend Built-in Proxy Tests |
| One `windowsPort` on `127.0.0.1` and the host address to different container ports, bridged and proxied | Each address returns its own container port's payload | Extend Built-in Proxy Tests |
| One `windowsPort` and `containerPort` on `127.0.0.1` and the host address, bridged and proxied | Payload received through both | Extend Built-in Proxy Tests |
| `::1`, and `0.0.0.0` with `::1` on one port, bridged and proxied | Payload received through each address | Extend Built-in Proxy Tests |
| Host address, `0.0.0.0` or `::ffff:` host address with `ingress.default: deny` or omitted | `policy_validation` error; no container created | New rejection configs; `provision` rejection in `run_wslc_state_aware_tests.ps1` |
| `127.0.0.2`, `224.0.0.1`, `255.255.255.255`, `::`, `2001:db8::1`, hostname | Rejected before creation | Rejection configs and parser/validator unit tests |
| Overlap: `0.0.0.0` and omitted address on one port; same address twice, including an `::ffff:` spelling | Rejected; same port on two non-wildcard addresses, or `0.0.0.0` and `::1`, accepted | Validator unit tests; update the existing duplicate rejection config |
| Valid address on no interface (`192.0.2.1`), proxied | WSLC error naming the mapping; no controller, workload or networks remain; next run succeeds | Extend Built-in Proxy Tests |
| Same, bridged lifecycle | `start` fails naming the mapping; deprovision succeeds | Extend `run_wslc_state_aware_tests.ps1` |
| Lifecycle provision on host IPv4, exec a server, deprovision, re-provision the same address and port | Reached during the sandbox; the port is reusable afterward | Extend `run_wslc_state_aware_tests.ps1` |
| Bridged lifecycle on host IPv4: `start`, `stop`, `start` | Payload received after each `start`; port free while stopped | Extend `run_wslc_state_aware_tests.ps1` |
| Second sandbox on the same port: wildcard then loopback, wildcard then LAN, and each reversed | Matches the measured [shadowing](#design-and-security) results | Extend `run_wslc_state_aware_tests.ps1` |
| Sandbox A maps `0.0.0.0`; proxied sandbox B with `egress.default: allow`, then with a deny entry for the host address | B reaches A's port through the host address; with the deny entry, refused | Extend Built-in Proxy Tests |
| Configs valid today | Unchanged results; no ingress warning | Existing tests |
| Policy identity, create-and-run and lifecycle | Omitted, `127.0.0.1` and `::ffff:127.0.0.1` hash as today; loopback, LAN and `0.0.0.0` hash differently | Unit tests |

- **Measured on WSL 3.0.5 (ARM64)** with the `wslc` CLI and MXC on `main`:
  - IPv4 LAN, Hyper-V switch and `0.0.0.0` mappings were reached.
  - `0.0.0.0` also covered `127.0.0.1`.
  - Global IPv6 and `::` accepted connections but delivered no data.
  - `127.0.0.2` was accepted but refused connections.
  - Absent, multicast and broadcast addresses failed `wslc run` (create and
    start together) with `0x80072741`, and the session kept working.
  - A proxied MXC sandbox with `egress.default: allow` reached another
    session's `0.0.0.0` mapping through the Hyper-V switch address; a deny
    entry for that address returned 403.

- **Measured on WSL 3.1.0 (ARM64)** with the `wslc` CLI:
  - `0.0.0.0` with `::1` on one port delivered payloads on `127.0.0.1`, the
    LAN address and `::1`.
  - A bridged container bound its mapping at `start` and released it at
    `stop`; another container took the port while it was stopped. The
    lifecycle CQ collision test already shows bridged bind failures at `start`.
  - Cross-container wildcard results are under
    [shadowing](#design-and-security). On WSL 3.1.0.15, MXC lifecycle
    sandboxes mapped a specific address and `0.0.0.0` on one port, in either
    order, for the Wi-Fi, Default Switch and WSL switch addresses.
  - The create-and-run and lifecycle port-mapping tests, including the
    shadowing and start-time failure cases, also pass on WSL 3.0.5.0 with
    the WSL switch address.

- **Not testable in CI:** connections from another machine, Windows Firewall
  prompts and rules, and an address disappearing after creation.

- **CI checks changed:** the duplicate rejection's expected message changes to
  the overlap message, and the proxied ingress-warning assertions are removed.
  No checks are removed.

## Delivery and documentation

- **One implementation PR** after this spec: the contract field, regenerated
  `1.1.0-alpha` schema and TypeScript oracle, backend, daemon protocol bump,
  docs and tests. No contract publication or experimental changes.
- **Docs:**
  - [`schema.md`](../../../../schema.md): what `ingress.default` gates for WSLC.
  - [WSLC getting started](../../../../backends/wslc/wsl-container-getting-started.md):
    port mappings, the config table, firewall guidance and limits, and the
    built-in proxy's ingress bullet.
  - [WSLC lifecycle](../../../../backends/wslc/wslc-state-aware.md) and the
    [development policy reference](../../../../containment-policy/dev/policy.md).
- **Follow-up:** a V2 issue to require `ingress.default: "allow"` for every
  port mapping.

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
