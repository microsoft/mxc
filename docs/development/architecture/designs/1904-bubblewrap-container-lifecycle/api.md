# API proposal: Bubblewrap container lifecycle (shared localhost)

> **Audience:** MXC developers

- **Issue:** [#1904](https://github.com/microsoft/mxc/issues/1904)
- **Feature design spec:** [`README.md`](README.md)

No SDK function or type is added or changed. The new development request
root (provision with `containment: "bubblewrap"`, contract `1.1.0-alpha`) is
reached through each SDK's existing raw-JSON lifecycle entry points with
experimental opt-in. The other phases reuse the existing development roots.
This is the same route W365 Agents uses today. The typed lifecycle surface
(`provisionContainer`, `LifecycleContainmentKind`, and so on) is unchanged
until the feature graduates; see
[Open questions](README.md#open-questions).

## Caller scenario

This implements [Example 1](README.md#problem-and-scope): start a server in one
exec, reach it from another, then clean up. A second SDK example is not
needed, because Example 2 differs only in the provision JSON.

Shared request JSON (`<id>` is the `sandboxId` returned by provision):

```json
{ "version": "1.1.0-alpha", "phase": "provision", "containment": "bubblewrap",
  "filesystem": { "readwritePaths": ["/work"] } }
{ "version": "1.1.0-alpha", "phase": "start", "sandboxId": "<id>" }
{ "version": "1.1.0-alpha", "phase": "exec", "sandboxId": "<id>",
  "process": { "commandLine": "npm run dev -- --port 3000", "cwd": "/work" } }
{ "version": "1.1.0-alpha", "phase": "stop", "sandboxId": "<id>" }
{ "version": "1.1.0-alpha", "phase": "deprovision", "sandboxId": "<id>" }
```

**Rust** (`mxc_sdk::v1`):

```rust
use mxc_sdk::v1::{execute_lifecycle_json, run_lifecycle_json};

let provisioned = run_lifecycle_json(&provision_json, false, true)?;
let id = sandbox_id_from(&provisioned); // result.sandboxId
run_lifecycle_json(&start_json(&id), false, true)?;

let mut server = execute_lifecycle_json(&exec_json(&id, "npm run dev -- --port 3000"), true)?;
let probe = execute_lifecycle_json(
    &exec_json(&id, "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/"),
    true,
)?; // stdout: 200

server.kill()?;
run_lifecycle_json(&stop_json(&id), false, true)?;
run_lifecycle_json(&deprovision_json(&id), false, true)?;
```

**Node** (`@microsoft/mxc-sdk/v1/dev`):

```typescript
import {
  provisionContainerJson, startContainerJson, spawnInContainerJson,
  runInContainerJson, stopContainerJson, deprovisionContainerJson,
} from '@microsoft/mxc-sdk/v1/dev';

const opts = { experimental: true };
const id = JSON.parse(await provisionContainerJson(provisionJson, opts)).result.sandboxId;
await startContainerJson(startJson(id), opts);
try {
  const server = await spawnInContainerJson(execJson(id, 'npm run dev -- --port 3000'), opts);
  const probe = await runInContainerJson(
    execJson(id, "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/"), opts,
  ); // probe.stdout === '200'
  server.kill();
} finally {
  await stopContainerJson(stopJson(id), opts);
  await deprovisionContainerJson(deprovisionJson(id), opts);
}
```

**.NET** (`Microsoft.Mxc.Sdk.V1.Dev`):

```csharp
using Microsoft.Mxc.Sdk.V1.Dev;

var opts = new JsonOptions { Experimental = true };
var id = SandboxIdFrom(await MxcLifecycle.ProvisionContainerJsonAsync(provisionJson, opts));
await MxcLifecycle.StartContainerJsonAsync(StartJson(id), opts);
try
{
    using var server = await MxcLifecycle.SpawnInContainerJsonAsync(
        ExecJson(id, "npm run dev -- --port 3000"), opts);
    var probe = await MxcLifecycle.RunInContainerJsonAsync(
        ExecJson(id, "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/"), opts);
    // probe.Stdout == "200"
    server.Kill();
}
finally
{
    await MxcLifecycle.StopContainerJsonAsync(StopJson(id), opts);
    await MxcLifecycle.DeprovisionContainerJsonAsync(DeprovisionJson(id), opts);
}
```

The call order is shown in the
[design sequence diagram](README.md#design-and-security).

## Proposed signatures and types

Not applicable: no new or changed declarations. Every SDK fits its existing
supported API version:

| SDK | Entry point | Existing functions used |
| --- | --- | --- |
| Rust | `mxc_sdk::v1` | `run_lifecycle_json`, `execute_lifecycle_json`, `execute_lifecycle_capture_json` |
| Node | `@microsoft/mxc-sdk/v1/dev` | `provisionContainerJson`, `startContainerJson`, `spawnInContainerJson`, `runInContainerJson`, `spawnInContainerWithPtyJson`, `stopContainerJson`, `deprovisionContainerJson`, `validate*Json` |
| .NET | `Microsoft.Mxc.Sdk.V1.Dev` | `MxcLifecycle.*ContainerJson[Async]`, `SpawnInContainerWithPtyJson`, `Validate*Json` |

Cancellation is unchanged: Node uses the existing options, and running execs
are ended with `kill()` / `Kill()` or by stopping the container.

## Inputs, results, and SDK differences

- **Inputs:** the request JSON only; fields, defaults and rejected values are
  defined in the [feature spec](README.md#proposed-behavior).
  `experimental: true` / `Experimental = true` is required for every phase.
- **Results:** provision returns the existing response envelope with
  `result.sandboxId` (`bwrap:<token>`). Start, stop and deprovision return
  envelopes with no backend metadata. Exec returns the existing process types
  (`MxcProcess`, `MxcPtyProcess`, `ExecutionResult`).
- **Errors:** the existing error codes:
  - Missing opt-in, or a root caller / setuid `bwrap`: `backend_unavailable`.
  - Policy that cannot be enforced, or `network` / `networkProxy` on exec:
    `policy_validation`.
  - Exec before start, double start, or an unknown id: `backend_error`.
- **Caller-owned resources:** yes. The caller must stop and deprovision the
  container. Exec processes are released as they are today.
- **Discovery/availability:** unchanged; see
  [Backend applicability](README.md#backend-applicability-and-availability).
- **SDK differences:** No.

## Compatibility and request mapping

- **Existing callers:** Yes, existing callers compile and behave the same.
  This is additive: one new development root.
- **Mapping:** the SDKs pass the JSON through unchanged. The request fields
  are those of the [new root](README.md#contracts-apis-and-compatibility).
- **Optional inputs:** omitted JSON fields stay omitted; the engine applies
  the defaults.
- **Backend and mode support:** see
  [Execution and container lifecycle support](README.md#execution-and-container-lifecycle-support).

## Validation and documentation

- **Validation:** the [feature validation plan](README.md#acceptance-criteria-and-validation-plan),
  plus Node and .NET dev-JSON smoke tests that provision, start, run one exec,
  stop and deprovision a Bubblewrap container on the Linux CI job.
- **Docs:**
  - Add a Bubblewrap lifecycle example to the
    [container lifecycle raw JSON entry points](../../container-lifecycle.md#raw-json-entry-points).
  - Note Bubblewrap support in the Rust `execute_lifecycle_json` doc comment.

## Review checklist

- [ ] Examples demonstrate a useful caller task and correct ownership.
- [ ] Concrete versioned entry points are named; any new API version is justified.
- [ ] Defaults, optional values, errors, and cancellation are explicit.
- [ ] Rust, .NET, and Node offer equivalent feature support through idiomatic APIs.
- [ ] SDK behavior differences are intentional and documented; naming and syntax follow each language's conventions.
- [ ] Backend and execution-mode support decisions are linked; SDK discovery results and errors reflect them.
- [ ] Compatibility and request mapping are addressed; breaking changes are prominent.
- [ ] Public API validation and consumer documentation updates are planned.
- [ ] Answers and examples are concise; shared design details are linked, not repeated.
