# API proposal: Bubblewrap container lifecycle (shared localhost)

> **Audience:** MXC developers

- **Issue:** [#1904](https://github.com/microsoft/mxc/issues/1904)
- **Feature design spec:** [`README.md`](README.md)

The proposed Bubblewrap backend support is experimental and uses MXC's
existing raw-JSON development entry points; the lifecycle API itself is stable
for supported backends. No SDK function or type is added or changed.
Provision uses the `1.1.0-alpha` development request root with
`containment: "bubblewrap"`; callers opt in to experimental features in each
SDK. The other phases reuse existing development roots. This is the same route
W365 Agents uses today. The typed lifecycle surface
(`provisionContainer`, `LifecycleContainmentKind`, and so on) is unchanged
until the Bubblewrap backend graduates; see
[Open questions](README.md#open-questions).

## Caller scenario

This implements [Example 1](README.md#problem-and-scope): start a server in one
exec, reach it from another, then clean up. A second SDK example is not
needed, because Example 2 differs only in the provision JSON.

Each snippet builds these five requests with a small helper (`<id>` is the
`sandboxId` returned by provision). The server command needs a moment to
listen, so a real caller retries the probe until it succeeds:

```json
{ "version": "1.1.0-alpha", "phase": "provision", "containment": "bubblewrap",
  "filesystem": { "readwritePaths": ["/work"] } }
{ "version": "1.1.0-alpha", "phase": "start", "sandboxId": "<id>" }
{ "version": "1.1.0-alpha", "phase": "exec", "sandboxId": "<id>",
  "process": { "commandLine": "npm run dev -- --port 3000", "cwd": "/work" } }
{ "version": "1.1.0-alpha", "phase": "stop", "sandboxId": "<id>" }
{ "version": "1.1.0-alpha", "phase": "deprovision", "sandboxId": "<id>" }
```

**Rust** (`mxc_sdk::v1`, with `serde_json`):

```rust
use mxc_sdk::v1::{execute_lifecycle_capture_json, execute_lifecycle_json, run_lifecycle_json};
use serde_json::{json, Value};

const VERSION: &str = "1.1.0-alpha";

fn phase(phase: &str, id: &str) -> String {
    json!({ "version": VERSION, "phase": phase, "sandboxId": id }).to_string()
}

fn exec(id: &str, command: &str) -> String {
    json!({ "version": VERSION, "phase": "exec", "sandboxId": id,
            "process": { "commandLine": command, "cwd": "/work" } }).to_string()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provision = json!({ "version": VERSION, "phase": "provision",
        "containment": "bubblewrap", "filesystem": { "readwritePaths": ["/work"] } });
    let provisioned: Value =
        serde_json::from_str(&run_lifecycle_json(&provision.to_string(), false, true)?)?;
    let id = provisioned["result"]["sandboxId"].as_str().ok_or("no sandboxId")?.to_owned();
    run_lifecycle_json(&phase("start", &id), false, true)?;

    let mut server = execute_lifecycle_json(&exec(&id, "npm run dev -- --port 3000"), true)?;
    let probe = execute_lifecycle_capture_json(
        &exec(&id, "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/"),
        true,
    )?
    .wait_with_output()?;
    assert_eq!(probe.stdout, b"200");

    server.kill()?;
    run_lifecycle_json(&phase("stop", &id), false, true)?;
    run_lifecycle_json(&phase("deprovision", &id), false, true)?;
    Ok(())
}
```

**Node** (`@microsoft/mxc-sdk/v1/dev`):

```typescript
import {
  provisionContainerJson, startContainerJson, spawnInContainerJson,
  runInContainerJson, stopContainerJson, deprovisionContainerJson,
} from '@microsoft/mxc-sdk/v1/dev';

const version = '1.1.0-alpha';
const phase = (phase: string, sandboxId: string) =>
  JSON.stringify({ version, phase, sandboxId });
const exec = (sandboxId: string, commandLine: string) =>
  JSON.stringify({ version, phase: 'exec', sandboxId, process: { commandLine, cwd: '/work' } });

const opts = { experimental: true };
const provisionJson = JSON.stringify({
  version, phase: 'provision', containment: 'bubblewrap',
  filesystem: { readwritePaths: ['/work'] },
});
const id: string = JSON.parse(await provisionContainerJson(provisionJson, opts)).result.sandboxId;
await startContainerJson(phase('start', id), opts);
try {
  const server = await spawnInContainerJson(exec(id, 'npm run dev -- --port 3000'), opts);
  const probe = await runInContainerJson(
    exec(id, "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/"), opts,
  ); // probe.stdout === '200'
  server.kill();
} finally {
  await stopContainerJson(phase('stop', id), opts);
  await deprovisionContainerJson(phase('deprovision', id), opts);
}
```

**.NET** (`Microsoft.Mxc.Sdk.V1.Dev`):

```csharp
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Mxc.Sdk.V1.Dev;

const string Version = "1.1.0-alpha";
static string Phase(string phase, string id) =>
    new JsonObject { ["version"] = Version, ["phase"] = phase, ["sandboxId"] = id }.ToJsonString();
static string Exec(string id, string command) => new JsonObject
{
    ["version"] = Version, ["phase"] = "exec", ["sandboxId"] = id,
    ["process"] = new JsonObject { ["commandLine"] = command, ["cwd"] = "/work" },
}.ToJsonString();

var opts = new JsonOptions { Experimental = true };
var provisionJson = new JsonObject
{
    ["version"] = Version, ["phase"] = "provision", ["containment"] = "bubblewrap",
    ["filesystem"] = new JsonObject { ["readwritePaths"] = new JsonArray("/work") },
}.ToJsonString();
using var provisioned = JsonDocument.Parse(
    await MxcLifecycle.ProvisionContainerJsonAsync(provisionJson, opts));
var id = provisioned.RootElement.GetProperty("result").GetProperty("sandboxId").GetString()!;
await MxcLifecycle.StartContainerJsonAsync(Phase("start", id), opts);
try
{
    using var server = await MxcLifecycle.SpawnInContainerJsonAsync(
        Exec(id, "npm run dev -- --port 3000"), opts);
    var probe = await MxcLifecycle.RunInContainerJsonAsync(
        Exec(id, "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/"), opts);
    // probe.Stdout == "200"
    server.Kill();
}
finally
{
    await MxcLifecycle.StopContainerJsonAsync(Phase("stop", id), opts);
    await MxcLifecycle.DeprovisionContainerJsonAsync(Phase("deprovision", id), opts);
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

Cancellation is unchanged from the existing dev-JSON entry points:

| SDK | Exec | Provision, Start, Stop, Deprovision |
| --- | --- | --- |
| Rust | No cancellation token. End a running exec with `MxcProcess::kill()`, or set `process.timeout` in the exec request. | Blocking calls; not cancellable. |
| Node | No `AbortSignal` in `JsonOptions`. End a running exec with `kill()`, or set `process.timeout`. | Not cancellable. |
| .NET | `RunInContainerJsonAsync` and `SpawnInContainerJsonAsync` take a `CancellationToken`. Cancelling `RunInContainerJsonAsync` stops waiting and disposes the process, which kills it. Cancelling `SpawnInContainerJsonAsync` abandons the await; the native call still finishes, and a late process is disposed. Otherwise use `Kill()` or `process.timeout`. | No `CancellationToken`. |

In every SDK, Stop ends all execs still running in the container.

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
  - Stop, Start (replacing a dead container), or Deprovision that cannot
    confirm the previous container's processes are gone (including a Stop
    timeout): `backend_error`. The container's state is kept so the call can
    be retried; Deprovision does not delete it until cleanup is confirmed.
- **Caller-owned resources:** yes. The caller must stop and deprovision the
  container. Retry Stop or Deprovision only when it failed because cleanup
  could not be confirmed (the record is retained). Other `backend_error`s,
  such as an unknown id or Exec before Start, are not fixed by retrying.
  Exec processes are released as they are today.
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

- **Validation:** the [feature validation plan](README.md#acceptance-criteria-and-validation-plan).
  Node and .NET dev-JSON smoke tests to provision, start, run one exec, stop,
  and deprovision a Bubblewrap container are planned for the Linux CI job;
  they are not currently wired into CI.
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
