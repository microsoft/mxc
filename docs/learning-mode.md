# Learning-mode capabilities

> **Audience:** MXC consumers

MXC sandboxes are **deny-by-default**: when a workload touches a file, registry
key, or other resource the policy does not grant, the access is blocked and the
OS returns the usual "Access is denied" error. For non-trivial workloads this is
operationally fragile — the author must enumerate every path the workload will
ever touch up front, or hand the operator a stack trace and ask them to guess.

**Learning mode** turns those denied accesses into observable events. It is
enabled per-run through two Windows-specific policy capabilities. These
capabilities are the *inputs* to learning mode; the machinery that collects and
surfaces the resulting denial events is layered on top in later work.

> **Platform support.** Learning mode is supported on Windows, through the
> ProcessContainer backend (which requires native PSEC support), and on macOS,
> through the Seatbelt backend. This document covers the Windows
> implementation. For macOS, see the
> [Seatbelt guide](backends/seatbelt/seatbelt-backend.md#learning-mode-capturedenials).

## The two capabilities

The two capabilities are **semantically distinct and must not be conflated**:

| Capability              | Behavior                                              | Enforcement                          |
| ----------------------- | ----------------------------------------------------- | ------------------------------------ |
| `learningModeLogging`   | Logs every **failed** access check (deny-and-record). | **Unchanged** — accesses stay denied. |
| `permissiveLearningMode`| Logs **every** access check and **allows** it (audit / allow-all). | **Weakened** — the container no longer enforces deny-by-default. |

### `learningModeLogging` — deny-and-record

The OS records each access check that *would have been denied*, but the access
is **still denied**. Containment is unchanged, so this is safe to use as a
diagnostic aid: the workload behaves exactly as it would without learning mode,
while producing a record of what it tried and failed to reach.

### `permissiveLearningMode` — audit / allow-all

The OS records **every** access check and **allows** it. This is an audit mode:
it answers "what would this workload touch if nothing were blocked?" but it does
so by **not enforcing deny-by-default** for the duration of the run.

Because it relaxes containment, `permissiveLearningMode` is **security-sensitive**:
whenever it is present, the native ProcessContainer runner records a
**security warning**. The library does not write it to the host's stderr — it
must not write to an embedding process's terminal behind its back — so each
surface delivers it explicitly:

| Surface | How the warning is delivered |
|---------|------------------------------|
| Rust | `Sandbox::warnings()` / `Output::warnings` |
| C# | `ExecutionResult.Warnings` / `MxcProcess.Warnings` |
| C ABI (`mxc_ffi`) | `MxcRunResult::warnings_json_utf8` (JSON array of strings) |
| `wxc-exec` | printed to stderr after the run — the CLI owns its terminal |

It is a reserved internal capability enabled by the dedicated audit/capture
entry points.

The parser rejects both learning-mode capability names in
`processContainer.capabilities`, case-insensitively. This prevents a policy from
selecting contradictory modes or bypassing the security-sensitive entry points.

## How to enable them

Enable deny-and-record through the dedicated `learningMode` setting:

```jsonc
{
  "processContainer": {
    "learningMode": true
  }
}
```

Enable permissive audit mode through the CLI:

```text
wxc-exec --audit --config <config>
```

These entry points inject the reserved capability strings internally; users
must not add them directly to `processContainer.capabilities`.
When either learning-mode capability is in effect the runner emits a diagnostic
describing the mode (informational logging for `learningModeLogging`, a retained
security warning for `permissiveLearningMode`, readable via `warnings()`).

## Three learning-mode flows

Learning-mode telemetry is consumed through three distinct flows. They differ in
*who* runs them, *how* the capability is supplied, and *whether* deny-by-default
stays enforced:

| Flow | Audience | Entry point | Enforcement |
| ---- | -------- | ----------- | ----------- |
| **Developer inner-loop** | The author bringing a workload up | `--audit` CLI flag | Relaxed (allow-all) |
| **App / user-configurable** | Apps that let end users tune their own config | `captureDenials` (`mode: "block"`) / `learningModeLogging` | Enforced (deny-and-record) |
| **Fleet auditing** | IT admins | `captureDenials` (`mode: "allow"`) / `permissiveLearningMode` | Relaxed (allow-all) |

1. **Developer inner-loop (`--audit`).** A developer runs `wxc-exec --audit`
   with ProcessContainer containment to discover the capabilities and paths
   their process needs. `--audit` is rejected for every other Windows backend.
   It is also mutually exclusive with `captureDenials`; use
   `captureDenials.mode: "allow"` for permissive application-driven capture.
   It is a compatibility wrapper over `captureDenials.mode: "allow"` with ETL
   retention forced on, and injects `permissiveLearningMode`. Native
   ProcessContainer capture owns the native trace lifecycle without UAC.
   Hosts without compatible native capture fail before the workload starts.
   The CLI consumes the returned JSON and ETL paths,
   relocates the policy output, its verbose logging sibling, and the trace to
   `denials.json`, `denials.verbose.json`, and `trace.etl`, and generates the
   source snapshot and `Adjusted_*.json` from the policy denials without decoding
   ETL again. Truncated analysis skips the adjusted config.

   ```
   wxc-exec --audit --config <config>
   ```

2. **App / user-configurable (`captureDenials` block / `learningModeLogging`).**
   An app wants to let its users "configure" their own sandbox. Each user
   workflow differs, so the app records what was blocked, presents it through its
   own UX, and re-generates the config with the new paths/capabilities.
   Deny-by-default stays enforced — the workload behaves exactly as it would in
   production while the denials are recorded.

3. **Fleet auditing (`captureDenials` allow / `permissiveLearningMode`).**
   IT admins audit access checks across a fleet by running MXC instances in
   permissive learning mode. This flow does **not** trigger UAC: the capability
   is supplied through config and takes effect directly, allowing and recording
   every access check.

### Generate and test a Windows ProcessContainer policy

Pass a runnable test command after `--`. MXC asks before running it once with
restrictions relaxed. Answer `y` or `yes` to continue; Enter, any other answer,
or noninteractive stdin or stderr stops before the test starts. Stdout can
still be redirected to save the JSON summary. After a successful capture and
zero test exit, MXC generates a candidate and reruns the same command **under
enforcement**. It can rerun the test to repair a failing policy and then to
remove unnecessary permissions. A nonzero capture exit stops before enforcement.

Use a trusted, repeatable test that exercises the real app and exits nonzero
when the expected result is wrong. Give each run fresh inputs and outputs;
MXC does not reset them. The test and the programs it launches run inside the
container, including setup and cleanup. For PowerShell, pass the interpreter
explicitly. An absolute script path avoids depending on the sandbox's working
directory:

```powershell
$test = (Resolve-Path .\Test-OrderSummary.ps1).Path
wxc-exec --generate-config -- powershell.exe -NoProfile -NonInteractive -File $test
wxc-exec --generate-config --config baseline.json -- powershell.exe -NoProfile -NonInteractive -File $test
```

The test command overrides a supplied baseline's command **only for the test
runs**; the saved policy retains the baseline's command. Without a
baseline, the test command is the policy's command. The denials and trace
are kept in the audit directory reported on stderr. Standalone `--audit` is
unchanged and cannot be combined with `--generate-config`.

**Using the result.** Stdout contains one JSON summary. On success, `policyPath`
points to the complete MXC configuration, ready for `--config`. `reportPath`
points to the details for troubleshooting. Both paths are absolute.

```json
{
  "status": "passed",
  "policyPath": "C:\\...\\policy.json",
  "reportPath": "C:\\...\\report.json"
}
```

```powershell
$result = wxc-exec --generate-config --config baseline.json -- powershell.exe -NoProfile -NonInteractive -File $test |
    ConvertFrom-Json
if ($LASTEXITCODE -eq 0 -and $result.status -eq 'passed') {
    wxc-exec --config $result.policyPath
}
```

Only `passed` publishes `policy.json`. If the test fails or verification
cannot finish, the summary has `status: "failed"`, a short `message`, and
`policyPath: null`. `--proposal-only` returns `status: "notRun"` and also
leaves `policyPath` null. In both cases, follow `candidatePath` in the saved
report to inspect `proposal.json`. Invalid inputs, declined consent, or a
failure to save the files produce an error on stderr instead of a summary.

MXC saves each run under `%LOCALAPPDATA%\Microsoft\MXC\PLM\logs` (under the
temporary directory if `LOCALAPPDATA` is unset). Live runs keep the files
beside `denials.json`. Replaying saved denials uses a new directory and does
not overwrite the previous results. Review the policy and report before
sharing them: they can contain commands, environment settings, and local paths.

If you already have saved `denials.json`, passing it explicitly skips the
permissive run and its prompt. Use `--proposal-only` with saved denials to
skip enforcement as well:

```text
wxc-exec --generate-config denials.json --config baseline.json
wxc-exec --generate-config denials.json --config baseline.json --max-retries 5
wxc-exec --generate-config denials.json --config baseline.json --max-retries 0 --max-minimize-runs 0
wxc-exec --generate-config denials.json --proposal-only -- OrderSummary.exe
wxc-exec --generate-config denials.json --config baseline.json --check .\Check-Report.ps1
```

The prototype accepts Windows ProcessContainer create-and-run requests in the
`1.0.0` contract. With no baseline, supply workload arguments after `--`. The
generated baseline has no explicit content or capability grants, denies network
access, and sets `ui.disable: false` for Win32k startup compatibility. A supplied
baseline retains its own command and UI settings; invalid input is not replaced
with defaults. A permissive capture request is not an enforced baseline.
Only the temporary audit request is permissive. Enforcement attempts use native
deny-and-record; the generator's capture settings are not added to the candidate.

**Optional functional check for saved denials.** Without `--check`, success means only that the
enforced workload exited 0. With `--check`, MXC additionally runs the named
`.ps1` file after each successful enforced workload; the script must also exit 0.
It runs in **Windows PowerShell on the host as the invoking user**, using the
CLI's working directory, `-NoProfile -NonInteractive -File`, and the host's
execution policy. Supply only a trusted script and keep its directory and
dependencies outside workload-writable locations. No script is inferred from
evidence or output. `--check` cannot be combined with `--proposal-only`.

The check gets this attempt's output file paths in `MXC_WORKLOAD_STDOUT` and
`MXC_WORKLOAD_STDERR`. Treat their contents as data, not commands. For example:

```powershell
# Check-Report.ps1: verify what this run printed, not a stale report from capture.
$total = [IO.File]::ReadAllText($env:MXC_WORKLOAD_STDOUT).Trim()
if ($total -ne 'Total: $45') { Write-Output "Unexpected total: $total"; exit 1 }
exit 0
```

For file-based checks, arrange for fresh outputs on each attempt. A check that
only tests whether `report.txt` exists can pass on a report left by the audit.
Likewise, to test registry access, have the **workload** perform the lookup and
check its result; a successful host lookup says nothing about sandbox access.

**Run limits.** After the first enforced test, MXC allows up to **3 repair
retries** (`--max-retries N`) and **6 removal runs** (`--max-minimize-runs N`)
by default. Each additional run repeats the workload and any applicable host
check. The limits are independent: set either to `0` to skip that phase, or
both to `0` for just one enforced test. The permissive capture counts against
neither limit. `--proposal-only` skips enforcement and cannot be combined with
either explicit limit.

**When verification fails.** Each retry tests one change on top of the candidate
that just ran. MXC considers a previously withheld resource only if the failed
attempt records matching access by the workload process, and the failure names
that resource. For a test runner, retries match the directly launched process;
a denial seen only in a child does not trigger an automatic retry. For
example, the workload can report an access-denied error with
the full path on stderr. A workload or failed check can also report a line such
as `Required read: HKCU:\Environment` or `Required write: C:\work\out.txt`.
A check should report that only when it has identified a missing *workload*
operation, not when the checker itself fails to open a file. An exit code, an
old denial, or `report.txt already exists` is not enough.

An exact-file trial still has to satisfy the filesystem rules below. A registry
read has no per-key grant: MXC asks before trying the broad `registryRead`
capability and never approves it from redirected input. If fixing one read
exposes a different withheld resource, MXC can test that next change even if
the exit code is the same. It stops on success, a failure that still names a
previously tried access, no single supported next change, denied approval, or
an exhausted budget. All trial grants are provisional: if verification never
passes, `proposal.json` contains the original candidate without **any** of them.

**After verification passes.** MXC tries removing only permissions it generated,
including successful repairs. It groups files by directory branch and access
type, largest group first, with ties broken by path. For example, a test that
reads one required input and inspects 150 optional module files can lose all
150 module grants in one run. Grouping never creates a directory grant. MXC
tests an approved `registryRead` capability separately and leaves all baseline
grants intact.

Each removal must pass the same enforced test and optional check. A nonzero
exit rejects that removal, not the whole policy. MXC tries the other groups
before splitting rejected groups into smaller sets or individual files. It
keeps the last passing candidate when it reaches the limit. This does not
guarantee the smallest policy or cover behavior the test never exercises.

**Detailed report and exit status.** `report.json` records `baselineSource`,
`denialsPath`, `candidatePath`, the initial `observations`, and `verification`.
`candidatePath` points to the saved configuration, not a copy embedded in the
report. `verification.status` distinguishes `passed`, `failed`, `notRun`, and
`error`. A nonzero live capture exit means generation failed but verification
was `notRun`. `verification.maxRetries` gives the budget when verification ran.
`verification.attempts` records the initial test and repair attempts, workload and
check exit codes (`null` if no check ran), any trial, the denials path, and the
directory containing `stdout.log`, `stderr.log`, and, when run, `check.log`.
Each attempt has its own output directory under the user's temp directory.
Workload output above 8 MiB per stream is a verification error, not a pass on
partial output. A completed failure returns the workload or check's nonzero
exit code. `--proposal-only` exits zero on successful generation, not verification.

After a pass, `verification.minimization` reports `maxRuns`, `removedGrants`,
and separate `attempts` with the grants `omitted` in that run and whether the
removal was `accepted`. Its `status` is `disabled`, `complete`, `limitReached`,
or `error`. An error during removal stops generation and retains the last
passing candidate as `proposal.json`. `observations` describes the initial
proposal, not the final permissions in `policy.json`.

Generation proposes exact reads or writes for verified existing local files.
For a read on a verified local directory, MXC can propose
`processContainer.filesystem.enumeratePaths` for that directory. This lets a
test runner discover names without reading the files. Reading a discovered
file still needs its own permission. MXC can repair a missing file read under
a listing it generated, but leaves files under a supplied listing-only path
for review. A metadata lookup can also look like a directory read, so
minimization tests listing grants separately from file grants. If the host or
baseline does not support enumeration, MXC leaves the directory for review
rather than granting access to its contents.

MXC inspects metadata on the generating host, not file contents. Use the same
fixture paths and host as the capture; this is not a portable reconstruction of
filesystem state. Missing files, directory creation, ambiguous paths, registry
observations and writes under the Windows directory are not turned into grants.
It does not infer a directory grant from the number of siblings. Truncated
actionable captures are rejected. Even an untruncated `denials.json` is not a
list of every operation the workload performed. The observed PIDs are reported,
not used to distinguish required workload access from helper-process activity.
Review the candidate before adoption: passing one workload or test does not
establish that every observed access is necessary.

## Relationship to denial capture

Injecting these capabilities makes the OS *emit* learning-mode events. The
ProcessContainer `captureDenials` config switch drives collecting those events and
surfacing the resulting denials to the caller. Its `mode` selects how each
ungranted access is handled while it is recorded:

> **Host selection.** MXC uses native capture when Windows exposes the PSEC
> lifecycle plus a compatible Learning Mode lifecycle. It prefers
> `StartLearningModeTraceWithOptions`, which requests `ACCESS | NETWORK`, only
> when `IsLearningModeTraceSourceOptionSupported(NETWORK)` returns true.
> Otherwise, including when either export is absent, MXC falls back to
> access-only `StartLearningModeTrace`. Both paths require `StopLearningModeTrace`,
> `CloseLearningModeTrace`, `CreateProcessSecurityEnvironment`,
> `QueryProcessSecurityEnvironmentSupport`, and
> `CloseProcessSecurityEnvironment`. If the selected start call fails, MXC
> reports the failure rather than retrying with different sources. When
> native capture is unavailable or cannot fully honor the requested policy,
> MXC rejects the request with `backend_unavailable` before creating a container.
> There is no fallback to AppContainer filesystem brokering, host-DACL mutation,
> or WPR capture.
>
> Internal validation found no native capture support on build `26657.1002`
> and the complete option-aware contract on build `26663.1000`. These are
> validation points, not a public Windows release-floor commitment; callers
> should rely on the runtime probe.
>
> Native PSEC capture cannot represent `processContainer.leastPrivilege`
> because the process security-environment API does not expose an LPAC token
> option. Requests with `processContainer.leastPrivilege: true` are rejected
> rather than weakening the requested policy.
>
> Native PSEC capture represents `runtimeConfig.networkProxy` with the PSEC
> proxy endpoint and either the requested proxy AppContainer peer identity or
> MXC's reserved unrestricted-loopback sentinel. Legacy `network.proxy` policies
> are rejected; use `runtimeConfig.networkProxy`.
>
> Native capture uses `filesystem.deniedPaths` only when
> `QueryProcessSecurityEnvironmentSupport` advertises `PSE_SUPPORT_FS_DENY`.
> Otherwise the request is rejected before creating a container.

- `mode: "block"` (default) maps onto `learningModeLogging`
  (deny-and-record) — the app / user-configurable flow.
- `mode: "allow"` maps onto `permissiveLearningMode` (allow-and-record)
  — the fleet-auditing flow.

### Output file the caller consumes

After the sandboxed workload exits, MXC decodes the captured denials and writes
the policy JSON deliverable a host application reads to regenerate its
sandbox policy:

```json
{
  "denials": [
    {
      "resource": "C:\\Users\\test\\secret.txt",
      "resourceType": "file",
      "accessType": "read",
      "pid": 1234,
      "filetime": "132847890123456789"
    },
    {
      "resource": "internetClient",
      "resourceType": "capability",
      "accessType": "unknown",
      "pid": 1234,
      "filetime": "132847890123512345"
    }
  ],
  "summary": {
    "exitCode": 0,
    "totalDenials": 2,
    "deniedResourcesTruncated": false
  }
}
```

- `denials` is already de-duplicated per `(resource, accessType)`, so
  `summary.totalDenials` equals `denials.length`.
- Analysis retains at most 10,000 unique denials and processes at most
  1,000,000 ETW events. Reaching the unique-denial bound stops adding policy
  entries but continues bounded diagnostic accounting; reaching either bound, or
  failing to read a non-network event's schema, sets
  `summary.deniedResourcesTruncated` to `true`.
- `resource` is the user-visible identifier for the denied resource,
  interpreted by `resourceType`: an absolute `C:\…` path for `file`, the
  AppContainer **capability name** (e.g. `internetClient`) for `capability`,
  and the raw resource identifier otherwise. Well-known capability SIDs are
  resolved to their policy name; custom (hashed) capability SIDs that can't be
  reversed fall back to the `S-1-15-3-…` SID string. Named Section,
  SymbolicLink, and Timer checks are verbose-only because the config has no
  corresponding policy grants. Event 28 is
  schema-discriminated: UI-shaped `Category`/`Detail` payloads emit `ui`
  resources instead of treating the package SID as a capability.
- `resourceType` is one of `file`, `ui`, `network`, `capability`, `other`;
  `accessType` is one of `read`, `write`, `execute`, `unknown`. Capability
  denials are recorded under `block`; current `allow` traces expose capability
  checks as empty-`ObjectType` access events that are omitted because they do
  not carry a stable capability identifier.
- `filetime` is a decimal string containing the Windows `FILETIME` value, so
  JavaScript consumers retain all 64 bits without numeric precision loss.

### Network denial sources

Feature-enabled Windows builds can add WFP decisions to the managed Learning
Mode ETL through the manifested
`Microsoft-Windows-LearningMode-NetworkDecision` provider
(`{301EC03D-2951-5EFB-6D99-59C64628BBFC}`). MXC accepts event ID `1`,
`NetworkDecisionV1`, with schema version `1`. The OS Learning Mode broker owns
the WFP subscription, runtime-filter lookup, subject scoping, event
normalization, queue draining, and ETW flush before the trace is sealed.
When option-aware native capture is selected, MXC requests both `ACCESS` and
`NETWORK` sources. A failed combined start fails the trace rather than retrying
with partial access-only collection. Legacy native capture remains access-only.
MXC does not coordinate with WFP directly.

Option-aware native PSEC capture has one capture-specific capability exception.
When the caller explicitly supplies a direct `network.egress` section and
enables `captureDenials`, MXC adds `internetClient` so the outbound attempt
reaches Tessera's WFP policy and can be recorded there. The authored egress
table still makes the allow-or-deny decision. Legacy access-only native capture
does not add the capability because it cannot collect the resulting network
decision. The exception is also not applied when `network.egress` is absent,
when the request supplies ingress only, when capture is disabled, or when proxy
mode is selected.

Tessera is an internal Windows component name used in this guide to explain
direct-network policy enforcement. The name is not exposed in public JSON:
actionable `DeniedResource` records have no `source` field, and verbose
logging uses `provider: "learningModeNetworkDecision"` and the
`networkDecisionReason` values documented below, not `source: "Tessera"`.

MXC currently recognizes two normalized source domains:

- App Isolation missing-capability decisions map capability IDs `0`, `1`, and
  `2` to `internetClient`, `internetClientServer`, and
  `privateNetworkClientServer`. These decisions remain actionable capability
  denials and carry the `addCapability` configuration recommendation in the
  version-5 verbose artifact.
- Tessera direct-network default-deny decisions map a complete remote endpoint
  to a `network` resource such as `tcp://203.0.113.10:443` or
  `udp://[2001:db8::1]:53`. These decisions remain actionable network denials.

`NetworkDecisionV1` retains its original 24-property event ID/version `1`
schema. Before interpreting Tessera reasons `100`–`103`, MXC requires
`SourceDomain: 2`, `ProviderGuid: {2F8C6D14-3B7E-4A59-9C08-1D4E7A6B2F30}`,
and `SublayerGuid: {7B1E9A2C-9D4F-4C8A-B321-5E6D2F8A1C44}` in the event
payload. These WFP identity fields are distinct from the ETW provider GUID
above; a `Reason` value alone does not establish Tessera attribution.
Once that identity is validated, the existing `Reason` field distinguishes
the policy decisions below:

| Source/reason | Version-5 `networkDecisionReason` | Meaning | Version-5 recommendation |
|---|---|---|---|
| App Isolation `1` | `appIsolationMissingCapability` | Missing capability | `addCapability`: add the exact capability named by the actionable record. |
| Tessera `100` | `directDefaultDeny` | Direct default deny | `addEgressAllow`: author an exact egress allow only when the numeric endpoint and protocol are representable. |
| Tessera `101` | `authoredExplicitDeny` | Authored explicit deny | `reviewEgressDeny`: remove or narrow the matching deny if that authored restriction is unintended. Adding an allow does not override a deny. |
| Tessera `102` | `allowExclusion` | Exclusion from an allow rule | `reviewAllowExclusion`: review or narrow the matching `to[].except` entry rather than broadening the existing allow. |
| Tessera `103` | `proxyContainment` | Proxy-containment baseline | `useConfiguredProxy`: route the workload through `runtimeConfig.networkProxy` rather than enabling direct egress. |

The internal WFP provider-data format used to produce the reason is not part of
the ETW contract. MXC does not parse provider data or require additional policy
model, rule-kind, or rule-ordinal fields.

Tessera explicit denies, allow exclusions, and proxy-containment decisions are
intentional authored policy rather than missing grants. They do not appear as
actionable `DeniedResource` grant candidates. The version-5 artifact retains
their typed decision reason and the reason-specific review or proxy guidance
shown above. It never recommends a direct allow for these decisions.
Malformed events, unknown reasons, identity mismatches, missing or invalid
remote addresses, and mismatched ICMP protocol/address families are
diagnostic-only and receive no success-shaped recommendation. A reason-`100`
event with a valid numeric remote address but an unknown protocol or a missing
or zero TCP/UDP port remains an actionable observed denial, but omits the
structured endpoint and `addEgressAllow` recommendation. Reason `65535`
remains `unknownNetworkReason`.

For reason `100`, the structured endpoint recommendation is emitted only when
MXC can preserve the observed numeric address and a supported protocol without
widening it to `any`. IPv4 addresses map to `/32`, IPv6 addresses map to
`/128`, TCP and UDP require and retain a nonzero observed port, and ICMP
normalizes to a portless rule even if the event carries an inapplicable port
value. Missing or zero TCP/UDP ports and unknown protocol encodings do not
produce `addEgressAllow`.

Actionable network records use the existing `DeniedResource` shape. The
normalized protocol, remote address, and optional remote port are encoded in
`resource`; no network-specific field is added to the public Rust type or JSON
record. The WFP event does not provide a reliable workload PID, so these
records use `pid: 0`. `filetime` is the original WFP event timestamp carried
in the normalized payload, not the later ETW emission time.

The caller-facing network record is:

```json
{
  "resource": "tcp://203.0.113.10:443",
  "resourceType": "network",
  "accessType": "unknown",
  "pid": 0,
  "filetime": "132847890123512345"
}
```

For an actionable reason-`100` record, translate the numeric endpoint without
broadening it. For example, the record above and its `addEgressAllow`
recommendation map to this direct-egress policy:

```jsonc
{
  "network": {
    "egress": {
      "default": "deny",
      "allow": [
        {
          "to": [
            { "cidr": "203.0.113.10/32" }
          ],
          "ports": [
            { "protocol": "tcp", "port": 443 }
          ]
        }
      ]
    },
    "ingress": {
      "default": "deny",
      "hostLoopback": "deny"
    }
  }
}
```

Use `/128` for an observed IPv6 address. Preserve `udp` and its observed port
the same way. ICMP resources distinguish the address families:
IPv4 uses `icmp://203.0.113.10`, while IPv6 uses
`icmpv6://[2001:db8::1]`. Neither resource includes a port.
For both families, version-5 `networkEndpoint.protocol` and the authored
policy protocol are `"icmp"`; the policy uses `{ "protocol": "icmp" }`
without a `port` field. Do not copy the IPv6 resource scheme `icmpv6` into
the policy protocol. Apply this transformation only when
`configurationRecommendation` is `addEgressAllow`;
`reviewEgressDeny`, `reviewAllowExclusion`, and `useConfiguredProxy` require
the reason-specific policy changes in the table above, not an additional allow
rule.

The existing `(resource, accessType)` deduplication contract still applies.
When repeated events describe the same endpoint, the actionable record retains
the first observation's `pid` and `filetime`. Per-event source properties such
as the `Direction` and `FilterId` fields, local endpoint, package identity, and
application ID remain available only in the bounded verbose logging signature.
`Direction` and `FilterId` are preserved as sanitized numeric strings;
`Direction` has no public enum or caller-facing semantic mapping, and
`FilterId` is diagnostic correlation only, never a policy selector. Complete
application paths are redacted there as `<REDACTED>`; timestamps are omitted
from the signature so repeated observations can aggregate.

This source is available only through option-aware native managed broker
capture. Access-only `StartLearningModeTrace` capture does not collect
NetworkDecision events.

The public Rust `DenialAnalyzer` contract remains source-compatible with MXC
1.x. It returns actionable WFP capability and reason-`100` network records
through the existing `DeniedResource` fields, but its existing exhaustive
provider and reason enums cannot truthfully represent the new WFP diagnostic
groups. The compatibility projection therefore does not fabricate a legacy
provider or reason: it omits those groups from the public verbose signature
array and includes their occurrence counts in the existing overflow counters.
MXC's native product capture path retains the complete groups in version 6.

### Verbose logging event signatures

Every successful decode also writes a deterministic sibling file:
`denials.<run-id>.json` produces `denials.<run-id>.verbose.json`. This verbose
logging artifact is a bounded, sensitive-value-redacted superset containing
policy denial occurrences plus diagnostic outcomes omitted from the policy file.

The following is an **abridged, non-literal example**, not a complete producer
output or an expected-output fixture. Only two `properties` entries are shown
for readability. Accepted `NetworkDecisionV1` events contain all 24 schema
properties; the emitted signature retains their sanitized properties subject
to the redaction, timestamp omission, and bounds described below.

```json
{
  "version": 6,
  "signatures": [
    {
      "signature": {
        "provider": "learningModeNetworkDecision",
        "providerGuid": "{301EC03D-2951-5EFB-6D99-59C64628BBFC}",
        "eventId": 1,
        "eventName": "NetworkDecisionV1",
        "reason": "actionable",
        "pid": 0,
        "accessType": "unknown",
        "resourceType": "network",
        "networkDecisionReason": "directDefaultDeny",
        "configurationRecommendation": "addEgressAllow",
        "networkEndpoint": {
          "protocol": "tcp",
          "remoteAddress": "203.0.113.10",
          "remotePort": 443
        },
        "properties": [
          ["ApplicationId", "<REDACTED>"],
          ["FilterId", "12345"]
        ]
      },
      "count": 3
    }
  ],
  "summary": {
    "totalOccurrences": 3,
    "overflowOccurrences": 0,
    "actionableOverflowOccurrences": 0,
    "aggregateGroupsTruncated": false,
    "processedEventsTruncated": false,
    "actionableLimitReached": false
  }
}
```

Version `3` is the legacy contract preceding scoped verbose diagnostics.
Version `4` adds the schema `eventName` field, the network-decision provider,
and `schemaUnavailable` outcome used by scoped verbose diagnostics. Version
`5` adds MXC's internal WFP-specific outcome reasons, typed network decision
reason, reason-specific configuration recommendation, and exact endpoint
components. Version `6` adds a provider that Windows doesn't emit. All
Windows `captureDenials` results write version 6, including native PSEC
access-only `StartLearningModeTrace` capture and traces with no WFP
occurrences. MXC readers that consume captured artifacts dispatch versions 3,
4, 5, and 6 to separate closed contracts. They
reject unknown fields, newer providers/reasons under an older version label,
and every unsupported version rather than interpreting newer vocabulary with
an older schema.

Signatures are keyed by symbolic provider category, provider GUID,
provider-scoped event ID, schema name, outcome reason from a fixed list, PID, and
sorted sanitized properties. SIDs, capability names, GUIDs, PIDs/process identifiers, and
non-file resource values are retained. Complete file paths are replaced with
`<REDACTED>`; standalone user/account names remain replaced with
`<redacted-user>`.
Exact header timestamps and timestamp-like properties are omitted so otherwise
identical events deduplicate, and free-form decoder errors are never serialized.

Every valid actionable denial is classified as `actionable` in the verbose
file, including its first occurrence, later duplicates, and candidates observed
after the actionable file's unique-denial bound. Those occurrences deduplicate
under the same signature and increment its count. `accessType` and
`resourceType` are included when denial extraction determined them; diagnostic
outcomes without those classifications omit the fields.

Version-5 WFP signatures may also include `networkDecisionReason`,
`configurationRecommendation`, and `networkEndpoint`. The decision reason can
remain present when endpoint decoding is incomplete, but an exact endpoint and
automatic allow recommendation are omitted when the decoder cannot represent
the policy change without broadening it. `FilterId` is diagnostic correlation
only and is never presented as a policy selector.

Candidates excluded from the actionable output retain a diagnostic reason
from a fixed list and their sanitized event properties:

- `notActionable` includes registry writes, registry checks whose access mask
  cannot be classified as a read, and recognized Section, SymbolicLink, and
  Timer checks. MXC has no corresponding policy grants, so reporting them in
  the actionable `captureDenials` file would not give the caller an action it
  could take. They remain available in verbose logging with their classified
  access type and sanitized resource.
- `unusableResourcePath` means a File access-check resource could not be
  converted to a safe absolute DOS or UNC path. For example,
  `\Device\MountPointManager` is useful Devices-namespace evidence, but it is
  not a directly authorable filesystem grant.
- `comActivation` and `comInterfaceCall` mark observed classic COM class
  activation and interface-call access checks: denied under `block`, recorded
  and allowed under `allow`. The CLSID or IID is retained. A missing identifier
  is `missingObjectName`; an invalid one is `eventPayloadMalformed`.
- `unsupportedObjectType` means the event names a resource outside the
  supported diagnostic model. Examples include `\BaseNamedObjects` as a
  Directory, ALPC Ports such as
  `ubpmtaskhostchannel`, and RPC Interface GUIDs.

Property values longer than 256 characters retain bounded prefix and suffix
context plus a SHA-256 digest of the complete sanitized value. This keeps long
named-object resources individually identifiable when they share a prefix
without exceeding the per-property bound. Redaction occurs before the digest is computed, so neither retained context nor
a digest is derived from a sensitive value.

Only Learning Mode events are decoded: Kernel-General events 14, 27, and 28,
PermissiveLearningMode events 14, 27, and 4907, and NetworkDecision event 1.
Other provider and event ID pairs are ignored. `unsupportedEventSchema` means
the event has no supported actionable extractor. Native NetworkDecision analysis
emits actionable denials or diagnostic outcomes according to the
[network denial contract](#network-denial-sources) above, with PID 0. Local
verbose logging retains sanitized network properties, including remote
endpoints, while telemetry drops those properties.

Per-event TDH failures use these predefined diagnostic reasons:
`eventPayloadMalformed` means the payload is malformed or conflicts with its declared schema,
`decoderLimitReached` means a nesting/element/work safety bound stopped
decoding, and `unsupportedPropertyEncoding` means the decoder cannot consume
that property shape. When TDH exposes it, the schema-declared name is retained
as the bounded `eventName` signature field. Free-form decoder errors are
never serialized. `schemaUnavailable` means the event schema could not be
obtained. For non-network Learning Mode events, analysis continues but sets
`deniedResourcesTruncated` because the unreadable event may have been a denial.
NetworkDecision provider schema failures are recorded diagnostically without
setting that flag or producing an actionable record; successfully decoded
network events can still produce the actionable denials described above.
Schema failures remain fatal for raw event decoding.

To keep diagnostics bounded, verbose logging retains at most 4,096 distinct
signatures, 24 sorted properties per signature, and 256 characters per property
value. `overflowOccurrences` and `aggregateGroupsTruncated` indicate that
additional diagnostic groups were omitted. `actionableOverflowOccurrences`
counts omitted actionable-denial occurrences, while `processedEventsTruncated`
indicates that the 1,000,000-event limit prevented complete accounting. The
actionable file itself is never reduced to make room for verbose logging.

The actionable and verbose logging files fail together: MXC stages both and reports
capture failure unless both final artifacts are committed. The verbose logging path
is intentionally absent from stderr pointers and Rust, Node, C#, and FFI output
metadata; callers derive it from the actionable output path using the naming rule
above.

When stable telemetry is enabled and authorized, MXC may validate, compact, and
send this redacted verbose document through `Microsoft.MXC/MXC.VerboseDenials`. Each
event contains a valid JSON array of complete signatures and document
reconstruction metadata. Before emission, MXC derives provider GUIDs from the
fixed provider enum; removes schema `eventName`, every verbose property name
and value, and structured network endpoints; then regroups signatures that
become identical. MXC does not send the actionable denials file,
workload-derived properties, or raw ETL through telemetry. See
[MXC telemetry](development/architecture/telemetry.md).

**Locating the file.** Set `captureDenials.outputPath` to name the file
explicitly (its parent directory must already exist). MXC inserts a unique
per-run identifier (process id plus random suffix) into the file stem
(`denials.json` → `denials.<run-id>.json`) so concurrent and sequential
captures using the same configured path do not collide. If `outputPath` is
omitted, MXC writes a managed per-run temp file. `wxc-exec` prints **one
structured pointer line** to its own **stderr** — carrying the *actual* path —
so CLI callers can locate the deliverable without scanning the filesystem:

```json
{"type":"captureDenials","outputPath":"C:\\logs\\denials.4321_0123456789abcdef0123456789abcdef.json","exitCode":0,"totalDenials":2,"deniedResourcesTruncated":false}
```

The pointer echoes the policy file's `summary`; that file is the authoritative
record of denials. In-process Rust callers receive the same summary information
through `Output::output_metadata` or `Sandbox::output_metadata()` after
waiting. The C# SDK exposes it through `ExecutionResult.OutputMetadata` and
`MxcProcess.OutputMetadata`.

By default, the intermediate ETW `.etl` trace is an internal, runner-managed
file in a protected per-run temporary directory that MXC deletes after
analysis. Set `captureDenials.retainEtl` to `true` to preserve the sealed trace
for diagnostics after a terminal wait. Native retention begins under
`%LOCALAPPDATA%\Microsoft\MXC\capture-denials\working` and moves to a protected
per-run directory under `capture-denials\retained` only after sealing
succeeds.

Abandoning or disposing a process without a terminal wait deletes or discards
the internal trace because no caller can observe its structured path. When
retention succeeds, the structured pointer and in-process metadata include its
absolute `etlPath`:

```json
{"type":"captureDenials","outputPath":"C:\\logs\\denials.4321_0123456789abcdef0123456789abcdef.json","exitCode":0,"totalDenials":2,"deniedResourcesTruncated":false,"etlPath":"C:\\Users\\runneradmin\\AppData\\Local\\Microsoft\\MXC\\capture-denials\\retained\\4321_0123456789abcdef0123456789abcdef\\capture.etl"}
```

If native post-seal analysis fails while retention is enabled, MXC preserves
the ETL and exposes its path through `captureDenialsError`.
ETL traces can contain sensitive resource paths and identifiers, and they use
disk space. When any ProcessContainer capture starts, including one without
`retainEtl`, MXC tries to delete each `capture.etl` that is 7 or more days old
from the run folders it created for the current user under
`capture-denials\retained`. Run folders and any other
files in them are left in place. To keep a trace longer, move it to a
different location. Cleanup is best effort: if MXC can't delete a trace, it
prints a warning and the capture continues. A trace reported through
`captureDenialsError` that wasn't moved into `retained` isn't deleted
automatically. You can also delete a trace and its per-run directory sooner when
you no longer need it.
