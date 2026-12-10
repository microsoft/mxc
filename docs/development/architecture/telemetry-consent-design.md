# Telemetry consent design

> **Audience:** MXC developers

This document defines the retained Windows telemetry-consent management APIs
and the optional collection path for internal requests without source-contract
attribution. MXC ships the
canonical consent resource, persistent consent storage, and consent-management
APIs described below. For unattributed requests, telemetry remains off by default and
is enabled only when every gate in this contract permits collection.

The `0.9.0-alpha`, `1.0.0`, and `1.1.0-alpha` contracts use Required telemetry to keep MXC
secure, reliable, and up to date. They emit four Required events and are not
governed by this consent model or administrative policy. See
[Telemetry](../../telemetry.md) for that behavior.

The purpose of the MXC Learning Mode Data Loop is to analyze collected data to
identify usage patterns, improve Windows security, and inform MXC about
application compatibility in containers with minimal capabilities.

MXC telemetry is Windows-only and fails closed. For unattributed optional requests,
collection requires all four conditions at the time each event is written:

```text
per-run telemetry requested
&& current-version user consent is Granted
&& administrative policy does not block
&& the platform/provider is available
```

No prompt, no response, the literal string "No", dismissal, withdrawal,
malformed state, an unknown prompt version, or any read/write failure means no
optional telemetry. Administrative policy is a deny-only ceiling: it may block
collection but can never opt a user in.

## Canonical consent resource

The immutable, versioned authoring resource is
`src/mxc-sdk/resources/telemetry/consent/en-US.json`. The build embeds
it in `mxc_common::telemetry::consent_prompt`. Every EXE and SDK presenter must
show every supplied field verbatim. Hosts control layout, accessibility, and
native UI, but may not substitute wording.

Current resource:

- Resource version: `4`
- Locale: `en-US`
- Mandatory fallback: `en-US`
- Privacy link: <https://go.microsoft.com/fwlink/?linkid=521839>

### Title

```text
Help improve Microsoft Products
```

### Body

```text
Help improve MXC and other Microsoft product including Windows by sharing optional diagnostic data with Microsoft.

If enabled, MXC sends diagnostic information about product usage, performance, and reliability, including a random session ID that links events from the same container lifecycle. MXC does not send your commands, full file paths, credentials, or other customer content.
```

### Actions

- Affirmative: **Yes**
- Negative: **No**
- Learn more: **Privacy Statement**

Each field has a stable message ID. Locale lookup normalizes BCP 47 tags and
falls back to `en-US`; complete messages are translated as units rather than
assembled from fragments. Adding a translation does not change the public API.
A material wording or data-inventory change requires a new resource version and
explicit re-consent.

Unreleased version `4` adds random lifecycle correlation disclosure for
`mxc.session_id`. This inventory
and wording require privacy/release-owner review before shipping. Grants
for version `3` or earlier do not authorize this inventory: their effective
state becomes `undetermined` until the user explicitly accepts the new notice.
No existing record is automatically upgraded or rewritten.

## SDK presenter requirements

An SDK host owns the native presentation experience, while MXC owns the
resource, decision validation, and persistence. Implementers must follow this
contract:

1. Route consent through the MXC-owned request flow. Do not write the consent
   store directly or create a separate grant path.
2. Render every supplied field verbatim: title, body, affirmative label,
   negative label, learn-more label, and learn-more URL. Hosts may control
   layout, accessibility, and platform-native styling, but must not hardcode,
   shorten, reorder within a message, or replace the supplied wording.
3. Map the affirmative control to `Yes` and the negative control to `No`.
4. Map window close, cancel, timeout, or no response to `Dismissed`. If the UI
   cannot be presented or otherwise fails, return a presenter error instead.
   Never infer `Yes` from a default button, policy, prior application
   preference, or absence of a response.
5. Make the learn-more control open the supplied URL, normally in the user's
   default browser. Do not substitute a different privacy destination.
6. Return only the typed decision to MXC. MXC persists the decision together
   with the resource version and locale that were actually presented.
7. Use the typed status API to explain the current stored/effective state and
   administrative ceiling. Provide an explicit withdrawal control in the
   host's settings or other appropriate telemetry-controls surface.

MXC does not invoke the presenter when the result is already determined:

- `AlreadyGranted`: the current resource version is already granted.
- `PolicyBlocked`: administrative policy prevents collection.
- `NotApplicable`: telemetry is unavailable on this platform.

If the host never calls the request API, telemetry remains off. A presenter
failure must be surfaced as an error to the host and must not create or alter a
grant.

## State and persistence

MXC stores consent per user at:

```text
%LOCALAPPDATA%\mxc\telemetry-consent.json
```

The directory is resolved with the Windows known-folder API and the process
token, not the environment variable. The lookup initializes COM on its calling
thread and preserves any existing apartment.

The persisted consent record is a versioned JSON document. The current schema
version is 2 and records:

- `consent`: `granted` or `denied`
- `promptResourceVersion`
- `promptLocale`
- MXC version, source, and update timestamp for local audit/support provenance

Stored and effective state are reported separately. A grant without the
current prompt version and canonical prompt locale remains visible as
`storedState: "granted"` but is `effectiveState: "undetermined"` with reason
`prompt-version-missing` or `prompt-version-unsupported`. It never authorizes
collection. Legacy denial remains denied.

Only two operations mutate the store:

1. A presenter invoked by MXC returns an explicit `yes` or `no` for the prompt
   supplied in that same invocation.
2. The explicit withdrawal operation persists `denied`.

Dismissal, EOF, presenter failure, localization fallback failure, or never
requesting consent does not fabricate or rewrite a decision.

### Atomicity, locking, and recovery

Every consent-store mutation must be atomic across processes. Synchronization
must use a separate primitive keyed by the consent-store path, such as a named
mutex or a sibling lock file. It must never keep the live JSON file open
because that can prevent atomic replacement on Windows.

1. Acquire the cross-process writer lock before reading, validating, or
   replacing the file.
2. Write the full replacement document to a sibling temporary file in the same
   directory.
3. Flush the temporary file, then replace the live file with a single
   same-volume atomic rename/replace operation.
4. Release the lock only after the replacement is durable.

Readers must coordinate through the same separate primitive or use an
equivalent close-and-retry strategy; they must not hold the live JSON handle
while a writer replaces it. They must never observe or accept a
partially-written document. Any malformed file, missing required field,
version mismatch, unreadable path, or lock/replace failure is treated as
`undetermined`/`denied` as appropriate and must not authorize collection.
Recovery is fail-closed: MXC may surface a typed error or status reason to the
host, but it must not silently recreate a grant from a corrupted file.

## Administrative ceiling

Policy is read from:

```text
HKLM\SOFTWARE\Policies\Mxc\AllowTelemetry (REG_DWORD)
```

Only value `3` permits MXC optional diagnostic data. Other values, wrong value
types, unreadable state, and ambiguity fail closed to `blocked`. An absent key
is `unrestricted`. `allowed` and `unrestricted` merely leave the user's choice
in control; neither creates consent.

A consent request made while policy is blocked does not invoke the presenter or
persist dormant consent. Withdrawal remains available while blocked.

## Per-run enablement and integration boundary

Consent is not an execution switch. Unattributed optional runs must request telemetry with
the stable top-level `telemetry.enabled: true` setting. The switch never
prompts, never persists consent, and never bypasses consent or administrative
policy.

For SDK container creation, opt-in is an invocation option on `RunOptions`,
`SpawnOptions`, `SpawnWithPtyOptions`, or `SpawnExtendedOptions`,
including the asynchronous variants that share those options.
`ContainerRequest` has no telemetry field.

| SDK | Creation option |
| --- | --- |
| Rust | `telemetry: Some(TelemetryConfig { enabled: Some(true) })` |
| .NET | `Telemetry = new TelemetryConfig { Enabled = true }` |
| Node | `telemetry: { enabled: true }` |

SDK adapters preserve this setting in the native top-level `telemetry.enabled`
field without changing the request. For supported contracts, omission or
explicit `false` does not disable Required collection, including V1 SDK creation,
existing-container execution, and container lifecycle operations. For internal
unattributed requests, omission or explicit `false` still disables collection.

Consent-management surfaces should still support the three behavior classes
defined here:

- request consent through a presenter when a decision is needed
- withdraw consent by persisting `denied`
- report stored consent, effective consent, blocking policy, and whether a
  prompt is still required

## Live enforcement and event compatibility

For unattributed optional requests, consent and policy are checked immediately before each logical telemetry
emission. A terminal failure may emit paired `MXC.Error` and `MXC.ExecutionEnd`
events under the same authorization decision, without a consent-state reread
between those writes. This does not guarantee collection or delivery of both
events. A withdrawal or newly blocking policy stops the next logical
emission from an already-running process even if the provider was registered
earlier.

The execution event identities are now:

- `MXC.ExecutionStart`
- `MXC.ExecutionEnd`
- `MXC.Error`
- `MXC.VerboseDenials`

`MXC.ExecutionEnd` replaces `MXC.Execution`; collectors must update filters
and queries. Start has the same payload schema, using `started`, zero duration
and exit-code placeholders, and an empty failure reason before dispatch.
Start and End reauthorize independently; withdrawing consent between them
suppresses End only for unattributed optional requests. Both execution events additionally report a bounded
`mxc.capture_denials` enum for the selected access-check configuration; they
never emit arbitrary capability names or policy contents. These payload changes
are included in the unreleased version `4` inventory and require
privacy/release-owner review. The provider and privacy classifications are unchanged.

## Validation and release gate

Implementations must include deterministic coverage for policy evaluation,
prompt gating, withdrawal, corruption recovery, and concurrent consent-store
mutation. The checked-in ETW smoke test only validates event emission; it is
not a substitute for consent-flow coverage.

Release requires Microsoft privacy/legal approval of the versioned wording and
data/control inventory.
