# API proposal: optional W365 pool selection

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1821](https://github.com/microsoft/mxc/issues/1821)
- **Feature design spec:** [W365 pool discovery and saved routing](README.md).

This proposes a development request-contract change, not new SDK methods or
typed W365 authoring types. Unchanged declarations, examples and errors remain
in the [#1615 API proposal](../1615-w365a-backend/api.md).

## Caller scenario

Use the [discovery and fresh-process scenarios](README.md#problem-and-scope).
For the existing Rust, .NET and Node examples, supply the caller-owned Graph token
and environment selection described in [provision configuration](README.md#proposed-behavior),
then use this provision JSON with `poolId` omitted for discovery.
Retain their result handling and explicit cleanup:

```json
{
  "version": "1.1.0-alpha",
  "phase": "provision",
  "containment": "w365_agents",
  "w365Agents": {
    "provision": {
      "userType": "HumanUser",
      "userObjectId": "22222222-2222-2222-2222-222222222222"
    }
  }
}
```

For explicit selection, add `"poolId": "11111111-1111-1111-1111-111111111111"`.
This targets only that pool, without switching. Both forms return the existing
opaque ID; retain it for start/exec and explicit deprovision with current credentials.
See the existing [Rust](../1615-w365a-backend/api.md#rust),
[.NET](../1615-w365a-backend/api.md#net) and [Node](../1615-w365a-backend/api.md#node)
examples for calls, results and cleanup. No additional call-order diagram is needed.

## Proposed signatures and types

### Design guidance

Not applicable: no SDK declaration or authoring-type changes; existing Dev JSON APIs carry the request.

### Declarations to include

Not applicable: no new or changed declarations or API version.
Existing entry points remain `mxc_sdk::v1::dev`,
`Microsoft.Mxc.Sdk.V1.Dev` and `@microsoft/mxc-sdk/v1/dev`;
see the [original declarations](../1615-w365a-backend/api.md#proposed-signatures-and-types).

## Inputs, results, and SDK differences

| Development request input | Behavior |
| --- | --- |
| `w365Agents.provision.poolId` omitted | Discover assigned pools in service order under the feature design's selection rules. |
| Valid explicit non-nil pool GUID | Fetch and target that pool only; never switch to another. |
| Explicit null, empty or malformed pool GUID | Reject during contract parsing; null is not omission. |
| Explicit nil pool GUID | Newly rejected during backend validation, before discovery or checkout. |
| `userObjectId` | Newly required, including for `Local` sessions; must be valid and non-nil. Missing/nil values fail backend validation before discovery or checkout. |

No new results, SDK-specific behavior, discovery API or cancellation semantics.
Existing errors remain Rust `Error`, .NET `MxcException` and Node `MxcError`.
See [ownership and recovery](README.md#resource-ownership-and-failure-recovery)
for allocated IDs, persistence errors and release responsibility.

## Compatibility and request mapping

SDK callers still compile; source/binary signatures and public types are unchanged.
The JSON input maps directly to `w365Agents.provision.poolId` in the mutable
`1.1.0-alpha` development contract. Omit the property for discovery; passing JSON
null is an explicit invalid value in every SDK. No typed SDK default is added.
Published contracts, opaque IDs and unrelated behavior remain unchanged.

**Breaking development behavior:** existing Dev JSON calls with an explicit pool
and no `userObjectId` previously succeeded, including `Local` sessions; they will
now fail. Nil pool/user GUID rejection is also new. Callers must add a valid non-nil
`userObjectId` and replace a nil explicit pool GUID with a valid non-nil pool GUID
or omit `poolId` for discovery. These intentional restrictions require explicit
maintainer approval for the experimental `1.1.0-alpha` flow; unchanged SDK signatures
do not imply unchanged request behavior.

For runtime differences, see [saved-routing compatibility](README.md#contracts-apis-and-compatibility).
Backend support and execution modes remain [as specified](README.md#execution-and-container-lifecycle-support).
No authentication fallback/provider changes or endpoint overrides are proposed.

## Validation and documentation

Extend the [existing native/Node/.NET fixture plan](README.md#acceptance-criteria-and-validation-plan)
to assert omitted-pool discovery, explicit-pool targeting and null/empty/malformed/nil
rejection through Dev JSON APIs. Update existing omitted-`userObjectId` success cases,
including `Local`, to assert the newly required failure before Graph/checkout.
Verify that adding a valid non-nil user identity allows both explicit-pool and discovery flows.
Reuse existing error conversion and disposal coverage; no new declaration tests are needed.
Update provision JSON in affected SDK examples and the canonical W365 guide.
No versioned SDK signature/type reference changes are needed. Runtime validation is deferred to implementation.

## Review checklist

- [x] Examples demonstrate a useful caller task and correct ownership.
- [x] Concrete versioned entry points are named; any new API version is justified.
- [x] Defaults, optional values, errors, and cancellation are explicit.
- [x] Rust, .NET, and Node offer equivalent feature support through idiomatic APIs.
- [x] SDK behavior differences are intentional and documented; naming and syntax follow each language's conventions.
- [x] Backend and execution-mode support decisions are linked; SDK discovery results and errors reflect them.
- [x] Compatibility and request mapping are addressed; breaking changes are prominent.
- [x] Public API validation and consumer documentation updates are planned.
- [x] Answers and examples are concise; shared design details are linked, not repeated.
