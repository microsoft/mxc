# ProcessContainer filesystem access

> **Audience:** MXC consumers and developers

Windows ProcessContainer uses BaseContainer and can receive filesystem access
from both explicit MXC policy and Windows access control list (ACL) entries.
This guide describes the directory-access baseline supplied by
`ALL_APPLICATION_PACKAGES`: one source of access, not the complete policy
enforced for a process.

For request fields, host requirements, overlapping explicit policies, volume
roots, and upward traversal, see the
[filesystem policy reference](../../schema.md#filesystem-policy).

## Implicit group grants and explicit policy

Applicable Windows ACL entries for `ALL_APPLICATION_PACKAGES` can supply access
independently of explicit `readonlyPaths` or `readwritePaths` entries. Each
directory's own applicable entries matter; a readable parent does not establish
that every descendant supplies the same access.

An applicable explicit MXC `deniedPaths` rule takes precedence over access
supplied by the group. Conversely, the absence of a group grant is not an
explicit denial and does not by itself cancel access supplied by explicit
policy. Overlapping explicit grants and denies follow
[BaseContainer's documented precedence](../../schema.md#overlapping-paths-for-windows-basecontainer);
do not treat all denials as unconditional subtraction from every grant.

**Baseline exceptions are not explicit MXC policy denials.** Explicit policy may
independently grant access to an exception, or deny access normally supplied by
the group. Do not merge baseline exceptions into an actual request's
`deniedPaths` as though they were authored denials.

## Drive mapping queries

The development contract (`"version": "1.1.0-alpha"`) accepts:

```json
{
  "version": "1.1.0-alpha",
  "containment": "processcontainer",
  "process": { "commandLine": "cmd.exe /d /c echo hello" },
  "processContainer": {
    "driveMappings": { "allowQuery": true }
  }
}
```

`allowQuery` requests permission to query where existing drive letters point,
including fixed drives, network drives, and `subst` drives. Omission, an empty
`driveMappings` object, or `allowQuery: false` adds no capability. This is not a
denial of access already supplied by Windows or an explicitly requested
capability.

MXC adds `driveMappingsQuery` to the capabilities in the PSEC specification.
The host must separately grant that capability query access to its per-logon
DOS device directory and drive symbolic links. The current PSEC API does not
advertise those ACL grants, so accepting the capability is not proof that
`QueryDosDeviceW` will succeed: Windows still checks access for each query.
MXC does not edit host ACLs, broker the query, or retry outside the sandbox.

This permission does not grant access to drive contents, permission to create,
change, or delete mappings, or enumeration of all DOS device names. It does
not grant `WNetGetConnectionW` access. Mapped-drive targets may reveal server
and share names. Filesystem access remains governed by the normal policy.

Published `0.9.0-alpha` and `1.0.0` requests reject `driveMappings`; published
typed SDK APIs are unchanged. Development JSON entry points use the same
parser and PSEC handoff as the executor.

## Common baseline

The checked-in
[common filesystem baseline](common-filesystem-baseline.json)
contains entries shared by several sampled Windows C-drive exports. The comparison
was made on **2026-10-27**, using `ALL_APPLICATION_PACKAGES`.

This is an observed sample, not a Windows default-policy guarantee.

