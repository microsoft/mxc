# Toolchain and Intent Requirements (0.5.0-alpha)

> **Audience:** MXC consumers and developers

The [development JSON Schema](../schemas/dev/tool-requirements.schema.0.5.0-alpha.json)
describes what developer tools need from a process container. Toolchain
Requirements describe normal operation; explicitly selected Intent Requirements
add what an operation needs. They are functional guidance, not IT policy,
a security guarantee, or a guarantee a tool will run. Managed, user, and session
restrictions always win.

This is a proposed authoring format, not a new MXC execution API. MXC does not
load these documents or resolve their references. A consuming client must
implement selection, resolution, composition, and validation before submitting
an [MXC request](schema.md). No catalog loader or enforcement changes are
included here.

## Document

One JSON file describes a toolchain. The [fictional sample](../schemas/examples/tool-requirements/sample.json)
shows two tools sharing settings and a fetch intent adding network and sign-in
requirements. It is not a validated catalog of real tools.

The following YAML outlines describe JSON fields. Only fields marked
`required` are required. Unknown properties are rejected.

```yaml
$schema: schema-location
schemaVersion: 0                     # required; schema major, not MXC version
mxcSchemaVersion: "1.0.0"             # required; policy fragment contract
toolchain: identifier                # required; matches <toolchain>.json
displayName: text                    # required
description: text
parameters: { name: Parameter }
requirements: [ Requirement ]        # required; local definitions with unique ids
requirementSets:
  set-name:
    description: text
    requirements: [ requirement-id ] # required; nonempty, unique local ids only
tools: [ ToolPolicy ]                # required; nonempty
intents: [ IntentPolicy ]
```

Identifiers are lowercase kebab-case. Parameter names are lowerCamelCase.
Requirement IDs and set names share one local namespace and must not collide.

## Selecting requirements

Tools and intents each have one `requirements` list:

```json
{
  "requirements": ["sample-cache", "settings", "other-toolchain:shared-settings"]
}
```

Each unqualified name resolves to either a requirement ID or a set name in the
current document. `toolchain:set-name` selects a set in another toolchain;
its members resolve against that other document's requirements and parameters.
Resolve every reference, reject missing or ambiguous names, then deduplicate
requirements by defining toolchain and requirement ID. Order does not change
the result. Sets contain only local requirement IDs, not other sets, so set
expansion cannot recurse. Every definition and set must be reachable from at
least one tool or intent in the catalog.

Version 0.5.0-alpha replaces 0.4.0-alpha's separate `uses` list. Move its set
references into `requirements`, alongside any direct requirement IDs. `uses`
is rejected, not ignored. Rename any set that collides with a requirement ID
and update its references. The root `requirements` still defines objects;
a set's `requirements` still lists local requirement IDs.

```yaml
# ToolPolicy
id: toolchain.tool                   # required
tool: identifier                     # required
executables: [ name ]                # required; nonempty, unique
version: semver                      # required; bump when effective requirements change
toolVersions: npm-semver-range       # absent: all versions
description: text
projectMarkers: [ filename-pattern ]
requirements: [ requirement-id | set-name | "toolchain:set-name" ]

# IntentPolicy
id: toolchain.tool.intent            # required; or toolchain.intent
intent: identifier                   # required
tool: identifier                     # absent: every tool in the toolchain
version: semver                      # required
description: text
requirements: [ requirement-id | set-name | "toolchain:set-name" ]
```

Executable names are lowercase, path-stripped, and without `.exe`, `.cmd`,
`.bat`, or `.ps1`. Aliases for the same tool share one policy. Policies for the
same tool must not have overlapping version ranges.

Project markers indicate tool use, not permission to select requirements.
Match names at the working-directory root, case-insensitively: `*` matches
zero or more characters, `?` matches one, and a leading wildcard does not match
a name starting with `.`. Paths and recursive matching are not supported.
Intents are selected explicitly and only add requirements; command parsing
does not infer an intent.

## Requirements and parameters

```yaml
# Requirement
id: identifier                      # required
description: text                   # required for credentials or hint
rationale: text
kind: credentials | hint            # absent: permission requirement
platforms: [ windows | linux | macos ] # absent: all three
onlyWhen: network-denied
policy:                             # required without kind
  filesystem:
    readonlyPaths: [ path-expression ]
    readwritePaths: [ path-expression ]
  process:
    env: [ "NAME=value" ]
  network: MXC-1.0.0-network-policy
file: true
replaces: requirement-id
unlessSet: [ parameter-name | "${VARIABLE}" ]

# Parameter
type: path | pathList                # required
description: text                   # required
defaults:
  windows: builtin-path
  linux: builtin-path
  macos: builtin-path
redirectedBy:
  env: [ VARIABLE ]
  config:
    - configFile: builtin-path       # required
      format: colon | equals | go-env | nuget-add | xml-text # required
      key: text                     # required
      platforms: [ windows | linux | macos ]
```

Permission fragments use a subset of [MXC 1.0.0 policy](containment-policy/1.0.0/policy.md):
`filesystem.readonlyPaths`, `filesystem.readwritePaths`, `process.env`, and
`network`. The client supplies `process.commandLine` and the rest of the
request. Credentials and hints require a nonempty description and cannot
carry `policy`, `file`, `replaces`, or `unlessSet`; they grant nothing.

Path expressions start with `${name}` and optionally append `/path`, using
`/` on every platform and no `..` segments. Paths are prefixes, not globs.
Clients resolve these built-ins, which must not be declared as parameters:
`${HOME}` (the profile folder, not the environment variable), `${DESKTOP}`,
`${DOCUMENTS}`, `${DOWNLOADS}`, `${LOCALAPPDATA}`, `${APPDATA}`, and
`${HOST_CACHE}` (a private per-user host cache). The two app-data tokens are
Windows-only. Hosts without a private cache skip requirements using
`${HOST_CACHE}`.

At command start, every nonempty environment source and every present config
key contributes a location. Use the platform default only when no source is
set; without a source or default, paths using that parameter grant nothing.
Resolve relative config values against the config file's directory. A
`pathList` uses `;` on Windows and `:` elsewhere. Match environment names
case-insensitively on Windows. Reject nonabsolute results, filesystem roots,
and the profile folder itself rather than granting them. Reject undeclared
parameters and unused parameter definitions.

Config formats identify the value syntax: `colon` is `key: value`, `equals`
is `key=value`, `go-env` is Go's environment file, `nuget-add` reads an
`<add key="..." value="...">` entry, and `xml-text` reads `<key>value</key>`.
A missing config file or key is not a chosen location.

Missing readonly paths are skipped. Before granting a missing writable path,
the client creates a directory, or an empty file and its parents with
`file: true`. `file` requires filesystem policy. Redirects require process
policy and never overwrite a variable already set in the launch environment.
`replaces` names a local filesystem requirement whose writable cache paths
become readonly while the redirect applies. `unlessSet` skips the whole redirect
if a listed variable is set or a listed parameter has a chosen redirect
source; a default is not a choice. These fields do not reference sets.
Apply redirects after ordinary filesystem requirements. A readonly replacement
must not narrow another selected writable grant.

## Composition and validation

JSON Schema checks document shape, allowed fields, and reference syntax. It
does **not** validate version ranges or project matching, resolve paths, or
prove that combined policy is usable.

`node scripts/versioning/check-tool-requirements.js <file.json> ...` checks a
set of documents together, both against the schema and for the rules JSON
Schema cannot express. Each file must be named `<toolchain>.json`, after its
`toolchain` value. Requirement IDs must be unique, and no set may share
a requirement's name. Every `requirements` entry must resolve to exactly one
local requirement or set. A `toolchain:set-name` entry must name a set in
another document in that set. Run it on the complete catalog; it does not
check reachability or parameter use.

Before executing, a client must:

1. Select the tool and applicable explicit intents, validate identity and
   version selection, and resolve all referenced requirements and sets.
2. Resolve platform conditions and parameters, apply redirects, and combine
   fragments with its baseline. Reject conflicting environment values or
   network defaults; explicit denies and baseline restrictions cannot be
   widened by a requirement.
3. Determine whether `network-denied` applies from the composed network
   policy. Reject indeterminate overlapping selectors rather than guessing
   whether to apply an offline requirement.
4. Validate the complete request against the declared MXC schema and let the
   selected backend enforce policy or reject unsupported settings.

Check-in validation for a real catalog should exercise each tool and applicable
tool-plus-intent on every platform with representative resolved values.
The tests here validate this schema and its fictional example, not a client
implementation or real tool behavior.

## Versioning and maintenance

This hand-authored schema continues the catalog's 0.4.0-alpha line as
0.5.0-alpha. Its version is independent of MXC config versions.
`schemaVersion: 0` identifies the major line; `$schema` selects the exact
authoring schema. Breaking pre-1.0 revisions advance the minor alpha version.
Development artifacts live in `schemas/dev/`; publication on freeze belongs
in `schemas/stable/`. No stable tool-requirements schema is published yet.

`schemas/schema-version.json`, the Rust contract registry, and
`mxc_schema_gen` apply only to MXC config. Do not register this document there
or regenerate it from MXC request types. The versioning test suite separately
validates its example, negative cases, the catalog checker, and embedded
network definitions against MXC 1.0.0. Future changes to the supported policy
subset need corresponding schema, documentation, and composition validation
updates.
