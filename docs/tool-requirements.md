# Toolchain and Intent Requirements (0.5.0-alpha)

> **Audience:** MXC consumers and developers

Toolchain and Intent Requirements record what common developer tools need from
an MXC process container, so each MXC consumer doesn't have to rediscover
those needs before running the tools in a container.

**Toolchain Requirements** describe what a toolchain's tools (`node`, `cargo`,
`az`) need to work normally. **Intent Requirements** add what a specific
operation needs, such as a fetch that needs the network. They are functional
guidance, not IT policy, a security guarantee, or a guarantee a tool will run.
Managed, user, and session restrictions always win.

- **One file per toolchain**, such as the Node.js ecosystem (`node`, `npm`,
  `npx`, `yarn`).

- **Each file owns its tools' identity**: executable names, project markers,
  version ranges, requirement sets, and the requirements each tool selects.

- **Permissions use MXC policy.** A requirement's `policy` is a fragment of
  [MXC 1.0.0 policy](containment-policy/1.0.0/policy.md): `filesystem`,
  `process.env`, and `network`.

- **Parameters** name locations a user can move (`${npmCache}`), with
  per-platform defaults and the environment variables or config settings that
  redirect them. The client resolves them when the command starts.

- **Credentials, hints, platform selection, and cache-redirect conditions**
  are requirement fields with no MXC policy equivalent.

This is an authoring format, not an MXC execution API. MXC does not load these
documents or resolve their references. A client selects, resolves, and
composes requirements into an [MXC request](schema.md); see
[Composition and validation](#composition-and-validation).

The [development JSON Schema](../schemas/dev/tool-requirements.schema.0.5.0-alpha.json)
defines the format, and [sample.json](../schemas/examples/tool-requirements/sample.json)
is a complete example.

## Reading the outlines

The outlines below use YAML-style notation for readability; they are not
literal documents. Toolchain files and the examples are JSON. **(required)**
marks required fields; others are optional. `a | b` means one of those values,
and `[ T ]` means a list. Unknown fields are rejected.

## Toolchain file (`<toolchain>.json`)

```yaml
$schema: schema-location           # path or URL ending in tool-requirements.schema.0.5.0-alpha.json
schemaVersion: 0                  # (required) schema major version, not the MXC version
mxcSchemaVersion: "1.0.0"         # (required) MXC config schema for policy fragments
toolchain: identifier             # (required) matches the file name
displayName: text                 # (required) e.g. "Node.js ecosystem"
description: text
parameters:                       # locations the user can move; see Parameters
  <name>: Parameter
requirements: [ Requirement ]     # (required) definitions; ids unique in this file
requirementSets:
  <set-name>:                     # e.g. npm-base
    description: text
    requirements: [ requirement-id ]  # (required) at least one, local ids only
tools: [ ToolPolicy ]             # (required) at least one
intents: [ IntentPolicy ]         # optional operation-specific additions
```

Identifiers are lowercase kebab-case, and parameter names are lowerCamelCase.
Requirement IDs and set names share one namespace in a file and must not
collide. A set grants nothing until a tool or intent selects it, and every
requirement and set must be selected by at least one tool or intent in the
catalog.

## Selecting requirements

Tools and intents select requirements with one `requirements` list. Each
entry is a requirement ID, a set name, or `toolchain:set-name`:

```json
{ "requirements": ["sample-cache", "settings", "node:npm-base"] }
```

- `sample-cache` and `settings` resolve to a requirement or set in the same
  file. A name that matches neither is rejected.

- `node:npm-base` selects the `npm-base` set in `node.json`. Its members
  resolve against that file's requirements and parameters. Only sets can be
  referenced across files.

A set lists only local requirement IDs, not other sets, so expanding a set
never recurses. After resolving every entry, the client removes duplicates by
defining toolchain and requirement ID; order doesn't change the result.

## ToolPolicy

```yaml
tool: identifier                  # (required) e.g. npx
id: text                          # (required) <toolchain>.<tool>, e.g. node.npx
executables: [ name ]             # (required) e.g. [mvn, mvnw]; each name selects one tool
version: semver                   # (required) SemVer 2.0; bump when effective requirements change
toolVersions: range               # npm semver range, e.g. ">=1.21 <2"; absent: all versions
description: text
projectMarkers: [ filename-pattern ]  # e.g. [package.json] or ["*.csproj"]
requirements: [ requirement-id | set-name | "toolchain:set-name" ]
```

Executable names are lowercase, without a folder or a `.exe`, `.cmd`, `.bat`,
or `.ps1` extension. Aliases for the same tool share one policy. Policies for
the same tool must not have overlapping version ranges.

**Network access** belongs in a requirement's `policy.network` fragment, using
the shape from the declared MXC config schema. Tools and intents have no
separate network field.

**Project markers** tell a client that a project uses a tool, not that it must
select those requirements. For example, `package.json` suggests Node.js and
`*.csproj` suggests .NET. Patterns match file names in the working-directory
root, case-insensitively: `*` matches zero or more characters and `?` matches
one, and a leading wildcard doesn't match a name starting with `.`. Paths and
recursive matching aren't supported.

## IntentPolicy

An intent describes an operation rather than an executable. For example,
`git add` can work locally, while `git push` needs network access and may need
credentials. Intent Requirements add to a tool's requirements; they never
remove any. A client selects an intent explicitly; it isn't inferred from the
command line.

```yaml
intent: identifier                # (required) e.g. fetch
id: text                          # (required) <toolchain>.<tool>.<intent>,
                                  # or <toolchain>.<intent> for every tool
tool: identifier                  # absent: every tool in the toolchain; present: a tool policy in this file
version: semver                   # (required)
description: text
requirements: [ requirement-id | set-name | "toolchain:set-name" ]
```

## Parameters

A parameter names a location the user can move. Paths in a requirement's
`policy` refer to it as `${name}`.

```yaml
<name>:                           # lowerCamelCase, e.g. npmCache
  type: path | pathList           # (required) pathList: every entry of a path list
  description: text               # (required)
  defaults:                       # where the tool looks when nothing redirects it
    windows: path-expression      # e.g. "${LOCALAPPDATA}/npm-cache"
    linux: path-expression
    macos: path-expression
  redirectedBy:                   # what the client checks when the command starts
    env: [ VARIABLE ]             # e.g. [npm_config_cache, NPM_CONFIG_CACHE]
    config:
      - configFile: path-expression  # (required) e.g. "${HOME}/.npmrc"
        format: colon | equals | go-env | nuget-add | xml-text  # (required)
        key: text                    # (required) e.g. cache
        platforms: [ windows | linux | macos ]  # absent: all
```

**Path expressions** start with `${name}` and optionally append `/path`, using
`/` on every platform and no `..` segments. Paths are prefixes, not globs.

**Built-in parameters** are never declared: `${HOME}` (the user's profile
folder, not the `HOME` variable), `${LOCALAPPDATA}` and `${APPDATA}` (Windows
only), `${DESKTOP}`, `${DOCUMENTS}`, `${DOWNLOADS}`, and `${HOST_CACHE}` (the
host's private per-user cache; a host without one skips requirements that use
it). Any other `${name}` must be a declared parameter, and every declared
parameter must be used.

**Resolution.** When the command starts, the client resolves each parameter:

- Every redirect that is set contributes a location: a nonempty environment
  variable, or a key present in the config file. Environment names match
  case-insensitively on Windows.

- A relative config value is relative to that config file's folder. A
  `pathList` value is split on `;` on Windows and `:` elsewhere.

- If nothing is set, the platform default applies. With no default,
  requirements that use the parameter grant nothing on that platform.

- A result that isn't absolute, is a filesystem root, or is the user's
  profile folder itself is rejected rather than granted.

Config formats identify the value syntax: `colon` is `key: value`, `equals` is
`key=value`, `go-env` is Go's environment file, `nuget-add` reads an
`<add key="..." value="...">` entry, and `xml-text` reads `<key>value</key>`.
A missing config file or key isn't a chosen location.

## Requirement

```yaml
id: identifier                    # (required) unique in this file, e.g. npm-cache
description: text                 # the need itself; required for credentials and hint
rationale: text                   # why it is needed
kind: credentials | hint          # absent: a permission requirement with a policy
platforms: [ windows | linux | macos ]  # absent: all three
onlyWhen: network-denied          # apply only when the composed policy denies the network; no policy.network
policy:                           # (required without kind) MXC policy fragment
  filesystem:
    readonlyPaths: [ path-expression ]
    readwritePaths: [ path-expression ]
  process:
    env: [ "NAME=value" ]         # value may use ${parameters}; never overwrites a set variable
  network: MXC network policy     # egress and ingress, from mxcSchemaVersion
file: true                        # the paths are single files
replaces: requirement-id          # cache redirect: a local requirement with readwritePaths, which become read-only
unlessSet: [ parameter-name | "${VARIABLE}" ]  # skip the redirect if the user chose a location
```

| Requirement field | MXC equivalent |
|---|---|
| `policy.filesystem.readonlyPaths` / `readwritePaths` | `filesystem.readonlyPaths` / `readwritePaths` |
| `policy.process.env` | `process.env`; see **Environment** below |
| `policy.network` | `network` egress and ingress policy |
| `parameters`, `${name}` | None; the client resolves them before building the MXC request |
| `kind`, `platforms`, `onlyWhen`, `file`, `replaces`, `unlessSet` | None |

The `policy` fragment is a subset of MXC policy, not a complete one: MXC's
`process` also requires a `commandLine`, which the client supplies with the
rest of the request. Credentials and hints need a nonempty description, can't
carry `policy`, `file`, `replaces`, or `unlessSet`, and grant nothing.

**Environment.** In an MXC request, a supplied `process.env` replaces the
backend's default environment unless `process.inheritDefaultEnv` is `true`.
The client adds requirement variables to the environment it intends to launch
with, then either sets `inheritDefaultEnv: true` or supplies that complete
environment. Some backends require `inheritDefaultEnv`; see the
[containment policy](containment-policy/1.0.0/policy.md). A requirement whose
`process.env` value uses `${LOCALAPPDATA}` or `${APPDATA}` must be limited to
`platforms: [windows]`, as for paths.

**Missing paths.** Missing read-only paths are skipped. Before granting a
missing writable path, the client creates a folder, or with `file: true` an
empty file and its parent folders. `file` requires a filesystem policy.

**Cache redirects.** A requirement with `process.env` can point a tool's cache
into `${HOST_CACHE}` so the container doesn't write to the user's shared
cache. A redirect never overwrites a variable already set in the launch
environment.

- `replaces` names the local requirement for the usual cache. Its writable
  paths become read-only while the redirect applies.

- `unlessSet` skips the whole redirect when the user chose a location. A
  parameter name matches when any of its `redirectedBy` sources is set; a
  default isn't a choice. A `${VARIABLE}` entry matches when that variable is
  set.

The client applies redirects after ordinary filesystem requirements. A
read-only replacement must not narrow another selected writable grant.

### Requirement examples

- `cargo-home-registry`: the Cargo registry, wherever `CARGO_HOME` puts it.

- `maven-repository`: the Maven repository named in `settings.xml`; nothing if
  the user didn't set one.

- `npm-cache`: npm's usual cache, on every platform.

- `npm-cache-redirect`: redirects npm's cache to the host's private cache on
  Windows, unless the user chose a location.

- `npm-offline`: npm's offline flag when the network is denied.

- `azure-account`: a sign-in only the user can provide.

```json
{
  "parameters": {
    "cargoHome": {
      "type": "path",
      "description": "Cargo home folder.",
      "defaults": { "windows": "${HOME}/.cargo", "linux": "${HOME}/.cargo", "macos": "${HOME}/.cargo" },
      "redirectedBy": { "env": ["CARGO_HOME"] }
    },
    "mavenRepository": {
      "type": "path",
      "description": "Maven local repository chosen in settings.xml.",
      "redirectedBy": {
        "config": [{ "configFile": "${HOME}/.m2/settings.xml", "format": "xml-text", "key": "localRepository" }]
      }
    },
    "npmCache": {
      "type": "path",
      "description": "npm cache folder.",
      "defaults": { "windows": "${LOCALAPPDATA}/npm-cache", "linux": "${HOME}/.npm", "macos": "${HOME}/.npm" },
      "redirectedBy": {
        "env": ["npm_config_cache", "NPM_CONFIG_CACHE"],
        "config": [{ "configFile": "${HOME}/.npmrc", "format": "equals", "key": "cache" }]
      }
    }
  },
  "requirements": [
    {
      "id": "cargo-home-registry",
      "policy": { "filesystem": { "readwritePaths": ["${cargoHome}/registry"] } }
    },
    {
      "id": "maven-repository",
      "policy": { "filesystem": { "readwritePaths": ["${mavenRepository}"] } }
    },
    {
      "id": "npm-cache",
      "policy": { "filesystem": { "readwritePaths": ["${npmCache}"] } }
    },
    {
      "id": "npm-cache-redirect",
      "platforms": ["windows"],
      "policy": {
        "filesystem": { "readwritePaths": ["${HOST_CACHE}/sandbox/packages/npm"] },
        "process": { "env": ["npm_config_cache=${HOST_CACHE}/sandbox/packages/npm"] }
      },
      "replaces": "npm-cache",
      "unlessSet": ["npmCache", "${npm_config_userconfig}", "${npm_config_globalconfig}"]
    },
    {
      "id": "npm-offline",
      "onlyWhen": "network-denied",
      "policy": { "process": { "env": ["npm_config_offline=true"] } }
    },
    {
      "id": "azure-account",
      "kind": "credentials",
      "description": "Most commands need a signed-in Azure account (az login)."
    }
  ]
}
```

## Complete example

This `sample.json` demonstrates the structure; its tools and requirements
aren't real. Both commands read settings, and only the builder writes a cache.
The optional `fetch` intent selects a set that adds a sign-in prerequisite and
an MXC network requirement.

```json
{
  "$schema": "../../dev/tool-requirements.schema.0.5.0-alpha.json",
  "schemaVersion": 0,
  "mxcSchemaVersion": "1.0.0",
  "toolchain": "sample",
  "displayName": "Sample tools",
  "parameters": {
    "sampleCache": {
      "type": "path",
      "description": "Sample package cache.",
      "defaults": {
        "windows": "${LOCALAPPDATA}/sample/cache",
        "linux": "${HOME}/.cache/sample",
        "macos": "${HOME}/Library/Caches/sample"
      },
      "redirectedBy": { "env": ["SAMPLE_CACHE"] }
    }
  },
  "requirements": [
    {
      "id": "sample-settings",
      "rationale": "Both commands read the user's settings.",
      "policy": { "filesystem": { "readonlyPaths": ["${HOME}/.sample/settings"] } }
    },
    {
      "id": "sample-cache",
      "rationale": "The builder reuses and updates downloaded packages.",
      "policy": { "filesystem": { "readwritePaths": ["${sampleCache}"] } }
    },
    {
      "id": "sample-fetch-network",
      "rationale": "Fetching from the example package server requires outbound HTTPS.",
      "policy": {
        "network": {
          "egress": {
            "default": "deny",
            "allow": [{
              "to": [{ "cidr": "198.51.100.0/24" }],
              "ports": [{ "protocol": "tcp", "port": 443 }]
            }]
          }
        }
      }
    },
    {
      "id": "sample-account",
      "kind": "credentials",
      "description": "Fetching private packages requires signing in with sample-login."
    }
  ],
  "requirementSets": {
    "settings": { "requirements": ["sample-settings"] },
    "fetch-access": { "requirements": ["sample-account", "sample-fetch-network"] }
  },
  "tools": [
    {
      "id": "sample.sample-build",
      "tool": "sample-build",
      "executables": ["sample-build"],
      "version": "0.1.0",
      "requirements": ["settings", "sample-cache"]
    },
    {
      "id": "sample.sample-inspect",
      "tool": "sample-inspect",
      "executables": ["sample-inspect"],
      "version": "0.1.0",
      "requirements": ["settings"]
    }
  ],
  "intents": [
    {
      "id": "sample.sample-build.fetch",
      "intent": "fetch",
      "tool": "sample-build",
      "version": "0.1.0",
      "requirements": ["fetch-access"]
    }
  ]
}
```

On Windows, with `SAMPLE_CACHE` unset, `sample-build` produces this MXC policy
fragment:

```json
{ "filesystem": {
    "readonlyPaths": ["C:\\Users\\user\\.sample\\settings"],
    "readwritePaths": ["C:\\Users\\user\\AppData\\Local\\sample\\cache"] } }
```

With `SAMPLE_CACHE=D:\cache`, the writable path is `D:\cache` instead.
Selecting `fetch` adds the HTTPS policy and the sign-in prerequisite. The
composed policy is validated against MXC and can't override a network deny.
No requirement can make a denied path accessible or a restricted read-only
path writable.

## Composition and validation

JSON Schema checks document shape, allowed fields, and reference syntax. It
does **not** validate version ranges or project matching, resolve paths, or
prove that combined policy is usable.

`node scripts/versioning/check-tool-requirements.js <file.json> ...` checks a
set of documents together, both against the schema and for the rules JSON
Schema can't express. Each file must be named `<toolchain>.json`, after its
`toolchain` value. Requirement IDs must be unique, and no set may share a
requirement's name. Every `requirements` entry must resolve to exactly one
local requirement or set, and a `toolchain:set-name` entry must name a set in
another document in that set. A `replaces` value must name a local requirement
with `readwritePaths`, and an intent's `tool` must name a tool policy in the
same file. Run it on the complete catalog; it doesn't check reachability or
parameter use.

Before executing, a client must:

1. Select the tool and applicable explicit intents, validate identity and
   version selection, and resolve all referenced requirements and sets.
2. Resolve platform conditions and parameters, apply redirects, and combine
   fragments with its baseline. Reject conflicting environment values or
   network defaults; explicit denies and baseline restrictions can't be
   widened by a requirement.
3. Determine whether `network-denied` applies from the composed network
   policy. Reject indeterminate overlapping selectors rather than guessing
   whether to apply an offline requirement.
4. Validate the complete request against the declared MXC schema and let the
   selected backend enforce policy or reject unsupported settings.

Check-in validation for a real catalog should exercise each tool and
applicable tool-plus-intent on every platform with representative resolved
values. The tests here validate this schema and its examples, not a client
implementation or real tool behavior.

## Versioning and maintenance

The schema version is independent of MXC config versions. `schemaVersion: 0`
identifies the major line, and `$schema`, when present, must name the exact
schema file. Breaking pre-1.0 revisions advance the minor alpha version.
Development artifacts live in `schemas/dev/`; publication on freeze belongs in
`schemas/stable/`. No stable tool-requirements schema is published yet.

`schemas/schema-version.json`, the Rust contract registry, and
`mxc_schema_gen` apply only to MXC config. Don't register this schema there or
regenerate it from MXC request types. The versioning test suite validates the
sample and this page's examples, negative cases, the catalog checker, and the
embedded network definitions against MXC 1.0.0. Future changes to the
supported policy subset need matching schema, documentation, and composition
validation updates.
