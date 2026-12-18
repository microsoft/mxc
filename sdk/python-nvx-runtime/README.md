# MXC Python optional MicroVM runtime

> **Audience:** MXC consumers

This Windows x64 package supplies the signed runtime assets used by
`microsoft-mxc` for MicroVM execution through `mxc.v1.dev`. Install the same
package version as the SDK. It grants no experimental authorization and does
not replace the native hypervisor, host, or request validation requirements.

The base SDK never downloads these assets at runtime.
See the [MicroVM guide](https://github.com/microsoft/mxc/blob/main/docs/backends/nvx/nvx.md)
for host prerequisites.
The governed build packages existing approved assets without modifying or
re-signing them.
