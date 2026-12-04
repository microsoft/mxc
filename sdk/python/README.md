# MXC Python SDK

> **Audience:** MXC consumers

`microsoft-mxc` provides typed Python access to the in-process MXC engine.
Python 3.12 or later is required. Public APIs are versioned:

```python
from mxc.v1 import get_available_backends, get_platform_support

print(get_platform_support())
print(get_available_backends())
```

Availability is advisory; it does not guarantee that a request or execution
mode can run. Native loading and discovery failures raise `MxcError`; they
are not reported as an unsupported host.

## Building from a checkout

Build `mxc_ffi` with the pinned Rust toolchain from `src`, then from the
repository root stage its native output:

```text
python sdk/python/tools/stage_runtime.py --native-dir src/target/release
```

From `sdk/python`:

```text
python -m build --wheel
python -m pytest
python -m ruff check .
python -m mypy
```

The wheel contains the native runtime and does not compile code during
installation. Native assets and Python bindings must have the same product
version. For checkout tests only, `MXC_FFI_DIR` can select an explicit matching
native directory. Empty overrides are ignored. There is no search of the
current directory or system PATH.
The installed wheel requires no such override.
