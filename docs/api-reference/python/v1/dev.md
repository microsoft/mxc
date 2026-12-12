# Python V1 Dev JSON API

> **Audience:** MXC consumers

Public entrypoint: `mxc.v1.dev`; asynchronous operations: `mxc.v1.dev.aio`.
Calls preserve caller-authored MXC request JSON and its contract version.
`experimental` is separate authorization, not inferred from the version.
Lifecycle/validation calls return the complete response JSON. Captured/live
execution returns the existing V1 results/owning process types.

Create-and-run capture uses native run-to-completion behavior. Cancelling its
async call waits for native completion and cleanup; set a request timeout.
Existing-container capture retains a cancellable native process handle.

Extended creation accepts `stdio='merged_pipes'` on ProcessContainer. Experimental authorization is checked before backend stdio support.

Policy preparation executes no workload and does not change creation policy
silently. Inspect/accept the candidate before a separate creation call.
Storage limits and null/absence conventions are in the
[SDK guide](../../../../sdk/python/README.md#caller-authored-mxc-request-json).

## `JsonOptions`

```python
@dataclass(frozen=True, kw_only=True)
class JsonOptions:
    experimental: bool = False
```

## `PolicyFailureDetail`

```python
@dataclass(frozen=True, kw_only=True)
class PolicyFailureDetail:
    failure_class: int
    failure_reason: int
    required_action: int
    resource_kind: int
    value_kind: int
    flags: int
    requested_value: str
    required_value: str
    resource: str | None = None
```

## `PolicyFailureResult`

```python
@dataclass(frozen=True, kw_only=True)
class PolicyFailureResult:
    version: int
    minimum_reader_version: int
    outcome: int
    details: Sequence[PolicyFailureDetail]
```

## `PolicyFailures`

```python
@dataclass(frozen=True, kw_only=True)
class PolicyFailures:
    format_version: int
    results: Sequence[PolicyFailureResult]
```

## `PolicyPreparationChange`

```python
@dataclass(frozen=True, kw_only=True)
class PolicyPreparationChange:
    operation: Literal['add', 'remove', 'replace']
    path: str
    before: object
    after: object
```

## `PolicyPreparationOptions`

```python
@dataclass(frozen=True, kw_only=True)
class PolicyPreparationOptions:
    experimental: bool = False
```

## `PreparedPolicyRequest`

```python
@dataclass(frozen=True, kw_only=True)
class PreparedPolicyRequest:
    request_json: str
    changes: Sequence[PolicyPreparationChange]
```

## `PtyJsonOptions`

```python
@dataclass(frozen=True, kw_only=True)
class PtyJsonOptions:
    experimental: bool = False
    size: PtySize = field(default_factory=PtySize)
```

## `SpawnExtendedJsonOptions`

```python
@dataclass(frozen=True, kw_only=True)
class SpawnExtendedJsonOptions:
    experimental: bool = False
    stdio: Literal['pipes', 'inherit', 'merged_pipes'] = 'pipes'
```

## `deprovision_container_json`

```python
def deprovision_container_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

## `merge_policy_failures`

```python
def merge_policy_failures(older: PolicyFailures, newer: PolicyFailures) -> PolicyFailures:
    ...
```

## `parse_policy_failures`

```python
def parse_policy_failures(value: str) -> PolicyFailures:
    ...
```

## `parse_prepared_policy_request`

```python
def parse_prepared_policy_request(value: str) -> PreparedPolicyRequest:
    ...
```

## `policy_failures_from_error`

```python
def policy_failures_from_error(error: BaseException) -> PolicyFailures | None:
    ...
```

## `prepare_policy_json`

```python
def prepare_policy_json(request_json: str, failures: PolicyFailures, options: PolicyPreparationOptions | None=None) -> PreparedPolicyRequest:
    ...
```

## `provision_container_json`

```python
def provision_container_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

## `run_in_container_json`

```python
def run_in_container_json(request_json: str, options: JsonOptions | None=None) -> ExecutionResult:
    ...
```

## `run_json`

```python
def run_json(request_json: str, options: JsonOptions | None=None) -> ExecutionResult:
    ...
```

## `serialize_policy_failures`

```python
def serialize_policy_failures(value: PolicyFailures) -> str:
    ...
```

## `serialize_prepared_policy_request`

```python
def serialize_prepared_policy_request(value: PreparedPolicyRequest) -> str:
    ...
```

## `spawn_in_container_json`

```python
def spawn_in_container_json(request_json: str, options: JsonOptions | None=None) -> MxcProcess:
    ...
```

## `spawn_in_container_with_pty_json`

```python
def spawn_in_container_with_pty_json(request_json: str, options: PtyJsonOptions | None=None) -> MxcPtyProcess:
    ...
```

## `spawn_json`

```python
def spawn_json(request_json: str, options: JsonOptions | None=None) -> MxcProcess:
    ...
```

## `spawn_with_extended_options_json`

```python
def spawn_with_extended_options_json(request_json: str, options: SpawnExtendedJsonOptions | None=None) -> MxcProcess:
    ...
```

## `spawn_with_pty_json`

```python
def spawn_with_pty_json(request_json: str, options: PtyJsonOptions | None=None) -> MxcPtyProcess:
    ...
```

## `start_container_json`

```python
def start_container_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

## `stop_container_json`

```python
def stop_container_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_deprovision_json`

```python
def validate_deprovision_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_process_json`

```python
def validate_process_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_provision_json`

```python
def validate_provision_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_start_json`

```python
def validate_start_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_stop_json`

```python
def validate_stop_json(request_json: str, options: JsonOptions | None=None) -> str:
    ...
```

# Asynchronous operations

## `deprovision_container_json`

```python
async def deprovision_container_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```

## `prepare_policy_json`

```python
async def prepare_policy_json(value: str, failures: PolicyFailures, options: PolicyPreparationOptions | None=None) -> PreparedPolicyRequest:
    ...
```

## `provision_container_json`

```python
async def provision_container_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```

## `run_in_container_json`

```python
async def run_in_container_json(value: str, options: JsonOptions | None=None) -> ExecutionResult:
    ...
```

## `run_json`

```python
async def run_json(value: str, options: JsonOptions | None=None) -> ExecutionResult:
    ...
```

## `spawn_in_container_json`

```python
async def spawn_in_container_json(value: str, options: JsonOptions | None=None) -> AsyncMxcProcess:
    ...
```

## `spawn_in_container_with_pty_json`

```python
async def spawn_in_container_with_pty_json(value: str, options: PtyJsonOptions | None=None) -> AsyncMxcPtyProcess:
    ...
```

## `spawn_json`

```python
async def spawn_json(value: str, options: JsonOptions | None=None) -> AsyncMxcProcess:
    ...
```

## `spawn_with_extended_options_json`

```python
async def spawn_with_extended_options_json(value: str, options: SpawnExtendedJsonOptions | None=None) -> AsyncMxcProcess:
    ...
```

## `spawn_with_pty_json`

```python
async def spawn_with_pty_json(value: str, options: PtyJsonOptions | None=None) -> AsyncMxcPtyProcess:
    ...
```

## `start_container_json`

```python
async def start_container_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```

## `stop_container_json`

```python
async def stop_container_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_deprovision_json`

```python
async def validate_deprovision_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_process_json`

```python
async def validate_process_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_provision_json`

```python
async def validate_provision_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_start_json`

```python
async def validate_start_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```

## `validate_stop_json`

```python
async def validate_stop_json(value: str, options: JsonOptions | None=None) -> str:
    ...
```
