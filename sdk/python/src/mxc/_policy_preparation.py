import ctypes as C
import json
import math
import re
from collections.abc import Iterable
from dataclasses import replace

from ._dev_types import (
    PolicyFailureResult,
    PolicyFailures,
    PolicyPreparationChange,
    PolicyPreparationOptions,
    PreparedPolicyRequest,
)
from ._errors import ErrorCode, MxcError
from ._models import model, read_model
from ._native import SIGNATURES, ErrorDetail, native, text, utf8

SIGNATURES["mxc_prepare_policy_json"] = (
    "i32",
    (
        "*const c_char",
        "*const c_char",
        "i32",
        "*mut *mut c_char",
        "*mut MxcErrorDetail",
    ),
)
_STORAGE_BYTES = 4 * 1024 * 1024 + 512 * 1024
_RESULT_BYTES = 32 * 1024 * 1024


def malformed(message: str) -> MxcError:
    return MxcError(ErrorCode.MALFORMED_REQUEST, message)


def _invalid_constant(value: str) -> object:
    raise malformed("Non-finite JSON numbers are not supported")


def bounded_json(value: object, limit: int) -> str:
    pending = [(value, False)]
    ancestors: set[int] = set()
    complete: set[int] = set()
    while pending:
        item, leaving = pending.pop()
        if isinstance(item, (dict, list)) and type(item) in (dict, list):
            identity = id(item)
            if leaving:
                ancestors.remove(identity)
                complete.add(identity)
                continue
            if identity in ancestors:
                raise malformed("JSON snapshots must not contain cycles")
            if identity in complete:
                continue
            if len(item) > limit:
                raise malformed("JSON size limit exceeded")
            children: Iterable[object]
            if isinstance(item, dict):
                if any(not isinstance(key, str) for key in item):
                    raise malformed("JSON object keys must be strings")
                children = item.values()
            else:
                children = item
            ancestors.add(identity)
            pending.append((item, True))
            pending.extend((child, False) for child in children)
        elif item is not None and type(item) not in (str, bool, int, float):
            raise malformed("Snapshots must contain only JSON values")
        elif isinstance(item, float) and not math.isfinite(item):
            raise malformed("Snapshots must contain finite numbers")
    parts = []
    length = 0
    try:
        for chunk in json.JSONEncoder(ensure_ascii=False, allow_nan=False).iterencode(value):
            length += len(chunk.encode("utf-8"))
            if length > limit:
                raise malformed("JSON size limit exceeded")
            parts.append(chunk)
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as error:
        raise malformed("Expected finite JSON values and valid Unicode without cycles") from error
    return "".join(parts)


def parse_json(value: str, limit: int) -> object:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for name, item in pairs:
            if name in result:
                raise malformed("Duplicate JSON object keys")
            result[name] = item
        return result

    if len(utf8(value)) > limit:
        raise malformed("JSON size limit exceeded")
    try:
        result: object = json.loads(
            value, object_pairs_hook=unique, parse_constant=_invalid_constant
        )
        return result
    except (ValueError, RecursionError) as error:
        raise malformed("Malformed JSON") from error


def request_object(value: str, limit: int | None = None) -> dict[str, object]:
    encoded = utf8(value)
    if limit is not None and len(encoded) > limit:
        raise malformed("Request JSON size limit exceeded")
    try:
        # Inspect without rewriting; the native contract owns duplicate-field validation.
        result: object = json.loads(value, parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as error:
        raise malformed("Malformed request JSON") from error
    if not isinstance(result, dict):
        raise malformed("Expected an MXC request JSON object")
    return result


def _failures(value: PolicyFailures) -> dict[str, object]:
    result = model(value, PolicyFailures)
    if value.format_version != 1 or len(value.results) > 65:
        raise malformed("Unsupported policy observation format or too many result batches")
    detail_count = resource_count = 0
    for batch in value.results:
        for number in (batch.version, batch.minimum_reader_version, batch.outcome):
            if not 0 <= number <= 0xFFFF_FFFF:
                raise malformed("Observation codes must be unsigned 32-bit integers")
        if len(batch.details) > 64:
            raise malformed("Too many policy details in one batch")
        detail_count += len(batch.details)
        batch_resources = 0
        for detail in batch.details:
            for number in (
                detail.failure_class,
                detail.failure_reason,
                detail.required_action,
                detail.resource_kind,
                detail.value_kind,
                detail.flags,
            ):
                if not 0 <= number <= 0xFFFF_FFFF:
                    raise malformed("Observation codes must be unsigned 32-bit integers")
            for decimal in (detail.requested_value, detail.required_value):
                significant = decimal.lstrip("0") or "0"
                if (
                    not re.fullmatch(r"[0-9]+", decimal)
                    or len(significant) > 20
                    or (len(significant) == 20 and significant > "18446744073709551615")
                ):
                    raise malformed("Observation values must be unsigned 64-bit decimal strings")
            if detail.resource is not None:
                try:
                    batch_resources += len(detail.resource.encode("utf-16-le")) // 2 + 1
                except UnicodeEncodeError as error:
                    raise malformed("Observation resources must contain valid Unicode") from error
        if batch_resources > 32768:
            raise malformed("Policy observation batch resource limit exceeded")
        resource_count += batch_resources
    if detail_count > 1088 or resource_count > 294912:
        raise malformed("Policy observation storage limit exceeded")
    return result


def serialize_policy_failures(value: PolicyFailures) -> str:
    return bounded_json(_failures(value), _STORAGE_BYTES)


def parse_policy_failures(value: str) -> PolicyFailures:
    parsed = read_model(
        PolicyFailures,
        parse_json(value, _STORAGE_BYTES),
        code=ErrorCode.MALFORMED_REQUEST,
    )
    serialize_policy_failures(parsed)
    return parsed


def merge_policy_failures(older: PolicyFailures, newer: PolicyFailures) -> PolicyFailures:
    results: list[PolicyFailureResult] = []
    seen = set()
    for value in (older, newer):
        serialize_policy_failures(value)
        for batch in value.results:
            normalized = replace(
                batch,
                details=tuple(
                    replace(
                        item,
                        requested_value=item.requested_value.lstrip("0") or "0",
                        required_value=item.required_value.lstrip("0") or "0",
                    )
                    for item in batch.details
                ),
            )
            key = bounded_json(model(normalized, PolicyFailureResult), _STORAGE_BYTES)
            if key not in seen:
                seen.add(key)
                results.append(batch)
    return parse_policy_failures(
        serialize_policy_failures(
            PolicyFailures(
                format_version=1,
                results=tuple(results),
            )
        )
    )


def policy_failures_from_error(error: BaseException) -> PolicyFailures | None:
    if not isinstance(error, MxcError) or not isinstance(error.details, dict):
        return None
    if "policyFailures" not in error.details:
        return None
    try:
        return parse_policy_failures(bounded_json(error.details["policyFailures"], _STORAGE_BYTES))
    except MxcError as cause:
        raise MxcError(ErrorCode.BACKEND_ERROR, "Malformed native policy observations") from cause


def _prepared_value(value: PreparedPolicyRequest) -> dict[str, object]:
    if type(value) is not PreparedPolicyRequest or not isinstance(value.changes, (list, tuple)):
        raise malformed("Expected PreparedPolicyRequest")
    request_object(value.request_json, _RESULT_BYTES)
    if len(value.changes) > 4096:
        raise malformed("Policy preparation edit count exceeded")
    changes = []
    for change in value.changes:
        if type(change) is not PolicyPreparationChange:
            raise malformed("Invalid policy preparation change")
        if (
            not isinstance(change.path, str)
            or (change.path != "" and not change.path.startswith("/"))
            or re.search(r"~(?:[^01]|$)", change.path)
        ):
            raise malformed("Expected an RFC 6901 JSON Pointer")
        if change.operation not in ("add", "remove", "replace"):
            raise malformed("Unsupported policy preparation change")
        if change.operation == "add" and change.before is not None:
            raise malformed("Add requires before=None for absence")
        if change.operation == "remove" and change.after is not None:
            raise malformed("Remove requires after=None for absence")
        changes.append(
            {
                "operation": change.operation,
                "path": change.path,
                "before": change.before,
                "after": change.after,
            }
        )
    return {"requestJson": value.request_json, "changes": changes}


def serialize_prepared_policy_request(value: PreparedPolicyRequest) -> str:
    return bounded_json(_prepared_value(value), _RESULT_BYTES)


def parse_prepared_policy_request(value: str) -> PreparedPolicyRequest:
    result = parse_json(value, _RESULT_BYTES)
    if not isinstance(result, dict) or set(result) != {"requestJson", "changes"}:
        raise malformed("Malformed prepared policy request")
    if not isinstance(result["changes"], list) or len(result["changes"]) > 4096:
        raise malformed("Invalid policy preparation changes")
    changes = []
    for change in result["changes"]:
        if not isinstance(change, dict) or set(change) != {"operation", "path", "before", "after"}:
            raise malformed("Malformed policy preparation change")
        changes.append(
            PolicyPreparationChange(
                operation=change["operation"],
                path=change["path"],
                before=change["before"],
                after=change["after"],
            )
        )
    prepared = PreparedPolicyRequest(request_json=result["requestJson"], changes=tuple(changes))
    serialize_prepared_policy_request(prepared)
    return prepared


def prepare_policy_json(
    request_json: str,
    failures: PolicyFailures,
    options: PolicyPreparationOptions | None = None,
) -> PreparedPolicyRequest:
    selected = options if options is not None else PolicyPreparationOptions()
    model(selected, PolicyPreparationOptions)
    request_object(request_json, 8 * 1024 * 1024)
    observations = serialize_policy_failures(failures)
    runtime = native()
    pointer, detail = C.c_void_p(), ErrorDetail()
    try:
        status = runtime.function("mxc_prepare_policy_json")(
            utf8(request_json),
            utf8(observations),
            int(selected.experimental),
            C.byref(pointer),
            C.byref(detail),
        )
        if status != 0:
            raise runtime.error(status, detail)
        output = text(pointer.value)
        if output is None:
            raise MxcError(
                ErrorCode.BACKEND_ERROR, "Policy preparation returned a null success result"
            )
        try:
            return parse_prepared_policy_request(output)
        except MxcError as error:
            raise MxcError(
                ErrorCode.BACKEND_ERROR, "Malformed native preparation result"
            ) from error
    finally:
        runtime.function("mxc_string_free")(pointer.value)
        runtime.function("mxc_error_detail_free")(C.byref(detail))
