import ctypes as C
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from ._errors import ErrorCode, MxcError
from ._json import decode, object_value
from ._models import read_model
from ._native import _TYPES, SIGNATURES, ErrorDetail, native, text, utf8

TelemetryConsentState = Literal["granted", "denied", "undetermined", "not-applicable"]
TelemetryPolicyState = Literal["unrestricted", "allowed", "blocked", "not-applicable"]
TelemetryConsentDecision = Literal["yes", "no", "dismissed"]
TelemetryConsentResult = Literal[
    "granted",
    "denied",
    "dismissed",
    "withdrawn",
    "alreadyGranted",
    "policyBlocked",
    "presentationUnavailable",
    "notApplicable",
]


@dataclass(frozen=True)
class TelemetryConsentMessage:
    id: str
    text: str


@dataclass(frozen=True)
class TelemetryConsentPrompt:
    resource_version: int
    locale: str
    title: TelemetryConsentMessage
    body: TelemetryConsentMessage
    affirmative_label: TelemetryConsentMessage
    negative_label: TelemetryConsentMessage
    learn_more_label: TelemetryConsentMessage
    learn_more_url: str


TelemetryConsentPresenter = Callable[[TelemetryConsentPrompt], TelemetryConsentDecision]


@dataclass(frozen=True)
class TelemetryConsentStatus:
    state: TelemetryConsentState
    stored_state: TelemetryConsentState
    effective_state: TelemetryConsentState
    policy: TelemetryPolicyState
    needs_prompt: bool
    error: str | None = None


@dataclass(frozen=True)
class TelemetryConsentOutcome:
    action: Literal["request", "withdraw"]
    result: TelemetryConsentResult
    stored_state: TelemetryConsentState
    effective_state: TelemetryConsentState
    policy: TelemetryPolicyState
    needs_prompt: bool


_CALLBACK = C.CFUNCTYPE(C.c_int32, C.c_char_p, C.c_void_p)
_TYPES["MxcTelemetryConsentPresenter"] = _CALLBACK
_TYPES["*mut c_void"] = C.c_void_p
SIGNATURES.update(
    {
        "mxc_telemetry_get_consent_status": ("i32", ("*mut *mut c_char",)),
        "mxc_telemetry_withdraw_consent": ("i32", ("*mut *mut c_char",)),
        "mxc_telemetry_request_consent": (
            "i32",
            (
                "*const c_char",
                "MxcTelemetryConsentPresenter",
                "*mut c_void",
                "*mut *mut c_char",
            ),
        ),
    }
)


def _call(name: str) -> object:
    runtime = native()
    pointer = C.c_void_p()
    try:
        status = runtime.function(name)(C.byref(pointer))
        if status != 0:
            raise runtime.error(status, ErrorDetail())
        value = text(pointer.value)
        if value is None:
            raise MxcError(ErrorCode.BACKEND_ERROR, "Telemetry operation returned no result")
        return decode(value)
    finally:
        runtime.function("mxc_string_free")(pointer.value)


def _status(value: object) -> TelemetryConsentStatus:
    source = object_value(value, "telemetry status")
    stored, effective, policy = (
        source.get("storedState"),
        source.get("effectiveState"),
        source.get("policy"),
    )
    return read_model(
        TelemetryConsentStatus,
        {
            "state": effective,
            "storedState": stored,
            "effectiveState": effective,
            "policy": policy,
            "needsPrompt": effective == "undetermined" and policy in ("allowed", "unrestricted"),
        },
    )


def _outcome(value: object, action: str) -> TelemetryConsentOutcome:
    source = object_value(value, "telemetry outcome")
    status = _status(value)
    return read_model(
        TelemetryConsentOutcome,
        {
            "action": action,
            "result": source.get("result"),
            "storedState": status.stored_state,
            "effectiveState": status.effective_state,
            "policy": status.policy,
            "needsPrompt": status.needs_prompt,
        },
    )


def get_telemetry_consent_status() -> TelemetryConsentStatus:
    try:
        return _status(_call("mxc_telemetry_get_consent_status"))
    except MxcError as error:
        warnings.warn(
            f"MXC telemetry consent query failed; treating policy as blocked: {error}",
            RuntimeWarning,
            stacklevel=2,
        )
        return TelemetryConsentStatus(
            "undetermined",
            "undetermined",
            "undetermined",
            "blocked",
            False,
            str(error),
        )


def withdraw_telemetry_consent() -> TelemetryConsentOutcome:
    return _outcome(_call("mxc_telemetry_withdraw_consent"), "withdraw")


def request_telemetry_consent(
    presenter: TelemetryConsentPresenter,
    locale: str | None = None,
) -> TelemetryConsentOutcome:
    if not callable(presenter):
        raise MxcError(ErrorCode.MALFORMED_REQUEST, "Telemetry presenter must be callable")
    locale_bytes = utf8(locale) if locale is not None else None
    errors: list[BaseException] = []

    def present(payload: bytes, context: int) -> int:
        try:
            prompt = read_model(TelemetryConsentPrompt, decode(payload.decode("utf-8")))
            decision = presenter(prompt)
            if decision not in ("yes", "no", "dismissed"):
                raise MxcError(ErrorCode.MALFORMED_REQUEST, "Invalid telemetry consent decision")
            return {"yes": 1, "no": 0, "dismissed": 2}[decision]
        except BaseException as error:
            # Exceptions must never unwind through a native callback.
            errors.append(error)
            return -1

    runtime, pointer = native(), C.c_void_p()
    callback = _CALLBACK(present)
    try:
        status = runtime.function("mxc_telemetry_request_consent")(
            locale_bytes,
            callback,
            None,
            C.byref(pointer),
        )
        if errors:
            raise MxcError(
                ErrorCode.BACKEND_ERROR, "Telemetry consent presenter failed"
            ) from errors[0]
        if status != 0:
            raise runtime.error(status, ErrorDetail())
        value = text(pointer.value)
        if value is None:
            raise MxcError(ErrorCode.BACKEND_ERROR, "Telemetry consent returned a null result")
        return _outcome(decode(value), "request")
    finally:
        runtime.function("mxc_string_free")(pointer.value)
