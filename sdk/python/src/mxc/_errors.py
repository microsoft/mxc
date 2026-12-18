"""MXC failures, re-exported only through the supported versioned API."""

from enum import StrEnum


class ErrorCode(StrEnum):
    MALFORMED_REQUEST = "malformed_request"
    UNSUPPORTED_CONTAINMENT = "unsupported_containment"
    UNSUPPORTED_PHASE = "unsupported_phase"
    BACKEND_UNAVAILABLE = "backend_unavailable"
    MALFORMED_ID = "malformed_id"
    STALE_ID = "stale_id"
    NOT_PROVISIONED = "not_provisioned"
    NOT_STARTED = "not_started"
    ALREADY_STARTED = "already_started"
    ALREADY_STOPPED = "already_stopped"
    POLICY_VALIDATION = "policy_validation"
    BACKEND_ERROR = "backend_error"


class MxcError(Exception):
    def __init__(
        self,
        code: ErrorCode,
        message: str,
        *,
        operation: str | None = None,
        native_code: str | None = None,
        remediation: str | None = None,
        details: object = None,
        ffi_status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.operation = operation
        self.native_code = native_code
        self.remediation = remediation
        self.details = details
        self.ffi_status = ffi_status


class MxcCleanupError(MxcError):
    """Cleanup failed after an operation returned a resource the caller must recover."""

    def __init__(self, recovery_result: object) -> None:
        super().__init__(
            ErrorCode.BACKEND_ERROR,
            "MXC cancellation cleanup failed; "
            "recovery_result retains the completed operation result",
        )
        self.recovery_result = recovery_result
