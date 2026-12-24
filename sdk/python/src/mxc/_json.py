import json

from ._errors import ErrorCode, MxcError


def decode(value: str) -> object:
    try:
        result: object = json.loads(value)
        return result
    except (ValueError, RecursionError) as error:
        raise MxcError(ErrorCode.BACKEND_ERROR, "Native runtime returned invalid JSON") from error


def object_value(value: object, context: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise MxcError(ErrorCode.BACKEND_ERROR, f"Invalid {context} object")
    return value


def string(value: object, context: str) -> str:
    if not isinstance(value, str):
        raise MxcError(ErrorCode.BACKEND_ERROR, f"Invalid {context} string")
    return value


def strings(value: object, context: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise MxcError(ErrorCode.BACKEND_ERROR, f"Invalid {context} array")
    return tuple(value)
