"""Pure Functional Core result and structured error types for StigmeRig."""

from __future__ import annotations

from dataclasses import dataclass
import os
import sys
from typing import Any, Generic, TypeVar, Union

T = TypeVar("T")
E = TypeVar("E")


@dataclass(frozen=True)
class StigmerigError:
    """Structured domain error payload with invariant and remediation hint."""

    code: str
    message: str
    invariant: str
    hint: str


@dataclass(frozen=True)
class Ok(Generic[T]):
    """Successful result wrapper carrying a typed value."""

    value: T


@dataclass(frozen=True)
class Err(Generic[E]):
    """Failed result wrapper carrying a typed error."""

    error: E


Result = Union[Ok[T], Err[E]]


def format_error_json(err: StigmerigError) -> dict[str, Any]:
    """Serialize a StigmerigError into the canonical JSON error envelope."""
    return {
        "ok": False,
        "error": {
            "code": err.code,
            "message": err.message,
            "invariant": err.invariant,
            "hint": err.hint,
        },
    }


def format_error_text(err: StigmerigError) -> str:
    """Format a StigmerigError as a single-line predictive-coding diagnostic."""
    return f"ERROR [{err.code}] ({err.invariant}): {err.message} | Fix: {err.hint}"


def err_result(code: str, message: str, invariant: str, hint: str) -> Err[StigmerigError]:
    """Construct an Err wrapping a StigmerigError payload."""
    return Err(StigmerigError(code=code, message=message, invariant=invariant, hint=hint))


def log_suppressed_error(
    scope: str,
    exc: BaseException,
    *,
    verbose: bool = False,
) -> dict[str, str]:
    """Return structured suppressed-error info; emit to stderr only when verbose."""
    record = {
        "scope": scope,
        "error_type": type(exc).__name__,
        "message": str(exc),
    }
    if verbose or os.environ.get("STIGMERIG_VERBOSE") == "1":
        sys.stderr.write(f"[stigmerig:{scope}] {record['error_type']}: {record['message']}\n")
    return record


__all__ = [
    "Err",
    "Ok",
    "Result",
    "StigmerigError",
    "err_result",
    "format_error_json",
    "format_error_text",
    "log_suppressed_error",
]
