"""Pure Functional Core result and structured error types for StigmeRig."""

from __future__ import annotations

from dataclasses import dataclass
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


__all__ = ["Err", "Ok", "Result", "StigmerigError", "format_error_json"]
