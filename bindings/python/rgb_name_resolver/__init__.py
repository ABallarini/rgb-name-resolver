"""Python ctypes binding for rgb-name-resolver."""

from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
from typing import Any

__all__ = ["ResolverError", "resolve", "resolve_bip353", "version"]
__version__ = "0.1.0"

_library: ctypes.CDLL | None = None


class ResolverError(Exception):
    """A resolver error with its stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _load() -> ctypes.CDLL:
    global _library
    if _library is not None:
        return _library
    path = os.environ.get("RGB_NAME_RESOLVER_LIB") or ctypes.util.find_library(
        "rgb_name_resolver_ffi"
    )
    if not path:
        raise ResolverError(
            "library_not_found",
            "set RGB_NAME_RESOLVER_LIB or install librgb_name_resolver_ffi",
        )
    lib = ctypes.CDLL(path)
    lib.rgb_name_resolver_resolve.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.rgb_name_resolver_resolve.restype = ctypes.c_void_p
    lib.rgb_name_resolver_string_free.argtypes = [ctypes.c_void_p]
    lib.rgb_name_resolver_string_free.restype = None
    lib.rgb_name_resolver_version.argtypes = []
    lib.rgb_name_resolver_version.restype = ctypes.c_char_p
    _library = lib
    return lib


def resolve(input: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
    """Resolve a name, BIP 321 URI or raw RGB invoice.

    Returns the resolution object on success and raises ResolverError on failure.
    """
    lib = _load()
    payload = json.dumps(options or {}).encode("utf-8")
    pointer = lib.rgb_name_resolver_resolve(input.encode("utf-8"), payload)
    if not pointer:
        raise ResolverError("null_result", "native resolver returned NULL")
    try:
        raw = ctypes.string_at(pointer).decode("utf-8")
    finally:
        lib.rgb_name_resolver_string_free(pointer)
    result = json.loads(raw)
    if not result.get("ok"):
        error = result.get("error") or {}
        raise ResolverError(
            str(error.get("code", "unknown")),
            str(error.get("message", "resolution failed")),
        )
    return result["resolution"]


def resolve_bip353(name: str, options: dict[str, Any] | None = None) -> dict[str, Any]:
    """Alias for resolve for explicit BIP 353 call sites."""
    return resolve(name, options)


def version() -> str:
    """Return the native crate version."""
    return _load().rgb_name_resolver_version().decode("utf-8")
