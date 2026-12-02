"""Canonical serialisation used to bind checks to configuration and identity.

A check result is only meaningful for the exact bytes of configuration it ran
against.  Dict ordering must therefore never leak into a fingerprint, and a
value that looks equal but serialises differently (``1`` vs ``"1"``, ``True``
vs ``1``) must not collapse, or an attestation could be waved through after a
silent config change.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping


class Uncookable(ValueError):
    """A value cannot be canonicalised (sets, bytes, arbitrary objects...)."""


def _normalise(value: Any) -> Any:
    # 1 == True and 1 == 1.0 in Python; they are not the same configuration.
    if isinstance(value, bool):
        return {"$bool": value}
    if isinstance(value, int):
        return {"$int": value}
    if isinstance(value, float):
        return {"$float": repr(value)}
    if isinstance(value, str):
        return value
    if value is None:
        return None
    if isinstance(value, Mapping):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise Uncookable(
                    f"mapping keys must be strings, got {type(key).__name__}"
                )
            out[key] = _normalise(item)
        return {"$map": out}
    if isinstance(value, (list, tuple)):
        return {"$list": [_normalise(item) for item in value]}
    raise Uncookable(f"unsupported value of type {type(value).__name__}")


def canonical(value: Any) -> str:
    """Stable, unambiguous JSON representation of ``value``."""
    return json.dumps(
        _normalise(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def fingerprint(value: Any) -> str:
    """SHA-256 over the canonical form, prefixed for readability."""
    return "sha256:" + hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def preview(value: Any, limit: int = 72) -> str:
    """Short human-readable rendering for error messages."""
    text = canonical(value)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."
