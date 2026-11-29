"""Strict decoding and type-sensitive comparison for revision JSON."""

from __future__ import annotations

import json
from typing import Any

from base_harness.errors import RevisionReadError


def _invalid() -> RevisionReadError:
    return RevisionReadError(422, "revision_unreadable")


def _decode_json(data: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)
        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, RecursionError) as exc:
        raise _invalid() from exc
    if not isinstance(obj, dict):
        raise _invalid()
    return obj


def _json_equal(left: object, right: object) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _json_equal(value, right[key]) for key, value in left.items()
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    return left == right


def _unique_keys(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _invalid()
    return result
