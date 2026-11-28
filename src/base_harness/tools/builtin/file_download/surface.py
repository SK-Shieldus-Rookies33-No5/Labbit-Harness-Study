"""Inspect an observed GET download URL without assuming site-specific parameter names."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import is_sensitive_name
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from .coverage import VerifiedDownloadSurfaces, surface_keys


@dataclass(frozen=True)
class MutationPoint:
    location: str
    parameter: str
    baseline_value: str
    basis: str


def _private_field(name: str) -> bool:
    return is_sensitive_name(name) or bool(
        re.search(
            r"signature|password|token|secret|cookie|api.?key"
            r"|^(?:sig|key|pwd|otp|pin|awsaccesskeyid)$",
            name,
            re.I,
        )
    )


def validate_download_url(url: str) -> None:
    """Validate a public download URL before it enters a model-visible contract."""
    error = "A credential-free, unambiguous observed HTTP(S) URL is required"
    if (
        not isinstance(url, str)
        or not 1 <= len(url) <= 8192
        or re.search(r"[\x00-\x20\x7f\\#]|%(?![0-9a-fA-F]{2})", url)
    ):
        raise ValueError(error)
    try:
        parsed = urlsplit(url)
        port = parsed.port
        pairs = parse_qsl(parsed.query, keep_blank_values=True, errors="strict")
        segments = parsed.path.split("/")
        decoded = [unquote(segment, errors="strict") for segment in segments]
    except ValueError:
        raise ValueError(error) from None
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port == 0
        or not re.fullmatch(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]+)?", parsed.netloc)
        or ";" in parsed.query
        or any(
            part in {".", ".."} or re.search(r"[/\\;?#%\x00-\x1f\x7f]", part) for part in decoded
        )
        or any(_private_field(part.split("=", 1)[0]) for part in decoded)
        or any(
            _private_field(name)
            or not re.fullmatch(r"[A-Za-z0-9_.\[\]-]+", name)
            or re.search(r"[\x00-\x1f\x7f%]", value)
            for name, value in pairs
        )
    ):
        raise ValueError(error)


def inspect_download_url(url: str) -> tuple[MutationPoint, ...]:
    """Return possible file selectors from an observed download URL."""
    validate_download_url(url)
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    segments = parsed.path.split("/")
    decoded = [unquote(segment) for segment in segments]
    result: list[MutationPoint] = []
    counts = Counter(name for name, _ in pairs)
    for name, value in pairs:
        if value and counts[name] == 1:
            if re.search(r"\.[A-Za-z0-9]{1,10}$", value):
                basis = "filename-shaped value"
            elif "/" in value or "\\" in value:
                basis = "path-shaped value"
            else:
                basis = "observed query value"
            result.append(MutationPoint("query", name, value, basis))
    result.sort(
        key=lambda point: {
            "filename-shaped value": 0,
            "path-shaped value": 1,
            "observed query value": 2,
        }[point.basis]
    )
    segment_counts = Counter(decoded)
    for index, value in enumerate(segments):
        if not value or segment_counts[decoded[index]] != 1:
            continue
        if index >= len(segments) - 2 and ("." in decoded[index] or decoded[index].isdigit()):
            result.append(MutationPoint("path_segment", value, value, "terminal path value"))
    return tuple(result)


def file_download_find_candidates_tool(
    store: TransactionStore, coverage: VerifiedDownloadSurfaces | None = None
) -> ToolSpec:
    """Find actual downloads in same-worker HTTP evidence, without exposing file values."""

    def find(arguments: dict, context: ToolContext) -> ToolOutput:
        from .observed import is_download_response

        ids = arguments.get("transaction_ids")
        if (
            set(arguments) != {"transaction_ids"}
            or not isinstance(ids, list)
            or not 1 <= len(ids) <= 50
            or any(not isinstance(cid, str) or cid not in context.evidence_ids for cid in ids)
            or len(set(ids)) != len(ids)
        ):
            return ToolOutput("Use 1..50 distinct same-run HTTP transaction IDs", is_error=True)
        candidates = []
        rejected = []
        for cid in ids:
            record = store.get(context.run_id, cid)
            if record is None or record.get("run_id") != context.run_id:
                return ToolOutput("Unknown same-run HTTP transaction", is_error=True)
            if not is_download_response(record):
                response = record.get("response") or {}
                rejected.append(
                    {
                        "transaction_id": cid,
                        "status": response.get("status"),
                        "reason": "not_successful_get_download",
                    }
                )
                continue
            try:
                points = inspect_download_url(record["request"]["url"])
            except (KeyError, TypeError, ValueError):
                rejected.append({"transaction_id": cid, "reason": "uninspectable_download_url"})
                continue
            available = [
                p for p in points
                if coverage is None
                or not coverage.covered(
                    store, context.run_id, *surface_keys(record, p.location, p.parameter)
                )
            ]
            if points and not available:
                rejected.append(
                    {"transaction_id": cid, "reason": "equivalent_surface_already_verified"}
                )
            elif available:
                candidates.append(
                    {
                        "baseline_transaction_id": cid,
                        "possible_inputs": [
                            {
                                "location": p.location,
                                "parameter": p.parameter if p.location == "query" else None,
                                "path_segment_index": (
                                    urlsplit(record["request"]["url"])
                                    .path.split("/")
                                    .index(p.parameter)
                                    if p.location == "path_segment"
                                    else None
                                ),
                                "basis": p.basis,
                            }
                            for p in available
                        ],
                        "confirmed_selector": False,
                    }
                )
            else:
                rejected.append(
                    {"transaction_id": cid, "reason": "no_file_selector_in_observed_url"}
                )
        return ToolOutput(
            json.dumps({"candidates": candidates, "rejected": rejected}, ensure_ascii=False)
        )

    return ToolSpec(
        name="file_download_find_candidates",
        description=load_prompt("tools/file_download_find_candidates/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "transaction_ids": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 50,
                    "uniqueItems": True,
                    "items": {"type": "string"},
                }
            },
            "required": ["transaction_ids"],
            "additionalProperties": False,
        },
        handler=find,
    )
