"""Inspect an observed GET download URL without assuming site-specific parameter names."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import is_sensitive_name
from base_harness.types import ToolOutput, ToolSpec

_FILE_KEYS = re.compile(r"(?:file|path|name|attachment|document|object|key|(?:^|[_-])id$)", re.I)
_FILE_PARENTS = {"files", "attachments", "documents", "objects"}
_STATIC_SEGMENTS = {"download", "export", "content", "view", "preview"}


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
        if value and counts[name] == 1 and _FILE_KEYS.search(name):
            result.append(MutationPoint("query", name, value, "file-related query name"))
    segment_counts = Counter(decoded)
    for index, value in enumerate(segments):
        if (
            not value
            or decoded[index].lower() in _STATIC_SEGMENTS
            or segment_counts[decoded[index]] != 1
        ):
            continue
        parent = segments[index - 1].lower() if index else ""
        if parent in _FILE_PARENTS or ("." in value and index == len(segments) - 1):
            result.append(MutationPoint("path_segment", value, value, "file-like path segment"))
    return tuple(result)


def surface_tools(observed_urls: tuple[str, ...]) -> list[ToolSpec]:
    """Let the model inspect only URLs already observed by discovery."""
    observed_urls = tuple(observed_urls)
    if (
        not observed_urls
        or len(observed_urls) > 100
        or not all(isinstance(url, str) for url in observed_urls)
        or len(set(observed_urls)) != len(observed_urls)
    ):
        raise ValueError("Use 1..100 distinct observed download URLs")
    observations = {}
    for index, url in enumerate(observed_urls, start=1):
        points = inspect_download_url(url)
        segments = urlsplit(url).path.split("/")
        observations[f"download-{index}"] = [
            {
                "location": point.location,
                "parameter": point.parameter if point.location == "query" else None,
                "path_segment_index": (
                    segments.index(point.parameter) if point.location == "path_segment" else None
                ),
                "basis": point.basis,
            }
            for point in points
        ]

    def inspect(arguments, _context):
        observation_id = arguments.get("observation_id")
        if not isinstance(observation_id, str) or observation_id not in observations:
            return ToolOutput("Unknown download observation", is_error=True)
        return ToolOutput(
            json.dumps(
                {
                    "observation_id": observation_id,
                    "possible_inputs": observations[observation_id],
                    "confirmed_selector": False,
                }
            )
        )

    return [
        ToolSpec(
            name="file_download_inspect_request",
            description=load_prompt("tools/file_download_inspect_request/description.md"),
            parameters={
                "type": "object",
                "properties": {"observation_id": {"type": "string", "enum": list(observations)}},
                "required": ["observation_id"],
                "additionalProperties": False,
            },
            handler=inspect,
        )
    ]
