#!/usr/bin/env python3
"""Synthetic prompt-cache probe for Responses-API providers (Mythos Iter3 S1 Step 0).

Six default request shapes, each measured with two requests:

- V_POS  positive control: req2 repeats req1 exactly (P + T1 twice, V0 wire shape); any
         provider whose cache the probe can observe must report PREFIX_HIT here, otherwise
         the COLD/SYSTEM_ONLY verdicts of the other variants are inconclusive
- V0  one user item, one string "P + T"                        (today's wire shape, baseline)
- V1  one user item, content: [input_text P, input_text T]     (content-part boundary)
- V2  two user items, P then T                                 (input-item boundary)
- V3  V0 + prompt_cache_key                                    (routing key alone)
- V4  append-only ledger: req2 grows P by a chunk C and keeps boundaries at the old end (P)
      and the new end (P + C); shape is parts (default) or items (--v4-shape)

Two additional shapes can be selected with --variants:

- V5  V0 with unrelated, separately salted requests between the measured requests
- V6  req1 = [system, user P]; req2 appends a synthetic assistant reply and a user update

The measured V5 and V6 requests stand for the replayed planner conversation, so their input
items are written as the production client writes them (`ResponsesAdapter.payload`): every
message item carries `"type": "message"`, which strict servers such as vLLM require on a
multi-turn input (BUG-13). The V5 churn requests are sent between them to the same server, so
they are typed too (shape V5_CHURN: V0 content, typed items); a strict server would otherwise
reject them and the V5 pair would not be interleaved. V_POS and V0..V4 keep the untyped items
their recorded measurements were taken with.

Every request text is synthetic and deterministic apart from a per-variant salt placed at the
very start of the system prompt, so no variant (and no earlier probe run) can warm another
variant's cache. No run data, prompt file or secret ever enters a payload. The API key is read
from the environment variable the provider file names, is sent only in the Authorization header
and is never printed; any provider text echoed on error is redacted. Output names the endpoint
only by its origin (scheme://host[:port]): a provider URL can carry a credential in its userinfo,
path or query, and a dry run, which never reads the key, could not redact it.

Verdict per variant (token shares are estimated from the character shares of req2):

- PREFIX_HIT   req2_cached >= system_est + 0.5 * prefix_est  (the stable user prefix was reused)
- SYSTEM_ONLY  req2_cached >= 0.5 * system_est                (only the system prefix was reused)
- COLD         below that
- NO_USAGE     no cached_tokens counter in the response
- HTTP_400 / HTTP_422  the provider rejected this variant's request (an unsupported content
               shape or parameter); recorded for this variant only, later variants still run
- ERROR        the request failed (transport, 5xx, non-JSON body), or an auth, billing, model
               or quota error (401, 403, 404, 429) that stops the run: later variants are
               recorded as ERROR with a "skipped:" note and are not sent

prefix_est is the share of P (for V4: P, the old end of the grown ledger).

Usage:

    uv run python script/probe_prompt_cache.py \
        --provider-file providers/openai-gpt-6.2-sol.json --dry-run
    uv run python script/probe_prompt_cache.py \
        --provider-file providers/basalt-qwen4.json --variants V0,V1,V2 --json

Every live run also reports whether its verdicts can be trusted: top-level `"conclusive"` in
`--json` output and a closing `Conclusive: yes|no|n/a` line under the table. It is true when
V_POS ran and reported PREFIX_HIT, false when V_POS was requested and reported anything else
(SYSTEM_ONLY, COLD, NO_USAGE, HTTP_4xx, ERROR, including "skipped:"), and null (n/a) when
--variants left V_POS out. It never changes the exit code. A dry run sends nothing and has no
such field.

Exit codes: 0 every requested variant measured (or dry-run valid), 1 a request failed or was
rejected (ERROR, HTTP_400, HTTP_422), 2 bad arguments, provider file or payload validation,
3 every request answered but at least one variant had no cached_tokens counter (NO_USAGE).
A run with both a failure and NO_USAGE exits 1.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import re
import sys
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, TextIO
from urllib.parse import urlsplit

import httpx

from base_harness.config import ModelConfig, parse_model_config, validate_prompt_cache_key
from base_harness.errors import ConfigError

POSITIVE_CONTROL = "V_POS"
DEFAULT_VARIANTS = (POSITIVE_CONTROL, "V0", "V1", "V2", "V3", "V4")
VARIANTS = (*DEFAULT_VARIANTS, "V5", "V6")
TRANSCRIPT_REPLY = "OK"
# The unmeasured filler requests V5 sends between its measured pair: V0 content, typed items.
CHURN_SHAPE = "V5_CHURN"
# Shapes whose message items carry the production wire type (see the module docstring).
TYPED_VARIANTS = frozenset({"V5", "V6", CHURN_SHAPE})
DEFAULT_CHURN_REQUESTS = 4
V4_SHAPES = ("parts", "items")

# Approximate sizes (about 4 characters per token for the English-like filler below).
SYSTEM_CHARS = 16_000  # ~4K tokens
PREFIX_CHARS = 24_000  # ~6K tokens
TAIL_CHARS = 2_000  # ~500 tokens
GROWTH_CHARS = 4_000  # ~1K tokens, V4 only

DEFAULT_MAX_OUTPUT_TOKENS = 16  # the smallest value the Responses API accepts
DEFAULT_GAP_S = 2.0
HTTP_ERROR_PREVIEW = 300
DRY_RUN_API_KEY = "dry-run-placeholder"
UNPARSEABLE_ORIGIN = "[unparseable endpoint]"
_SAFE_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*")
_SAFE_HOST = re.compile(r"[A-Za-z0-9._:-]+")  # DNS name, IPv4 or bracket-stripped IPv6

_WORDS = (
    "alpha", "basin", "cobalt", "delta", "ember", "fjord", "garnet", "harbor", "indigo",
    "juniper", "kestrel", "lumen", "meadow", "nimbus", "onyx", "prairie", "quartz", "raven",
    "sierra", "tundra", "umber", "vertex", "willow", "xenon", "yarrow", "zephyr", "anchor",
    "beacon", "canyon", "dune", "estuary", "falcon", "glacier", "heron", "island", "jasper",
    "kelp", "lagoon", "mesa", "nectar", "orchid", "pebble", "quill", "ridge", "spruce",
    "thicket", "upland", "valley", "wharf", "yonder",
)  # fmt: skip


def synthetic_text(label: str, chars: int, seed: int) -> str:
    """Deterministic filler of exactly 'chars' characters (seeded LCG over a fixed word list).

    Lines are numbered and tagged with 'label' so different blocks never share long runs.
    """
    if chars <= 0:
        raise ValueError("chars must be positive")
    state = seed & 0x7FFFFFFF
    lines: list[str] = []
    total = 0
    number = 0
    while total < chars:
        number += 1
        words = []
        for _ in range(12):
            state = (1103515245 * state + 12345) & 0x7FFFFFFF
            words.append(_WORDS[(state >> 8) % len(_WORDS)])
        line = f"[{label} {number:04d}] " + " ".join(words) + ".\n"
        lines.append(line)
        total += len(line)
    return "".join(lines)[:chars]


@dataclass(frozen=True, slots=True)
class ProbeTexts:
    """All synthetic text of one variant. 'salt' keeps variants and runs cache-isolated."""

    salt: str
    system: str
    prefix: str  # P
    tail1: str  # T1
    tail2: str  # T2
    growth: str  # C (V4 only)


def build_texts(salt: str) -> ProbeTexts:
    if not salt or not salt.isascii() or not salt.replace("-", "").isalnum():
        raise ValueError("salt must be a nonempty ASCII string of letters, digits or '-'")
    header = (
        f"probe-salt: {salt}\n"
        "You are a synthetic prompt-cache probe. The text below is filler with no meaning. "
        "Reply with the single word OK.\n"
    )
    system = header + synthetic_text("sys", SYSTEM_CHARS - len(header), seed=11)
    return ProbeTexts(
        salt=salt,
        system=system,
        prefix="## stable prefix\n" + synthetic_text("pre", PREFIX_CHARS, seed=23),
        tail1="## tail one\n" + synthetic_text("ta1", TAIL_CHARS, seed=37),
        tail2="## tail two\n" + synthetic_text("tb2", TAIL_CHARS, seed=41),
        growth="## appended chunk\n" + synthetic_text("grw", GROWTH_CHARS, seed=53),
    )


def user_segments(variant: str, texts: ProbeTexts, request: int) -> list[str]:
    """The user text of request 1 or 2, split at the variant's cache boundaries."""
    if request not in (1, 2):
        raise ValueError("request must be 1 or 2")
    if variant == POSITIVE_CONTROL:
        return [texts.prefix + texts.tail1]  # req2 repeats req1 byte for byte
    tail = texts.tail1 if request == 1 else texts.tail2
    if variant in {"V0", "V3", "V5", CHURN_SHAPE}:
        return [texts.prefix + tail]
    if variant == "V6":
        return [texts.prefix] if request == 1 else [texts.prefix, texts.tail2]
    if variant in {"V1", "V2"}:
        return [texts.prefix, tail]
    if variant == "V4":
        if request == 1:
            return [texts.prefix, tail]
        return [texts.prefix, texts.growth, tail]
    raise ValueError(f"unknown variant {variant!r}")


def expected_user_text(variant: str, texts: ProbeTexts, request: int) -> str:
    """The V0-equivalent single string every shape must concatenate to."""
    if variant == POSITIVE_CONTROL:
        return texts.prefix + texts.tail1
    if variant == "V6" and request == 1:
        return texts.prefix
    tail = texts.tail1 if request == 1 else texts.tail2
    if variant == "V4" and request == 2:
        return texts.prefix + texts.growth + tail
    return texts.prefix + tail


def cache_key_for(texts: ProbeTexts) -> str:
    return validate_prompt_cache_key(f"bh-probe-{texts.salt}"[:64])


def message_item(variant: str, role: str, content: Any) -> dict[str, Any]:
    """One input message item; typed as ResponsesAdapter.payload types it for TYPED_VARIANTS."""
    item = {"role": role, "content": content}
    return {"type": "message", **item} if variant in TYPED_VARIANTS else item


def build_payload(
    variant: str,
    texts: ProbeTexts,
    request: int,
    config: ModelConfig,
    *,
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    v4_shape: str = "parts",
) -> dict[str, Any]:
    """One Responses request mirroring ResponsesAdapter.payload for a system + user turn."""
    if v4_shape not in V4_SHAPES:
        raise ValueError(f"v4_shape must be one of {V4_SHAPES}")
    segments = user_segments(variant, texts, request)
    items: list[dict[str, Any]] = [message_item(variant, "system", texts.system)]
    as_items = variant == "V2" or (variant == "V4" and v4_shape == "items")
    if len(segments) == 1:
        items.append(message_item(variant, "user", segments[0]))
    elif variant == "V6":
        items.extend([
            message_item(variant, "user", segments[0]),
            message_item(variant, "assistant", TRANSCRIPT_REPLY),
            message_item(variant, "user", segments[1]),
        ])
    elif as_items:
        items.extend({"role": "user", "content": segment} for segment in segments)
    else:
        items.append(
            {
                "role": "user",
                "content": [{"type": "input_text", "text": segment} for segment in segments],
            }
        )
    payload: dict[str, Any] = {
        "model": config.model,
        "input": items,
        "store": False,
        "max_output_tokens": max_output_tokens,
    }
    effort = config.reasoning_effort
    if effort:
        payload["reasoning"] = {"effort": effort}
    if effort == "none":
        payload["temperature"] = config.temperature
    if variant == "V3":
        payload["prompt_cache_key"] = cache_key_for(texts)
    return payload


def joined_user_text(payload: Mapping[str, Any]) -> str:
    """Concatenate every user text in wire order (strings and input_text parts alike)."""
    out: list[str] = []
    for item in payload["input"]:
        if item.get("role") != "user":
            continue
        content = item["content"]
        if isinstance(content, str):
            out.append(content)
        else:
            out.extend(part["text"] for part in content)
    return "".join(out)


def validate_payload(
    payload: Mapping[str, Any],
    variant: str,
    texts: ProbeTexts,
    request: int,
    *,
    secrets: Sequence[str] = (),
) -> list[str]:
    """Return the problems found in one payload (empty when it is well formed)."""
    problems: list[str] = []
    where = f"{variant} req{request}"
    try:
        wire = json.dumps(payload, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        return [f"{where}: not JSON serializable: {exc}"]
    if any(secret and _secret_pattern(secret).search(wire) for secret in secrets):
        problems.append(f"{where}: payload contains a secret value")
    items = payload.get("input")
    if not isinstance(items, list) or not items:
        return [*problems, f"{where}: input must be a nonempty list"]
    first = items[0]
    if first != message_item(variant, "system", texts.system):
        problems.append(f"{where}: first item must be the synthetic system message")
    elif not first["content"].startswith(f"probe-salt: {texts.salt}\n"):
        problems.append(f"{where}: system prompt must start with the salt")
    if ("prompt_cache_key" in payload) != (variant == "V3"):
        problems.append(f"{where}: prompt_cache_key must appear in V3 and only in V3")
    if payload.get("store") is not False:
        problems.append(f"{where}: store must be false")
    if variant == "V6":
        expected = [message_item(variant, "user", texts.prefix)]
        if request == 2:
            expected.extend([
                message_item(variant, "assistant", TRANSCRIPT_REPLY),
                message_item(variant, "user", texts.tail2),
            ])
        if items[1:] != expected:
            problems.append(f"{where}: unexpected transcript roles or content")
        return problems
    for item in items[1:]:
        if not isinstance(item, Mapping) or item.get("role") != "user":
            problems.append(f"{where}: only user items may follow the system item")
            continue
        if item.get("type") != ("message" if variant in TYPED_VARIANTS else None):
            problems.append(f"{where}: message item type differs from the variant's wire form")
        content = item.get("content")
        if isinstance(content, list):
            for part in content:
                if (
                    not isinstance(part, Mapping)
                    or set(part) != {"type", "text"}
                    or part["type"] != "input_text"
                    or not isinstance(part["text"], str)
                    or not part["text"]
                ):
                    problems.append(f"{where}: content parts must be nonempty input_text")
        elif not isinstance(content, str) or not content:
            problems.append(f"{where}: user content must be a nonempty string or parts")
    if not problems and joined_user_text(payload) != expected_user_text(variant, texts, request):
        problems.append(f"{where}: concatenated user text differs from the V0 string")
    return problems


@dataclass(frozen=True, slots=True)
class Usage:
    input_tokens: int | None
    cached_tokens: int | None


def _count(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def parse_usage(body: object) -> Usage:
    """Read Responses usage; falls back to chat-completions prompt_tokens names."""
    usage = body.get("usage") if isinstance(body, Mapping) else None
    if not isinstance(usage, Mapping):
        return Usage(None, None)
    input_tokens = _count(usage.get("input_tokens"))
    details = usage.get("input_tokens_details")
    if input_tokens is None:
        input_tokens = _count(usage.get("prompt_tokens"))
        details = usage.get("prompt_tokens_details")
    cached = _count(details.get("cached_tokens")) if isinstance(details, Mapping) else None
    return Usage(input_tokens, cached)


@dataclass(slots=True)
class VariantResult:
    variant: str
    req1_in: int | None = None
    req1_cached: int | None = None
    req2_in: int | None = None
    req2_cached: int | None = None
    req2_cache_pct: float | None = None
    system_est: int | None = None
    prefix_est: int | None = None
    verdict: str = "PENDING"
    notes: list[str] = field(default_factory=list)


def judge(result: VariantResult, texts: ProbeTexts) -> VariantResult:
    """Fill the estimates, req2_cache_pct and verdict from the measured counters."""
    if result.verdict == "ERROR":
        return result
    if result.req1_cached:
        result.notes.append("req1 already had cached tokens (cache was warm before req1)")
    if not result.req2_in or result.req2_cached is None:
        result.verdict = "NO_USAGE"
        return result
    total_chars = len(texts.system) + len(expected_user_text(result.variant, texts, 2))
    if result.variant == "V6":
        total_chars += len(TRANSCRIPT_REPLY)
    share = result.req2_in / total_chars
    result.system_est = round(len(texts.system) * share)
    result.prefix_est = round(len(texts.prefix) * share)
    result.req2_cache_pct = round(100.0 * result.req2_cached / result.req2_in, 1)
    if result.req2_cached >= result.system_est + 0.5 * result.prefix_est:
        result.verdict = "PREFIX_HIT"
    elif result.req2_cached >= 0.5 * result.system_est:
        result.verdict = "SYSTEM_ONLY"
    else:
        result.verdict = "COLD"
    if result.variant == POSITIVE_CONTROL and result.verdict != "PREFIX_HIT":
        result.notes.append(
            "positive control missed: an exact repeat of req1 did not reuse the user prefix, so "
            "COLD/SYSTEM_ONLY verdicts of the other variants are inconclusive"
        )
    return result


class ProbeHTTPError(Exception):
    def __init__(self, message: str, *, fatal: bool, status: int | None = None) -> None:
        super().__init__(message)
        self.fatal = fatal
        self.status = status


# The two-character JSON escapes (RFC 8259 section 7) by the character they stand for.
_JSON_SHORT_ESCAPES = {
    '"': '\\"', "\\": "\\\\", "/": "\\/",
    "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t",
}  # fmt: skip


def _hex4(code: int) -> str:
    """A pattern for ``\\uXXXX``: JSON allows either case in the hex digits."""
    return "\\\\u" + "".join(f"[{d}{d.upper()}]" if d.isalpha() else d for d in f"{code:04x}")


@functools.lru_cache(maxsize=8)
def _secret_pattern(secret: str) -> re.Pattern[str]:
    """Match a secret written raw or in any JSON string encoding.

    Each character may appear raw, as its two-character escape (``\\"``, ``\\\\``, ``\\/``, ...),
    or as a ``\\uXXXX`` escape in either case (a UTF-16 surrogate pair beyond the BMP). That covers
    Python's ``json.dumps`` with or without ``ensure_ascii``, serializers that escape ``/`` or
    ``<>&`` (PHP, Go), any mix of them, and a JSON body that is cut short or malformed, because
    the match needs no parse and no balanced quotes (Astra Iter5 R1 P2).
    """
    parts: list[str] = []
    for char in secret:
        forms = [re.escape(char)]
        if char in _JSON_SHORT_ESCAPES:
            forms.append(re.escape(_JSON_SHORT_ESCAPES[char]))
        code = ord(char)
        if code > 0xFFFF:
            high, low = divmod(code - 0x10000, 0x400)
            forms.append(_hex4(0xD800 + high) + _hex4(0xDC00 + low))
        else:
            forms.append(_hex4(code))
        parts.append("(?:" + "|".join(forms) + ")")
    return re.compile("".join(parts))


def redact(text: str, secrets: Sequence[str]) -> str:
    """Replace every whole occurrence of a secret, raw or JSON-escaped.

    A provider that echoes the key inside a JSON error body writes it escaped (``\\"`` for a
    quote, ``\\\\`` for a backslash, ``\\u00e9`` for a non-ASCII character); replacing only the raw
    form would leave that encoding, which decodes back to the key, in the output.

    Apply it to complete text before any truncation: a cut that splits a secret leaves a prefix
    that no longer matches and would escape redaction.
    """
    for secret in secrets:
        if secret:
            text = _secret_pattern(secret).sub("[REDACTED]", text)
    return text


def redact_tree(value: Any, secrets: Sequence[str]) -> Any:
    """Redact every string in a JSON-like value before it is serialized.

    Redacting the serialized text alone misses a secret whose JSON encoding differs from its raw
    form (an escaped quote, backslash or non-ASCII character).
    """
    if isinstance(value, str):
        return redact(value, secrets)
    if isinstance(value, Mapping):
        return {key: redact_tree(item, secrets) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [redact_tree(item, secrets) for item in value]
    return value


def endpoint_origin(base_url: str) -> str:
    """The display-safe part of a provider URL: ``scheme://host[:port]``.

    Userinfo, path, query and fragment are dropped rather than redacted, because redaction
    needs the secret's value and a dry run never reads it (Astra Iter4 R2 finding 4). A URL
    without a recognizable scheme and host yields a fixed placeholder, never the input.
    """
    try:
        parts = urlsplit(base_url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return UNPARSEABLE_ORIGIN
    scheme = parts.scheme.lower()
    if not (host and _SAFE_SCHEME.fullmatch(scheme) and _SAFE_HOST.fullmatch(host)):
        return UNPARSEABLE_ORIGIN
    if ":" in host:  # IPv6 literal: urlsplit strips the brackets
        host = f"[{host}]"
    return f"{scheme}://{host}" + (f":{port}" if port is not None else "")


def responses_url(base_url: str) -> str:
    return base_url.rstrip("/") + "/responses"


# Client errors that will repeat for every later request (auth, billing, bad model, quota).
_FATAL_STATUS = frozenset({401, 403, 404, 429})
# Client errors about one request's shape or parameter (V1 content parts, V3 prompt_cache_key):
# recorded for that variant only, so one unsupported shape cannot hide the others.
_VARIANT_LOCAL_STATUS = frozenset({400, 422})
MEASURED_VERDICTS = frozenset({"PREFIX_HIT", "SYSTEM_ONLY", "COLD"})


def post_response(
    client: httpx.Client, config: ModelConfig, payload: Mapping[str, Any]
) -> dict[str, Any]:
    """POST one request and return the decoded JSON body; never echoes the key."""
    secrets = (config.api_key,)
    try:
        response = client.post(
            responses_url(config.base_url),
            json=payload,
            headers={"Authorization": f"Bearer {config.api_key}"},
            timeout=config.timeout_s,
        )
    except httpx.HTTPError as exc:
        raise ProbeHTTPError(
            redact(f"transport error: {type(exc).__name__}: {exc}", secrets), fatal=False
        ) from None
    if response.status_code >= 400:
        # Redact the whole body first, then cut the preview (Astra Iter4 finding 5); redact
        # matches JSON-escaped echoes too, also in a truncated body (Astra Iter5 R1 P2).
        text = redact(response.text, secrets)[:HTTP_ERROR_PREVIEW]
        raise ProbeHTTPError(
            f"HTTP {response.status_code}: {text}",
            fatal=response.status_code in _FATAL_STATUS,
            status=response.status_code,
        )
    try:
        body = response.json()
    except ValueError:
        raise ProbeHTTPError("response body is not JSON", fatal=False) from None
    if not isinstance(body, dict):
        raise ProbeHTTPError("response body is not a JSON object", fatal=False)
    return body


def request_sequence(
    variant: str, texts: ProbeTexts, churn_requests: int, churn_chars: int
) -> Iterator[tuple[str, ProbeTexts, int]]:
    """Yield measured requests and, for V5, intervening typed filler requests (CHURN_SHAPE)."""
    yield variant, texts, 1
    if variant == "V5":
        for index in range(churn_requests):
            salt = f"{texts.salt}-churn-{index}"
            churn = ProbeTexts(
                salt=salt, system=f"probe-salt: {salt}\nReply with OK.",
                prefix=synthetic_text("churn", churn_chars, seed=index),
                tail1="", tail2="", growth="",
            )
            yield CHURN_SHAPE, churn, 1
    yield variant, texts, 2


def run_variant(
    variant: str,
    texts: ProbeTexts,
    config: ModelConfig,
    send: Callable[[Mapping[str, Any]], dict[str, Any]],
    *,
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    v4_shape: str = "parts",
    gap_s: float = DEFAULT_GAP_S,
    sleep: Callable[[float], None] = time.sleep,
    churn_requests: int = DEFAULT_CHURN_REQUESTS,
    churn_chars: int = PREFIX_CHARS,
) -> VariantResult:
    result = VariantResult(variant)
    for shape, sample, request in request_sequence(variant, texts, churn_requests, churn_chars):
        payload = build_payload(
            shape, sample, request, config, max_output_tokens=max_output_tokens, v4_shape=v4_shape
        )
        body = send(payload)
        if shape != variant:
            continue
        usage = parse_usage(body)
        if request == 1:
            result.req1_in, result.req1_cached = usage.input_tokens, usage.cached_tokens
            if gap_s > 0:
                sleep(gap_s)
        else:
            result.req2_in, result.req2_cached = usage.input_tokens, usage.cached_tokens
    return judge(result, texts)


def failure_result(variant: str, exc: ProbeHTTPError, secrets: Sequence[str]) -> VariantResult:
    """The result of a variant whose request failed; the note is the redacted error preview."""
    message = redact(str(exc), secrets)
    if exc.status in _VARIANT_LOCAL_STATUS:
        return VariantResult(
            variant,
            verdict=f"HTTP_{exc.status}",
            notes=[message, "rejected for this variant only; later variants still run"],
        )
    return VariantResult(variant, verdict="ERROR", notes=[message])


def exit_code(results: Sequence[VariantResult]) -> int:
    """0 every variant measured, 1 any request failed or was rejected, 3 only NO_USAGE."""
    verdicts = {result.verdict for result in results}
    if verdicts - MEASURED_VERDICTS - {"NO_USAGE"}:
        return 1
    if "NO_USAGE" in verdicts:
        return 3
    return 0


def conclusive(results: Sequence[VariantResult]) -> bool | None:
    """Whether the positive control proved the cache observable; None when V_POS was not run."""
    controls = [result for result in results if result.variant == POSITIVE_CONTROL]
    if not controls:
        return None
    return all(result.verdict == "PREFIX_HIT" for result in controls)


def conclusive_text(value: bool | None) -> str:
    return "n/a" if value is None else "yes" if value else "no"


def new_salt() -> str:
    return uuid.uuid4().hex[:16]


def variant_salt(run_salt: str, variant: str) -> str:
    return f"{run_salt}-{variant.lower().replace('_', '-')}"


def parse_variants(value: str) -> list[str]:
    names = [name.strip().upper() for name in value.split(",") if name.strip()]
    unknown = [name for name in names if name not in VARIANTS]
    if not names or unknown:
        raise argparse.ArgumentTypeError(
            f"variants must be a comma list of {','.join(VARIANTS)}; got {value!r}"
        )
    return list(dict.fromkeys(names))


COLUMNS = (
    "variant", "req1_in", "req1_cached", "req2_in", "req2_cached", "req2_cache_pct", "verdict",
)  # fmt: skip


def format_table(results: Sequence[VariantResult]) -> str:
    def cell(value: object) -> str:
        if value is None:
            return "-"
        if isinstance(value, float):
            return f"{value:.1f}%"
        return str(value)

    rows = [[cell(getattr(result, name)) for name in COLUMNS] for result in results]
    widths = [max(len(name), *(len(row[i]) for row in rows)) for i, name in enumerate(COLUMNS)]
    lines = ["  ".join(name.ljust(widths[i]) for i, name in enumerate(COLUMNS)).rstrip()]
    lines.append("  ".join("-" * width for width in widths))
    lines.extend(
        "  ".join(row[i].ljust(widths[i]) for i in range(len(COLUMNS))).rstrip() for row in rows
    )
    lines.extend(f"{result.variant}: {note}" for result in results for note in result.notes)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Probe which request shapes let a Responses-API provider reuse a cached "
        "user prefix (synthetic content only)."
    )
    parser.add_argument("--provider-file", required=True, help="provider-1 JSON file")
    parser.add_argument(
        "--variants", type=parse_variants, default=list(DEFAULT_VARIANTS),
        help="comma-separated variants (V5 and V6 are opt-in)",
    )
    parser.add_argument("--churn-requests", type=int, default=DEFAULT_CHURN_REQUESTS,
                        help="unrelated requests between the V5 pair (default: 4)")
    parser.add_argument("--churn-chars", type=int, default=PREFIX_CHARS,
                        help="user filler characters per unrelated V5 request (default: 24000)")
    parser.add_argument(
        "--dry-run", action="store_true", help="build and validate every payload; no network"
    )
    parser.add_argument("--json", action="store_true", help="print one JSON document")
    parser.add_argument("--v4-shape", choices=V4_SHAPES, default="parts")
    parser.add_argument("--max-output-tokens", type=int, default=DEFAULT_MAX_OUTPUT_TOKENS)
    parser.add_argument(
        "--gap-s", type=float, default=DEFAULT_GAP_S, help="pause between req1 and req2 (s)"
    )
    parser.add_argument(
        "--salt", default=None, help="fixed run salt (default: random, which cache-isolates runs)"
    )
    return parser


def load_config(provider_file: str, env: Mapping[str, str], *, dry_run: bool) -> ModelConfig:
    try:
        with open(provider_file, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise ConfigError(f"provider file {provider_file} cannot be read: {exc.strerror}") from None
    # A dry run never reads the credential.
    override = DRY_RUN_API_KEY if dry_run else None
    config = parse_model_config(text, env, source=provider_file, api_key_override=override)
    if config.api_format != "openai_responses":
        raise ConfigError(
            f"provider file {provider_file}: api_format {config.api_format!r} is not a "
            "Responses-API provider"
        )
    return config


def _process_env() -> dict[str, str]:
    from dotenv import load_dotenv

    load_dotenv()  # an already exported variable wins
    return dict(os.environ)


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    client: httpx.Client | None = None,
    sleep: Callable[[float], None] = time.sleep,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    args = build_parser().parse_args(argv)
    if args.churn_requests < 0 or args.churn_chars < 1:
        print("error: --churn-requests must be >= 0 and --churn-chars must be >= 1", file=err)
        return 2
    if args.max_output_tokens < 16:
        print("error: --max-output-tokens must be >= 16", file=err)
        return 2
    if env is None:
        env = _process_env() if not args.dry_run else {}
    try:
        config = load_config(args.provider_file, env, dry_run=args.dry_run)
        run_salt = args.salt or new_salt()
        variant_texts = {v: build_texts(variant_salt(run_salt, v)) for v in args.variants}
    except (ConfigError, ValueError) as exc:
        # ConfigError text names the env variable, never its value.
        print(f"error: {exc}", file=err)
        return 2
    secrets = () if args.dry_run else (config.api_key,)

    problems: list[str] = []
    built = 0
    for variant, texts in variant_texts.items():
        for shape, sample, request in request_sequence(
            variant, texts, args.churn_requests, args.churn_chars
        ):
            payload = build_payload(
                shape,
                sample,
                request,
                config,
                max_output_tokens=args.max_output_tokens,
                v4_shape=args.v4_shape,
            )
            problems.extend(validate_payload(payload, shape, sample, request, secrets=secrets))
            built += 1
    if problems:
        for problem in problems:
            print(f"invalid payload: {problem}", file=err)
        return 2

    sample = next(iter(variant_texts.values()))
    meta = {
        "provider_file": args.provider_file,
        "endpoint_origin": endpoint_origin(config.base_url),
        "model": config.model,
        "reasoning_effort": config.reasoning_effort,
        "variants": list(args.variants),
        "v4_shape": args.v4_shape,
        "run_salt": run_salt,
        "payloads": built,
        "chars": {
            "system": len(sample.system),
            "prefix": len(sample.prefix),
            "tail": len(sample.tail1),
            "growth": len(sample.growth),
        },
    }
    if "V5" in variant_texts:
        meta.update(churn_requests=args.churn_requests, churn_chars=args.churn_chars)
    if args.dry_run:
        if args.json:
            print(json.dumps({**meta, "dry_run": True, "valid": True}, indent=2), file=out)
        else:
            print(
                f"dry-run: {built} payloads built and validated for {config.model} "
                f"at {meta['endpoint_origin']} "
                f"({','.join(args.variants)}); no request sent",
                file=out,
            )
        return 0

    owned = client is None
    http = client if client is not None else httpx.Client()
    results: list[VariantResult] = []
    abort: str | None = None
    try:
        for variant, texts in variant_texts.items():
            if abort is not None:
                results.append(VariantResult(variant, verdict="ERROR", notes=[f"skipped: {abort}"]))
                continue
            try:
                results.append(
                    run_variant(
                        variant,
                        texts,
                        config,
                        lambda payload: post_response(http, config, payload),
                        max_output_tokens=args.max_output_tokens,
                        v4_shape=args.v4_shape,
                        gap_s=args.gap_s,
                        sleep=sleep,
                        churn_requests=args.churn_requests,
                        churn_chars=args.churn_chars,
                    )
                )
            except ProbeHTTPError as exc:
                results.append(failure_result(variant, exc, secrets))
                if exc.fatal:
                    abort = results[-1].notes[0]
    finally:
        if owned:
            http.close()

    # The endpoint is printed only as its origin (Astra Iter4 R2 finding 4); notes carry
    # provider text that can echo the key. Redact the values, then the rendered text.
    settled = conclusive(results)
    if args.json:
        document = {
            **meta,
            "dry_run": False,
            "conclusive": settled,
            "results": [asdict(r) for r in results],
        }
        print(redact(json.dumps(redact_tree(document, secrets), indent=2), secrets), file=out)
    else:
        banner = f"model {config.model} at {meta['endpoint_origin']} (salt {run_salt})"
        print(redact(banner, secrets), file=out)
        print(redact(format_table(results), secrets), file=out)
        print(f"Conclusive: {conclusive_text(settled)}", file=out)
    return exit_code(results)


if __name__ == "__main__":
    raise SystemExit(main())
