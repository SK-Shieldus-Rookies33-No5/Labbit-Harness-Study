"""저장된 HTTP와 HTML에서 XSS 입력 후보를 수동 요청 없이 추출한다."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, is_sensitive_name
from base_harness.tools.builtin.common.http import READ_METHODS, WRITE_METHODS
from base_harness.tools.transactions import Record, TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

_SENSITIVE = re.compile(
    r"(?:csrf|token|passw|secret|auth|session|api.?key|cookie"
    r"|(?:^|[_.\[-])(?:pwd|otp|pin)(?:$|[_.\]-]))",
    re.I,
)
_SAFE_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}\Z")
_PRIVATE_TYPES = {"hidden", "password", "file"}
_IGNORED_TYPES = {"submit", "button", "reset", "image"}
_MAX_CANDIDATES = 50
_MAX_HTML_CHARS = 128_000
_UNSAFE_URL = re.compile(r"[\x00-\x20\x7f\\]")


def _resolve(raw: str, base: str = "") -> str | None:
    """모호한 authority와 경로 자격 증명을 제외한 절대 HTTP URL을 만든다."""
    if not isinstance(raw, str) or _UNSAFE_URL.search(raw) or raw.startswith("///"):
        return None
    try:
        ref = urlsplit(raw)
        if (ref.scheme or raw.startswith("//")) and not ref.netloc:
            return None
        parts = urlsplit(urljoin(base, raw))
        host = parts.hostname
        if parts.scheme not in {"http", "https"} or not host or parts.username is not None:
            return None
        # An authority must end at the hostname (or IPv6 bracket) and optional port.
        if not re.fullmatch(r"(?:\[[^\]]+\]|[\w.-]+)(?::[0-9]+)?", parts.netloc):
            return None
        if parts.netloc.startswith("[") and ":" not in host:
            return None
        default_port = 443 if parts.scheme == "https" else 80
        authority = f"[{host}]" if ":" in host else host
        port = parts.port
        if port is not None and port != default_port:
            authority += f":{port}"
        path = parts.path or "/"
        decoded_path = unquote(path)
        if ";" in decoded_path or "\\" in decoded_path:
            return None
        return urlunsplit((parts.scheme, authority, path, parts.query, ""))
    except ValueError:
        return None


def _target(url: str) -> tuple[str, list[str]]:
    parts = urlsplit(url)
    names = [name for name, _ in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")), names


def _header(record: Record, section: str, name: str) -> str:
    for item in (record.get(section) or {}).get("headers") or []:
        if isinstance(item, dict) and str(item.get("name", "")).lower() == name:
            value = item.get("value")
            return value.split(";", 1)[0].strip().lower() if isinstance(value, str) else ""
    return ""


class _HtmlInputs(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_href: str | None = None
        self.form: list[tuple[str, bool]] | None = None
        self.targets: list[tuple[str, str, str, list[tuple[str, bool]]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(reversed(attrs))  # HTML keeps the first occurrence of an attribute.
        if tag == "base" and "href" in values and self.base_href is None:
            self.base_href = values["href"] or ""
        elif tag == "form":
            method = (values.get("method") or "GET").strip().upper()
            self.form = None
            if method in {"GET", "POST"}:
                self.form = []
                self.targets.append(
                    (method, values.get("action") or self.base_url, "html_form", self.form)
                )
        elif tag in {"input", "textarea", "select"} and self.form is not None:
            name = values.get("name")
            kind = (values.get("type") or "text").strip().lower()
            autocomplete = (values.get("autocomplete") or "").lower().split()
            private = kind in _PRIVATE_TYPES or any(
                t.startswith("cc-") or t in {"current-password", "new-password", "one-time-code"}
                for t in autocomplete
            )
            if (
                name
                and kind not in _IGNORED_TYPES
                and "disabled" not in values
                and "form" not in values
            ):
                self.form.append((name, private))
        elif tag == "a" and values.get("href"):
            self.targets.append(("GET", values["href"], "html_link", []))

    def inputs(self, *, complete: bool) -> Iterator[tuple[str, str, str, str, str]]:
        # Resolve after parsing so even links preceding the first base use its origin.
        base = self.base_url if complete else ""
        if self.base_href is not None:
            base = _resolve(self.base_href, self.base_url) or ""
        origin = urlsplit(self.base_url)[:2]
        for method, raw, source, fields in self.targets:
            resolved = _resolve(raw, base)
            if resolved is None or urlsplit(resolved)[:2] != origin:
                continue
            url, names = _target(resolved)
            for name in names:
                yield method, url, "query", name, source
            for name, private in fields:
                location = "query" if method == "GET" else "form_body"
                yield method, url, location, name, "private_control" if private else source

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.form = None

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)


def _observed_request(
    record: Record, method: str, url: str
) -> list[tuple[str, str, str, str, str]]:
    request = record.get("request") or {}
    clean_url, names = _target(url)
    found = [(method, clean_url, "query", name, "request") for name in names]
    captured = request.get("body") or {}
    body = captured.get("text")
    if (
        captured.get("state") != "captured"
        or captured.get("truncated") is not False
        or not isinstance(body, str)
        or not body
    ):
        return found
    media_type = _header(record, "request", "content-type")
    if media_type == "application/json":
        try:
            document = json.loads(body)
        except (ValueError, RecursionError):
            return found
        if isinstance(document, dict):
            found.extend(
                (method, clean_url, "json_body", name, "request")
                for name in document
                if isinstance(name, str)
            )
    elif media_type == "application/x-www-form-urlencoded":
        found.extend(
            (method, clean_url, "form_body", name, "request")
            for name, _ in parse_qsl(body, keep_blank_values=True)
        )
    return found


def xss_discover_inputs_tool(store: TransactionStore) -> ToolSpec:
    """같은 실행의 성공한 HTTP 기록에서 입력 후보만 반환한다."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids: list[str] = arguments["response_call_ids"]
        if any(call_id not in context.evidence_ids for call_id in ids):
            return ToolOutput("Use successful HTTP calls from this run only", is_error=True)
        records: dict[str, Record] = {}
        secrets: set[str] = set()
        issues: list[str] = []
        for call_id in ids:
            record = store.get(context.run_id, call_id)
            if record is None:
                return ToolOutput("HTTP transaction not found in this run", is_error=True)
            response = record.get("response") or {}
            execution = record.get("execution") or {}
            if (
                not isinstance(response.get("status"), int)
                or not 200 <= response["status"] < 300
                or execution.get("error")
                or execution.get("timeout")
            ):
                issues.append(f"{call_id}: response unavailable or unsuccessful")
                continue
            try:
                secrets.update(harvest_record_secrets([record], min_length=4))
            except (RecursionError, ValueError):
                issues.append(f"{call_id}: cannot inspect stored fields")
                continue
            records[call_id] = record

        candidates: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        private_controls: set[tuple[str, str, str, str]] = set()
        skipped_sensitive = 0
        for call_id, record in records.items():
            request = record.get("request") or {}
            raw_method = request.get("method", "GET")
            method = (
                raw_method.strip().upper()
                if isinstance(raw_method, str) and raw_method.isascii()
                else ""
            )
            doc_url = _resolve(request.get("url", ""))
            if doc_url is None or method not in (*READ_METHODS, *WRITE_METHODS):
                issues.append(f"{call_id}: invalid request URL or method")
                continue
            found = _observed_request(record, method, doc_url)
            request_body = request.get("body") or {}
            if (
                request_body
                and request_body.get("state") != "not_applicable"
                and (
                    request_body.get("state") != "captured"
                    or request_body.get("truncated") is not False
                    or not isinstance(request_body.get("text"), str)
                )
            ):
                issues.append(f"{call_id}: request body incomplete")
            body = record["response"].get("body") or {}
            if _header(record, "response", "content-type") == "text/html":
                if (
                    body.get("state") != "captured"
                    or body.get("truncated") is not False
                    or not isinstance(body.get("text"), str)
                ):
                    issues.append(f"{call_id}: HTML body incomplete")
                else:
                    html = body["text"]
                    complete = len(html) <= _MAX_HTML_CHARS
                    if not complete:
                        issues.append(f"{call_id}: HTML analysis capped")
                        html = html[:_MAX_HTML_CHARS]
                    parser = _HtmlInputs(doc_url)
                    try:
                        parser.feed(html)
                        parser.close()
                    except ValueError:
                        issues.append(f"{call_id}: HTML parse failed")
                    else:
                        found.extend(parser.inputs(complete=complete))
            for method, url, location, name, source in found:
                key = (method, url, location, name)
                if source == "private_control":
                    private_controls.add(key)
                    continue
                decoded_url = unquote(url)
                if (
                    not _SAFE_PARAMETER.fullmatch(name)
                    or _SENSITIVE.search(name)
                    or is_sensitive_name(name)
                    or any(s in name or s in decoded_url for s in secrets)
                ):
                    skipped_sensitive += 1
                    continue
                if key not in candidates:
                    candidates[key] = {
                        "method": method,
                        "url": url,
                        "location": location,
                        "parameter": name,
                        "requires_approval": method not in READ_METHODS,
                        "observed_in": [],
                        "evidence_call_ids": [],
                    }
                item = candidates[key]
                if source not in item["observed_in"]:
                    item["observed_in"].append(source)
                if call_id not in item["evidence_call_ids"]:
                    item["evidence_call_ids"].append(call_id)

        for key in private_controls:
            if candidates.pop(key, None) is not None:
                skipped_sensitive += 1
        all_candidates = list(candidates.values())
        observed = sum("request" in item["observed_in"] for item in all_candidates)
        discovered = sum("request" not in item["observed_in"] for item in all_candidates)
        return ToolOutput(
            json.dumps(
                {
                    "source_kind": "stored_http_transactions",
                    "analysis_status": "partial" if issues else "completed",
                    "input_call_ids": ids,
                    "candidate_count": len(all_candidates),
                    "observed_request_candidates": observed,
                    "additional_html_candidates": discovered,
                    "candidates": all_candidates[:_MAX_CANDIDATES],
                    "candidate_list_capped": len(all_candidates) > _MAX_CANDIDATES,
                    "skipped_sensitive_inputs": skipped_sensitive,
                    "issues": issues,
                    "xss_verdict": "REVIEW",
                    "interpretation": (
                        "Input locations only; no reflection or XSS execution verdict"
                    ),
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        name="xss_discover_inputs",
        description=load_prompt("tools/xss_discover_inputs/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "response_call_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "minItems": 1,
                    "maxItems": 10,
                    "uniqueItems": True,
                }
            },
            "required": ["response_call_ids"],
            "additionalProperties": False,
        },
        handler=handler,
    )
