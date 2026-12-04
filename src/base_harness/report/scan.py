"""여러 실행을 하나의 보고서로 통합하며 증거의 실제 파일 위치를 확인한다."""

import hashlib
import json
import re
from dataclasses import replace
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from base_harness.redaction import public_record_digest, same_recorded_context
from base_harness.types import Finding, RunResult, ScanRequest, Verdict, to_jsonable
from base_harness.xss_browser_evidence import browser_requests_complete
from base_harness.xss_png_fixture import PNG_1X1_RGBA

from .json_reporter import JsonReporter
from .markdown_reporter import MarkdownReporter, _cell
from .summary import FAIL_TALLY_LABEL
from .writer import _stored_transactions


def _complete_original_get(record: dict) -> bool:
    request = record.get("request") or {}
    response = record.get("response") or {}
    execution = record.get("execution") or {}
    if not all(isinstance(value, dict) for value in (request, response, execution)):
        return False
    request_body = request.get("body") or {}
    body = response.get("body") or {}
    headers = response.get("headers") or []
    if (
        not isinstance(request_body, dict)
        or not isinstance(body, dict)
        or not isinstance(headers, list)
    ):
        return False
    media = [
        header.get("value", "").split(";", 1)[0].strip().lower()
        for header in headers
        if isinstance(header, dict)
        and isinstance(header.get("name"), str)
        and isinstance(header.get("value"), str)
        and header["name"].lower() == "content-type"
    ]
    return (
        "reference" not in record
        and request.get("method") == "GET"
        and request_body.get("state") == "not_applicable"
        and request_body.get("text") == ""
        and request_body.get("truncated") is False
        and type(response.get("status")) is int
        and 200 <= response["status"] < 300
        and response["status"] != 206
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and isinstance(body.get("text"), str)
        and media == ["text/html"]
        and not any(
            isinstance(header, dict)
            and isinstance(header.get("name"), str)
            and header["name"].lower() == "content-range"
            for header in headers
        )
        and execution.get("error") is None
        and execution.get("timeout") is False
        and execution.get("redirects") == []
    )


def _complete_original_post(record: dict) -> bool:
    """Accept only an original, complete form POST and HTML response."""
    request = record.get("request") or {}
    response = record.get("response") or {}
    execution = record.get("execution") or {}
    if not all(isinstance(part, dict) for part in (request, response, execution)):
        return False
    request_body = request.get("body") or {}
    response_body = response.get("body") or {}
    if not isinstance(request_body, dict) or not isinstance(response_body, dict):
        return False
    headers = request.get("headers") or []
    response_headers = response.get("headers") or []
    if not isinstance(headers, list) or not isinstance(response_headers, list):
        return False
    request_media = [
        item.get("value", "").split(";", 1)[0].strip().lower()
        for item in headers
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("value"), str)
        and item["name"].lower() == "content-type"
    ]
    response_media = [
        item.get("value", "").split(";", 1)[0].strip().lower()
        for item in response_headers
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("value"), str)
        and item["name"].lower() == "content-type"
    ]
    return (
        "reference" not in record
        and request.get("method") == "POST"
        and request_media == ["application/x-www-form-urlencoded"]
        and request_body.get("state") == "captured"
        and request_body.get("truncated") is False
        and isinstance(request_body.get("text"), str)
        and bool(request_body["text"])
        and type(response.get("status")) is int
        and 200 <= response["status"] < 300
        and response["status"] != 206
        and response_body.get("state") == "captured"
        and response_body.get("truncated") is False
        and isinstance(response_body.get("text"), str)
        and response_media == ["text/html"]
        and execution.get("error") is None
        and execution.get("timeout") is False
        and execution.get("redirects") == []
    )


class _InlineScriptText(HTMLParser):
    """Collect inline JavaScript for independent exported-evidence validation."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[str] = []
        self._current: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "script":
            return
        attributes = dict(attrs)
        script_type = (attributes.get("type") or "").strip().lower()
        self._current = (
            []
            if "src" not in attributes
            and script_type in {"", "text/javascript", "application/javascript"}
            else None
        )

    def handle_data(self, data: str) -> None:
        if self._current is not None:
            self._current.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._current is not None:
            self.scripts.append("".join(self._current))
            self._current = None


def _simple_script_string_sink(script: str, original: str) -> bool:
    """Mirror the supported flat-function sink without trusting verifier claims."""
    if any(token in script for token in ("//", "/*", "*/", "`", "\\", "<", ">")):
        return False
    function = re.compile(
        r"\bfunction\s+[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"\(\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"(?:,\s*[A-Za-z_$][A-Za-z0-9_$]*\s*)*)?\)\s*"
        r"\{(?P<body>[^{}]*)\}",
        flags=re.DOTALL,
    )
    literal = f"'{original}'"
    matches = [match for match in function.finditer(script) if literal in match.group("body")]
    if len(matches) != 1:
        return False
    match = matches[0]
    quote: str | None = None
    for char in script[: match.start()]:
        if char in {"'", '"'}:
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
    if quote is not None or (
        script[: match.start()].count("{") != script[: match.start()].count("}")
    ):
        return False
    assignment = re.compile(
        r"\s*(?:(?:const|let|var)\s+)?[A-Za-z_$][A-Za-z0-9_$.]*\s*=\s*"
        r"(?:'[^'\\]*'\s*\+\s*)?"
        rf"'{re.escape(original)}'\s*;\s*\Z",
        flags=re.DOTALL,
    )
    return assignment.fullmatch(match.group("body")) is not None


def _first_declaration_literal(script: str, original: str) -> tuple[int, int] | None:
    """Independently locate one first-statement, top-level quoted JS value."""
    if any(token in script for token in ("//", "/*", "*/", "`", "\\", "<")):
        return None
    match = re.compile(
        r"\A\s*(?:const|let|var)[ \t]+[A-Za-z_$][A-Za-z0-9_$]*[ \t]*"
        rf"=[ \t]*(?P<literal>'{re.escape(original)}')[ \t]*;(?=\s|\Z)",
        flags=re.DOTALL,
    ).match(script)
    return match.span("literal") if match is not None else None


def _simple_script_numeric_sink(script: str, original: str) -> tuple[int, int] | None:
    """Locate one final numeric expression in a flat top-level function."""
    if any(token in script for token in ("//", "/*", "*/", "`", "\\", "<", ">")):
        return None
    function = re.compile(
        r"\bfunction\s+[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"\(\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*"
        r"(?:,\s*[A-Za-z_$][A-Za-z0-9_$]*\s*)*)?\)\s*"
        r"\{(?P<body>[^{}]*)\}",
        flags=re.DOTALL,
    )
    assignment = re.compile(
        r"\s*(?:(?:const|let|var)\s+)?[A-Za-z_$][A-Za-z0-9_$.]*\s*=\s*"
        r"(?:'[^'\\]*'\s*\+\s*)?"
        rf"(?P<number>{re.escape(original)})\s*;\s*\Z",
        flags=re.DOTALL,
    )
    matches: list[tuple[int, int]] = []
    for match in function.finditer(script):
        if original not in match.group("body"):
            continue
        quote: str | None = None
        for char in script[: match.start()]:
            if char in {"'", '"'}:
                if quote is None:
                    quote = char
                elif quote == char:
                    quote = None
        if quote is not None or (
            script[: match.start()].count("{") != script[: match.start()].count("}")
        ):
            return None
        assigned = assignment.fullmatch(match.group("body"))
        if assigned is None:
            return None
        matches.append((
            match.start("body") + assigned.start("number"),
            match.start("body") + assigned.end("number"),
        ))
    return matches[0] if len(matches) == 1 else None


def _linked_post_script_execution(
    baseline: dict, probe: dict, parameter: str, probe_id: str, observation: dict
) -> bool:
    """Recheck a vetted POST script breakout using only published request/HTML facts."""
    if (
        not _complete_original_post(baseline)
        or not _complete_original_post(probe)
        or re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id) is None
        or observation.get("render_mode") != "undetermined"
        or observation.get("dom_element_created") is not False
        or observation.get("literal_value_visible") is not False
    ):
        return False
    base_fields, probe_fields = _unique_form_fields(baseline), _unique_form_fields(probe)
    if (
        base_fields is None or probe_fields is None
        or parameter not in base_fields or parameter not in probe_fields
        or list(base_fields) != list(probe_fields)
        or [name for name in base_fields if base_fields[name] != probe_fields[name]]
            != [parameter]
    ):
        return False
    original, value = base_fields[parameter], probe_fields[parameter]
    try:
        before_html = baseline["response"]["body"]["text"]
        after_html = probe["response"]["body"]["text"]
    except (KeyError, TypeError):
        return False
    if (
        not isinstance(before_html, str) or not isinstance(after_html, str)
        or probe_id in before_html or after_html.count(value) != 1
        or observation.get("observed_value_sha256")
            != hashlib.sha256(value.encode("utf-8")).hexdigest()
    ):
        return False
    expressions = (
        f"window.{probe_id}=1",
        f"window['{probe_id}']=1",
        f"globalThis['{probe_id}']=1",
        f"self['{probe_id}']=1",
        f'this["{probe_id}"]=1',
    )
    before_scripts, after_scripts = _InlineScriptText(), _InlineScriptText()
    before_scripts.feed(before_html)
    after_scripts.feed(after_html)
    prefix, delimiter, _ = value.partition("';}")
    string_breakout = (
        bool(delimiter)
        and re.fullmatch(r"[A-Za-z0-9_-]{0,32}", prefix) is not None
        and original.startswith(prefix)
        and (
            original == prefix
            or re.fullmatch(r"[A-Za-z0-9_-]{8,80}", original[len(prefix):]) is not None
        )
        and any(
            value == prefix + "';}" + expression
                + f";function __harness_resume_{probe_id}(){{var _='"
            for expression in expressions
        )
    )
    if string_breakout:
        literal = f"'{original}'"
        candidates = [
            script for script in before_scripts.scripts
            if _simple_script_string_sink(script, original) and script.count(literal) == 1
        ]
        if len(candidates) == 1:
            expected = candidates[0].replace(literal, f"'{value}'", 1)
            if sum(script == expected for script in after_scripts.scripts) == 1:
                return True
    original_match = re.fullmatch(
        r"(?P<number>0|[1-9][0-9]{0,11})(?:xssmark_[A-Za-z0-9]{8,32})?",
        original,
    )
    if original_match is None or not any(
        value == original_match.group("number") + ";}" + expression + ";{"
        for expression in expressions
    ):
        return False
    candidates = [
        (script, span) for script in before_scripts.scripts
        if (span := _simple_script_numeric_sink(script, original)) is not None
    ]
    if len(candidates) != 1:
        return False
    script, (start, end) = candidates[0]
    expected = script[:start] + value + script[end:]
    return sum(item == expected for item in after_scripts.scripts) == 1


def _linked_script_string_execution(
    baseline: dict, probe: dict, parameter: str, probe_id: str, observation: dict
) -> bool:
    """Recheck the one vetted JS-string breakout using only exported HTTP evidence."""
    if (
        not _complete_original_get(baseline)
        or not _complete_original_get(probe)
        or re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id) is None
        or observation.get("render_mode") != "undetermined"
        or observation.get("dom_element_created") is not False
    ):
        return False
    try:
        base_url = baseline["request"]["url"]
        probe_url = probe["request"]["url"]
        base_parts, probe_parts = urlsplit(base_url), urlsplit(probe_url)
        base_fields = parse_qsl(base_parts.query, keep_blank_values=True, strict_parsing=True)
        probe_fields = parse_qsl(probe_parts.query, keep_blank_values=True, strict_parsing=True)
        original = [value for key, value in base_fields if key == parameter]
        values = [value for key, value in probe_fields if key == parameter]
        baseline_html = baseline["response"]["body"]["text"]
        probe_html = probe["response"]["body"]["text"]
    except (KeyError, TypeError, ValueError):
        return False
    if (
        len(original) != 1
        or len(values) != 1
        or re.fullmatch(r"[A-Za-z0-9_-]{1,80}", original[0]) is None
        or not isinstance(baseline_html, str)
        or not isinstance(probe_html, str)
        or probe_id in baseline_html
        or (base_parts.scheme, base_parts.netloc, base_parts.path)
        != (probe_parts.scheme, probe_parts.netloc, probe_parts.path)
        or len(base_fields) != len(probe_fields)
        or any(
            base_key != probe_key or (base_key != parameter and base_value != probe_value)
            for (base_key, base_value), (probe_key, probe_value) in zip(
                base_fields, probe_fields, strict=True
            )
        )
    ):
        return False
    value = values[0]
    top_level_probe = (
        "';window." + probe_id + "=1;//"
        + "\\';window." + probe_id + "=1;//"
    )
    if (
        value == top_level_probe
        and baseline_html.count(original[0]) == 1
        and probe_html.count(probe_id) == 2
        and observation.get("literal_value_visible") is False
        and observation.get("observed_value_sha256")
            == hashlib.sha256(value.encode("utf-8")).hexdigest()
    ):
        before, after = _InlineScriptText(), _InlineScriptText()
        before.feed(baseline_html)
        after.feed(probe_html)
        candidates = [
            (index, script, span)
            for index, script in enumerate(before.scripts)
            if (span := _first_declaration_literal(script, original[0])) is not None
        ]
        if len(before.scripts) == len(after.scripts) and len(candidates) == 1:
            index, script, (start, end) = candidates[0]
            if all(
                before.scripts[i] == after.scripts[i]
                for i in range(len(before.scripts)) if i != index
            ) and any(
                after.scripts[index] == script[:start] + "'" + rendered + "'" + script[end:]
                for rendered in (value, value.replace("'", "\\'"))
            ):
                return True
    expressions = (
        f"window.{probe_id}=1",
        f"window['{probe_id}']=1",
        f"globalThis['{probe_id}']=1",
    )
    suffix = f";function __harness_resume_{probe_id}(){{var _='"
    if (
        not any(value == original[0] + "';}" + expression + suffix for expression in expressions)
        or probe_html.count(value) != 1
        or observation.get("observed_value_sha256")
        != hashlib.sha256(value.encode("utf-8")).hexdigest()
    ):
        return False
    before_scripts, after_scripts = _InlineScriptText(), _InlineScriptText()
    before_scripts.feed(baseline_html)
    after_scripts.feed(probe_html)
    return (
        sum(_simple_script_string_sink(script, original[0]) for script in before_scripts.scripts)
        == 1
        and sum(script.count(f"'{value}'") for script in after_scripts.scripts) == 1
    )


def _successful_http_record(record: dict) -> bool:
    response = record.get("response")
    execution = record.get("execution")
    return (
        isinstance(response, dict)
        and isinstance(execution, dict)
        and type(response.get("status")) is int
        and 200 <= response["status"] < 300
        and execution.get("error") is None
        and execution.get("timeout") is False
    )


def _records(path: Path) -> list[dict]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("Expected JSONL object records")
    return rows


def _stored_write_values(record: dict, probe_id: str) -> list[str]:
    """Recheck a captured write in exported evidence without a tools-layer import."""
    request = record.get("request")
    if not isinstance(request, dict):
        return []
    url = request.get("url")
    body = request.get("body")
    if not isinstance(url, str) or not isinstance(body, dict):
        return []
    if (
        body.get("state") not in {"captured", "not_applicable"}
        or body.get("truncated") is not False
    ):
        return []
    try:
        values = [value for _, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    except ValueError:
        return []
    text = body.get("text")
    if body.get("state") == "captured" and isinstance(text, str) and text:
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            parsed = None

        def leaves(value: Any) -> list[str]:
            if isinstance(value, str):
                return [value]
            if isinstance(value, list):
                return [leaf for child in value for leaf in leaves(child)]
            if isinstance(value, dict):
                return [leaf for child in value.values() for leaf in leaves(child)]
            return []

        try:
            if parsed is not None:
                values.extend(leaves(parsed))
            else:
                headers = request.get("headers")
                media = ""
                if isinstance(headers, list):
                    media = next(
                        (
                            item["value"].split(";", 1)[0].strip().lower()
                            for item in headers
                            if isinstance(item, dict)
                            and isinstance(item.get("name"), str)
                            and item["name"].lower() == "content-type"
                            and isinstance(item.get("value"), str)
                        ),
                        "",
                    )
                if media == "application/x-www-form-urlencoded":
                    values.extend(value for _, value in parse_qsl(text, keep_blank_values=True))
                else:
                    values.append(text)
        except RecursionError:
            return []
    return list(dict.fromkeys(value for value in values if probe_id in value))


def _admin_probe_value(probe_id: str, action: str) -> str | None:
    if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{7,79}", probe_id) is None:
        return None
    if action == "click_payload":
        return f'XSS-{probe_id}<span onclick="window.{probe_id}=1">확인</span>'
    if action == "ctrl_z":
        return f'XSS-{probe_id}<img src=x onerror="window.{probe_id}=1">'
    if action == "attachment_preview":
        return f"XSS-{probe_id}' onload='window.{probe_id}=1' x='.png"
    return None


def _admin_stored_write_values(
    record: dict, probe_id: str, action: str, sender_args: dict | None = None,
) -> list[str]:
    """Check the dedicated sender's complete public multipart projection."""
    if action != "attachment_preview":
        return _stored_write_values(record, probe_id)
    request = record.get("request")
    if not isinstance(request, dict):
        return []
    body = request.get("body")
    headers = request.get("headers")
    if (
        not isinstance(body, dict) or body.get("state") != "captured"
        or body.get("truncated") is not False
        or body.get("text_lossy") is not True
        or not isinstance(body.get("text"), str)
        or not isinstance(headers, list)
    ):
        return []
    media = [
        item.get("value") for item in headers
        if isinstance(item, dict)
        and str(item.get("name", "")).lower() == "content-type"
    ]
    if len(media) != 1 or not isinstance(media[0], str):
        return []
    boundary_match = re.fullmatch(
        r"multipart/form-data; boundary=(xss[0-9a-f]{24})", media[0],
    )
    if boundary_match is None:
        return []
    if not isinstance(sender_args, dict) or sender_args.get("probe_id") != probe_id:
        return []
    file_field = sender_args.get("file_field")
    form_fields = sender_args.get("form_fields", {})
    filename = _admin_probe_value(probe_id, action)
    if (
        not isinstance(file_field, str)
        or re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", file_field) is None
        or not isinstance(form_fields, dict) or len(form_fields) > 6
        or filename is None
    ):
        return []
    chunks: list[bytes] = []
    for name, value in form_fields.items():
        if (
            not isinstance(name, str)
            or re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", name) is None
            or name == file_field or not isinstance(value, str)
        ):
            return []
        chunks.append((
            f'--{boundary_match[1]}\r\nContent-Disposition: form-data; '
            f'name="{name}"\r\n\r\n{value}\r\n'
        ).encode("utf-8"))
    chunks.extend((
        (
            f'--{boundary_match[1]}\r\nContent-Disposition: form-data; '
            f'name="{file_field}"; filename="{filename}"\r\n'
            'Content-Type: image/png\r\n\r\n'
        ).encode("utf-8"),
        PNG_1X1_RGBA,
        f'\r\n--{boundary_match[1]}--\r\n'.encode("ascii"),
    ))
    expected_text = b"".join(chunks).decode("utf-8", errors="replace")
    return [filename] if body["text"] == expected_text else []


def _probe_result_matches(result_data: dict, observation: dict, call_id: str) -> bool:
    """Bind exported probe facts to the successful tool result recorded in the event log."""
    if result_data.get("truncated") is not False:
        return False
    try:
        content = json.loads(result_data.get("content", ""))
    except (TypeError, ValueError):
        return False
    if not isinstance(content, dict):
        return False
    expected = {
        "observation_call_id": call_id,
        "source_kind": "browser_runtime",
        "observation_kind": observation.get("observation_kind"),
        "baseline_transaction_id": observation.get("baseline_transaction_id"),
        "source_transaction_id": observation.get("source_transaction_id"),
        "display_url": observation.get("display_url"),
        "observed_at": observation.get("observed_at"),
        "observed_value_sha256": observation.get("observed_value_sha256"),
        "baseline_url_sha256": observation.get("baseline_url_sha256"),
        "probe_url_sha256": observation.get("probe_url_sha256"),
        "render_mode": observation.get("render_mode"),
        "baseline_probe_executed": observation.get("baseline_probe_executed"),
        "baseline_dom_element_created": observation.get("baseline_dom_element_created"),
        "baseline_literal_value_visible": observation.get("baseline_literal_value_visible"),
        "baseline_reproduced_after_reload": observation.get("baseline_reproduced_after_reload"),
        "baseline_observation_complete": observation.get("baseline_observation_complete"),
        "baseline_observation_window_ms": observation.get("baseline_observation_window_ms"),
        "probe_executed": observation.get("probe_executed"),
        "dom_element_created": observation.get("dom_element_created"),
        "literal_value_visible": observation.get("literal_value_visible"),
        "reproduced_after_reload": observation.get("reproduced_after_reload"),
        "observation_complete": observation.get("observation_complete"),
        "observation_window_ms": observation.get("observation_window_ms"),
        "response_modified": observation.get("response_modified"),
        "devtools_injected": observation.get("devtools_injected"),
    }
    return (
        content.get("baseline_probe_executed") is False
        and type(content.get("blocked_requests")) is int
        and content["blocked_requests"] == 0
        and all(
            type(content.get(key)) is type(value) and content.get(key) == value
            for key, value in expected.items()
        )
    )


def _post_probe_result_matches(
    result_data: dict, observation: dict, call_id: str, record: dict
) -> bool:
    """Bind one separately approved POST navigation to its original form request."""
    if result_data.get("truncated") is not False:
        return False
    try:
        content = json.loads(result_data.get("content", ""))
    except (TypeError, ValueError):
        return False
    if not isinstance(content, dict):
        return False
    # The persisted request body can mask CSRF and other helper fields. The
    # browser tool checked the original body against its POST navigation before
    # emitting these two hashes; do not hash the redacted public copy here.
    body_hash = observation.get("navigation_post_body_sha256")
    response_hash = observation.get("navigation_response_body_sha256")
    if not all(
        isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
        for value in (body_hash, response_hash)
    ):
        return False
    expected = {
        "observation_call_id": call_id,
        "source_kind": "browser_runtime",
        "observation_kind": "reflected",
        "request_method": "POST",
        "input_location": "form_body",
        "observation_role": observation.get("observation_role"),
        "baseline_transaction_id": observation.get("baseline_transaction_id"),
        "source_transaction_id": observation.get("source_transaction_id"),
        "display_url": observation.get("display_url"),
        "http_record_sha256": public_record_digest(record),
        "observed_value_sha256": observation.get("observed_value_sha256"),
        "navigation_post_body_sha256": body_hash,
        "navigation_response_body_sha256": response_hash,
        "navigation_post_count": 1,
        "observation_complete": observation.get("observation_complete"),
        "probe_executed": observation.get("probe_executed"),
        "blocked_requests": observation.get("blocked_requests"),
    }
    return (
        all(type(content.get(key)) is type(value) and content.get(key) == value
            for key, value in expected.items())
        and observation.get("navigation_method") == "POST"
        and observation.get("navigation_post_count") == 1
        and observation.get("navigation_post_body_sha256") == body_hash
        and observation.get("blocked_requests") == 0
        and browser_requests_complete(observation)
    )


def _unique_form_fields(record: dict) -> dict[str, str] | None:
    """Read only public form fields; reject ambiguous duplicate names."""
    try:
        body = record["request"]["body"]["text"]
        pairs = parse_qsl(body, keep_blank_values=True, strict_parsing=True)
    except (KeyError, TypeError, ValueError):
        return None
    if not isinstance(body, str) or len({key for key, _ in pairs}) != len(pairs):
        return None
    return dict(pairs)


def _ordered_timestamp(value: Any) -> datetime | None:
    try:
        timestamp = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return timestamp if timestamp.tzinfo is not None else None


def _stored_generic_result_matches(result_data: dict, observation: dict, call_id: str) -> bool:
    """Compare the browser Tool's bounded result with its exported runtime facts."""
    if result_data.get("truncated") is not False:
        return False
    try:
        content = json.loads(result_data.get("content", ""))
    except (TypeError, ValueError):
        return False
    if not isinstance(content, dict):
        return False
    expected = {
        "observation_call_id": call_id,
        "source_kind": "browser_runtime",
        "observation_kind": "stored_generic",
        "baseline_transaction_id": observation.get("baseline_transaction_id"),
        "write_transaction_id": observation.get("write_transaction_id"),
        "source_transaction_id": observation.get("source_transaction_id"),
        "display_url": observation.get("display_url"),
        "probe_executed": observation.get("probe_executed"),
        "dom_element_created": observation.get("dom_element_created"),
        "literal_value_visible": observation.get("literal_value_visible"),
        "reproduced_after_reload": observation.get("reproduced_after_reload"),
        "blocked_requests": observation.get("blocked_requests"),
    }
    return all(
        type(content.get(key)) is type(value) and content.get(key) == value
        for key, value in expected.items()
    )


def _admin_stored_result_matches(result_data: dict, observation: dict, call_id: str) -> bool:
    """Bind the bounded administrator action result to exported browser facts."""
    if result_data.get("truncated") is not False:
        return False
    try:
        content = json.loads(result_data.get("content", ""))
    except (TypeError, ValueError):
        return False
    expected = {
        "observation_call_id": call_id,
        "source_kind": "browser_runtime",
        "observation_kind": "admin_stored",
        "baseline_transaction_id": observation.get("baseline_transaction_id"),
        "write_transaction_id": observation.get("write_transaction_id"),
        "source_transaction_id": observation.get("source_transaction_id"),
        "action": observation.get("action"),
        "probe_executed": observation.get("probe_executed"),
        "reproduced_after_reload": observation.get("reproduced_after_reload"),
    }
    return isinstance(content, dict) and content == expected


def evidence_links(result: RunResult, transactions: Path) -> tuple[list[dict], list[str]]:
    """run_id + call_id로 이벤트, HTTP 원본, 실제 브라우저 관찰의 줄을 연결한다."""
    links, issues = [], []
    try:
        events, records = _records(Path(result.log_path)), _records(transactions)
    except (OSError, ValueError) as exc:
        return [], [f"증거 파일 읽기 실패: {type(exc).__name__}"]
    observations_path = transactions.with_name(f"{result.run_id}.browser-observations.jsonl")
    try:
        observations = _records(observations_path)
    except (OSError, ValueError):
        observations = []

    def event_lines(cid: str, kind: str) -> list[int]:
        return [
            i
            for i, e in enumerate(events, 1)
            if e.get("run_id") == result.run_id
            and e.get("event") == kind
            and isinstance(e.get("data"), dict)
            and e["data"].get("call_id") == cid
        ]

    def context_link(left: dict, right: dict) -> bool:
        if same_recorded_context(left, right):
            return True
        reason = "인증 컨텍스트 참조 누락 또는 불일치: 동일 컨텍스트 여부를 확인할 수 없음"
        if reason not in issues:
            issues.append(reason)
        return False

    def approved_xss_write(
        cid: str, calls: list[int], outcomes: list[int], record: dict
    ) -> bool:
        """Link a state-changing XSS write only to its exact approval record."""
        approval_lines = event_lines(cid, "approval_used")
        if len(calls) != 1 or len(outcomes) != 1 or len(approval_lines) != 1:
            return False
        call = events[calls[0] - 1]["data"]
        result_data = events[outcomes[0] - 1]["data"]
        approval = events[approval_lines[0] - 1]["data"]
        args = call.get("arguments")
        request = record.get("request")
        tool_name = call.get("name")
        method = request.get("method") if isinstance(request, dict) else None
        planned_context = False
        marker_context = False
        if tool_name == "xss_send_marker_post" and isinstance(args, dict):
            source_id = args.get("source_call_id")
            source_rows = [
                row for row in records
                if row.get("run_id") == result.run_id
                and row.get("transaction_id") == source_id
            ]
            source_calls = (
                event_lines(source_id, "tool_call") if isinstance(source_id, str) else []
            )
            source_results = (
                event_lines(source_id, "tool_result") if isinstance(source_id, str) else []
            )
            if (
                isinstance(source_id, str)
                and source_id != cid
                and isinstance(request, dict)
                and len(source_rows) == len(source_calls) == len(source_results) == 1
                and _complete_original_get(source_rows[0])
                and matching_http_read(source_calls, source_results, source_rows[0])
                and source_results[0] < calls[0]
                and args.get("method") == "POST"
                and isinstance(args.get("parameter"), str)
                and isinstance(args.get("marker"), str)
                and context_link(source_rows[0]["request"], request)
            ):
                source_url = source_rows[0]["request"]["url"]
                source_html = source_rows[0]["response"]["body"]["text"]
                fields = _unique_form_fields(record)
                marker_context = (
                    isinstance(source_url, str)
                    and isinstance(source_html, str)
                    and urlsplit(source_url).scheme == urlsplit(request["url"]).scheme
                    and urlsplit(source_url).netloc == urlsplit(request["url"]).netloc
                    and args["marker"] not in source_html
                    and fields is not None
                    and fields.get(args["parameter"]) == args["marker"]
                )
        if tool_name == "xss_send_planned_post" and isinstance(args, dict):
            source_id = args.get("source_call_id")
            source_rows = [
                row for row in records
                if row.get("run_id") == result.run_id
                and row.get("transaction_id") == source_id
            ]
            source_calls = (
                event_lines(source_id, "tool_call") if isinstance(source_id, str) else []
            )
            source_results = (
                event_lines(source_id, "tool_result") if isinstance(source_id, str) else []
            )
            if (
                isinstance(source_id, str)
                and source_id != cid
                and isinstance(request, dict)
                and len(source_rows) == len(source_calls) == len(source_results) == 1
                and events[source_calls[0] - 1]["data"].get("name") in {
                    "http_send", "xss_send_marker_post",
                }
                and approved_xss_write(
                    source_id, source_calls, source_results, source_rows[0]
                )
                and _complete_original_post(source_rows[0])
                and source_rows[0].get("request", {}).get("url") == request.get("url")
                and source_results[0] < calls[0]
                and args.get("input_location") == "form_body"
                and isinstance(args.get("parameter"), str)
                and isinstance(args.get("replacement_marker"), str)
                and isinstance(args.get("marker_prefix"), str)
                and isinstance(args.get("probe_id"), str)
                and isinstance(args.get("value"), str)
                and args["probe_id"] in args["value"]
                and context_link(source_rows[0]["request"], request)
            ):
                before = _unique_form_fields(source_rows[0])
                after = _unique_form_fields(record)
                parameter = args["parameter"]
                planned_context = (
                    before is not None and after is not None
                    and list(before) == list(after)
                    and before.get(parameter)
                        == args["marker_prefix"] + args["replacement_marker"]
                    and after.get(parameter) == args["value"]
                    and all(
                        before[name] == after[name]
                        for name in before if name != parameter
                    )
                )
        return (
            tool_name in {
                "http_send", "xss_send_marker_post", "xss_send_planned_post",
                "xss_stored_get_write", "xss_send_png_attachment",
            }
            and tool_name == result_data.get("name") == approval.get("name")
            and result_data.get("status") == "ok"
            and result_data.get("synthetic") is False
            and isinstance(args, dict)
            and isinstance(request, dict)
            and args.get("method") == method
            and (
                (tool_name == "xss_stored_get_write" and method == "GET")
                or (tool_name in {
                    "http_send", "xss_send_marker_post", "xss_send_planned_post",
                    "xss_send_png_attachment",
                } and method != "GET")
            )
            and args.get("url") == request.get("url")
            and _successful_http_record(record)
            and approval.get("arguments") == args
            and (
                planned_context if tool_name == "xss_send_planned_post"
                else marker_context if tool_name == "xss_send_marker_post"
                else context_link(args, request)
            )
            and isinstance(approval.get("approval_ref"), str)
            and bool(approval["approval_ref"])
            and calls[0] < outcomes[0] < approval_lines[0]
        )

    def matching_http_read(calls: list[int], outcomes: list[int], record: dict) -> bool:
        if len(calls) != 1 or len(outcomes) != 1:
            return False
        call = events[calls[0] - 1]["data"]
        result_data = events[outcomes[0] - 1]["data"]
        args = call.get("arguments")
        request = record.get("request")
        return (
            call.get("name") == result_data.get("name") == "http_request"
            and result_data.get("status") == "ok"
            and result_data.get("synthetic") is False
            and isinstance(args, dict)
            and isinstance(request, dict)
            and args.get("method", "GET") == request.get("method") == "GET"
            and args.get("url") == request.get("url")
            and _successful_http_record(record)
            and calls[0] < outcomes[0]
        )

    def browser_links(finding_index: int, cid: str, calls: list[int], outcomes: list[int]) -> bool:
        matches = [
            (i, record)
            for i, record in enumerate(observations, 1)
            if record.get("run_id") == result.run_id and record.get("call_id") == cid
        ]
        if not matches:
            return False
        observation_line, observation = matches[0]
        source_id = observation.get("source_transaction_id")
        source_calls = event_lines(source_id, "tool_call") if isinstance(source_id, str) else []
        source_results = event_lines(source_id, "tool_result") if isinstance(source_id, str) else []
        http = [
            i
            for i, record in enumerate(records, 1)
            if record.get("run_id") == result.run_id and record.get("transaction_id") == source_id
        ]
        valid = (
            len(matches)
            == len(calls)
            == len(outcomes)
            == len(source_calls)
            == len(source_results)
            == len(http)
            == 1
            and records[http[0] - 1].get("response") is not None
            and isinstance(source_id, str)
            and bool(source_id)
            and source_id != cid
            and observation.get("source_kind") == "browser_runtime"
            and not any(
                r.get("run_id") == result.run_id and r.get("transaction_id") == cid for r in records
            )
        )
        browser_name = events[calls[0] - 1]["data"].get("name") if len(calls) == 1 else ""
        if browser_name == "xss_browser_probe_post":
            browser_call = events[calls[0] - 1]["data"] if len(calls) == 1 else {}
            browser_result = events[outcomes[0] - 1]["data"] if len(outcomes) == 1 else {}
            args = browser_call.get("arguments")
            source_record = records[http[0] - 1] if len(http) == 1 else {}
            source_request = source_record.get("request") if isinstance(source_record, dict) else {}
            approval_lines = event_lines(cid, "approval_used")
            approval = events[approval_lines[0] - 1]["data"] if len(approval_lines) == 1 else {}
            valid = (
                valid
                and isinstance(args, dict)
                and isinstance(source_request, dict)
                and args.get("method") == "POST"
                and args.get("url") == source_request.get("url")
                and args.get("input_location") == "form_body"
                and args.get("observation_role") in {"baseline", "probe"}
                and args.get("observation_role") == observation.get("observation_role")
                and args.get("baseline_call_id") == observation.get("baseline_transaction_id")
                and args.get("probe_call_id") == observation.get("probe_transaction_id")
                and observation.get("request_method") == "POST"
                and observation.get("input_location") == "form_body"
                and observation.get("display_url") == urlunsplit((
                    urlsplit(source_request.get("url", "")).scheme,
                    urlsplit(source_request.get("url", "")).netloc,
                    urlsplit(source_request.get("url", "")).path, "", "",
                ))
                and observation.get("source_transaction_id") == (
                    args.get("baseline_call_id") if args["observation_role"] == "baseline"
                    else args.get("probe_call_id")
                )
                and _complete_original_post(source_record)
                and approved_xss_write(source_id, source_calls, source_results, source_record)
                and browser_result.get("name") == browser_name
                and browser_result.get("status") == "ok"
                and browser_result.get("synthetic") is False
                and _post_probe_result_matches(browser_result, observation, cid, source_record)
                and observation.get("observation_complete") is True
                and observation.get("response_modified") is False
                and observation.get("devtools_injected") is False
                and type(observation.get("observation_window_ms")) is int
                and 1000 <= observation["observation_window_ms"] <= 10000
                and len(approval_lines) == 1
                and approval.get("name") == browser_name
                and approval.get("arguments") == args
                and isinstance(approval.get("approval_ref"), str)
                and bool(approval["approval_ref"])
                and source_results[0] < calls[0] < outcomes[0] < approval_lines[0]
            )
            base = {
                "finding_index": finding_index,
                "run_id": result.run_id,
                "call_id": cid,
                "source_call_id": source_id if isinstance(source_id, str) else "",
                "source_tool_call_line": source_calls[0] if len(source_calls) == 1 else None,
                "source_tool_result_line": source_results[0] if len(source_results) == 1 else None,
                "status": "linked" if valid else "unresolved",
                "events_path": str(Path(result.log_path).resolve()),
                "tool_call_line": calls[0] if len(calls) == 1 else None,
                "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
            }
            for path, line in (
                (observations_path, observation_line if len(matches) == 1 else None),
                (transactions, http[0] if len(http) == 1 else None),
            ):
                links.append(
                    {**base, "transactions_path": str(path.resolve()), "transaction_line": line}
                )
            if not valid:
                issues.append(f"POST 브라우저/HTTP/개별 승인 연결 불충분: {cid}")
            return True
        probe_observation = (
            browser_name == "xss_browser_probe"
            or observation.get("observation_kind") in ("reflected", "dom")
            or (
                "baseline_transaction_id" in observation
                and observation.get("observation_kind")
                not in {"stored_generic", "admin_stored"}
            )
        )
        if probe_observation:
            baseline_id = observation.get("baseline_transaction_id")
            baseline_calls = (
                event_lines(baseline_id, "tool_call") if isinstance(baseline_id, str) else []
            )
            baseline_results = (
                event_lines(baseline_id, "tool_result") if isinstance(baseline_id, str) else []
            )
            baseline_http = [
                i
                for i, record in enumerate(records, 1)
                if record.get("run_id") == result.run_id
                and record.get("transaction_id") == baseline_id
            ]
            valid = (
                valid
                and len(baseline_calls) == len(baseline_results) == len(baseline_http) == 1
                and isinstance(baseline_id, str)
                and bool(baseline_id)
                and baseline_id not in {source_id, cid}
                and browser_name == "xss_browser_probe"
                and observation.get("observation_kind") in ("reflected", "dom")
            )
            if valid:
                browser_call = events[calls[0] - 1]["data"]
                browser_result = events[outcomes[0] - 1]["data"]
                args = browser_call.get("arguments")
                baseline_call = events[baseline_calls[0] - 1]["data"]
                baseline_result = events[baseline_results[0] - 1]["data"]
                probe_call = events[source_calls[0] - 1]["data"]
                probe_result = events[source_results[0] - 1]["data"]
                baseline_record = records[baseline_http[0] - 1]
                probe_record = records[http[0] - 1]
                probe_request = probe_record.get("request")
                baseline_request = baseline_record.get("request")
                probe_url = probe_request.get("url", "") if isinstance(probe_request, dict) else ""
                baseline_url = (
                    baseline_request.get("url", "") if isinstance(baseline_request, dict) else ""
                )
                if not isinstance(probe_url, str):
                    probe_url = ""
                if not isinstance(baseline_url, str):
                    baseline_url = ""
                try:
                    parts = urlsplit(probe_url)
                    baseline_parts = urlsplit(baseline_url)
                except ValueError:
                    parts = baseline_parts = urlsplit("")
                display_target = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
                valid = (
                    isinstance(args, dict)
                    and args.get("baseline_call_id") == baseline_id
                    and args.get("probe_call_id") == source_id
                    and args.get("mode") == observation["observation_kind"]
                    and browser_result.get("name") == browser_name
                    and browser_result.get("status") == "ok"
                    and browser_result.get("synthetic") is False
                    and _probe_result_matches(browser_result, observation, cid)
                    and all(
                        call.get("name") == result_data.get("name") == "http_request"
                        and result_data.get("status") == "ok"
                        and result_data.get("synthetic") is False
                        and isinstance(call.get("arguments"), dict)
                        and isinstance(request, dict)
                        and call["arguments"].get("method", "GET") == request.get("method")
                        and call["arguments"].get("url") == request.get("url")
                        and context_link(call["arguments"], request)
                        for call, result_data, request in (
                            (baseline_call, baseline_result, baseline_request),
                            (probe_call, probe_result, probe_request),
                        )
                    )
                    and all(
                        _complete_original_get(record) for record in (baseline_record, probe_record)
                    )
                    and (baseline_parts.scheme, baseline_parts.netloc, baseline_parts.path)
                    == (parts.scheme, parts.netloc, parts.path)
                    and observation.get("display_url") == display_target
                    and observation.get("baseline_url_sha256")
                    == hashlib.sha256(baseline_url.encode("utf-8")).hexdigest()
                    and observation.get("probe_url_sha256")
                    == hashlib.sha256(probe_url.encode("utf-8")).hexdigest()
                    and observation.get("baseline_observation_complete") is True
                    and observation.get("baseline_probe_executed") is False
                    and observation.get("baseline_dom_element_created") is False
                    and observation.get("baseline_literal_value_visible") is False
                    and observation.get("baseline_reproduced_after_reload") is True
                    and type(observation.get("baseline_observation_window_ms")) is int
                    and 1000 <= observation["baseline_observation_window_ms"] <= 10000
                    and observation.get("observation_complete") is True
                    and observation.get("response_modified") is False
                    and observation.get("devtools_injected") is False
                    and type(observation.get("observation_window_ms")) is int
                    and 1000 <= observation["observation_window_ms"] <= 10000
                    and baseline_calls[0]
                    < baseline_results[0]
                    < source_calls[0]
                    < source_results[0]
                    < calls[0]
                    < outcomes[0]
                )
            for path, line, linked_id, linked_calls, linked_results in (
                (
                    observations_path,
                    observation_line if len(matches) == 1 else None,
                    source_id,
                    source_calls,
                    source_results,
                ),
                (
                    transactions,
                    baseline_http[0] if len(baseline_http) == 1 else None,
                    baseline_id,
                    baseline_calls,
                    baseline_results,
                ),
                (
                    transactions,
                    http[0] if len(http) == 1 else None,
                    source_id,
                    source_calls,
                    source_results,
                ),
            ):
                links.append(
                    {
                        "finding_index": finding_index,
                        "run_id": result.run_id,
                        "call_id": cid,
                        "source_call_id": linked_id if isinstance(linked_id, str) else "",
                        "source_tool_call_line": linked_calls[0]
                        if len(linked_calls) == 1
                        else None,
                        "source_tool_result_line": linked_results[0]
                        if len(linked_results) == 1
                        else None,
                        "status": "linked" if valid else "unresolved",
                        "events_path": str(Path(result.log_path).resolve()),
                        "tool_call_line": calls[0] if len(calls) == 1 else None,
                        "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
                        "transactions_path": str(path.resolve()),
                        "transaction_line": line,
                    }
                )
            if not valid:
                issues.append(f"브라우저 기준·프로브/HTTP/성공 Tool 로그 연결 불충분: {cid}")
            return True
        if browser_name == "xss_browser_observe_admin_stored":
            browser_call = events[calls[0] - 1]["data"] if len(calls) == 1 else {}
            browser_result = events[outcomes[0] - 1]["data"] if len(outcomes) == 1 else {}
            args = browser_call.get("arguments")
            baseline_id = observation.get("baseline_transaction_id")
            write_id = observation.get("write_transaction_id")
            baseline_calls = (
                event_lines(baseline_id, "tool_call") if isinstance(baseline_id, str) else []
            )
            baseline_results = (
                event_lines(baseline_id, "tool_result") if isinstance(baseline_id, str) else []
            )
            write_calls = event_lines(write_id, "tool_call") if isinstance(write_id, str) else []
            write_results = event_lines(write_id, "tool_result") if isinstance(write_id, str) else []
            baseline_rows = [
                (i, row) for i, row in enumerate(records, 1)
                if row.get("run_id") == result.run_id
                and row.get("transaction_id") == baseline_id
            ]
            write_rows = [
                (i, row) for i, row in enumerate(records, 1)
                if row.get("run_id") == result.run_id
                and row.get("transaction_id") == write_id
            ]
            valid = (
                valid
                and len(baseline_calls) == len(baseline_results) == len(baseline_rows) == 1
                and len(write_calls) == len(write_results) == len(write_rows) == 1
                and all(isinstance(item, str) and item for item in (
                    baseline_id, write_id, source_id, cid,
                ))
                and len({baseline_id, write_id, source_id, cid}) == 4
                and isinstance(args, dict)
                and all(args.get(key) == value for key, value in (
                    ("baseline_call_id", baseline_id),
                    ("write_call_id", write_id),
                    ("read_call_id", source_id),
                    ("action", observation.get("action")),
                ))
                and args.get("action") in {
                    "click_payload", "ctrl_z", "attachment_preview",
                }
                and browser_result.get("name") == browser_name
                and browser_result.get("status") == "ok"
                and browser_result.get("synthetic") is False
                and _admin_stored_result_matches(browser_result, observation, cid)
                and observation.get("source_kind") == "browser_runtime"
                and observation.get("observation_kind") == "admin_stored"
                and observation.get("admin_action_completed") is True
                and observation.get("admin_probe_before_action") is False
                and observation.get("observation_complete") is True
                and observation.get("reproduced_after_reload") is True
                and observation.get("blocked_requests") == 0
                and observation.get("response_modified") is False
                and observation.get("devtools_injected") is False
                and type(observation.get("observation_window_ms")) is int
                and 1000 <= observation["observation_window_ms"] <= 10000
            )
            if valid:
                before = baseline_rows[0][1]
                write = write_rows[0][1]
                after = records[http[0] - 1]
                before_req, write_req, after_req = (
                    request if isinstance(request := row.get("request"), dict) else {}
                    for row in (before, write, after)
                )
                before_response = before.get("response")
                after_response = after.get("response")
                before_body = (
                    before_response.get("body")
                    if isinstance(before_response, dict) else {}
                )
                after_body = (
                    after_response.get("body")
                    if isinstance(after_response, dict) else {}
                )
                display = args.get("display_url")
                display_parts = urlsplit(display) if isinstance(display, str) else urlsplit("")
                before_url = before_req.get("url")
                write_url = write_req.get("url")
                after_url = after_req.get("url")
                before_parts = urlsplit(before_url if isinstance(before_url, str) else "")
                write_parts = urlsplit(write_url if isinstance(write_url, str) else "")
                after_parts = urlsplit(after_url if isinstance(after_url, str) else "")
                probe_id = args.get("probe_id")
                action = args.get("action")
                expected_value = (
                    _admin_probe_value(probe_id, action)
                    if isinstance(probe_id, str) and isinstance(action, str)
                    else None
                )
                values = (
                    _admin_stored_write_values(
                        write, probe_id, action,
                        events[write_calls[0] - 1]["data"].get("arguments"),
                    )
                    if expected_value is not None else []
                )
                valid = (
                    isinstance(before_req, dict)
                    and isinstance(write_req, dict)
                    and isinstance(after_req, dict)
                    and isinstance(before_body, dict)
                    and isinstance(after_body, dict)
                    and isinstance(probe_id, str) and bool(probe_id)
                    and values == [expected_value]
                    and observation.get("observed_value_sha256")
                    == hashlib.sha256(values[0].encode("utf-8")).hexdigest()
                    and before_body.get("state") == after_body.get("state") == "captured"
                    and before_body.get("truncated") is after_body.get("truncated") is False
                    and isinstance(before_body.get("text"), str)
                    and isinstance(after_body.get("text"), str)
                    and probe_id not in before_body["text"]
                    and probe_id in after_body["text"]
                    and before_req.get("method") == after_req.get("method") == "GET"
                    and write_req.get("method") == "POST"
                    and isinstance(before_req.get("context_ref"), str)
                    and isinstance(write_req.get("context_ref"), str)
                    and before_req["context_ref"] != write_req["context_ref"]
                    and context_link(before_req, after_req)
                    and context_link(args, before_req)
                    and not same_recorded_context(before_req, write_req)
                    and before_parts.scheme == after_parts.scheme == display_parts.scheme == "https"
                    and before_parts.netloc == after_parts.netloc == display_parts.netloc
                    and write_parts.scheme == "https"
                    and write_parts.netloc != before_parts.netloc
                    and observation.get("display_url") == urlunsplit((
                        display_parts.scheme, display_parts.netloc, display_parts.path,
                        "", "",
                    ))
                    and matching_http_read(
                        baseline_calls, baseline_results, before,
                    )
                    and matching_http_read(source_calls, source_results, after)
                    and approved_xss_write(write_id, write_calls, write_results, write)
                    and baseline_calls[0] < baseline_results[0]
                    < write_calls[0] < write_results[0]
                    < source_calls[0] < source_results[0]
                    < calls[0] < outcomes[0]
                )
            base = {
                "finding_index": finding_index,
                "run_id": result.run_id,
                "call_id": cid,
                "source_call_id": source_id if isinstance(source_id, str) else "",
                "source_tool_call_line": source_calls[0] if len(source_calls) == 1 else None,
                "source_tool_result_line": source_results[0] if len(source_results) == 1 else None,
                "status": "linked" if valid else "unresolved",
                "events_path": str(Path(result.log_path).resolve()),
                "tool_call_line": calls[0] if len(calls) == 1 else None,
                "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
            }
            for path, line in (
                (observations_path, observation_line if len(matches) == 1 else None),
                (transactions, http[0] if len(http) == 1 else None),
            ):
                links.append({
                    **base,
                    "transactions_path": str(path.resolve()),
                    "transaction_line": line,
                })
            if not valid:
                issues.append(f"관리자 저장형 브라우저·HTTP·승인 연결 불충분: {cid}")
            return True
        if browser_name == "xss_browser_observe_stored_generic":
            browser_call = events[calls[0] - 1]["data"] if len(calls) == 1 else {}
            browser_result = events[outcomes[0] - 1]["data"] if len(outcomes) == 1 else {}
            args = browser_call.get("arguments")
            baseline_id = observation.get("baseline_transaction_id")
            write_id = observation.get("write_transaction_id")
            baseline_calls = (
                event_lines(baseline_id, "tool_call") if isinstance(baseline_id, str) else []
            )
            baseline_results = (
                event_lines(baseline_id, "tool_result") if isinstance(baseline_id, str) else []
            )
            write_calls = event_lines(write_id, "tool_call") if isinstance(write_id, str) else []
            write_results = (
                event_lines(write_id, "tool_result") if isinstance(write_id, str) else []
            )
            baseline_http = [
                row
                for row in records
                if row.get("run_id") == result.run_id and row.get("transaction_id") == baseline_id
            ]
            write_http = [
                row
                for row in records
                if row.get("run_id") == result.run_id and row.get("transaction_id") == write_id
            ]
            valid = (
                valid
                and len(baseline_calls) == len(baseline_results) == len(baseline_http) == 1
                and len(write_calls) == len(write_results) == len(write_http) == 1
                and all(
                    isinstance(item, str) and bool(item)
                    for item in (baseline_id, write_id, source_id, cid)
                )
                and len({baseline_id, write_id, source_id, cid}) == 4
                and isinstance(args, dict)
                and args.get("baseline_call_id") == baseline_id
                and args.get("write_call_id") == write_id
                and args.get("read_call_id") == source_id
                and browser_result.get("name") == browser_name
                and browser_result.get("status") == "ok"
                and browser_result.get("synthetic") is False
                and _stored_generic_result_matches(browser_result, observation, cid)
                and observation.get("source_kind") == "browser_runtime"
                and observation.get("observation_kind") == "stored_generic"
                and observation.get("blocked_requests") == 0
                and observation.get("observation_complete") is True
                and observation.get("response_modified") is False
                and observation.get("devtools_injected") is False
                and type(observation.get("observation_window_ms")) is int
                and 1000 <= observation["observation_window_ms"] <= 10000
            )
            if valid:
                display = args.get("display_url")
                parts = urlsplit(display) if isinstance(display, str) else urlsplit("")
                valid = (
                    observation.get("display_url")
                    == urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
                    and matching_http_read(
                        baseline_calls, baseline_results, baseline_http[0]
                    )
                    and matching_http_read(source_calls, source_results, records[http[0] - 1])
                    and approved_xss_write(
                        write_id, write_calls, write_results, write_http[0]
                    )
                    and baseline_calls[0]
                    < baseline_results[0]
                    < write_calls[0]
                    < write_results[0]
                    < source_calls[0]
                    < source_results[0]
                    < calls[0]
                    < outcomes[0]
                )
            base = {
                "finding_index": finding_index,
                "run_id": result.run_id,
                "call_id": cid,
                "source_call_id": source_id if isinstance(source_id, str) else "",
                "source_tool_call_line": source_calls[0] if len(source_calls) == 1 else None,
                "source_tool_result_line": source_results[0] if len(source_results) == 1 else None,
                "status": "linked" if valid else "unresolved",
                "events_path": str(Path(result.log_path).resolve()),
                "tool_call_line": calls[0] if len(calls) == 1 else None,
                "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
            }
            for path, line in (
                (observations_path, observation_line if len(matches) == 1 else None),
                (transactions, http[0] if len(http) == 1 else None),
            ):
                links.append(
                    {**base, "transactions_path": str(path.resolve()), "transaction_line": line}
                )
            if not valid:
                issues.append(f"저장형 브라우저·HTTP·Tool 로그 연결 불충분: {cid}")
            return True
        if valid:
            browser_call = events[calls[0] - 1]["data"]
            browser_args = browser_call.get("arguments")
            browser_result = events[outcomes[0] - 1]["data"]
            source_call = events[source_calls[0] - 1]["data"]
            source_result = events[source_results[0] - 1]["data"]
            valid = (
                source_call.get("name") in {"http_request", "http_send"}
                and source_result.get("name") == source_call.get("name")
                and browser_result.get("name") == browser_call.get("name")
                and browser_call.get("name") in {"browser_runtime", "xss_browser_observe"}
                and isinstance(browser_args, dict)
                and browser_args.get("read_call_id") == source_id
                and (
                    browser_call.get("name") != "xss_browser_observe"
                    or (
                        isinstance(browser_args.get("write_call_id"), str)
                        and browser_args["write_call_id"] == observation.get("write_transaction_id")
                    )
                )
                and source_result.get("status") == browser_result.get("status") == "ok"
                and browser_result.get("synthetic") is False
                and source_result.get("synthetic") is not True
                and source_calls[0] < source_results[0] < calls[0] < outcomes[0]
            )
        base = {
            "finding_index": finding_index,
            "run_id": result.run_id,
            "call_id": cid,
            "source_call_id": source_id if isinstance(source_id, str) else "",
            "source_tool_call_line": source_calls[0] if len(source_calls) == 1 else None,
            "source_tool_result_line": source_results[0] if len(source_results) == 1 else None,
            "status": "linked" if valid else "unresolved",
            "events_path": str(Path(result.log_path).resolve()),
            "tool_call_line": calls[0] if len(calls) == 1 else None,
            "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
        }
        for path, line in (
            (observations_path, observation_line if len(matches) == 1 else None),
            (transactions, http[0] if len(http) == 1 else None),
        ):
            links.append(
                {**base, "transactions_path": str(path.resolve()), "transaction_line": line}
            )
        if not valid:
            issues.append(f"브라우저 관찰/HTTP/성공 Tool 로그 연결 불충분: {cid}")
        return True

    def verified_post_reflected(
        finding: Finding, entries: list[dict], args: dict, result_data: dict,
        verifier_call_line: int, expected: dict,
    ) -> bool:
        """Recheck the four independent POST references from published records."""
        keys = (
            "baseline_call_id", "probe_call_id", "baseline_observation_call_id",
            "observation_call_id", "parameter", "probe_id",
        )
        if (
            finding.check not in {"xss", "reflected_xss"}
            or finding.verdict not in {Verdict.PASS, Verdict.FAIL}
            or not all(isinstance(args.get(key), str) and args[key] for key in keys)
        ):
            return False
        ids = [args[key] for key in keys[:4]]
        if len(set(ids)) != 4 or set(ids) != {ref.call_id for ref in finding.evidence}:
            return False
        try:
            content = json.loads(result_data.get("content", ""))
        except (TypeError, ValueError):
            return False
        if content != expected or result_data.get("truncated") is not False:
            return False
        http_rows: list[dict] = []
        http_results: list[int] = []
        for cid in ids[:2]:
            rows = [
                row for row in records
                if row.get("run_id") == result.run_id and row.get("transaction_id") == cid
            ]
            calls = event_lines(cid, "tool_call")
            outcomes = event_lines(cid, "tool_result")
            if (
                len(rows) != 1
                or len(calls) != 1
                or len(outcomes) != 1
                or not _complete_original_post(rows[0])
                or not approved_xss_write(cid, calls, outcomes, rows[0])
            ):
                return False
            http_rows.append(rows[0])
            http_results.append(outcomes[0])
        baseline, probe = http_rows
        base_request, probe_request = baseline["request"], probe["request"]
        base_fields, probe_fields = _unique_form_fields(baseline), _unique_form_fields(probe)
        parameter, marker = args["parameter"], args["probe_id"]
        before_html = baseline["response"]["body"]["text"]
        after_html = probe["response"]["body"]["text"]
        if (
            base_request.get("url") != probe_request.get("url")
            or not context_link(base_request, probe_request)
            or base_fields is None or probe_fields is None
            or list(base_fields) != list(probe_fields)
            or parameter not in base_fields
            or marker in base_fields[parameter]
            or marker not in probe_fields[parameter]
            or marker in before_html
            or marker not in after_html
            or [name for name in base_fields if base_fields[name] != probe_fields[name]]
                != [parameter]
            or any(marker in value for name, value in probe_fields.items() if name != parameter)
        ):
            return False
        url = base_request["url"]
        parts = urlsplit(url)
        target = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        if finding.target != target:
            return False
        observed: list[dict] = []
        browser_calls: list[int] = []
        browser_results: list[int] = []
        for cid, role, source in zip(
            ids[2:], ("baseline", "probe"), ids[:2], strict=True
        ):
            matches = [
                row for row in observations
                if row.get("run_id") == result.run_id and row.get("call_id") == cid
            ]
            calls = event_lines(cid, "tool_call")
            outcomes = event_lines(cid, "tool_result")
            if len(matches) != 1 or len(calls) != 1 or len(outcomes) != 1:
                return False
            ob = matches[0]
            browser_call = events[calls[0] - 1]["data"]
            browser_result = events[outcomes[0] - 1]["data"]
            browser_args = browser_call.get("arguments")
            if (
                browser_call.get("name") != "xss_browser_probe_post"
                or browser_result.get("name") != "xss_browser_probe_post"
                or browser_result.get("status") != "ok"
                or browser_result.get("synthetic") is not False
                or not isinstance(browser_args, dict)
                or browser_args.get("baseline_call_id") != ids[0]
                or browser_args.get("probe_call_id") != ids[1]
                or browser_args.get("probe_id") != marker
                or browser_args.get("parameter") != parameter
                or browser_args.get("input_location") != "form_body"
                or browser_args.get("method") != "POST"
                or browser_args.get("url") != url
                or browser_args.get("observation_role") != role
                or ob.get("source_kind") != "browser_runtime"
                or ob.get("observation_kind") != "reflected"
                or ob.get("source_transaction_id") != source
                or ob.get("baseline_transaction_id") != ids[0]
                or ob.get("probe_transaction_id") != ids[1]
                or ob.get("display_url") != target
                or ob.get("request_method") != "POST"
                or ob.get("input_location") != "form_body"
                or ob.get("observation_role") != role
                or ob.get("navigation_method") != "POST"
                or ob.get("navigation_post_count") != 1
                or ob.get("observed_value_sha256")
                    != hashlib.sha256(probe_fields[parameter].encode()).hexdigest()
                or ob.get("observation_complete") is not True
                or ob.get("blocked_requests") != 0
                or ob.get("response_modified") is not False
                or ob.get("devtools_injected") is not False
                or type(ob.get("observation_window_ms")) is not int
                or not 1000 <= ob["observation_window_ms"] <= 10000
                or not _post_probe_result_matches(
                    browser_result, ob, cid, http_rows[0 if role == "baseline" else 1]
                )
            ):
                return False
            observed.append(ob)
            browser_calls.append(calls[0])
            browser_results.append(outcomes[0])
        control, attack = observed
        times = [
            _ordered_timestamp(item)
            for item in (
                baseline.get("execution", {}).get("sent_at"),
                probe.get("execution", {}).get("sent_at"),
                control.get("observed_at"), attack.get("observed_at"),
            )
        ]
        executed = finding.verdict == Verdict.FAIL
        if (
            any(value is None for value in times)
            or not times[0] < times[1] < times[2] < times[3]
            or not http_results[0] < http_results[1] < browser_calls[0]
                < browser_results[0] < browser_calls[1] < browser_results[1]
                < verifier_call_line
            or control.get("probe_executed") is not False
            or control.get("dom_element_created") is not False
            or control.get("literal_value_visible") is not False
            or attack.get("probe_executed") is not executed
            or finding.reason_code != (
                "XSS_BROWSER_EXECUTION" if executed else "XSS_BROWSER_SAFE_RENDER"
            )
            or not entries
            or any(
                link.get("status") != "linked"
                or not isinstance(link.get("tool_result_line"), int)
                or link["tool_result_line"] >= verifier_call_line
                for link in entries
            )
        ):
            return False
        if executed:
            return (
                attack.get("render_mode") == "html"
                and attack.get("dom_element_created") is True
            ) or (
                attack.get("render_mode") == "undetermined"
                and attack.get("dom_element_created") is False
                and attack.get("literal_value_visible") is False
                and _linked_post_script_execution(
                    baseline, probe, parameter, marker, attack
                )
            )
        return (
            attack.get("render_mode") == "text"
            and attack.get("literal_value_visible") is True
            and attack.get("dom_element_created") is False
        )

    def verified_xss_event(finding: Finding, entries: list[dict]) -> bool:
        expected = to_jsonable(finding)
        emitted = [
            (line, event["data"].get("call_id"))
            for line, event in enumerate(events, 1)
            if event.get("run_id") == result.run_id
            and event.get("event") == "finding"
            and isinstance(event.get("data"), dict)
            and event["data"].get("finding") == expected
        ]
        if len(emitted) != 1:
            return False
        finding_line, verifier_id = emitted[0]
        calls = event_lines(verifier_id, "tool_call")
        results = event_lines(verifier_id, "tool_result")
        if len(calls) != 1 or len(results) != 1 or not calls[0] < results[0] < finding_line:
            return False
        call = events[calls[0] - 1]["data"]
        result_data = events[results[0] - 1]["data"]
        args = call.get("arguments")
        if not isinstance(call.get("name"), str):
            return False
        variant = {
            "xss_verify_reflected": "reflected",
            "xss_verify_dom": "dom",
        }.get(call.get("name"))
        if (
            variant == "reflected"
            and isinstance(args, dict)
            and args.get("input_location") == "form_body"
            and result_data.get("name") == "xss_verify_reflected"
            and result_data.get("status") == "ok"
            and result_data.get("synthetic") is False
        ):
            return verified_post_reflected(
                finding, entries, args, result_data, calls[0], expected
            )
        if variant is not None:
            if (
                finding.check not in {"xss", f"{variant}_xss"}
                or result_data.get("name") != call["name"]
                or result_data.get("status") != "ok"
                or result_data.get("synthetic") is not False
                or result_data.get("truncated") is not False
                or not isinstance(args, dict)
                or any(
                    not isinstance(args.get(key), str) or not args[key]
                    for key in (
                        "baseline_call_id",
                        "probe_call_id",
                        "observation_call_id",
                        "parameter",
                        "probe_id",
                    )
                )
            ):
                return False
            default_location = "query" if variant == "reflected" else "fragment_query"
            input_location = args.get("input_location", default_location)
            if (
                not isinstance(input_location, str)
                or input_location not in {"query", "fragment_query"}
                or (variant == "reflected" and input_location != "query")
            ):
                return False
            try:
                content = json.loads(result_data.get("content", ""))
            except (TypeError, ValueError):
                return False
            ids = {
                args["baseline_call_id"],
                args["probe_call_id"],
                args["observation_call_id"],
            }
            matches = [
                row
                for row in observations
                if row.get("run_id") == result.run_id
                and row.get("call_id") == args["observation_call_id"]
            ]
            if (
                len(ids) != 3
                or ids != {ref.call_id for ref in finding.evidence}
                or len(matches) != 1
            ):
                return False
            ob = matches[0]
            executed = finding.verdict == Verdict.FAIL
            browser_calls = event_lines(args["observation_call_id"], "tool_call")
            if len(browser_calls) != 1:
                return False
            browser_args = events[browser_calls[0] - 1]["data"].get("arguments")
            browser_results = event_lines(args["observation_call_id"], "tool_result")
            if len(browser_results) != 1:
                return False
            try:
                browser_content = json.loads(events[browser_results[0] - 1]["data"].get("content"))
            except (TypeError, ValueError):
                return False
            hashes = []
            http_records = []
            for source in (args["baseline_call_id"], args["probe_call_id"]):
                rows = [
                    row
                    for row in records
                    if row.get("run_id") == result.run_id and row.get("transaction_id") == source
                ]
                if len(rows) != 1:
                    return False
                http_records.append(rows[0])
                hashes.append(public_record_digest(rows[0]))

            script_string_execution = (
                variant == "reflected"
                and executed
                and _linked_script_string_execution(
                    http_records[0],
                    http_records[1],
                    args["parameter"],
                    args["probe_id"],
                    ob,
                )
            )

            return (
                content == expected
                and isinstance(browser_content, dict)
                and browser_content.get("http_record_sha256") == hashes
                and isinstance(browser_args, dict)
                and browser_args.get("mode") == variant
                and browser_args.get("input_location", default_location) == input_location
                and browser_content.get("input_location", default_location) == input_location
                and browser_args.get("parameter") == args["parameter"]
                and browser_args.get("probe_id") == args["probe_id"]
                and browser_args.get("baseline_call_id") == args["baseline_call_id"]
                and browser_args.get("probe_call_id") == args["probe_call_id"]
                and ob.get("source_kind") == "browser_runtime"
                and ob.get("observation_kind") == variant
                and ob.get("input_location", default_location) == input_location
                and ob.get("baseline_transaction_id") == args["baseline_call_id"]
                and ob.get("source_transaction_id") == args["probe_call_id"]
                and ob.get("display_url") == finding.target
                and ob.get("baseline_observation_complete") is True
                and ob.get("baseline_probe_executed") is False
                and ob.get("baseline_dom_element_created") is False
                and ob.get("baseline_literal_value_visible") is False
                and ob.get("baseline_reproduced_after_reload") is True
                and ob.get("observation_complete") is True
                and ob.get("reproduced_after_reload") is True
                and ob.get("probe_executed") is executed
                and (
                    (
                        ob.get("dom_element_created") is executed
                        and ob.get("render_mode") == ("html" if executed else "text")
                    )
                    or script_string_execution
                )
                and (executed or ob.get("literal_value_visible") is True)
                and ob.get("response_modified") is False
                and ob.get("devtools_injected") is False
                and type(ob.get("observation_window_ms")) is int
                and 1000 <= ob["observation_window_ms"] <= 10000
                and bool(entries)
                and all(
                    link["status"] == "linked" and link["tool_result_line"] < calls[0]
                    for link in entries
                )
            )
        if (
            finding.check not in {"xss", "stored_xss"}
            or call.get("name") not in {
                "xss_verify_stored", "xss_verify_stored_generic",
                "xss_verify_admin_stored",
            }
            or result_data.get("name") != call["name"]
            or result_data.get("status") != "ok"
            or result_data.get("synthetic") is not False
            or not isinstance(args, dict)
        ):
            return False
        keys = ("baseline_call_id", "write_call_id", "read_call_id", "observation_call_id")
        if not all(isinstance(args.get(key), str) and args[key] for key in keys):
            return False
        ids = {args[key] for key in keys}
        if len(ids) != 4 or ids != {ref.call_id for ref in finding.evidence}:
            return False
        matches = [
            row
            for row in observations
            if row.get("run_id") == result.run_id
            and row.get("call_id") == args["observation_call_id"]
        ]
        if len(matches) != 1:
            return False
        ob = matches[0]
        executed = finding.verdict == Verdict.FAIL
        if call["name"] == "xss_verify_admin_stored":
            try:
                content = json.loads(result_data.get("content", ""))
            except (TypeError, ValueError):
                return False
            if (
                len(finding.evidence) != 4
                or tuple(ref.call_id for ref in finding.evidence)
                != tuple(args[key] for key in keys)
            ):
                return False
            browser_calls = event_lines(args["observation_call_id"], "tool_call")
            browser_results = event_lines(args["observation_call_id"], "tool_result")
            if len(browser_calls) != 1 or len(browser_results) != 1:
                return False
            browser_call = events[browser_calls[0] - 1]["data"]
            browser_result = events[browser_results[0] - 1]["data"]
            browser_args = browser_call.get("arguments")
            return (
                finding.check == "xss"
                and finding.verdict in {Verdict.PASS, Verdict.FAIL}
                and finding.reason_code == (
                    "XSS_BROWSER_EXECUTION" if executed else "XSS_BROWSER_SAFE_RENDER"
                )
                and isinstance(args.get("probe_id"), str) and bool(args["probe_id"])
                and content == expected
                and result_data.get("truncated") is False
                and ob.get("source_kind") == "browser_runtime"
                and ob.get("observation_kind") == "admin_stored"
                and ob.get("baseline_transaction_id") == args["baseline_call_id"]
                and ob.get("write_transaction_id") == args["write_call_id"]
                and ob.get("source_transaction_id") == args["read_call_id"]
                and ob.get("display_url") == finding.target
                and browser_call.get("name") == browser_result.get("name")
                == "xss_browser_observe_admin_stored"
                and isinstance(browser_args, dict)
                and all(
                    browser_args.get(key) == args[key]
                    for key in (
                        "baseline_call_id", "write_call_id", "read_call_id", "probe_id",
                    )
                )
                and browser_args.get("action") == ob.get("action")
                and browser_result.get("status") == "ok"
                and browser_result.get("synthetic") is False
                and _admin_stored_result_matches(
                    browser_result, ob, args["observation_call_id"],
                )
                and ob.get("action") in {
                    "click_payload", "ctrl_z", "attachment_preview",
                }
                and ob.get("admin_action_completed") is True
                and ob.get("admin_probe_before_action") is False
                and ob.get("observation_complete") is True
                and ob.get("reproduced_after_reload") is True
                and ob.get("probe_executed") is executed
                and ob.get("dom_element_created") is executed
                and ob.get("render_mode") == ("html" if executed else "text")
                and (executed or ob.get("literal_value_visible") is True)
                and ob.get("probe_absent_before_render") is True
                and (
                    ob.get("probe_effect_after_render") is True
                    and ob.get("probe_stable_after_reload") is True
                    if executed
                    else ob.get("probe_absent_after_render") is True
                    and ob.get("probe_absent_after_reload") is True
                )
                and ob.get("response_modified") is False
                and ob.get("devtools_injected") is False
                and ob.get("blocked_requests") == 0
                and type(ob.get("observation_window_ms")) is int
                and 1000 <= ob["observation_window_ms"] <= 10000
                and bool(entries)
                and all(
                    link["status"] == "linked" and link["tool_result_line"] < calls[0]
                    for link in entries
                )
            )
        if call["name"] == "xss_verify_stored_generic":
            try:
                content = json.loads(result_data.get("content", ""))
            except (TypeError, ValueError):
                return False
            write = [
                row
                for row in records
                if row.get("run_id") == result.run_id
                and row.get("transaction_id") == args["write_call_id"]
            ]
            baseline = [
                row
                for row in records
                if row.get("run_id") == result.run_id
                and row.get("transaction_id") == args["baseline_call_id"]
            ]
            read = [
                row
                for row in records
                if row.get("run_id") == result.run_id
                and row.get("transaction_id") == args["read_call_id"]
            ]
            browser_calls = event_lines(args["observation_call_id"], "tool_call")
            browser_results = event_lines(args["observation_call_id"], "tool_result")
            if not (
                len(write) == len(baseline) == len(read) == 1
                and len(browser_calls) == len(browser_results) == 1
            ):
                return False
            browser_call = events[browser_calls[0] - 1]["data"]
            browser_result = events[browser_results[0] - 1]["data"]
            probe_id = args.get("probe_id")
            values = _stored_write_values(write[0], probe_id) if isinstance(probe_id, str) else []
            write_request = write[0].get("request")
            baseline_response = baseline[0].get("response")
            read_response = read[0].get("response")
            write_body = write_request.get("body") if isinstance(write_request, dict) else None
            before_body = (
                baseline_response.get("body") if isinstance(baseline_response, dict) else None
            )
            after_body = read_response.get("body") if isinstance(read_response, dict) else None
            return (
                content == expected
                and result_data.get("truncated") is False
                and len(values) == 1
                and ob.get("observed_value_sha256")
                == hashlib.sha256(values[0].encode("utf-8")).hexdigest()
                and isinstance(write_body, dict)
                and isinstance(before_body, dict)
                and isinstance(after_body, dict)
                and before_body.get("state") == after_body.get("state") == "captured"
                and before_body.get("truncated") is after_body.get("truncated") is False
                and isinstance(before_body.get("text"), str)
                and isinstance(after_body.get("text"), str)
                and probe_id not in before_body["text"]
                and probe_id in after_body["text"]
                and ob.get("source_kind") == "browser_runtime"
                and ob.get("observation_kind") == "stored_generic"
                and ob.get("baseline_transaction_id") == args["baseline_call_id"]
                and ob.get("write_transaction_id") == args["write_call_id"]
                and ob.get("source_transaction_id") == args["read_call_id"]
                and ob.get("display_url") == finding.target
                and browser_call.get("name")
                == browser_result.get("name")
                == "xss_browser_observe_stored_generic"
                and isinstance(browser_call.get("arguments"), dict)
                and all(
                    browser_call["arguments"].get(key) == args[key]
                    for key in ("baseline_call_id", "write_call_id", "read_call_id", "probe_id")
                )
                and browser_result.get("status") == "ok"
                and browser_result.get("synthetic") is False
                and _stored_generic_result_matches(browser_result, ob, args["observation_call_id"])
                and ob.get("blocked_requests") == 0
                and ob.get("observation_complete") is True
                and ob.get("reproduced_after_reload") is True
                and ob.get("probe_executed") is executed
                and ob.get("dom_element_created") is executed
                and ob.get("render_mode") == ("html" if executed else "text")
                and (executed or ob.get("literal_value_visible") is True)
                and ob.get("probe_absent_before_render") is True
                and (
                    ob.get("probe_effect_after_render") is True
                    and ob.get("probe_stable_after_reload") is True
                    if executed
                    else ob.get("probe_absent_after_render") is True
                    and ob.get("probe_absent_after_reload") is True
                )
                and bool(entries)
                and all(
                    link["status"] == "linked" and link["tool_result_line"] < calls[0]
                    for link in entries
                )
            )
        return (
            ob.get("source_kind") == "browser_runtime"
            and ob.get("write_transaction_id") == args["write_call_id"]
            and ob.get("source_transaction_id") == args["read_call_id"]
            and ob.get("display_url") == finding.target
            and ob.get("observation_complete") is True
            and ob.get("reproduced_after_reload") is True
            and ob.get("probe_executed") is executed
            and ob.get("dom_element_created") is executed
            and ob.get("render_mode") == ("html" if executed else "text")
            and (executed or ob.get("literal_value_visible") is True)
            and ob.get("response_modified") is False
            and ob.get("devtools_injected") is False
            and type(ob.get("observation_window_ms")) is int
            and 1000 <= ob["observation_window_ms"] <= 10000
            and bool(entries)
            and all(
                link["status"] == "linked" and link["tool_result_line"] < calls[0]
                for link in entries
            )
        )

    for finding_index, finding in enumerate(result.findings):
        for ref in finding.evidence:
            calls = event_lines(ref.call_id, "tool_call")
            outcomes = event_lines(ref.call_id, "tool_result")
            if browser_links(finding_index, ref.call_id, calls, outcomes):
                continue
            source_ids = [ref.call_id]
            if len(calls) == 1:
                call = events[calls[0] - 1]["data"]
                arguments = call.get("arguments") or {}
                if call.get("name") == "http_extract":
                    source_ids = [arguments.get("transaction_id", "")]
                elif call.get("name") == "http_compare":
                    source_ids = [arguments.get("baseline_id", ""), arguments.get("test_id", "")]
            for source_id in source_ids:
                source_calls = event_lines(source_id, "tool_call")
                source_results = event_lines(source_id, "tool_result")
                http = [
                    i
                    for i, r in enumerate(records, 1)
                    if r.get("run_id") == result.run_id
                    and r.get("transaction_id") == source_id
                    and r.get("response") is not None
                ]
                valid = (
                    len(calls)
                    == len(outcomes)
                    == len(http)
                    == len(source_calls)
                    == len(source_results)
                    == 1
                )
                if valid:
                    valid = (
                        calls[0] < outcomes[0]
                        and source_calls[0] < source_results[0]
                        and (source_id == ref.call_id or source_results[0] < calls[0])
                        and events[source_calls[0] - 1]["data"].get("name")
                        in {
                            "http_request", "http_send", "xss_send_marker_post",
                            "xss_send_planned_post",
                            "xss_stored_get_write", "xss_send_png_attachment",
                        }
                        and events[source_results[0] - 1]["data"].get("name")
                        == events[source_calls[0] - 1]["data"].get("name")
                        and events[outcomes[0] - 1]["data"].get("name")
                        == events[calls[0] - 1]["data"].get("name")
                        and events[outcomes[0] - 1]["data"].get("status") == "ok"
                        and events[source_results[0] - 1]["data"].get("status") == "ok"
                        and events[outcomes[0] - 1]["data"].get("synthetic") is not True
                        and events[source_results[0] - 1]["data"].get("synthetic") is not True
                        and (
                            events[source_calls[0] - 1]["data"].get("name")
                            != "xss_stored_get_write"
                            or approved_xss_write(
                                source_id,
                                source_calls,
                                source_results,
                                records[http[0] - 1],
                            )
                        )
                    )
                links.append(
                    {
                        "finding_index": finding_index,
                        "run_id": result.run_id,
                        "call_id": ref.call_id,
                        "source_call_id": source_id,
                        "source_tool_call_line": source_calls[0]
                        if len(source_calls) == 1
                        else None,
                        "source_tool_result_line": source_results[0]
                        if len(source_results) == 1
                        else None,
                        "status": "linked" if valid else "unresolved",
                        "events_path": str(Path(result.log_path).resolve()),
                        "tool_call_line": calls[0] if len(calls) == 1 else None,
                        "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
                        "transactions_path": str(transactions.resolve()),
                        "transaction_line": http[0] if len(http) == 1 else None,
                    }
                )
                if not valid:
                    issues.append(f"HTTP/성공 Tool 로그 연결 불충분: {ref.call_id} → {source_id}")
        if finding.check in {
            "xss",
            "stored_xss",
            "reflected_xss",
            "dom_xss",
        } and finding.verdict in {Verdict.PASS, Verdict.FAIL}:
            entries = [link for link in links if link["finding_index"] == finding_index]
            if not verified_xss_event(finding, entries):
                issues.append("XSS 판정 이벤트와 완료된 verifier 호출의 증거가 일치하지 않음")
                for link in entries:
                    link["status"] = "unresolved"
    return links, issues


def _xss_runtime_evidence_linked(finding: Finding, links: list[dict]) -> bool:
    if not finding.evidence:
        return False
    if any(
        not (matched := [link for link in links if link["call_id"] == ref.call_id])
        or any(link["status"] != "linked" for link in matched)
        for ref in finding.evidence
    ):
        return False
    return any(
        link["call_id"] in {ref.call_id for ref in finding.evidence}
        and link["status"] == "linked"
        and link["transactions_path"].endswith(".browser-observations.jsonl")
        for link in links
    )


def write_scan_report(
    scan_id: str,
    entries: list[tuple[ScanRequest, RunResult, Path]],
    out_dir: Path,
) -> tuple[dict[str, Path], dict[str, Any]]:
    runs, findings, coverage, rendered_results = [], [], [], []
    markdown = ["# 통합 웹·API 점검 보고서", "", f"점검 ID: {scan_id}", ""]
    for request, result, transactions in entries:
        links, issues = evidence_links(result, transactions)
        report_findings = []
        for idx, finding in enumerate(result.findings):
            if (
                finding.check in {"xss", "stored_xss", "reflected_xss", "dom_xss"}
                and finding.verdict in {Verdict.PASS, Verdict.FAIL}
                and not _xss_runtime_evidence_linked(
                    finding, [link for link in links if link["finding_index"] == idx]
                )
            ):
                issues.append("XSS 브라우저 런타임 관찰·HTTP 원본 링크 불충분")
                finding = replace(
                    finding,
                    verdict=Verdict.REVIEW,
                    reason_code="XSS_BROWSER_REPORT_LINK_UNAVAILABLE",
                    rationale="브라우저 런타임 관찰과 HTTP 원본의 보고서 연결이 불충분합니다.",
                    remediation="",
                    confirmed_impact="",
                    missing_evidence=(
                        *finding.missing_evidence,
                        "같은 실행의 브라우저 관찰·원본 HTTP 이벤트와 저장 줄 연결",
                    ),
                )
            report_findings.append(finding)
        report_result = replace(result, findings=tuple(report_findings))
        rendered_results.append(report_result)
        matching = [
            f
            for f in report_result.findings
            if f.check == request.check and f.target == request.target
        ]
        if result.stop_reason != "completed":
            issues.append(f"실행 미완료: {result.stop_reason}")
        if len(matching) != len(report_result.findings):
            issues.append("계획한 check/target 외 판정 포함")
        if not matching:
            issues.append("계획한 check/target과 일치하는 판정 없음")
        if any(f.verdict != "REVIEW" and not f.evidence for f in report_result.findings):
            issues.append("PASS/FAIL 판정의 증거 없음")
        verdicts = [f.verdict.value for f in matching]
        verdict = (
            "FAIL"
            if "FAIL" in verdicts
            else "REVIEW"
            if issues or not verdicts or "REVIEW" in verdicts
            else "PASS"
        )
        coverage.append(
            {
                "request_id": request.id,
                "check": request.check,
                "target": request.target,
                "run_id": result.run_id,
                "verdict": verdict,
                "complete": not issues,
                "issues": issues,
            }
        )
        report = json.loads(JsonReporter().render(report_result))
        runs.append(
            {
                "request_id": request.id,
                "report": report,
                "transactions_path": str(transactions.resolve()),
                "evidence_links": links,
            }
        )
        findings.extend(
            {"request_id": request.id, "run_id": result.run_id, **f} for f in report["findings"]
        )
    overall = (
        "FAIL"
        if any(f["verdict"] == "FAIL" for f in findings)
        else "REVIEW"
        if not coverage or any(c["verdict"] == "REVIEW" for c in coverage)
        else "PASS"
    )
    payload = {
        "schema_version": "scan-1",
        "scan_id": scan_id,
        "summary": {
            "verdict": overall,
            "requests": len(entries),
            "incomplete": sum(not c["complete"] for c in coverage),
            "total": len(findings),
            **{v: sum(f["verdict"] == v for f in findings) for v in ("PASS", "FAIL", "REVIEW")},
        },
        "coverage": coverage,
        "findings": findings,
        "runs": runs,
    }
    markdown.extend(
        [
            f"전체 판정: **{overall}**",
            f"{FAIL_TALLY_LABEL}: {payload['summary']['FAIL']}",
            "",
            "## 계획 대비 수행 결과",
            "",
            "| 요청 | 항목 | 대상 | 판정 | 완료 | 확인 사항 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for c in coverage:
        values = [
            c["request_id"],
            c["check"],
            c["target"],
            c["verdict"],
            c["complete"],
            "; ".join(c["issues"]),
        ]
        markdown.append("| " + " | ".join(_cell(v) for v in values) + " |")
    for (request, _, transactions), result, run in zip(
        entries, rendered_results, runs, strict=True
    ):
        worker_markdown = MarkdownReporter().render(
            result, _stored_transactions(transactions, result.run_id)
        )
        markdown.extend(
            [
                "",
                f"## 요청 {_cell(request.id)}",
                "",
                "\n".join(
                    "##" + line if line.startswith("#") else line
                    for line in worker_markdown.splitlines()
                ),
                "### 증거 위치 (줄 번호는 1부터 시작)",
                "",
            ]
        )
        for link in run["evidence_links"]:
            artifact = (
                f"브라우저 관찰 `{_cell(link['call_id'])}` (원본 HTTP "
                f"`{_cell(link['source_call_id'])}`)"
                if link["transactions_path"].endswith(".browser-observations.jsonl")
                else f"원본 `{_cell(link['source_call_id'])}`"
            )
            markdown.append(
                f"- `{_cell(link['call_id'])}` ({link['status']}): "
                f"{_cell(link['events_path'])} "
                f"호출 L{link['tool_call_line']} / 결과 L{link['tool_result_line']}; "
                f"{artifact} "
                f"호출 L{link['source_tool_call_line']} / 결과 L{link['source_tool_result_line']}; "
                f"{_cell(link['transactions_path'])} L{link['transaction_line']}"
            )
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / f"{scan_id}.scan.json", "markdown": out_dir / f"{scan_id}.scan.md"}
    paths["json"].write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    paths["markdown"].write_text("\n".join(markdown) + "\n", encoding="utf-8")
    return paths, payload
