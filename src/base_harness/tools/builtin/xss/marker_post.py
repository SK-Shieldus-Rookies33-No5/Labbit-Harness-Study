"""Submit one observed HTML form with a benign marker and private helper fields.

The model names the target field and marker, but does not receive the form's
hidden values. Only a complete same-worker GET capture may supply the form.
"""

from __future__ import annotations

from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlencode

import httpx

from base_harness.config import ToolLimits
from base_harness.redaction import is_sensitive_name, mask_url
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import ToolContext, ToolOutput, ToolSpec

from ..common.http import ProxySource, _capture
from ..common.request_budget import NetworkRequestBudget
from .http_chain import _origin
from .probe_plan import _MARKER, _NAME, _POST_BODY_LIMIT
from .reflected_dom import _html

_MAX_FORM_HTML = 128_000
_VALUE_INPUT_TYPES = frozenset({
    "hidden", "text", "search", "email", "url", "tel", "number", "date",
    "time", "month", "week", "datetime-local",
})
_CHOICE_INPUT_TYPES = frozenset({"checkbox", "radio"})
_SKIP_INPUT_TYPES = frozenset({"submit", "button", "reset"})


class _Form(HTMLParser):
    """Read conservative, static, URL-encoded form submission fields."""

    def __init__(self, document_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.document_url = document_url
        self.base_href: str | None = None
        self.forms: list[dict[str, Any]] = []
        self.current: dict[str, Any] | None = None
        self.capture: dict[str, Any] | None = None
        self.external_control = False
        self.malformed = False

    @staticmethod
    def _attrs(attrs: list[tuple[str, str | None]]) -> dict[str, str | None] | None:
        names = [name.lower() for name, _ in attrs]
        return dict(attrs) if len(names) == len(set(names)) else None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = self._attrs(attrs)
        if values is None:
            self.malformed = True
            return
        if tag == "base":
            if self.base_href is not None:
                self.malformed = True
            else:
                self.base_href = values.get("href")
            return
        if tag == "form":
            if self.current is not None:
                self.malformed = True
            self.current = {"attrs": values, "fields": [], "invalid": False}
            return
        if "form" in values:
            self.external_control = True
        if self.current is None:
            return
        if tag == "fieldset" and "disabled" in values:
            self.current["invalid"] = True
        if tag == "optgroup":
            self.current["invalid"] = True
        if tag == "script":
            self.current["invalid"] = True
        if tag in {"input", "textarea", "select", "button"} and any(
            key.startswith("on") or key in {"formaction", "formenctype"}
            for key in values
        ):
            self.current["invalid"] = True
        if self.capture is not None and tag in {"select", "textarea"}:
            self.current["invalid"] = True
            return
        if tag == "input":
            if "disabled" in values or not values.get("name"):
                return
            kind = (values.get("type") or "text").strip().lower()
            name = values["name"]
            if kind in _VALUE_INPUT_TYPES:
                self.current["fields"].append((name, values.get("value") or ""))
            elif kind in _CHOICE_INPUT_TYPES:
                if "checked" in values:
                    self.current["fields"].append((name, values.get("value") or "on"))
            elif kind in _SKIP_INPUT_TYPES:
                if name:
                    self.current["invalid"] = True
            else:
                self.current["invalid"] = True
        elif tag == "textarea":
            if "disabled" not in values and values.get("name"):
                self.capture = {"kind": "textarea", "name": values["name"], "text": []}
        elif tag == "select":
            if "disabled" not in values and values.get("name"):
                self.capture = {
                    "kind": "select", "name": values["name"], "multiple": "multiple" in values,
                    "options": [], "option": None,
                }
        elif tag == "option" and self.capture is not None:
            if self.capture["kind"] == "select":
                if self.capture["option"] is not None:
                    self._end_option()
                self.capture["option"] = {
                    "value": values.get("value"), "selected": "selected" in values,
                    "disabled": "disabled" in values, "text": [],
                }
        elif tag == "button" and values.get("name"):
            self.current["invalid"] = True

    def handle_data(self, data: str) -> None:
        if self.capture is None:
            return
        if self.capture["kind"] == "textarea":
            self.capture["text"].append(data)
        elif self.capture["option"] is not None:
            self.capture["option"]["text"].append(data)

    def _end_option(self) -> None:
        assert self.capture is not None
        option = self.capture["option"]
        if option is None:
            return
        self.capture["options"].append(option)
        self.capture["option"] = None

    def handle_endtag(self, tag: str) -> None:
        if tag == "option" and self.capture is not None and self.capture["kind"] == "select":
            self._end_option()
        elif tag == "textarea" and self.capture is not None:
            if self.capture["kind"] != "textarea":
                self.malformed = True
                return
            assert self.current is not None
            self.current["fields"].append((self.capture["name"], "".join(self.capture["text"])))
            self.capture = None
        elif tag == "select" and self.capture is not None:
            if self.capture["kind"] != "select":
                self.malformed = True
                return
            self._end_option()
            options = [item for item in self.capture["options"] if not item["disabled"]]
            chosen = [item for item in options if item["selected"]]
            if self.capture["multiple"] or len(chosen) > 1 or not options:
                self.current["invalid"] = True
            else:
                selected = chosen[0] if chosen else options[0]
                self.current["fields"].append((
                    self.capture["name"],
                    selected["value"] if selected["value"] is not None
                    else "".join(selected["text"]).strip(),
                ))
            self.capture = None
        elif tag == "form":
            if self.current is None or self.capture is not None:
                self.malformed = True
            else:
                self.forms.append(self.current)
            self.current = None

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag != "input":
            self.handle_endtag(tag)

    def selected_body(self, url: str, parameter: str, marker: str) -> str | None:
        """Return one exact form submission body or fail closed on ambiguity."""
        if self.malformed or self.current is not None or self.capture is not None:
            return None
        if self.external_control:
            return None
        base = self.document_url
        if self.base_href is not None:
            base = resolve_http_url(self.base_href, base) or ""
        matches: list[list[tuple[str, str]]] = []
        for form in self.forms:
            attrs = form["attrs"]
            if (
                form["invalid"]
                or (attrs.get("method") or "GET").strip().upper() != "POST"
                or (attrs.get("enctype") or "application/x-www-form-urlencoded").strip().lower()
                    != "application/x-www-form-urlencoded"
                or (attrs.get("target") or "_self").strip().lower() != "_self"
                or (attrs.get("accept-charset") or "utf-8").strip().lower() != "utf-8"
                or any(key.startswith("on") for key in attrs)
            ):
                continue
            action = resolve_http_url(attrs.get("action") or self.document_url, base)
            if action != url or _origin(action) != _origin(self.document_url):
                continue
            fields = form["fields"]
            if sum(name == parameter for name, _ in fields) != 1:
                continue
            if marker in self.document_url or any(marker in value for _, value in fields):
                continue
            matches.append(fields)
        if len(matches) != 1:
            return None
        modified = [
            (name, marker if name == parameter else value)
            for name, value in matches[0]
        ]
        body = urlencode(modified)
        return body if body and len(body.encode("utf-8")) <= _POST_BODY_LIMIT else None


def xss_send_marker_post_tool(
    store: TransactionStore,
    limits: ToolLimits,
    *,
    auth_store: AuthContextStore | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource = None,
    network_budget: NetworkRequestBudget | None = None,
) -> ToolSpec:
    """Build and send a one-time benign marker POST from observed HTML controls."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if not context.approval_ref:
            return ToolOutput("Individual marker POST approval is required", is_error=True)
        if (
            arguments["method"] != "POST"
            or not _NAME.fullmatch(arguments["parameter"])
            or is_sensitive_name(arguments["parameter"])
            or not _MARKER.fullmatch(arguments["marker"])
            or mask_url(arguments["url"]) != arguments["url"]
        ):
            return ToolOutput("Invalid marker POST target or field", is_error=True)
        source_id = arguments["source_call_id"]
        if source_id == context.call_id or source_id not in context.evidence_ids:
            return ToolOutput("Same-worker GET form evidence required", is_error=True)
        source = store.get(context.run_id, source_id)
        if (
            not isinstance(source, dict)
            or source.get("transaction_id") != source_id
            or source.get("run_id") != context.run_id
            or "reference" in source
        ):
            return ToolOutput("Same-worker GET form evidence required", is_error=True)
        html = _html(source)
        request = source.get("request") or {}
        if (
            html is None or len(html) > _MAX_FORM_HTML
            or arguments["marker"] in html
            or not isinstance(request, dict)
            or not isinstance(request.get("url"), str)
            or _origin(request["url"]) != _origin(arguments["url"])
        ):
            return ToolOutput("Complete same-origin HTML form evidence required", is_error=True)
        auth_id = request.get("auth_context_id")
        if auth_id is not None and (
            not isinstance(auth_id, str) or not auth_id or auth_store is None
        ):
            return ToolOutput("Registered authentication context required", is_error=True)
        if not auth_id:
            headers = request.get("headers") or []
            if any(
                isinstance(header, dict)
                and is_sensitive_name(str(header.get("name", "")))
                for header in headers
            ):
                return ToolOutput("Registered authentication context required", is_error=True)
        parser = _Form(request["url"])
        try:
            parser.feed(html)
            parser.close()
            body = parser.selected_body(
                arguments["url"], arguments["parameter"], arguments["marker"]
            )
        except (ValueError, TypeError, RecursionError, AssertionError):
            body = None
        if body is None:
            return ToolOutput(
                "No unique supported POST form and field at approved URL", is_error=True
            )
        send_args: dict[str, Any] = {
            "url": arguments["url"], "method": "POST",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        }
        if auth_id:
            send_args["auth_context_id"] = auth_id
        # The full body, including hidden fields, stays in the private record.
        return _capture(
            send_args, body, context, store, limits, transport, proxy,
            auth_store, network_budget,
        )

    return ToolSpec(
        name="xss_send_marker_post",
        description=(
            "Send one separately approved benign-marker POST from a complete same-worker "
            "GET HTML form. URL must exactly match one observed POST action; parameter must "
            "occur once. Hidden form helpers stay private. Follow with xss_probe_plan, "
            "xss_send_planned_post, browser observations and xss_verify_reflected."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 1},
                "method": {"type": "string", "const": "POST"},
                "source_call_id": {"type": "string", "minLength": 1},
                "parameter": {"type": "string", "minLength": 1},
                "marker": {"type": "string", "minLength": 8, "maxLength": 80},
            },
            "required": ["url", "method", "source_call_id", "parameter", "marker"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=True,
        url_params=("url",),
    )
