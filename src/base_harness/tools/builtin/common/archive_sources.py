"""Pure readers of bounded public response text; these functions never fetch references."""

import re
from dataclasses import dataclass
from urllib.parse import unquote, unquote_plus, urlsplit

from base_harness.redaction import is_sensitive_name
from base_harness.tools.urls import resolve_http_url

from ..xss.js_discovery import _code_mask, _spa_route_usage, _without_comments
from .api_inventory import _has_unsupported_js_get
from .endpoints import _candidates, _Links


@dataclass(frozen=True)
class Reference:
    kind: str
    method: str
    target: str
    rule: str
    parameters: tuple[str, ...] = ()


LIMIT = 65536
MARKERS = ("[masked]", "[redacted]", "[path]")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")


def parameter_names(url):
    return tuple(
        sorted(
            {
                name
                for pair in urlsplit(url).query.split("&")
                if NAME.fullmatch(name := unquote_plus(pair.partition("=")[0]))
                and not is_sensitive_name(name)
            }
        )
    )


def safe_reference(raw, base):
    if not isinstance(raw, str) or len(raw) > 2048:
        return None
    absolute = resolve_http_url(raw, base)
    if not absolute or urlsplit(absolute)[:2] != urlsplit(base)[:2]:
        return None
    path = urlsplit(absolute).path
    route = urlsplit(raw).fragment
    if route.startswith(("/", "!/")):
        route = route.partition("?")[0]
        if not re.fullmatch(r"!?/(?!/)[A-Za-z0-9_./~%-]*", route):
            return None
        path += "#" + route
        absolute += "#" + route
    decoded = unquote(path)
    if (
        any(m in decoded.lower() for m in MARKERS)
        or re.search(r"[\x00-\x20\x7f\\;=?@]", decoded)
        or any(s in {".", ".."} or is_sensitive_name(s) for s in decoded.split("/") if s)
    ):
        return None
    return absolute


def archived_body(response):
    body = response.get("body")
    if not isinstance(body, dict):
        return None, "unavailable_body"
    value = body.get("text")
    if (
        body.get("state") == "redacted"
        or body.get("redacted")
        or (isinstance(value, str) and any(m in value[:LIMIT].lower() for m in MARKERS))
    ):
        return None, "redacted_body"
    if body.get("truncated") or isinstance(value, str) and len(value) > LIMIT:
        return None, "truncated_body"
    if (
        body.get("state") != "captured"
        or body.get("truncated") is not False
        or not isinstance(value, str)
    ):
        return None, "unavailable_body"
    return value, None


def recorded_http(response, mime, text):
    if text is not None and len(text) > LIMIT:
        raise ValueError("oversized HTTP document")
    refs = []
    if 300 <= response["status"] < 400:
        locations = [
            h["value"] for h in response.get("headers", []) if h["name"].lower() == "location"
        ]
        if len(locations) == 1:
            refs.append(Reference("page_route", "UNKNOWN", locations[0], "redirect"))
    if text is not None and mime in {"application/json", "application/vnd.oai.openapi+json"}:
        for method, raw, rule in _candidates(text, mime):
            refs.append(Reference("api_endpoint", method, raw, rule))
    return refs


class _Document(_Links):
    def __init__(self):
        super().__init__()
        self.refs = []
        self.forms = []
        self.ids = {}
        self.controls = []
        self.current = None
        self.shell = False

    def handle_starttag(self, tag, attrs):
        a = dict(reversed(attrs))
        if tag in {"a", "base"}:
            super().handle_starttag(tag, attrs)
            if self.items:
                method, href = self.items.pop()
                self.refs.append(Reference("page_route", method, href, "anchor"))
        elif tag == "script" and a.get("src"):
            self.refs.append(Reference("script", "GET", a["src"], "script"))
        elif tag == "form":
            if self.current is not None:
                raise ValueError("ambiguous nested form")
            self.current = len(self.forms)
            self.forms.append((a.get("action") or "", (a.get("method") or "GET").upper()))
            if a.get("id"):
                self.ids[a["id"]] = None if a["id"] in self.ids else self.current
        elif tag in {"input", "select", "button", "textarea"}:
            name = a.get("name") or ""
            if (
                (a.get("type") or "").lower() != "password"
                and NAME.fullmatch(name)
                and not is_sensitive_name(name)
            ):
                self.controls.append((self.current, a.get("form"), name))
        elif tag in {"div", "main"} and a.get("id") in {"root", "app", "__next"}:
            self.shell = True

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def archived_html(text):
    if len(text) > LIMIT:
        raise ValueError("oversized HTML")
    parser = _Document()
    parser.feed(text)
    parser.close()
    names = [set() for _ in parser.forms]
    for parent, explicit, name in parser.controls:
        owner = parent if explicit is None else parser.ids.get(explicit)
        if owner is not None:
            names[owner].add(name)
    for i, (action, method) in enumerate(parser.forms):
        if method in {"POST", "GET"}:
            parser.refs.append(
                Reference("form_action", method, action, "form", tuple(sorted(names[i])))
            )
    return parser.refs, parser.shell


_FETCH = re.compile(r"""fetch\s*\(\s*(["'])(/[^"'\\\s]{1,1024})\1\s*\)""")


def archived_js(text):
    if len(text) > LIMIT:
        raise ValueError("oversized JavaScript")
    source = _without_comments(text)
    code = _code_mask(source)
    refs = []
    unsupported = int(_has_unsupported_js_get(source))
    for match in re.finditer(r"(?<![\w$.])fetch\s*\(", code):
        literal = _FETCH.match(source, match.start())
        if literal:
            refs.append(Reference("api_endpoint", "GET", literal[2], "fetch"))
        else:
            unsupported += 1
    routes = _spa_route_usage(source)
    for match in re.finditer(r"\b(?:path|to|href)\s*:", code):
        literal = re.match(r"""\s*(["'])(/[A-Za-z0-9_./~-]*)\1\s*(?=[,}])""", source[match.end() :])
        if not literal:
            unsupported += 1
        elif routes.get(literal[2]):
            refs.append(Reference("page_route", "GET", "#" + literal[2], "hash_route"))
    return refs, unsupported
