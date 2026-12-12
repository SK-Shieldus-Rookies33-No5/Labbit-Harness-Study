"""Build a bounded, provenance-aware API inventory from current-worker captures."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import harvest_record_secrets, mask_text, mask_url
from base_harness.tools.transactions import TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import PublicBound, ToolContext, ToolOutput, ToolSpec

from .endpoints import _candidates, _origin

# Appended next to the withheld issue so a worker stops re-calling and does not read the empty
# result as "no endpoints" (run 7bf1258c: every inventory call from round 3 on was withheld
# and workers kept calling). The guard itself is unchanged.
SECRET_COVERAGE_WITHHELD_HINT = (
    "[secret_coverage_incomplete] the withheld state is run-wide and does not clear by calling "
    "this tool again; an empty endpoint list here does not mean the target has no endpoints. "
    "Do not repeat the call: read the HTML/JavaScript responses this worker fetched with "
    "http_extract, and report the inventory as unavailable for this reason."
)
_JS_TYPES = {"application/javascript", "text/javascript", "application/x-javascript"}
_CONTENT_TYPES = _JS_TYPES | {"text/html", "application/json", "application/vnd.oai.openapi+json"}
_JS_LITERAL = re.compile(
    r"(?P<quote>['\"`])(?:(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) )?"
    r"(?P<path>/[A-Za-z0-9_./{}%-]{1,250})(?P=quote)"
)
# The captured bank bundle uses Q for its request helper (including GET and POST).
# A generic call target also matches Array(...) and JavaScript control constructs.
_JS_GET_CALL = r"(?<![A-Za-z0-9_$.])Q\s{0,16}\(\s{0,16}"
_JS_ANY_CALL = (
    r"(?<![A-Za-z0-9_$.])(?P<callee>[A-Za-z_$][A-Za-z0-9_$]{0,63})"
    r"\s{0,16}\(\s{0,16}"
)
_JS_NON_REQUEST_CALLS = {
    "Array", "BigInt", "Boolean", "Date", "Function", "Map", "Number", "Object",
    "Promise", "RegExp", "Set", "String", "Symbol", "for", "if", "switch", "while",
    "with",
}
_JS_GET_TEMPLATE = re.compile(
    _JS_GET_CALL + r"['\"]GET['\"]\s*,\s*`(?P<path>/[A-Za-z0-9_./${}()-]{1,250})`"
)
_JS_POST_TEMPLATE = re.compile(
    _JS_GET_CALL + r"['\"]POST['\"]\s*,\s*`(?P<path>/[A-Za-z0-9_./${}()-]{1,250})`"
)
_JS_POST_LITERAL = re.compile(
    _JS_GET_CALL + r"['\"]POST['\"]\s*,\s*['\"](?P<path>/[A-Za-z0-9_./{}%-]{1,250})['\"]"
)
_JS_TEMPLATE_ID = re.compile(
    r"\$\{[A-Za-z_$][A-Za-z0-9_$]*(?:\([A-Za-z_$][A-Za-z0-9_$]*\))?\}"
)
_JS_DYNAMIC_GET = re.compile(
    _JS_ANY_CALL
    + r"['\"]GET['\"]\s*,\s*(?:`/[^`]{1,250}`|['\"]/[^'\"]{1,250}['\"]\s*\+)"
)
_STATIC_SUFFIX = re.compile(r"\.(?:js|css|map|png|jpe?g|svg|ico|woff2?|ttf|webp|gif)$", re.I)
_MAX_BODY_CHARS = 1_000_000
_MAX_NEXT_FETCHES = 50

# Iter43 slice A (RFC 2.3): what the model and the audit log see. The handler document above is
# unchanged and stays the in-process copy (`internal_content`) that worker aggregation reads.
PUBLIC_MAX_BYTES = 16_000
_PUBLIC_MAX_FETCHES = 10
_PUBLIC_FETCH_URL_BYTES = 300
_PUBLIC_ROW_BYTES = 1_200
API_INVENTORY_OVERFLOW = (
    '{"v":2,"analysis_status":"partial","issues":["inventory result could not be shown within '
    'the output bound"],"endpoints_omitted":null,"overflow":true}'
)
# One code per sentence of the handler's `limitations`; the sentences are the legend in
# prompts/tools/api_inventory/description.md. Order and wording are the handler's.
LIMITATION_CODES = {
    "Only raw HTTP traffic and documents captured by this worker were examined.":
        "current_worker_captures_only",
    "Examined transaction IDs contain only captures at the requested origin; "
    "other-origin and invalid-URL captures are listed as skipped.":
        "examined_ids_requested_origin_only_others_skipped",
    "Earlier-worker raw captures are not reexamined; a private run-wide "
    "secret index filters current URLs, and incomplete secret coverage "
    "withholds all URL output.":
        "earlier_worker_captures_not_reexamined_secret_index_filters_urls",
    "Unvisited authenticated flows, undisclosed server routes, and unprovided "
    "API specifications may be missing.":
        "unvisited_or_undisclosed_routes_may_be_missing",
    "JavaScript strings and declared paths are candidates until requested "
    "and verified.":
        "js_candidates_unverified_until_requested",
    "JavaScript GET templates outside the supported Q(...) request-call "
    "shape are unassessed; API coverage is not guaranteed.":
        "unsupported_js_get_templates_unassessed",
}
# Every top-level key the handler writes, always. A masked document with any other key set
# (a key renamed by literal masking, or one missing) cannot be projected.
HANDLER_KEYS = frozenset({
    "origin", "endpoints", "transactions_examined", "examined_transaction_ids",
    "skipped_out_of_origin_transaction_ids", "source_counts", "next_fetches", "truncated",
    "analysis_status", "issues", "completeness", "limitations",
})
PUBLIC_KEYS = (
    "v", "origin", "analysis_status", "truncated", "issues", "transactions_examined",
    "source_counts", "completeness", "limitation_codes", "next_fetches",
    "next_fetches_omitted", "endpoints", "endpoints_omitted", "examined_transaction_id_count",
    "skipped_out_of_origin_transaction_id_count",
)
_OVERFLOW_KEYS = frozenset({"v", "analysis_status", "issues", "endpoints_omitted", "overflow"})


def _compact(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def project_api_inventory(text: str) -> str:
    """Version 2 public document from the masked handler document (RFC 2.3).

    Reads the handler's keys by name and adds no string that was not in the masked text apart
    from fixed key names and codes. Any surprise raises, and the executor then emits the
    overflow document instead of a cut."""
    doc = json.loads(text)
    if not isinstance(doc, dict) or set(doc) != HANDLER_KEYS:
        raise ValueError("unexpected inventory document")
    examined = doc["examined_transaction_ids"]
    skipped = doc["skipped_out_of_origin_transaction_ids"]
    fetches = doc["next_fetches"]
    rows = doc["endpoints"]
    limitations = doc["limitations"]
    if not all(isinstance(item, list) for item in (examined, skipped, fetches, rows, limitations)):
        raise ValueError("unexpected inventory document")
    codes = [LIMITATION_CODES[sentence] for sentence in limitations]
    shown_fetches = [
        fetch for fetch in fetches
        if isinstance(fetch, dict) and isinstance(fetch.get("url"), str)
        and _utf8_len(fetch["url"]) <= _PUBLIC_FETCH_URL_BYTES
    ][:_PUBLIC_MAX_FETCHES]
    public: dict[str, Any] = {
        "v": 2,
        "origin": doc["origin"],
        "analysis_status": doc["analysis_status"],
        "truncated": doc["truncated"],
        "issues": doc["issues"],
        "transactions_examined": doc["transactions_examined"],
        "source_counts": doc["source_counts"],
        "completeness": doc["completeness"],
        "limitation_codes": codes,
        "next_fetches": shown_fetches,
        "next_fetches_omitted": len(fetches) - len(shown_fetches),
        "endpoints": [],
        # Sized with every row omitted: the count only shrinks as rows are added.
        "endpoints_omitted": len(rows),
        "examined_transaction_id_count": len(examined),
        "skipped_out_of_origin_transaction_id_count": len(skipped),
    }
    used = _utf8_len(_compact(public))
    if used > PUBLIC_MAX_BYTES:
        public["next_fetches"] = []
        public["next_fetches_omitted"] = len(fetches)
        used = _utf8_len(_compact(public))
        if used > PUBLIC_MAX_BYTES:
            return API_INVENTORY_OVERFLOW
    shown: list[Any] = []
    for row in rows:
        size = _utf8_len(_compact(row))
        if size > _PUBLIC_ROW_BYTES:
            continue
        size += 1 if shown else 0
        if used + size > PUBLIC_MAX_BYTES:
            break
        shown.append(row)
        used += size
    public["endpoints"] = shown
    public["endpoints_omitted"] = len(rows) - len(shown)
    return _compact(public)


def is_api_inventory_v2(text: str) -> bool:
    """Shape check of the public document: version 2 with its closed key set, or the overflow."""
    try:
        doc = json.loads(text)
    except ValueError:
        return False
    if (
        not isinstance(doc, dict) or type(doc.get("v")) is not int or doc["v"] != 2
        or not isinstance(doc.get("analysis_status"), str)
        or not isinstance(doc.get("issues"), list)
    ):
        return False
    if doc.get("overflow") is True:
        return set(doc) == _OVERFLOW_KEYS
    return (
        list(doc) == list(PUBLIC_KEYS)
        and isinstance(doc["endpoints"], list)
        and isinstance(doc["limitation_codes"], list)
        and all(code in LIMITATION_CODES.values() for code in doc["limitation_codes"])
    )


API_INVENTORY_BOUND = PublicBound(
    max_bytes=PUBLIC_MAX_BYTES,
    overflow=API_INVENTORY_OVERFLOW,
    project=project_api_inventory,
    validate=is_api_inventory_v2,
)


def secret_coverage_unverified(
    store: TransactionStore, context: ToolContext
) -> tuple[bool, bool]:
    """(coverage unverified, durable count failed) for an inventory call by `context.run_id`.

    The run-wide half is `TransactionStore.run_secret_coverage` (RFC 3.3 row 1). Each inventory
    tool keeps the per-worker term: the worker's durable non-reference captures may not exceed
    its local ones, since an unpersisted proxy capture of this worker could hold a secret."""
    coverage = store.run_secret_coverage(context.run_id)
    count_failed = coverage.reason == "count_failed"
    coverage_unknown = not coverage.verified
    sink = store.durable_sink
    if sink is not None and not count_failed:
        binding = store.get_worker_binding(context.run_id)
        durable_run_id = binding[0] if binding is not None else context.run_id
        local_count = len(store.ids(context.run_id))
        try:
            current_count = sink.count(run_id=durable_run_id, worker_run_id=context.run_id)
            current_reference_count = sink.count(
                run_id=durable_run_id, worker_run_id=context.run_id, source="reference"
            )
            coverage_unknown |= current_count - current_reference_count > local_count
        except Exception:
            count_failed = True
            coverage_unknown = True
    return coverage_unknown, count_failed


def _js_q_api_prefix(body: str) -> bool:
    """Recognize the captured Q request chain before applying its /api normalizer.

    A route suffix or a standalone "/api" literal is not sufficient evidence that a
    JavaScript template names the URL sent on the wire.
    """
    normalizer = re.search(
        r'function (?P<name>[A-Za-z_$][\w$]*)\(s\)\{const o=s\.startsWith\("/"\)\?s:'
        r'`/\$\{s\}`;return o==="/api"\|\|o\.startsWith\("/api/"\)\?o:'
        r'`/api\$\{o\}`\}', body,
    )
    if normalizer is None:
        return False
    name = re.escape(normalizer.group("name"))
    builder = re.search(
        r'function (?P<name>[A-Za-z_$][\w$]*)\(s,o,f=[A-Za-z_$][\w$]*\)'
        r'\{.{0,500}\$\{' + name + r'\(s\)\}', body,
    )
    if builder is None:
        return False
    builder_name = re.escape(builder.group("name"))
    transport = re.search(
        r'async function (?P<name>[A-Za-z_$][\w$]*)\(s,o,\{'
        r'.{0,1000}?await [A-Za-z_$][\w$]*\(' + builder_name + r'\(o,f\),'
        r'[A-Za-z_$][\w$]*\)', body,
    )
    if transport is None:
        return False
    transport_name = re.escape(transport.group("name"))
    return re.search(
        r'async function Q\(s,o,f=\{\}\)\{try\{return await '
        + transport_name + r'\(s,o,f\)', body,
    ) is not None


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.urls.append(src)


def _safe_endpoint(raw: str, base: str, origin: str, secrets: set[str]) -> str | None:
    resolved = resolve_http_url(raw, base)
    if not resolved or urlsplit(resolved)[:2] != urlsplit(origin)[:2]:
        return None
    parts = urlsplit(resolved)
    path_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    decoded = unquote(parts.path)
    if (
        mask_url(path_url) != path_url
        or re.search(r"[\x00-\x1f\x7f]", decoded)
        or re.search(r"%(?:2f|25|3f|23|(?![0-9a-f]{2}))", parts.path, re.I)
        or any(segment in {".", ".."} for segment in decoded.split("/"))
        or any(secret and secret in decoded for secret in secrets)
    ):
        return None
    return path_url


def _js_candidates(body: str) -> list[tuple[str, str, str, bool]]:
    found = []
    for method, pattern in (("GET", _JS_GET_TEMPLATE), ("POST", _JS_POST_TEMPLATE)):
        for match in pattern.finditer(body):
            template = match.group("path")
            path = _JS_TEMPLATE_ID.sub("{object}", template)
            if "${" not in path and "{object}" in path and not _STATIC_SUFFIX.search(path):
                found.append((method, path, "javascript", True))
    for match in _JS_POST_LITERAL.finditer(body):
        found.append(("POST", match.group("path"), "javascript", True))
    for match in _JS_LITERAL.finditer(body):
        path = match.group("path")
        if path.startswith("//") or _STATIC_SUFFIX.search(path):
            continue
        # A template expression denotes a route family, not a confirmed concrete endpoint.
        if "${" in path:
            path = path.split("${", 1)[0].rstrip("/")
        if len(path) > 1:
            found.append((match.group("method") or "UNKNOWN", path, "javascript", False))
    return found


def _has_unsupported_js_get(body: str) -> bool:
    for match in _JS_DYNAMIC_GET.finditer(body):
        if match.group("callee") in _JS_NON_REQUEST_CALLS:
            continue
        expression = match.group()
        template = _JS_GET_TEMPLATE.match(body, match.start())
        if expression.rstrip().endswith("+") or (
            "${" in expression
            and (
                template is None
                or "${" in _JS_TEMPLATE_ID.sub("", template.group("path"))
            )
        ):
            return True
    return False


def api_inventory_tool(store: TransactionStore) -> ToolSpec:
    """Inspect raw current-worker captures without sending requests."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        origin = _origin(args["origin"])
        if origin is None:
            return ToolOutput("Expected a bare HTTP(S) origin", is_error=True)
        max_transactions = args.get("max_transactions", 200)
        max_results = args.get("max_results", 300)
        records: list[tuple[str, dict[str, Any]]] = []
        skipped_transaction_ids: list[str] = []
        secret_records: list[dict[str, Any]] = []
        issues: list[str] = []
        local_ids = store.ids(context.run_id)
        local_count = len(local_ids)
        capture_incomplete = local_count > max_transactions
        if not capture_incomplete:
            for transaction_id in local_ids:
                record = store.get(context.run_id, transaction_id)
                if record is None:
                    capture_incomplete = True
                    break
                secret_records.append(record)
                if transaction_id in context.evidence_ids:
                    request_url = (record.get("request") or {}).get("url", "")
                    document_url = resolve_http_url(request_url)
                    if document_url and urlsplit(document_url)[:2] == urlsplit(origin)[:2]:
                        records.append((transaction_id, record))
                    else:
                        skipped_transaction_ids.append(transaction_id)
        secret_coverage_unknown, count_failed = secret_coverage_unverified(store, context)
        if count_failed:
            issues.append("durable capture coverage could not be verified")
        if capture_incomplete:
            # An omitted capture may contain a credential used in an earlier candidate path.
            # Keep count/status metadata, but do not release any endpoint or fetch URL.
            issues.append("endpoint candidates withheld because capture coverage is incomplete")
        if secret_coverage_unknown:
            issues.append(
                "endpoint candidates withheld because run-wide secret coverage is incomplete"
            )
            issues.append(SECRET_COVERAGE_WITHHELD_HINT)
        if capture_incomplete or secret_coverage_unknown:
            records = []
            secret_records = []

        endpoints: dict[tuple[str, str], dict[str, Any]] = {}
        source_counts: dict[str, int] = {}
        observed_urls: set[str] = set()
        observed_script_urls: set[str] = set()
        script_urls: set[str] = set()
        try:
            secrets = set(harvest_record_secrets(secret_records, min_length=4))
        except (ValueError, TypeError, RecursionError):
            return ToolOutput("capture could not be redacted", is_error=True)

        def safe_endpoint(raw: str, base: str) -> str | None:
            url = _safe_endpoint(raw, base, origin, secrets)
            if url is None:
                return None
            contains_secret = store.candidate_contains_run_secret(
                context.run_id, unquote(urlsplit(url).path)
            )
            return url if contains_secret is False else None

        def safe_script_url(raw: str, base: str) -> str | None:
            """Retain an exact script URL only if its query is safe to disclose."""
            if safe_endpoint(raw, base) is None:
                return None
            url = resolve_http_url(raw, base)
            if url is None or len(url) > 1024 or mask_url(url) != url or mask_text(url) != url:
                return None
            parts = urlsplit(url)
            # Encoded query text can conceal sensitive names or values after a
            # second decode by the server. Keep such references unresolved.
            if "%" in parts.query:
                return None
            decoded_query = unquote(parts.query)
            if any(secret and secret in decoded_query for secret in secrets):
                return None
            return url if store.candidate_contains_run_secret(
                context.run_id, unquote(parts.path) + "?" + decoded_query
            ) is False else None

        for transaction_id, record in records:
            request = record.get("request") or {}
            response = record.get("response") or {}
            document_url = resolve_http_url(request.get("url", ""))
            if not document_url or urlsplit(document_url)[:2] != urlsplit(origin)[:2]:
                continue
            def add(
                method: str,
                raw: str,
                source: str,
                *,
                status: int | None = None,
                _document_url: str = document_url,
                _transaction_id: str = transaction_id,
            ) -> None:
                base = _document_url if source == "html" else origin + "/"
                url = safe_endpoint(raw, base)
                if url is None:
                    return
                if source == "observed_request":
                    observed_urls.add(url)
                    if url == origin + "/" or _STATIC_SUFFIX.search(urlsplit(url).path):
                        return
                key = (method, url)
                item = endpoints.setdefault(
                    key,
                    {"method": method, "url": url, "sources": [], "observed_statuses": []},
                )
                provenance = {"kind": source, "transaction_id": _transaction_id}
                if provenance not in item["sources"]:
                    item["sources"].append(provenance)
                if status is not None and status not in item["observed_statuses"]:
                    item["observed_statuses"].append(status)
                source_counts[source] = source_counts.get(source, 0) + 1

            status = response.get("status")
            method = request.get("method")
            if isinstance(method, str) and isinstance(status, int):
                add(method.upper(), document_url, "observed_request", status=status)

            body = response.get("body") or {}
            execution = record.get("execution") or {}
            if not isinstance(status, int) or not 200 <= status < 300 or status in {204, 205}:
                continue
            if (
                status == 206
                or execution.get("error")
                or execution.get("timeout")
                or execution.get("redirects")
                or body.get("state") != "captured"
                or body.get("truncated") is not False
                or not isinstance(body.get("text"), str)
                or len(body["text"]) > _MAX_BODY_CHARS
            ):
                issues.append("successful response unavailable or incomplete")
                continue
            types = [
                str(h.get("value", "")).split(";", 1)[0].strip().lower()
                for h in response.get("headers", [])
                if isinstance(h, dict) and str(h.get("name", "")).lower() == "content-type"
            ]
            if len(types) != 1 or types[0] not in _CONTENT_TYPES:
                issues.append("successful response has unsupported or ambiguous media type")
                continue
            if method == "GET" and types[0] in _JS_TYPES:
                observed_script = safe_script_url(document_url, document_url)
                if observed_script:
                    observed_script_urls.add(observed_script)
            try:
                if types[0] == "text/html":
                    parser = _Scripts()
                    parser.feed(body["text"])
                    for src in parser.urls:
                        script_path = safe_endpoint(src, document_url)
                        if script_path and urlsplit(script_path).path.endswith(".js"):
                            script = safe_script_url(src, document_url)
                            if script:
                                script_urls.add(script)
                            else:
                                issues.append(
                                    "referenced JavaScript URL could not be safely retained"
                                )
                candidates = (
                    _js_candidates(body["text"])
                    if types[0] in _JS_TYPES
                    else [(*item, False) for item in _candidates(body["text"], types[0])]
                )
                q_api_prefix = types[0] in _JS_TYPES and _js_q_api_prefix(body["text"])
                if types[0] in _JS_TYPES and _has_unsupported_js_get(body["text"]):
                    issues.append("captured JavaScript contains an unsupported dynamic GET route")
            except (ValueError, RecursionError):
                issues.append("captured document could not be parsed")
                continue
            for candidate_method, raw, source, q_template in candidates:
                if (
                    q_api_prefix and q_template and candidate_method in {"GET", "POST"}
                    and not (raw == "/api" or raw.startswith("/api/"))
                ):
                    raw = "/api" + raw
                add(candidate_method, raw, source)

        ordered = sorted(endpoints.values(), key=lambda item: (item["url"], item["method"]))
        pending_scripts = sorted(script_urls - observed_script_urls)
        endpoints_limited = len(ordered) > max_results
        fetches_limited = len(pending_scripts) > _MAX_NEXT_FETCHES
        if endpoints_limited:
            issues.append("endpoint results limited by max_results")
        if fetches_limited:
            issues.append(f"next_fetches limited to {_MAX_NEXT_FETCHES} JavaScript URLs")
        truncated = capture_incomplete or endpoints_limited or fetches_limited
        output = {
            "origin": origin,
            "endpoints": ordered[:max_results],
            "transactions_examined": len(records),
            "examined_transaction_ids": [transaction_id for transaction_id, _ in records],
            "skipped_out_of_origin_transaction_ids": skipped_transaction_ids,
            "source_counts": source_counts,
            "next_fetches": [
                {"method": "GET", "url": url, "reason": "referenced JavaScript not yet captured"}
                for url in pending_scripts[:_MAX_NEXT_FETCHES]
            ],
            "truncated": truncated,
            "analysis_status": (
                "partial"
                if truncated or secret_coverage_unknown or issues or pending_scripts
                else "completed"
            ),
            "issues": sorted(set(issues)),
            "completeness": "not_guaranteed",
            "limitations": [
                "Only raw HTTP traffic and documents captured by this worker were examined.",
                "Examined transaction IDs contain only captures at the requested origin; "
                "other-origin and invalid-URL captures are listed as skipped.",
                "Earlier-worker raw captures are not reexamined; a private run-wide "
                "secret index filters current URLs, and incomplete secret coverage "
                "withholds all URL output.",
                "Unvisited authenticated flows, undisclosed server routes, and unprovided "
                "API specifications may be missing.",
                "JavaScript strings and declared paths are candidates until requested "
                "and verified.",
                "JavaScript GET templates outside the supported Q(...) request-call "
                "shape are unassessed; API coverage is not guaranteed.",
            ],
        }
        return ToolOutput(json.dumps(output, ensure_ascii=False))

    return ToolSpec(
        name="api_inventory",
        description=load_prompt("tools/api_inventory/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "origin": {"type": "string", "format": "uri"},
                "max_transactions": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            "required": ["origin"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("origin",),
        public_bound=API_INVENTORY_BOUND,
    )
