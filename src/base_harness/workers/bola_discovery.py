"""시작 URL에서 동일 출처 읽기 경로를 탐색한 뒤 범용 BOLA Worker에 연결한다."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, replace
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from base_harness.policy import ApprovalPrompt
from base_harness.tools.transactions import SCHEMA_VERSION, mask_record

from .bola_http_verifier import HarBolaOutput, _har_record, _same_origin, run_bola_har_worker

COMMON_DOCS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs")
COMMON_BOLA_SURFACES = (
    "/accounts",
    "/transactions",
    "/transfers",
    "/payments",
    "/cards",
    "/inquiries",
    "/support/inquiries",
    "/tickets",
    "/messages",
    "/attachments",
    "/files",
    "/documents",
    "/users",
    "/profiles",
    "/orders",
)
SKIP_ACTIONS = re.compile(r"/(?:logout|signout|delete|remove|destroy)(?:/|$)", re.I)
SECRET_QUERY = re.compile(r"token|secret|password|session|signature|api[_-]?key", re.I)
ID_KEY = re.compile(
    r"(^id$|[_-](?:id|uuid|key|ref|number)$|account|user|customer|profile|order|"
    r"transaction|payment|card|ticket|document|file|attachment|inquiry|message)",
    re.I,
)
QUOTED_PATH = re.compile(r"[\"'`](/[^\"'`\s]{1,240})[\"'`]")
TEMPLATE = re.compile(r"\{[^{}]+\}|\$\{[^{}]+\}|(?<=/):[A-Za-z_][A-Za-z0-9_]*")
SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
AXIOS_CALL = re.compile(
    r"axios\.(get|post|put|patch|delete)\(\s*[\"'`]([^\"'`]{1,240})[\"'`]",
    re.I,
)
FETCH_CALL = re.compile(r"fetch\(\s*[\"'`]([^\"'`]{1,240})[\"'`]", re.I)
FETCH_METHOD_CALL = re.compile(
    r"fetch\(\s*[\"'`]([^\"'`]{1,240})[\"'`]\s*,\s*\{.{0,1000}?"
    r"method\s*:\s*[\"']([A-Za-z]+)[\"']",
    re.I | re.S,
)


@dataclass(frozen=True, slots=True)
class _CrawlResult:
    entries: list[dict[str, Any]]
    surface_statuses: dict[str, int | None]
    endpoint_catalog: set[tuple[str, str, str]]


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag in {"a", "link"} and values.get("href"):
            self.items.append(("GET", str(values["href"])))
        if tag in {"script", "img", "iframe", "source"} and values.get("src"):
            self.items.append(("GET", str(values["src"])))
        if tag == "form" and values.get("action"):
            self.items.append(((values.get("method") or "GET").upper(), str(values["action"])))


def run_bola_crawl_worker(
    *,
    origin: str,
    owner_auth_headers: dict[str, str],
    requester_auth_headers: dict[str, str],
    bystander_auth_headers: dict[str, str] | None = None,
    seed_urls: tuple[str, ...] = (),
    out_dir: Path = Path("runs/bola-crawl"),
    max_pages: int = 0,
    max_cases: int = 0,
    timeout_s: float = 20.0,
    transport: httpx.BaseTransport | None = None,
    allowed_url_paths: tuple[str, ...] = (),
    task: str = "",
    progress: Callable[[str], None] | None = None,
    approval_prompt: ApprovalPrompt | None = None,
) -> HarBolaOutput:
    """동일 출처 GET 경로를 제한적으로 탐색하고 두 사용자 관찰 기록을 비교한다."""
    if max_pages < 0:
        raise ValueError("max_pages는 0 이상이어야 합니다(0은 새 경로가 없을 때까지 탐색).")
    origin = origin.rstrip("/")
    initial = tuple(seed_urls) or (origin + "/",)
    _notify(progress, "[탐색] 사용자 A의 정상 읽기 요청 관찰 시작")
    owner_crawl = _crawl_one(
        origin,
        initial,
        owner_auth_headers,
        max_pages,
        timeout_s,
        transport,
        allowed_url_paths,
    )
    _notify(progress, f"[탐색] 사용자 A 관찰 완료: HTTP {len(owner_crawl.entries)}건")
    _notify(progress, "[탐색] 사용자 B의 정상 읽기 요청 관찰 시작")
    requester_crawl = _crawl_one(
        origin,
        initial,
        requester_auth_headers,
        max_pages,
        timeout_s,
        transport,
        allowed_url_paths,
    )
    _notify(progress, f"[탐색] 사용자 B 관찰 완료: HTTP {len(requester_crawl.entries)}건")

    with TemporaryDirectory(prefix="bola-crawl-") as directory:
        root = Path(directory)
        owner_path = root / "owner.har"
        requester_path = root / "requester.har"
        owner_path.write_text(json.dumps(_har(owner_crawl.entries)), encoding="utf-8")
        requester_path.write_text(json.dumps(_har(requester_crawl.entries)), encoding="utf-8")
        output = run_bola_har_worker(
            origin=origin,
            owner_har=owner_path,
            requester_har=requester_path,
            out_dir=out_dir,
            max_cases=max_cases,
            timeout_s=timeout_s,
            transport=transport,
            owner_auth_headers=owner_auth_headers,
            requester_auth_headers=requester_auth_headers,
            bystander_auth_headers=bystander_auth_headers,
            allowed_url_paths=allowed_url_paths,
            task=task,
            progress=progress,
            approval_prompt=approval_prompt,
        )
    surface_report = _surface_markdown(
        origin, owner_crawl.surface_statuses, requester_crawl.surface_statuses
    )
    catalog_report = _catalog_markdown(
        origin, owner_crawl.endpoint_catalog | requester_crawl.endpoint_catalog
    )
    _append_crawl_evidence(
        output.run.transactions_path,
        output.run.result.run_id,
        owner_crawl.entries,
        requester_crawl.entries,
    )
    _append_section(output.candidates_path, surface_report)
    _append_section(output.candidates_path, catalog_report)
    _append_section(output.run.reports["markdown"], surface_report)
    _append_section(output.run.reports["markdown"], catalog_report)
    return replace(output, run=replace(output.run, reports=dict(output.run.reports)))


def _notify(progress: Callable[[str], None] | None, message: str) -> None:
    if progress is None:
        return
    try:
        progress(message)
    except Exception:
        return


def _crawl_one(
    origin: str,
    initial: tuple[str, ...],
    auth_headers: dict[str, str],
    max_pages: int,
    timeout_s: float,
    transport: httpx.BaseTransport | None,
    allowed_url_paths: tuple[str, ...],
) -> _CrawlResult:
    surface_paths = _surface_paths(allowed_url_paths)
    queue = deque(
        [
            *initial,
            *(origin + path for path in COMMON_DOCS if _path_allowed(path, allowed_url_paths)),
            *(origin + path for path in surface_paths),
        ]
    )
    visited: set[str] = set()
    crawl_visits = 0
    entries: list[dict[str, Any]] = []
    statuses: dict[str, int | None] = {}
    templates: set[str] = set()
    ids: set[str] = set()
    catalog: set[tuple[str, str, str]] = set()
    with httpx.Client(
        headers=auth_headers,
        timeout=timeout_s,
        follow_redirects=False,
        transport=transport,
    ) as client:
        while queue:
            url = _safe_url(origin, queue.popleft(), allowed_url_paths)
            if not url or url in visited:
                continue
            is_surface = (urlsplit(url).path or "/") in surface_paths
            if max_pages and not is_surface and crawl_visits >= max_pages:
                continue
            visited.add(url)
            if not is_surface:
                crawl_visits += 1
            try:
                response = client.get(url, headers={"Accept": "*/*"})
            except httpx.HTTPError:
                continue
            entries.append(_har_entry(response))
            requested_path = urlsplit(url).path or "/"
            if requested_path in surface_paths:
                statuses[requested_path] = response.status_code
            if not 200 <= response.status_code < 300:
                continue
            discovered, response_templates, new_ids, response_catalog = _discover(response)
            templates.update(response_templates)
            catalog.update(response_catalog)
            new_ids.update(_collection_ids(response))
            ids.update(new_ids)
            queue.extend(discovered)
            for template in templates:
                for object_id in sorted(ids)[:50]:
                    queue.append(TEMPLATE.sub(object_id, template))
            for object_id in new_ids:
                path = urlsplit(url).path.rstrip("/")
                if path and not path.endswith("/" + object_id):
                    queue.append(origin + path + "/" + object_id)
        for path in surface_paths:
            if path in statuses:
                continue
            url = _safe_url(origin, origin + path, allowed_url_paths)
            if not url:
                continue
            try:
                response = client.get(url, headers={"Accept": "*/*"})
            except httpx.HTTPError:
                statuses[path] = None
                continue
            entries.append(_har_entry(response))
            statuses[path] = response.status_code
    return _CrawlResult(entries, statuses, catalog)


def _discover(
    response: httpx.Response,
) -> tuple[set[str], set[str], set[str], set[tuple[str, str, str]]]:
    content_type = response.headers.get("content-type", "").lower()
    text = response.text
    urls: set[str] = set()
    templates: set[str] = set()
    ids: set[str] = set()
    catalog: set[tuple[str, str, str]] = set()
    if "html" in content_type or text.lstrip().startswith("<"):
        parser = _Links()
        parser.feed(text)
        for method, item in parser.items:
            candidate = urljoin(str(response.url), item)
            catalog.add((method, candidate, "html"))
            if method == "GET":
                (templates if TEMPLATE.search(candidate) else urls).add(candidate)
    if "javascript" in content_type or str(response.url).endswith(".js"):
        js_urls, js_templates, js_catalog = _js_discovery(text, str(response.url))
        urls.update(js_urls)
        templates.update(js_templates)
        catalog.update(js_catalog)
        for match in SOURCE_MAP.findall(text):
            urls.add(urljoin(str(response.url), match.strip()))
    try:
        document = response.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        return urls, templates, ids, catalog
    if isinstance(document, dict) and isinstance(document.get("paths"), dict):
        for path, operations in document["paths"].items():
            candidate = urljoin(str(response.url), str(path))
            if not isinstance(operations, dict):
                continue
            for method in operations:
                upper = method.upper()
                if upper.lower() not in {"get", "post", "put", "patch", "delete", "head"}:
                    continue
                catalog.add((upper, candidate, "openapi"))
                if upper == "GET":
                    (templates if TEMPLATE.search(candidate) else urls).add(candidate)
    if isinstance(document, dict) and isinstance(document.get("sourcesContent"), list):
        for source in document["sourcesContent"]:
            if not isinstance(source, str):
                continue
            js_urls, js_templates, js_catalog = _js_discovery(source, str(response.url))
            urls.update(js_urls)
            templates.update(js_templates)
            catalog.update((method, url, "source-map") for method, url, _ in js_catalog)
    _walk_json(document, urls, ids, str(response.url))
    return urls, templates, ids, catalog


def _js_discovery(
    text: str, base_url: str
) -> tuple[set[str], set[str], set[tuple[str, str, str]]]:
    urls: set[str] = set()
    templates: set[str] = set()
    catalog: set[tuple[str, str, str]] = set()
    method_paths = [(method.upper(), path) for method, path in AXIOS_CALL.findall(text)]
    explicit_fetches = {
        (method.upper(), path) for path, method in FETCH_METHOD_CALL.findall(text)
    }
    method_paths.extend(explicit_fetches)
    explicit_fetch_paths = {path for _, path in explicit_fetches}
    method_paths.extend(
        ("GET", path) for path in FETCH_CALL.findall(text) if path not in explicit_fetch_paths
    )
    method_paths.extend(("GET", path) for path in QUOTED_PATH.findall(text))
    for method, raw in method_paths:
        normalized = TEMPLATE.sub("{id}", raw)
        candidate = urljoin(base_url, normalized)
        catalog.add((method, candidate, "javascript"))
        if method == "GET":
            (templates if "{id}" in candidate else urls).add(candidate)
    return urls, templates, catalog


def _walk_json(document: Any, urls: set[str], ids: set[str], base: str, key: str = "") -> None:
    if isinstance(document, dict):
        for child_key, value in document.items():
            _walk_json(value, urls, ids, base, str(child_key))
    elif isinstance(document, list):
        for value in document:
            _walk_json(value, urls, ids, base, key)
    elif isinstance(document, (str, int)) and not isinstance(document, bool):
        value = str(document)
        if ID_KEY.search(key) and 1 <= len(value) <= 200:
            ids.add(value)
        if value.startswith(("/", "http://", "https://")):
            urls.add(urljoin(base, value))


def _collection_ids(response: httpx.Response) -> set[str]:
    try:
        document = response.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        return set()
    found: set[str] = set()
    _walk_json(document, set(), found, str(response.url))
    return found


def _safe_url(origin: str, raw: str, allowed_url_paths: tuple[str, ...] = ()) -> str:
    try:
        joined = urljoin(origin + "/", raw)
        parts = urlsplit(joined)
    except ValueError:
        return ""
    if not _same_origin(joined, origin) or parts.scheme not in {"http", "https"}:
        return ""
    if SKIP_ACTIONS.search(parts.path):
        return ""
    if not _path_allowed(parts.path or "/", allowed_url_paths):
        return ""
    if any(SECRET_QUERY.search(name) for name, _ in parse_qsl(parts.query)):
        return ""
    return urlunsplit(parts._replace(fragment=""))


def _path_allowed(path: str, patterns: tuple[str, ...]) -> bool:
    if not patterns:
        return True
    for pattern in patterns:
        if pattern.endswith("/**"):
            prefix = pattern[:-3].rstrip("/") or "/"
            if path == prefix or path.startswith(prefix.rstrip("/") + "/"):
                return True
        elif path == pattern:
            return True
    return False


def _har_entry(response: httpx.Response) -> dict[str, Any]:
    content_type = response.headers.get("content-type", "")
    raw = response.content
    textual = any(item in content_type.lower() for item in ("json", "text", "javascript", "xml"))
    content: dict[str, Any] = {
        "mimeType": content_type,
        "text": raw.decode(response.encoding or "utf-8", errors="replace")
        if textual
        else base64.b64encode(raw).decode(),
    }
    if not textual:
        content["encoding"] = "base64"
    return {
        "request": {
            "method": "GET",
            "url": str(response.request.url),
            "headers": [{"name": "Accept", "value": "*/*"}],
            "cookies": [],
        },
        "response": {
            "status": response.status_code,
            "headers": [
                {"name": name, "value": value} for name, value in response.headers.multi_items()
            ],
            "content": content,
        },
    }


def _har(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {"log": {"version": "1.2", "entries": entries}}


def _surface_paths(allowed_url_paths: tuple[str, ...]) -> tuple[str, ...]:
    paths = (*COMMON_BOLA_SURFACES, *("/api" + path for path in COMMON_BOLA_SURFACES))
    return tuple(path for path in paths if _path_allowed(path, allowed_url_paths))


def _surface_markdown(
    origin: str,
    owner: dict[str, int | None],
    requester: dict[str, int | None],
) -> str:
    paths = sorted(set(owner) | set(requester))
    lines = [
        "## 대표 BOLA 기능 경로 확인",
        "",
        "실제 화면에서 링크가 발견되지 않은 기능도 허가 범위 안의 대표 컬렉션 경로에 "
        "안전한 GET 요청을 한 번씩 보냈습니다. 404는 해당 경로가 없다는 뜻이며 BOLA "
        "양호(PASS)를 뜻하지 않습니다.",
        "",
        "| 경로 | 사용자 A | 사용자 B | 해석 |",
        "|---|---:|---:|---|",
    ]
    for path in paths:
        left, right = owner.get(path), requester.get(path)
        lines.append(
            f"| `{origin}{path}` | {_status(left)} | {_status(right)} | "
            f"{_surface_interpretation(left, right)} |"
        )
    lines.extend(
        [
            "",
            "> 존재하지 않거나 읽기 요청을 지원하지 않는 경로에 PUT/PATCH/DELETE를 "
            "추측해 전송하지 않습니다. 실제 변경 요청·현재 상태·복구 절차가 관찰된 경우에만 "
            "별도 승인을 받아 변경형 BOLA를 재현합니다.",
        ]
    )
    return "\n".join(lines)


def _catalog_markdown(origin: str, catalog: set[tuple[str, str, str]]) -> str:
    same_origin = sorted(
        (method, url, source)
        for method, url, source in catalog
        if _same_origin(url, origin)
    )
    lines = [
        "## 자동 발견 Endpoint 카탈로그",
        "",
        "HTML Form·JavaScript·Source Map·OpenAPI에서 발견한 동일 출처 Endpoint입니다. "
        "GET은 정상 요청 관찰 대상으로 연결하고, 변경 메서드는 존재만 기록하며 "
        "자동 실행하지 않습니다.",
        "",
        "| Method | Endpoint | 발견 출처 | 처리 |",
        "|---|---|---|---|",
    ]
    if not same_origin:
        lines.append("| - | 발견된 동일 출처 Endpoint 없음 | - | 확인 필요 |")
    for method, url, source in same_origin:
        treatment = (
            "읽기형 관찰·객체 연결 후보"
            if method in {"GET", "HEAD"}
            else "미실행 변경형 후보"
        )
        lines.append(f"| `{method}` | `{url}` | `{source}` | {treatment} |")
    return "\n".join(lines)


def _status(value: int | None) -> str:
    return "연결 실패" if value is None else f"HTTP {value}"


def _surface_interpretation(left: int | None, right: int | None) -> str:
    values = {value for value in (left, right) if value is not None}
    if values == {404}:
        return "대표 경로 없음/기능 미구현(취약점 판정 아님)"
    if any(200 <= value < 300 for value in values):
        return "기능 존재, 객체 후보 탐색·교차 검증 대상"
    if values & {401, 403}:
        return "기능 존재 가능, 인증·권한 제한 응답"
    if 405 in values:
        return "경로 존재 가능, GET 미지원"
    if any(300 <= value < 400 for value in values):
        return "리디렉션 응답, 최종 경로 확인 필요"
    if not values:
        return "연결 실패, 확인 필요"
    return "서버 응답 확인, 기능 의미 추가 확인 필요"


def _append_section(path: Path, section: str) -> None:
    existing = path.read_text(encoding="utf-8")
    path.write_text(existing.rstrip() + "\n\n" + section.rstrip() + "\n", encoding="utf-8")


def _append_crawl_evidence(
    path: Path,
    run_id: str,
    owner_entries: list[dict[str, Any]],
    requester_entries: list[dict[str, Any]],
) -> None:
    """탐색·표면 확인 요청도 재현 가능한 동일 HTTP 증거 JSONL에 합친다."""
    with path.open("a", encoding="utf-8") as file:
        for context_id, entries in (("OWNER", owner_entries), ("REQUESTER", requester_entries)):
            for index, entry in enumerate(entries, 1):
                record = _har_record(entry)
                record.update(
                    schema_version=SCHEMA_VERSION,
                    transaction_id=f"crawl-{context_id.lower()}-{index}",
                    run_id=run_id,
                )
                record["request"]["auth_context_id"] = context_id
                record["execution"] = {
                    "error": None,
                    "source": "same-origin-crawl-or-surface-probe",
                }
                body = record.get("response", {}).get("body", {})
                if "sha256" not in body:
                    raw = str(body.get("text", "")).encode()
                    body["sha256"] = hashlib.sha256(raw).hexdigest()
                file.write(json.dumps(mask_record(record), ensure_ascii=False) + "\n")
