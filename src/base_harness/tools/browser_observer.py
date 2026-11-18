"""전용 Chrome의 실제 HTTP 요청·응답을 자동 수집하는 선택형 Tool."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

from playwright.sync_api import BrowserContext, Page, Request, Route, sync_playwright

from base_harness.types import ToolContext, ToolOutput, ToolSpec

DEFAULT_CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
_SECRET_HEADER = re.compile(
    r"^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)$", re.I
)
_SECRET_KEY = re.compile(
    r"password|passwd|secret|token|authorization|cookie|session|api[_-]?key|credential",
    re.I,
)


class BrowserObservationError(RuntimeError):
    """Chrome 실행, HAR 처리 또는 인증 문맥 추출 실패."""


@dataclass(frozen=True, slots=True)
class BrowserObservation:
    observation_id: str
    label: str
    origin: str
    har_path: Path
    request_count: int
    methods: tuple[str, ...]
    auth_headers: dict[str, str]
    blocked_requests: tuple[str, ...] = ()
    review_items: tuple[str, ...] = ()


class BrowserObservationStore:
    """수집한 인증 Header를 디스크가 아닌 프로세스 메모리에만 보관한다."""

    def __init__(self) -> None:
        self._items: dict[str, BrowserObservation] = {}

    def put(self, observation: BrowserObservation) -> None:
        self._items[observation.observation_id] = observation

    def get(self, observation_id: str) -> BrowserObservation:
        try:
            return self._items[observation_id]
        except KeyError as exc:
            raise BrowserObservationError(f"unknown observation id: {observation_id}") from exc

    def pop(self, observation_id: str) -> BrowserObservation:
        observation = self.get(observation_id)
        del self._items[observation_id]
        return observation

    def clear(self) -> None:
        for item in self._items.values():
            item.auth_headers.clear()
        self._items.clear()


def observe_browser_traffic(
    *,
    origin: str,
    output_path: Path,
    label: str,
    start_url: str = "",
    duration_s: int = 0,
    wait_for_user: Callable[[str], None] | None = None,
    driver: Callable[[Page, BrowserContext], None] | None = None,
    allow_local_network: bool = False,
    chrome_path: Path = DEFAULT_CHROME,
) -> BrowserObservation:
    """전용 Chrome에서 같은 Origin의 실제 네트워크 트래픽을 마스킹 HAR로 저장한다."""
    origin = _origin(origin)
    start_url = start_url or origin + "/"
    if not _same_origin(start_url, origin):
        raise BrowserObservationError("start_url must use the exact observation origin")
    if output_path.suffix.lower() != ".har":
        raise BrowserObservationError("output_path must end with .har")
    if not chrome_path.is_file():
        raise BrowserObservationError(f"Chrome executable not found: {chrome_path}")
    if duration_s < 0 or duration_s > 3600:
        raise BrowserObservationError("duration_s must be 0~3600")
    if duration_s == 0 and wait_for_user is None and driver is None:
        raise BrowserObservationError("duration_s, wait_for_user or driver is required")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    captured_auth: dict[str, str] = {}
    request_count = 0
    methods: set[str] = set()
    blocked_requests: list[str] = []

    def observe(request: Request) -> None:
        nonlocal request_count
        if not _same_origin(request.url, origin):
            return
        request_count += 1
        methods.add(request.method.upper())
        try:
            headers = request.all_headers()
        except Exception:
            headers = request.headers
        for name, value in headers.items():
            if name.lower() in {"authorization", "cookie", "x-api-key"} and value:
                captured_auth[name.title()] = value

    def enforce_scope(route: Route, request: Request) -> None:
        """브라우저 내부 강제 프록시: 외부 출처의 상태 변경 요청을 전송 전에 차단한다."""
        if not _same_origin(request.url, origin) and request.method.upper() not in {"GET", "HEAD"}:
            blocked_requests.append(f"{request.method.upper()} {request.url}")
            route.abort("blockedbyclient")
            return
        route.continue_()

    with TemporaryDirectory(prefix="bola-browser-observer-") as directory:
        raw_har = Path(directory) / "raw.har"
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=chrome_path, headless=False)
                context = browser.new_context(
                    record_har_path=raw_har,
                    record_har_content="embed",
                    record_har_mode="full",
                    record_har_url_filter=re.compile(rf"^{re.escape(origin)}(?:/|$)"),
                )
                if allow_local_network:
                    context.grant_permissions(["local-network-access"], origin=origin)
                context.route("**/*", enforce_scope)
                page = context.new_page()
                page.on("request", observe)
                page.goto(start_url, wait_until="domcontentloaded")
                if driver is not None:
                    driver(page, context)
                elif wait_for_user is not None:
                    wait_for_user(
                        f"[{label}] Chrome에서 허가된 기능을 사용한 뒤 Enter를 누르세요."
                    )
                else:
                    _wait(context, duration_s)
                _capture_cookies(context, origin, captured_auth)
                context.close()
                browser.close()
        except Exception as exc:
            raise BrowserObservationError(
                f"browser observation failed: {type(exc).__name__}: {exc}"
            ) from exc
        _sanitize_har(raw_har, output_path, origin)

    return BrowserObservation(
        observation_id=uuid4().hex,
        label=label,
        origin=origin,
        har_path=output_path,
        request_count=request_count,
        methods=tuple(sorted(methods)),
        auth_headers=captured_auth,
        blocked_requests=tuple(blocked_requests),
    )


def browser_observer_tool(store: BrowserObservationStore) -> ToolSpec:
    """시간 제한 동안 실제 브라우저 트래픽을 수집하는 Harness Tool."""

    def observe(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        del context
        try:
            result = observe_browser_traffic(
                origin=arguments["origin"],
                start_url=arguments.get("start_url", ""),
                output_path=Path(arguments["output_path"]),
                label=arguments["label"],
                duration_s=arguments.get("duration_s", 300),
                allow_local_network=arguments.get("allow_local_network", False),
            )
        except BrowserObservationError as exc:
            return ToolOutput(str(exc), is_error=True)
        store.put(result)
        return ToolOutput(
            json.dumps(
                {
                    "observation_id": result.observation_id,
                    "label": result.label,
                    "har_path": str(result.har_path),
                    "request_count": result.request_count,
                    "methods": result.methods,
                    "auth_context": "stored in memory only",
                },
                ensure_ascii=False,
            )
        )

    return ToolSpec(
        "browser_observe_http",
        "Open a dedicated visible Chrome and automatically capture actual same-origin requests "
        "and responses as a masked HAR while the authorized user operates the site.",
        {
            "type": "object",
            "properties": {
                "origin": {"type": "string", "format": "uri"},
                "start_url": {"type": "string", "format": "uri"},
                "output_path": {"type": "string", "minLength": 1},
                "label": {"type": "string", "minLength": 1},
                "duration_s": {
                    "type": "integer",
                    "minimum": 5,
                    "maximum": 900,
                    "default": 300,
                },
                "allow_local_network": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Allow only the target web origin to contact an explicitly required "
                        "loopback helper such as LabbitSign."
                    ),
                },
            },
            "required": ["origin", "output_path", "label"],
            "additionalProperties": False,
        },
        observe,
        timeout_s=960,
        url_params=("origin", "start_url"),
        path_params=("output_path",),
    )


def _wait(context: BrowserContext, duration_s: int) -> None:
    for _ in range(duration_s):
        if not context.pages:
            return
        context.pages[0].wait_for_timeout(1000)


def _capture_cookies(
    context: BrowserContext, origin: str, captured_auth: dict[str, str]
) -> None:
    if any(name.lower() == "cookie" for name in captured_auth):
        return
    pairs = [
        f"{item['name']}={item['value']}"
        for item in context.cookies([origin])
        if item.get("value")
    ]
    if pairs:
        captured_auth["Cookie"] = "; ".join(pairs)


def _sanitize_har(raw_path: Path, output_path: Path, origin: str) -> None:
    try:
        document = json.loads(raw_path.read_text(encoding="utf-8"))
        entries = document["log"]["entries"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise BrowserObservationError(f"cannot read recorded HAR: {exc}") from exc
    safe_entries = []
    for entry in entries:
        request = entry.get("request", {})
        if not _same_origin(str(request.get("url", "")), origin):
            continue
        _mask_headers(request.get("headers", []))
        _mask_headers(entry.get("response", {}).get("headers", []))
        _mask_cookies(request.get("cookies", []))
        _mask_cookies(entry.get("response", {}).get("cookies", []))
        request["url"] = _mask_query(str(request.get("url", "")))
        post_data = request.get("postData")
        if isinstance(post_data, dict) and isinstance(post_data.get("text"), str):
            post_data["text"] = _mask_body(post_data["text"], post_data.get("mimeType", ""))
        content = entry.get("response", {}).get("content", {})
        if isinstance(content, dict) and isinstance(content.get("text"), str):
            content["text"] = _mask_body(content["text"], content.get("mimeType", ""))
        safe_entries.append(entry)
    document["log"]["entries"] = safe_entries
    output_path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")


def _mask_headers(headers: list[dict[str, Any]]) -> None:
    for item in headers:
        if _SECRET_HEADER.match(str(item.get("name", ""))):
            item["value"] = "***"


def _mask_cookies(cookies: list[dict[str, Any]]) -> None:
    for item in cookies:
        item["value"] = "***"


def _mask_query(url: str) -> str:
    parts = urlsplit(url)
    pairs = [
        (name, "***" if _SECRET_KEY.search(name) else value)
        for name, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit(parts._replace(query=urlencode(pairs)))


def _mask_body(text: str, content_type: str) -> str:
    if "json" in content_type.lower() or text.lstrip().startswith(("{", "[")):
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            return text
        return json.dumps(_mask_json(document), ensure_ascii=False, separators=(",", ":"))
    if "x-www-form-urlencoded" in content_type.lower():
        return urlencode(
            [
                (name, "***" if _SECRET_KEY.search(name) else value)
                for name, value in parse_qsl(text, keep_blank_values=True)
            ]
        )
    return text


def _mask_json(value: Any, key: str = "") -> Any:
    if key and _SECRET_KEY.search(key):
        return "***"
    if isinstance(value, dict):
        return {str(name): _mask_json(item, str(name)) for name, item in value.items()}
    if isinstance(value, list):
        return [_mask_json(item) for item in value]
    return value


def _origin(value: str) -> str:
    parts = urlsplit(value.rstrip("/"))
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.path not in {"", "/"}
        or parts.query
        or parts.fragment
        or parts.username
        or parts.password
    ):
        raise BrowserObservationError("origin must be a path-free HTTP(S) origin")
    return f"{parts.scheme}://{parts.netloc}"


def _same_origin(url: str, origin: str) -> bool:
    left, right = urlsplit(url), urlsplit(origin)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)
