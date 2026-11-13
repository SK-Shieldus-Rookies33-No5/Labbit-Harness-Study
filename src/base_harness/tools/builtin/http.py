"""리다이렉트를 따라가지 않는 HTTP 조회 도구를 제공한다."""

from typing import Any

import httpx

from base_harness.types import ToolContext, ToolOutput, ToolSpec


def http_get_tool(*, transport: httpx.BaseTransport | None = None) -> ToolSpec:
    """주입 가능한 전송 계층을 사용하는 HTTP 도구를 만든다."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> str | ToolOutput:
        method = arguments.get("method", "GET")
        try:
            with httpx.Client(
                transport=transport, follow_redirects=False, timeout=context.timeout_s
            ) as client:
                response = client.request(
                    method, arguments["url"], headers=arguments.get("headers", {})
                )
            body = response.text
            if len(body) > 8000:
                body = body[:8000] + f"\n[body truncated: {len(body) - 8000} chars dropped]"
            headers = "\n".join(f"{key}: {value}" for key, value in response.headers.items())
            return (
                f"{method} {response.request.url}\n"
                f"{response.http_version} {response.status_code} {response.reason_phrase}\n"
                f"{headers}\n\n{body}"
            )
        except httpx.HTTPError as exc:
            return ToolOutput(f"HTTP request failed: {type(exc).__name__}: {exc}", is_error=True)

    return ToolSpec(
        name="http_get",
        description="Fetch an HTTP URL using GET or HEAD without following redirects.",
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "method": {"type": "string", "enum": ["GET", "HEAD"], "default": "GET"},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        handler=handler,
        url_params=("url",),
    )
