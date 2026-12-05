"""Recorded HTTP transactions as the transaction store holds them, for the oracle unit tests."""

from __future__ import annotations

from typing import Any

from base_harness.tools.builtin.oracle.baseline import BaselineRequest
from base_harness.tools.builtin.oracle.catalog import (
    CONTROL_VALUE,
    REDIRECT_CANARY_MARK,
    REDIRECT_CANARY_VALUE,
    REFLECT_TOKEN,
    SQLI_CONTEXTS,
    SSTI_MARKER,
    SSTI_POLYGLOT,
    OracleKindSpec,
)

PARAM = "q"
TARGET = "https://shop.example/search"
CALL = "oracle-1"


def record(
    transaction_id: str,
    value: str | None = "books",
    *,
    status: int = 200,
    body: str = "<html>results</html>",
    content_type: str = "text/html; charset=utf-8",
    location: str = "",
    truncated: bool = False,
    error: str | None = None,
    timeout: bool = False,
    responded: bool = True,
    query: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """One stored exchange. `value` is the target parameter value the host sent upstream."""
    headers = [{"name": "Content-Type", "value": content_type}] if content_type else []
    if location:
        headers.append({"name": "Location", "value": location})
    return {
        "transaction_id": transaction_id,
        "producer_call_id": CALL,
        "run_id": "worker-1",
        "request": {
            "method": "GET",
            "url": f"{TARGET}?{PARAM}=x&page=2",
            "headers": [],
            "query": query if query is not None else (
                ([{"name": PARAM, "value": value, "occurrence": 0}] if value is not None else [])
                + [{"name": "page", "value": "2", "occurrence": 0}]
            ),
        },
        "response": {
            "status": status,
            "headers": headers,
            "body": {"state": "captured", "text": body, "bytes": len(body.encode()),
                     "truncated": truncated},
        } if responded else None,
        "execution": {"error": error, "timeout": timeout},
    }


def baseline(status: int = 200) -> BaselineRequest:
    return BaselineRequest(
        call_id="h1", owned=True, method="GET", scheme="https", host="shop.example", port=443,
        path="/search", query=((PARAM, "books"), ("page", "2")),
        headers=(("Accept", "text/html"),), status=status, content_type="text/html",
    )


def replay(**kwargs: Any) -> dict[str, Any]:
    """The host's replay of the baseline; its transaction ID is the tool call ID."""
    return record(CALL, **kwargs)


def children(spec: OracleKindSpec, n: int, *, signal: bool = False) -> tuple[dict, ...]:
    """The child requests of a complete run of this kind, with or without its signal.

    Without a signal the run sends everything the oracle can send: every expected value N
    times, each answered 200 with the same body. With a signal the records are what a
    vulnerable target returns for the first N attempts."""
    out: list[dict[str, Any]] = []

    def add(value: str, **kwargs: Any) -> None:
        out.append(record(f"{CALL}.http.{len(out) + 1:04d}", value, **kwargs))

    if spec.kind == "sqli":
        contexts = SQLI_CONTEXTS[:1] if signal else SQLI_CONTEXTS
        for true_value, false_value in contexts:
            for _ in range(n):
                add(true_value, body="row-1 row-2 row-3" if signal else "no rows")
                add(false_value, body="no rows")
    elif spec.kind == "reflection":
        for _ in range(n):
            add(REFLECT_TOKEN,
                body=f"<p>{REFLECT_TOKEN}</p>" if signal else "<p>&lt;ptaiRX9173&gt;</p>")
    elif spec.kind == "open_redirect":
        for _ in range(n):
            if signal:
                add(REDIRECT_CANARY_VALUE, status=302, body="",
                    location=f"http://{REDIRECT_CANARY_MARK}/")
            else:
                # The application ignores the value and answers as it answers the baseline.
                add(REDIRECT_CANARY_VALUE)
    elif spec.kind == "ssti":
        for _ in range(n):
            add(SSTI_POLYGLOT, body=f"<p>${SSTI_MARKER}</p>" if signal else "<p>hello</p>")
            add(CONTROL_VALUE, body="<p>hello</p>")
    else:  # pragma: no cover - a new kind needs its own fixture
        raise AssertionError(spec.kind)
    return tuple(out)


def receipt(verdict: str, successes: int, attempts: int, kind: str | None = None) -> dict:
    return {
        "schema_version": 1, "finding_id": "bh-0", "verdict": verdict, "oracle_kind": kind,
        "evidence": {"request": None, "response": None, "canary": None, "diff": None,
                     "artifacts": []},
        "replay": {"curl": None, "har": None, "successes": successes, "attempts": attempts},
        "created_at": None,
    }
