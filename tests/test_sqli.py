"""증거 기반 SQLi 판정: 오탐, 문맥 불일치, 누락, 추정 판정 우회 회귀 검사."""

import json

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def collect(mode="error"):
    mutations = {"count": 0}

    def respond(request):
        mutated = request.url.params["id"].endswith("'")
        status, doc = 200, {"rows": [[1, "alpha"]]}
        if mutated:
            mutations["count"] += 1
            if mode == "error":
                status, doc = 500, {"engine": "sqlite3", "error": 'unrecognized token: "\'"'}
            elif mode == "validation":
                status, doc = 400, {"layer": "application_validation", "error": "invalid id"}
            elif mode == "bound":
                doc = {"rows": []}
            elif mode == "generic":
                status, doc = 500, {"error": "SQL failure"}
            elif mode == "waf":
                status, doc = 403, {"error": "blocked"}
            elif mode == "echo":
                doc = {"echo": 'sqlite3 unrecognized token: "\'"'}
            elif mode == "oracle":
                status, doc = 500, {
                    "code": "DB_ERROR",
                    "message": "ORA-01756: quoted string not properly terminated",
                }
            elif mode == "oracle400":
                status, doc = 400, {
                    "code": "SQL_QUERY_FAILED",
                    "message": "ORA-01756: quoted string not properly terminated",
                }
            elif mode == "value_echo":
                status, doc = 500, {"error": "ORA-01756: quoted string not properly terminated"}
            elif mode == "mixed":
                if mutations["count"] == 2:
                    status, doc = 500, {
                        "error": "You have an error in your SQL syntax; check the manual"
                    }
                else:
                    status, doc = 500, {
                        "message": "ORA-01756: quoted string not properly terminated"
                    }
        return httpx.Response(status, json=doc, headers={"Cache-Control": "no-store"})

    store = TransactionStore()
    specs = {
        s.name: s
        for s in default_tools(store, ToolLimits(), transport=httpx.MockTransport(respond))
    }
    baseline_id = "ORA-01756x" if mode == "value_echo" else "alpha"
    ids = [f"h{i}" for i in range(9)]
    base = f"http://localhost/items?id={baseline_id}"
    planned = specs["sqli_plan"].handler({"url": base, "parameter": "id"}, ToolContext("run", "p"))
    assert not planned.is_error
    for cid, url in zip(ids, probe_urls(base, "id"), strict=True):
        output = specs["http_request"].handler({"url": url}, ToolContext("run", cid))
        assert not output.is_error
    return store, specs, ids


def verify(specs, ids):
    return specs["sqli_verify"].handler(
        {"parameter": "id", "transaction_ids": ids},
        ToolContext("run", "verify", frozenset(ids)),
    )


@pytest.mark.parametrize(
    "mode, verdict",
    [
        ("error", "FAIL"),
        ("validation", "PASS"),
        ("bound", "PASS"),
        ("generic", "REVIEW"),
        ("waf", "REVIEW"),
        ("echo", "REVIEW"),
        ("oracle", "FAIL"),
        ("oracle400", "FAIL"),
        ("value_echo", "REVIEW"),
        ("mixed", "REVIEW"),
    ],
)
def test_verdicts(mode, verdict):
    _, specs, ids = collect(mode)
    output = verify(specs, ids)
    assert not output.is_error
    finding = output.findings[0]
    assert finding.verdict == verdict
    assert len(finding.evidence) == 9
    assert finding.remediation and finding.limitations
    assert json.loads(output.content)["verdict"] == verdict


def test_oracle_reproduction_records_dbms_determination():
    _, specs, ids = collect("oracle")
    finding = verify(specs, ids).findings[0]
    assert finding.verdict == "FAIL"
    assert finding.reason_code == "SQLI_REPRODUCED_ERROR_CONTROL"
    assert "Oracle" in finding.rationale and "ORA-01756" in finding.rationale
    assert finding.limitations[0] == (
        "GET query / SQLite JSON rows / single-quote error + input validation / 3 sets"
    )
    assert any("DBMS 판정: Oracle" in text for text in finding.limitations)


def test_sqlite_reproduction_keeps_original_rationale():
    _, specs, ids = collect("error")
    finding = verify(specs, ids).findings[0]
    assert finding.verdict == "FAIL"
    assert "SQLite 파서 오류" in finding.rationale
    assert not any("DBMS 판정" in text for text in finding.limitations)


def test_failed_attempt_is_retained_and_forces_review():
    store, specs, ids = collect()
    record = store.get("run", ids[4])
    record["response"] = None
    record["execution"]["error"] = "fixture transport failed"
    output = specs["sqli_verify"].handler(
        {"parameter": "id", "transaction_ids": ids},
        ToolContext("run", "verify", frozenset(ids) - {ids[4]}),
    )
    assert not output.is_error
    assert output.findings[0].verdict == "REVIEW"
    assert [ref.call_id for ref in output.findings[0].evidence] == ids


@pytest.mark.parametrize(
    "change",
    [
        "truncated",
        "auth",
        "restore",
        "cache",
        "error",
        "method",
        "param",
        "cookie",
        "redirect",
        "contradiction",
    ],
)
def test_unreliable_evidence_is_review(change):
    store, specs, ids = collect()
    record = store.get("run", "h7")
    if change == "truncated":
        record["response"]["body"]["truncated"] = True
    elif change == "auth":
        record["request"]["headers"].append({"name": "Authorization", "value": "other"})
    elif change == "restore":
        store.get("run", "h8")["response"]["body"]["text"] = '{"rows":[]}'
    elif change == "cache":
        record["response"]["headers"] = []
    elif change == "error":
        record["execution"]["error"] = "timeout"
    elif change == "method":
        record["request"]["method"] = "POST"
    elif change == "param":
        record["request"]["url"] += "&unrelated=changed"
    elif change == "cookie":
        record["response"]["headers"].append({"name": "Set-Cookie", "value": "session=new"})
    elif change == "redirect":
        record["response"]["status"] = 302
    else:
        record["response"]["status"] = 200
        record["response"]["body"]["text"] = '{"rows":[]}'
    assert verify(specs, ids).findings[0].verdict == "REVIEW"


def test_missing_samples_and_cherry_picking():
    store, specs, ids = collect()
    assert verify(specs, ids[:-1]).is_error
    assert verify(specs, list(reversed(ids))).is_error
    store._runs["run"].pop("h8")
    assert verify(specs, ids[:-1]).findings[0].verdict == "REVIEW"
    assert verify(specs, ids).is_error


def test_cannot_reuse_another_run_or_invent_evidence():
    _, specs, ids = collect()
    output = specs["sqli_verify"].handler(
        {"parameter": "id", "transaction_ids": ids}, ToolContext("other", "v", frozenset(ids))
    )
    assert output.is_error and not output.findings


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/?id=1&id=2",
        "http://localhost/?x=1",
        "http://localhost/?id=",
        "http://localhost/?id=1#fragment",
    ],
)
def test_invalid_plan(url):
    with pytest.raises(ValueError):
        probe_urls(url, "id")


@pytest.mark.parametrize("verdict", ["PASS", "FAIL"])
def test_model_cannot_override_sqli_verifier(verdict):
    _, specs, ids = collect()
    output = specs["report_finding"].handler(
        {
            "check": "sqli",
            "verdict": verdict,
            "title": "invented",
            "target": "localhost",
            "rationale": "model guesses",
            "evidence": [{"call_id": ids[0]}],
        },
        ToolContext("run", "report", frozenset(ids)),
    )
    assert output.is_error and not output.findings


def test_plan_carries_the_auth_context_of_an_authenticated_baseline():
    """B12: planned requests keep the baseline's real auth context; masked ones are dropped."""
    from base_harness.tools.builtin.sqli import sqli_tools

    def plan_for(context_id):
        store = TransactionStore()
        specs = {spec.name: spec for spec in sqli_tools(store)}
        base = "http://localhost/items?id=alpha"
        request = {"method": "GET", "url": base, "headers": []}
        if context_id is not None:
            request["auth_context_id"] = context_id
        store.add("run", {
            "transaction_id": "b1", "request": request,
            "response": {"status": 200, "headers": [], "body": {"state": "captured",
                                                                 "text": "{}"}},
            "execution": {"error": None, "timeout": False},
        })
        output = specs["sqli_plan"].handler({"url": base, "parameter": "id"},
                                            ToolContext("run", "p"))
        assert not output.is_error, output.content
        return json.loads(output.content)

    planned = plan_for("ctx-owner")
    assert [item.get("auth_context_id") for item in planned["requests"]] == ["ctx-owner"] * 9
    assert "auth_context_id" in planned["instructions"]
    for unauthenticated in (None, "[masked]"):
        planned = plan_for(unauthenticated)
        assert all("auth_context_id" not in item for item in planned["requests"])
