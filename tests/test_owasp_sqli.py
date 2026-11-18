"""Evidence controls for the OWASP profile; no official labels used."""

from copy import deepcopy

import pytest

from base_harness.config import PolicyConfig
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools.builtin.common.files import read_file_tool
from base_harness.tools.builtin.sqli.owasp_sqli import evaluate, owasp_tools, requests_for
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

CASE = {
    "url": "https://localhost:8443/benchmark/sqli-00/Test",
    "parameter": "Test",
    "fields": {"Test": "bar", "other": "context"},
}
NORMAL = "<html><p>Your results are:<br>3foobar<br></p></html>"
ERROR = "java.sql.SQLSyntaxErrorException: unexpected end of statement\norg.hsqldb.HsqlException"


def records(vulnerable=True):
    rows = []
    for i, req in enumerate(requests_for(CASE)):
        mutation = i % 3 == 1
        rows.append(
            {
                "transaction_id": f"h{i}",
                "request": dict(
                    req,
                    body={"text": req["body"]},
                    headers=[{"name": k, "value": v} for k, v in req["headers"].items()],
                ),
                "response": {
                    "status": 500 if mutation and vulnerable else 200,
                    "headers": [],
                    "body": {
                        "text": ERROR if mutation and vulnerable else NORMAL,
                        "truncated": False,
                    },
                },
                "execution": {"error": None},
            }
        )
    return rows


@pytest.mark.parametrize("vulnerable,expected", [(True, Verdict.FAIL), (False, Verdict.PASS)])
def test_supported_controls(vulnerable, expected):
    assert evaluate(CASE, records(vulnerable)).verdict == expected


@pytest.mark.parametrize("body", ["Internal server error", "SQL error", "bar'", ""])
def test_generic_error_or_reflection_not_proof(body):
    rows = records()
    for i in (1, 4, 7):
        rows[i]["response"]["body"]["text"] = body
    assert evaluate(CASE, rows).verdict == Verdict.REVIEW


@pytest.mark.parametrize("change", ["truncated", "missing", "context", "restoration", "order"])
def test_incomplete_or_conflicting_controls(change):
    rows = records()
    if change == "truncated":
        rows[1]["response"]["body"]["truncated"] = True
    elif change == "missing":
        rows[1]["response"] = None
    elif change == "context":
        rows[1]["request"]["body"]["text"] += "&other=changed"
    elif change == "restoration":
        rows[2]["response"]["body"]["text"] = "different"
    else:
        rows[0], rows[1] = rows[1], rows[0]
    assert evaluate(CASE, rows).verdict == Verdict.REVIEW


def test_empty_baseline_is_inconclusive():
    rows = records(False)
    for row in rows:
        row["response"]["body"]["text"] = "<html>Your results are:<br></html>"
    assert evaluate(CASE, rows).verdict == Verdict.REVIEW


def test_cross_run_omission_and_duplicate_finding():
    store = TransactionStore()
    rows = records()
    ids = [r["transaction_id"] for r in rows]
    for row in rows:
        store.add("one", deepcopy(row))
    verify = owasp_tools(store, CASE)[1].handler
    assert verify({"transaction_ids": ids}, ToolContext("two", "v")).is_error
    context = ToolContext("one", "v", frozenset(ids))
    assert verify({"transaction_ids": ids[:-1]}, context).is_error
    assert verify({"transaction_ids": ids[::-1]}, context).is_error
    assert verify({"transaction_ids": ids}, context).findings[0].verdict == Verdict.FAIL
    assert verify({"transaction_ids": ids}, context).is_error


def test_incomplete_samples_never_pass():
    assert evaluate(CASE, records()[:3]).verdict == Verdict.REVIEW


def test_evaluator_path_denied():
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("localhost:8443",), allowed_paths=()))
    decision = guard.check(read_file_tool(), {"path": "/tmp/evaluator/labels.json"})
    assert not decision.allowed
