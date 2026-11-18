"""Narrow OWASP Benchmark HTML form / error-based SQLi evidence profile."""

import json
import re
from dataclasses import asdict
from html import unescape
from urllib.parse import urlencode

from base_harness.tools.transactions import TransactionStore
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

PROFILE = "OWASP HTML POST form, single-quote mutation, three baseline/mutation/restoration sets"
ERROR = re.compile(
    r"(?:java\.sql\.SQLSyntaxErrorException|org\.hsqldb\.HsqlException):\s*"
    r"(?:unexpected (?:token|end of statement)|unterminated quoted string|"
    r"user lacks privilege or object not found)[^\r\n<]*",
    re.I,
)
NORMAL = re.compile(r"Your results are:\s*\S")


def normal_result(body: str) -> bool:
    return bool(NORMAL.search(unescape(re.sub(r"<[^>]*>", "", body))))


def requests_for(case: dict) -> list[dict]:
    fields = case["fields"]
    parameter = case["parameter"]
    if parameter not in fields or not fields[parameter]:
        raise ValueError("A nonempty baseline form parameter is required")
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Cache-Control": "no-cache"}
    normal = {"url": case["url"], "method": "POST", "headers": headers, "body": urlencode(fields)}
    mutation = dict(normal, body=urlencode(dict(fields, **{parameter: fields[parameter] + "'"})))
    return [normal, mutation, normal] * 3


def evaluate(case: dict, records: list[dict]) -> Finding:
    evidence = tuple(
        EvidenceRef(
            r["transaction_id"],
            "Captured HTTP response",
            "/response/body/text",
            r["response"]["body"]["text"][:1200],
        )
        for r in records
        if r.get("response")
    )

    def result(verdict, code, reason):
        return Finding(
            check="sqli",
            verdict=verdict,
            title="OWASP Benchmark error-based SQLi",
            target=case["url"],
            rationale=reason,
            reason_code=code,
            evidence=evidence,
            limitations=(PROFILE, "PASS means no error-based SQLi observed in this input scope."),
            missing_evidence=(reason,) if verdict == Verdict.REVIEW else (),
            remediation="Bind SQL parameters; do not expose database errors.",
        )

    def review(reason):
        return result(Verdict.REVIEW, "INSUFFICIENT_OR_CONFLICTING_EVIDENCE", reason)

    if len(records) != 9:
        return review("Exactly nine ordered samples are required; all attempts must be retained.")
    bodies = []

    def context_headers(record):
        return [h for h in record["request"]["headers"] if h["name"].lower() != "content-length"]

    first_headers = context_headers(records[0])
    for record, expected in zip(records, requests_for(case), strict=True):
        req, response = record["request"], record["response"]
        if (
            req["url"] != expected["url"]
            or req["method"] != expected["method"]
            or req["body"]["text"] != expected["body"]
            or context_headers(record) != first_headers
        ):
            return review("Method, body, endpoint or session context differs from the fixed plan.")
        if (
            not response
            or record["execution"].get("error")
            or response["body"].get("truncated", True)
        ):
            return review("Response missing, transport failed or capture truncated.")
        headers = {h["name"].lower(): h["value"] for h in response["headers"]}
        if (
            response["status"] in {401, 403, 407, 429}
            or 300 <= response["status"] < 400
            or "set-cookie" in headers
            or headers.get("age", "0") != "0"
        ):
            return review(
                "Authentication, redirect, cache or session change invalidates comparison."
            )
        bodies.append(response["body"]["text"])
    baseline = bodies[0]
    if not normal_result(baseline) or ERROR.search(baseline):
        return review("Baseline does not establish a supported successful business result.")
    for i in (0, 2, 3, 5, 6, 8):
        if records[i]["response"]["status"] != 200 or bodies[i] != baseline:
            return review("Normal and restoration results must be identical successful responses.")
    modes = []
    for i in (1, 4, 7):
        body = bodies[i]
        match = ERROR.search(body)
        status = records[i]["response"]["status"]
        if status == 500 and match and "org.hsqldb." in body:
            modes.append(("error", match.group()))
        elif (
            status == 200
            and not match
            and ("Your results are:" in body or body.startswith("No results returned for query:"))
        ):
            modes.append(("clean", body))
        else:
            return review("Generic errors, reflection or unsupported responses are inconclusive.")
    if len(set(modes)) != 1:
        return review("Mutations disagree across the three sets.")
    if modes[0][0] == "error":
        return result(
            Verdict.FAIL,
            "SQLI_REPRODUCED_ERROR_CONTROL",
            "Three identical HSQLDB parser/name-resolution errors after quote mutation; "
            "all baseline and restoration business results agree.",
        )
    return result(
        Verdict.PASS,
        "NO_SQLI_OBSERVED_IN_SCOPE",
        "Three controlled sets have supported non-error mutation results.",
    )


def owasp_tools(store: TransactionStore, case: dict) -> list[ToolSpec]:
    recorded = set()

    def plan(args: dict, context: ToolContext) -> ToolOutput:
        return ToolOutput(
            json.dumps(
                {
                    "profile": PROFILE,
                    "requests": requests_for(case),
                    "instruction": "Send all nine with http_send in order.",
                }
            )
        )

    def verify(args: dict, context: ToolContext) -> ToolOutput:
        if context.run_id in recorded:
            return ToolOutput("A finding was already recorded. Finish now.", is_error=True)
        ids = args["transaction_ids"]
        all_ids = store.ids(context.run_id)
        if ids != all_ids or not ids:
            return ToolOutput(
                "Use ALL collected HTTP call IDs in collection order from this run.", is_error=True
            )
        records = [store.get(context.run_id, cid) for cid in ids]
        if any(
            r is None or (r["response"] and cid not in context.evidence_ids)
            for cid, r in zip(ids, records, strict=True)
        ):
            return ToolOutput("Cross-run or unsuccessful evidence reference", is_error=True)
        finding = evaluate(case, records)
        recorded.add(context.run_id)
        return ToolOutput(json.dumps(asdict(finding)), findings=(finding,))

    return [
        ToolSpec(
            "benchmark_plan",
            "Get the fixed nine-request form SQLi plan.",
            {"type": "object", "properties": {}, "additionalProperties": False},
            plan,
        ),
        ToolSpec(
            "benchmark_verify",
            "Verify all collected evidence and RECORD a finding. "
            "Never duplicate it with report_finding.",
            {
                "type": "object",
                "properties": {
                    "transaction_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "uniqueItems": True,
                        "minItems": 1,
                        "maxItems": 30,
                    }
                },
                "required": ["transaction_ids"],
                "additionalProperties": False,
            },
            verify,
        ),
    ]
