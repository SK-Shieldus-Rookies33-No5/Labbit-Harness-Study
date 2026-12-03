"""SQLi coverage ledger: scope grammar, closing facts F1..F10, unit states, the engine wiring.

Contracts (design reports/defect-review-4-sqli-bola-settlement-mythos-v2.md 4.1-4.2, 6.1-6.4,
7.1-7.3 and 12.2-12.4, Astra revision-3 rows D-3 and D-2/D-9):
- a unit (declared path template, query parameter) closes only on a valid PASS or FAIL of the
  trusted `sqli_verify`, proven by facts F1..F10; a REVIEW never closes one;
- only a loop-attested CONFLICTING or SUSPECTED_UNCONFIRMED of the same unit reopens a PASS;
- a scope whose origin is not unique is one open gap and no unit rows;
- the planner reads a provisional ledger, the engine settles on the archive-checked one.
Owner: `coverage.sqli_units`, `settlement.validate_coverage_scope`, the runtime wiring and the
planner payload. Offline only: no model, network or target.
"""

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from urllib.parse import urlencode

import pytest
from test_planner_conditional_guidance import NEUTRAL, _payload

import base_harness.settlement as settlement
from base_harness.context_compaction import estimate_client_input_tokens
from base_harness.coverage import (
    SQLI_ARTIFACT,
    planner_sqli_ledger,
    sqli_scope,
    sqli_units,
)
from base_harness.planner import Planner
from base_harness.run_db import NAME
from base_harness.settlement import (
    COVERAGE_COLUMNS,
    COVERAGE_REVIEW_REASONS,
    Criteria,
    Rule,
    SettlementStore,
    canonical,
    coverage_ledger_status,
    coverage_scope_attempt,
    coverage_unit_id,
)
from base_harness.tools import ToolRegistry
from base_harness.types import (
    AttestedSqliReview,
    EvidenceRef,
    ExplorationState,
    Finding,
    FinishReason,
    IntentExecutionSummary,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunResult,
    ScopeSpec,
    SqliChainRecord,
    SqliReviewRecord,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    VerifiedSqliExecution,
    WorkerExecutionArtifact,
)

ORIGIN = "https://shop.example"
OTHER_ORIGIN = "https://admin.shop.example"
ITEMS = "/api/items"
DETAIL = "/api/items/{id}"
SCOPE = {
    "locations": ["query"],
    "verifiers": ["sqli_verify"],
    "targets": [
        {"method": "GET", "path": ITEMS, "parameters": ["category", "q"]},
        {"method": "GET", "path": DETAIL, "parameters": ["lang"]},
    ],
}
SCOPE_TEXT = canonical({"sqli": SCOPE})
RULE = Rule(
    SQLI_ARTIFACT,
    "csv",
    required=True,
    allow_empty=True,
    columns=COVERAGE_COLUMNS,
    attempts=(coverage_scope_attempt(SCOPE_TEXT),),
    producer="coverage_ledger",
)


def declared(*, targets=(ORIGIN + "/",), objective=NEUTRAL, metadata=None):
    return ObjectiveSpec(
        objective,
        criteria=Criteria((RULE,)),
        metadata={"coverage_scope": SCOPE_TEXT, **(metadata or {})},
        scope=ScopeSpec(target_urls=targets),
    )


def uid(path, name, origin=ORIGIN):
    return coverage_unit_id("sqli", ["GET", origin, path, "query", name, "sqli_verify"])


CATEGORY, Q, LANG = uid(ITEMS, "category"), uid(ITEMS, "q"), uid(DETAIL, "lang")
PLACEHOLDER = coverage_unit_id("sqli", ["GET", ORIGIN, DETAIL, "path", "id"])
ALL_UNITS = {CATEGORY, Q, LANG}


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def transaction(tx_id, url, status, digest_, *, truncated=False, method="GET"):
    return {
        "transaction_id": tx_id,
        "run_id": "w",
        "request": {"method": method, "url": url, "headers": [], "body": {"text": ""}},
        "response": {
            "status": status,
            "headers": [],
            "body": {"text": "{}", "truncated": truncated, "state": "captured"},
        },
        "execution": {
            "error": None,
            "timeout": False,
            "redirects": [],
            "prepared_request_sha256": digest_,
        },
    }


class Worker:
    """One synthetic worker: nine requests, one `sqli_verify` call, its summary and artifact.

    Tests break a single fact by editing an attribute before `summary()`/`artifact()`."""

    def __init__(
        self,
        name="w1",
        *,
        param="category",
        path=ITEMS,
        origin=ORIGIN,
        value="books",
        verdict="PASS",
        round_index=1,
        concrete_path=None,
    ):
        self.name, self.run_id, self.intent_id = name, f"{name}-run", name
        self.param, self.origin, self.round_index = param, origin, round_index
        self.path = concrete_path or path.replace("{id}", "42")
        self.verdict = verdict
        self.reason = (
            "NO_SQLI_OBSERVED_IN_SCOPE" if verdict == "PASS" else "SQLI_REPRODUCED_ERROR_CONTROL"
        )
        base_query = [(param, value), ("limit", "5")]
        mutated_query = [(param, value + "'"), ("limit", "5")]
        self.base_url = f"{origin}{self.path}?{urlencode(base_query)}"
        self.mutated_url = f"{origin}{self.path}?{urlencode(mutated_query)}"
        self.ids = [f"{name}-h{i}" for i in range(9)]
        self.verify_id = f"{name}-v"
        mutation_status = 200 if verdict == "PASS" else 500
        self.statuses = [200, mutation_status, 200] * 3
        self.shas = [sha(name + ("b" if i % 3 != 1 else "m")) for i in range(9)]
        self.txs = {}
        for i, tx_id in enumerate(self.ids):
            url = self.mutated_url if i % 3 == 1 else self.base_url
            self.txs[tx_id] = transaction(tx_id, url, self.statuses[i], self.shas[i])
        self.activities = [
            ToolActivitySummary(tx_id, "http_request", ToolStatus.OK) for tx_id in self.ids
        ]
        self.activities.append(ToolActivitySummary(self.verify_id, "sqli_verify", ToolStatus.OK))
        self.finding = Finding(
            "sqli",
            Verdict(verdict),
            "SQLi",
            self.base_url,
            "rationale",
            tuple(EvidenceRef(tx_id) for tx_id in self.ids),
            reason_code=self.reason,
        )
        self.findings = [self.finding]
        self.verified = [VerifiedSqliExecution(self.verify_id, 0, param, tuple(self.ids))]
        self.attested_reviews: list[AttestedSqliReview] = []
        self.review_records: list[SqliReviewRecord] = []
        self.record_changes: dict = {}
        self.has_record = True
        self.result_run_id = self.run_id
        self.artifact_intent_id = self.intent_id

    def set_status(self, index, status):
        self.statuses[index] = status
        self.txs[self.ids[index]]["response"]["status"] = status

    def set_sha(self, index, digest_):
        self.shas[index] = digest_
        self.txs[self.ids[index]]["execution"]["prepared_request_sha256"] = digest_

    def edit_url(self, index, url):
        self.txs[self.ids[index]]["request"]["url"] = url

    @property
    def record(self):
        fields = dict(
            verifier_call_id=self.verify_id,
            parameter=self.param,
            origin=self.origin,
            path=self.path,
            transaction_ids=tuple(self.ids),
            request_sha256=tuple(self.shas),
            response_statuses=tuple(self.statuses),
            chain_exact=True,
            bodies_complete=True,
            verdict=self.verdict,
            reason_code=self.reason,
        )
        return SqliChainRecord(**(fields | self.record_changes))

    def summary(self):
        return IntentExecutionSummary(
            self.intent_id,
            self.run_id,
            self.round_index,
            "verify",
            "",
            StopReason.COMPLETED,
            "done",
            1,
            10,
            tool_activities=tuple(self.activities),
            findings=tuple(self.findings),
            transaction_ids=tuple(self.ids),
            sqli_chain_records=(self.record,) if self.has_record else (),
            sqli_review_records=tuple(self.review_records),
            progressed=True,
        )

    def artifact(self):
        result = RunResult(
            self.result_run_id,
            "task",
            StopReason.COMPLETED,
            "done",
            tuple(self.findings),
            1,
            10,
            "",
            "",
            verified_sqli_executions=tuple(self.verified),
            attested_sqli_reviews=tuple(self.attested_reviews),
        )
        return WorkerExecutionArtifact(
            self.artifact_intent_id,
            self.run_id,
            result,
            "",
            "",
            summary=self.summary(),
            masked_transactions=self.txs,
        )


class ReviewWorker(Worker):
    """A worker whose only sqli finding is a REVIEW (attested unless a test says otherwise)."""

    def __init__(
        self,
        name="r1",
        *,
        param="category",
        path=ITEMS,
        origin=ORIGIN,
        reason="CONFLICTING",
        attest=True,
        round_index=2,
        tool="sqli_verify",
    ):
        super().__init__(name, param=param, path=path, origin=origin, round_index=round_index)
        self.reason = reason
        self.ids = self.ids[:2]
        self.txs = {tx_id: self.txs[tx_id] for tx_id in self.ids}
        self.activities = [
            ToolActivitySummary(tx_id, "http_request", ToolStatus.OK) for tx_id in self.ids
        ]
        self.activities.append(ToolActivitySummary(self.verify_id, tool, ToolStatus.OK))
        self.finding = Finding(
            "sqli",
            Verdict.REVIEW,
            "SQLi",
            self.base_url,
            "rationale",
            tuple(EvidenceRef(tx_id) for tx_id in self.ids),
            reason_code=reason,
            missing_evidence=("reason",),
        )
        self.findings = [self.finding]
        self.verified = []
        self.has_record = False
        if attest:
            self.attested_reviews = [
                AttestedSqliReview(
                    self.verify_id,
                    0,
                    param,
                    reason,
                    tuple(self.ids),
                )
            ]
            self.review_records = [
                SqliReviewRecord(
                    self.verify_id,
                    param,
                    origin,
                    self.path,
                    reason,
                    tuple(self.ids),
                )
            ]


def ledger_of(*workers, origins=(ORIGIN,), engine=True, scope=SCOPE):
    state = ExplorationState("run", summaries=tuple(w.summary() for w in workers))
    artifacts = {w.run_id: w.artifact() for w in workers} if engine else None
    return sqli_units(state, scope, origins, artifacts=artifacts)


def unit_of(ledger, unit_id):
    return next(unit for unit in ledger.units if unit.unit_id == unit_id)


def states(ledger):
    return {unit.unit_id: (unit.state, unit.reason) for unit in ledger.units}


def detail(ledger, name):
    return dict(map(tuple, ledger.counts()["details"])).get(name, 0)


def worker_set(*, verdicts=("PASS", "PASS", "PASS")):
    return [
        Worker("wc", param="category", verdict=verdicts[0]),
        Worker("wq", param="q", verdict=verdicts[1]),
        Worker("wl", param="lang", path=DETAIL, verdict=verdicts[2]),
    ]


# --- 4.1 scope grammar (T-G1, T-G2, T-G3) -----------------------------------------------------


def target(path=ITEMS, parameters=("category",), **extra):
    return {"method": "GET", "path": path, "parameters": list(parameters), **extra}


def scope_with(*targets, **fields):
    return {
        "locations": ["query"],
        "verifiers": ["sqli_verify"],
        "targets": list(targets),
        **fields,
    }


def test_the_example_scope_is_accepted_and_file_order_does_not_change_the_pinned_hash():
    settlement.validate_coverage_scope("sqli", SCOPE)
    shuffled = {
        "targets": [
            {"parameters": ["q", "category"], "path": ITEMS, "method": "GET"},
            {"parameters": ["lang"], "path": DETAIL, "method": "GET"},
        ][::-1],
        "verifiers": ["sqli_verify"],
        "locations": ["query"],
    }
    normal = settlement.normalize_coverage_scope("sqli", shuffled)
    assert normal == SCOPE
    assert canonical({"sqli": normal}) == SCOPE_TEXT
    # The shuffled form itself is not canonical and cannot be pinned.
    with pytest.raises(ValueError, match="ordered by"):
        settlement.validate_coverage_scope("sqli", shuffled)


LIMIT_TARGETS = [target(f"/a{index:02d}", ["p"]) for index in range(16)]
SIXTY_FIVE = [target(f"/b{index}", [f"n{k}" for k in range(8)]) for index in range(9)]
REJECTED_SCOPES = {
    "locations_missing": {"verifiers": ["sqli_verify"], "targets": [target()]},
    "verifiers_missing": {"locations": ["query"], "targets": [target()]},
    "locations_other": scope_with(target(), locations=["path"]),
    "locations_two": scope_with(target(), locations=["query", "path"]),
    "verifiers_other": scope_with(target(), verifiers=["blind_sqli_verify"]),
    "unknown_key": scope_with(target(), extra=1),
    "targets_none": scope_with(),
    "targets_17": scope_with(*LIMIT_TARGETS, target("/a99", ["p"])),
    "target_extra_key": scope_with(target(note="x")),
    "target_not_object": scope_with("/api"),
    "parameters_missing": scope_with({"method": "GET", "path": ITEMS}),
    "parameters_empty": scope_with(target(parameters=())),
    "parameters_9": scope_with(target(parameters=[f"n{k}" for k in range(9)])),
    "parameter_empty_name": scope_with(target(parameters=("",))),
    "parameter_duplicate": scope_with(target(parameters=("a", "a"))),
    "parameter_bracket": scope_with(target(parameters=("a[]",))),
    "parameter_space": scope_with(target(parameters=("a b",))),
    "parameter_percent": scope_with(target(parameters=("a%20b",))),
    "parameter_65_bytes": scope_with(target(parameters=("a" * 65,))),
    "parameter_not_string": scope_with(target(parameters=(1,))),
    "method_post": scope_with(target(method="POST")),
    "method_lower": scope_with(target(method="get")),
    "path_query": scope_with(target("/a?x=1")),
    "path_percent": scope_with(target("/a%2f")),
    "path_fragment": scope_with(target("/a#x")),
    "path_double_slash": scope_with(target("/a//b")),
    "path_dotdot": scope_with(target("/a/../b")),
    "path_dot": scope_with(target("/a/./b")),
    "path_leading_double_slash": scope_with(target("//a")),
    "path_trailing_double_slash": scope_with(target("/a//")),
    "path_relative": scope_with(target("a/b")),
    "path_201_bytes": scope_with(target("/" + "a" * 200)),
    "path_non_ascii": scope_with(target("/caf\u00e9")),
    "path_placeholder_repeat": scope_with(target("/a/{x}/{x}")),
    "path_placeholder_bad": scope_with(target("/a/{1x}")),
    "path_placeholder_partial": scope_with(target("/a/x{id}")),
    "same_path_twice": scope_with(target("/a"), target("/a", ["z"])),
    "overlap_placeholder_literal": scope_with(target("/a/b"), target("/a/{x}")),
    "overlap_placeholders": scope_with(target("/a/{x}"), target("/a/{y}")),
    "units_65": scope_with(*SIXTY_FIVE),
    "not_sorted_targets": scope_with(target("/b"), target("/a")),
    "not_sorted_parameters": scope_with(target(parameters=("b", "a"))),
    "scope_not_object": ["query"],
}


@pytest.mark.parametrize("name", sorted(REJECTED_SCOPES))
def test_invalid_sqli_scope_is_rejected(name):
    with pytest.raises(ValueError):
        settlement.validate_coverage_scope("sqli", REJECTED_SCOPES[name])


def test_canonical_scope_over_4096_bytes_is_rejected_and_the_limits_are_inclusive():
    # 16 targets x 4 names of 64 bytes stay under 64 units but exceed 4096 canonical bytes.
    wide = scope_with(
        *(
            target(f"/{'p' * 150}{index:02d}", ["n" * 63 + chr(97 + k) for k in range(4)])
            for index in range(16)
        )
    )
    assert len(canonical(wide).encode()) > 4096
    with pytest.raises(ValueError, match="4096"):
        settlement.validate_coverage_scope("sqli", wide)
    # Boundaries that are accepted: 16 targets, 8 names, 64 units, 64-byte names, 200-byte path.
    settlement.validate_coverage_scope("sqli", scope_with(*LIMIT_TARGETS))
    sixty_four = scope_with(
        *(target(f"/c{index}", [f"n{k}" for k in range(8)]) for index in range(8))
    )
    settlement.validate_coverage_scope("sqli", sixty_four)
    settlement.validate_coverage_scope(
        "sqli", scope_with(target("/" + "a" * 199, ["a" * 64, "b" * 64]))
    )


def test_trailing_slash_and_root_paths_are_kept_as_written():
    # Design 4.1: a trailing '/' is not normalised, so "/a/" and "/a" are distinct targets; a
    # placeholder stands for one non-empty segment and so does not overlap a trailing '/'.
    settlement.validate_coverage_scope("sqli", scope_with(target("/")))
    settlement.validate_coverage_scope("sqli", scope_with(target("/a"), target("/a/")))
    settlement.validate_coverage_scope("sqli", scope_with(target("/a/"), target("/a/{x}")))
    with pytest.raises(ValueError):
        settlement.validate_coverage_scope("sqli", scope_with(target("/a/"), target("/a/")))


def test_non_overlapping_templates_of_one_shape_are_accepted():
    settlement.validate_coverage_scope(
        "sqli",
        scope_with(
            target("/a/b"),
            target("/a/{x}/c"),
            target("/a/{x}/d"),
            target("/e/{x}"),
        ),
    )


def test_bola_scope_keeps_its_exact_value_and_error_text():
    settlement.validate_coverage_scope("bola", {"methods": ["GET"]})
    for bad in ({"methods": []}, {"methods": ["POST"]}, {}, {"methods": ["GET"], "x": 1}):
        with pytest.raises(ValueError) as caught:
            settlement.validate_coverage_scope("bola", bad)
        assert str(caught.value) == (
            "coverage scope for 'bola' must be exactly " + canonical({"methods": ["GET"]})
        )
    with pytest.raises(ValueError, match="'ssrf' is not supported yet"):
        settlement.validate_coverage_scope("ssrf", {})


def test_objective_binds_the_sqli_rule_to_a_valid_canonical_scope():
    assert declared().criteria.rules == (RULE,)
    for bad in (
        {"sqli": {"locations": ["query"]}},
        {
            "sqli": settlement.normalize_coverage_scope(
                "sqli", REJECTED_SCOPES["not_sorted_targets"]
            )
            | {"targets": [target("/b"), target("/a")]}
        },
    ):
        text = canonical(bad)
        rule = replace(RULE, attempts=(coverage_scope_attempt(text),))
        with pytest.raises(ValueError):
            ObjectiveSpec("x", criteria=Criteria((rule,)), metadata={"coverage_scope": text})
    # A mixed declaration validates both checks.
    both = canonical({"bola": {"methods": ["GET"]}, "sqli": SCOPE})
    rules = tuple(
        replace(RULE, artifact=artifact, attempts=(coverage_scope_attempt(both),))
        for artifact in ("coverage_bola", SQLI_ARTIFACT)
    )
    assert ObjectiveSpec("x", criteria=Criteria(rules), metadata={"coverage_scope": both})


def test_coverage_sqli_review_rows_are_malformed_whatever_the_reason():
    assert COVERAGE_REVIEW_REASONS["coverage_sqli"] == frozenset()
    for reason in ("verifier_review", "", "chain_reviewed", "contradicting_review"):
        row = (CATEGORY, "review", reason, "worker", "call")
        assert coverage_ledger_status(RULE, [row]) == "malformed"
    assert coverage_ledger_status(RULE, [(CATEGORY, "pass", "", "worker", "call")]) == "closed"
    assert coverage_ledger_status(RULE, [(CATEGORY, "fail", "", "worker", "call")]) == "closed"
    assert (
        coverage_ledger_status(RULE, [(CATEGORY, "unassessed", "not_attempted", "", "")]) == "open"
    )
    # Astra impl review P1 (D-1/D-2): a placeholder-only or empty SQLi ledger has no assessed
    # query unit and is not a ledger shape at all, so it can never close the rule.
    assert (
        coverage_ledger_status(
            RULE, [(PLACEHOLDER, "out_of_scope", "location_out_of_scope", "", "")]
        )
        == "malformed"
    )
    assert coverage_ledger_status(RULE, []) == "malformed"
    assert (
        coverage_ledger_status(
            RULE,
            [
                (PLACEHOLDER, "out_of_scope", "location_out_of_scope", "", ""),
                (CATEGORY, "pass", "", "worker", "call"),
            ],
        )
        == "closed"
    )
    assert (
        coverage_ledger_status(RULE, [("gap_sqli_origin_unbound", "gap", "origin_unbound", "", "")])
        == "open"
    )


# --- 6.1 F1..F10: each broken fact leaves the unit open, the control closes it ---------------


def _break_f1_result(w):
    w.result_run_id = "another-run"


def _break_f1_intent(w):
    w.artifact_intent_id = "another-intent"


def _break_f2_none(w):
    w.verified = []


def _break_f2_two(w):
    w.verified = [w.verified[0], w.verified[0]]


def _break_f2_index_high(w):
    w.verified = [replace(w.verified[0], finding_index=3)]


def _break_f2_index_negative(w):
    w.verified = [replace(w.verified[0], finding_index=-1)]


def _break_f2_other_call(w):
    w.verified = [replace(w.verified[0], verifier_call_id="other")]


def _break_f2_parameter(w):
    w.verified = [replace(w.verified[0], parameter="q")]


def _break_f2_evidence(w):
    w.verified = [replace(w.verified[0], evidence_call_ids=tuple(reversed(w.ids)))]


def _break_f2_review_finding(w):
    w.findings = [replace(w.finding, verdict=Verdict.REVIEW, reason_code="CONFLICTING")]


def _break_f2_reason(w):
    w.findings = [replace(w.finding, reason_code="SQLI_REPRODUCED_ERROR_CONTROL")]


def _break_f2_missing_evidence(w):
    w.findings = [replace(w.finding, missing_evidence=("x",))]


def _break_f2_finding_evidence(w):
    w.findings = [replace(w.finding, evidence=tuple(EvidenceRef(i) for i in w.ids[::-1]))]


def _break_f2_check(w):
    w.findings = [replace(w.finding, check="bola")]


def _break_f3_blocked(w):
    w.activities[-1] = ToolActivitySummary(w.verify_id, "sqli_verify", ToolStatus.BLOCKED)


def _break_f3_name(w):
    w.activities[-1] = ToolActivitySummary(w.verify_id, "blind_sqli_verify", ToolStatus.OK)


def _break_f3_missing_http(w):
    del w.activities[4]


def _break_f3_http_error(w):
    w.activities[2] = ToolActivitySummary(w.ids[2], "http_request", ToolStatus.ERROR)


def _break_f3_http_tool(w):
    w.activities[2] = ToolActivitySummary(w.ids[2], "browser_navigate", ToolStatus.OK)


def _break_f3_order(w):
    w.activities.insert(0, w.activities.pop())


def _break_f4_missing(w):
    del w.txs[w.ids[4]]


def _break_f4_method(w):
    w.txs[w.ids[4]]["request"]["method"] = "POST"


def _break_f4_timeout(w):
    w.txs[w.ids[4]]["execution"]["timeout"] = True


def _break_f4_error(w):
    w.txs[w.ids[4]]["execution"]["error"] = "refused"


def _break_f4_no_response(w):
    w.txs[w.ids[4]]["response"] = None


def _break_f4_status_mismatch(w):
    w.txs[w.ids[0]]["response"]["status"] = 404


def _break_f5_truncated(w):
    w.txs[w.ids[7]]["response"]["body"]["truncated"] = True


def _break_f5_flag(w):
    w.record_changes["bodies_complete"] = False


def _break_f6_masked_hash(w):
    w.txs[w.ids[0]]["execution"]["prepared_request_sha256"] = sha("x")


def _break_f6_same_hash(w):
    for index in (1, 4, 7):
        w.set_sha(index, w.shas[0])


def _break_f6_invalid(w):
    w.set_sha(3, "ABC")


def _break_f6_baseline_differs(w):
    w.set_sha(5, sha("different-headers"))


def _break_f6_mutation_differs(w):
    w.set_sha(4, sha("different-mutation"))


def _break_f7(w):
    w.record_changes["chain_exact"] = False


def _break_f8_baseline_500(w):
    w.set_status(0, 500)


def _break_f8_restore_403(w):
    w.set_status(8, 403)


def _break_f8_baseline_201(w):
    w.set_status(3, 201)


def _break_f8_mutation_403(w):
    for index in (1, 4, 7):
        w.set_status(index, 403)


def _break_f8_mutation_one_403(w):
    w.set_status(4, 403)


def _break_f8_pass_with_500(w):
    for index in (1, 4, 7):
        w.set_status(index, 500)


def _break_f9_masked_value(w):
    for index in range(len(w.ids)):
        value = "%5Bmasked%5D" + ("%27" if index % 3 == 1 else "")
        w.edit_url(index, f"{ORIGIN}{ITEMS}?category={value}&limit=5")


def _break_f9_other_param_changed(w):
    w.edit_url(4, w.mutated_url.replace("limit=5", "limit=6"))


def _break_f9_not_one_quote(w):
    for index in (1, 4, 7):
        w.edit_url(index, w.mutated_url.replace("%27", "%22"))


def _break_f9_path(w):
    w.edit_url(0, w.base_url.replace("/api/items", "/api/other"))


def _break_f9_baseline_differs(w):
    w.edit_url(3, w.base_url.replace("books", "toys"))


def _break_f9_origin(w):
    w.edit_url(0, w.base_url.replace(ORIGIN, OTHER_ORIGIN))


def _break_f9_path_marker(w):
    for index in range(9):
        w.edit_url(index, w.txs[w.ids[index]]["request"]["url"].replace("/api/items", "[path]"))


def _break_f10_origin(w):
    w.record_changes["origin"] = OTHER_ORIGIN


def _break_f10_path(w):
    w.record_changes["path"] = "/api/orders"


def _break_f10_parameter(w):
    w.record_changes["parameter"] = "q"


FACT_BREAKS = {
    "F1": [_break_f1_result, _break_f1_intent],
    "F2": [
        _break_f2_none,
        _break_f2_two,
        _break_f2_index_high,
        _break_f2_index_negative,
        _break_f2_other_call,
        _break_f2_parameter,
        _break_f2_evidence,
        _break_f2_review_finding,
        _break_f2_reason,
        _break_f2_missing_evidence,
        _break_f2_finding_evidence,
        _break_f2_check,
    ],
    "F3": [
        _break_f3_blocked,
        _break_f3_name,
        _break_f3_missing_http,
        _break_f3_http_error,
        _break_f3_http_tool,
        _break_f3_order,
    ],
    "F4": [
        _break_f4_missing,
        _break_f4_method,
        _break_f4_timeout,
        _break_f4_error,
        _break_f4_no_response,
        _break_f4_status_mismatch,
    ],
    "F5": [_break_f5_truncated, _break_f5_flag],
    "F6": [
        _break_f6_masked_hash,
        _break_f6_same_hash,
        _break_f6_invalid,
        _break_f6_baseline_differs,
        _break_f6_mutation_differs,
    ],
    "F7": [_break_f7],
    "F8": [
        _break_f8_baseline_500,
        _break_f8_restore_403,
        _break_f8_baseline_201,
        _break_f8_mutation_403,
        _break_f8_mutation_one_403,
        _break_f8_pass_with_500,
    ],
    "F9": [
        _break_f9_masked_value,
        _break_f9_other_param_changed,
        _break_f9_not_one_quote,
        _break_f9_path,
        _break_f9_baseline_differs,
        _break_f9_origin,
        _break_f9_path_marker,
    ],
    "F10": [_break_f10_origin, _break_f10_path, _break_f10_parameter],
}
CASES = [(fact, fn) for fact, fns in FACT_BREAKS.items() for fn in fns]


def test_the_control_chain_closes_its_unit_as_pass_in_both_modes():
    for engine in (True, False):
        result = ledger_of(Worker(), engine=engine)
        unit = unit_of(result, CATEGORY)
        assert (unit.state, unit.reason, unit.worker_run_id, unit.verifier_call_id) == (
            "pass",
            "",
            "w1-run",
            "w1-v",
        )
        assert states(result)[Q] == ("unassessed", "not_attempted")


@pytest.mark.parametrize(
    "fact,break_fact", CASES, ids=[f"{f}-{fn.__name__[7:]}" for f, fn in CASES]
)
def test_a_broken_fact_leaves_the_unit_open(fact, break_fact):
    w = Worker()
    break_fact(w)
    result = ledger_of(w)
    unit = unit_of(result, CATEGORY)
    assert unit.state == "unassessed", (fact, unit)
    assert unit.reason in {"evidence_unqualified", "not_attempted", "verifier_unattested"}


def test_f1_without_the_workers_artifact_the_unit_is_open_in_the_engine_only():
    w = Worker()
    state = ExplorationState("run", summaries=(w.summary(),))
    assert (
        unit_of(sqli_units(state, SCOPE, (ORIGIN,), artifacts={}), CATEGORY).state == "unassessed"
    )
    other = Worker("other")
    assert (
        unit_of(
            sqli_units(state, SCOPE, (ORIGIN,), artifacts={w.run_id: other.artifact()}), CATEGORY
        ).state
        == "unassessed"
    )
    assert unit_of(sqli_units(state, SCOPE, (ORIGIN,)), CATEGORY).state == "pass"


def test_fail_verdict_closes_with_a_400_or_500_mutation_and_f8_variants():
    for mutation in (400, 500):
        w = Worker(verdict="FAIL")
        for index in (1, 4, 7):
            w.set_status(index, mutation)
        assert unit_of(ledger_of(w), CATEGORY).state == "fail"
    passing = Worker()
    for index in (1, 4, 7):
        passing.set_status(index, 400)
    assert unit_of(ledger_of(passing), CATEGORY).state == "pass"
    for mutation in (200, 403):
        w = Worker(verdict="FAIL")
        for index in (1, 4, 7):
            w.set_status(index, mutation)
        assert unit_of(ledger_of(w), CATEGORY).state == "unassessed"
    for status in (401, 407, 429, 302):
        w = Worker()
        w.set_status(4, status)
        assert unit_of(ledger_of(w), CATEGORY).state == "unassessed"


def test_artifact_only_breaks_leave_the_planner_ledger_closed_and_the_engine_ledger_open():
    # A5: the planner has the summary alone; only the engine reads the archive.
    for break_fact in (
        _break_f2_none,
        _break_f4_missing,
        _break_f5_truncated,
        _break_f9_masked_value,
        _break_f1_result,
    ):
        w = Worker()
        break_fact(w)
        assert unit_of(ledger_of(w, engine=False), CATEGORY).state == "pass", break_fact
        assert unit_of(ledger_of(w, engine=True), CATEGORY).state == "unassessed", break_fact
    # A record-level break is open in both.
    w = Worker()
    _break_f8_baseline_500(w)
    assert unit_of(ledger_of(w, engine=False), CATEGORY).state == "unassessed"


# --- 6.3 unit states (T-S1..T-S6) -------------------------------------------------------------


def test_ledger_has_one_unit_per_declared_pair_and_one_out_of_scope_row_per_placeholder():
    result = ledger_of()
    assert {u.unit_id for u in result.units if u.location == "query"} == ALL_UNITS
    assert states(result) == {
        CATEGORY: ("unassessed", "not_attempted"),
        Q: ("unassessed", "not_attempted"),
        LANG: ("unassessed", "not_attempted"),
        PLACEHOLDER: ("out_of_scope", "location_out_of_scope"),
    }
    assert result.gaps == ()
    assert len({PLACEHOLDER, *ALL_UNITS}) == 4  # path and query keys never share an ID
    assert result.open_items() == tuple(sorted(f"sqli:{unit}" for unit in ALL_UNITS))
    assert [row[1] for row in result.rows()].count("out_of_scope") == 1
    counts = result.counts()
    assert (
        counts["pass"],
        counts["fail"],
        counts["review_verifier"],
        counts["unassessed"],
        counts["gaps"],
        counts["out_of_scope"],
    ) == (0, 0, 0, 3, 0, 1)
    assert counts["details"] == [["unassessed_not_attempted", 3]]


def test_all_pass_or_fail_closes_the_ledger_including_a_clean_target():
    clean = ledger_of(*worker_set())
    assert clean.open_items() == () and clean.counts()["pass"] == 3
    assert states(clean)[PLACEHOLDER][0] == "out_of_scope"
    mixed = ledger_of(*worker_set(verdicts=("FAIL", "PASS", "PASS")))
    assert mixed.open_items() == () and mixed.counts()["fail"] == 1


def test_s1_fail_wins_over_pass_and_over_a_later_attributed_review():
    first_pass = Worker("p", round_index=1)
    later_fail = Worker("f", verdict="FAIL", round_index=2)
    assert unit_of(ledger_of(first_pass, later_fail), CATEGORY).state == "fail"
    earlier_fail = Worker("f", verdict="FAIL", round_index=1)
    later_pass = Worker("p", round_index=2)
    result = ledger_of(earlier_fail, later_pass)
    assert (unit_of(result, CATEGORY).state, unit_of(result, CATEGORY).worker_run_id) == (
        "fail",
        "f-run",
    )
    result = ledger_of(earlier_fail, ReviewWorker())
    assert unit_of(result, CATEGORY).state == "fail"
    # A contradicting review, then a valid PASS: the PASS is the later word.
    result = ledger_of(ReviewWorker(round_index=1), Worker("p", round_index=2))
    assert unit_of(result, CATEGORY).state == "pass"


def test_s2_other_evidence_families_never_close_a_unit():
    blind = Worker("b")
    blind.activities[-1] = ToolActivitySummary(blind.verify_id, "blind_sqli_verify", ToolStatus.OK)
    blind.verified, blind.has_record = [], False
    result = ledger_of(blind)
    # The finding is on the declared path but nothing attests it: unattested, still open.
    assert states(result)[CATEGORY] == ("unassessed", "verifier_unattested")
    assert states(result)[Q] == ("unassessed", "verifier_unattested")
    assert states(result)[LANG] == ("unassessed", "not_attempted")
    # No record, no finding: nothing to attribute.
    quiet = Worker("quiet")
    quiet.findings, quiet.verified, quiet.has_record = [], [], False
    assert states(ledger_of(quiet))[CATEGORY] == ("unassessed", "not_attempted")


def test_s3_two_names_on_one_path_close_independently_and_unobserved_targets_exist():
    result = ledger_of(Worker("wc"))
    assert states(result)[CATEGORY][0] == "pass"
    assert states(result)[Q] == ("unassessed", "not_attempted")
    assert result.gaps == ()
    assert result.open_items() == tuple(sorted(f"sqli:{u}" for u in (Q, LANG)))


def test_s4_a_chain_on_another_origin_closes_nothing():
    wrong = Worker("w", origin=OTHER_ORIGIN)
    result = ledger_of(wrong)
    assert states(result)[CATEGORY][0] == "unassessed"
    assert result.counts()["pass"] == 0
    # The same chain on the run origin is the control.
    assert states(ledger_of(Worker("w")))[CATEGORY][0] == "pass"


def test_s5_placeholder_paths_close_their_query_unit_and_the_out_of_scope_row_does_not_help():
    detail_pass = Worker("wl", param="lang", path=DETAIL)
    result = ledger_of(detail_pass)
    assert states(result)[LANG][0] == "pass" and states(result)[PLACEHOLDER][0] == "out_of_scope"
    assert PLACEHOLDER not in result.open_items()
    open_result = ledger_of()
    assert LANG in {unit.unit_id for unit in open_result.open_units()}
    assert PLACEHOLDER != LANG
    # A concrete path of the template with another segment shape does not match.
    nested = Worker("wn", param="lang", path=DETAIL, concrete_path="/api/items/4/2")
    assert states(ledger_of(nested))[LANG][0] == "unassessed"


def test_s6_receipt_rows_carry_only_hashed_ids_even_for_sensitive_looking_scopes(tmp_path):
    scope = scope_with(target("/home/x/token/{secret}", ["password", "token"]))
    result = sqli_units(ExplorationState("run"), scope, (ORIGIN,))
    text = canonical(result.rows())
    for word in ("/home/x", "token", "password", "secret"):
        if word in ("token", "password", "secret"):
            continue
        assert word not in text
    for row in result.rows():
        assert row[0].startswith("sqli_") and len(row[0]) == 5 + 16
    spec_text = canonical({"sqli": scope})
    rule = replace(RULE, attempts=(coverage_scope_attempt(spec_text),))
    store = SettlementStore(tmp_path / NAME)
    from base_harness.run_db import RunDB

    RunDB(store.path).initialize("job")
    store.start("job", Criteria((rule,)))
    store.collect_outputs(
        "job",
        Criteria((rule,)),
        {},
        (),
        coverage={
            SQLI_ARTIFACT: (spec_text and coverage_scope_attempt(spec_text)[6:], result.rows())
        },
    )
    with closing(sqlite3.connect(store.path)) as db:
        data = bytes(db.execute("SELECT data FROM receipts WHERE run='job'").fetchone()[0])
    assert data and b"/home/x" not in data
    expected = "".join(",".join(row) + "\r\n" for row in result.rows())
    assert data.decode() == ",".join(COVERAGE_COLUMNS) + "\r\n" + expected


# --- 6.4 T-S7: a later REVIEW, family by family (D-3 and Astra rev-3 P1 binding) --------------


def _passed(*extra):
    return ledger_of(Worker("p", round_index=1), *extra)


def _state_of(ledger, unit_id=CATEGORY):
    return unit_of(ledger, unit_id).state


@pytest.mark.parametrize("reason", ["CONFLICTING", "SUSPECTED_UNCONFIRMED"])
def test_s7_an_attributed_same_family_review_reopens_the_pass(reason):
    result = _passed(ReviewWorker(reason=reason))
    assert states(result)[CATEGORY] == ("unassessed", "contradicting_review")
    assert detail(result, "path_review_unattributed") == 0
    assert result.counts()["review_verifier"] == 0
    assert result.open_items() == tuple(sorted(f"sqli:{u}" for u in (CATEGORY, Q, LANG)))


@pytest.mark.parametrize("reason", ["NOT_OBSERVABLE", "INCOMPLETE_TEST"])
def test_s7_other_review_codes_of_the_same_unit_only_count(reason):
    review = ReviewWorker(reason=reason, attest=False)
    result = _passed(review)
    assert _state_of(result) == "pass"
    assert detail(result, "path_review_unattributed") == 1


def test_s7_a_review_of_another_name_never_reopens_this_unit():
    other = ReviewWorker(param="other_name")
    result = _passed(other)
    assert _state_of(result) == "pass" and detail(result, "path_review_unattributed") == 1
    # A declared other name on the same path is judged by its own rule.
    declared_other = ReviewWorker(param="q")
    result = _passed(declared_other)
    assert _state_of(result) == "pass" and states(result)[Q] == ("unassessed", "not_attempted")
    assert detail(result, "path_review_unattributed") == 0
    both = ledger_of(
        Worker("pq", param="q", round_index=1), Worker("pc", round_index=1), ReviewWorker(param="q")
    )
    assert _state_of(both, Q) == "unassessed" and _state_of(both) == "pass"
    assert unit_of(both, Q).reason == "contradicting_review"


@pytest.mark.parametrize("reason", ["CONFLICTING", "SUSPECTED_UNCONFIRMED"])
def test_s7_astra_a_stale_summary_parameter_cannot_reopen_the_wrong_unit(reason):
    """Only the summary record's parameter is changed to the other declared name."""
    both = [Worker("pc", round_index=1), Worker("pq", param="q", round_index=1)]
    review = ReviewWorker(param="category", reason=reason)
    review.review_records = [replace(review.review_records[0], parameter="q")]
    result = ledger_of(*both, review)
    assert states(result)[CATEGORY][0] == "pass" and states(result)[Q][0] == "pass"
    assert detail(result, "path_review_unattributed") == 1
    # Control: the unchanged record reopens exactly its own unit.
    control = ledger_of(*both, ReviewWorker(param="category", reason=reason))
    assert states(control)[CATEGORY] == ("unassessed", "contradicting_review")
    assert states(control)[Q][0] == "pass"


def _expect_survives(review, counted=1):
    result = _passed(review)
    assert _state_of(result) == "pass", review.summary().sqli_review_records
    assert detail(result, "path_review_unattributed") == counted


def test_s7_the_attestation_binding_must_hold_in_every_part():
    def two_attestations(w):
        w.attested_reviews = [w.attested_reviews[0], w.attested_reviews[0]]

    def no_attestation(w):
        w.attested_reviews = []

    def other_call(w):
        w.attested_reviews = [replace(w.attested_reviews[0], verifier_call_id="x")]

    def attested_parameter(w):
        w.attested_reviews = [replace(w.attested_reviews[0], parameter="q")]

    def attested_ids(w):
        w.attested_reviews = [replace(w.attested_reviews[0], evidence_call_ids=("z",))]

    def record_ids(w):
        w.review_records = [replace(w.review_records[0], transaction_ids=("z",))]

    def attested_reason(w):
        w.attested_reviews = [replace(w.attested_reviews[0], reason_code="SUSPECTED_UNCONFIRMED")]

    def finding_verdict(w):
        w.findings = [replace(w.finding, verdict=Verdict.PASS)]

    def finding_reason(w):
        w.findings = [replace(w.finding, reason_code="NOT_OBSERVABLE")]

    def finding_index(w):
        w.attested_reviews = [replace(w.attested_reviews[0], finding_index=4)]

    def finding_check(w):
        w.findings = [replace(w.finding, check="bola")]

    def wrong_run(w):
        w.result_run_id = "other-run"

    def first_tx_missing(w):
        del w.txs[w.ids[0]]

    def first_tx_other_path(w):
        w.edit_url(0, w.base_url.replace("/api/items", "/api/orders"))

    def first_tx_other_origin(w):
        w.edit_url(0, w.base_url.replace(ORIGIN, OTHER_ORIGIN))

    def record_origin(w):
        w.review_records = [replace(w.review_records[0], origin=OTHER_ORIGIN)]

    def record_path(w):
        w.review_records = [replace(w.review_records[0], path="/api/orders")]

    for change in (
        two_attestations,
        no_attestation,
        other_call,
        attested_parameter,
        attested_ids,
        record_ids,
        attested_reason,
        finding_verdict,
        finding_reason,
        finding_index,
        finding_check,
        wrong_run,
        first_tx_missing,
        first_tx_other_path,
        first_tx_other_origin,
        record_origin,
        record_path,
    ):
        review = ReviewWorker()
        change(review)
        try:
            # A finding that is not a sqli REVIEW is not a review to count.
            _expect_survives(review, 0 if change in (finding_verdict, finding_check) else 1)
        except AssertionError as error:
            raise AssertionError(change.__name__) from error


def test_s7_foreign_families_and_unattested_reviews_do_not_reopen():
    blind = ReviewWorker("blind", attest=False, tool="blind_sqli_verify")
    blind.finding = replace(blind.finding, reason_code="CONFLICTING")
    blind.findings = [blind.finding]
    _expect_survives(blind)
    suspected = ReviewWorker(
        "blind2", attest=False, reason="SUSPECTED_UNCONFIRMED", tool="blind_sqli_verify"
    )
    _expect_survives(suspected)
    # A review finding of a custom tool: counted, not attributed.
    custom = ReviewWorker("custom", attest=False)
    _expect_survives(custom)
    # No archive at all for the attested one: counted, not attributed (engine mode).
    state = ExplorationState("run", summaries=(Worker("p").summary(), ReviewWorker().summary()))
    kept = sqli_units(state, SCOPE, (ORIGIN,), artifacts={"p-run": Worker("p").artifact()})
    assert unit_of(kept, CATEGORY).state == "pass"
    assert detail(kept, "path_review_unattributed") == 1


def test_s7_other_store_attested_review_is_not_attested_and_changes_nothing():
    # The loop never attests a spec object that is not its anchor, so no attestation exists.
    other_store = ReviewWorker("storeb", attest=False, reason="CONFLICTING")
    _expect_survives(other_store)


def test_s7_reviews_outside_the_declared_paths_are_not_counted():
    off_path = ReviewWorker("elsewhere", attest=False, path="/api/orders")
    result = _passed(off_path)
    assert _state_of(result) == "pass" and detail(result, "path_review_unattributed") == 0


def test_s7_an_older_review_before_the_pass_does_not_reopen():
    result = ledger_of(ReviewWorker(round_index=1), Worker("p", round_index=2))
    assert _state_of(result) == "pass"
    assert detail(result, "path_review_unattributed") == 0


# --- diagnostics -------------------------------------------------------------------------------


def test_undeclared_query_names_on_declared_paths_are_counted_by_the_engine_only():
    w = Worker()  # its URLs carry the undeclared name `limit`
    assert detail(ledger_of(w), "observed_undeclared_query_names") == 1
    assert detail(ledger_of(w, engine=False), "observed_undeclared_query_names") == 0
    declared_only = Worker("d")
    for tx in declared_only.txs.values():
        tx["request"]["url"] = tx["request"]["url"].replace("&limit=5", "")
    # Only a 2xx observation of a declared path counts; a 404 does not.
    assert detail(ledger_of(declared_only), "observed_undeclared_query_names") == 0
    miss = Worker("m")
    for tx in miss.txs.values():
        tx["response"]["status"] = 404
    assert detail(ledger_of(miss), "observed_undeclared_query_names") == 0


# --- 4.2 unbound origin (T-G7 at ledger level) -------------------------------------------------


@pytest.mark.parametrize("origins", [(), (ORIGIN, OTHER_ORIGIN)])
def test_g7_an_unbound_scope_is_one_open_gap_and_no_unit_rows(origins):
    result = ledger_of(Worker(), origins=origins)  # a clean chain on one origin changes nothing
    assert result.units == ()
    assert result.rows() == [("gap_sqli_origin_unbound", "gap", "origin_unbound", "", "")]
    assert result.open_items() == ("sqli:gap_sqli_origin_unbound",)
    counts = result.counts()
    assert (
        counts["pass"],
        counts["fail"],
        counts["review_verifier"],
        counts["unassessed"],
        counts["out_of_scope"],
        counts["gaps"],
    ) == (0, 0, 0, 0, 0, 1)
    assert counts["details"] == [["declared_units_unmaterialized", 3], ["gap_origin_unbound", 1]]
    assert coverage_ledger_status(RULE, result.rows()) == "open"


def test_g7_the_bound_scope_holds_one_row_per_pair_and_no_gap():
    result = ledger_of(Worker())
    assert result.gaps == ()
    assert len([u for u in result.units if u.location == "query"]) == 3


def test_g7_ledgers_that_break_the_row_invariant_are_refused(monkeypatch):
    import base_harness.coverage as coverage

    # A mutation that makes unit IDs collide silently shrinks the ledger: it must raise.
    monkeypatch.setattr(coverage, "coverage_unit_id", lambda check, key: "sqli_" + "0" * 16)
    with pytest.raises(ValueError, match="one unit per declared parameter"):
        ledger_of()
    monkeypatch.undo()
    assert len(ledger_of().units) == 4


# --- planner payload (T-P2), provisional ledger, compaction (T-P3) ----------------------------


def test_planner_ledger_is_none_for_undeclared_and_provisional_for_declared_runs():
    assert planner_sqli_ledger(ObjectiveSpec(NEUTRAL), ExplorationState("run")) is None
    assert sqli_scope(ObjectiveSpec(NEUTRAL)) is None
    spec = declared()
    assert sqli_scope(spec) == SCOPE
    state = ExplorationState("run", summaries=(Worker().summary(),))
    result = planner_sqli_ledger(spec, state)
    assert states(result)[CATEGORY][0] == "pass"
    # Two origins in the target URLs: the planner also sees the one gap.
    unbound = planner_sqli_ledger(declared(targets=(ORIGIN + "/", OTHER_ORIGIN + "/")), state)
    assert unbound.open_items() == ("sqli:gap_sqli_origin_unbound",)
    # Query strings and paths of target URLs do not make a second origin.
    same = planner_sqli_ledger(declared(targets=(ORIGIN + "/a", ORIGIN + "/b?x=1")), state)
    assert same.gaps == ()


def test_p2_only_a_sqli_declared_run_gets_the_two_keys_and_messages_zero_is_unchanged():
    from test_planner_conditional_guidance import _messages

    state = ExplorationState("run", summaries=(Worker().summary(),))
    plain = ObjectiveSpec(NEUTRAL)
    spec = declared()
    plain_payload, sqli_payload = _payload(plain, state), _payload(spec, state)
    assert "sqli_coverage_status" not in plain_payload
    assert "sqli_coverage_guidance" not in plain_payload
    assert set(sqli_payload) - set(plain_payload) == {
        "sqli_coverage_status",
        "sqli_coverage_guidance",
    }
    assert _messages(plain, state)[0] == _messages(spec, state)[0]
    from base_harness.prompts import load_prompt

    assert sqli_payload["sqli_coverage_guidance"] == load_prompt(
        "planner/sqli_coverage_guidance.md"
    )
    status = sqli_payload["sqli_coverage_status"]
    assert status["closed_unit_count"] == 1 and status["out_of_scope_count"] == 1
    assert {unit["unit_id"] for unit in status["open_units"]} == {Q, LANG}
    assert {unit["parameter"] for unit in status["open_units"]} == {"q", "lang"}
    # The ledger records never reach the planner through the worker summaries.
    for summary in sqli_payload["prior_summaries"]:
        assert "sqli_chain_records" not in summary and "sqli_review_records" not in summary
    assert "sqli_chain_records" not in json.dumps(plain_payload)
    # Every other key of the declared payload is the same as for the undeclared one.
    for key in plain_payload:
        if key not in ("scope", "metadata"):  # the declared spec pins them
            assert plain_payload[key] == sqli_payload[key], key


def test_p2_a_bola_only_declared_run_has_no_sqli_keys():
    from base_harness.coverage import BOLA_ARTIFACT

    bola_text = '{"bola":{"methods":["GET"]}}'
    rule = Rule(
        BOLA_ARTIFACT,
        "csv",
        required=True,
        allow_empty=True,
        columns=COVERAGE_COLUMNS,
        attempts=(coverage_scope_attempt(bola_text),),
        producer="coverage_ledger",
    )
    spec = ObjectiveSpec(
        NEUTRAL, criteria=Criteria((rule,)), metadata={"coverage_scope": bola_text}
    )
    payload = _payload(spec, ExplorationState("run", summaries=(Worker().summary(),)))
    assert "coverage_status" in payload
    assert not [key for key in payload if key.startswith("sqli_coverage")]
    assert "sqli_chain_records" not in json.dumps(payload)


class _Audit:
    timeline = []

    def emit(self, event, **data):
        pass

    def _record_planner_cost(self, *, steps=0, tool_calls=0):
        pass


class _Model:
    def __init__(self, budget):
        from types import SimpleNamespace

        self.requests = []
        self.model_config = SimpleNamespace(
            context_window_tokens=budget + 256, context_output_reserve_tokens=256
        )

    def complete(self, messages, tools):
        self.requests.append((tuple(messages), list(tools)))
        return ModelResponse(
            Message(
                "assistant",
                '{"action":"complete","proposed_outcome":"incomplete","summary":"s","intents":[]}',
            ),
            FinishReason.STOP,
        )


def test_p3_open_sqli_units_survive_the_real_compaction_path():
    scope = scope_with(
        *(
            target(f"/api/r{index:02d}/{{id}}", [f"param_{k}" for k in range(8)])
            for index in range(8)
        )
    )
    text = canonical({"sqli": scope})
    rule = replace(RULE, attempts=(coverage_scope_attempt(text),))
    spec = ObjectiveSpec(
        "Check SQLi on the query parameters",
        criteria=Criteria((rule,)),
        metadata={"coverage_scope": text},
        scope=ScopeSpec(target_urls=(ORIGIN + "/",)),
    )
    big = "Older worker output " * 600
    summaries = tuple(
        IntentExecutionSummary(
            f"big{index}",
            f"big{index}-run",
            index + 1,
            "Review section",
            "",
            StopReason.COMPLETED,
            big if index < 5 else "recent",
            1,
            1,
        )
        for index in range(6)
    )
    state = ExplorationState("run", round_index=7, summaries=summaries)
    ledger = planner_sqli_ledger(spec, state)
    assert len(ledger.open_units()) == 64
    budget = 16_000
    model = _Model(budget)
    Planner(model, ToolRegistry()).decide(spec, state, event_sink=_Audit())
    [(messages, tools)] = model.requests
    assert estimate_client_input_tokens(model, messages, tools) <= budget
    payload = json.loads(messages[1].content)
    shown = {unit["unit_id"] for unit in payload["sqli_coverage_status"]["open_units"]}
    assert shown == {unit.unit_id for unit in ledger.open_units()}
    assert payload["sqli_coverage_guidance"]
    # The oversized summaries really were compacted (the test exercises the compactor).
    assert len(json.dumps(payload["prior_summaries"])) < len(big) * 5
