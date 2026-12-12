"""일반 SQLi 검증기 범위 계약: 계획 커서·창, 후보 이력, 공개 판정 하향 회귀 검사."""

import json
import threading

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.redaction import MASK
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.sqli import PROFILE, probe_urls
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

BASE = "http://localhost/items?id=alpha"
ROWS = {"rows": [[1, "alpha"]]}
SQLITE_ERR = {"engine": "sqlite3", "error": 'unrecognized token: "\'"'}
VALIDATION = {"layer": "application_validation", "error": "invalid id"}
SQL_FAILED = {"code": "SQL_QUERY_FAILED", "message": "query failed"}


class Lab:
    """공유 저장소 + 도구 한 벌 + 요청별 응답 모드를 고르는 모의 서버."""

    def __init__(self):
        self.mode = "error"  # 변조(작은따옴표) 요청의 응답 모드
        self.normal = ROWS  # 정상 응답 문서 또는 (baseline 순번) -> 문서
        self.baselines = 0
        self.fail_next = False
        self.store = TransactionStore()
        self.specs = {
            s.name: s
            for s in default_tools(
                self.store, ToolLimits(), transport=httpx.MockTransport(self._respond)
            )
        }
        self.sent: dict[str, list[str]] = {}

    def _respond(self, request):
        if self.fail_next:
            self.fail_next = False
            raise httpx.ConnectError("fixture connect failure", request=request)
        mutated = request.url.params["id"].endswith("'")
        status, doc = 200, None
        if mutated:
            status, doc = {
                "error": (500, SQLITE_ERR),
                "validation": (400, VALIDATION),
                "clean": (200, ROWS),
                "sql_failed": (400, SQL_FAILED),
            }[self.mode]
        else:
            n = self.baselines
            self.baselines += 1
            doc = self.normal(n) if callable(self.normal) else self.normal
        return httpx.Response(status, json=doc, headers={"Cache-Control": "no-store"})

    def bind(self, worker, intent="intent-1", parent="parent-run"):
        self.store.bind_worker(worker, parent, intent)

    def send(self, run, url, cid=None, *, mode=None, fail=False):
        cid = cid or f"{run}-h{len(self.sent.setdefault(run, []))}"
        old = self.mode
        self.mode = mode or old
        self.fail_next = fail
        try:
            self.specs["http_request"].handler({"url": url}, ToolContext(run, cid))
        finally:
            self.mode = old
            self.fail_next = False
        self.sent.setdefault(run, []).append(cid)
        return cid

    def plan(self, run, url=BASE, parameter="id", cid="plan"):
        out = self.specs["sqli_plan"].handler(
            {"url": url, "parameter": parameter}, ToolContext(run, cid)
        )
        return out

    def send_planned(self, run, url=BASE, *, mode=None, skip=(), fail_at=None):
        ids = []
        for i, u in enumerate(probe_urls(url, "id")):
            if i in skip:
                continue
            ids.append(self.send(run, u, mode=mode, fail=(i == fail_at)))
        return ids

    def evidence(self, run, ids=None):
        """응답이 있는 거래만 증거로 인정한다(실패 시도는 제외)."""
        pool = self.store.ids(run) if ids is None else ids
        return frozenset(
            cid for cid in pool if (self.store.get(run, cid) or {}).get("response") is not None
        )

    def verify(self, run, ids, parameter="id", evidence=None):
        ev = self.evidence(run) if evidence is None else frozenset(evidence)
        return self.specs["sqli_verify"].handler(
            {"parameter": parameter, "transaction_ids": list(ids)},
            ToolContext(run, "verify", ev),
        )

    def window_after_plan(self, run, extra=()):
        return [cid for cid in self.store.ids(run) if cid not in extra]


def run_flow(lab, run="w", *, mode="error", before=(), extra_after=(), ids_override=None):
    """before: 계획 전 요청 URL들. extra_after: 9건 뒤 추가 URL들. 창 전체를 제출한다."""
    pre = [lab.send(run, u) for u in before]
    out = lab.plan(run)
    assert not out.is_error
    planned = lab.send_planned(run, mode=mode)
    extra = [lab.send(run, u) for u in extra_after]
    window = planned + extra
    return pre, planned, extra, lab.verify(run, ids_override or window)


def finding(out):
    assert not out.is_error, out.content
    assert len(out.findings) == 1
    return out.findings[0]


def refs(f):
    return [r.call_id for r in f.evidence]


def check_reconcile(c):
    assert (
        int(c["planned"].split("/")[0]) + c["outside_plan"] + c["unclassified"] == c["total"]
    )


def test_t1_ordinary_preplan_probe_still_decides():
    lab = Lab()
    pre, planned, _, out = run_flow(lab, before=[BASE])
    f = finding(out)
    assert (f.verdict, f.reason_code) == ("FAIL", "SQLI_REPRODUCED_ERROR_CONTROL")
    assert refs(f) == planned and len(f.evidence) == 9
    assert f.target == BASE
    c = f.collection
    assert c["pre_plan_transactions"]["transaction_ids"] == pre
    assert c["outside_plan"] == 1 and c["total"] == 10 and c["planned"] == "9/9"
    assert c["unclassified"] == 0 and c["status"] == "complete"
    check_reconcile(c)
    assert set(c["stages"]) == {"baseline", "mutation", "restoration"}
    assert c["prior_probe_transactions"]["count"] == 0
    assert c["assessment"] == {"verdict": "FAIL", "reason_code": "SQLI_REPRODUCED_ERROR_CONTROL"}


def test_t1b_cursor_zero_and_other_endpoint_history():
    lab = Lab()
    _, planned, _, out = run_flow(lab, "fresh")
    f = finding(out)
    assert f.verdict == "FAIL" and refs(f) == planned
    c = f.collection
    assert c["pre_plan_transactions"]["count"] == 0 and c["total"] == 9
    assert c["outside_plan"] == 0
    check_reconcile(c)
    # 다른 엔드포인트 이력이 있는 실행에서도 계획이 정상 동작한다
    lab2 = Lab()
    other = [
        lab2.send("w", "http://localhost/other?id=1"),
        lab2.send("w", "http://localhost/items2?id=alpha"),
    ]
    _, planned2, _, out2 = run_flow(lab2, "w")
    f2 = finding(out2)
    assert f2.verdict == "FAIL" and refs(f2) == planned2
    c2 = f2.collection
    assert c2["pre_plan_transactions"]["count"] == 0
    assert c2["total"] == 9 and c2["outside_plan"] == 0
    assert not set(other) & set(refs(f2))


def test_t2_cannot_cherry_pick_preplan_probe_into_submission():
    lab = Lab()
    pre = lab.send("w", BASE)
    assert not lab.plan("w").is_error
    planned = lab.send_planned("w")
    out = lab.verify("w", [pre, *planned])
    assert out.is_error and not out.findings
    prefix = "Include ALL endpoint samples in collection order"
    assert out.content.startswith(prefix)
    payload = json.loads(out.content[out.content.index("{"):])
    assert payload["expected_transaction_ids"] == planned
    assert len(payload["expected_transaction_ids"]) == 9
    f = finding(lab.verify("w", planned))
    assert f.verdict == "FAIL"


def test_t3_extra_same_endpoint_request_exceeds_plan():
    lab = Lab()
    _, planned, extra, out = run_flow(lab, extra_after=["http://localhost/items?id=gamma"])
    f = finding(out)
    assert (f.verdict, f.reason_code) == ("REVIEW", "PLAN_SCOPE_EXCEEDED")
    assert refs(f) == planned + extra and len(f.evidence) == 10
    assert f.collection["status"] in ("complete", "incomplete")
    assert f.collection["outside_plan"] == 1
    check_reconcile(f.collection)


def test_t4_submitting_only_nine_when_ten_exist_is_error():
    lab = Lab()
    _, planned, extra, out = run_flow(
        lab, extra_after=["http://localhost/items?id=gamma"], ids_override=None
    )
    assert not out.is_error
    lab2 = Lab()
    assert not lab2.plan("w").is_error
    planned2 = lab2.send_planned("w")
    lab2.send("w", "http://localhost/items?id=gamma")
    bad = lab2.verify("w", planned2)
    assert bad.is_error and not bad.findings
    assert bad.content.startswith("Include ALL endpoint samples in collection order")


def test_t5_failed_transport_then_retry_exceeds_plan():
    lab = Lab()
    assert not lab.plan("w").is_error
    urls = probe_urls(BASE, "id")
    ids = [lab.send("w", u, fail=(i == 4)) for i, u in enumerate(urls)]
    ids.append(lab.send("w", urls[4]))  # 재시도
    rec = lab.store.get("w", ids[4])
    assert rec["response"] is None and rec["execution"]["error"]
    f = finding(lab.verify("w", ids))
    assert (f.verdict, f.reason_code) == ("REVIEW", "PLAN_SCOPE_EXCEEDED")
    assert refs(f) == ids and len(f.evidence) == 10
    assert f.evidence[4].field == "/execution/error"
    assert all(e.field == "/response/body/text" for i, e in enumerate(f.evidence) if i != 4)
    failed = f.collection["accounting"]["failed_transactions"]
    assert failed["count"] == 1 and failed["transaction_ids"] == [ids[4]]
    assert failed["worker_run_id"] == "w"


def test_t6_missing_response_is_not_observable():
    lab = Lab()
    assert not lab.plan("w").is_error
    ids = lab.send_planned("w")
    record = lab.store.get("w", ids[2])
    record["response"] = None
    record["execution"]["error"] = "fixture transport failed"
    f = finding(lab.verify("w", ids, evidence=set(ids) - {ids[2]}))
    assert (f.verdict, f.reason_code) == ("REVIEW", "NOT_OBSERVABLE")
    assert len(f.evidence) == 9
    assert f.evidence[2].field == "/execution/error"
    assert f.collection["accounting"]["failed_transactions"]["count"] == 1


def test_t6b_real_transport_failure_in_window_is_review():
    # 실제 전송 실패 거래는 요청 헤더가 비어 헤더 일치 검사가 먼저 걸린다(사유 코드 미고정).
    lab = Lab()
    assert not lab.plan("w").is_error
    ids = lab.send_planned("w", fail_at=2)
    f = finding(lab.verify("w", ids))
    assert f.verdict == "REVIEW" and len(f.evidence) == 9
    assert f.evidence[2].field == "/execution/error"
    assert f.collection["accounting"]["failed_transactions"]["transaction_ids"] == [ids[2]]


def test_t7_only_eight_is_incomplete_and_accounts_missing_request():
    lab = Lab()
    assert not lab.plan("w").is_error
    ids = lab.send_planned("w", skip={8})  # 가드가 막아 거래가 없는 9번째 요청
    assert len(ids) == 8
    f = finding(lab.verify("w", ids))
    assert (f.verdict, f.reason_code) == ("REVIEW", "INCOMPLETE_TEST")
    assert f.rationale == "baseline→mutation→restoration 3세트(9건) 필요"
    c = f.collection
    assert c["accounting"]["planned_requests_without_matching_transaction"] == 1
    assert c["status"] == "incomplete" and c["planned"] == "8/9"
    check_reconcile(c)
    assert c["stages"]["restoration"]["missing"] == 1
    assert len(f.evidence) == 8


def test_t8_verify_twice_records_one_finding():
    lab = Lab()
    _, planned, _, first = run_flow(lab)
    assert finding(first).verdict == "FAIL"
    second = lab.verify("w", planned)
    assert second.is_error and not second.findings
    assert "already recorded" in second.content
    # REVIEW로 끝난 계획도 두 번째 호출은 오류
    lab2 = Lab()
    _, planned2, _, r1 = run_flow(lab2, extra_after=["http://localhost/items?id=gamma"])
    assert finding(r1).verdict == "REVIEW"
    r2 = lab2.verify("w", lab2.store.ids("w"))
    assert r2.is_error and not r2.findings


def test_t9_verify_without_plan_is_error():
    lab = Lab()
    ids = [lab.send("w", u) for u in probe_urls(BASE, "id")]
    out = lab.verify("w", ids)
    assert out.is_error and not out.findings
    assert "sqli_plan" in out.content


def test_t10_other_run_context_cannot_verify():
    lab = Lab()
    _, planned, _, _ = run_flow(lab)
    lab2 = Lab()
    assert not lab2.plan("w").is_error
    ids = lab2.send_planned("w")
    out = lab2.specs["sqli_verify"].handler(
        {"parameter": "id", "transaction_ids": ids},
        ToolContext("other", "v", frozenset(ids)),
    )
    assert out.is_error and not out.findings
    # 다른 실행이 같은 저장소를 공유해도 계획 없는 실행은 판정할 수 없다
    cross = lab.verify("intruder", planned, evidence=planned)
    assert cross.is_error and not cross.findings


def test_t11_replan_same_args_keeps_plan_and_window():
    lab = Lab()
    first = lab.plan("w", cid="plan-a")
    assert not first.is_error
    urls = probe_urls(BASE, "id")
    ids = [lab.send("w", urls[0]), lab.send("w", urls[1])]
    second = lab.plan("w", cid="plan-b")
    assert not second.is_error
    a, b = json.loads(first.content), json.loads(second.content)
    assert a["plan_id"] == b["plan_id"] == "sqli-plan:plan-a"
    ids += [lab.send("w", u) for u in urls[2:]]
    f = finding(lab.verify("w", ids))
    assert f.verdict == "FAIL" and refs(f) == ids  # 사이 요청 2건이 창에 포함
    assert lab.plan("w", url="http://localhost/items?id=beta", cid="p3").is_error
    assert lab.plan("w", parameter="other", cid="p4").is_error
    assert lab.plan("w", cid="p5").is_error  # 판정 기록 후 재계획 금지


def test_t11b_different_args_error_before_finalize():
    lab = Lab()
    assert not lab.plan("w").is_error
    assert lab.plan("w", url="http://localhost/items?id=beta", cid="x").is_error
    assert lab.plan("w", url="http://localhost/items?id=alpha&n=1", parameter="n", cid="y").is_error


def test_t12_preplan_quote_probe_forces_review():
    lab = Lab()
    probe = lab.send("w", "http://localhost/items?id=beta'")
    out = lab.plan("w")
    plan = json.loads(out.content)
    assert plan["scope"]["decidable"] is False
    assert plan["scope"]["prior_probe_attempts"] == 1
    planned = lab.send_planned("w")
    f = finding(lab.verify("w", planned))
    assert (f.verdict, f.reason_code) == ("REVIEW", "PRIOR_PROBE_OUTSIDE_PLAN")
    c = f.collection
    assert c["prior_probe_transactions"]["transaction_ids"] == [probe]
    assert c["prior_probe_transactions"]["cited_in_evidence"] == 1
    assert len(f.evidence) == 10 and f.evidence[-1].call_id == probe
    assert refs(f)[:9] == planned
    assert c["assessment"] == {"verdict": "FAIL", "reason_code": "SQLI_REPRODUCED_ERROR_CONTROL"}
    assert c["outside_plan"] == 1 and c["total"] == 10
    check_reconcile(c)


def test_t12b_probe_without_response_is_not_cited_but_still_recorded():
    lab = Lab()
    probe = lab.send("w", "http://localhost/items?id=beta'")
    assert not lab.plan("w").is_error
    planned = lab.send_planned("w")
    ev = lab.evidence("w") - {probe}
    f = finding(lab.verify("w", planned, evidence=ev))
    assert f.reason_code == "PRIOR_PROBE_OUTSIDE_PLAN"
    assert len(f.evidence) == 9
    assert f.collection["prior_probe_transactions"]["transaction_ids"] == [probe]


def test_t13_large_window_is_exceeded_with_preview():
    lab = Lab()
    assert not lab.plan("w").is_error
    planned = lab.send_planned("w")
    extra = [lab.send("w", f"http://localhost/items?id=x{i}") for i in range(26)]
    window = planned + extra
    assert len(window) == 35
    f = finding(lab.verify("w", window[:30]))
    assert (f.verdict, f.reason_code) == ("REVIEW", "PLAN_SCOPE_EXCEEDED")
    assert len(f.evidence) == 35 and refs(f) == window
    rec = f.collection["accounting"]["recorded_after_plan"]
    assert rec["count"] == 35 and rec["preview"] is True
    assert len(rec["transaction_ids"]) == 30 and rec["transaction_ids"] == window[:30]
    assert f.collection["outside_plan"] == 26 and f.collection["total"] == 35
    check_reconcile(f.collection)


def test_t13b_window_of_35_requires_first_30_exactly():
    lab = Lab()
    assert not lab.plan("w").is_error
    planned = lab.send_planned("w")
    for i in range(26):
        lab.send("w", f"http://localhost/items?id=x{i}")
    bad = lab.verify("w", planned)
    assert bad.is_error
    payload = json.loads(bad.content[bad.content.index("{"):])
    assert payload["expected_transaction_ids_total"] == 35
    assert len(payload["expected_transaction_ids"]) == 30


def test_t14_stable_items_shape_is_contract_mismatch():
    lab = Lab()
    lab.normal = {"items": [{"id": 1}]}
    lab.mode = "sql_failed"
    _, _, _, out = run_flow(lab, mode="sql_failed")
    f = finding(out)
    assert (f.verdict, f.reason_code) == ("REVIEW", "PROFILE_CONTRACT_MISMATCH")
    assert "items" in f.rationale and "다시 실행하지 않는다" in f.rationale
    assert len(f.evidence) == 9
    assert f.limitations[0] == PROFILE


def test_t14b_unstable_first_baseline_does_not_claim_stable_mismatch():
    lab = Lab()
    lab.normal = lambda n: {"items": [{"id": 1}]} if n == 0 else ROWS
    _, _, _, out = run_flow(lab)
    f = finding(out)
    assert (f.verdict, f.reason_code) == ("REVIEW", "PROFILE_CONTRACT_MISMATCH")
    assert "다시 실행하지 않는다" not in f.rationale
    assert "안정적인 계약 불일치로 확정하지 않음" in f.rationale


def test_t14c_unknown_key_names_are_not_echoed():
    lab = Lab()
    lab.normal = {"items": [{"id": 1}], "session_token_xyz": "v"}
    _, _, _, out = run_flow(lab, mode="sql_failed")
    f = finding(out)
    assert f.reason_code == "PROFILE_CONTRACT_MISMATCH"
    assert "items" in f.rationale
    assert "session_token_xyz" not in f.rationale
    assert "어휘 밖 키 1개" in f.rationale
    assert "session_token_xyz" not in json.dumps(f.collection)


def test_t15_items_with_sqlite_error_is_mismatch_not_fail():
    lab = Lab()
    lab.normal = {"items": [{"id": 1}]}
    _, _, _, out = run_flow(lab, mode="error")
    f = finding(out)
    assert f.verdict == "REVIEW" and f.reason_code == "PROFILE_CONTRACT_MISMATCH"


@pytest.mark.parametrize("key", ["items", "groups", "relatedInquiries"])
def test_t15b_stable_mismatch_routes_to_sqlmap_and_keeps_the_retrospective_prefix(key):
    """Run 11023254: four sqli_proof workers stopped at PROFILE_CONTRACT_MISMATCH on
    items/groups/relatedInquiries endpoints without calling sqlmap_sqli_scan."""
    from base_harness.report import retrospective_findings as retro
    from base_harness.tools.builtin import sqli

    lab = Lab()
    lab.normal = {key: [{"id": 1}]}
    lab.mode = "sql_failed"
    f = finding(run_flow(lab, mode="sql_failed")[3])
    assert (f.verdict, f.reason_code) == ("REVIEW", "PROFILE_CONTRACT_MISMATCH")
    # The retrospective diagnoser matches these exact prefixes (compatibility contract).
    assert sqli.MISMATCH_STABLE == retro._MISMATCH_STABLE
    assert sqli.MISMATCH_UNSTABLE == retro._MISMATCH_UNSTABLE
    assert f.rationale.startswith(retro._MISMATCH_STABLE)
    assert f.next_checks[0] == sqli.SQLMAP_ROUTE_CHECK
    for word in ("sqlmap_sqli_scan", "baseline_call_id", "rows", "items", "groups",
                 "relatedInquiries"):
        assert word in f.next_checks[0]
    assert len(f.next_checks) == 2  # the earlier profile/source check is kept


def test_t15c_unstable_mismatch_routes_to_sqlmap_and_keeps_the_retrospective_prefix():
    from base_harness.report import retrospective_findings as retro
    from base_harness.tools.builtin import sqli

    lab = Lab()
    lab.normal = lambda n: {"items": [{"id": 1}]} if n == 0 else ROWS
    f = finding(run_flow(lab)[3])
    assert f.reason_code == "PROFILE_CONTRACT_MISMATCH"
    assert f.rationale.startswith(retro._MISMATCH_UNSTABLE)
    assert not f.rationale.startswith(retro._MISMATCH_STABLE)
    assert f.next_checks == (
        sqli.SQLMAP_ROUTE_CHECK, "기준 응답 형태가 일관된지 새 계획으로 다시 확인",
    )


def test_t15d_rows_baseline_gets_no_sqlmap_route():
    """Allowed twin: a rows endpoint is decided by sqli_verify and is not rerouted."""
    from base_harness.tools.builtin import sqli

    f = finding(run_flow(Lab())[3])
    assert f.reason_code != "PROFILE_CONTRACT_MISMATCH"
    assert sqli.SQLMAP_ROUTE_CHECK not in f.next_checks


def test_t15e_worker_guidance_routes_non_rows_json_to_sqlmap():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    skill = (root / "skills/sqli-prove/SKILL.md").read_text(encoding="utf-8")
    verdict = (root / "prompts/tools/sqli/verdict.md").read_text(encoding="utf-8")
    for text in (skill, verdict):
        assert "relatedInquiries" in text and "`groups`" in text
        assert "PROFILE_CONTRACT_MISMATCH" in text
        assert "`baseline_call_id`" in text and "`sqlmap_sqli_scan`" in text


def test_t16_empty_rows_is_incomplete():
    lab = Lab()
    lab.normal = {"rows": []}
    _, _, _, out = run_flow(lab)
    f = finding(out)
    assert (f.verdict, f.reason_code) == ("REVIEW", "INCOMPLETE_TEST")
    assert "정상 업무 기준에 비어 있지 않은 rows 필요" in f.rationale


def test_t17_generic_sql_failure_without_signature_is_unconfirmed():
    lab = Lab()
    _, _, _, out = run_flow(lab, mode="sql_failed")
    f = finding(out)
    assert (f.verdict, f.reason_code) == ("REVIEW", "SUSPECTED_UNCONFIRMED")


def make_worker(lab, worker, mode, base=BASE, intent="intent-1"):
    lab.bind(worker, intent)
    assert not lab.plan(worker, url=base).is_error
    ids = lab.send_planned(worker, base, mode=mode)
    return ids


def verify_worker(lab, worker, ids):
    return finding(lab.verify(worker, ids))


def test_t18_conflicting_prior_plan_downgrades_later_worker_only():
    lab = Lab()
    a_ids = make_worker(lab, "wa", "error")
    fa = verify_worker(lab, "wa", a_ids)
    assert fa.verdict == "FAIL"
    assert fa.collection["candidate"]["comparison"] == "first_plan_for_candidate"
    b_ids = make_worker(lab, "wb", "validation")
    fb = verify_worker(lab, "wb", b_ids)
    assert (fb.verdict, fb.reason_code) == ("REVIEW", "CONFLICTING_PRIOR_PLAN")
    cand = fb.collection["candidate"]
    assert cand["comparison"] == "disputed"
    row = next(p for p in cand["prior_plans"] if p["plan_ref"]["worker_run_id"] == "wa")
    assert row["plan_ref"] == {"worker_run_id": "wa", "plan_id": fa.collection["plan_id"]}
    assert row["assessment"]["verdict"] == "FAIL" and row["comparable_conditions"] is True
    assert fb.collection["assessment"]["verdict"] == "PASS"
    assert "wa/" + fa.collection["plan_id"] in fb.rationale
    assert fa.verdict == "FAIL"  # 이미 공개된 판정은 바뀌지 않는다
    assert fb.limitations[0] == PROFILE


def test_t18b_review_prior_does_not_downgrade():
    lab = Lab()
    a_ids = make_worker(lab, "wa", "sql_failed")
    assert verify_worker(lab, "wa", a_ids).verdict == "REVIEW"
    b_ids = make_worker(lab, "wb", "validation")
    fb = verify_worker(lab, "wb", b_ids)
    assert fb.verdict == "PASS" and fb.reason_code == "NO_SQLI_OBSERVED_IN_SCOPE"
    assert fb.collection["candidate"]["comparison"] == "no_conflict_observed"


def test_t18c_same_results_do_not_conflict():
    lab = Lab()
    verify_worker(lab, "wa", make_worker(lab, "wa", "error"))
    fb = verify_worker(lab, "wb", make_worker(lab, "wb", "error"))
    assert fb.verdict == "FAIL"
    assert fb.collection["candidate"]["comparison"] == "no_conflict_observed"


def test_t18d_different_parent_is_a_separate_candidate():
    lab = Lab()
    verify_worker(lab, "wa", make_worker(lab, "wa", "error"))
    lab.store.bind_worker("wb", "other-parent", "intent-1")
    assert not lab.plan("wb").is_error
    fb = verify_worker(lab, "wb", lab.send_planned("wb", mode="validation"))
    assert fb.verdict == "PASS"
    assert fb.collection["candidate"]["prior_plans"] == []
    assert fb.collection["candidate"]["comparison"] == "first_plan_for_candidate"


def test_d2_differing_conditions_do_not_conflict():
    lab = Lab()
    fa = verify_worker(lab, "wa", make_worker(lab, "wa", "error", "http://localhost/items?id=alpha"))
    assert fa.verdict == "FAIL"
    fb = verify_worker(lab, "wb", make_worker(lab, "wb", "validation", "http://localhost/items?id=beta"))
    assert fb.verdict == "PASS" and fb.reason_code == "NO_SQLI_OBSERVED_IN_SCOPE"
    cand = fb.collection["candidate"]
    assert cand["comparison"] == "differing_results_conditions_not_established_comparable"
    assert len(cand["prior_plans"]) == 1
    assert cand["prior_plans"][0]["comparable_conditions"] is False


def test_d2b_differing_headers_are_not_comparable():
    lab = Lab()
    verify_worker(lab, "wa", make_worker(lab, "wa", "error"))
    lab.bind("wb")
    assert not lab.plan("wb").is_error
    ids = []
    for i, u in enumerate(probe_urls(BASE, "id")):
        old = lab.mode
        lab.mode = "validation" if i % 3 == 1 else old
        cid = f"wb-h{i}"
        lab.specs["http_request"].handler(
            {"url": u, "headers": {"X-Tenant": "two"}}, ToolContext("wb", cid)
        )
        lab.mode = old
        ids.append(cid)
    fb = verify_worker(lab, "wb", ids)
    assert fb.verdict == "PASS"
    cand = fb.collection["candidate"]
    assert cand["comparison"] == "differing_results_conditions_not_established_comparable"
    assert cand["prior_plans"][0]["comparable_conditions"] is False


def test_d1_sequence_uses_original_assessment_of_downgraded_plan():
    lab = Lab()
    fa = verify_worker(lab, "wa", make_worker(lab, "wa", "error"))
    fb = verify_worker(lab, "wb", make_worker(lab, "wb", "validation"))
    assert fa.verdict == "FAIL" and fb.reason_code == "CONFLICTING_PRIOR_PLAN"
    fc = verify_worker(lab, "wc", make_worker(lab, "wc", "error"))
    assert (fc.verdict, fc.reason_code) == ("REVIEW", "CONFLICTING_PRIOR_PLAN")
    assert fc.collection["assessment"]["verdict"] == "FAIL"
    cand = fc.collection["candidate"]
    by_worker = {p["plan_ref"]["worker_run_id"]: p for p in cand["prior_plans"]}
    assert set(by_worker) == {"wa", "wb"}
    assert by_worker["wb"]["assessment"]["verdict"] == "PASS"
    assert by_worker["wb"]["published"]["verdict"] == "REVIEW"
    assert by_worker["wb"]["published"]["reason_code"] == "CONFLICTING_PRIOR_PLAN"
    assert by_worker["wa"]["assessment"]["verdict"] == "FAIL"
    assert cand["counts"] == {
        "worker_runs": 3, "plans": 3, "terminal_findings_constructed_in_process": 3,
    }
    assert cand["comparison"] == "disputed"


@pytest.mark.parametrize("iteration", range(5))
def test_d1_simultaneous_verify_downgrades_exactly_one(iteration):
    lab = Lab()
    ids = {
        "wa": make_worker(lab, "wa", "error"),
        "wb": make_worker(lab, "wb", "validation"),
    }
    barrier = threading.Barrier(2)
    results = {}

    def go(worker):
        barrier.wait()
        results[worker] = lab.verify(worker, ids[worker])

    threads = [threading.Thread(target=go, args=(w,)) for w in ids]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    findings = {w: finding(out) for w, out in results.items()}
    assert len(findings) == 2
    down = [w for w, f in findings.items() if f.reason_code == "CONFLICTING_PRIOR_PLAN"]
    assert len(down) == 1
    kept = next(w for w in ids if w not in down)
    assert findings[kept].verdict in ("FAIL", "PASS")
    assert findings[kept].collection["candidate"]["prior_plans"] == []
    other = findings[down[0]].collection["candidate"]["prior_plans"]
    assert [p["plan_ref"]["worker_run_id"] for p in other] == [kept]
    assert findings[down[0]].verdict == "REVIEW"


def test_d7_references_are_worker_scoped():
    lab = Lab()
    lab.bind("wa")
    plan_out = lab.plan("wa")
    plan = json.loads(plan_out.content)
    assert plan["worker_run_id"] == "wa" and plan["plan_id"] == "sqli-plan:plan"
    ids = lab.send_planned("wa")
    f = finding(lab.verify("wa", ids))
    c = f.collection
    assert c["worker_run_id"] == "wa" and c["plan_id"] == plan["plan_id"]
    for key in ("recorded_after_plan", "failed_transactions"):
        assert c["accounting"][key]["worker_run_id"] == "wa"
    assert c["pre_plan_transactions"]["worker_run_id"] == "wa"
    assert c["prior_probe_transactions"]["worker_run_id"] == "wa"
    assert any("wa/" + plan["plan_id"] in text for text in f.limitations)
    assert f.limitations[0] == PROFILE


@pytest.mark.parametrize(
    "scenario", ["fail", "pass", "exceeded", "incomplete", "prior_probe", "mismatch"]
)
def test_limitations_first_entry_is_profile_everywhere(scenario):
    lab = Lab()
    if scenario == "prior_probe":
        lab.send("w", "http://localhost/items?id=beta'")
    if scenario == "mismatch":
        lab.normal = {"items": []}
    assert not lab.plan("w").is_error
    ids = lab.send_planned("w", mode="validation" if scenario == "pass" else None,
                           skip={8} if scenario == "incomplete" else ())
    if scenario == "exceeded":
        ids.append(lab.send("w", "http://localhost/items?id=gamma"))
    f = finding(lab.verify("w", ids))
    assert f.limitations[0] == PROFILE
    assert any("거래 집계" in t for t in f.limitations)
    assert any("w/sqli-plan:plan" in t for t in f.limitations)


def test_evidence_fields_for_completed_responses_unchanged():
    lab = Lab()
    _, planned, _, out = run_flow(lab)
    f = finding(out)
    assert all(e.field == "/response/body/text" for e in f.evidence)
    assert all(e.note.startswith("HTTP status ") for e in f.evidence)
    assert all(e.quote for e in f.evidence)


# Implementation review (Astra) regressions: comparability must be established, not assumed


def test_masked_headers_make_comparability_unknown():
    lab = Lab()
    verify_worker(lab, "wa", make_worker(lab, "wa", "error"))
    ids = make_worker(lab, "wb", "validation")
    for cid in ids:  # same masked header on every sample, so the window stays coherent
        lab.store.get("wb", cid)["request"]["headers"].append(
            {"name": "authorization", "value": MASK}
        )
    fb = verify_worker(lab, "wb", ids)
    assert fb.verdict == "PASS"
    prior = fb.collection["candidate"]["prior_plans"][0]
    assert prior["comparable_conditions"] is None
    assert fb.collection["candidate"]["comparison"] == (
        "differing_results_conditions_not_established_comparable"
    )


def test_unattested_credential_capture_makes_comparability_unknown():
    lab = Lab()
    verify_worker(lab, "wa", make_worker(lab, "wa", "error"))
    ids = make_worker(lab, "wb", "validation")
    lab.store.mark_run_secret_coverage_incomplete("wb")
    fb = verify_worker(lab, "wb", ids)
    assert fb.verdict == "PASS"
    assert fb.collection["candidate"]["prior_plans"][0]["comparable_conditions"] is None


def test_counts_label_constructed_terminal_findings_not_published_records():
    lab = Lab()
    fa = verify_worker(lab, "wa", make_worker(lab, "wa", "error"))
    assert fa.collection["candidate"]["counts"] == {
        "worker_runs": 1, "plans": 1, "terminal_findings_constructed_in_process": 1,
    }
