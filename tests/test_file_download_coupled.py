"""Selector feedback, coupled directory+filename plans, and plan size disclosure.

Contracts (docs/engineering/test-strategy.md): file_download_plan owns which selectors a
baseline accepts, the bounded probe values it plans and the request count it discloses;
evaluate_observed owns which input a finding says was tested. A wrong selector must not
silently steer a worker to another input, and a directory-only plan must never be the only
plan offered when the observed URL splits the path into directory and filename inputs.
"""

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from base_harness.config import ToolLimits
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.file_download.observed import (
    ObservedDownloadCase,
    TraversalProfile,
    evaluate_observed,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

SPLIT_URL = (
    "https://example.test/forms/download?file_path=/data/public/forms/"
    "&file_name=account-opening.pdf"
)
PROFILE = TraversalProfile(
    "/etc/passwd", max_depth=4, expected_markers=("root:x:0:0:", "daemon:x:")
)


def _record(cid: str, url: str, *, run_id: str = "worker-1", text: str = "\ufffdPDF"):
    return {
        "run_id": run_id,
        "transaction_id": cid,
        "request": {
            "method": "GET",
            "url": url,
            "headers": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
            "auth_context_id": "auth-1",
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "application/pdf"}],
            "body": {"state": "captured", "text": text, "bytes": len(text), "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


def _specs(store, profile=PROFILE):
    return {
        tool.name: tool
        for tool in default_tools(store, ToolLimits(), file_download_profile=profile)
    }


def _query(url: str) -> dict[str, str]:
    return {key: values[0] for key, values in parse_qs(urlsplit(url).query).items()}


# --- P1: selector rejection names the valid selectors -------------------------------------


def test_quoted_selector_error_lists_observed_selectors_and_corrected_selector_plans():
    store = TransactionStore()
    specs = _specs(store)
    store.add("worker-1", _record("seed", SPLIT_URL))
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    args = {"baseline_transaction_id": "seed", "mutation_location": "query"}

    rejected = specs["file_download_plan"].handler({**args, "parameter": '"file_name"'}, context)
    assert rejected.is_error
    assert rejected.content.startswith(
        "Invalid observed download evidence or selector: "
        "Select a file input from the observed download URL. Valid selectors for this baseline: "
    )
    listed = json.loads(
        rejected.content.split("Valid selectors for this baseline: ", 1)[1].split("]", 1)[0] + "]"
    )
    # Filename-shaped first, as file_download_find_candidates orders them.
    assert listed == [
        {"mutation_location": "query", "parameter": "file_name"},
        {"mutation_location": "query", "parameter": "file_path"},
    ]
    assert rejected.content.endswith("Pass the parameter name without quotes or spaces.")
    # No plan was registered by the rejected call, so the corrected selector still plans
    # (the run allows one plan) and it plans the input the model asked for.
    accepted = specs["file_download_plan"].handler({**args, "parameter": "file_name"}, context)
    assert not accepted.is_error
    assert json.loads(accepted.content)["selector"] == {
        "mutation_location": "query", "parameter": "file_name",
    }


def test_unknown_selector_lists_selectors_without_a_quote_hint():
    store = TransactionStore()
    specs = _specs(store)
    store.add("worker-1", _record("seed", SPLIT_URL))
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    rejected = specs["file_download_plan"].handler(
        {"baseline_transaction_id": "seed", "mutation_location": "query", "parameter": "doc"},
        context,
    )
    assert rejected.is_error
    assert '"parameter": "file_name"' in rejected.content
    assert '"parameter": "file_path"' in rejected.content
    assert "without quotes" not in rejected.content


# --- P1: coupled directory+filename plan --------------------------------------------------


def test_directory_selector_with_filename_sibling_plans_coupled_probes_of_same_size():
    store = TransactionStore()
    specs = _specs(store)
    store.add("worker-1", _record("seed", SPLIT_URL))
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    planned = specs["file_download_plan"].handler(
        {"baseline_transaction_id": "seed", "mutation_location": "query", "parameter": "file_path"},
        context,
    )
    assert not planned.is_error
    data = json.loads(planned.content)
    assert data["selector"] == {
        "mutation_location": "query", "parameter": "file_path", "coupled_parameter": "file_name",
    }
    requests = data["requests"]
    assert [item["role"] for item in requests] == ["baseline", *["probe"] * 6, "restoration"]
    assert requests[0]["url"] == requests[-1]["url"] == SPLIT_URL
    probes = [_query(item["url"]) for item in requests[1:-1]]
    assert [probe["file_path"] for probe in probes] == [
        "/etc/",
        "../etc/",
        "../../etc/",
        "../../../etc/",
        "../../../../etc/",
        "....////....////....////....////etc/",
    ]
    # Every probe joins to the configured target; the directory-only form that produced
    # /etc/passwd/account-opening.pdf in the diagnosed run is never planned.
    assert all(probe["file_name"] == "passwd" for probe in probes)
    assert all(probe["file_path"] != "/etc/passwd" for probe in probes)
    size = PROFILE.plan_size()
    assert data["planned_probe_count"] == size["probe_count"] == 6
    assert data["planned_send_count"] == size["planned_send_count"] == len(requests) == 8
    assert data["required_http_evidence_count"] == size["required_http_evidence_count"] == 9


def test_coupled_plan_reaches_fail_and_finding_names_both_inputs():
    store = TransactionStore()
    specs = _specs(store)
    store.add("worker-1", _record("seed", SPLIT_URL))
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    planned = specs["file_download_plan"].handler(
        {"baseline_transaction_id": "seed", "mutation_location": "query", "parameter": "file_path"},
        context,
    )
    requests = json.loads(planned.content)["requests"]
    ids = ["seed"]
    for index, request in enumerate(requests, 1):
        query = _query(request["url"])
        text = (
            "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1::/:/sbin/nologin"
            if query["file_path"] == "../../../../etc/" and query["file_name"] == "passwd"
            else "\ufffdPDF"
        )
        store.add("worker-1", _record(f"http-{index}", request["url"], text=text))
        ids.append(f"http-{index}")
    verified = specs["file_download_verify"].handler(
        {"transaction_ids": ids}, ToolContext("worker-1", "verify", frozenset(ids))
    )
    assert not verified.is_error
    finding = verified.findings[0]
    assert finding.verdict is Verdict.FAIL
    assert "query 매개변수 'file_path'" in finding.rationale
    assert "'file_name'" in finding.rationale
    assert any("file_path" in item for item in finding.limitations)


def test_directory_without_trailing_separator_keeps_observed_join_shape():
    profile = TraversalProfile("/etc/passwd", max_depth=2, expected_markers=("root:", ":0:0:"))
    seed = _record("seed", "https://example.test/dl?dir=/srv/files&name=a.pdf")
    case = ObservedDownloadCase.from_record(
        seed, location="query", parameter="dir", probe_values=None, profile=profile
    )
    assert case.companion_parameter == "name" and case.companion_value == "passwd"
    assert case.probe_values == ("/etc", "../etc", "../../etc", "....////....////etc")


def test_root_level_target_couples_with_root_directory_values():
    profile = TraversalProfile("/flag.txt", max_depth=1, expected_markers=("flag-one", "flag-two"))
    seed = _record("seed", "https://example.test/dl?dir=/srv/files/&name=a.pdf")
    case = ObservedDownloadCase.from_record(
        seed, location="query", parameter="dir", probe_values=None, profile=profile
    )
    assert case.probe_values == ("/", "../", "....////")
    assert _query(case.probe_url("../")) == {"dir": "../", "name": "flag.txt"}


@pytest.mark.parametrize(
    ("url", "parameter"),
    [
        # Filename selector: the observed directory already prefixes the traversal value.
        (SPLIT_URL, "file_name"),
        # Two filename-shaped siblings: the companion is ambiguous, so nothing is coupled.
        ("https://example.test/dl?dir=/srv/files/&name=a.pdf&thumb=a.png", "dir"),
        # No filename-shaped sibling at all.
        ("https://example.test/dl?dir=/srv/files/&mode=inline", "dir"),
    ],
)
def test_coupling_applies_only_to_one_unambiguous_directory_and_filename_pair(url, parameter):
    seed = _record("seed", url)
    case = ObservedDownloadCase.from_record(
        seed, location="query", parameter=parameter, probe_values=None, profile=PROFILE
    )
    assert case.companion_parameter is None
    assert case.probe_values == PROFILE.probes()
    baseline = _query(url)
    for value in case.probe_values:
        changed = {k for k, v in _query(case.probe_url(value)).items() if v != baseline[k]}
        assert changed == {parameter}


def test_coupled_case_refuses_single_input_probe_values():
    """A directory-only value list for a split URL is the diagnosed dead plan; it is refused."""
    seed = _record("seed", SPLIT_URL)
    with pytest.raises(ValueError, match="bounded variations"):
        ObservedDownloadCase.from_record(
            seed, location="query", parameter="file_path",
            probe_values=list(PROFILE.probes()), profile=PROFILE,
        )


@pytest.mark.parametrize("depth", range(1, 7))
def test_plan_size_matches_every_generated_plan_and_stays_within_eight_probes(depth):
    profile = TraversalProfile("/etc/passwd", max_depth=depth, expected_markers=("root:", "x:0:"))
    size = profile.plan_size()
    assert size["probe_count"] <= 8
    for url, parameter in ((SPLIT_URL, "file_path"), (SPLIT_URL, "file_name")):
        case = ObservedDownloadCase.from_record(
            _record("seed", url), location="query", parameter=parameter,
            probe_values=None, profile=profile,
        )
        assert len(case.probe_values) == size["probe_count"]
        assert len(case.plan()) == size["planned_send_count"]
    description = _specs(TransactionStore(), profile)["file_download_plan"].description
    assert f"Each plan has {size['probe_count']} probes" in description
    assert f"needs {size['required_http_evidence_count']} GET transactions" in description


# --- P2: the finding names the mutated input and untested siblings ------------------------


def test_review_finding_names_tested_selector_and_untested_sibling():
    seed = _record("seed", SPLIT_URL)
    case = ObservedDownloadCase.from_record(
        seed, location="query", parameter="file_name", probe_values=None, profile=PROFILE
    )
    records = [seed] + [
        _record(f"http-{index}", request["url"]) for index, request in enumerate(case.plan(), 1)
    ]
    finding = evaluate_observed(case, records, 0)
    assert finding.verdict is Verdict.REVIEW
    assert finding.rationale.startswith("시험한 입력: query 매개변수 'file_name'.")
    assert "시험한 입력은 query 매개변수 'file_name'에 한정한다." in finding.limitations
    assert any("file_path" in item for item in finding.next_checks)
    assert not any("file_name" in item for item in finding.next_checks)


def test_coupled_finding_keeps_companion_untested_for_its_own_traversal_values():
    """The filename sibling was only set to the target name, never traversal-probed itself."""
    seed = _record("seed", SPLIT_URL)
    case = ObservedDownloadCase.from_record(
        seed, location="query", parameter="file_path", probe_values=None, profile=PROFILE
    )
    records = [seed] + [
        _record(f"http-{index}", request["url"]) for index, request in enumerate(case.plan(), 1)
    ]
    finding = evaluate_observed(case, records, 0)
    assert finding.verdict is Verdict.REVIEW
    assert finding.next_checks == (
        "응답 본문과 서버의 파일 선택·경로 검사를 수동 확인",
        "같은 다운로드의 미시험 입력 query 매개변수 'file_name'"
        "(설정 대상 파일명으로만 함께 바꿨고 자체 경로 변형 값은 보내지 않음)은 "
        "별도 계획으로 확인",
    )
    # The probes really never sent a traversal value in file_name.
    assert {_query(case.probe_url(value))["file_name"] for value in case.probe_values} == {
        "passwd"
    }


def test_path_segment_finding_names_index_not_the_file_value():
    seed = _record("seed", "https://example.test/attachments/private-name.pdf")
    case = ObservedDownloadCase.from_record(
        seed, location="path_segment", parameter="private-name.pdf",
        probe_values=["../private-name.pdf"],
    )
    records = [seed] + [
        _record(f"http-{index}", request["url"]) for index, request in enumerate(case.plan(), 1)
    ]
    finding = evaluate_observed(case, records, 0)
    assert "경로 세그먼트 #2" in finding.rationale
    assert case.selector == {"mutation_location": "path_segment", "path_segment_index": 2}


# --- P1: a budget-truncated sequence reports what is missing ------------------------------


def test_truncated_sequence_reports_missing_count_without_finding():
    store = TransactionStore()
    specs = _specs(store)
    store.add("worker-1", _record("seed", SPLIT_URL))
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    planned = specs["file_download_plan"].handler(
        {"baseline_transaction_id": "seed", "mutation_location": "query", "parameter": "file_name"},
        context,
    )
    data = json.loads(planned.content)
    assert "covers planned_send_count more GET calls" in data["instructions"]
    ids = ["seed"]
    for index, request in enumerate(data["requests"][:2], 1):
        store.add("worker-1", _record(f"http-{index}", request["url"]))
        ids.append(f"http-{index}")
    result = specs["file_download_verify"].handler(
        {"transaction_ids": ids}, ToolContext("worker-1", "verify", frozenset(ids))
    )
    assert result.is_error and result.findings == ()
    error = json.loads(result.content)
    assert error["error"] == "incomplete_download_plan"
    assert error["required_http_evidence_count"] == 9
    assert error["missing_http_evidence_count"] == 6
    assert error["next_action"].startswith("The sequence stopped before the planned end.")


# --- Track 2 review follow-ups ------------------------------------------------------------


@pytest.mark.parametrize("target", ["/etc/p%zz", "/etc/p%2525"])
def test_coupled_filename_value_gets_the_same_decoded_checks_as_probe_values(target):
    """Both mutated inputs of a coupled probe pass the raw and decoded-value checks."""
    profile = TraversalProfile(target, max_depth=1, expected_markers=("root:", "x:0:"))
    seed = _record("seed", SPLIT_URL)
    with pytest.raises(ValueError, match="bounded variations"):
        ObservedDownloadCase.from_record(
            seed, location="query", parameter="file_path", probe_values=None, profile=profile
        )
    # The same values are refused as directory/probe values by the shared check.
    from base_harness.tools.builtin.file_download.observed import bounded_input_value

    assert not bounded_input_value(profile.target_name)
    # Paired allow: a plain target name couples.
    plain = TraversalProfile("/etc/passwd", max_depth=1, expected_markers=("root:", "x:0:"))
    case = ObservedDownloadCase.from_record(
        seed, location="query", parameter="file_path", probe_values=None, profile=plain
    )
    assert case.companion_value == "passwd"


def test_probe_urls_keep_unrelated_blank_query_fields():
    url = SPLIT_URL + "&lang=&mode=inline"
    for parameter in ("file_path", "file_name"):
        case = ObservedDownloadCase.from_record(
            _record("seed", url), location="query", parameter=parameter,
            probe_values=None, profile=PROFILE,
        )
        for request in case.plan()[1:-1]:
            query = urlsplit(request["url"]).query
            assert "lang=" in query.split("&")
            assert "mode=inline" in query.split("&")


def test_path_index_hint_is_not_listed_for_an_ineligible_record():
    store = TransactionStore()
    specs = _specs(store, profile=None)
    page = _record("page", "https://example.test/view/a.pdf?file_name=b.pdf")
    page["response"]["headers"] = [{"name": "Content-Type", "value": "text/html"}]
    store.add("worker-1", page)
    store.add("worker-1", _record("seed", "https://example.test/view/a.pdf?file_name=b.pdf"))
    context = ToolContext("worker-1", "plan", frozenset({"page", "seed"}))
    args = {
        "mutation_location": "path_segment", "path_segment_index": 9,
        "probe_values": ["../a.pdf"],
    }
    rejected = specs["file_download_plan"].handler(
        {**args, "baseline_transaction_id": "page"}, context
    )
    assert rejected.content == (
        "Invalid observed download evidence or selector: "
        "A successful observed GET download is required"
    )
    assert "file_name" not in rejected.content
    # Paired allow: an eligible download lists its selectors for the same bad index.
    listed = specs["file_download_plan"].handler(
        {**args, "baseline_transaction_id": "seed"}, context
    )
    assert '"parameter": "file_name"' in listed.content
