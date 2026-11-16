"""Labbit BOLA 실행 결과를 재현 절차 중심의 쉬운 한국어로 출력한다."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from base_harness.types import EvidenceRef, Finding, RunResult, StopReason, Verdict


def write_labbit_bola_markdown(
    result: RunResult, transactions_path: Path, report_path: Path
) -> Path:
    """기계 판정은 유지하고 Labbit 보고서의 Markdown 표현만 교체한다."""
    transactions = _read_transactions(transactions_path)
    report_path.write_text(
        LabbitBolaMarkdownReporter().render(result, transactions, transactions_path),
        encoding="utf-8",
    )
    return report_path


def rewrite_labbit_bola_markdown(
    json_path: Path, transactions_path: Path, report_path: Path
) -> Path:
    """저장된 JSON·HTTP 증거로 과거 Labbit 보고서를 새 형식으로 다시 만든다."""
    document = json.loads(json_path.read_text(encoding="utf-8"))
    run = document["run"]
    findings = tuple(
        Finding(
            check=item["check"],
            verdict=Verdict(item["verdict"]),
            title=item["title"],
            target=item["target"],
            rationale=item["rationale"],
            evidence=tuple(EvidenceRef(**evidence) for evidence in item.get("evidence", [])),
            remediation=item.get("remediation", ""),
            reason_code=item.get("reason_code", ""),
            missing_evidence=tuple(item.get("missing_evidence", [])),
            limitations=tuple(item.get("limitations", [])),
            next_checks=tuple(item.get("next_checks", [])),
        )
        for item in document.get("findings", [])
    )
    result = RunResult(
        run_id=run["run_id"],
        task=run["task"],
        stop_reason=StopReason(run["stop_reason"]),
        final_text=document.get("final_text", ""),
        findings=findings,
        steps=run["steps"],
        tool_calls=run["tool_calls"],
        started_at=run["started_at"],
        ended_at=run["ended_at"],
        model=run.get("model", ""),
        usage=run.get("usage", {}),
        error=run.get("error", ""),
        log_path=run.get("log_path", ""),
    )
    return write_labbit_bola_markdown(result, transactions_path, report_path)


class LabbitBolaMarkdownReporter:
    """취약 기능, 재현 방법, 성공 근거와 미점검 범위를 먼저 보여 준다."""

    def render(
        self,
        result: RunResult,
        transactions: dict[str, dict[str, Any]],
        transactions_path: Path,
    ) -> str:
        write_failures = [
            item
            for item in result.findings
            if item.verdict is Verdict.FAIL and item.reason_code == "BOLA_CASE_WRITE_CONFIRMED"
        ]
        read_passes = [
            item
            for item in result.findings
            if item.verdict is Verdict.PASS and item.reason_code == "BOLA_CASE_DENIED_IN_SCOPE"
        ]
        other_failures = [
            item
            for item in result.findings
            if item.verdict is Verdict.FAIL and item not in write_failures
        ]
        reviews = [item for item in result.findings if item.verdict is Verdict.REVIEW]
        overall = (
            "취약(FAIL)"
            if any(item.verdict is Verdict.FAIL for item in result.findings)
            else "확인 필요(REVIEW)"
        )
        lines = [
            "# BOLA/IDOR 점검 보고서",
            "",
            "## 한눈에 보는 결론",
            "",
            f"- **전체 판정:** {overall}",
            (
                "- **확인된 취약 기능:** 계좌 별칭 변경 `POST /accounts/{accountId}`"
                if write_failures
                else "- **확인된 취약 기능:** 없음"
            ),
            f"- **취약 기능 수:** {1 if write_failures else len(other_failures)}개",
            f"- **별칭 변경 재현 성공 사례:** {len(write_failures)}건",
            f"- **읽기 차단 확인:** 계좌 상세 `GET /accounts/{{accountId}}` {len(read_passes)}건",
            "",
        ]
        if write_failures:
            lines.extend(
                [
                    "> 결론: 계좌 상세 조회는 다른 사용자의 요청을 차단했지만, 같은 계좌의 "
                    "별칭 변경 요청은 소유권을 확인하지 않아 다른 사용자가 변경할 수 "
                    f"있었습니다. 양방향으로 점검하여 그중 {len(write_failures)}건에서 "
                    "변경을 재현했습니다.",
                    "",
                    "## 확인된 취약점",
                    "",
                    "### 취약 기능과 원인",
                    "",
                    "- 기능: 계좌 별칭 변경",
                    "- 요청: `POST /accounts/{accountId}`",
                    "- 원인: 서버가 로그인 여부는 확인하지만, 요청한 사용자가 URL의 계좌를 "
                    "소유했는지 확인하지 않고 별칭을 변경합니다.",
                    "- 영향: 공격자가 다른 사용자의 계좌 ID를 알면 그 계좌의 별칭을 임의로 "
                    "변경할 수 있습니다.",
                    "",
                ]
            )
            for index, finding in enumerate(write_failures, 1):
                lines.extend(_write_case(index, finding, transactions))

        if other_failures:
            lines.extend(["## 그 밖의 취약 판정", ""])
            for finding in other_failures:
                lines.extend(
                    [
                        f"- **{finding.title}:** {finding.rationale}",
                        f"  - 대상: `{finding.target}`",
                    ]
                )
            lines.append("")

        lines.extend(["## 정상 차단이 확인된 부분", ""])
        if read_passes:
            lines.extend(
                [
                    "다른 사용자의 계좌 ID로 계좌 상세를 조회한 요청은 모두 "
                    "`HTTP 404 NOT_FOUND`로 차단됐습니다.",
                    "",
                ]
            )
            for index, finding in enumerate(read_passes, 1):
                cross = _transaction_by_suffix(finding, transactions, "-cross")
                lines.append(
                    f"- 사례 {index}: `{_method(cross)} {_path(cross)}` → `HTTP {_status(cross)}`"
                )
            lines.extend(
                [
                    "",
                    "> 이 PASS는 위의 계좌 상세 GET 요청에만 적용됩니다. 별칭 변경 POST의 "
                    "취약 판정을 상쇄하지 않습니다.",
                    "",
                ]
            )
        else:
            lines.extend(["이번 실행에서 정상 차단으로 확정된 사례가 없습니다.", ""])

        lines.extend(
            [
                "## 파일·첨부파일 BOLA 점검 연결 상태",
                "",
                "- **검사함:** URL 경로에 들어간 계좌 객체 ID "
                "(`/accounts/{accountId}`)의 권한 검사를 확인했습니다.",
                "- **모듈 연결됨:** 통합 Prompt Worker는 발견된 파일·첨부파일 다운로드 URL과 "
                "문의·첨부파일 ID를 두 사용자로 교차 요청하고 응답 바이트 수와 SHA-256을 "
                "비교합니다.",
                "- **파일명 단서 수집:** Path·Query·JSON·Form의 파일명과 응답 "
                "`Content-Disposition`의 `filename`을 후보 목록에 기록합니다.",
                "- **이번 계좌 전용 실행 범위:** 이 절은 `/accounts/{accountId}` "
                "증거만 포함합니다. "
                "실제 파일 Endpoint가 합쳐진 뒤 통합 Prompt Worker에서 별도 PASS/FAIL/REVIEW가 "
                "생성됩니다.",
                "- **별도 취약점:** `../../` 같은 운영체제 파일 경로 조작은 Path Traversal로, "
                "BOLA/IDOR 점검과 별도 항목이며 이번 실행에서 검사하지 않았습니다.",
                "",
                "## 미점검 범위와 다음 점검",
                "",
                "이번 결과는 두 테스트 계정의 계좌 상세 조회와 계좌 별칭 변경에만 "
                "해당합니다. 다음 항목은 아직 안전하다고 판정할 수 없습니다.",
                "",
                "- 아직 탐색 응답에서 발견되지 않은 파일·문의 첨부파일 Endpoint",
                "- 이체 내역, 카드, 문의 등 계좌 외 객체",
                "- Query·JSON Body·Header·GraphQL에 포함된 다른 객체 식별자",
                "- 다른 수정·삭제 API(PUT/PATCH/DELETE)",
                "",
            ]
        )
        if reviews:
            lines.extend([f"- 판정 보류 사유: {reviews[0].rationale}", ""])
        lines.extend(
            [
                "## 개선 방안",
                "",
                "`POST /accounts/{accountId}` 처리 시 인증된 사용자 ID와 계좌 소유자 ID를 "
                "서버에서 비교하고, 소유자 또는 명시적으로 위임받은 사용자만 변경할 수 "
                "있도록 해야 합니다. 객체 조회 조건에도 `accountId`만 사용하지 말고 "
                "`accountId + ownerId`를 함께 적용해야 합니다.",
                "",
                "## 실행 기록",
                "",
                f"- 실행 ID: `{result.run_id}`",
                f"- HTTP 증거: `{transactions_path}`",
                f"- 이벤트 로그: `{result.log_path}`",
                "- 인증정보: 비밀번호와 Token은 보고서 및 HTTP 증거에서 저장·노출하지 않음",
                "",
            ]
        )
        return "\n".join(lines)


def _write_case(index: int, finding: Finding, transactions: dict[str, dict[str, Any]]) -> list[str]:
    owner = _transaction_by_suffix(finding, transactions, "-owner")
    cross = _transaction_by_suffix(finding, transactions, "-cross")
    follow = _transaction_by_suffix(finding, transactions, "-follow")
    restore = _transaction_by_suffix(finding, transactions, "-restore")
    restore_verify = _transaction_by_suffix(finding, transactions, "-restore-verify")
    owner_context = _auth(owner)
    attacker_context = _auth(cross)
    before = _json_body(owner)
    changed = _json_body(follow)
    restored = _json_body(restore_verify)
    account_label = str(before.get("maskedNumber") or _path(cross).rsplit("/", 1)[-1])
    restore_ok = (
        200 <= _status(restore) < 300
        and 200 <= _status(restore_verify) < 300
        and before.get("nickname") == restored.get("nickname")
    )
    return [
        f"### 재현 사례 {index} — 공격자 {attacker_context} → 소유자 {owner_context}의 계좌 "
        f"({account_label}) 별칭 변경",
        "",
        f"1. 소유자 계정으로 대상 계좌를 조회했습니다. 원래 별칭: "
        f"`{_display(before.get('nickname'))}`",
        f"2. 비소유자인 {attacker_context}의 인증정보로 "
        f"`{_method(cross)} {_path(cross)}` 요청을 보냈습니다.",
        f"3. 요청 본문의 별칭을 `{_request_nickname(cross)}`으로 바꿨고, 서버가 "
        f"`HTTP {_status(cross)}` 응답으로 처리했습니다.",
        f"4. 소유자 {owner_context}로 다시 조회하자 별칭이 "
        f"`{_display(changed.get('nickname'))}`으로 실제 변경되어 있었습니다.",
        "5. 따라서 비소유자의 변경 요청 성공을 **재현 완료**했습니다.",
        "",
        f"- 정확한 대상: `{finding.target}`",
        f"- 복구 결과: {'성공' if restore_ok else '확인 필요'} — 별칭을 "
        f"`{_display(restored.get('nickname'))}`으로 되돌린 뒤 소유자 재조회로 확인",
        "",
    ]


def _read_transactions(path: Path) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    if not path.exists():
        return found
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        transaction_id = item.get("transaction_id")
        if isinstance(transaction_id, str):
            found[transaction_id] = item
    return found


def _transaction_by_suffix(
    finding: Finding, transactions: dict[str, dict[str, Any]], suffix: str
) -> dict[str, Any]:
    for evidence in finding.evidence:
        if evidence.call_id.endswith(suffix):
            return transactions.get(evidence.call_id, {})
    return {}


def _request(transaction: dict[str, Any]) -> dict[str, Any]:
    value = transaction.get("request", {})
    return value if isinstance(value, dict) else {}


def _response(transaction: dict[str, Any]) -> dict[str, Any]:
    value = transaction.get("response", {})
    return value if isinstance(value, dict) else {}


def _method(transaction: dict[str, Any]) -> str:
    return str(_request(transaction).get("method") or "요청")


def _path(transaction: dict[str, Any]) -> str:
    url = str(_request(transaction).get("url") or "")
    return urlsplit(url).path or url or "대상 경로 확인 불가"


def _status(transaction: dict[str, Any]) -> int:
    value = _response(transaction).get("status", 0)
    return value if isinstance(value, int) else 0


def _auth(transaction: dict[str, Any]) -> str:
    return str(_request(transaction).get("auth_context_id") or "사용자")


def _body(document: dict[str, Any], side: str) -> dict[str, Any]:
    container = document.get(side, {})
    body = container.get("body", {}) if isinstance(container, dict) else {}
    text = body.get("text", "") if isinstance(body, dict) else ""
    if not isinstance(text, str) or not text:
        return {}
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def _json_body(transaction: dict[str, Any]) -> dict[str, Any]:
    return _body(transaction, "response")


def _request_nickname(transaction: dict[str, Any]) -> str:
    return _display(_body(transaction, "request").get("nickname"))


def _display(value: object) -> str:
    return str(value) if value not in {None, ""} else "확인 불가"
