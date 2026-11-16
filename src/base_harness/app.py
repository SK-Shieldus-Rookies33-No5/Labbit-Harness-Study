"""조립 루트: 설정으로 각 모듈의 구현을 묶는 유일한 곳.

구현을 바꾸거나 도구를 추가할 때 고치는 파일은 여기 하나다. 다른 모듈은 서로를
import하지 않는다(README "의존 규칙").
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from uuid import uuid4

from base_harness.audit import JsonlEventLog
from base_harness.config import HarnessConfig
from base_harness.loop import DEFAULT_SYSTEM_PROMPT, AgentLoop
from base_harness.model import OpenAICompatClient
from base_harness.policy import DefaultPolicyGuard
from base_harness.protocols import ModelClient
from base_harness.report import write_reports
from base_harness.report.scan import write_scan_report
from base_harness.safety import PatternOutputGuard
from base_harness.tools import AuthContextStore, DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import RunResult, ScanRequest, ToolSpec


@dataclass(frozen=True, slots=True)
class RunOutput:
    """실행 결과와 산출물 경로."""

    result: RunResult
    log_path: Path
    transactions_path: Path  # HTTP 요청·응답 원본(JSONL, 자격 증명 마스킹)
    reports: dict[str, Path]  # {"json": ..., "markdown": ...}


class Harness:
    """설정 하나로 조립된 하네스. `run`을 여러 번 불러도 실행끼리 상태를 공유하지 않는다."""

    def __init__(
        self,
        config: HarnessConfig,
        *,
        model: ModelClient | None = None,
        tools: Sequence[ToolSpec] | None = None,
        store: TransactionStore | None = None,
        auth_store: AuthContextStore | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
    ) -> None:
        """`model`과 `tools`를 주면 기본 구현 대신 쓴다(테스트, 점검 항목별 도구 구성).

        직접 만든 도구가 HTTP 원본을 남기려면 같은 `store`를 도구와 여기에 함께 넘긴다.
        `system_prompt`는 점검 항목별 판정 기준을 담은 프롬프트로 바꿀 때 쓴다.
        """
        self._config = config
        self._model = model if model is not None else OpenAICompatClient(config.model)
        self._store = store if store is not None else TransactionStore()
        self._auth_store = auth_store if auth_store is not None else AuthContextStore()
        self._registry = ToolRegistry()
        self._registry.register_all(
            tools
            if tools is not None
            else default_tools(self._store, config.tools, auth_store=self._auth_store)
        )
        self._executor = DefaultToolExecutor(
            self._registry, DefaultPolicyGuard(config.policy), config.tools
        )
        self._output_guard = PatternOutputGuard()
        self._system_prompt = system_prompt

    def register_auth_context(
        self,
        context_id: str,
        *,
        origin: str,
        headers: dict[str, str],
        principal_id: str = "",
        owned_object_ids: frozenset[str] | None = None,
        delegated_object_ids: frozenset[str] | None = None,
    ) -> None:
        """Token·Cookie를 로그나 모델 문맥에 넣지 않고 메모리에 등록한다."""
        self._auth_store.register(
            context_id,
            origin=origin,
            headers=headers,
            principal_id=principal_id,
            owned_object_ids=owned_object_ids,
            delegated_object_ids=delegated_object_ids,
        )

    def clear_auth_contexts(self) -> None:
        """등록된 실행용 인증정보를 즉시 폐기한다."""
        self._auth_store.clear()

    def run(
        self,
        task: str,
        *,
        out_dir: Path | None = None,
        include_json_report: bool = True,
    ) -> RunOutput:
        """점검 1회를 실행하고 이벤트 로그, HTTP 원본, 보고서를 `out_dir`에 쓴다."""
        out_dir = out_dir if out_dir is not None else self._config.log_dir
        run_id = uuid4().hex
        log_path = out_dir / f"{run_id}.events.jsonl"
        transactions_path = out_dir / f"{run_id}.transactions.jsonl"
        try:
            with JsonlEventLog(log_path, run_id) as sink:
                loop = AgentLoop(
                    self._model,
                    self._registry,
                    self._executor,
                    sink,
                    self._config.loop,
                    system_prompt=self._system_prompt,
                    output_guard=self._output_guard,
                )
                result = loop.run(task, run_id=run_id)
            self._store.export(run_id, transactions_path)
        finally:
            self._store.discard(run_id)
        result = replace(result, log_path=str(log_path))
        return RunOutput(
            result=result,
            log_path=log_path,
            transactions_path=transactions_path,
            reports=write_reports(result, out_dir, include_json=include_json_report),
        )

    def run_scan(
        self, requests: Sequence[ScanRequest], *, out_dir: Path | None = None
    ) -> tuple[dict[str, Path], dict]:
        """계획 항목별 격리된 실행 후 통합 보고서를 만든다. 모델 오류도 결과로 남는다."""
        if not requests or len({r.id for r in requests}) != len(requests):
            raise ValueError("scan needs nonempty requests with unique ids")
        if any(
            not all((r.id.strip(), r.check.strip(), r.target.strip(), r.task.strip()))
            for r in requests
        ):
            raise ValueError("id/check/target/task must not be blank")
        scan_id = uuid4().hex
        directory = (out_dir if out_dir is not None else self._config.log_dir) / scan_id
        entries = []
        for request in requests:
            task = (
                f"{request.task}\nRequired finding check: {request.check}\n"
                f"Required finding target: {request.target}\n"
                "Record a finding for this check and target; unverified results need REVIEW. "
                "If sqli_verify already recorded a finding, do not call report_finding to "
                "cross-reference, summarize, or duplicate it. "
                "Cite original http_request/http_send call IDs for HTTP evidence. "
                "For an absent header, put the observation in evidence.note and omit quote/field; "
                "absence is not a literal quote in the response. "
                "After recording the finding, finish with plain text and no further tool call."
            )
            output = self.run(task, out_dir=directory)
            entries.append((request, output.result, output.transactions_path))
        return write_scan_report(scan_id, entries, directory)
