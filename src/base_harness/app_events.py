"""Worker event recording and redaction."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from base_harness.audit import JsonlEventLog
from base_harness.discovery_release import display_discovery_arguments, display_discovery_result
from base_harness.redaction import mask_known_secrets
from base_harness.report.xss_document_link_leads import project_document_link_input_leads
from base_harness.run_notes import NOTE_TOPICS, RECORD_RUN_NOTE_TOOL
from base_harness.types import (
    E2EObservation,
    EventType,
    LoginResult,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolStatus,
    XssDocumentLinkLead,
    redact_event_data,
    to_jsonable,
)


def _note_arguments(arguments: Any) -> dict[str, str]:
    topic = arguments.get("topic") if isinstance(arguments, dict) else None
    return {"topic": topic} if topic in NOTE_TOPICS else {}


class _ForwardingEventSink:
    _MAX_API_INVENTORIES = 10
    _MAX_API_INVENTORY_CHARS = 2_000_000
    _MAX_RUN_API_INVENTORY_PAGES = 20

    def __init__(
        self,
        jsonl_sink: JsonlEventLog,
        worker_run_id: str,
        callback: Callable[[dict[str, Any]], None] | None,
        known_secrets: Callable[[], Sequence[str]] | None = None,
        public_task: str | None = None,
        login_account_ref: Callable[[Mapping[str, Any]], str | None] | None = None,
        *,
        run_notes: bool = False,
    ) -> None:
        self._run_notes = run_notes
        self._login_account_ref = login_account_ref
        self.login_results: list[LoginResult] = []
        self._jsonl = jsonl_sink
        self._worker_run_id = worker_run_id
        self._callback = callback
        self._known_secrets = known_secrets
        self._public_task = public_task
        self.records: list[dict[str, Any]] = []
        # The audit preview is intentionally short. Keep only successful, bounded
        # surface-map documents in memory until this worker is summarized.
        self.xss_surface_maps: list[tuple[str, dict[str, Any]]] = []
        self.document_link_input_leads: list[XssDocumentLinkLead] = []
        self.api_inventories: list[tuple[str, dict[str, Any]]] = []
        self.api_inventory_failures: list[tuple[str, frozenset[str]]] = []
        self.api_inventory_attempts: list[tuple[str, int]] = []
        self.api_inventory_omitted_count = 0
        self._api_inventory_chars = 0
        # Iter64b: public run_api_inventory pages (masked and shape-checked by the executor).
        self.run_api_inventory_pages: list[tuple[str, dict[str, Any]]] = []
        self.e2e_observations: list[E2EObservation] = []

    def capture_tool_result(
        self, result: ToolResult, context: ToolContext, call: ToolCall
    ) -> None:
        """Retain bounded trusted inventory and E2E verdict data before display truncation."""
        if result.name == "xss_spa_inspect" and len(self.document_link_input_leads) < 50:
            self.document_link_input_leads.extend(
                project_document_link_input_leads(result)[
                    :50 - len(self.document_link_input_leads)
                ]
            )
        if not result.synthetic and result.name in {
            "prepare_e2e_body", "e2e_crypto_field_probe", "browser_login"
        }:
            from base_harness.tools.builtin.common.e2e_verdict import (
                extract_e2e_observation_from_tool_output,
            )

            obs = extract_e2e_observation_from_tool_output(
                result.name, result.ok, result.content
            )
            if obs is not None and len(self.e2e_observations) < 50:
                self.e2e_observations.append(obs)
        if (
            result.name == "browser_login"
            and self._login_account_ref is not None
            and isinstance(call.arguments, dict)
            and len(self.login_results) < 50
        ):
            # The event record keeps a 240-character preview only; a successful login result
            # also carries its transport observation and does not fit. Read the full content.
            account_ref = self._login_account_ref(call.arguments)
            if account_ref:
                authenticated = False
                if result.ok and not result.synthetic:
                    try:
                        document = json.loads(result.content)
                    except (ValueError, RecursionError):
                        document = None
                    authenticated = (
                        isinstance(document, dict) and document.get("authenticated") is True
                    )
                self.login_results.append(LoginResult(account_ref, authenticated))
        if result.name == "run_api_inventory":
            self._capture_run_api_inventory(result)
            return
        if result.name != "api_inventory" or not result.ok or result.synthetic:
            return
        origin = call.arguments.get("origin", "") if isinstance(call.arguments, dict) else ""
        def failure() -> None:
            self.api_inventory_failures.append((str(origin), context.evidence_ids))
            self.api_inventory_attempts.append(("failure", len(self.api_inventory_failures) - 1))

        if result.internal_content_overflow:
            failure()
            return
        if not result.internal_content:
            failure()
            return
        try:
            document = json.loads(result.internal_content)
        except (ValueError, RecursionError):
            failure()
            return
        if (
            not isinstance(document, dict)
            or not isinstance(document.get("origin"), str)
            or not isinstance(document.get("endpoints"), list)
            or len(document["endpoints"]) > 500
            or document.get("analysis_status") not in {"completed", "partial"}
            or not isinstance(document.get("truncated"), bool)
            or not isinstance(document.get("issues"), list)
            or not isinstance(document.get("examined_transaction_ids"), list)
            or len(document["examined_transaction_ids"]) > 500
            or len(document["examined_transaction_ids"])
            != document.get("transactions_examined")
        ):
            failure()
            return
        if (
            len(self.api_inventories) >= self._MAX_API_INVENTORIES
            or self._api_inventory_chars + len(result.internal_content)
            > self._MAX_API_INVENTORY_CHARS
        ):
            self.api_inventory_omitted_count += 1
            return
        self._api_inventory_chars += len(result.internal_content)
        self.api_inventories.append((result.call_id, document))
        self.api_inventory_attempts.append(("document", len(self.api_inventories) - 1))

    def _capture_run_api_inventory(self, result: ToolResult) -> None:
        """Keep a public page only: the masked text the model saw, never a withheld form."""
        if (
            not result.ok or result.synthetic or result.truncated
            or len(self.run_api_inventory_pages) >= self._MAX_RUN_API_INVENTORY_PAGES
        ):
            return
        from base_harness.tools.builtin.common.run_api_inventory import is_inventory_page_v2

        if not is_inventory_page_v2(result.content):
            return
        try:
            document = json.loads(result.content)
        except (ValueError, RecursionError):
            return
        if isinstance(document, dict) and "withheld_reason" not in document and isinstance(
            document.get("endpoints"), list
        ):
            self.run_api_inventory_pages.append((result.call_id, document))

    def emit(self, event: EventType, **data: Any) -> None:
        raw_data = to_jsonable(data)
        if self._run_notes and event is EventType.MODEL_RESPONSE and isinstance(raw_data, dict):
            for call in raw_data.get("tool_calls") or ():
                if isinstance(call, dict) and call.get("name") == RECORD_RUN_NOTE_TOOL:
                    call["arguments"] = _note_arguments(call.get("arguments"))
                    call["note_arguments_withheld"] = True
        if (
            event is EventType.RUN_START
            and self._public_task is not None
            and isinstance(raw_data, dict)
        ):
            raw_data["task"] = self._public_task
        if self._known_secrets is not None:
            raw_data = mask_known_secrets(raw_data, self._known_secrets())
        # Identify the call by its original name. Its display name may already be masked.
        if (self._run_notes and event is EventType.TOOL_CALL and isinstance(raw_data, dict)
                and data.get("name") == RECORD_RUN_NOTE_TOOL):
            raw_data["arguments"] = _note_arguments(raw_data.get("arguments"))
        if event is EventType.TOOL_RESULT and isinstance(raw_data, dict):
            content = raw_data.get("content")
            if (
                raw_data.get("name") == "xss_surface_map"
                and raw_data.get("status") == ToolStatus.OK.value
                and raw_data.get("truncated") is False
                and raw_data.get("synthetic") is not True
                and isinstance(content, str)
                and len(content) <= 200_000
            ):
                try:
                    document = json.loads(content)
                except (ValueError, RecursionError):
                    pass
                else:
                    if isinstance(document, dict):
                        destination = (
                            self.xss_surface_maps
                            if raw_data.get("name") == "xss_surface_map"
                            else self.api_inventories
                        )
                        destination.append((str(raw_data.get("call_id", "")), document))
        if isinstance(raw_data, dict):
            self._jsonl.emit(event, **raw_data)
        else:
            self._jsonl.emit(event, **data)
        if event is EventType.MODEL_RESPONSE and isinstance(raw_data, dict):
            raw_data = {
                "step": raw_data.get("step"),
                "finish_reason": raw_data.get("finish_reason"),
                "tool_call_count": len(raw_data.get("tool_calls") or ()),
                "model": raw_data.get("model", ""),
                "latency_s": raw_data.get("latency_s", 0.0),
            }
        elif event is EventType.TOOL_RESULT and isinstance(raw_data, dict):
            raw_data = {
                "step": raw_data.get("step"),
                "call_id": raw_data.get("call_id"),
                "name": raw_data.get("name"),
                "status": raw_data.get("status"),
                "synthetic": raw_data.get("synthetic", False),
                "duration_ms": raw_data.get("duration_ms"),
                "truncated": raw_data.get("truncated"),
                "preview": (
                    # Iter43 3.3: a fixed text, never the ID, the value or the note.
                    display_discovery_result(
                        raw_data.get("status") == ToolStatus.OK.value,
                        raw_data.get("content"),
                    )
                    if raw_data.get("name") == "record_discovery"
                    else redact_event_data(
                        str(raw_data.get("content", "")), max_str_chars=240
                    )
                ),
            }
        elif (
            event is EventType.TOOL_CALL and isinstance(raw_data, dict)
            and raw_data.get("name") == "record_discovery"
        ):
            # Emitted before the executor validates anything: the projection checks `kind`
            # itself and shows nothing else (Iter43 3.3, display records).
            raw_data = redact_event_data(
                {**raw_data, "arguments": display_discovery_arguments(raw_data.get("arguments"))},
                max_str_chars=240,
            )
        else:
            raw_data = redact_event_data(raw_data, max_str_chars=240)
        payload = {
            "run_id": self._worker_run_id,
            "event": event.value,
            "data": raw_data,
        }
        self.records.append(payload)
        if self._callback is not None:
            self._callback(payload)
