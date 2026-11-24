# End-to-End Backend Acceptance Example & Test Guide

`tests/support/backend_acceptance.py` (maintainer acceptance CLI, moved from the
removed `examples/run_backend.py`) and `tests/test_backend_e2e.py` demonstrate and verify the
`base-harness` backend execution pipeline against an isolated loopback HTTP fixture
(`SyntheticBackendServer`) with no external network access. For the user-facing staged
scripts (HTTP tools, proxy evidence, planner rounds, reporting; real APIs against your own
authorized target, no bundled server or fake model) see [`examples/README.md`](../../examples/README.md).

---

## 1. Quickstart Commands

### Deterministic Offline Acceptance (Default)

Runs the full multi-round pipeline end-to-end against `SyntheticBackendServer` (`127.0.0.1:0`)
using `BackendAcceptanceOfflineModel` (no external LLM or network dependency):

```sh
uv run python tests/support/backend_acceptance.py --out-dir /tmp/harness-backend-demo
```

Exits `0` and prints a JSON verification summary to stdout.

### Bounded Live-Provider Smoke (`--live`)

Loads one strict `provider-1` JSON file (without printing secret values) and runs a bounded
live-model run **strictly scoped to the local loopback `SyntheticBackendServer`**, budgeted for up to
4 planner rounds and 3 total intents (`max_rounds=4`, `max_intents_per_round=1`,
`max_total_intents=3`, `max_total_steps=20`, `max_total_tool_calls=16`,
`LoopLimits(max_steps=6, max_tool_calls=6)`, `total_deadline_s=180.0`) so two work rounds leave
headroom for Round 3 `planner_completed`:

```sh
uv run python tests/support/backend_acceptance.py --live --provider-file providers/basalt.json --out-dir /tmp/harness-backend-live
# or select the file through the environment instead of the flag:
LLM_PROVIDER_FILE=providers/basalt.json uv run python tests/support/backend_acceptance.py --live
```

**Provider selection precedence** (no fallback, no directory scanning):

1. `--provider-file PATH` (wins over everything below, including a conflicting `LLM_PROVIDER_FILE`).
2. `LLM_PROVIDER_FILE` from the process environment (or `.env`).
3. Otherwise `live_status="unavailable"` with the reason `no model provider file selected: ...`.

Relative paths resolve against the current working directory. The file is parsed only by the
library (`HarnessConfig.from_env(provider_file=...)`): the API key comes from the environment
variable named by `api_key_env` (process environment first, then `.env`). Any `ConfigError`
(malformed JSON, duplicate key, literal `api_key`, missing key variable, or a nonempty legacy
`LLM_BASE_URL`/`LLM_MODEL`/... model variable) reports `live_status="unavailable"` with that
reason. Nothing else is consulted: no `spark-vllm-27b.json`, no `.env` model values.

**Live-smoke caps** (`LIVE_SMOKE_CAPS`, applied with `dataclasses.replace` over the parsed file):
`timeout_s=min(file, 45)`, `max_output_tokens=min(file, 2048)`, `reasoning.effort="none"`,
`max_retries=0`. `base_url`, `model`, `temperature` and the key are taken from the file. The
result's `provider.file_config` shows the file values and `provider.effective_config` the capped
values (plus `planner_response_format="json_object"`, `worker_response_format="none"`).

`live_status="ok"` requires `planner_completed=True` (`status="completed"`,
`stop_reason="planner_completed"`), `round2_feedback_with_prior_summaries=True`,
`second_endpoint_observed=True` (authorized loopback `/api/items` or `/api/legacy` proxied in
Round >= 2), `multi_round_feedback_verified=True`, and both `traffic.secrets_masked=True` and
`server.secrets_masked=True`. Budget stops such as `max_total_intents` report
`live_status="incomplete:<stop_reason>"` and exit `1`; a run whose traversal passes but in which a
fixture secret appears in any checked output reports `live_status="failed:secrets_not_masked"` and
exits `1`. `server.secrets_masked` is computed over the results, artifacts, traffic, report,
revalidation and events responses, the SSE stream, the Markdown/JSON/CSV exports, and the decoded
content of every evidence-ZIP member.

### Integrated Acceptance Tests & Lint

```sh
uv run pytest -v tests/test_backend_e2e.py
uv run ruff check tests/support/backend_acceptance.py tests/test_backend_e2e.py
```

The tests isolate provider selection from the real `.env` (`load_dotenv` is stubbed and
`LLM_PROVIDER_FILE` / legacy `LLM_*` model variables are removed).

---

## 2. End-to-End Architecture & Native Seams Verified

```text
SyntheticBackendServer (127.0.0.1:0, /, /api/items?id=1, /api/legacy?id=1)
  <-- HttpForwardProxy (internal x-harness-* headers stripped before upstream)
    <-- Harness(config, use_http_proxy=True).create_manager(...)
      <-- LocalRunServer (127.0.0.1:0)
        ├── POST /runs -> ExplorationEngine (Planner + AgentLoop workers)
        ├── TrafficStore (run_dir/traffic.sqlite3, source="proxy", secret-masked)
        ├── RunManager.update_report / POST /runs/{id}/report -> EvidenceSnapshot & report history
        ├── fixture.set_remediated(True) -> RunManager.revalidate_run / POST /runs/{id}/revalidate
        └── GET /runs/{id}/{traffic,results,artifacts,events,events/stream}
            GET /runs/{id}/exports/{markdown,json,csv,evidence_zip}
```

### Native Manager Wiring (Zero Fallback Patches)

- `Harness(..., use_http_proxy=True)` and `Harness.create_manager(..., exporter=DefaultRunExporter(), use_http_proxy=True)` (`src/base_harness/app.py`) natively wire `search_traffic`, `update_report`, `revalidate_run`, `on_run_complete`, and `on_run_cleanup`.
- `tests/support/backend_acceptance.py` and `tests/test_backend_e2e.py` contain zero private callback patches or fallback shims and invoke `manager.search_traffic(...)`, `manager.update_report(...)`, `manager.revalidate_run(...)`, and `LocalRunServer` endpoints directly (`tests/test_backend_e2e.py` explicitly asserts `ensure_manager_callbacks` and `_narrow_policy_for_objective` do not exist).
- `LocalRunServer` (`src/base_harness/server/api.py`) serves `POST /runs`, `GET /runs`, `GET /runs/{id}`, `POST /runs/{id}/cancel`, `GET /runs/{id}/results`, `GET /runs/{id}/artifacts`, `GET /runs/{id}/traffic`, `POST /runs/{id}/report`, `POST /runs/{id}/revalidate`, `GET /runs/{id}/events`, `GET /runs/{id}/events/stream` (`text/event-stream` ending with `event: stream_end`), and `GET /runs/{id}/exports/{markdown,json,csv,evidence_zip}`.

### Verification Assertions

1. **Loopback isolation & negative scope test:**
   - `PolicyConfig(allowed_hosts=(fixture.authority,))` and `ScopeSpec(allowed_hosts=(fixture.authority,), target_urls=(f"{fixture.base_url}/",))` restrict all tool calls and independent HTTP revalidation strictly to the ephemeral loopback target (`127.0.0.1:<port>`).
   - Non-loopback external tool attempts using reserved test domain `https://external.example.invalid/api` (`test_provider_inspection_masks_secrets_and_blocks_external_tool_targets`) fail policy validation pre-network with status `blocked` (`url_scope`).
2. **Multi-round exploration & proxy capture (`source="proxy"`):**
   - In offline mode, Round 1 discovers endpoints on `/`; Round 2 uses Round 1 worker feedback (`final_text`) to fetch `/api/items?id=1` and `/api/legacy?id=1` and records two findings (`security-headers` with `FAIL`, `custom-workflow` with `REVIEW`); Round 3 finishes cleanly (`objective_completed=True`, `stop_reason="planner_completed"`).
   - All 3 HTTP requests flow through `HttpForwardProxy` into `traffic.sqlite3` with `source="proxy"`, valid `(run_id, intent_id, worker_run_id, transaction_id)` correlation, secret masking (`Authorization: Bearer worker-secret-bearer-token` and `Set-Cookie: sid=fixture-session-secret...` absent from serialized traffic, HTTP responses, and exports), and no `x-harness-*` internal correlation headers leaked upstream to `SyntheticBackendServer`.
   - Durable `TrafficStore` entries remain queryable via `manager.search_traffic` and `GET /runs/{id}/traffic` after worker-scoped `TransactionStore.discard`.
3. **Non-destructive report revision & independent revalidation:**
   - `manager.update_report` binds an additional durable proxy `EvidenceSnapshot` (`/response/status` quote `"200"`) onto `security-headers`, taking snapshots from `2 -> 3` while preserving initial snapshots (`originals_preserved=True`).
   - Calling `fixture.set_remediated(True)` adds `Content-Security-Policy`, `X-Content-Type-Options`, and `X-Frame-Options` on `/api/items`. Subsequent `POST /runs/{id}/revalidate` yields:
     - `security-headers` (`FAIL`): `revalidation_status="refuted"` with `snapshot_count=2` (original snapshot preserved alongside new `reval-snap-*` snapshot).
     - `custom-workflow` (`REVIEW`): `revalidation_status="inconclusive"` with `snapshot_count=1` (unsupported check is neither `confirmed` nor `refuted`).
   - Setting `fixture.set_service_unavailable(True)` (`HTTP 503`) causes independent revalidation to return `revalidation_status="inconclusive"` (`test_revalidation_error_inconclusive_cross_run_isolation_and_cancel`).
4. **Cross-run isolation & cooperative HTTP cancellation:**
   - Revalidating `iso_run_a` (`503`) appends its revalidation HTTP traffic entry strictly to `iso_run_a` (`4` entries) while `iso_run_b` retains `3` untouched entries and `RevalidationStatus.NOT_RUN`.
   - `POST /runs/{id}/cancel` transitions an active run to `cancel_requested` / `cancelled`, settles to `RunLifecycleStatus.CANCELLED`, and idempotently preserves `"cancelled"` on repeat calls.
5. **Artifacts & Evidence ZIP verification:**
   - Persists `traffic.sqlite3`, `revisions/report.history.json`, and `revalidation.history.json`.
   - Serves valid CSV (`2` rows offline), Markdown, JSON, monotonic `seq` events (`report_updated`, `revalidation_completed`), clean SSE `stream_end`, and Evidence ZIP (`manifest.json`, `vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/*.json`, and `evidence/*.json`).

---

## 3. Observed Verification Results (historical)

> Everything in this section is a dated record of earlier runs. It predates JSON-only provider
> selection: the runs auto-selected `examples/providers/spark-vllm-27b.json` through implicit
> discovery, which no longer exists. Current behavior is described in section 1.

### Offline CLI (`uv run python tests/support/backend_acceptance.py --out-dir /tmp/harness-backend-demo`)

- Exited `0` (`run_id="backend_offline_58afe493"`, `status="completed"`, `stop_reason="planner_completed"`, `completed=True`, `objective_completed=True`).
- **Rounds & budgets:** `rounds=3`, `intents_executed=2`, `steps_used=9`, `tool_calls_used=5`, `planner_steps_used=3` within `budgets={"max_rounds": 4, "max_intents_per_round": 2, "max_total_intents": 4, "max_total_steps": 16, "max_total_tool_calls": 12}`.
- **Decisions & iterative feedback:**
  - Round 1: `action="continue"`, `intent_ids=["discover_api"]`; worker completed (`steps=2`, `tool_calls=1`, `progressed=True`, `final_text="Discovered endpoints /api/items?id=1 and /api/legacy?id=1."`).
  - Round 2: `action="continue"`, `intent_ids=["audit_endpoints"]`; worker completed (`steps=4`, `tool_calls=4`, `progressed=True`, `final_text="Recorded security-headers and custom-workflow findings with cited evidence."`).
  - Round 3: `action="complete"`, `intent_ids=[]`, `summary="Completed acceptance exploration with 2 finding(s)."`.
- **Traffic & revalidation:** `entries_count=3`, `sources=["proxy"]`, `correlation_valid=True`, `secrets_masked=True`, `upstream_stripped_internal_headers=True`; `snapshots={"initial_count": 2, "revised_count": 3, "revalidated_count": 4, "originals_preserved": True}`; `security-headers` (`FAIL -> refuted`, `snapshot_count=2`), `custom-workflow` (`REVIEW -> inconclusive`, `snapshot_count=1`).
- **Server & exports:** `traffic_total=3`, `events_count=47`, `event_seqs_monotonic=True`, `has_report_updated_event=True`, `has_revalidation_completed_event=True`, `sse_ends_cleanly=True`, `csv_row_count=2`, `zip_members` with 9 files (`4` evidence JSONs, `2` vulnerability JSONs, `manifest.json`, `vulnerabilities.csv`, `vulnerabilities.json`), `secrets_masked=True`.

### Test Suite & Lint (`tests/test_backend_e2e.py`)

- `uv run pytest -v tests/test_backend_e2e.py`: **6 passed**
  - `test_offline_backend_cli_and_full_e2e_pipeline`
  - `test_revalidation_error_inconclusive_cross_run_isolation_and_cancel`
  - `test_provider_inspection_masks_secrets_and_blocks_external_tool_targets`
  - `test_inspect_live_provider_applies_bounded_overrides_for_provider_file`
  - `test_metadata_capturing_wrapper_sanitizes_completion_and_excludes_raw_text`
  - `test_run_live_smoke_rejects_budget_stop_and_requires_multi_round_completion`
- `uv run ruff check tests/support/backend_acceptance.py tests/test_backend_e2e.py`: **All checks passed!**

### Live Provider Probe & Runs (Loopback Target Only)

Safe metadata probe summary (zero secret values printed or stored):
- Selected reachable provider (historical, implicit discovery since removed): `source="examples/providers/spark-vllm-27b.json"`, `base_url="http://192.168.23.210:11434/v1"`, `model="orcarouter/Qwen3.8-27B-Uncensored-FP8"`, `api_key_env="VLLM_API_KEY"` (`api_key_present=True`, `/models` HTTP `200`).
- **Provider file vs. effective runtime config differences** (`examples/providers/spark-vllm-27b.json` left unmodified):
  - File defaults: `timeout_s=600.0`, `temperature=0.0`, `max_output_tokens=8192`, `reasoning.effort="medium"`, `max_retries=1`.
  - Effective `--live` runtime config (`inspect_live_provider` + `run_live_smoke`): `timeout_s=45.0`, `temperature=0.0`, `max_output_tokens=2048`, `reasoning.effort="none"`, `max_retries=0`, `planner_response_format="json_object"`, `worker_response_format="none"`.

#### A. Prior Single-Round & Initial Failed Runs (Historical Baseline)

- **`backend_live_bedbcd23`** (`max_total_intents=1`): stopped on `stop_reason="max_total_intents"` (`completed=False`) after Round 1 `inspect-root` (`/`). Under the old acceptance check, `status="completed"` falsely produced `live_status="ok"`.
- **`backend_live_1cffb1f2`** (`max_total_intents=2`, `max_total_steps=6`): stopped on `stop_reason="max_total_steps"` after Round 1 `inspect-root` (`PASS`, `vuln-backend_-1`).
- **`backend_live_f79d17cc`** (`--provider-file examples/providers/spark-vllm-27b.json`, `max_total_intents=2`): failed in Round 1 with `stop_reason="planner_error"`, `error="malformed plan JSON: Expecting value: line 1 column 1 (char 0)"`. Two pre-fix bugs contributed:
  1. `inspect_live_provider` skipped runtime overrides when `--provider-file` was passed explicitly (sending `reasoning.effort="medium"`, `max_output_tokens=8192`, `timeout_s=600.0`).
  2. `max_total_intents=2` exhausted `rem_intents` before Round 3, preventing any two-work-round run from reaching a Round 3 `planner_completed` decision.

#### B. Follow-Up Bounded Diagnostic & Live Verification Attempts (3 Counted Attempts Total)

All 3 attempts used `examples/providers/spark-vllm-27b.json`, `max_retries=0`, `timeout_s=45.0`, `max_output_tokens=2048`, `temperature=0.0`, `SyntheticBackendServer` loopback target only, and metadata-only SDK capture (no raw completions or reasoning text persisted):

1. **Attempt 1 (1 of 3) — Standalone Round 1 Diagnostic Probe (`reasoning.effort="medium"`, `has_response_format=False`):**
   - **Result:** `planner_outcome="ok"` (`action="continue"`, `intent_ids=["r1-discover-root"]`).
   - **Sanitized metadata:** `latency_s=22.8591`, `finish_reason="stop"`, `top_level_non_null_fields=["choices", "created", "id", "model", "object", "system_fingerprint", "usage"]`, `message_non_null_fields=["content", "model_extra.reasoning", "role"]`, `content_type="str"`, `content_length=1017`, `content_starts_with_fence=False`, `content_starts_with_brace=True`, `content_json_valid=True`, `reasoning_present=True`, `reasoning_source="reasoning"`, `reasoning_length=405`, `usage={"prompt_tokens": 2532, "completion_tokens": 391, "total_tokens": 2923}`, `token_truncated=False`.
2. **Attempt 2 (2 of 3) — Bounded Live Run `backend_live_98d4adde` (`reasoning.effort="none"`, `has_response_format=False`, prompt `"without markdown"`):**
   - **Result:** Exited `1` (`status="failed"`, `stop_reason="planner_error"`, `error="malformed plan JSON: Expecting value: line 1 column 1 (char 0)"`).
   - **Sanitized Round 1 metadata:** `latency_s=15.1674`, `finish_reason="stop"`, `message_non_null_fields=["content", "role"]`, `content_type="str"`, `content_length=957`, `content_is_blank=False`, `content_starts_with_fence=True`, `content_starts_with_brace=False`, `content_ends_with_brace=False`, `content_json_valid=False`, `content_json_error="JSONDecodeError: Expecting value: line 1 column 1 (char 0)"`, `reasoning_present=False`, `usage={"prompt_tokens": 2576, "completion_tokens": 292, "total_tokens": 2868}`, `token_truncated=False`.
   - **Root cause confirmed:** Without `response_format`, Spark vLLM (`orcarouter/Qwen3.8-27B-Uncensored-FP8`) wrapped valid non-empty JSON inside Markdown code fences despite `reasoning.effort="none"` and `"without markdown"`, causing `parse_strict_json` (`json.loads`) to fail at char `0`.
3. **Attempt 3 (3 of 3) — Bounded Multi-Round Live Run `backend_live_324d833b` (Planner-scoped `response_format={"type": "json_object"}`, `worker_response_format="none"`, `reasoning.effort="none"`, `max_total_intents=3`, `max_rounds=4`, `total_deadline_s=180.0`):**
   - **Result (as recorded at the time; the `live_status="ok"` verdict was wrong, see the secret-leak note below):** Exited **`0`** with `live_status="ok"`, `status="completed"`, **`stop_reason="planner_completed"`**, `completed=True`, `objective_completed=True`, `planner_completed=True`, `round2_feedback_with_prior_summaries=True`, `second_endpoint_observed=True`, `multi_round_feedback_verified=True`.
   - **Rounds & budgets:** `rounds=3`, `intents_executed=2`, `steps_used=11`, `tool_calls_used=8`, `planner_steps_used=3` within `{"max_rounds": 4, "max_intents_per_round": 1, "max_total_intents": 3, "max_total_steps": 20, "max_total_tool_calls": 16}`.
   - **Planner & worker feedback trace (11 total model calls):**
     - Round 1 planner (call 1, `has_response_format=True`, `planner_round_index=1`, `prior_summaries_count=0`, `15.4342s`): `finish_reason="stop"`, `content_length=954`, `content_starts_with_brace=True`, `content_json_valid=True`, `usage={"prompt_tokens": 2576, "completion_tokens": 269, "total_tokens": 2845}` → scheduled `r1-root-inspect` on `/`.
     - Round 1 worker (calls 2–4, `has_response_format=False`): `http_request` `/` + 2× `http_extract` → `steps=3`, `tool_calls=3`, `progressed=True`.
     - Round 2 planner (call 5, `has_response_format=True`, `planner_round_index=2`, `prior_summaries_count=1`, `21.914s`): `finish_reason="stop"`, `content_length=1355`, `content_starts_with_brace=True`, `content_json_valid=True`, `usage={"prompt_tokens": 3779, "completion_tokens": 390, "total_tokens": 4169}` → scheduled `r2-items-inspect` on `/api/items?id=1`.
     - Round 2 worker (calls 6–10, `has_response_format=False`): `http_request` `/api/items?id=1` + 2× `http_extract` + `report_finding` (retry after extract citation error) → recorded `vuln-backend_-1` (`endpoint-inspection`, `PASS`), `steps=5`, `tool_calls=5`, `progressed=True`.
     - Round 3 planner (call 11, `has_response_format=True`, `planner_round_index=3`, `prior_summaries_count=2`, `findings_count=1`, `7.171s`): `finish_reason="stop"`, `content_length=342`, `content_starts_with_brace=True`, `content_json_valid=True`, `usage={"prompt_tokens": 5685, "completion_tokens": 88, "total_tokens": 5773}` → `action="complete"`, `intents=[]`.
   - **Traffic, revalidation & server artifacts:** `traffic={"entries_count": 2, "sources": ["proxy"], "correlation_valid": True, "secrets_masked": True, "upstream_stripped_internal_headers": True}`; `snapshots={"initial_count": 1, "revised_count": 1, "revalidated_count": 1, "originals_preserved": True}`; `endpoint-inspection` (`PASS -> inconclusive`); `events_count=56`, `event_seqs_monotonic=True`, `has_report_updated_event=True`, `has_revalidation_completed_event=True`, `sse_ends_cleanly=True`, `csv_row_count=1`, `zip_members` with 5 files, **`server.secrets_masked=False`**.
   - **Secret leak detected in this run (traversal passed, acceptance did not):** the worker read the synthetic `Set-Cookie: sid=<fixture cookie>` value in its `http_request`/`http_extract` tool output and repeated it in its finding rationale/limitations and final text. `TrafficStore` masked the header itself, and the name-based export masks caught the `sid=<value>` form, but the bare quoted value in prose passed through to the served results/exports. The acceptance predicate of that time ignored `secrets_masked`, so the run exited `0`; under the current predicate the same summary yields `live_status="failed:secrets_not_masked"` and exit `1`. All 3 authorized live attempts were consumed, so **the fix below is verified offline only and this live run has not been repeated**.

---

## 4. Traversal vs. Completion Distinction & Residual Notes

- **Live traversal vs. objective completion:** Prior budget-stopped runs (`backend_live_bedbcd23`, `backend_live_1cffb1f2`) showed only single-round traversal (`stop_reason="max_total_intents"` or `"max_total_steps"`). With `max_total_intents=3` headroom, strict `live_status="ok"` completion checks, and planner-scoped `response_format={"type": "json_object"}` (retaining strict `Planner` JSON schema validation and leaving worker tool calls unconstrained), Attempt 3 (`backend_live_324d833b`) verified full 3-round live exploration (`/` → Round 2 `/api/items?id=1` with `prior_summaries` → Round 3 `planner_completed`).
- **Secret-leak fix after Attempt 3 (offline only):**
  - *Model-facing output:* `http_request` summaries and `http_extract` (`headers`/`header`) and `http_compare` header output now pass header values through the shared `redaction.mask_header_value` (`Set-Cookie` keeps cookie name and attributes, value becomes `[masked]`; other credential headers are masked whole). The raw exchange stays in the in-memory `TransactionStore`, so `report_finding` quote verification and evidence snapshots are unchanged.
  - *Worker boundary:* while a worker runs, `redaction.harvest_record_secrets` collects credential values actually observed in that worker's raw transactions (credential headers, cookie values, sensitive query/JSON/form fields, URL userinfo; 8+ characters), and `redaction.mask_known_secrets` replaces exact occurrences in the worker's findings, final text, and event payloads (both the forwarded engine events and the per-worker `*.events.jsonl`) before they leave `_LoopIntentWorker`. The values are held in memory only and are never persisted.
  - *Regression:* `test_live_shape_cookie_echo_in_finding_is_masked_in_every_output` replays the live finding shape with a scripted model that echoes the fixture cookie in rationale, limitations, evidence note and final text, then asserts the value is absent from every file in the run directory and from every checked server/export output including ZIP members, while the finding text, verified evidence quote and original snapshots are retained. It fails if either half of the fix is disabled.
  - *Residual boundary (not fixed, by design):* masking is by exact match of values observed in structurally identified credential locations. A secret that appears only in a response body under a non-sensitive key or in free text, a transformed copy (encoded, truncated, re-cased), a credential value shorter than 8 characters, or a secret the model knows from elsewhere cannot be inferred and is not masked in model-authored prose. Response bodies are still shown to the model unmasked. The single-loop `Harness.run` path gets the model-facing header masking but not the worker-boundary prose masking.
- **Offline full-pipeline verification:** Full 3-round deterministic exploration with two findings (`security-headers` `FAIL -> refuted`, `custom-workflow` `REVIEW -> inconclusive`), durable proxy binding, 503 inconclusive handling, cross-run isolation, and cancellation remains verified offline in `backend_offline_58afe493` and `tests/test_backend_e2e.py`.
