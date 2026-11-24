# Backend implementation and integration review

Status: **live multi-round traversal verified; observed leak fixed and verified offline**, 2026-11-17. Baseline: `d3ea043`. The coordinator subsequently committed the integrated backend in six feature commits (`0b0ac14`, `d2567c5`, `e46df28`, `01d66ea`, `dec61cb`, `841ecee`); this reviewer made no commits or pushes. Historical 451-test evidence in `iterative-engine-report.md` belongs to that baseline, not this implementation.

## Scope and ownership

Implementation was distributed through Orca to Antigravity workers using the explicitly selected `gemini-pro-orchestrator-g1-pro` model. The reviewer owned common integration contracts, Manager operations, architecture checks, acceptance review, and this report. Implementation workers owned disjoint traffic/proxy, Reporter/revalidation, adapters, HTTP/export, and acceptance-example modules. App composition was assigned exclusively to the traffic worker during integration; no concurrent app writers were authorized.

Existing user changes to `.gitignore`, provider examples, `examples/run_iterative.py` (historical; removed in the 2026-11-17 examples cleanup), and the target diagram/checklist were preserved. Baseline working-tree patches were captured outside the repository at `/tmp/base-harness-backend-task/`.

## Integrated backend slices

- SQLite durable traffic with run/intent/worker/request correlation, immutable scoped queries, schema validation, and pre-persistence redaction.
- Explicit HTTP forward proxy with captured exchanges, bounded resources and policy checks. HTTP only; HTTPS MITM and CONNECT are unsupported. Harness default HTTP tools can opt into this transport.
- Callable traffic search/evidence binding/report revisions and independent, fresh GET security-header revalidation with retained history and conservative unsupported outcomes.
- Manager post-run report/revalidation operations serialize with exports, preserve original evidence and lifecycle identity, and publish ordered events. A cleanup hook runs before wait completes even on failures.
- Local HTTP API and bounded SSE streaming, structured CSV and evidence ZIP export.
- Opt-in local Skill, stdio MCP, and subprocess adapters using existing ToolSpec/guard/executor boundaries.

## Review findings and resolutions

1. Shell output was initially bounded only when reading unbounded temporary files. Worker replaced this with bounded streaming capture, and added cleanup for children surviving parent exit.
2. MCP stdin writes could block indefinitely under backpressure while preventing close. Worker introduced deadline-bounded nonblocking writes and independent lifecycle locking, with regression tests.
3. Skill pipelines could begin a later action after the outer timeout. Worker added one absolute pipeline deadline and no-new-step-after-deadline tests. Running arbitrary injected handlers retain cooperative cancellation semantics.
4. Proxy initially treated all methods as read-only and bounded clients after thread creation. Review required method-aware approval and connection admission before thread creation, plus cumulative deadlines and explicit shutdown settlement.
5. Revalidation initially accepted redirect/error responses and weak substring header checks as conclusive. Review required successful 2xx responses, exact supported checks, explicit CSP presence-only limits, query-credential refusal, and valid evidence quotes.
6. Traffic, reports, and exports initially duplicated secret masking. A shared `base_harness.redaction` module now owns traffic/URL/header redaction; consumers reuse it.
7. Initial reports could retain credentials before Reporter ran. Review required sanitization before initial persistence as well as in revisions/exports.
8. Manager now rejects unsafe run identifiers and preserves run identity/original snapshots during post-run updates. Same-run mutations and exports serialize while snapshots remain available.

## Initial integration verification (historical 543-test baseline)

All implementation workers settled; the reviewer then ran the complete integrated suite once:

| Command / check | Result | Exit |
|---|---|---|
| `uv run pytest -ra` | **543 passed in 32.79s**, no skips/failures | 0 |
| `uv run ruff check .` | All checks passed | 0 |
| `git diff --check` | Clean | 0 |
| `uv run python examples/run_backend.py --out-dir /tmp/harness-backend-demo` (historical command; now `tests/support/backend_acceptance.py`) (worker evidence) | 3 rounds, 2 intents, `planner_completed`, objective completed | 0 |
| `uv run pytest -v tests/test_backend_e2e.py` (worker evidence) | 3 passed after removing callback shims | 0 |
| Bounded multi-round `--live --provider-file examples/providers/spark-vllm-27b.json` (worker evidence) | `planner_error`: malformed plan JSON; 0 intents, no second planning round | **1** |

Final test/lint logs are at `/tmp/base-harness-backend-task/pytest-final.log` and
`/tmp/base-harness-backend-task/ruff-final.log`. The durable summary is this document;
these temporary logs are not repository artifacts. The original 451-test claim remains explicitly
labeled historical in `iterative-engine-report.md`.

The acceptance example now exclusively uses native `Harness.create_manager` callbacks; temporary
private-attribute fallback wiring was removed. The final negative scope fixture uses the reserved
`external.example.invalid` hostname and blocks before network. The offline test launches a real
loopback upstream, actual forwarding proxy, and HTTP API, then verifies 3 correlated proxy traffic
entries, evidence retrieval after worker discard, an additional verified binding, original snapshot
preservation, remediation → `refuted`, unsupported and HTTP 503 → `inconclusive`, run isolation,
cooperative cancellation, monotonic events/SSE settlement, and all four artifact formats. Fresh
revalidation snapshots are included in results and evidence ZIP, while initial finding references
remain unchanged. No raw log files are included in exports.

## Follow-up diagnosis, live evidence, and offline leak fix

Exactly three additional bounded attempts were authorized and used; no further live requests were
made after attempt 3. All tool traffic targeted the authorized loopback fixture. Metadata-only SDK
instrumentation recorded field presence/types, lengths, finish reasons, usage, JSON validity,
planner round index, and prior-summary count; private response/reasoning text is excluded from
these diagnostics and this report.

1. A diagnostic planner call with reasoning enabled returned valid JSON (`content_length=1017`,
   `reasoning_length=405`, `finish_reason=stop`). Normalization already separated reasoning and
   final content correctly; no reasoning-to-answer fallback was needed.
2. `backend_live_98d4adde` reproduced the error with non-empty Markdown-fenced content
   (`content_length=957`, `finish_reason=stop`, no reasoning, no truncation). The plain JSON
   parser correctly rejected the fence at character zero. This establishes a response-format
   compatibility problem rather than an unavailable provider or token-exhaustion explanation.
3. `backend_live_324d833b` used planner-only `response_format={"type":"json_object"}` and
   completed **3 rounds / 2 intents / 11 steps / 8 tool calls** with `planner_completed`.
   Round 2 received one prior summary and fetched `/api/items?id=1` after Round 1 fetched `/`;
   Round 3 received two summaries and one finding and chose complete. Worker requests omitted
   response_format. This is actual multi-round feedback and objective-completion evidence.

The narrow client addition is opt-in and only sends response_format for tool-free requests;
strict planner JSON/schema validation still rejects empty, fenced, prose-prefixed, and truncated
responses. The example now leaves a third-intent budget slot available for the final planner
completion decision and requires real completion/feedback/second-endpoint evidence instead of
accepting any terminal budget stop. Explicit provider-file inputs now consistently receive bounded
runtime overrides (45-second call timeout, 2048 tokens, no retries, reasoning disabled) without
editing provider files. Detailed safe evidence is in [backend-example.md](../api/backend-example.md).

**Attempt 3 was not a clean security acceptance run:** its old predicate printed `ok` despite
`server.secrets_masked=False`. The model copied the synthetic Set-Cookie value from raw HTTP tool
output into free-text rationale, limitations, and final text. Name-based export masks could not
recognize that bare value. Historical results are retained with this correction; no post-fix live
rerun is claimed.

The delegated leak-fix worker (`ctx_a0973cec721c`) exhausted quota and closed failed before edits.
The user supplied the replacement offline implementation, which the reviewer inspected and
accepted, including the `app.py` change: `_LoopIntentWorker` is the existing composition boundary
where the raw per-worker store and all outgoing results meet. Model-facing HTTP header summaries,
extracts, and comparisons now mask credential values. The worker harvests actually observed
credential values in memory and masks exact occurrences in outgoing findings/final text/events
before reports and engine state receive them; raw transactions remain available for quote
verification. Shared helpers own the masking rules. SDK ownership is closed explicitly.

A meaningful offline regression recreates the observed live finding shape, including the bare
quoted cookie in limitations. It verifies model-facing outputs, every run file, HTTP results,
artifacts, SSE, Markdown/JSON/CSV, and decoded ZIP members; non-secret finding text, evidence quote,
and original snapshots remain. The supplied implementation was mutation-checked by its author
against disabling either masking layer. The live predicate now rejects either traffic or server
masking failure as `failed:secrets_not_masked` with exit 1.

Residual limits: exact-match prose masking applies to observed credentials of at least eight
characters in recognized locations. Transformed/short/previously unknown secrets and body-only
free-text secrets are outside that guarantee. Response bodies remain model-visible. Single-loop
`Harness.run` receives header masking but not this iterative-worker output boundary. No broad
claim that arbitrary secrets are removed is made.

### Follow-up verification

Reviewer ran `uv run pytest -ra`: **552 passed in 38.15s**, exit 0, with no failures or skips
(log: `/tmp/base-harness-backend-task/pytest-followup.log`). Full-repository `uv run ruff check .`
and `git diff --check` passed (exit 0); the supplied offline CLI run exited 0. No additional live attempt
was made. The remaining post-baseline files for the coordinator's subsequent feature commit are:
`src/base_harness/{app,redaction}.py`, `src/base_harness/model/openai_compat.py`,
`src/base_harness/planner/iterative.py`, `src/base_harness/tools/builtin/common/http.py`,
`tests/test_{http_tools,model,planner,backend_e2e}.py`, `examples/run_backend.py` (historical; now `tests/support/backend_acceptance.py`),
`docs/api/backend-example.md`, and reviewer updates to `docs/reviews/backend-implementation-review.md`,
`docs/reviews/iterative-engine-report.md`, and `docs/runtime/planner.md`. Unrelated working-tree edits remain excluded.

## Reporter workflow feature review (branch `chanhyeong/reporter-workflow`, base `2e0dcbd`)

Verification status: **offline-only**. Evidence is deterministic local fixtures and unit/acceptance tests; no live model, provider or network call was made, and nothing contacted any scan target. This does not change the dated distinction above: the historical live 3-round traversal succeeded, and the credential-masking fix is only offline-verified. Full-suite counts are the coordinator's final run, not recorded here.

Gaps closed:
1. No per-vulnerability outcome: a vulnerability with nothing found produced no record. Each vulnerability now gets a `VulnerabilityEvidenceOutcome` (`bound`, `already_bound`, `no_evidence`, `rejected`, `skipped`) with search filters, discovered/accepted/rejected counts, truncation and reason codes, persisted in revision JSON/Markdown and `report.history.json` (old histories still load).
2. Auto-discovery was unbounded and its truncation invisible: now `max_auto_candidates` (1..50, default 5) with `search_truncated`. Snapshot ids cannot collide.
3. Manager/HTTP dropped the revision result: callbacks may return a revision object; the manager records the latest revision, `get_report_revision`/`get_report_history` expose it, and `report_updated`/`revalidation_completed` events carry a redacted capped summary.
4. HTTP could not submit explicit bindings or target a subset: `POST /runs/{id}/report` accepts `bindings`, `vulnerability_ids`, `max_auto_candidates`; responses include `report_revision`; `GET /runs/{id}/report/revisions` lists history.
5. No per-vulnerability traffic search: `search_traffic(..., vulnerability_id=...)` and `GET /runs/{id}/traffic?vulnerability_id=`.
6. `Harness.search_traffic` applied `text_query` after pagination: now applied before pagination over a bounded scan.
7. The stale integration-recommendation section of [reporter.md](../api/reporter.md) was replaced with the implemented "Integrated API".

Tests: `tests/test_reporter.py` (multi-vulnerability scoped search, no-hit, all-rejected, skipped/unknown ids, truncation, repeated invocation, Mapping bindings, history round-trip/back-compat, id collision), `tests/test_manager_operations.py`, `tests/test_server.py`, and `tests/test_reporter_workflow.py` (real `Harness.create_manager` + `LocalRunServer`: invalid quote and cross-run transaction rejected, no-evidence, repeated POST, events and responses free of secrets).

Limitations: auto-discovered snapshots without a `quote` are observation evidence only and never change verdicts; no replay of stored traffic; locking is in-process (one owner per run directory); revision writes are per-file atomic, not a multi-file transaction; revalidation remains limited to safe fresh GET security-header checks.

### Follow-on changes on the same branch: planner defects (PLAN-001..003) and cross-worker reads

Registered and resolved in [iterative-engine-report.md](iterative-engine-report.md) (Known integration defects, sections 6-7); offline deterministic scripted-provider verification only, **not** re-verified against live Spark/Basalt providers.

- **Budget fit (PLAN-001):** planner sees remaining budget net of its own maximum cost; over-budget decisions are fitted (boundary clamp, later intents dropped as `incomplete_work`, zero-tool intents valid, `CONTINUE` with zero intents still `planner_error`); `planner_decision_adjusted` event.
- **Cross-worker reads (PLAN-002):** `http_extract` `source_worker_run_id`, `http_compare` `baseline_source_worker_run_id`/`test_source_worker_run_id`; read-only, scope-checked, cached `reference` results; `source='reference'` entries re-verified by the reporter (`REFERENCE_PROVENANCE_INVALID`); cross-run isolation preserved.
- **Objective outcome (PLAN-003):** `objective_outcome` (`achieved`/`incomplete`/`failed`/`cancelled`), `exit_code` (0/2/1/130), `incomplete_work`, one bounded tool-free `finalize` synthesis (`synthesis_status`, `final_synthesis`), exposed in snapshots (outcome), results, SSE `stream_end`, exports and revision reports. `examples/run_iterative.py` returned the objective exit code (historical; script removed in examples cleanup, see examples/README.md).
- **Reporter/HTTP corrections:** `POST /runs/{id}/revalidate` accepts only `note`, `strict`, `required_headers` (`auto_discover`/`timeout_s` → `400`); report responses carry exactly the `report_revision` produced by their own call (via `RunManager.update_report_operation`/`revalidate_run_operation`, returning `RunOperationResult(result, revision)`; `report_revision_available` is false only when no revision was produced); history includes baseline revision `0` when pre-existing reports are archived; `Harness.update_report`/`revalidate_run` now return `ReportRevisionResult`.
- **Added tests:** `tests/test_planner_defects.py`, `tests/test_cross_worker_traffic.py`, `tests/test_reporter_workflow.py`, plus updates to `tests/test_engine.py`, `tests/test_exports.py`, `tests/test_manager_operations.py`, `tests/test_server.py`, `tests/test_reporter.py`.
- **Limitations:** locking is in-process; auto-discovered snapshots without a quote are observation-only and never change verdicts; no replay; the lifecycle `completed` does not imply an achieved objective.
- **Verification evidence:** whole suite, ruff and `git diff --check` pass offline on the uncommitted branch (exact counts in the final reviewer report); concurrent identical-state report/revalidate correlation is covered by `test_concurrent_report_posts_each_carry_their_own_revision` and `test_concurrent_revalidate_posts_each_carry_their_own_revision`, which were shown to fail against the former equality-based lookup. One unresolved observation: during PLAN-002 work a worker saw `tests/test_backend_e2e.py` fail once while other uncommitted engine changes were in progress, then pass on rerun. No failure output or traceback was captured and that worker's terminal has since been released, so no diagnostic evidence exists; it was not reproduced in later whole-suite runs and is recorded here as an unexplained, possibly flaky result rather than a confirmed pass or bug. All fixes are verified offline only (scripted providers, loopback fixtures); none were re-run against live Spark/Basalt providers.

## Public usage

Maintainer acceptance (formerly `examples/run_backend.py`; now `tests/support/backend_acceptance.py`).
User-facing staged scripts: [examples/README.md](../../examples/README.md) (real APIs, user-supplied target); declarative runs: [experiments/README.md](../../experiments/README.md).

```sh
uv run python tests/support/backend_acceptance.py --out-dir /tmp/harness-backend-demo
uv run python tests/support/backend_acceptance.py --live \
  --provider-file providers/spark-vllm-27b.json \
  --out-dir /tmp/harness-backend-live
```

```python
harness = Harness(config, use_http_proxy=True)
manager = harness.create_manager()
snapshot = manager.start_run(spec, background=True)
manager.wait(snapshot.run_id)
traffic = manager.search_traffic(snapshot.run_id, limit=100)
manager.update_report(snapshot.run_id)
manager.revalidate_run(snapshot.run_id)
artifact = manager.export_run(snapshot.run_id, ExportFormat.EVIDENCE_ZIP)
# with LocalRunServer(manager) as server: ...
manager.shutdown()
```

`LocalRunServer` exposes start/list/snapshot/cancel/results/artifacts, traffic search (including per-vulnerability), report update with explicit bindings, report revision history,
revalidation, paginated events/SSE, and exports. HTTP starts are asynchronous; synchronous starts
are rejected. [server.md](../api/server.md) documents request schemas and limits. [traffic.md](../api/traffic.md),
[reporter.md](../api/reporter.md), [adapters.md](../runtime/adapters.md), and [planner.md](../runtime/planner.md) document public
contracts and lifecycle ownership.

## Changed files (task-owned)

- Composition and common boundaries: `src/base_harness/app.py`, `src/base_harness/engine/manager.py`,
  new `src/base_harness/redaction.py`, `tests/test_architecture.py`, `tests/test_manager_operations.py`.
- Traffic/proxy: new `src/base_harness/traffic/{__init__,store,proxy}.py`,
  `src/base_harness/tools/transactions.py`, `src/base_harness/tools/builtin/{__init__,http}.py`,
  `tests/test_{traffic,proxy,traffic_integration}.py`, `docs/api/traffic.md`.
- Reporting/revalidation: new `src/base_harness/report/{reporter,revalidation}.py`,
  `tests/test_{reporter,revalidation}.py`, `docs/api/reporter.md`.
- Server/export: new `src/base_harness/server/{__init__,api}.py`,
  `src/base_harness/report/exporter.py`, `tests/test_{server,exports}.py`, `docs/api/server.md`.
- Adapters: new `src/base_harness/tools/adapters/{__init__,shell,skill,mcp}.py`,
  `tests/test_adapters.py`, `docs/runtime/adapters.md`.
- Acceptance/docs: `examples/run_backend.py` (historical; now `tests/support/backend_acceptance.py`), `tests/test_backend_e2e.py`, `docs/api/backend-example.md`,
  `docs/reviews/backend-implementation-review.md`, `docs/runtime/planner.md`, `docs/reviews/iterative-engine-report.md`.

Existing `.gitignore`, provider examples, and `examples/run_iterative.py` (historical) edits belong to other
work and were not authored by this task. The user's target Mermaid diagram is preserved verbatim;
its 15-row implementation checklist is updated with supported protocol/check boundaries and the
dated live evidence and offline leak-fix boundaries. The parent coordinator committed the baseline; no reviewer commits/pushes, remote settings changes, UI, or whole-branch merges were performed.

## Ownership and limits

Cancellation remains cooperative for model calls and arbitrary tool I/O; terminal engine status is not a claim of OS-level termination. Shell/MCP adapters own their subprocess-group cleanup, but their working directory and environment restrictions are not an OS filesystem/network sandbox. Report revision writes are atomic per file, not a multi-file transaction; one process/Manager must own each run directory. UI is intentionally excluded. No tests contact `bank.ctype.cloud` or other external targets; configured inference providers may be contacted only to drive authorized loopback fixtures.

Traffic retention and run cleanup are caller/operator responsibilities; schema version checks fail closed on incompatible databases rather than silently migrating unknown formats. HTTP proxy support excludes TLS interception/CONNECT and is opt-in for default HTTP tools. The local API is not a multi-tenant service. Raw local worker audit logs retain their existing trust boundary and are excluded from API export paths.

## Examples/prompts maintenance (2026-11-17)

Obsolete example scripts were deleted and replaced by a Korean manual with four focused stage
scripts that call the real public APIs against a user-supplied authorized target (no bundled
server, fake model or offline simulation). Real experiments are described as JSON under
`experiments/`, and system prompts moved to an authoritative root `prompts/` directory with a
loader. Earlier sections of this report that cite the removed scripts are historical evidence.

| Removed (`examples/`) | Now |
|---|---|
| `run_backend.py` | `tests/support/backend_acceptance.py` (maintainer offline acceptance CLI, opt-in `--live`) |
| `sqli_fixture.py`, `fixture_target.py` | `tests/support/sqli_fixture.py`, `tests/support/example_target.py` (test-only loopback fixtures) |
| `run_sqli_check.py`, `run_scan.py` | `tests/test_sqli_example.py`, `tests/test_scan_integration.py` |
| `run_planner.py`, `run_iterative.py` | `examples/03_planner/planner_rounds.py`; declarative: `experiments/local-baseline.json` + `run-plan` |
| `benchmark_capture.py`, `hash_artifacts.py`, `prepare_owasp.py`, `remote_model.py`, `run_day2_dataset.py`, `run_owasp.py`, `run_remote_smoke.py`, `run_sqlmap_agent.py`, `run_sqlmap_baseline.py`, `run_sqlmap_scan.py`, `summarize_day2_results.py`, `summarize_owasp.py`, `supervise_owasp.py` | removed without replacement (historical experiments; core SQLi/sqlmap/owasp tool modules in `src/` are untouched) |

New layout: `examples/01_http_tools/http_tools.py`, `02_proxy_evidence/proxy_evidence.py`,
`03_planner/planner_rounds.py`, `04_reporting/reporter_workflow.py` (manual: `examples/README.md`);
retained CLI inputs `examples/scan-plan.json`, `approvals/approvals.example.json`;
`experiments/` (`local-baseline.json`, `README.md`; runner `uv run run-plan check|run`,
console script `run-plan`); `providers/*.json` model configs; `runs/` outputs (gitignored).
Prompts: root `prompts/` (`worker/`, `planner/`, `tools/sqli/`; see [prompts/README.md](../../prompts/README.md)),
loaded via `base_harness.prompts.load_prompt`; packaged with hatchling `force-include`.

Known limitations of this maintenance:

- The worker `events.jsonl` logs model-supplied tool-call arguments (for example an `Authorization`
  header the model put in a request) unmasked. This is a library gap and was not fixed here.
- The `04_reporting` example reconstructs state from a finished run's `run-report.json` (or legacy `run.report.json`) because no
  public API reloads a finished run into `RunManager`.
- Live model/provider paths (`experiment run`, `planner_rounds.py`, `backend_acceptance.py --live`)
  were not verified; only offline tests, `--help`, `experiment check` and `--provider-preflight` apply.

검증 결과 (2026-11-17, Opus 통합 검증): `uv run pytest` 799 passed; `uv run ruff check .` 통과;
`git diff --check`와 새 파일 공백 검사 통과; README·docs·examples·experiments·prompts의 상대 링크 모두 해석됨;
`examples/0N_*/*.py --help`를 저장소 밖 cwd에서 실행해 4개 모두 성공; `uv run run-plan check
experiments/local-baseline.json` 종료 코드 0(네트워크·모델 호출 없음). 시간 예산(`docs/runtime/execution-limits.md`)은
가짜 시계 기반 결정적 테스트(`tests/test_time_budgets.py`)로만 검증했다. 실제 모델·provider를 쓰는 경로
(`experiment run`, `03_planner`, `backend_acceptance.py --live`)는 실행하지 않았다.
