# Backend implementation and integration review

Status: **backend implementation integrated; live multi-round acceptance incomplete**, 2026-11-17. Baseline: `d3ea043`; no commits or pushes made for this task. Historical 451-test evidence in `iterative-engine-report.md` belongs to that baseline, not this implementation.

## Scope and ownership

Implementation was distributed through Orca to Antigravity workers using the explicitly selected `gemini-pro-orchestrator-g1-pro` model. The reviewer owned common integration contracts, Manager operations, architecture checks, acceptance review, and this report. Implementation workers owned disjoint traffic/proxy, Reporter/revalidation, adapters, HTTP/export, and acceptance-example modules. App composition was assigned exclusively to the traffic worker during integration; no concurrent app writers were authorized.

Existing user changes to `.gitignore`, provider examples, `examples/run_iterative.py`, and the target diagram/checklist were preserved. Baseline working-tree patches were captured outside the repository at `/tmp/base-harness-backend-task/`.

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

## Final verification

All implementation workers settled; the reviewer then ran the complete integrated suite once:

| Command / check | Result | Exit |
|---|---|---|
| `uv run pytest -ra` | **543 passed in 32.79s**, no skips/failures | 0 |
| `uv run ruff check .` | All checks passed | 0 |
| `git diff --check` | Clean | 0 |
| `uv run python examples/run_backend.py --out-dir /tmp/harness-backend-demo` (worker evidence) | 3 rounds, 2 intents, `planner_completed`, objective completed | 0 |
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

## Actual-provider evidence and remaining acceptance gap

The configured Spark vLLM provider (`orcarouter/Qwen3.8-27B-Uncensored-FP8`) was reachable.
Earlier bounded single-round runs exercised real planner/worker HTTP requests through the proxy,
including one finding, and stopped on `max_total_intents` / `max_total_steps`. Those are evidence
of live traversal and budget enforcement, **not objective completion or iterative feedback**.

One subsequent bounded attempt allowed 3 rounds, 2 total intents, 16 total steps, and 10 total tool
calls, with an explicit discover → inspect discovered endpoint → complete objective. Run
`backend_live_f79d17cc` failed before executing any intent with
`malformed plan JSON: Expecting value: line 1 column 1 (char 0)`; `multi_round_feedback_verified=False`.
No retry/tuning loop followed. The example used documented in-memory provider overrides
(`reasoning_effort="none"`, `timeout_s=60`, `max_tokens=2048`); no provider files were changed.

Consequently **the complete requested live-provider acceptance is not achieved**. There is no known
failing offline implementation test; the unresolved validation dependency is a provider response
that satisfies the planner JSON contract across multiple rounds. A future bounded run with a
compliant configuration/provider must establish that evidence. Full observed run details and
commands are retained in [backend-example.md](backend-example.md). This report does not treat the
failed live attempt as successful completion.

## Public usage

```sh
uv run python examples/run_backend.py --out-dir /tmp/harness-backend-demo
uv run python examples/run_backend.py --live \
  --provider-file examples/providers/spark-vllm-27b.json \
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

`LocalRunServer` exposes start/list/snapshot/cancel/results/artifacts, traffic search, report update,
revalidation, paginated events/SSE, and exports. HTTP starts are asynchronous; synchronous starts
are rejected. [server.md](server.md) documents request schemas and limits. [traffic.md](traffic.md),
[reporter.md](reporter.md), [adapters.md](adapters.md), and [planner.md](planner.md) document public
contracts and lifecycle ownership.

## Changed files (task-owned)

- Composition and common boundaries: `src/base_harness/app.py`, `src/base_harness/engine/manager.py`,
  new `src/base_harness/redaction.py`, `tests/test_architecture.py`, `tests/test_manager_operations.py`.
- Traffic/proxy: new `src/base_harness/traffic/{__init__,store,proxy}.py`,
  `src/base_harness/tools/transactions.py`, `src/base_harness/tools/builtin/{__init__,http}.py`,
  `tests/test_{traffic,proxy,traffic_integration}.py`, `docs/traffic.md`.
- Reporting/revalidation: new `src/base_harness/report/{reporter,revalidation}.py`,
  `tests/test_{reporter,revalidation}.py`, `docs/reporter.md`.
- Server/export: new `src/base_harness/server/{__init__,api}.py`,
  `src/base_harness/report/exporter.py`, `tests/test_{server,exports}.py`, `docs/server.md`.
- Adapters: new `src/base_harness/tools/adapters/{__init__,shell,skill,mcp}.py`,
  `tests/test_adapters.py`, `docs/adapters.md`.
- Acceptance/docs: `examples/run_backend.py`, `tests/test_backend_e2e.py`, `docs/backend-example.md`,
  `docs/backend-implementation-review.md`, `docs/planner.md`, `docs/iterative-engine-report.md`.

Existing `.gitignore`, provider examples, and `examples/run_iterative.py` edits belong to other
work and were not authored by this task. The user's target Mermaid diagram is preserved verbatim;
its 15-row implementation checklist is updated with supported protocol/check boundaries and the
live-validation gap. No commits, pushes, remote settings changes, UI, or whole-branch merges.

## Ownership and limits

Cancellation remains cooperative for model calls and arbitrary tool I/O; terminal engine status is not a claim of OS-level termination. Shell/MCP adapters own their subprocess-group cleanup, but their working directory and environment restrictions are not an OS filesystem/network sandbox. Report revision writes are atomic per file, not a multi-file transaction; one process/Manager must own each run directory. UI is intentionally excluded. No tests contact `bank.ctype.cloud` or other external targets; configured inference providers may be contacted only to drive authorized loopback fixtures.

Traffic retention and run cleanup are caller/operator responsibilities; schema version checks fail closed on incompatible databases rather than silently migrating unknown formats. HTTP proxy support excludes TLS interception/CONNECT and is opt-in for default HTTP tools. The local API is not a multi-tenant service. Raw local worker audit logs retain their existing trust boundary and are excluded from API export paths.
