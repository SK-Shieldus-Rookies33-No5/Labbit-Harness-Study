# Backend implementation and integration review

Status: **live multi-round traversal verified; observed leak fixed and verified offline**, 2026-11-17. Baseline: `d3ea043`. The coordinator subsequently committed the integrated backend in six feature commits (`0b0ac14`, `d2567c5`, `e46df28`, `01d66ea`, `dec61cb`, `841ecee`); this reviewer made no commits or pushes. Historical 451-test evidence in `iterative-engine-report.md` belongs to that baseline, not this implementation.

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

## Initial integration verification (historical 543-test baseline)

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
editing provider files. Detailed safe evidence is in [backend-example.md](backend-example.md).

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
`src/base_harness/planner/iterative.py`, `src/base_harness/tools/builtin/http.py`,
`tests/test_{http_tools,model,planner,backend_e2e}.py`, `examples/run_backend.py`,
`docs/backend-example.md`, and reviewer updates to `docs/backend-implementation-review.md`,
`docs/iterative-engine-report.md`, and `docs/planner.md`. Unrelated working-tree edits remain excluded.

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
dated live evidence and offline leak-fix boundaries. The parent coordinator committed the baseline; no reviewer commits/pushes, remote settings changes, UI, or whole-branch merges were performed.

## Ownership and limits

Cancellation remains cooperative for model calls and arbitrary tool I/O; terminal engine status is not a claim of OS-level termination. Shell/MCP adapters own their subprocess-group cleanup, but their working directory and environment restrictions are not an OS filesystem/network sandbox. Report revision writes are atomic per file, not a multi-file transaction; one process/Manager must own each run directory. UI is intentionally excluded. No tests contact `bank.ctype.cloud` or other external targets; configured inference providers may be contacted only to drive authorized loopback fixtures.

Traffic retention and run cleanup are caller/operator responsibilities; schema version checks fail closed on incompatible databases rather than silently migrating unknown formats. HTTP proxy support excludes TLS interception/CONNECT and is opt-in for default HTTP tools. The local API is not a multi-tenant service. Raw local worker audit logs retain their existing trust boundary and are excluded from API export paths.
