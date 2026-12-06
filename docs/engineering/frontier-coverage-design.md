# Evidence coverage for recorded web assessments
작성 일시: 2026-12-06 21:14 KST (UTC+09:00)
수정 일시: 2026-12-06 21:46 KST (UTC+09:00)

The review answers “Which routes mentioned in this closed archive have baseline or assessment evidence?” Its denominator is the observed inventory in the configured target origin. The total number of routes in the application is unknown.

## 1. Architecture and ownership

The traffic writer projects masked public transactions into the source archive. The publisher registers the run's revision and termination record. An operator explicitly selects a closed SQLite archive, an experiment and a fresh destination. The top-level review opens a standalone read-only revision snapshot, validates SQLite integrity, registration and traffic identity, and binds the derivation to the published head. Approval publications use the existing approval revision verifier. A terminal legacy publication can supply a termination reason without a settlement ledger. This report does not certify the objective outcome.

The parser layer reads public records inside that snapshot. The report layer consumes plain observations and uses only the Python standard library. The composition layer writes a private derived SQLite file and publishes it only after the source snapshot has closed successfully. A fresh destination and an atomic hard link prevent concurrent reviewers from replacing each other's results.

## 2. Inventory identity and state

The unique identity consists of run, head revision, authentication context partition, normalized origin, kind, HTTP method and path template. The three kinds are `page_route`, `form_action` and `api_endpoint`. An undetermined method remains `UNKNOWN`. A masked context ID paired with a writer-issued opaque reference supplies the authenticated partition. Anonymous classification requires a tool record with a matching prepared-request digest and an anonymous caller classification. The remaining records share an explicitly unknown partition. Grouping unknowns cannot establish caller continuity.

The projection retains a run-scoped traffic sequence, public record digest, extraction rule and location for each observation. Reviewers can use the sequence in the selected archive to recover the worker and transaction and compare the public record digest. Query and form names have separate locations. The public JSON contains aggregate counts. The private SQLite projection holds normalized route names and evidence references.

| Display state | Evidence |
| --- | --- |
| Discovered | A recorded reference or request identifies the node. |
| Visited | A successful transaction supplies a baseline. Generic SPA shell markup and hash fragments alone cannot confirm navigation. A form baseline matches a recorded action, context and method. |
| Assessed | A reproducible contract sample receipt identifies the worker, transaction and record digest, or the reducer receives an explicit scoped disposition with reason and authority. |
| Blocked | The recorded HTTP status indicates a failure and a later successful baseline has not superseded it. |

The observation key includes node, sequence, event and source location. Replaying it with a different payload fails the transaction. A SQLite savepoint covers each input batch. The `coverage` view gives each identity one state, using recorded sequence order for blocks and visits. Checked, out-of-scope, non-applicable, ever-blocked and unknown-context counts can overlap. The view flags mixed dispositions. Checked observations carry an item reference and method. A single assessed template cannot establish coverage of every parameter or literal value. The archive reader brings in individually cited contract checks. Out-of-scope and non-applicable require explicit evidence at the reducer boundary. Generic skips and HTTP failures supply neither disposition.

Origin normalization lowers host casing and removes default ports. Paths preserve casing and encoded separators. Query values and pagination parameters are excluded from identity. Recognized hash routes preserve the document path and route. Declared OpenAPI path templates take precedence within the method and context. Whole-segment placeholders become `{id}`. Otherwise, UUID and 32/40/64-digit hexadecimal segments become `{id}` at any position in every kind, and bare numeric segments are grouped only immediately after the literal API collection names `items`, `records`, `objects`, `orders` and `users`. Other positions retain their literal path. Ambiguous declarations have a separate counter.

A path segment that is a sensitive *name* (`auth`, `token`, `session`, `password`) is a route name and stays in the inventory. A segment shaped like a credential *value* rejects the whole reference: a JWT prefix, a piece of 16 or more characters mixing letters and digits that is not a grouped identifier, or a segment after a sensitive name that is neither a plain lowercase word nor a grouped identifier. Earlier, every sensitive-name segment was rejected, which removed `/api/auth/*` from the inventory while JWT path segments were kept.

## 3. Passive sources

| Source | Accepted evidence and limitations |
| --- | --- |
| Recorded HTTP | Original tool and proxy transactions, redirect locations, recognized JSON link fields and supported OpenAPI paths. A redirect only mentions its destination. |
| Archived HTML | Anchors, script citations and GET/POST forms with names of associated controls. Explicit form ownership overrides nesting and can refer to a later form. Documents with an explicit base or ambiguous nested forms are skipped. |
| Archived JavaScript | A bounded subset of literal fetch calls and static hash-route properties. A hash route is resolved against a citing document. Recognized unsupported expressions increment a counter. A script citation without captured bytes stays unavailable. |

The pure adapters reuse the existing endpoint parser, URL checks, API inventory checks and JavaScript lexer. Each reference is resolved and checked against its document origin. Body extraction requires complete captured text, with a limit of 65,536 characters. Unavailable, redacted and truncated bodies have separate counters and are not parsed. A captured body in which the traffic writer masked individual values (`[masked]`, `[redacted]`, `[path]`) is still parsed and counted under `masked_value_body`; a reference that contains a marker is rejected on its own. In the archived bank run, 33 JSON responses carried one masked field each and were previously discarded whole. The parser does not execute JavaScript or fetch resources. An unfamiliar framework, transport or shell can escape recognition. The in-memory identity and citation sets grow with the archive.

## 4. Coverage at termination

The returned JSON and the derived `report.body` contain identical bytes. They include the recorded stop reason, four disjoint state counts, overlapping evidence counts and skipped inputs. An empty usable inventory reports “no usable evidence.” Inspect individual route states and follow their source locations in the derived file:

```sql
SELECT auth_context_partition, kind, method, path_template, state FROM coverage;
SELECT node, seq, location, event, status, digest, parameters FROM observation;
```

## 5. Configuration and compatibility

Add `"archive_coverage_report": {"enabled": true}` to the experiment. The flag defaults to false when absent and requires a JSON boolean. Invoke the review explicitly:

```sh
python -m base_harness.archive_coverage_review experiment.json run.sqlite3 coverage.sqlite3
```

Disabled review returns before opening either database. Source sidecars prevent standalone review. A failed integrity check leaves the destination unpublished. Use a new destination for a second review. The derived view describes captured traffic present in the closed snapshot at review time, labeled with its head revision. It is not a reconstruction of traffic as of an earlier revision.

## 6. Verification

The fixtures cover distinct contexts and methods, pagination, declared and conservative templates, successful baselines after a block, form ownership, missing scripts, dynamic expressions, generic shells, redaction, receipt replay, transaction rollback and strict configuration. A real SQLite fixture closes the archive, copies it away from its original folder, removes that folder, and checks report bytes, evidence references and the source hash. A damaged receipt fails before publication.

On Python 3.12.14, using the worktree virtual environment and the pre-existing experiment JSON files, run:

```sh
pytest -q tests/test_architecture.py tests/test_archive_coverage.py tests/test_capture_graph.py tests/test_discover_endpoints.py tests/test_api_inventory.py tests/test_experiment.py
```

Against baseline `abfb77e`, 22 coverage tests pass. The selected suite has 309 passes and the same eight failures as the baseline. Six are architecture checks and two are shipped-experiment checks involving local oracle configurations. Enumerating all module and shared-contract import violations gives the same 28 file/dependency pairs before and after. The verification used fixed records and closed archives. Independent implementation review and production archive validation remain unverified.

## 7. Live planner frontier and coverage gate

Current behavior, opt-in. `base_harness.planner.frontier` derives a live frontier from the planner's `ExplorationState` every round. Workers produce the inputs: tool activity (HTTP calls, verifier calls), captured and inventoried HTML documents, API inventory candidates, XSS input candidates and their assessments, BOLA and SQLi verifier records, findings and `record_discovery` entries. The engine accumulates them in the run state. The planner folds them into nodes keyed by authentication context (`anonymous`, or `authenticated` for a worker that logged in or received a handed-off context), HTTP method and path template. Nothing new is stored: the same state replays to the same frontier after a resume.

The live frontier is a work queue, not the evidence ledger of sections 1–4. It groups every numeric, UUID and hexadecimal segment, leaves out static assets and off-scope origins, and drops credential-shaped paths. A tool activity has no HTTP status, so a received response counts as a visit and only a policy refusal counts as blocked. The archive review stays the evidence-grade record.

With `"frontier_coverage_gate": {"enabled": true, "max_stagnant_rounds": 2, "top_k": 20}` (ranges 1–20 and 1–50, absent or `enabled: false` = off, no environment variable), the planner receives `frontier_summary`: four disjoint state counts, `unvisited` (discovered), `unassessed` (visited), the stagnant-round count and at most `top_k` remaining templates, unassessed first, then APIs and forms before pages. The raw graph never enters the prompt.

When the planner proposes `complete`, the gate checks, in order: no remaining templates (`frontier_exhausted`), `max_stagnant_rounds` consecutive completed rounds without any frontier change (`saturated`), and an exhausted intent, step or tool-call budget (`budget_exhausted`). If none holds, it rejects the completion once per round, increments `Planner.frontier_gate_overrides` and re-prompts with the top-K list. If the planner completes again in that round, the completion stands as `planner_retry_exhausted`. `abort` is never gated. Every gated terminal decision appends `frontier_coverage_gate: stop_reason=…; remaining unvisited=N unassessed=M blocked=B; stagnant_rounds=S; overrides=O` to its summary. The report exporter publishes that summary as the planner's terminal decision in the run report JSON. The gate does not change `proposed_outcome` or settlement. The effective experiment JSON records the gate and `archive_coverage_report` only when enabled.

Unverified: no live provider run has exercised the gate. The tests use scripted planners and a fake worker.
