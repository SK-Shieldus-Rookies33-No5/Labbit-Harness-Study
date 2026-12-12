# Iter43 Architecture RFC, revision 6: bounded inventory output and a correct discovery record

- Baseline: `base-harness` `HEAD = 73027f7` (worktree `e2e-auth-reuse`, branch `ctype-lab/iter43b-enh06-rfc`, clean). `main` is `f28174c`: three later commits (`78582e5`, `c6a869f`, `f28174c`) that add known-issues rows and provider presets and touch no file named here. Every `file:line` introduced by this revision was read at `73027f7`; section 13 says which carried citations were read again.
- Status: **design only**. No repository file was modified, no test was run, no provider or target was contacted. Design and implementation are reviewed separately (`AGENTS.md`); approval of this document does not approve an implementation.
- Review input: Astra 6.2's re-review of revision 3 (`task_fdbd5ecfaa6c`, `ctx_d436f936c2dc`, DESIGN BLOCK, five numbered points) and, for section 8, its review of ENH-06 revision 2 (`task_e426ab193195`, `ctx_14ee3e1a8ab0`). The task records hold a summary only; the complete note was read from the reviewer's own session record. Appendix A maps each point to a section.
- Revision 5 answers Astra 6.3's joint design review of revision 4 and of ENH-06 revision 3 (`task_4be08a2b68b9`, `ctx_82c79edeb442`; DESIGN BLOCK for both documents, with the joint contract, the ownership table, the restore order and the manager's lock order passed). Three of its points concern this document, and Appendix D maps them. The review was made at `8d60948`, which has Iter44 merged, and every `file:line` introduced by revision 5 was read there. Under `src/base_harness` only `judge_cli.py`, `loop/agent_loop.py` and `model/openai_compat.py` differ between `73027f7` and `8d60948` (`git diff --stat`), so every other file cited here has the same lines at both commits.
- Revision 6 answers Astra 6.3's joint sign-off review of revision 5 and of ENH-06 revision 4 (`task_ae023b065ff7`, `ctx_d5b608f74a17`). The review confirmed the six edits of the two revisions at `3ccaec9` and J-1 to J-8 as byte-identical, and blocked each document on one point. The point for this document is the planner trace that the jobs UI serves to a run's owner, and Appendix E maps it. Every `file:line` introduced by revision 6 was read at `3ccaec9`. Between `8d60948` and `3ccaec9` nine files under `src/base_harness` differ (`git diff --stat`): `app.py`, `engine/manager.py`, `loop/agent_loop.py`, `redaction.py`, `report/credentials.py`, `report/reporter.py`, `run_db.py`, `settlement.py` and `tools/builtin/common/browser_e2e_discover.py`. `ui_jobs.py`, `ui_node_trace.py` and `engine/runtime.py` are not among them. Citations that earlier revisions made in the nine files were not read again (section 13).
- Written together with ENH-06 revision 5. Section 8.5 is a joint contract whose text is byte-identical in both documents. J-3 to J-8 are the text the review passed, unchanged. J-1 and J-2 change in this revision, by one clause, three rows and one new row: the trace edit touches `ui_node_trace.py` and one method of `ui_jobs.py`, and ENH-06 revision 5 adds one statement to `engine/runtime.py`. The change is the same in both documents.
- Unchanged from revision 3: sections 1.1, 2.4, 3.1, 3.2, 3.4, 4.2, 4.4, 6.3 and 7. Section 0 says what changed elsewhere.
- Changed in revision 5, and nothing else: 2.1 (the paragraph "Across normalization"), 2.2 (the bound paragraph), 2.3 (one sentence), 3.3 (handoff H7, the public projection, the seal, decision events), 6.2 (rule D outside the planner request), the matching rows of 4.1, 4.3, 5, 8.1 to 8.4 and 10, tests 0-1, A-8, C-8 and C-14, S-24 to S-27, decision 12.15, section 13 and Appendix D.
- Changed in revision 6, and nothing else: 6.2 (the paragraphs under "Rule D in the planner trace"), one row each in 4.1, 4.3 and 10 and one item under "Not guaranteed", the entries of 8.1 to 8.4 that name ENH-06's revision and the two files, J-1 and J-2 of 8.5, test C-14, S-28, the two revision numbers in decision 12.11, section 13 and Appendix E.

## 0. Summary for the coordinator

**Revision 6.** The joint sign-off review confirmed the six edits of revision 5 and of ENH-06 revision 4 and blocked this document on one point. Revision 6 closes it and changes nothing else.

| Review point | What was wrong in revision 5 | Resolution | Where |
|---|---|---|---|
| The planner trace | Rule D covered the public state, the `planner_decision` event and the result's `error`. The node trace that the jobs UI serves to a run's owner builds its planner turns from the private exchange database and returned each decision as the model wrote it. A `summary` or `stop_reason` that every other surface withheld could be read in `turns[].content`. | The trace does not decide again. When the run's public state reports a withheld discovery, or cannot be read, a planner turn shows a closed projection of the decision, and in it a decision text only where the public state shows the same text. Otherwise the trace keeps its bytes. | 6.2, 4.1, 10, C-14 |

Revision 5's summary follows unchanged.

**Revision 5.** The joint review of revision 4 passed the joint contract and blocked on three points of this document. Revision 5 closes them and changes nothing else.

| Review point | What was wrong in revision 4 | Resolution | Where |
|---|---|---|---|
| 1. `endpoints` optional | The page check accepted a document without `endpoints`. Masking is literal, so a known secret equal to that key renames it, and the page passed with no rows, against test A-8 (c). | `endpoints` is required in every listing form, and every structural key is closed: an unknown key or a missing required key gives the overflow document. | 2.2, 2.3, A-8 |
| 2. `ABORT` text | The seal withheld every discovery of a failed run, but the aborting decision's `summary` and `stop_reason` stayed in the public decisions, and one of them became the result's `error` and the `error` of `engine_run_finished`. A planner that quoted a released value published it there. | Rule D of 6.2 now also governs public text: the public decisions, the `planner_decision` event and the sealed `error`. Under the failure projection every record counts as unreleased. | 3.3, 6.2, C-8, C-14 |
| 3. Result bounds and normalization | A handler's bound was declared on `ToolOutput`. `_normalise` builds the result from a fixed list of fields, so the bound never reached the rule. | The bound travels beside the result to `execute`; the rule measures the final text once, after normalization and masking; results the executor makes itself are stated as unbounded. | 2.1, 0-1 |

Revision 4's summary follows unchanged.

Revision 3 put one host policy in front of every release. The re-review found places where the policy's answer was out of date by the time it was used, was asked about the wrong unit, or did not reach an output at all. Revision 4 closes them and adds no feature.

| Review point | What was wrong in revision 3 | Resolution | Where |
|---|---|---|---|
| 1. Handled failure | Only an exception that left the engine stripped discoveries. A planner abort or a failed worker returns `FAILED` through the ordinary path, which published the state, the artifacts and a last status snapshot with the normal projection. | The engine seals once per run. One sealed decision feeds the result state, the result artifacts and the last snapshot. It is the failure projection when the run ended `FAILED`, when it ended by exception, or when the seal could not verify coverage. `engine/manager.py` is not edited. | 3.3 (Seal) |
| 1. Decision memory keyed by ID | An ID covers kind and value only. Two workers can record different notes and sources under one ID, and a clean decision for one authorized the other. | Decisions are remembered per complete record. An ID is released only when every admitted record that carries it is released. A worker that repeats an ID with another note or source is refused instead of being answered "recorded". | 3.3 |
| 1. Stale snapshots and prebuilt worker text | The observer callback ran after the lock was released and the manager installed whatever arrived last. Worker text was built before the dispatch pause and delivered later. Section 13 cited the wrong lock for H1. | Snapshots are numbered when built and installed in that order by one engine-side observer; nothing is installed after the seal. Discovery items are built at delivery, immediately before the worker is started. The citation is corrected. | 3.3, 13 |
| 1. `kind` copied before validation | The public `TOOL_CALL` record kept the submitted `kind`, which can be any text. | The record shows a member of `DISCOVERY_KINDS` or the fixed text `<invalid>`. | 3.3 |
| 2. Planner request | The rule searched for the whole stored value, but the planner is shown 300 chars. A record that was never released could match an earlier summary without moving the withdrawal counter, so a continued round kept the raw assistant message. | The needle is the text the planner was shown, plus the note. A round is continued only when the withdrawal counter **and** the set of matching decisions are those of its base. Tests read the messages the client received. | 6.2 |
| 3. Output bounds | The cap was compared in chars while the bound was promised in bytes. A page that fits can still be broken by literal masking. A lookup failure of `http_extract` returned before any bound and listed every local transaction ID. The executor masks after the handler's cut. | One unit, UTF-8 bytes. After the executor's masking a bounded result must be unchanged by that masking, pass the tool's shape check and fit; otherwise the overflow constant is emitted. For `http_extract` the cut is made by that rule, after the last masking, on success, on extraction errors and on lookup failures, which list at most 20 IDs. | 2.1, 2.2, 5 |
| 4. Ownership and order | Section 8 was written against ENH-06 revision 1. The two designs disagreed on the checkpoint order, on what a checkpoint holds, and on four files. | One joint contract, identical in both RFCs: merge order, owners per file, checkpoint order, what is stored, restore order, interface and one shared test. | 8 |

What Iter43 builds:

| Slice | Purpose | Change in revision 4 |
|---|---|---|
| **E** | Offline measurement script over recorded runs | Also counts sealed outcomes and the cause of each planner snapshot. |
| **0** | Shared contract edits, one owner | `PublicBound` gains `validate`; a result can carry its own bound; every size in bytes; `run_secret_coverage` returns a record ENH-06 also uses. |
| **A** | `run_api_inventory` and `api_inventory` never overflow | A shape check after masking. |
| **C** | The discovery record is correct: one canonical value and ID, one admission, one release rule | Record-level decisions, the seal, ordered snapshots, items built at delivery, the release stamp. No edit to `engine/manager.py`. |
| **B-fix** | `http_extract part=json` stops cutting silently | The cut moves into the executor rule; lookup failures are bounded. Now depends on slice 0. |

What Iter43 no longer builds, and why (contracts for a later proposal are in 7):

| Removed | Reason |
|---|---|
| Capture handles in `run_api_inventory`, producer denylist, slice W | Disclosure of another worker's transaction ID is decided by `disclose_prior_intent` from a verified snapshot, the executed attempt, both profiles, private inputs, the identity grant, the pointer-kind grant and per-pointer exclusion (`intent_context.py:2205-2261, 1837`). A round-start denylist reproduces none of that and admits a producer it has not listed. No independent grant authorizes the widening. |
| `run_notes` | The only existing authority for discovery text to reach a worker is the planner's routing (`discovery_ids`, at most 10). A pull tool widens that to every worker with no grant, and there is no measured demand: 39 of 48 discoveries were already followed through routing. |
| Kinds `auth` and `dead_end`, host `status`, attribute merge | A 2xx proves neither a principal nor where a token is stored; a 401, 403 or 404 holds for one request, origin, account and time. A row-level `verified` and a "verified wins, latest attribute wins" merge let one source's verification cover another source's fields. The host already records what these kinds wanted: `run_api_inventory` rows carry `observed_statuses` per method and path, and Iter42 Slice 2 publishes login contexts host-side. |
| `ToolOutput.internal_content` as a general channel | The in-process channel stays restricted to its one trusted producer with its explicit overflow failure (`executor.py:167-173`, `app.py:4751-4793`). |
| `http_extract` `patterns`, `part=summary`, `part=definition` | Deferred. The call-saving figures are upper bounds and the cross-worker figures count attempts, not confirmed reads (1.1). |
| Compaction policy for inventory pages | A page is now at most 16,000 bytes and standard compaction already handles it; a structured policy risks the fallback at `context_compaction.py:440-458` for no measured gain. |
| Tool-catalog ceiling increase | The cited test measures the planner's system text with worker schemas omitted (`tests/test_planner_worker_tool_catalog.py:36, 40`). Iter43 adds one optional argument to one worker tool and raises nothing. |
| In-memory overflow store (revision 1, 2.5) | Not designed further. A cut frequency is a reason to review, not an authorization. |

Decisions needed from you are in section 12. Four change observable behaviour: discoveries are not released while the run's secret coverage is unverified (12.2), a run that ends `FAILED` or by exception publishes no discovery (12.3), a value that a public sanitizer would rewrite, such as a bare `/etc/...` path, is refused at recording time (12.4), and a repeated ID with a different note or source is refused (12.13). Revision 5 adds a fifth: public decision text and a result's `error` that quote an unreleased record read `[withheld]` (12.15).

---

## 1. Evidence

### 1.1 Measurements, with definitions

"Reproduced" means the reviewer's independent count on the same archives matched. Where it differed, both numbers and the definition are given; slice E adopts the definitions in this table.

| Measure | Opus 2837db70 | Qwen 27b5430f | Status |
|---|---|---|---|
| Workers / tool calls | 61 / 598 | 135 / 944 | Reproduced |
| Results cut by the executor at 20,000 chars | 2 (`api_inventory`, `run_api_inventory`) | 2 (same tools) | Reproduced |
| Tool calls with a status other than OK | 48 (8.0%) | 285 (30.2%) | Reproduced |
| `http_extract` calls | 132 | 123 | Reproduced |
| …on the worker's own capture of a body ≥ 200 KB | 71 | 50 | Reproduced |
| …naming a transaction the worker did not capture (**attempts**) | 59 | 53 | Revision 1 called these reads. They are attempts. |
| …whose result carries the read-only reference label (**confirmed reference reads**) | 44 | 43 | Reviewer's count |
| GETs of the one 427,510-byte bundle / distinct workers | 9 / 9 | 9 / 9 | Reproduced |
| Bytes of those 9 rows / all rows, `length(CAST(record_json AS BLOB))` over `traffic_entries` | 3,993,238 / 9,064,459 (44.1%) | 3,993,310 / 5,493,003 (72.7%) | Reviewer's figures replace revision 1's 43% and 70%, which named no unit |
| Worker `model_response` events with a nonempty `tool_calls`, exactly one call / all | not recounted (revision 1: 169 / 286) | 588 / 743 (revision 1: 586 / 741; all 878 responses is a different denominator) | Definition fixed here |
| Fields actually cut in the last planner request | 1 discovery value | 5 discovery values, 6 `incomplete_work.detail`, 1 `failed_candidates.detail` | Reproduced |
| Lineage `test_matrix` rows (cap 150) / `blockers` rows (cap 40) | 6 / 1 | 5 / 3 | Reproduced |
| Worker views of at least 1,900 bytes / all; maximum (cap 2,048) | 15 / 53; 2,044 | 44 / 228; 2,036 | Reproduced. These are near-cap counts; recorded omissions also include per-kind selection before the byte cap. |
| Published discoveries whose stored value is a 240-char prefix plus suffix and whose stored ID differs from the ID in the tool reply | 1 | 5 | Confirmed by joining replies to published records by owner, source call and kind |

Not established by these logs: that a worker later tried to follow an ID the run did not hold; that the absence of a handle in `cached_scripts` rows (URL, size and candidate count only, `run_api_inventory.py:352-357`) caused the nine bundle GETs; any projected saving or cache hit rate.

### 1.2 What the code does at 73027f7

- **Executor cut.** `DefaultToolExecutor.execute` masks known secrets (`tools/executor.py:159-163`), keeps the complete `api_inventory` document in `internal_content` for in-process aggregation or sets `internal_content_overflow` above 2,000,000 chars (`:167-173`), then cuts `content` at `ToolLimits.public_output_chars` (20,000 unless `HARNESS_MAX_TOOL_OUTPUT_CHARS` is set; `config.py:439-444, 819`) and appends `[truncated: N chars dropped]` (`:174-178`). The result is not valid JSON.
- **What a cut result is.** Revision 1 said a cut result is refused as evidence. That is wrong. An OK result that is not a finding and not synthetic enters `evidence_ids` and `evidence_tool_names` whether or not it was cut; only `successful_tool_names` requires `not result.truncated` (`loop/agent_loop.py:868-878`). So a cut result can anchor a discovery or be cited by a finding; it cannot satisfy the attestation paths that read `successful_tool_names`.
- **Why the inventories overflow.** `run_api_inventory` serializes with `indent=2`, puts `endpoints` last, defaults to 150 rows and cannot continue after the last row shown (`run_api_inventory.py:170, 442-473`). Its script arrays and per-row `query_params` are unbounded. `api_inventory` puts `endpoints` first and `truncated`, `analysis_status`, `issues` after them, followed by six fixed sentences (`api_inventory.py:387-421`), with up to 50 `next_fetches` and two ID lists of up to 500 entries. A head cut removes the status fields.
- **Unbounded retention in the inventory tool.** `js_parse_cache` and `snapshot_cache` are plain dictionaries in the tool closure with no eviction and no cleanup at run close (`run_api_inventory.py:143-149, 397-398`).
- **Discoveries today.** `record_discovery` accepts a one-line value of up to 2,000 chars and replies with an ID hashed over that value (`common/discoveries.py:14-48`, `types.py:1695-1698`). The run keeps something else: `_summarize_worker` rebuilds the arguments from the sink's display records (`app.py:6359-6366`), which were masked and cut to 240 chars for the UI (`app.py:4851`, `types.py:977-984`), and `_worker_discoveries` hashes that (`app.py:6203-6240`).
- **Who reads a discovery.** The planner gets `value` directly, notes withheld (`planner/iterative.py:1857-1886`). A routed worker gets value and note in its first message inside the prerequisite fence, masked and capped at 4,096 chars per item (`engine/runtime.py:290-352`, `app.py:4903-4918`). The public report carries the record (`verdict_tiers.py:1282-1292` lists `discoveries` in `PUBLIC_SUMMARY_FIELDS`) after `sanitize_output` (`report/reporter.py:773`). The run graph labels a node with kind and value (`engine/run_state.py:762-769`). Lineage carries IDs only (`intent_context.py:1493-1507`). None of these readers consults the run secret index.
- **Arguments are logged before the handler runs.** `TOOL_CALL` is emitted before execution (`agent_loop.py:826-832`); the sink writes it to the worker's JSONL after known-secret masking and before the UI cut (`app.py:4803-4830`), and the JSONL writer applies `projected_arguments` and `sanitize_output` (`audit/jsonl.py:44-53`). A handler refusal therefore cannot keep an argument out of that log.
- **The secret index.** `run_text_contains_secret(run_id, text)` is keyed by the planner run ID, returns `False` when no index exists for that ID, `None` for a miss under a coverage gap or a text over 8,192 chars (`tools/transactions.py:302-316`). The index holds keyed fingerprints, not values (`tools/secret_index.py:48-112`), and is discarded when the run closes (`app.py:3035, 3742`). The lineage layer already wraps it in a fail-closed rule: `ExclusionState.excluded` treats anything other than `False` as excluded (`intent_context.py:893-903`), built by the host with the engine's run ID (`app.py:3887-3897`).
- **Planner conversation (Iter42 Slice 3, landed).** A continued round sends the previous round's messages, its decision and a change list (`planner/round_session.py:283-327`). The state is sent whole again when a `guidance` value disappears (`REVOCABLE`, `:94, 387-388`), when a host brief is withdrawn (`:305`), and in the cases listed at `:16-31`. Nothing resets it when a previously shown data value is withdrawn: the value stays in the earlier snapshot message and in any decision that quoted it.

Confirmed at `73027f7` after the re-review named them:

- **Coverage has two halves.** The lineage probe and its epoch read the in-memory index only (`tools/transactions.py:302-322`, `app.py:3887-3897`). Both inventory tools also compare the durable capture count with the indexed count and withhold on a difference or a failed read (`run_api_inventory.py:106-137`, `api_inventory.py:201-225`; deny and allow pair at `tests/test_run_api_inventory.py:139-170`). The two copies are the same code. A tool capture updates the durable store and the index under one lock (`transactions.py:558-637`); a proxy capture is written first and indexed afterwards (`:340-350`), so a difference can be momentary.
- **A summary is public before any round boundary.** `acc.record_summary` (`engine/runtime.py:3895`) stores the summary and adds its graph nodes, which are written once (`engine/run_state.py:436-439, 762-772`). The next `notify_state` gives `acc.build_public_state()` to the observer (`runtime.py:843-851`), and the manager keeps it as `entry.state` (`engine/manager.py:942-952`). `notify_state` is called from more than thirty places.
- **The call is public before the handler runs.** The sink turns the `TOOL_CALL` arguments into a display record cut at 240 chars and hands it to its callback (`app.py:4851-4859`), which the engine emits as a public worker event (`runtime.py:3719-3737`). The result preview goes the same way (`app.py:4839-4849`) and becomes `tool_activities[].preview` (`app.py:6394-6401`), a public summary field (`verdict_tiers.py:1284`). For `record_discovery` these hold the value, the note and the ID.
- **Result artifacts are a second public copy.** `worker_artifacts=acc.public_worker_artifacts()` (`runtime.py:2605`, `run_state.py:1185-1202`) is served through `public_artifacts_view` (`verdict_tiers.py:1399-1412`, `server/api.py:257`) with `summary.discoveries` inside.
- **Order at the end of a run.** A normal run builds and publishes its result inside `engine.run` (`runtime.py:2595-2605, 2695-2696`); the index is cleared afterwards (`app.py:4059-4061, 3742`). On an exception the index is already cleared when the manager builds a result from the cached `entry.state` and publishes it (`manager.py:1077-1138`).
- **Masking runs after the handler.** `mask_known_secrets` replaces each configured literal, of any length, with the 8-char `[masked]` (`tools/executor.py:159-163`, `redaction.py:47, 495-507`). A size measured by a handler is not the emitted size.
- **The routed envelope can break.** The discovery item is serialized and then cut at 4,096 chars with a suffix (`runtime.py:294-304, 336-349`). A valid 2,000-char value of quote characters serializes to 4,000 chars, so the cut lands inside the JSON.
- **`http_extract` composes its result outside `_extract`.** The reference label and the masking are added in the handler (`common/http.py:1109-1117, 1203-1213`). `pointer` has no length limit (`:1145`) and is quoted back in the error (`tools/transactions.py:90, 99`).
- **Planner readers of discovery values** besides `_planner_discoveries`: `planner/frontier.py:426-428` and `planner/input_queue.py:413-415`. A planner item lists every follower and the source call ID without a limit (`planner/iterative.py:1875-1877`, `types.py:1989-1996`).
- **Evidence membership is derived twice**: in the loop (`loop/agent_loop.py:869-870`) and again for the summary (`app.py:6404-6405`).
- **A public sanitizer rewrites some values.** `sanitize_output` replaces a text that starts like a local path (`/etc/`, `/var/`, `/home/`, `/tmp/`, `C:\`, …) with `[path]` (`redaction.py:72-75, 1247-1253`). It runs on the report (`report/reporter.py:773`), the result API (`server/api.py:257`) and the routed prerequisite (`runtime.py:298`), not on planner input.

Confirmed at `73027f7` for revision 4:

- **A handled failure publishes through the ordinary path.** `PLANNER_ABORTED` sets `FAILED` and leaves the loop (`engine/runtime.py:1577-1582`); so does a failed worker (`:2308-2313`) and a lineage fault (`:1173-1177`). All three reach `state=acc.build_public_state()` and `worker_artifacts=acc.public_worker_artifacts()` (`:2602, 2605`), `publish_result` (`:2695-2696`) and the last `notify_state()` (`:2720`). The manager then copies the result's state into its entry (`engine/manager.py:1066-1067`).
- **An ID is not a record.** `discovery_id` hashes kind and value (`types.py:1695-1698`). `note` and the three source fields are separate (`:1711-1714`). Today `_worker_discoveries` keeps a worker's first record per ID and drops a later one without telling the worker (`app.py:6227-6229`).
- **Snapshots are delivered outside the lock.** `notify_state` builds under `state_lock` and calls the observer after releasing it (`runtime.py:845-851`); the manager's callback assigns unconditionally (`manager.py:948-952`). Two threads can therefore install in the opposite order to the one they built in. `emit` avoids this for events by calling its callback under `event_lock` (`:799-826`).
- **Worker text is built early and delivered late.** Prerequisites are built when the wave is prepared (`:2281-2296`), before the dispatch pause (`:2298`), and read from that mapping when a worker is started (`:3744-3748`), which for a worker waiting in the pool can be much later. A worker also parks at its own step boundary (`loop/agent_loop.py:336-345`).
- **H1 is called with no engine lock held.** `acc.record_summary` is called in the per-item loop after the wave (`runtime.py:3862-3895`). The `round_lock` block ends at `:3849`.
- **The call event precedes validation.** `TOOL_CALL` carries `call.arguments` as parsed (`agent_loop.py:826-832`); the executor validates them afterwards (`tools/executor.py:199-202`).
- **A continued planner round re-sends the model's own text.** It is `[*base.transcript, update]` (`planner/round_session.py:319`), and the base transcript ends with the accepted decision as the model wrote it (`:355-359`). The conditions for continuing (`:298-306`) know nothing about discoveries.
- **Masking is literal replacement.** `mask_known_secrets` replaces each secret wherever it occurs (`redaction.py:503-507`), also inside a number, a JSON literal or a key. The executor's cap is compared in chars (`executor.py:174-175`).
- **`http_extract` has a return path outside its formatter.** A lookup failure returns at `common/http.py:1105`, before the label and the handler's masking, with a message that lists every transaction ID the worker holds (`:1195-1196`). `_stored_record` has two other callers (`:1431, 1439`). The handler masks with the record's display secrets (`:1110-1117`) and the executor masks again with its own list (`executor.py:159-163`).

---

## 2. Slice A: inventory output that never overflows

### 2.1 One emission rule (slice 0)

New optional field `ToolSpec.public_bound: PublicBound | None = None`, never serialized (precedent `resolve_arguments`, `types.py:299-303`). A handler may also attach a bound to one result, `ToolOutput.public_bound`; it takes precedence for that result, and `http_extract` uses it (5). The field restricts what leaves the host. It is not a content channel like `internal_content`. `PublicBound` is a frozen record:

| Field | Meaning |
|---|---|
| `max_bytes: int` | Bound on the whole emitted text, in UTF-8 bytes |
| `overflow: str` | Constant text emitted instead. At most 512 bytes, with no value from any call |
| `project: Optional[Callable[[str], str]]` | Optional rewrite of the masked text: a cut or a re-serialization |
| `validate: Optional[Callable[[str], bool]]` | Optional shape check of the text about to be emitted |

**Unit.** Every size in this rule is the UTF-8 byte length of the complete text. The effective bound of a result is `B = min(max_bytes, cap)`, where `cap` is the number configured as `ToolLimits.public_output_chars` (`config.py:439-444, 819`), read as bytes for a bounded result. A text of at most `B` bytes has at most `B` chars, so the generic cut that follows, which counts chars (`executor.py:174-178`), cannot fire on it. Revision 3 compared chars with the cap while promising `min(max_bytes, cap)`.

**Rule.** For a non-synthetic result with a bound (the spec's bound for an OK result, the result's own bound for any status) `DefaultToolExecutor.execute` does this after its masking (`:159-163`) and after the internal copy (`:167-173`):

1. *Project.* `text = project(content)` when a projection is declared, else `content`.
2. *Stable under masking.* `mask_known_secrets(text, secrets) == text`, with the secret list the masking above used.
3. *Shape.* `validate(text)` is true, when a check is declared.
4. *Size.* `len(text.encode("utf-8")) <= B`.
5. If a step fails or raises, `text = overflow`. `text` becomes the content and `truncated` stays false.

The order is the point. Every cut is made in step 1, after the last masking, so a cut cannot keep the first half of a secret whose second half it removed. Step 2 then shows that the text about to leave contains no literal the masking would still replace, which also catches a projection that joined two pieces into a new occurrence and a replacement that itself contains a secret.

**Across normalization.** The handler's return value is not the result. `_normalise` turns a `ToolOutput` into a `ToolResult` by naming the fields it copies (`executor.py:339-369`), and the rule runs afterwards, in `execute`. A field that is not named there does not arrive. Revision 4 put the result's own bound on `ToolOutput` and was silent about that step, so the bound of `http_extract` would have been dropped and its results would have met the generic cut in chars. The path is now part of the rule:

1. *The bound travels beside the result.* `_normalise` returns the pair `(result, bound)`, where `bound` is `ToolOutput.public_bound`, in both branches that keep the handler's content: the ordinary result of either status (`:354-365`) and the `BLOCKED` result of a self-authorizing handler (`:348-350`). `_execute` hands the pair to `execute`. The pair is private to `tools/executor.py`. `ToolResult` gains no field, so nothing new can be serialized, logged or shown to a model.
2. *Which bound applies.* The result's own bound when the pair carries one, for any status. Otherwise the spec's bound, for an OK result whose `dispatched_spec` is set (`:313-315`), which is how the executor already marks a result that a handler really returned.
3. *Measured once, on the final text.* Steps 1 to 5 run in `execute` only, on the content of the normalized result, after the masking of `:159-163`. A handler may fit its text first, as `run_api_inventory` does, but that measurement is not the guarantee: step 4 measures the UTF-8 bytes of the text that is about to be emitted. After the rule `execute` writes that text into `content` and does not change it again. The generic cut cannot fire on it (*Unit*), and the last `replace` sets `truncated` and `duration_ms` only (`:179-184`). So nothing between the handler's return and the emitted result can lengthen a bounded text past `B` unseen: not the change of status, not the masking, not the projection.
4. *No early exit around the rule.* The return for a `PrivateTextCatalog` (`:164-166`) is taken only for a result with no bound of either kind. A bounded result always reaches the rule.
5. *Results the executor makes itself are not bounded results.* When a handler raises, times out or returns a wrong type there is no output to carry a bound, and the content is the executor's own text (`:156-157`, `:308`, `:343-344`, `:366-368`). The same holds for schema, unknown-tool and policy results. They keep the generic cut in chars, as today, and the statement below does not cover them. S-20 proposes a bound for them.

`overflow` is a constant of the tool and is emitted as written. Registration, and the construction of a result's own bound, fail when the constant exceeds 512 bytes or does not pass the bound's own `validate`. There is no path back to the legacy cut. The result:

> For every cap of at least 512, the public content of a bounded result is either a text that passed steps 2 to 4, of at most `min(max_bytes, cap)` bytes, or the overflow constant, and `truncated` is false. Below 512 the executor's cut can apply to the result as to any other, with `truncated=True`.

The configuration has no lower limit for `HARNESS_MAX_TOOL_OUTPUT_CHARS` today (`config.py:819-821`); S-13 proposes one.

### 2.2 `run_api_inventory`, output version 2

```json
{"v":2,"origin":"https://bank.example","analysis_status":"completed","issues":[],
 "summary":{"scanned_transactions":714,"total_endpoints":212,"visited_endpoints":96,
            "unvisited_endpoints":116,"matched_endpoints":212,"shown":88,
            "cached_script_count":1,"unfetched_script_count":0,"scripts_omitted":0,
            "secret_withheld":0,"oversize_rows_omitted":0,"truncated":true},
 "page":{"generation":"g3f9c2a11d0e4","next":"g3f9c2a11d0e4:88","complete":false,"superseded":false},
 "scan_truncated":false,
 "cached_scripts":[{"url":"https://bank.example/assets/index-x.js","bytes":427510,"extracted_candidates":181}],
 "unfetched_scripts":[],
 "endpoints":[{"method":"GET","path":"/api/accounts","query_params":["page"],
               "observed_statuses":[200,401],"visited":true,"sources":["http","js_bundle"]}],
 "note":"…"}
```

Compact separators, `ensure_ascii=False`, status before rows. No row gains a transaction ID or a worker ID.

**Bound.** The tool declares `PublicBound(max_bytes=16_000, overflow=…, validate=is_inventory_page_v2)` with no projection. The handler fits its page to 16,000 UTF-8 bytes measured on the final string; rule 2.1 then checks the masked text. `is_inventory_page_v2` parses the text and requires a JSON object with `v == 2`, an `analysis_status` of `completed` or `partial`, an `issues` array and a `page` object with the keys `next` and `complete`. Two further requirements are new in revision 5:

- **`endpoints` is required.** Every document this tool emits carries an `endpoints` array of objects. The withheld document carries the empty array, as it does today (`run_api_inventory.py:201`). The only documents without the key are the two fixed ones below, and the check recognises each by a literal flag and then holds it to its exact key set: the expired document (`page.expired` is `true`; top-level keys `v, origin, analysis_status, issues, page`) and the overflow document (`page.overflow` is `true`; top-level keys `v, analysis_status, issues, page`). Revision 4 said "when present", which let a page pass with no rows.
- **Structural keys are closed.** At the top level, in `summary`, in `page`, in an endpoint row and in a script row, every key must be on the fixed list for that object, and every key that the form requires must be there. The lists are constants of the tool and sit next to the code that writes the document; A-8 (e) compares them with what the handler writes. Values are not constrained beyond the types named here: a mask inside a string value is the masking doing its work.

The check is mandatory because masking is literal replacement on the serialized text (`redaction.py:503-507`) and cannot tell a key from a value. A known secret equal to `200` turns `[200,401]` into `[[masked],401]`, which is not JSON. One equal to `endpoints` renames the key to `[masked]`, and one equal to a fragment of it gives `[masked]points`: the text is still valid JSON. Under the closed lists the renamed key is unknown and the required key is missing, and either alone fails the check. The same holds for `page`, `next`, `summary` and the row keys. No listed key contains the mask token, so a masked key is never a listed one, and masking cannot produce the flag of a fixed document, because it only ever inserts the mask token. All these texts still fit the byte bound, and all now give the overflow document. The construction:

1. *Head*: every key except `endpoints`. `issues` holds only the existing host sentences. `note` is one fixed string. Script rows are added in URL order while the head stays at or under 8,000 bytes; a script URL over 200 bytes is never shown; what is not shown is counted in `scripts_omitted`. Script arrays appear on the first page only. If the head without any script row is over 8,000 bytes, which needs an origin of several kilobytes, the handler returns the overflow document.
2. *Rows*: in the existing order (path, then method; `run_api_inventory.py:386`). A row holds at most 20 `query_params` of at most 64 bytes each and at most 8 `observed_statuses`; a row that lost anything carries `"row_cut":true`. A row whose serialization exceeds 2,400 bytes is not kept and adds one to `oversize_rows_omitted`. Rows are added while the document stays at or under 16,000 bytes and the page holds at most `max_results` rows.
3. *Progress*: a head of at most 8,000 bytes leaves room for at least three maximal rows, so a page that is not terminal examines at least one more row and never returns the cursor it was given.
4. *Overflow document* (fixed, 196 bytes): `{"v":2,"analysis_status":"partial","issues":["result exceeded the output bound; repeat with a smaller max_results or a narrower path_prefix"],"page":{"next":null,"complete":false,"overflow":true}}`. It is reached when the masked page is not stable under masking, fails the shape check or exceeds the bound, or when the head cannot fit. It passes the shape check itself. The cursor the model already holds stays valid, so repeating with a smaller `max_results` continues the walk.

**Continuation.** New optional argument `after`, pattern `^g[0-9a-f]{12}:[0-9]{1,6}$`, the previous page's `page.next`.

- *Fixed generation.* A generation is one stored snapshot. Its name is 12 hex digits of SHA-256 over the snapshot's existing cache key (durable run ID, origin, last sequence number, worker slot, local capture count; `:146-149`). The number after the colon is the ordinal of the first row not yet examined, in the snapshot's unfiltered order. A page with `after` reads that snapshot and nothing newer.
- *Promised.* Following `next` examines every kept row of that generation exactly once. A row is shown if it passes the live secret check on that call and matches the filters of that call. Filters may change between pages.
- *Not promised.* Rows that entered the run after the generation was built are not in it. `page.superseded` is true when a newer snapshot exists for the same run, origin and worker slot. `page.complete` means complete for the generation.
- *The cursor cannot become a secret.* It holds a digest of host identifiers and an integer.
- *Terminal forms, each with `"next":null`:* (a) last page, `complete: true`; (b) the withheld document under incomplete or unverifiable secret coverage (`:172-207`), unchanged in content, now compact and versioned; (c) *expired*: the generation is unknown, evicted, of another run, or built for another worker's local captures. All four cases return one fixed document, `{"v":2,"origin":…,"analysis_status":"partial","issues":["page cursor expired; call again without after"],"page":{"expired":true,"next":null,"complete":false}}`; (d) a build that could not be cached because the durable read failed (`:86-88`): one bounded page with the existing issue sentence; (e) the overflow document.
- *Repeat guard.* Each page has different arguments, so `_repeat_key` (`loop/agent_loop.py:121-127, 780-813`) does not interfere.

**Secret checks, per call.** Unchanged in rule: the origin and every emitted string are checked raw, percent-decoded and plus-decoded against the live index (`:151-161, 400-417, 431`); a row that fails is skipped and counted. Nothing is released under unverified coverage. The coverage decision itself moves to the one function of 3.3 with no change of behaviour, which the existing tests show.

**Retention, counted in contents.** Limits apply when an entry is built, so a cached object can never exceed them. Sizes are UTF-8 bytes of the compact JSON of the retained object.

| Cache (`:143-149`) | Entries | Contents of one entry | Worst case |
|---|---|---|---|
| `snapshot_cache`, least recently used | 8 | At most 5,000 rows, each at most 2,400 bytes with the row limits above; at most 200 cached and 200 unfetched script entries of at most 1,024 chars each (`:245`); at most 2,000,000 bytes in total, rows dropped from the end. Exact totals are kept as integers. | 16 MB |
| `js_parse_cache`, least recently used | 32 | At most 2,000 candidates of method, path and source, path at most 250 chars by the patterns at `api_inventory.py:30-54`; at most 600,000 bytes | 19.2 MB |

A build that drops rows or candidates adds one fixed sentence to `issues` and reports `analysis_status: "partial"`. Both caches belong to the tool instance, so the totals hold even when one instance serves several runs.

`max_results` stays a row cap (default 150, maximum 300). `summary.truncated` keeps its meaning: rows matching the filters remain after this page.

### 2.3 `api_inventory`: a bounded public document, internal document unchanged

The handler's document, its key set and its six sentences stay as they are. `capture_tool_result` and its shape checks (`app.py:4751-4793`) read the same `internal_content` through the same name-bound special case. Only what the model and the audit log see changes.

The tool declares `PublicBound(max_bytes=16_000, overflow=…, project=project_api_inventory, validate=is_api_inventory_v2)`. The shape check requires a JSON object with `v == 2`, an `analysis_status`, an `issues` array and an `endpoints` array or the `overflow` flag; the overflow document passes it. The projection parses the masked document and writes version 2 with these keys: `v, origin, analysis_status, truncated, issues, transactions_examined, source_counts, completeness, limitation_codes, next_fetches, next_fetches_omitted, endpoints, endpoints_omitted, examined_transaction_id_count, skipped_out_of_origin_transaction_id_count`. It reads the handler's keys by name: when a key the handler always writes is missing from the masked document, or the masked document has a top-level key the handler never writes, the projection fails and the result is the overflow document. Masking that renamed `endpoints` therefore cannot yield a valid document with no rows; this is the rule of 2.2 for this tool, and test A-7 already asks for it. It adds no string that was not in the masked document, apart from fixed key names and codes.

**Fitting rule.** Nothing about the head is assumed. The steps run in this order and stop as soon as the text is within 16,000 bytes:

1. The two ID lists (`api_inventory.py:391-392`) are always replaced by their counts.
2. `next_fetches` (`:394-397`) keeps its first 10 entries whose URL is at most 300 bytes; every other entry is counted in `next_fetches_omitted`.
3. Endpoint rows are added in order while the document fits; a row over 1,200 bytes is skipped. Every row not shown is counted in `endpoints_omitted`.
4. If the document with no row does not fit, `next_fetches` is emptied and counted.
5. If it still does not fit, which needs an origin or issue text of several kilobytes, the result is the overflow document (fixed, 149 bytes): `{"v":2,"analysis_status":"partial","issues":["inventory result could not be shown within the output bound"],"endpoints_omitted":null,"overflow":true}`.

An unparseable document or a projection error also yields the overflow document, never the cut text. The internal copy is taken before the projection, so worker aggregation is unaffected in every case, including the explicit failure above 2,000,000 chars (`executor.py:170-173`).

- `limitation_codes` replaces the six sentences (`:406-419`) with six codes, one per sentence: `current_worker_captures_only`; `examined_ids_requested_origin_only_others_skipped`; `earlier_worker_captures_not_reexamined_secret_index_filters_urls`; `unvisited_or_undisclosed_routes_may_be_missing`; `js_candidates_unverified_until_requested`; `unsupported_js_get_templates_unassessed`. The sentences move to `prompts/tools/api_inventory/description.md` as a legend, with a `prompts/CHANGELOG.md` entry.
- The description says what an omission means: rows beyond the bound are not shown in this result, and `run_api_inventory` with `path_prefix` lists a different and larger set, not the rest of this list.
- **Which tests see which shape.** A test that calls the handler, such as `tests/test_api_inventory.py:498-505`, reads the internal document and stays as it is. Every assertion about the public shape goes through `DefaultToolExecutor.execute`, because that is where the public document is made.

### 2.4 Loop and schema errors

- The loop emits `EventType.GUARD` with `kind="tool_output_cut"`, `step`, `call_id`, `name` when `result.truncated` is true. Under default limits no inventory result can raise it. `kind` is a logged string and is added under README "계약 변경 절차".
- `run_api_inventory` and `record_discovery` join `ALWAYS_QUIET_SCHEMA_TOOLS` (`executor.py:50`). Today a schema error quotes up to 400 chars of the submitted instance (`:147-149`) and the loop appends harness-made results without a fence (`agent_loop.py:1435-1436`). This changes existing error bytes for these two tools (decision 12.5).

---

## 3. Slice C: the discovery record

### 3.1 What a discovery is, and what it is not

`DISCOVERY_KINDS` stays `host, url, path, parameter, file, other` (`types.py:1691`). `Discovery` keeps its eight fields (`:1701-1715`). There is no status, no attribute map and no merge. `discovery_records` keeps the first record of each ID (`:1980-1986`), so every shown record has exactly one admitted source: one call of one worker. `in_scope` remains the host's policy computation for `host` and `url` kinds; it says nothing about truth. A discovery is a model claim with an anchor, and no reader is told otherwise.

### 3.2 Defects fixed

| ID | Defect | Basis | Fixed by |
|---|---|---|---|
| D-1a | For a value over 240 chars the reply names an ID the run does not hold; the stored value is a preview with a suffix. | Confirmed in 6 published records | Ledger: the stored record is the admitted one |
| D-1b | The same happens for a shorter value that display masking alters (`types.py:977-984`). | By reading | Policy: such a value is refused |
| D-1c | Tool time accepts a `source_call_id` that is itself a `record_discovery` call (`agent_loop.py:869-870`); assembly rejects it (`app.py:6221-6226`). The reply says recorded, the run drops it. | By reading | A record call is not evidence, in the loop and in the summary |
| D-1d | The 51st distinct record of a worker is answered "recorded" and dropped (`app.py:6192, 6228`). | By reading | Ledger: the 51st is refused. Revision 2 only documented it |
| D-1e | A schema-invalid value is quoted back outside the untrusted fence (2.4). | By reading | Quiet schema errors |
| D-1f | A routed worker can receive the item as cut, invalid JSON, or with `[path]` in place of the value (1.2). | By reading | Bounded envelope |

### 3.3 Contract

All of this section lives in one new module, `discovery_release.py`, except the calls into it.

**Canonical value and ID.** A stored record holds the text the model submitted, unchanged, and `discovery_id(kind, value)` over that text, computed once. No value is masked in place anywhere: a record is released whole or not at all. Readers never recompute an ID. Records of earlier runs are not migrated; published revisions are immutable.

**The unit of a decision is the record, not the ID.** An ID names a kind and a value (`types.py:1695-1698`). Two records with the same ID can differ in `note`, `source_intent_id`, `source_worker_run_id` and `source_call_id` (`:1711-1714`), and the policy checks all of them. So:

- The *record key* is the tuple `(kind, value, note, source_intent_id, source_worker_run_id, source_call_id)`. It exists in memory only.
- *ID rule.* An ID is released when every admitted record that carries it, in any summary, is decided `released`. One withheld record withholds the ID, and with it every record under that ID.

Release stays at the level of the ID because every reader works with IDs: `discovery_records` shows one record per ID (`:1980-1986`), routing and `unfollowed_discovery_ids` name IDs, and the public graph has one node per ID. A second withheld set keyed by record would make each of those readers choose among records. The cost of the ID rule is small: admission refuses a record the policy would withhold, so a second record can withhold an ID only through a later change, such as a secret registered afterwards that occurs in its note, and that is the fail-closed direction.

**One policy.** `DiscoveryRelease` is a host object. The application builds one per run next to `_RunLineageHost` (`app.py:3107, 3788, 3874-3904`), from the same transaction store and auth store plus the run's known-secrets callable, bound to the engine's run ID. Its single decision function is used for admission and for every release:

`decide(record) -> released | suspended | withheld(reason)`

| Step | Check | Outcome when it fails |
|---|---|---|
| 1. Coverage | `TransactionStore.run_secret_coverage(run_id)` returns `verified`. It is the inventory rule moved into the store and evaluated under the store lock: the index has no gap, and with a durable sink attached the count of non-reference captures equals the indexed count; a failed count read is not verified. The inventory tools call the same function with their worker and keep their per-worker term (`run_api_inventory.py:126`). The result is the record `SecretCoverage` of 8.5 (J-6). | `suspended` |
| 2. Sanitizers | `value` and `note` are each unchanged by `sanitize_output_text`, by `redact_event_data` with the cut disabled, and by `mask_known_secrets` with the run's known secrets. These are the sanitizers of every release path (`report/reporter.py:773`, `server/api.py:257`, `runtime.py:298-300, 778-789`, `app.py:4851`), so a released record reads the same on every surface. | `withheld(sanitizer_alters)` |
| 3. Index and contexts | For `value` and `note`, none of the text, its percent-decoded form and its plus-decoded form is excluded by `ExclusionState.excluded` (`intent_context.py:893-903`): a registered context ID or handle inside the text, an index match, or any answer other than a clean miss. | `withheld(secret_match)` or `withheld(context_reference)`; an unanswered probe is `suspended` |
| 4. Identifiers | `discovery_id`, `source_call_id`, `source_intent_id`, `source_worker_run_id` pass `excluded_identifier` (`:905-920`). | `withheld(identifier_excluded)` |

- `suspended` is a state of the run now: the host cannot certify anything, so nothing is released at this handoff, and the question is asked again at the next one. It is not sticky because a proxy capture is stored before it is indexed (1.2); an index gap never clears, so in that case suspension lasts for the run.
- `withheld` is a fact about one record and is final for the run. A suspension is reported under the code `coverage_unverified`.
- An exception inside the policy suspends that handoff. A policy that was closed, or an engine built without one, releases nothing; there is no permissive default. Tests that need releases pass a policy.
- `close_resources` and `close_custom_resources` close the policy as their first statement, before the durable sink is detached and the index cleared (`app.py:3033-3035, 3731-3746`). After that a store with no index would otherwise answer "complete, zero captures" (`transactions.py:282-288`).
- The reason codes are logged strings and join the README contract list.

**Pending admission (tool time).** The handler calls `ledger.admit(context, arguments)`; the ledger is part of the policy object and is supplied to `record_discovery_tool` when the run's tools are built (`tools/builtin/__init__.py:652`). The run is resolved through the host-made worker binding (`store.get_worker_binding`); a worker with no binding is refused and is never treated as a run ID. Admission is one decision, in this order:

1. `discovery_arguments_problem` (`common/discoveries.py:18-39`), plus one new rule: `source_call_id` fully matches `SAFE_TOKEN` (`intent_context.py:76`, at most 128 chars).
2. Repeats, compared by record key within the worker. The same kind, value, note and `source_call_id` again returns the first reply. The same ID with another note or another `source_call_id` is refused with one fixed sentence that says a recorded discovery cannot be changed. Revision 3 answered "recorded" and dropped the new note, which is what `app.py:6227-6229` does silently today. The 51st distinct ID is refused.
3. `decide`: `withheld` refuses; `released` and `suspended` admit. A suspended record is recorded and waits; that is what pending means.

Every refusal is one fixed sentence per cause that quotes nothing. The reply `discovery recorded: <id>` is given exactly for the records the ledger holds, so the reply and the run agree by construction. `_summarize_worker` takes the worker's records from the ledger in call order and only computes `in_scope`; `_worker_discoveries` no longer reads display records or re-derives evidence (`app.py:6203-6240, 6359-6366`). The ledger keeps at most 50 records of at most 2,000 + 300 + 128 chars per live worker. It drops a worker's entry when the worker's summary is built, when the wave's results are processed for a worker that produced no summary (an error, a timeout without an artifact, an abandoned thread; `runtime.py:3862-3886`), and when the policy is closed. A worker without a summary therefore contributes no discovery.

**Release state.** One private field, `ExplorationState.discovery_release`, default `None`, omitted when `None`, never in public state (the mechanism of `superseded_finding_indexes`, `types.py:1970-1977`). It holds `withheld_ids` (grows only), `suspended: bool` and `withdrawals: int`, a counter that rises each time a refresh stops releasing an ID that an earlier refresh had released, and once at a restore (8.5, J-5). `discovery_records(state)` and a new `released_discoveries(state, summary)` return released records only: nothing while suspended, never a withheld ID.

**Refresh and its memory.** The accumulator owns `refresh_release()`. For every record in `acc.summaries` whose ID is not yet withheld it asks the policy, then applies the ID rule and updates the field. A decision is remembered per **record key** under the coverage key (exclusion epoch, durable count, digest of the known-secret list). With an unchanged coverage key a refresh costs two count queries and no probe. A record key that was never decided is always probed, whatever its ID; revision 3 remembered per ID, so a clean record could vouch for a later record with the same value and another note. The refresh, the field and every read of the field share one lock, the release lock. It is a leaf: nothing is called while it is held except the policy, and an event is emitted only after it is released.

**Handoffs.** A refresh runs at every place where discovery text can leave the private state:

| # | Where | Why there |
|---|---|---|
| H1 | First statement of `acc.record_summary` (`run_state.py:714`), including the incoming summary's records. The call site is `runtime.py:3895`, in the per-item loop after the wave, with no engine lock held | A record is decided before it is in `acc.summaries`. No reader can see an undecided record. |
| H2 | Inside `acc.build_public_state()` (`run_state.py:1161`), both branches | Every live snapshot (`runtime.py:847`). |
| H3 | Inside `acc.public_worker_artifacts()` (`run_state.py:1185`) | Any caller before the seal. The result itself uses the seal. |
| H4 | Round start, before the state for the planner is built (`runtime.py:1178`) | Planner payload, frontier and input queue. |
| H5 | **At delivery**: in `_execute_round_intents`, immediately before `execute_intent` is called for the item (`runtime.py:3744-3765`), on the worker's thread | Routed worker text. Nothing derived from a discovery is built earlier. |
| H6 | First step of an ENH-06 round commit (8.5, J-3) | A checkpoint is a place where records leave memory. |
| H7 | Before `planner_decision` is emitted (`runtime.py:1399-1409`), in the loop body on the engine thread | The decision's `summary` and `stop_reason` are planner text that can quote a record. The event's copies pass rule D (6.2). |
| Seal | Once, when the loop and the finalization have ended (below) | The result state, the result artifacts and the last snapshot. |

A refresh that newly withholds or suspends emits one engine event, `discovery_release_changed`, with a count per reason code and no value and no ID.

**Ordered snapshots.** `notify_state` builds a snapshot under `state_lock` and calls the observer after releasing it (`runtime.py:845-851`), and the manager assigns whatever arrives (`manager.py:948-952`). A thread that built before a withdrawal can therefore install its snapshot after a thread that built later, and the withdrawn record is public again until the next notification. The engine puts one `SnapshotObserver` in front of `on_state`:

1. *Numbered at build.* Inside the `state_lock` hold that builds the snapshot, the snapshot takes the next value of a counter that only rises. The refresh of H2 runs inside the same hold, so a higher number never carries an older release state.
2. *Installed in order.* Delivery takes the observer's own lock. A snapshot whose number is not higher than the last one installed is dropped. Otherwise the number is recorded and `on_state` is called, still under that lock, as `on_event` is called under `event_lock` (`:799-826`). The manager's callback takes `entry.lock` and assigns, nothing else.
3. *Closed by the seal.* The seal installs the last snapshot and closes the observer. A later `notify_state`, for example from a worker thread that was abandoned earlier, builds nothing and installs nothing. It is counted like `late_events_dropped`.

`engine/manager.py` is not edited. Its line 949 stays an assignment and receives snapshots in build order only. Test C-6 drives two threads through a barrier to show it.

**Public projection.** `release_public_state(state)` is a pure function used by H2, and its summary part by H3. It returns the state with: each summary's `discoveries` reduced to released records; every graph node `discovery:<id>` of an unreleased record removed together with its edges; each released discovery node labelled `kind value` cut at 200 chars; `decisions[].intents[].discovery_ids` reduced to released IDs; `decisions[].summary` and `decisions[].stop_reason` each replaced by `[withheld]` when rule D matches it (6.2); `discovery_release` removed; and `discovery_withheld_count` set when it is above zero. The private node made in `record_summary` (`run_state.py:762-772`) carries the kind only, so no private structure that is written once holds a value. The two decision texts are part of the projection because they are public: `decisions` is a public state field (`verdict_tiers.py:1294-1300`) and a decision is serialized whole. A planner that was shown a value can repeat it there, and revision 4 scrubbed that text for the planner's next request only. With no unreleased record the rule matches nothing and the public state keeps its bytes.

**Seal: one projection for everything a run publishes at its end.** Revision 3 projected the result state and the artifacts in two separate calls and stripped discoveries only in the manager's exception path. That left three faults. A run that ends `FAILED` through the ordinary path (1.2) published the normal projection three times. A secret arriving between the two calls could make the state and the artifacts disagree. And the manager's exception path worked on a snapshot it had cached. Now:

- When the loop and the finalization have ended, before `EngineRunResult` is constructed (`runtime.py:2595`), the engine calls `acc.seal_release(final_status, final_error)` once. It runs one refresh and fixes one *sealed decision*, which includes the error text (below). The decision is the **failure projection** when `final_status` is `FAILED`, when that refresh ended suspended, or when the policy raised or was already closed. Otherwise it is the normal projection of that refresh.
- The sealed decision is used, without another refresh, for `state=` (`:2602`), for `worker_artifacts=` (`:2605`), for `error=` of the result (`:2609`) and of `engine_run_finished` (`:2716`), and for the snapshot of the final `notify_state()` (`:2720`). `publish_result` (`:2696`) receives that result. The outputs cannot differ in what they release.
- The failure projection is `withhold_all_discoveries`: the public projection with every record unreleased. No summary lists a discovery, no `discovery:` node or edge exists, no public decision names a discovery ID, and `discovery_withheld_count` is the number of recorded IDs. Rule D runs with every record counted as unreleased, so a decision whose `summary` or `stop_reason` contains the shown text or the note of any record reads `[withheld]` in that field. It needs no index and cannot fail.
- *Error text.* `final_error` is not always host text. For a planner `ABORT` it is the decision's `stop_reason` or `summary` (`:1577-1582`), and for a failed worker it is the worker's error (`:2308-2311`, `:3963-3971`). The seal passes it through rule D under the sealed decision: against every record under the failure projection, against the unreleased records otherwise. A match replaces the whole text by `[withheld]`. `stop_reason`, the enum, still says why the run ended, and the private state keeps the decision as the planner wrote it. Every later reader takes the error from the result (`manager.py:1023, 1030, 1075`; read, not edited), so the status view and the manager's own events carry the sealed text.
- *Exception.* A handler around the loop and the finalization installs `withhold_all_discoveries(last installed snapshot)` through the observer, closes the observer and re-raises. It builds nothing new, so it works in a process that is already failing; when no snapshot was ever installed there is nothing to strip. The projection works on the snapshot alone, in this order: it takes the needles from the records the snapshot still lists, applies rule D to the snapshot's decisions, and then removes the records. A record the snapshot does not list was unreleased when the snapshot was built, and H2 had already applied the rule for it. The manager's exception path then reads an `entry.state` without a discovery (`manager.py:1123-1138`). The error text of this path is the manager's rendering of the exception (`manager.py:1112, 1121`) and does not pass through rule D (10).
- After the engine returned, the manager copies the result's state into its entry (`manager.py:1066-1067`). If the manager itself fails afterwards it republishes that sealed state, which the engine verified while the index was alive.

A run therefore publishes discoveries at its end only when it did not fail and the seal verified them. A cancelled or timed-out run is not `FAILED`; it publishes what the seal released.

**Decision events.** `planner_decision` carries `summary` and `stop_reason` into the public event log for every decision (`runtime.py:1399-1409`). At H7 the engine refreshes, takes both texts through rule D and emits the result; the release lock is released before `emit` is entered, as for every event. For an `ABORT` decision the rule runs with every record counted as unreleased. That decision ends the run `FAILED` (`:1577-1582`) and the seal applies the failure projection moments later, so the event must not say what the result withholds. An event that was already emitted is not recalled (4.3): a decision of an earlier round that quoted a record while it was released stays in the log as written.

**Display records.** The sink's display projection for a call named `record_discovery` (`app.py:4831-4851`) is `{"kind": k}`. `k` is the submitted `kind` when the arguments are a mapping and `kind` is a string equal to a member of `DISCOVERY_KINDS` (`types.py:1691`). In every other case (no arguments, another type, an unknown or over-long string) it is the fixed text `<invalid>`. The event is emitted before the executor validates anything (`agent_loop.py:826-832`, `executor.py:199-202`), so the projection makes this one check itself; revision 3 copied the field. The `TOOL_RESULT` preview is `discovery recorded` or the fixed refusal sentence. Public worker events and `tool_activities[].preview` therefore carry no value, no note, no ID and no text a model chose. The private JSONL is unchanged. `_summarize_worker` leaves `record_discovery` calls out of `evidence_ids` (`app.py:6404-6405`), matching the loop.

**What the planner sees.** `_planner_discoveries` (`planner/iterative.py:1857-1886`) shows released records only:

- `value` at most 300 chars, with `value_chars: N` on an item only when it was cut. Notes stay out. The *shown text* of a record is `value[:300]`, its first 300 code points; it is the whole value when the value is not longer. Section 6.2 matches on it.
- `followed_by_intent_ids` at most the 8 most recent, with `followed_by_count: N` only when more exist. Intent IDs are at most 64 chars (`intent_context.py:74`) and `source_call_id` at most 128 by admission.
- Items are taken newest first while the serialized list stays within 64,000 chars and 100 items, and shown oldest first. The rest is counted in the existing `discovery_omitted_count`.
- `discovery_withheld_count: N` only when N is above zero.
- `planner/frontier.py:426` and `planner/input_queue.py:413` read through `released_discoveries`. Routing an unreleased ID fails validation as an unknown ID does today (`iterative.py:3518`).

**What a routed worker sees.** One function builds the item **at delivery**. When the engine prepares a wave it no longer puts discovery items into `prerequisite_outputs` (`runtime.py:2281-2296`); it passes the routed IDs. `_execute_round_intents` builds the items for one worker where it reads its prerequisites today (`:3744-3748`), in this order:

1. If a pause is pending, the worker's thread waits for it first, through the gate `worker_pause_scope` already uses. A paused run binds no text.
2. The H5 refresh. Only a record whose ID is released yields an item.
3. The item is the JSON of `kind, value, note, source_intent_id, source_worker_run_id, source_call_id`.
4. If it is longer than 4,096 chars, `note` is replaced by `"note_omitted":true`. If it is still longer, `value` is cut to the longest prefix that fits and `"value_chars":N` is added. The result is always valid JSON of at most 4,096 chars.
5. The existing masking is applied to the result (`runtime.py:298-300`). If it changes one character, no item is emitted: the policy said the record was stable, so a change means the record must be decided again at the next refresh.

Lineage blocks (`admission.blocks`) are not discovery text. They stay prebuilt and are merged at delivery in the existing order. A value whose serialization fits, which is every value without a long run of quotes or backslashes, arrives whole. Once `execute_intent` is called the text belongs to the worker's transcript (4.3). One window remains and is stated in section 10: a pause that begins after the items were built and before the worker's first model request (`loop/agent_loop.py:336-345`).

### 3.4 Injection surface, stated without credit it has not earned

- The output guard inspects `result.content` of the tool result (`agent_loop.py:1392-1406`). The reply of `record_discovery` is an ID, so the guard never sees a value or a note. Iter43 adds no guard and claims none.
- The planner reads the value as a JSON string inside its state, at most 300 chars. Notes are not shown.
- A routed worker reads value and note inside a fence whose delimiters are escaped (`redaction.py:1421-1433`).
- Handler refusals and schema errors of the tool are fixed texts.

---

## 4. Disclosure, per consumer

### 4.1 The discovery record

One rule: outside the private surfaces a record is read only through an accessor or projection that applies the release state. "Released" means decided `released` at the last handoff of 3.3.

| Consumer | What it gets | Authority | Site | Gate |
|---|---|---|---|---|
| Recording worker, tool reply | The ID or a fixed refusal | Its own call | `common/discoveries.py:43-48` | Admission (3.3) |
| Worker audit log (private JSONL) | The arguments as submitted, after known-secret masking, `projected_arguments` and `sanitize_output` | Private surface; written before the handler | `app.py:4803-4830`, `audit/jsonl.py:44-53` | None, as today |
| Public worker events | `TOOL_CALL`: a member of `DISCOVERY_KINDS` or `<invalid>`. `TOOL_RESULT`: `discovery recorded` or a fixed refusal | Display | `app.py:4831-4859`, `runtime.py:3719-3737` | By construction: no value, note, ID or model-chosen text is in the record |
| `tool_activities[].preview` (public summary, planner for non-OK calls) | The same fixed texts | Display | `app.py:6394-6401` | By construction |
| Internal run state | The canonical record, released or not | Private; never rendered directly | `IntentExecutionSummary.discoveries` | None |
| Run checkpoint (ENH-06, private store) | Released records only, as proven text, and the `withdrawals` counter; a commit needs a quiescent release state | Private | 8.5 (J-4); ENH-06 section 3.4 | H6. On restore every restored ID is withheld before the first snapshot (8.5, J-5) |
| Planner | `discovery_id, kind, value` (300 chars), `in_scope, source_intent_id, source_call_id, followed_by_intent_ids` (8). No note, no worker run ID | Existing | `_planner_discoveries`; `frontier.py:426`; `input_queue.py:413` | H4, accessors |
| Planner, its own earlier text | `prior_decisions[].summary`, or `[withheld]` | Existing | `iterative.py:1593-1600` | 6.2 |
| Public decision text: `decisions[].summary` and `decisions[].stop_reason` in live status, result and report; the same two fields of the `planner_decision` event | The planner's text, or `[withheld]` | Publication | `release_public_state`; `runtime.py:1399-1409` | H2 and the seal; H7; rule D (6.2) |
| The result's `error`, `engine_run_finished`, the status view | `final_error`, or `[withheld]` | Publication | `runtime.py:2609, 2716`; `manager.py:1075` (read, not edited) | Seal; rule D (6.2) |
| The run's owner, planner turns of the node trace (`turns[].content`) | The decision as the model wrote it while the run's public state reports no withheld discovery. Otherwise a closed projection: `action`, `proposed_outcome`, the number of intents, and `summary` and `stop_reason` only where the public state shows the same text | Display to the owner, read from the private exchange database | `ui_jobs.py:4611-4640`; `ui_node_trace.py:202-216, 428-458` | The public state (H2, seal); rule D in the planner trace (6.2) |
| Worker the planner routed the ID to | The bounded item of 3.3 inside `UNTRUSTED_PREREQUISITE`, at most 10 items | The planner's `discovery_ids` for that intent | `runtime.py:3744-3765` | H5, at delivery |
| Any other worker | Nothing | — | No tool reads discoveries | — |
| Lineage cards and worker views | IDs only | `pointer:discovery` grant and `excluded_identifier` | `intent_context.py:1493-1507, 1837-1841` | The lineage layer's own; unchanged |
| Live status and UI graph | Public state: released records, their nodes and labels, released IDs in decisions, the count | Publication | `build_public_state` → `notify_state` → `SnapshotObserver` → `entry.state` | H2, installed in build order |
| Result API artifacts | `worker_artifacts[].summary.discoveries`, released only | Publication | `runtime.py:2605`, `verdict_tiers.py:1399-1412`, `server/api.py:257` | Seal |
| Public report and archive | The fields of `PUBLIC_SUMMARY_FIELDS` (`verdict_tiers.py:1282-1293`) after `sanitize_output`, which leaves a released record unchanged | Publication | `runtime.py:2595-2605, 2695-2696` | Seal |
| A run that ended `FAILED` or by exception: result, artifacts, last status, failure revision | No record, no node, no ID; the count. Decision text and an `error` that quote a record read `[withheld]` | Publication | `runtime.py:2595-2609, 2716, 2720`; `manager.py:1066-1067, 1123-1138` (read, not edited) | Seal with the failure projection |
| Campaign scoring | Reads the published document (`vuln_lab_campaign.py:94-96`) | Publication | — | Inherits the public projection |

Enforcement: a structure test lists every module that reads `.discoveries` of a summary or calls `discovery_records` and fails on one that is not in this table. At `73027f7` the readers are `run_state.py:762`, `intent_context.py:1493-1495, 1639`, `frontier.py:426`, `input_queue.py:413`, `runtime.py:327`, `iterative.py:1859, 3518` and `types.py:1984`.

### 4.2 Inventory output

`run_api_inventory` already serves every worker a run-wide aggregate of methods, paths, parameter names, observed statuses and script URLs, derived from all workers' durable traffic and released string by string under the secret index. Iter43 adds no field to that aggregate, no transaction ID, no worker ID and no body text. `api_inventory` serves the calling worker its own captures. The internal `api_inventory` document goes to one in-process reader and to no model and no log.

### 4.3 Withdrawal

A model cannot retract or supersede a discovery, and Iter43 adds no such operation. A record is immutable. The host can stop releasing it in two ways: `withheld`, for the record and for good, or `suspended`, for all records while coverage is unverified. Both are prospective.

| Reader | Effect when a released record stops being released |
|---|---|
| Planner, next round | The record is absent from `discoveries`, `unfollowed_discovery_ids`, the frontier and the input queue; `discovery_withheld_count` rises; a decision summary that quotes it reads `[withheld]`; the round is sent as a fresh snapshot (6.2). |
| Planner, earlier requests | Already sent to the provider. Not recalled. |
| Worker routed later | Gets no item for the ID. |
| Worker already started with the text | Keeps it. A worker transcript is append-only and private. |
| Decisions and lineage cards that name the ID | Private state keeps the ID and the decision's text. Public decisions drop the ID, and a `summary` or `stop_reason` that quotes the record reads `[withheld]` (6.2). Lineage cards apply their own identifier rule. |
| Live status, graph, result API, report rendered afterwards | Omit the record, its node and its ID, and state the count. |
| Events already emitted | Discovery events held no value, note or ID. A `planner_decision` event holds the decision's text as rule D left it when it was emitted, and is not recalled. |
| Revision already published | Not rewritten. The event log records `discovery_release_changed` with counts per reason, so an operator can find the affected revision. |
| Private surfaces (worker JSONL, model exchange database, internal state) | Unchanged. They held the text before any check could run. The node trace reads the exchange database for the planner's turns and shows a decision text only where the public state shows it (6.2). |
| Checkpoint (ENH-06) | The next commit finds the release state not quiescent and closes the store (8.5, J-4). |

A suspension that ends releases the records again, except those withheld in the meantime. Nothing is recalled in either direction.

### 4.4 What counts as evidence

| Result | `evidence_ids` | `successful_tool_names` | Note |
|---|---|---|---|
| OK, not a finding, not synthetic, not cut | yes | yes | Unchanged |
| OK and cut by the executor | yes | no | Unchanged; revision 1 misdescribed it |
| Finding call | no | no | Unchanged |
| `record_discovery` OK | **no** | **no** | Changed: a record call is not an observation |
| Inventory page (either tool) | yes | yes, since it is no longer cut | An aggregate read; verdict tiers decide what it can support, as today |

Rule for later work: a tool whose output is stored text served again (a note reader, an overflow reader, a second look at another worker's result) must be declared non-evidence in the same change that adds it, and the declaration must be a field of `ToolSpec` checked by the loop, not a name comparison. No such tool is in Iter43.

---

## 5. Bounds

Each bound is enforced at the named point, which is the last place the text is changed before it leaves the host. "Bytes" are UTF-8 bytes of the complete text and are the only unit of rule 2.1. "Chars" are code points of the complete text, the unit the existing limits of the other outputs use. A text of N chars is at most 4N bytes. No cut splits a character.

| Output | Bound on the whole result | Enforced at | Terminal form |
|---|---|---|---|
| `run_api_inventory` page | 16,000 bytes; unchanged by masking; shape check | Handler fit, then rule 2.1 after masking | Last page, withheld, expired, uncached, overflow document; each `next: null` |
| `run_api_inventory` `after` | 20 chars | Schema pattern | Fixed refusal that quotes nothing |
| `run_api_inventory` retention | 8 snapshots of at most 2,000,000 bytes; 32 parses of at most 600,000 bytes | When an entry is built | Fixed issue sentence, `analysis_status: "partial"` |
| `api_inventory` public document | 16,000 bytes; unchanged by masking; shape check | Rule 2.1, projection after masking | Overflow document. No legacy cut |
| `api_inventory` internal document | 2,000,000 chars | `executor.py:170-173`, unchanged | `internal_content_overflow` |
| Any bounded result under a cap below 512 | The cap plus the marker | Executor cut, unchanged | `truncated=True` |
| `record_discovery` arguments | value 2,000 chars, one line; note 300 chars; `source_call_id` 128 chars | Schema, then admission | Fixed refusal |
| `record_discovery` reply | 80 chars | Fixed formats | — |
| Discoveries kept per worker | 50 distinct IDs | Ledger | 51st refused |
| Planner `discoveries` list | 64,000 chars and 100 items; value 300 chars; 8 followers | `_planner_discoveries` | `discovery_omitted_count`, `value_chars`, `followed_by_count` |
| Planner `unfollowed_discovery_ids` | 100 IDs of 17 chars | Unchanged | `unfollowed_discovery_count` |
| `prior_decisions[].summary` when replaced | 10 chars | Payload build | `[withheld]` |
| Public `decisions[].summary` and `decisions[].stop_reason`, their copies in the `planner_decision` event, and the result's `error`, when replaced | 10 chars | Public projection, H7, seal | `[withheld]` |
| Routed discovery item | 4,096 chars, valid JSON; 10 items per intent | Item builder (3.3) at delivery, after which masking may only drop the item | `note_omitted`, `value_chars`, or no item |
| `http_extract part=json`, success | 16,000 bytes for the whole result; value at most 8,000 chars, label at most 800, marker line at most 120, shape line at most 80 | Rule 2.1 with the result's own bound; the cut is its projection, after the executor's masking | Marker names the shown and the full size; overflow text |
| `http_extract`, extraction error | 4,800 bytes: label at most 800 chars, fixed prefix, 300 chars of message | Same | Message cut with `…`; overflow text |
| `http_extract`, lookup failure (and the two other callers of `_stored_record`) | 20 local IDs listed, resolver text 300 chars; for `http_extract` 4,800 bytes | `_stored_record`, then rule 2.1 | `; N more not listed`; overflow text |
| `tool_output_cut` and `discovery_release_changed` events | Fixed fields; counts only | Emitter | — |

`http_extract` in detail (slice B-fix). Revision 3 bounded the result inside the handler. Two things happen after the handler. The executor masks the content again with its own secret list (`executor.py:159-163`); that can lengthen the text and rewrite the handler's own marker, and a secret known only to the executor that straddled the handler's cut would have lost its tail to the cut and kept its head. And one return path never reached the formatter: a lookup failure returns at `common/http.py:1105` with a message that lists every transaction ID the worker holds (`:1195-1196`). So the handler composes, and rule 2.1 cuts:

1. *Success, `part=json`.* The handler serializes the value whole, masks it with the record's display secrets as today and returns `label + value` uncut, with the result's own bound `PublicBound(max_bytes=16_000, overflow=JSON_OVERFLOW, project=fit_json_part(shape))`. `shape` is a host-made string naming the JSON type and, for an object or array, its member count, computed from the parsed value. The projection runs inside rule 2.1, after the executor's masking. It keeps the label when it is at most 800 chars and otherwise replaces it by its fixed first clause without identifiers. It keeps the value when it is at most 8,000 chars and the whole text is within 16,000 bytes. Otherwise it keeps the longest prefix of the value that satisfies both, ending on a character boundary, and appends the marker line `[json value cut: K of N chars shown; use a deeper pointer]` and the shape line. Steps 2 to 4 of the rule then check the cut text. A value of multi-byte characters is therefore shown in fewer than 8,000 chars; the marker says how many.
2. *Extraction error, any part* (`:1113-1116`). `label + "extract failed: " + message`, with a bound of 4,800 bytes whose projection keeps 300 chars of the message and ends a cut with `…`. This bounds the echo of an over-long `pointer` (`:1145`, `transactions.py:90, 99`) without a schema change.
3. *Lookup failure* (`:1098-1105`). `_stored_record` lists the 20 most recently stored local IDs and, when more exist, ends with `; N more not listed`; the resolver's own text is kept to 300 chars. The message is built the same way for its two other callers (`:1431, 1439`). For `http_extract` the result also carries the 4,800-byte error bound, so it is checked after the executor's masking like the other two.
4. *Overflow constants.* `[json value could not be shown within the output bound; use a deeper pointer]` and `[extract failed; the error text could not be shown within the output bound]`: plain text, under 512 bytes. They are reached when the cut text is not stable under masking, for example when a known secret occurs in the marker itself, or when a label cannot fit.
5. The handler's masking stays. It uses the record's display secrets, which the executor's list need not contain. Masking twice does no harm here: nothing is cut between the two passes, and step 2 of the rule checks the final text against the executor's list. A second pass that damages a `[masked]` token of the first, which needs a known secret that is a fragment of that token, fails step 2 and gives the overflow constant.
6. Successful results of the other parts are not touched.

---

## 6. Cache and replay compatibility

### 6.1 Rules

| # | Rule | Check |
|---|---|---|
| K1 | Iter43 adds nothing to a worker's system prompt. The first user message already depends on routed discoveries; its bytes change only for a routed value over 240 chars, which now arrives whole or as the bounded item, and for an unreleased record, which yields no item. | C-12 |
| K2 | Tool schemas change once per release: one optional argument on `run_api_inventory`. No parameter of `record_discovery`, `api_inventory` or `http_extract` changes. The worker tools array grows by under 400 chars, asserted against the base commit. No ceiling is raised. | A-9 |
| K3 | Planner state: an item of `discoveries` is byte-identical to today when its record is released, its value is at most 240 chars and it has at most 8 followers, and the list is byte-identical when it also fits 64,000 chars. `prior_decisions[].summary` is byte-identical unless it contains the shown text or the note of an unreleased record. `discovery_withheld_count` exists only when nonzero. No other key is added, removed or reordered. | C-11 against the stored wire fixtures |
| K4 | No claim is made about which delta operations a change produces. The projection rewrites followers, counts and the oldest items (`iterative.py:1857-1886`), and the delta may replace a subtree whole (`round_delta.py:164-177`). The contract is exact rebuild, and prefix reuse only where a round is eligible to continue. | C-11 |
| K5 | No planner tool is added, so no round becomes non-resumable for a new reason (`planning.py:1533`). | Design constraint |
| K6 | A cursor, a marker and an overflow document are functions of host identifiers and the call's own content. No timestamp, no shared counter. | A-1 |
| K7 | No planner request carries an unreleased record or a decision summary that contains its shown text or note. After an ID stops being released, or a decision starts to match, no later request carries the earlier conversation. | C-10, on the request as sent |

### 6.2 The outgoing planner request (coordination with Iter42 Slice 3)

Three things at `73027f7` can carry discovery text to the planner when its record is not, or is no longer, released. The state's `discoveries` list is closed by H4. A continued round re-sends the base transcript (`planner/round_session.py:319`): the earlier state messages and the model's own earlier decisions as it wrote them (`:355-359`). A fresh snapshot carries every earlier decision's `summary` (`planner/iterative.py:1593-1600`), and a planner that followed a discovery tends to name it there.

**Needles.** For a record the needles are its *shown text*, `value[:300]` (3.3), and its note when it is not empty. The planner never receives more of a value than the shown text. A summary that quotes what the planner was given contains it, and a summary that contains the whole of a longer value contains its first 300 chars too. Revision 3 searched for the whole stored value and missed a planner that quoted exactly the 300 chars it had been sent from a longer record. Notes are not shown to the planner; they stay needles because a routed worker reads them and the planner reads worker text.

**Rule D: decision summaries.** A decision *matches* when its `summary`, the percent-decoded form of the summary or its plus-decoded form contains a needle of a record whose ID is not released in this request: a withheld ID, or any ID while the run is suspended. Whether the record was ever released plays no part. `scrubbed` is the set of `round_index` values of the matching decisions. In every outgoing state the `summary` of a matching decision is the fixed text `[withheld]`; `round_index`, `action` and `intent_ids` are kept. The rule is a pure function of the private state and the release state. It needs no host call and cannot fail open.

- The whole summary is replaced, not the occurrence. A summary that quotes a value usually paraphrases around it, and a replaced span inside free text would still mark where the value stood.
- A short value has a wide reach: a withheld `/` replaces every summary that contains a slash. That is the fail-closed direction and costs narrative only.

**Rule D outside the planner request.** Revision 4 applied the rule to `prior_decisions` only. The same text is public in three more places, and the joint review found a value there after a failed run: the `summary` and the `stop_reason` of every decision in the public state (`verdict_tiers.py:1294-1300`), the same two fields of the `planner_decision` event (`engine/runtime.py:1399-1409`), and the result's `error`, which for a planner `ABORT` is one of the two (`:1577-1582`, `:2609`, `:2716`). One function of `discovery_release.py` serves every caller: `withhold_matching(text, records)` returns the text, or `[withheld]` when the text, its percent-decoded form or its plus-decoded form contains a needle of one of the records. The callers differ only in the records they pass:

| Caller | Records counted as unreleased |
|---|---|
| The planner payload (rule D above); the public projection at H2, H3 and in the seal's normal projection, including its `error`; `planner_decision` at H7 | Records of withheld IDs, or every record while the run is suspended |
| The failure projection, including its `error`; `planner_decision` of an `ABORT` decision | Every record |

`stop_reason` is checked like `summary` wherever it is public; the planner payload does not carry it. The whole text is replaced, for the reason given above, and the short-value reach is the same. The release stamp of rule R is computed from the planner payload's matches, as before; the public callers do not enter it.

**Rule D in the planner trace.** One more reader shows decision text, and it is not a caller of `withhold_matching`. The jobs UI serves a run's owner a *node trace* (`ui_jobs.py:4611-4640`). For the planner it has two parts (`ui_node_trace.py:428-458`). `rounds[]` comes from the `planner_decision` events (`:434-445`) and shows what H7 emitted. `turns[]` comes from the `normalized_response` column of `private/model_exchanges.sqlite3` (`:278-312`; the selection is at `:288-291`), one turn for each planner attempt, accepted or not, and `_turn` returns the message's `content` after `sanitize_output_text` and a cut (`:98-103, 202-216`). For a planner that content is the decision as the model wrote it: a JSON text with `summary`, `stop_reason` and the intents. The exchange database is a private surface and keeps its bytes (4.3). The trace is a publication: it hands that text to the person the report is for. Revision 5 did not list it, and the joint sign-off review found that a decision text withheld in the state, in the event and in `error` could still be read in `turns[].content`.

The reader cannot apply the rule itself. It runs in the UI service, often after the engine's process has ended. The unreleased records and the release state exist in the engine's memory only, J-4 keeps them out of the checkpoint, and a file written for the trace would be a new store of exactly the text the rule withholds. So the trace does not decide again. It takes rule D's result from the run's **public state**, which is the last snapshot H2 installed or the sealed state, and shows a decision text only where that state shows the same text.

- *Input.* `get_node_trace` reads the run's public state the way `get_state` does (`ui_jobs.py:4486-4500`): from the manager for a managed run (`engine/manager.py:509-519`), from the archive's result otherwise. It passes the state to `read_node_trace`, or `None` when the state is missing, not yet published or unreadable. A failed lookup never fails the trace. The argument is keyword-only and has no default, so a caller cannot leave it out.
- *Open.* The state is present and carries no `discovery_withheld_count`. Then no record of the run is unreleased in it, and rule D matches nothing there (3.3). Every turn is returned as at `3ccaec9`, byte for byte. This holds for a run without a discovery, for a run whose records are all released, and for every archive written before Iter43.
- *Restricted.* Every other case: no state, or a count above zero. The second includes a failed run that recorded a discovery and a recovered run that holds one (8.5, J-5). The `content` of each planner turn passes `trace_decision_content(content, state)`, a pure function in `discovery_release.py`, before `_turn` cuts it:
  1. The text is parsed as JSON, as `_planner_round` already parses it (`:412-417`). A text that is not a JSON object cannot be divided into fields and reads `[withheld]`.
  2. An object is rebuilt from five keys and no other. `action` is kept when it is a member of `PlannerAction`, and `proposed_outcome` when it is one of the two values the planner's schema allows (`planner/iterative.py:811`). `summary` is kept when the same string is the `summary` of a decision in the state's `decisions`, and `stop_reason` when it is the `stop_reason` of one; otherwise the field reads `[withheld]`. `intent_count` is the length of `intents` when that is a list. The intents themselves are left out: a private decision names discovery IDs in `intents[].discovery_ids`, and the public decision lists released IDs only (3.3). Every other key is dropped, including any the model added.
  3. The object is serialized again and takes the place of the text. `phase`, `attempt`, `disposition` and `round_index` of the turn are computed from the private row as today (`:446-456`) and hold no model text.

*Why equality and not a search.* A text the public state shows has passed rule D there, so showing it adds nothing to what the same owner reads in the state view. A text the public state does not show is one the reader cannot judge, and it is withheld. No needle leaves the engine.

*Cost.* In a restricted trace an attempt that the planner client rejected shows neither text, because it never became a public decision. An accepted attempt shows a text only when it equals the public one, so a text that a public sanitizer changed reads `[withheld]`. Both are the fail-closed direction and cost display only: `rounds[]` still shows what H7 emitted, and the state view shows the accepted decisions with their intents. A suspension that ends makes the trace open again. A withheld record keeps it restricted for the rest of the run.

*Live runs.* The state of a managed run is the last installed snapshot. A record withdrawn after that snapshot was built is withdrawn prospectively, like every withdrawal (4.3): the next snapshot carries the count, and a trace read after it is restricted.

*What the trace rule does not cover.* It governs the decision and nothing else. The `reasoning` of a planner turn, the arguments of its tool calls and every turn of a worker are text a model wrote in another section. The trace shows them after `sanitize_output_text` and `sanitize_output`, as at `3ccaec9` (`:158-170, 202-216`), and Iter43 claims no more for them than for a worker's `final_text` (S-2, S-28).

**Rule R: replay.** `RoundTurn.start(..., release_stamp: tuple[int, frozenset[int]] = (0, frozenset()))`. The stamp is `(withdrawals, scrubbed)`. `_Base` records the stamp of the request it was built from. `_continued` returns `None` when the base's stamp differs from the current one; the comparison joins the conditions at `round_session.py:298-306`. That takes the existing path: the round is sent as `[system, user(state)]` plus briefs, and `_release` ends the superseded sessions (`:275-279`). `planning.py:1531` passes the stamp. The default keeps every existing caller and test unchanged. Resuming and replay clients take the same path; `planner_round_shape` reports `snapshot`.

Why the stamp has two parts:

- `withdrawals` changes when an ID that was released stops being released. The base transcript then holds the record in an earlier state message, in whatever encoding the state used. The counter needs no text comparison.
- `scrubbed` changes when a decision starts or stops matching. This is the case revision 3 missed. A record is admitted while the run is suspended, or is withheld at its first refresh, and its shown text equals something the planner had already written in a summary, for example a URL the planner named before a worker recorded it. No release is withdrawn, so the counter does not move, and a continued round would re-send the assistant message that holds that summary. With the stamp the next request is a snapshot in which the summary reads `[withheld]`, and the raw assistant message is gone with the transcript.
- A base carries the stamp of its own request. So a base transcript holds no decision that is in the current `scrubbed` set: a decision enters the set before the next request is built, and that request is then a snapshot.
- When a suspension ends, the set shrinks and one snapshot is sent. That costs one request and keeps the rule to one comparison.

**Checked on the request as sent.** The guarantee is stated about the messages the client receives, and test C-10 reads them there: for both cases and their twins, no message of the next request, of any role, contains the needle, and the request has the snapshot shape.

**Cost.** One snapshot round each time an ID stops being released, when a suspension begins or ends, and when a decision starts or stops matching. `discovery_release_changed` events and `planner_round_shape` let slice E count them.

**What this does not cover, stated plainly.** A summary that quotes less than the shown text, or paraphrases it, is not matched. Text in other sections that a model wrote after reading a value is not matched either: a worker's `final_text`, an intent's name, `target` and instructions, findings, assets and frontier entries taken from traffic. A planner that followed a URL discovery set that URL as a target, and the worker's requests carry it. Those sections are protected at `73027f7` by known-secret masking and pattern redaction, not by the index, for every kind of content and not only for discoveries. Iter43 does not change that and does not claim it (S-2). Two more texts belong to this class and are named so that nobody reads rule D as covering them: `final_synthesis`, which the planner writes at the end of a run and which is public state, and the text of an exception that ends the run, which the manager publishes as the error (`manager.py:1112, 1121`).

### 6.3 Worker transcripts

Iter43 changes no earlier byte of a worker transcript. Inventory pages are ordinary tool results under the standard compaction policy; no `CompactionPolicy` is declared, so the stable-history property (`context_compaction.py:163-171`) is untouched.

---

## 7. Deferred, with the contract a later proposal must meet

| Item | Must show before it is proposed again | Bound it must keep |
|---|---|---|
| Capture handle for a cached script or an endpoint | The handle is issued by the lineage disclosure itself, for a consumer and a pointer that `disclose_prior_intent` granted, with independent denial of unauthorized IDs, content, provenance and totals across listing, direct resolution, cached references, ambiguity and a changed policy, and a negative test for the same ID under a different owner. Today `resolve_reference` returns a cached reference before any check and lists the owners of an ambiguous ID (`transactions.py:895-902, 938-946`). | Inside the inventory page bound |
| A worker tool that reads notes or discoveries | A grant that names text, not pointers; the served set a subset of what the planner routed or of a new, reviewed grant; non-evidence by declaration (4.4); filter before merge and before any count; a stable order when a record is withdrawn between pages | 4,000 bytes per result, 20 records, opaque cursor, terminal form |
| Host-attributed observation ("this request got this status") | Exactly one admitted source per row; the row names method, origin, path, account context and time; the label says observed, never verified; no merge across sources | 300 bytes per row |
| `http_extract` `patterns` / `part=summary` | Slice E on at least four recorded runs: consecutive same-body searches saved at 4 per call exceed 5% of all tool calls on the local model, and confirmed reference reads asking only for status exceed 5 per run | 8,000 chars for the whole result including the reference label; header block at most 2,000 chars with a count of omitted lines; at most 4 patterns, 3 with `regex` |
| `http_extract part=definition` | A measured failure rate of hand-written definition searches | 2,400 chars |
| Overflow read of a cut result | A review, triggered by `tool_output_cut` on 1% of calls in two consecutive full runs or by any cut on a verifier tool | In memory, per worker, non-evidence, total retained bytes capped, discarded with the worker |
| Lineage pointer selection, planner context pinning (revision 1, 4.4) | Unchanged from revision 1. The thresholds are prompts to investigate and do not authorize a change of disclosure or evidence policy. | — |

Lineage caps stay as they are: `MAX_WORKER_VIEW_BYTES = 2048`, `MAX_WORKER_VIEW_BUNDLE_BYTES = 11247`, `MAX_TEST_MATRIX_ROWS = 150` (`intent_context.py:61-68`). Revision 1 said raising the planner-side caps would change no byte; that was too strong, since seven active contexts were dropped on the Qwen run. The conclusion stands for the matrix and blockers (6 and 5 of 150, 1 and 3 of 40).

---

## 8. Slices and file ownership

### 8.1 The three designs as they stand

| Design | State when this was written | Files |
|---|---|---|
| **Iter44, ENH-07** | Implemented on `ctype-lab/iter44-enh07-preexit-gate`, head `916f5de`. Not on `main`. The reviewer confirmed at that commit that `_execute` is intact (it sits at `:1345` there). Merged since (`5d197f4`); the joint review of revision 4 read `8d60948`, which contains it. | Against `73027f7` it changes `loop/agent_loop.py` (+524 lines), `judge_cli.py`, `tests/test_judge_post_run.py` and `tests/test_pre_exit_format_gate.py`, and nothing else |
| **Iter43-B, ENH-06** | RFC revision 5 (`scratch/enh06-sqlite-checkpoint-rfc.md`), revised together with this revision. No code. | Its section 7; the joint contract in 8.5 |
| **Iter43** | This document. No code. | Below |

### 8.2 Iter43 slices

| Slice | Source files | Tests | Depends on |
|---|---|---|---|
| **E** | new `script/context_pressure_report.py` | new `tests/test_context_pressure_report.py` | — |
| **0** | `types.py` (`PublicBound`, `ToolSpec.public_bound`, `ToolOutput.public_bound`; `DiscoveryReleaseState`, `ExplorationState.discovery_release` and `discovery_withheld_count`; `discovery_records` filter, `released_discoveries`; one `EngineEventType` member); `tools/executor.py` (rule 2.1, with the bound carried beside the result through `_normalise`; two names in the quiet set); `loop/agent_loop.py` (two hunks inside `_execute`, base `:868-878`: a record call is not evidence, and the `tool_output_cut` event); `tools/transactions.py` (**only** the new method `run_secret_coverage` and the record `SecretCoverage`, after `:282-288`; no existing line changes); README contract entries | `tests/test_contracts.py`, neighbours of `tests/test_executor_resolve_arguments.py`, new `tests/test_executor_output_bound.py`, new `tests/test_run_secret_coverage_rule.py`. The existing `tests/test_run_secret_coverage.py` is not edited (8.5, J-2) | Iter44 merged |
| **A** | `tools/builtin/common/run_api_inventory.py`; `tools/builtin/common/api_inventory.py` (projection, shape check, bound declaration, the coverage block at `:201-225` replaced by the store function; handler document untouched); `prompts/tools/api_inventory/description.md`; `prompts/CHANGELOG.md` | `tests/test_run_api_inventory.py`, `tests/test_api_inventory.py`, `tests/test_proxy_secret_inventory.py` | 0 |
| **B-fix** | `tools/builtin/common/http.py`: the `http_extract` handler (`:1097-1117`), the message of `_stored_record` (`:1191-1196`), the `json` branch of `_extract` (`:1235-1241`), new `fit_json_part` | `tests/test_http_tools.py` | 0 (it uses the result's own bound) |
| **C** | new `discovery_release.py` (policy, ledger, record keys, `release_public_state`, `withhold_all_discoveries`, the seal, `SnapshotObserver`, item builder, needles, rule D and `withhold_matching`, `export_release_checkpoint`, `restore_release_checkpoint`, `trace_decision_content`); `tools/builtin/common/discoveries.py`; `tools/builtin/__init__.py` (`:652`); `app.py`; `engine/runtime.py`; `engine/run_state.py`; `planner/iterative.py`, `planner/frontier.py`, `planner/input_queue.py`, `planner/round_session.py`, `planner/planning.py`; `verdict_tiers.py` (`PUBLIC_STATE_FIELDS`); `ui_node_trace.py` (the content of a planner turn, 6.2); `ui_jobs.py` (one hunk in `get_node_trace`); `prompts/tools/record_discovery/description.md`; `prompts/CHANGELOG.md`. **Not** `engine/manager.py` | `tests/test_discoveries.py`, `tests/test_ui_node_trace.py`, new `tests/test_discovery_release.py`, new `tests/test_discovery_publication.py`, new `tests/test_discovery_snapshot_order.py`, `tests/test_planner_round_session.py`, `tests/test_planner_replay_session.py`, `tests/test_planner_round_delta.py`, lineage wire fixture tests | 0 |

Inside Iter43 the only file with two owners is `prompts/CHANGELOG.md`, which is appended to. Each slice writes `docs/engineering/iter43-<slice>.md` with commands, environment, observations and unverified scope. No slice edits `docs/reviews/defect-register.md`; the coordinator consolidates D-1a to D-1f. Regressions are judged per test file against a base worktree, by comparing the sets of failing tests, not by a pass count.

### 8.3 Where Iter43's hunks sit in files it shares

Ownership is stated once, in J-2 of 8.5. This table only locates Iter43's hunks at `73027f7`. Slice C keeps its logic in the new module, so each hunk is a call, an argument or a single attribute.

| File | Iter43 hunk |
|---|---|
| `loop/agent_loop.py` | Slice 0: two hunks in `_execute`. Iter44 leaves `_execute` untouched (it moves from base `:825` to `:1345` at `916f5de`). Its gate reads `successful_tool_names` filtered to HTTP capture tools, which a record call never enters, so the two changes do not meet. Slice 0 rebases and runs `tests/test_pre_exit_format_gate.py` with its change. |
| `engine/run_state.py` (Iter43 only) | One attribute, `refresh_release()` and `seal_release()`; first statement of `record_summary` (`:714`); the node label (`:768`); one call in `build_public_state` (`:1161`) and one in `public_worker_artifacts` (`:1185`); the field in `build_state` (`:1204`). |
| `engine/runtime.py` | Constructor argument and its pass to the accumulator (`:828`); the observer in `notify_state` (`:843-851`); H4 before `:1178`; routed IDs instead of built items at `:2281-2296`; the item builder at delivery (`:3744-3748`, replacing `:323-351` for discovery items); the seal before `:2595` and its use at `:2602, 2605, 2720`; the exception handler around the loop and the finalization; H7 at the `planner_decision` emit (`:1399-1409`, two arguments); the sealed error at `:2609, 2716`; the emit of `discovery_release_changed`. |
| `app.py` | Policy built at `:3107` and `:3788` and closed at `:3033-3035` and `:3731-3746`; sink display projection (`:4831-4851`); `_summarize_worker` and `_worker_discoveries` (`:6203-6240, 6359-6366, 6404`). |
| `types.py` | Slice 0, as in 8.2. |
| `tools/transactions.py` | Slice 0: one new method and one record. |
| `ui_node_trace.py` (Iter43 only) | The keyword `public_state` of `read_node_trace` (`:462-470`) and its pass to `_planner_trace` (`:428-432`); one call to `trace_decision_content` on the content of a planner row where the turn is built (`:446-457`). The worker scope is not touched. |
| `ui_jobs.py` | One hunk inside `get_node_trace` (`:4621-4631`): the state lookup of `get_state` (`:4486-4500`) with every failure mapped to `None`, and the argument. ENH-06 owns the rest of the file and does not edit this method. |
| `engine/manager.py`, `tests/test_run_secret_coverage.py` | None. |

### 8.4 Order and owner

The order is J-1 of 8.5: Iter44, then slice 0, then A and C, then ENH-06 R3. In each pair the design that merges second owns the rebase and the pair's test: the slice 0 implementer for Iter44 with Iter43, the ENH-06 R3 implementer for Iter43 with ENH-06 (the shared test of J-7). The merge queue has one holder, the coordinator of run `run_2637861ce4d5`, who dispatches all three designs (decision 12.9).

Contract entries (README "계약 변경 절차"): GUARD kind `tool_output_cut`; engine event `discovery_release_changed` and its reason codes `sanitizer_alters`, `secret_match`, `context_reference`, `identifier_excluded`, `coverage_unverified`; the display value `<invalid>`; output version 2 of both inventory tools with their overflow documents; the two overflow texts of `http_extract`; public key `discovery_withheld_count`; the fixed text `[withheld]` in public decision text, in the `planner_decision` event and in the result's `error`; the same text and the key `intent_count` in a planner turn of the node trace, whose schema name `node-trace-1` does not change; `ExplorationState.discovery_release`; `ToolSpec.public_bound` and `ToolOutput.public_bound`. Existing strings are not renamed.

### 8.5 Joint contract with ENH-06

This block is the single statement of everything the two designs share. Its text is identical, byte for byte, in Iter43 revision 6 (section 8.5) and in ENH-06 revision 5 (section 7.2). Where another sentence of either document disagrees with it, this block holds and the other sentence is a defect. A change to it is a change to both documents.

**J-1 Merge order.**

| Step | What merges | Condition |
|---|---|---|
| 1 | Iter44 (ENH-07) | None. It changes `loop/agent_loop.py`, `judge_cli.py` and two test files. |
| 2 | Iter43 slice 0 | Rebased on Iter44. |
| 3 | Iter43 slices A and C, in parallel | After slice 0. |
| 4 | ENH-06 R3, then R4 and R5 | After Iter43 slice C. |
| Any time | Iter43 slice E; ENH-06 R0; the new files of ENH-06 R1 and R2 and their hunks in files only ENH-06 owns | They touch no file another design touches, except `ui_jobs.py`, where the two designs edit different methods (J-2). |
| After step 2 | Iter43 slice B-fix; the `tools/transactions.py` hunk of ENH-06 R1 | Both use what slice 0 adds. |

In each pair the design that merges second rebases and runs the pair's test. One coordinator holds the merge queue.

**J-2 File ownership.** "Owner" means the only design that edits the file. "Split" means both edit it and the hunks are disjoint: neither design changes a line the other adds.

| File | Iter43 | ENH-06 | Rule |
|---|---|---|---|
| `engine/run_state.py` | **Owner** (slice C): the release state attribute, `refresh_release`, `seal_release`, the handoffs H1 to H3, the node label, the field in `build_state` | No edit. Its accumulator participant lives in `engine/checkpoint.py` and reads and replaces collections from outside. For the release state it calls the two functions of J-6 | ENH-06's census test reads this file and fails on an attribute without a class (J-6) |
| `engine/manager.py` | No edit. Snapshot order and the failure projection are enforced inside the engine (Iter43 section 3.3) | **Owner**: the run lock, `recover_run`, everything in ENH-06 section 5 | ENH-06 keeps `on_state` a plain assignment and passes the same hooks to a recovered run |
| `tools/transactions.py` | **Split**, slice 0: adds the method `run_secret_coverage` and the record `SecretCoverage` after `run_secret_index_state`. Changes no existing line | **Split**, R1: adds `set_run_secret_observer` and the call that notifies the observer after `add_values` at the capture sites. Changes no line slice 0 added | `run_text_proven_clean` is not a store method. It lives in `run_checkpoint.py` and is built from `run_secret_coverage`, `run_secret_epoch` and `run_text_contains_secret` |
| `tests/test_run_secret_coverage.py` (exists at `73027f7`) | No edit. Slice 0 puts its tests in the new file `tests/test_run_secret_coverage_rule.py` | **Owner**: one edit, the value `resumed` appended to the pinned list of gap values | — |
| `tools/secret_index.py`, `tools/auth.py`, `engine/pause.py`, `server/api.py`, `run_plan.py`, the new ENH-06 modules and tests | No edit | **Owner** | — |
| `discovery_release.py` (new), `tools/executor.py`, `tools/builtin/**`, `planner/*`, `verdict_tiers.py`, `ui_node_trace.py`, `tests/test_ui_node_trace.py`, the new Iter43 tests | **Owner** | No edit | — |
| `ui_jobs.py` | **Split**, slice C: one hunk inside `get_node_trace`, which reads the run's public state and passes it to the trace reader | **Split**, R0 and R4: everything in ENH-06 section 5 | ENH-06 does not edit `get_node_trace`. Iter43 adds no method and changes no other line of the file |
| `engine/runtime.py` | **Split**, slice C: the snapshot observer and the seal, H4, H5 at delivery, the emit of `discovery_release_changed` | **Split**, R3: `resume=`, the restore branch, the commit call as the first statement of the loop body, the close after the loop, the loop-exit check before the post-loop cancellation check, the dispatch record | Slice C first. ENH-06 adds calls only and moves no line of slice C |
| `app.py` | **Split**, slice C: policy construction and close, the sink's display projection, `_summarize_worker`, `_worker_discoveries` | **Split**, R3 and R4: writer and proof wiring where the engine is constructed, `describe_engine`, the credential-set callable | Both add an argument where the engine is constructed; the second to merge keeps both |
| `types.py` | **Split**, slice 0: `PublicBound`, the two `public_bound` fields, the release state type and field, one `EngineEventType` member | **Split**, R3: `RUN_RECOVERED` and `CHECKPOINT_CLOSED`, two `IncompleteWork` reasons in a docstring | Enum members are appended; keep all |
| `README.md` contract notes | Its own subsection | Its own subsection | Appended; neither edits the other's text |
| `loop/agent_loop.py` | Slice 0: two hunks inside `_execute` | No edit | Iter44 owns the rest of the file and merges first |
| `run_db.py`, `intent_context.py`, `judge_cli.py`, `model/exchanges.py`, `engine/permissions.py` | No edit | No edit | — |

**J-3 Checkpoint order.** One order, the same in both documents.

1. A round commit is the first statement of a loop iteration (`engine/runtime.py:1100-1104`). It is above the sweep bookkeeping, the pause gate (`:1120`), `planner_round_started` (`:1151`) and Iter43's handoff H4 (before `:1178`).
2. The commit begins with a release refresh of its own, Iter43's handoff H6: `acc.refresh_release()`. It is called before `event_lock` is taken, because a refresh may emit `discovery_release_changed`.
3. Under `event_lock`: the fence, the quiescence check (J-4), the export, the proof and the write, in that order.
4. H4 runs later in the same iteration, after the pause gate, and decides what the planner of that round sees.

The commit is not placed after H4. H4 sits below the pause gate and below `planner_round_started`. A commit there would leave a paused run without its last round on disk, and it would put an event of the next round under the head's watermark, which the tail rules of ENH-06 section 4.3 do not allow. H6 gives the property the order exists for: a checkpoint never holds a release state that no refresh produced for the state it exports.

**J-4 What a checkpoint holds of the discovery release.**

- The release state is *quiescent* when no ID is withheld and the run is not suspended. A commit requires a quiescent state. Otherwise the store is closed with reason `withheld_state` or `coverage_unverified`, and the run continues without recovery.
- Of the release state the store holds one integer, `withdrawals` (class K). It holds no ID and no text of a record that is not released, in any form: a discovery ID is a digest of kind and value, and the value of a withheld record failed the release rule.
- At a quiescent commit every record in the summaries is released. Its value and note are class A text and need ENH-06's proof like any other text.
- The policy's decision memory, the ledger and the snapshot counter are rebuilt and never stored.

**J-5 Restore contract.** A recovered engine performs these steps in this order, before its first snapshot, its first planner state and its first prerequisite.

1. Secret coverage is marked incomplete with the gap `resumed`.
2. The accumulator participant replaces the collections from the store.
3. `restore_release_checkpoint(acc, withdrawals)` puts the ID of every record in the restored summaries into `withheld_ids`. It sets `withdrawals` to the stored value plus one when at least one record was restored, and to the stored value otherwise. `suspended` starts false; under the `resumed` gap every refresh suspends anyway.
4. Only then is the snapshot observer attached and the loop entered.

The consequences are the same in both documents. A recovered run shows no discovery made before the crash on any surface, only the count. A discovery recorded after the recovery is admitted and is never released, because coverage stays incomplete for the rest of the run. The first recovered planner request is a snapshot. A recovered run writes no checkpoint.

**J-6 Interface between the designs.** Iter43 slice C provides these functions in `discovery_release.py`, and ENH-06 calls them from `engine/checkpoint.py`:

| Function | Contract |
|---|---|
| `export_release_checkpoint(acc) -> ReleaseCheckpoint` | Reads the release state under the release lock. Returns `withdrawals: int`, `quiescent: bool` and `reason`, which is empty, `withheld_state` or `coverage_unverified`. It never returns an ID or a text. |
| `restore_release_checkpoint(acc, withdrawals: int) -> None` | Step 3 of J-5. It raises when a snapshot was already built from this accumulator. |

Iter43 slice 0 provides `TransactionStore.run_secret_coverage(run_id) -> SecretCoverage` with `verified: bool`, `index_present: bool` and a reason code. ENH-06's proof requires `verified and index_present` before and after the probes of one commit.

Classes for ENH-06's census: `withdrawals` is C and K; `withheld_ids`, `suspended` and the sealed decision are Z; the policy handle is D; the decision memory, the ledger and the snapshot counter are R.

**J-7 One test for the hand-off.** Iter43 C-16 and ENH-06 AT-25 are one test in one file, `tests/test_recovery_discovery_handoff.py`, owned by ENH-06 R3, which merges second. It asserts: a commit with a withheld ID or under suspension closes the store; a quiescent commit stores `withdrawals` and no ID of a withheld record; after a recovery the first installed snapshot, the first planner request and the first prerequisite contain no discovery value and no discovery ID from before the crash, `discovery_withheld_count` equals the number of restored IDs, and `withdrawals` is the stored value plus one. Twin: the same run without a crash releases the records.

**J-8 Budgets that neither revision changes.** Inventory page 16,000 bytes. `snapshot_cache` 8 entries of at most 2,000,000 bytes. `js_parse_cache` 32 entries of at most 600,000 bytes. Overflow constants at most 512 bytes. Planner `discoveries` 64,000 chars, 100 items, 300 chars per value, 8 followers. Routed item 4,096 chars, 10 items per intent. 50 discovery IDs per worker; value 2,000 chars, note 300, `source_call_id` 128. `http_extract` JSON value 8,000 chars, label 800. Checkpoint item body at most 1 MiB; proof windows of 8,192 chars taken every 4,096; proof budget 5 s per commit; one recovery per run.

---

## 9. Acceptance tests

Each test names the contract it protects. A denial is paired with an allowed twin so an implementation that always refuses fails. Expected values come from fixed inputs. "Base" is `73027f7`. A test is cited by slice and number, for example A-8 or C-10.

**Slice 0**

1. *Emission rule.* A test tool with a bound: the content is the projection's return value; a projection that raises, or returns more than `max_bytes` bytes, gives the overflow constant; a text that fits before masking and not after (a one-character known secret repeated) gives the overflow constant; a text of 3,000 two-byte characters under a bound of 4,000 gives the overflow constant, which a count in chars would have passed; a projection that joins two pieces into an occurrence of a known secret gives the overflow constant; a `validate` that returns false gives the overflow constant; under a cap of 2,000 a 3,000-byte projection gives the overflow constant with `truncated` false; under a cap of 100 the base cut and marker apply with `truncated=True`. A spec without a bound produces base bytes. A synthetic result is not processed. An error result is processed only when it carries its own bound. Registration refuses an overflow constant over 512 bytes and one that fails the bound's own `validate`. *Across normalization* (2.1): a handler that returns `ToolOutput` with its own bound, once as an error and once as a success, and a self-authorizing handler that returns `policy_blocked` with a bound: the bound is applied to each emitted result. With the copy removed from `_normalise` the generic cut applies instead (mutation check). A handler that fits its text to exactly the bound, with a known secret shorter than the mask token occurring in it: the emitted content is the overflow constant, because the size that counts is taken after the masking. A bounded result in a `PrivateTextCatalog` reaches the rule. A handler that raises and one that times out produce base bytes, with no bound applied. A structure test reads `tools/executor.py` and fails when a `ToolResult` is built from a `ToolOutput` without its bound beside it.
2. *Cuts are counted.* An oversized output of an unbounded tool yields exactly one `tool_output_cut` event with step, call ID and name; an uncut result yields none; the existing attestation tests pass unchanged.
3. *Quiet schema errors.* An over-length `value` carrying a marker: on base the error text contains the marker (the test fails there); after the change it names the property and keyword only. Twin: the schema error of a tool outside the quiet set is byte-identical to base.
4. *A record call is not evidence.* After an OK `record_discovery`, its call ID is absent from the evidence set given to the next handler and from the summary's `evidence_ids`. Twin: an HTTP call ID is in both.
5. *State field.* A state with no release state serializes byte-identically to base. `discovery_records` skips a withheld ID and returns nothing while suspended. Public state never contains the field.
6. *One coverage rule* (`tests/test_run_secret_coverage_rule.py`). On the fixture of `tests/test_run_api_inventory.py:139-170`, a durable capture that was not indexed: `run_secret_coverage` reports `verified` false and `index_present` true while the index alone reports complete. Twin: verified once every durable capture is indexed. A sink whose count raises, and an index with a gap, are not verified. A run with no index reports `index_present` false. Both inventory tools return base bytes on these fixtures.

**Slice A**

1. *Pages are bounded and complete.* 400 endpoints including multi-byte paths, quotes and backslashes, a row with 40 parameters and a 3,000-byte path, through the real `DefaultToolExecutor` with default limits: every result is valid JSON of at most 16,000 UTF-8 bytes with `truncated` false; following `next` shows each kept row of the generation exactly once, in order; the oversize row is counted and never shown; the same call twice gives identical bytes.
2. *Recorded shape, before and after.* A fixture sized like the first call of 27b5430f: on base the result is cut and is not valid JSON; after the change it is valid and `analysis_status` and `issues` precede `endpoints`.
3. *Scripts cannot crowd out rows.* 60 cached and 60 unfetched scripts with 190-byte URLs: the head is at most 8,000 bytes, `scripts_omitted` is exact, at least one row is shown, later pages carry no script array.
4. *Secrets between pages.* A secret registered after page 1 that matches a row due on page 2: the row is absent, `secret_withheld` counts it, a neighbouring row is present. Under unverified coverage the result equals a stored withheld document with `next: null`. No cursor contains a path or parameter of the fixture.
5. *Generations.* Traffic added between pages: the old cursor still reads the old generation, reports `superseded: true` and repeats no row; a call without `after` shows the new row. A cursor of an evicted generation, of another run, and of a generation built for another worker's local captures each return the same fixed expired bytes. A malformed `after` is refused without quoting it.
6. *No loop.* For every non-terminal page the ordinal in `next` is greater than the one in `after`.
7. *`api_inventory` public document.* 500 endpoints through the executor: valid version 2 JSON of at most 16,000 bytes with six codes; the fitting order matches a stored expectation; `capture_tool_result` still stores 500 endpoints from an internal document identical to base; a marker secret is in neither; a document over 2,000,000 chars still records the explicit overflow failure. With ten `next_fetches` of 1,000-byte URLs and a 250-char host the result still fits and `next_fetches_omitted` is exact. A masked document that no longer parses gives the overflow document with `truncated` false; on the revision 2 design this case was the legacy cut. A masked document whose keys were rewritten gives the overflow document as well.
8. *Masking after sizing, and masking that breaks the shape.* (a) A page fitted to just under the bound whose rows contain a one-character known secret 300 times: the emitted content is the overflow document, valid JSON under 512 bytes. Repeating with the same `after` and half the `max_results` returns a valid page that starts at the same ordinal. (b) A page that fits, a row whose statuses are `[200,401]` and the known secret `200`: the masked text is not JSON and the emitted content is the overflow document. (c) The known secret `endpoints`: the masked text parses, the required key is missing and the key `[masked]` is unknown, and the emitted content is the overflow document. It is still the overflow document with either half of the check disabled, which shows that each half refuses alone. (d) Structural keys, one case each: the known secrets `page`, `next`, `summary` and `method`, and the fragment `endpoint`. Each masked text parses and each gives the overflow document. (e) *The lists match the handler.* The unmasked output of the handler for a first page, a later page, the last page, the withheld document, the expired document and the uncached build each passes `is_inventory_page_v2`, and so does the overflow constant; a key added to the handler without its list fails here. Twin: the same pages without the secret are emitted unchanged, and a known secret that occurs only inside a path value yields a valid page with that value masked. On the revision 3 design the masked pages of (b) and (c) were emitted. On the revision 4 wording, with `endpoints` optional, the page of (c) passes with no rows (mutation check).
9. *Request size.* The worker tools array grows by under 400 chars against base; the planner prompt ceilings in `tests/test_planner_worker_tool_catalog.py` pass untouched.
10. *Retention by content.* After 20 generations at most 8 snapshots are held. A build of 6,000 rows with 40 parameters each keeps at most 5,000 rows and 20 parameters, measures at most 2,000,000 bytes, and reports the fixed issue sentence. A bundle with 5,000 candidates keeps 2,000 in at most 600,000 bytes and gives the same result on the second call. After 40 distinct bundles at most 32 parses are held.

**Slice B-fix**

1. *JSON oversize.* On base a value over 8,000 chars is cut with no marker (the test fails there). After the change: at most 8,000 chars of the value, a marker naming the shown and the full size, a shape line; a deeper pointer returns complete JSON.
2. *Bound at emission, through the executor.* Every assertion reads the result of `DefaultToolExecutor.execute`. A reference record whose value contains a one-character secret 2,000 times, once known as a display secret and once known only to the executor, and a value of four-byte characters: each whole result is at most 16,000 bytes, ends on a character boundary, carries the label once and is unchanged by another masking pass. A secret known only to the executor that straddles char 8,000 of the value: no part of it is in the result. A known secret equal to a word of the marker: the result is the overflow text.
3. *Error text.* A `pointer` of 50,000 chars: the result is at most the label plus 300 chars of message and at most 4,800 bytes, and does not contain the pointer's tail. Twin: a short wrong pointer gives the base message.
4. *Masking.* A credential reflected in the value is masked. Twin: the same body without it is shown.
5. *Lookup failure.* A worker that holds 500 transactions asks for an unknown ID: the result lists 20 IDs and `; 480 more not listed`, is at most 4,800 bytes after the executor, and contains none of the other 480 IDs. On base it lists all 500 (the test fails there). Twin: with 3 transactions the message lists the 3 and no count. The two other callers of `_stored_record` produce the same bounded message.

**Slice C**

1. *D-1a, before and after.* A 600-char value: on base the stored value ends with `... [truncated 360 chars]` and the stored ID differs from the reply; after the change the stored value equals the argument, the IDs are equal, the planner shows 300 chars with `value_chars: 600`, and a routed worker receives all 600.
2. *D-1b and sanitizers.* A value that display redaction would alter, and the value `/etc/passwd`, are each refused with a fixed text that does not quote them, and nothing is stored. Twins: the same value without the credential-like part, and `https://bank.example/etc/passwd`, are stored with the replied ID.
3. *One admission.* A scripted worker makes valid, repeated, invalid, record-anchored and 51 distinct calls: the IDs answered "recorded" equal the IDs in the summary, in call order, and the 51st distinct call is refused. A repeat with the same note and source returns the first reply. A repeat of the ID with another note, and one with another `source_call_id`, are each refused with the fixed sentence and leave the stored record unchanged.
4. *Policy, deny and allow.* A marker secret known to the index, placed in a value raw, percent-encoded and plus-encoded, and in a note: each call is refused and nothing is stored. Twin: a clean record is stored and present in the planner payload, a prerequisite, public state and the result artifacts. A policy that raises releases nothing. A check with an index that exists only under the planner run ID still finds the marker, which shows the binding is the host's.
5. *Coverage disagreement.* On the fixture of test 0-6, a durable capture that is not indexed while the index reports complete, a record made now is admitted and is absent from the planner payload, a prerequisite, public state and the result artifacts; `discovery_withheld_count` is 1. After the capture is indexed the record is present on all four. Twin: coverage verified from the start. An engine built without a policy releases the record nowhere; revision 2 released it everywhere.
6. *Live state, in order.* An observer keeps every snapshot it is given. For a record the policy withholds, no snapshot at any time contains its value, its ID or its node. Twin: a released record is in the first snapshot after its summary, with a node labelled kind and value. Order: two threads call `notify_state`. The first is held at a barrier after it built its snapshot; a secret is registered that withdraws a released record; the second thread builds and installs; the first is let go. The last installed snapshot does not contain the record, the stale snapshot was dropped, and the installed numbers rise strictly. After the seal a further `notify_state` installs nothing. On base the stale snapshot is installed last (the test fails there).
7. *Events.* The complete public event stream of a run in which a worker records a marker value with a marker note: no event contains either marker or the substring `disc_`, and `tool_activities[].preview` of the call is `discovery recorded`. On base the `TOOL_CALL` event contains the marker (the test fails there). A call whose `kind` is a 500-char marker string, one whose `kind` is a number and one whose arguments did not parse: each public `TOOL_CALL` record is `{"kind":"<invalid>"}` and no event contains the marker. Twin: a valid call shows its kind.
8. *Artifacts, graph, decisions.* For a withheld record: absent from `worker_artifacts[].summary.discoveries`, no `discovery:<id>` node or edge, and no public decision lists its ID. A public decision whose `summary` quotes the record's shown text, and one whose `stop_reason` quotes its note, read `[withheld]` in that field, in the public state and in a `planner_decision` event emitted after the withdrawal. Twin: all three present for a released record, with both decision texts unchanged; and while the record is withheld a decision that quotes neither text keeps its bytes.
9. *Late secret.* A record released in round 1, the secret registered before round 2: absent from the round 2 payload, frontier and input queue; routing its ID yields no item; the event log holds one `discovery_release_changed` event with a count for `secret_match` and no value and no ID.
10. *The planner request as sent.* Each case runs once with a resuming test client and once with a replay client, and every assertion reads the messages the client received. (a) *Withdrawal.* Round 1 shows a marker value and the recorded decision's summary quotes it; the record is withdrawn. The round 2 request consists of the system message, the state and the briefs; no message of any role contains the marker; `prior_decisions[0].summary` is `[withheld]`; the resuming client's sessions for the old key were released and the replay client's `planner_round_shape` says `snapshot`. (b) *Preview quote.* The record's value has 2,000 chars and the round 1 summary quotes exactly the 300 chars the planner was shown; the record is withdrawn. Same assertions, with the 300 chars as the marker. On the revision 3 rule the summary is sent unchanged (mutation check). (c) *Never released.* The round 1 summary contains a marker URL the planner wrote itself. In round 1 a worker records that URL while coverage is unverified, so the record is admitted and never released, and `withdrawals` stays 0. The round 2 request is a snapshot, no message of any role contains the marker, and the summary is `[withheld]`. With a stamp made of the counter alone the round continues and the assistant message carries the marker (mutation check). (d) *Suspension ends.* Coverage verifies before round 3: one snapshot, the summary is shown again, round 4 continues. Twin A: without any of this, round 2 continues and the summary is unchanged. Twin B: another record is withdrawn whose text the summary does not contain: snapshot, summary unchanged.
11. *State bytes.* A state without discoveries and one within the limits of K3 equal the stored wire fixtures. For the pairs first discovery, follower added, 101st record and withdrawal, `apply_state_delta(old, state_delta(old, new))` equals `new` exactly; nothing is asserted about operation kinds.
12. *Item bounds and delivery.* A value of 2,000 quote characters with a note of 300 backslashes and a 128-char call ID: the routed item is valid JSON of at most 4,096 chars with `note_omitted` and `value_chars: 2000`. A value containing `<<<`, `>>>`, quotes and backslashes arrives inside the fence with its delimiters escaped. A known secret added after the decision and before emission yields no item. A record that is released when the wave is prepared and withdrawn during the dispatch pause, and one withdrawn while its worker waits in the pool: the worker's first message contains no item for it. Twin: without the withdrawal the item is present. In the planner payload a record with 40 followers shows 8 and `followed_by_count: 40`; 100 records with 300-char quote values give a list of at most 64,000 chars with an exact `discovery_omitted_count`; the payload parses back to the same strings.
13. *Publication, real SQLite.* A run with a clean record and a record whose secret was registered after admission is published and closed; `run.sqlite3` is copied to a separate folder and reopened. The public report bytes of that revision equal an expectation stored with the input: the clean record with its ID and evidence references, no marker, `discovery_withheld_count: 1`. A fixture of an earlier run with a stored 240-char preview restores byte-identically.
14. *Failed runs, real SQLite.* Three runs that each released a record and then fail: (a) the planner answers `ABORT` with a `summary` that quotes the record's shown text and a `stop_reason` that quotes its note, and no earlier decision quotes either; (b) a worker fails with an error text that quotes the value, and the run stops on worker failure; (c) an exception is raised inside the engine. For each, the copied and reopened `run.sqlite3` holds a revision with no discovery value, no discovery ID and no discovery node, and the count of recorded discoveries; for (a) and (b) `EngineRunResult.state`, `worker_artifacts[].summary.discoveries` and the last snapshot the observer installed agree with it; the run's status view matches. For (a) in addition: the public decision of the aborting round reads `[withheld]` in `summary` and in `stop_reason` and keeps `round_index` and `action`; `EngineRunResult.error`, the `error` of `engine_run_finished`, the status view and both fields of that round's `planner_decision` event read `[withheld]`; the result's `stop_reason` is still `planner_aborted`; and neither marker occurs in the report bytes or in any row of `public_events` of the reopened archive. For (b) the result's `error` reads `[withheld]`. (d) A run whose seal finds coverage unverified publishes none either. Twins: the same run ending `COMPLETED` publishes the record in all three outputs, and so does a cancelled run; an `ABORT` whose `summary` and `stop_reason` quote no record keeps both texts and its `error` byte for byte in the state, the event and the result, so an implementation that always withholds fails. On the revision 3 design (a) and (b) publish the record; on the revision 4 design (a) publishes both markers in the decision, in the event and in `error` (mutation checks). *Trace.* For each run the planner trace is built from the events and the state of the reopened archive and from the copied exchange database. For (a): no `turns[].content` and no `rounds[].summary` contains either marker; the content of the aborting attempt parses to an object whose `action` is `abort` and whose `summary` and `stop_reason` read `[withheld]`; an earlier accepted attempt whose summary quotes no record shows that summary byte for byte; an attempt that the planner client rejected, whose text quotes the shown text inside invalid JSON, reads `[withheld]`; and an attempt whose intents name the record's ID shows `intent_count` and no ID. For (b) and (c) no `turns[].content` contains the value or a discovery ID. Read with no state, the same trace shows `[withheld]` in both fields of every turn. Twins: for the run that ended `COMPLETED`, and for a failed run that recorded no discovery, `turns[]` is byte-identical to the trace at `3ccaec9`, the rejected attempt included, so an implementation that always restricts fails; for the `ABORT` that quotes no record, the turn shows both texts byte for byte, so an implementation that withholds every text of a restricted trace fails. On the revision 5 design the turn of (a) shows both markers (mutation check).
15. *Readers.* The structure test of 4.1.
16. *Recovery hand-off.* The shared test of 8.5 (J-7), in `tests/test_recovery_discovery_handoff.py`, landing with ENH-06 R3.
17. *Record-level decisions.* Two workers record the same kind and value. Both records are admitted clean. Then a secret is registered that occurs only in the second record's note. After the next refresh the ID is absent from the planner payload, a prerequisite, public state and the result artifacts, and a spy on the policy shows it was asked about the second record's key. Twin: without the secret both workers' summaries show the record. A memory keyed by ID that probes one record per ID keeps the ID released (mutation check).
18. *One sealed decision.* A secret is registered, through a fault hook, between the construction of the result state and of the result artifacts: the two either both show the record or both omit it, and the last installed snapshot agrees with them.

**Slice E**

1. On a small synthetic run directory the report equals a stored JSON expectation using the definitions of 1.1, plus: attempts against confirmed reference reads, `tool_output_cut` counts, overflow documents per tool, discoveries per worker, reply and stored ID mismatches, refusals and release changes per reason code, and whether secret coverage was unverified.
2. Databases are opened read-only; sizes and modification times are unchanged; a missing private database yields the sections that do not need it and names the ones skipped.

No live run is requested. The first use of slice E is on archives that already exist.

---

## 10. Guarantees and what is not guaranteed

| Surface | Guarantee | Mechanism |
|---|---|---|
| Inventory results | Each is a version 2 document that parses, has the declared shape, is unchanged by the executor's masking and has at most 16,000 bytes, or the overflow document; under a cap below 512 the marked cut. No string matching a run secret is released, also one registered after an earlier page; nothing under unverified coverage; a cursor carries no target text. | Rule 2.1 after masking; `releasable` per string per call; withheld and overflow documents; opaque cursor |
| `api_inventory` public document | Adds no string that was not in the masked document; the internal channel keeps one producer and its overflow failure. | Projection of masked content; unchanged special case |
| Discovery value, note and ID on every surface outside the private ones | Shown only for an ID whose every record the host policy released at the last handoff: coverage verified against the index and the durable count, text unchanged by every sanitizer, no index or context match in three forms, identifiers clean. Events hold none of the three and no text a model chose. | One policy and record keys (3.3); H1 to H6; `release_public_state`; display projection |
| Live status | A snapshot is never installed after a newer one, and none after the seal. | `SnapshotObserver` |
| What a run publishes at its end | The result state, the result artifacts, the result's `error` and the last snapshot release the same records. A run that ended `FAILED` or by exception, or whose seal could not verify coverage, releases none, and its public decisions, the `planner_decision` event of an aborting decision and its `error` do not contain the shown text or the note of any record. | The seal; `withhold_all_discoveries`; rule D with every record |
| Public decision text and the result's `error` | A `summary`, a `stop_reason` or an `error` that contains the shown text or the note of a record that is unreleased when the text is published reads `[withheld]`, in public state, in the `planner_decision` event and in the result. | Rule D in `release_public_state`, at H7 and in the seal (3.3, 6.2) |
| Planner turns of the node trace | When the run's public state reports a withheld discovery, or cannot be read, a planner turn shows `action`, `proposed_outcome`, the number of intents, and a `summary` or `stop_reason` only where the public state shows the same text in the same field. It shows no intent and no discovery ID. Otherwise the trace is unchanged. | The closed projection of 6.2 over the public state |
| Discovery identity | The ID in the reply is the ID of the stored record, the stored value is the submitted text, every ID answered "recorded" is in the summary, and a record is never replaced by a later call. | Ledger |
| Evidence | A record call is not evidence, in the loop and in the summary. A cut result is evidence of a call but not of a complete, successful one. | 4.4 |
| Planner request | No request carries an unreleased record. No request carries a decision summary that contains the shown text or the note of an unreleased record, whether or not the record was ever released. No request after such a match, or after a withdrawal, carries the earlier conversation. | H4; rule D; the release stamp (6.2) |
| Routed worker text | Built when the worker is started, from the release state of that moment. | H5 at delivery |
| Bounds | Every changed output has a bound on the whole emitted text, in one unit, checked after the last masking, and a terminal form (5). Both inventory caches are bounded by content. | Enforcement at the emission point |

Not guaranteed, and not claimed:

- The worker's private audit log holds the argument as submitted, masked only by known secrets and patterns, because it is written before the handler runs.
- Text already sent to a provider or to a started worker is not recalled. A revision already published is not rewritten.
- A pause that begins after a worker's items were built and before its first model request delays text that was releasable when it was built. A record withdrawn during that pause still reaches that worker.
- A summary that quotes less than the shown text of a record, and text that a model wrote in another section after reading a value, are not found by this gate (6.2, S-2).
- A `planner_decision` event emitted while a record was released keeps the decision's text when the record is withdrawn later, and when the run fails later for a reason other than that decision. Events are not recalled.
- The text of an exception that ends the run is published by the manager as the error and does not pass rule D. `final_synthesis` is planner text in public state and belongs to the text a model wrote in another section (6.2, S-2).
- In the node trace, the `reasoning` of a planner turn, the arguments of its tool calls and every worker turn are model text read from the private exchange database and the worker log. They are shown after the trace's own sanitizers, as before Iter43, and do not pass rule D (6.2, S-28).
- A value that contains a secret the index does not hold, while coverage is verified, is released. The index is the host's knowledge of secrets, not a classifier.
- A model can record a wrong value. Nothing here verifies a discovery.

---

## 11. Stewardship: improvements beyond this iteration

Ordered by how much risk each removes. S-4 and S-6 of revision 2 are now partly inside the design (the ledger; `public_bound`) and are restated as what remains. S-18 to S-23 are new in revision 4 and S-24 to S-27 in revision 5 and S-28 in revision 6; they stand at the end of the list.

- **S-1 Display records are still a data source elsewhere.** D-1 existed because a summary was rebuilt from records cut for the UI. `incomplete_work.detail` and `failed_candidates.detail` reach the planner the same way, cut at 240 chars in the middle of JSON (7 of the 12 real cuts on the Qwen run). The sink should keep one uncut, masked assembly record per call and let each reader cut for itself. The ledger is the first instance.
- **S-2 Planner sections outside the secret index.** Worker `final_text`, intent names and targets, findings and assets reach the planner and the report with known-secret masking and pattern redaction only. Section 6.2 closes decision summaries for discovery text and nothing else. This deserves its own defect entry against the planner payload and its own review: either each section reports what it withdrew, or the payload's string leaves are probed when the exclusion epoch changes, with the cost measured first (a probe is one HMAC per character per indexed length, `tools/secret_index.py:104-112`).
- **S-3 A public state type.** `ExplorationState` is both the private state and the published one, so publishing an unprojected state is not a type error; the manager's failure path did exactly that with a cached snapshot. A distinct `PublicState` that only `build_public_state` and the failure projection can construct would make every future gated field safe by construction, and would let the engine hand the manager a sealed snapshot on every exit instead of the manager reusing whatever it cached.
- **S-4 The release triple as a pattern.** Decide at entry, refresh at each handoff, project for the public. Other model-authored records that reach public surfaces could use the same three functions instead of a per-field mask. The policy should stay the only place that knows the list of sanitizers.
- **S-5 Evidence role on `ToolSpec`, derived once.** The loop keeps three maps and several name comparisons, and the summary derives evidence membership a second time from display records (`app.py:6404-6405`). A declared role (observation, record, memory) read by both would make 4.4 mechanical and is the precondition for any tool in section 7.
- **S-6 Declared bounds for every tool.** `public_bound` now exists for two tools. A registry test that every builtin tool declares one, or is a listed exception, turns the convention at `xss/js_discovery.py:117-119` into a contract.
- **S-7 Cross-worker reads and lineage parity.** `resolve_reference` serves a cached reference before any check and names the owners and intents of an ambiguous ID to any worker (`transactions.py:895-902, 938-946`). The run-wide inventory aggregates every worker's traffic without the producer rules. Neither is changed here. Both should be reviewed against `disclose_prior_intent` before any handle work.
- **S-8 A per-run resource registry.** Run-scoped resources are released by hand in `close_resources` (`app.py:3731-3746`) in an order that now matters: the policy must close before the index is cleared. A registry with declared order would make that a property of registration.
- **S-9 Index before store for proxy captures.** A proxy capture is written durably and indexed afterwards (`transactions.py:340-350`). Indexing first, or under the store lock as tool captures are, would remove the momentary disagreement and with it the reason `suspended` cannot be sticky.
- **S-10 Display projection declared on the tool.** The sink has name-bound cases for `xss_spa_inspect`, `xss_surface_map` and now `record_discovery` (`app.py:4713-4720, 4805-4826`). A `ToolSpec` field for what a display record may show would replace them.
- **S-11 One three-state secret probe.** `run_text_contains_secret` answers "clean" for a run ID with no index, and `candidate_contains_run_secret` treats an unbound worker ID as a run ID (`transactions.py:290-316`). `run_secret_coverage` fixes the coverage half. A probe that answers clean, match or unchecked would fix the other and remove the hand-written `is not False` at `sqli/sqlmap.py:258` and in the BOLA tools.
- **S-12 Smaller engine units.** `ExplorationEngine.run` is about 2,000 lines of closures (`runtime.py:707-2721`), which is why H1 to H6 and the seal have to be listed by line. ENH-06 proposes a `RoundLoopState` type after both designs land; the handoffs should become methods of it. `http.py` (1,544 lines) and `app.py` (6,680 lines) have the same problem at file level.
- **S-13 A floor for `HARNESS_MAX_TOOL_OUTPUT_CHARS`.** Any positive integer is accepted (`config.py:819-821`). A minimum of 1,024 would make the bounded documents unconditional.
- **S-14 A dead read.** `vuln_lab_campaign.py:94-96` reads `state["discoveries"]`, a key the state does not have; discoveries live under each summary. It yields nothing today and should be fixed or deleted.
- **S-15 One vocabulary for "shortened".** Six marker forms exist. One helper that states kept, omitted and how to get the rest would let prompts teach one convention.
- **S-16 Body storage by content hash.** Nine copies of one bundle are 44% and 73% of the traffic bytes in the two archives. It changes the traffic schema and the restore contract and needs its own RFC under `docs/evidence-management/`.
- **S-17 `run_api_inventory` description in `prompts/`.** It is the one inventory tool whose description is inline in code (`run_api_inventory.py:477-482`), outside the changelog discipline.
- **S-18 A sealed result as a type.** The seal returns a decision that three call sites must use. A `SealedRelease` value that is the only argument from which `EngineRunResult` can take its state and artifacts would make "one projection" a signature and would be the first step of S-3.
- **S-19 One ordered-delivery primitive.** `emit` orders events by calling its callback under `event_lock`; `SnapshotObserver` now orders snapshots with a number and its own lock. They are the same idea written twice. A small `OrderedChannel` used by both, with the number passed to the callback, would let every observer check order itself and would document the lock order (channel lock, then `entry.lock`) in one place.
- **S-20 Bounds for error texts.** The lookup failure of `http_extract` was unbounded because bounds were designed for successful results. `_exception_text`, `resolve_reference` and the schema messages of tools outside the quiet set are the same class. A registry test that every text a handler can return on its error paths has a declared bound would close it; S-6 covers only successful results.
- **S-21 Masking that knows structure.** `mask_known_secrets` on serialized JSON can rewrite numbers, literals and keys, which is why rule 2.1 needs a shape check. Masking the string leaves of the parsed document and serializing afterwards would keep every masked result well formed. A minimum length or a collision guard for registered literals would stop a secret such as `200` from masking half of every output.
- **S-22 A check that keeps shared contracts identical.** Review point 4 arose twice because two RFCs described one boundary in their own words. The joint block of 8.5 is verified identical now; once the RFCs move under `docs/` a test should compare the two copies, and later shared contracts should be written this way from the start.
- **S-23 Measure what S-2 leaves open.** The needles of 6.2 are already computed per request. Counting, without text, how often a needle of an unreleased record occurs in an outgoing planner state outside `prior_decisions` would size S-2 from real runs before anyone designs for it.
- **S-24 One gate for model-written text on public surfaces.** Rule D now has four callers and still covers decision text only. Worker `final_text`, `final_synthesis`, intent names and exception texts reach the same surfaces without it (S-2). A single `public_text(text, release)` that every public free-text field passes, with a structure test like the reader test of 4.1, would turn S-2 from a list of exceptions into a list of fields still to be routed through it.
- **S-25 One declaration for a document and its check.** The closed key lists of 2.2 repeat what the handler writes, and A-8 (e) exists only to keep the two together. If the document were built from one declaration (a typed record, or a JSON Schema with `additionalProperties: false`) that also produces the check, the lists could not drift, and `api_inventory` would get the same check for nothing. Together with S-21 it removes the reason the check is needed.
- **S-26 Normalization by declaration.** `_normalise` copies a hand-written list of fields, and three kinds of field were added to it one at a time (the verifier digest, the verifier subject, the approval fields; `executor.py:354-365`). The bound was lost in a design because that list is easy to forget. A table that says for each `ToolOutput` field whether it is carried, dropped or conditional, checked by a test over the dataclass fields, would catch the next one when it is added.
- **S-27 An error with a code and a detail.** `final_error` mixes host sentences with model text (`runtime.py:1126, 1581, 2311`), which is why the seal has to scan it. A pair of a host-made code and an optional detail, where only the detail can hold model text, would let every public surface show the code always and the detail through the gate of S-24, and would make "why did this run fail" answerable when the detail is withheld.
- **S-28 Displays that read private stores.** The trace was found late because it is on no list: it reads a private database and returns text to a user, and nothing marks that as a publication. Three steps would keep the next one from being missed. First, a registry of display readers, each with the private source it reads and the gate it applies, checked by a structure test over the callers of `open_closed_exchange_db`, `read_exchanges` and the worker-log reader, as the reader test of 4.1 does for discoveries. Today those callers are the trace, an operator command and the input of the post-run judge (section 13). Second, one accessor in `ui_jobs.py` that returns a run's events and its public state together, from the manager or from the archive: `get_state`, `_trace_public_events` and now the trace hunk each make that choice on their own. Third, the planner's `reasoning` and the worker turns of the trace through the gate of S-24, so that a restricted trace is restricted as a whole and not for the decision only. The first needs no contract change. The second touches a file ENH-06 owns and belongs after both designs have landed.
- Already tracked elsewhere: the local model's tool-error rate (BUG-20 to 23, Iter44) and the under-populated test matrix (item S-2 of the Iter42 RFC).

---

## 12. Decisions needed

1. **Scope.** Recommended: slices E, 0, A, C and B-fix as in section 0; everything in section 7 waits for its own evidence and review.
2. **Unverified coverage suspends release.** Recommended: yes. While the index has a gap or disagrees with the durable count, no discovery reaches the planner, a routed worker or a public surface; workers can still record, and the records are released if coverage verifies again. An index gap does not clear, so such a run has no discovery routing for its remainder. Slice E reports how often that is. The alternative, releasing unchecked text, is what the review blocked twice.
3. **A run that ends `FAILED` or by exception publishes no discovery.** Recommended: yes, for every failed outcome alike. The result, its artifacts, the last status and the failure revision carry the count only. The records stay in the private state. The alternative for handled failures, publishing what the seal released, is sound in itself, since the index is alive, but it gives a failed run two publication rules, and the review asked for one. A cancelled or timed-out run is not failed and publishes what the seal released.
4. **Values a public sanitizer would rewrite are refused when recorded.** Recommended: yes for now. In practice this is a bare path that starts like a local directory (`/etc/…`, `/var/…`, `/home/…`, `C:\…`). Today such a value reaches the planner whole, the report as `[path]` and a routed worker as `[path]`, three different things under one ID. The refusal tells the worker to record the URL instead. The alternative, withholding per surface, needs a second withheld set and should wait for slice E's count of these refusals.
5. **Quiet schema errors for `record_discovery` and `run_api_inventory`.** Recommended: yes. It changes the bytes of an existing error message and removes an unfenced echo of target text.
6. **`api_inventory` public version 2 with six codes and an overflow document.** Recommended: yes. Worker event logs record the new shape; the internal document and its consumers do not change.
7. **`discovery_withheld_count` in public state, only when nonzero.** Recommended: yes. Reports of runs with every record released keep their bytes.
8. **Value length.** As approved in review: admit 2,000 chars, show the planner 300 with `value_chars`, give a routed worker the whole value whenever its JSON fits 4,096 chars.
9. **Order and owner** (8.4, 8.5). Recommended: Iter44, then slice 0, then A and C, then ENH-06 R3; the coordinator holds the queue; the joint contract is changed only in both documents at once.
10. **Live comparison.** Not requested. Offline measurement first.
11. **Review path.** Revision 6 and ENH-06 revision 5 go back to the joint reviewer together, since the joint contract is one text. Slice C changes evidence classification, release and publication, so its implementation needs its own independent review; design approval does not cover it.
12. **Checkpoint order.** Recommended: the commit stays the first statement of a loop iteration and runs its own release refresh (H6) first. Your brief suggested a commit after H4. I did not take that order, for the two reasons in J-3: H4 lies below the pause gate and below `planner_round_started`. If you prefer the commit after H4, ENH-06's tail rules have to change with it.
13. **A repeated ID with another note or source is refused.** Recommended: yes. Today the second call is answered "recorded" and its note is dropped. The alternative, keeping both records of one worker, shows nothing more to any reader, because readers take one record per ID.
14. **`http_extract`.** Recommended: yes to both changes of bytes. A lookup failure lists 20 local IDs instead of all of them. The JSON value is cut inside a whole-result bound of 16,000 bytes, so a value of multi-byte characters is shown in fewer than 8,000 chars; revision 3 stated 9,000 chars for the whole result and could not hold it after the executor's masking.
15. **`[withheld]` in public decision text and in `error`.** Recommended: yes. A public decision's `summary` or `stop_reason`, the same fields of the `planner_decision` event and the result's `error` read `[withheld]` when they contain the shown text or the note of a record that is not released; for a failed run, when they contain those of any record. The enum `stop_reason` still names the cause and the private state keeps the text. A short recorded value has the wide reach it has in rule D: a failed run that recorded `/` shows `[withheld]` for every decision text with a slash. The alternative for `error`, a fixed host sentence for every `ABORT`, changes the bytes of every aborted run, including runs without a discovery.

Points most worth attacking in re-review: (a) whether suspension, as opposed to a sticky withdrawal, is acceptable for a coverage disagreement, given the proxy ordering; (b) whether any path reaches a public or model-bound surface from `acc.summaries` or `acc.worker_artifacts` without passing a handoff or the seal, which the structure test is meant to prove; (c) the lock order of the snapshot observer against `entry.lock`, and whether any manager path notifies while holding that lock; (d) the scope of rule D and what S-2 leaves open; (e) step 2 of rule 2.1 as the check that makes every cut safe; (f) the joint contract, in particular J-3 and J-4; (g) rule D on public text: the record set per caller, the reach of a short value on a failed run, and whether H7 can be reached with a lock held; (h) the path of a result's bound through `_normalise`, and `execute` as the last writer of `content`; (i) whether the closed key lists of 2.2 can drift from the handler.

---

## 13. Not verified

- No test was run and no repository file was changed. Every design here is unimplemented.
- No provider or target was contacted, and the run archives were not opened for this revision. The figures in 1.1 are revision 1's as corrected by the reviewer.
- Citations introduced in revision 4 were read at `73027f7`: the bullets under "Confirmed at `73027f7` for revision 4" in 1.2 and the line numbers in 3.3 (seal, ordered snapshots, delivery), in 5 (`http_extract`) and in 6.2. Citations carried from revisions 2 and 3 were not all read again.
- D-1b to D-1f were established by reading code, not by a failing test.
- How often `sanitize_output_text` or `redact_event_data` alters an ordinary discovery value is not measured. I read the local-path pattern (`redaction.py:72-75`) and not the other patterns `sanitize_output_text` applies (`:1247-1253`). Decision 12.4 depends on it.
- How often real runs have unverified coverage, and how long a proxy-ordering disagreement lasts, is unknown. Decision 12.2 depends on it.
- The cost of a refresh was not measured. It is two count queries per handoff when nothing changed; `notify_state` has more than thirty call sites, and H5 now runs once per started worker instead of once per wave.
- **Locks.** `acc.record_summary` (H1) is called with no engine lock held (`runtime.py:3862-3895`; the `round_lock` block ends at `:3849`). Revision 3 said it ran under `round_lock`; that was wrong. H2 runs under `state_lock` (`:845`). The release lock is therefore the only protection between H1 on the engine thread and H2 on any thread, and the implementer must test H1 against a concurrent H2. I read the manager's `on_state` (`manager.py:942-952`): it takes `entry.lock` and assigns. I did not read every manager method that holds `entry.lock` to confirm that none calls into the engine in a way that reaches `notify_state`. If one does, the observer's lock and `entry.lock` could be taken in both orders. The same question already exists for `event_lock` and `entry.record_events` (`manager.py:940`).
- Whether a thread other than the engine's calls `notify_state` at `73027f7` was not established; I did not read all of its call sites. The observer does not depend on the answer.
- The pause gate a worker thread waits on before its items are built (3.3) was read only where it is used (`runtime.py:3755-3764`, `loop/agent_loop.py:336-345`), not in `pause_checkpoint.py`.
- `RunLifecycleStatus` was read at its definition (`types.py:2097-2105`). I found three places that set `FAILED` (`runtime.py:1174, 1579, 2309`) and did not search for others. The seal reads the final status, so it does not depend on that list.
- The two other callers of `_stored_record` (`http.py:1431, 1439`) were found by search; their tool and its tests were not read. Whether a test pins the full ID list of the lookup message was not checked.
- Whether reading the configured cap as bytes for bounded results surprises an operator who set `HARNESS_MAX_TOOL_OUTPUT_CHARS` for multi-byte output was not assessed. It can only make a bounded result smaller.
- How the run's tool list is built around `tools/builtin/__init__.py:652`, and how the ledger reaches the handler in the custom-tools branch (`app.py:3030-3039`), was not read. Whether that branch registers `record_discovery` at all was not checked.
- Readers of graph node labels in the UI (`ui_node_trace.py` and the web client) were not read. The public label keeps today's form for a released record.
- I did not trace every table of `run.sqlite3` that holds a summary. C-13 and C-14 compare public report bytes of a reopened archive; whether another public table stores a state outside `build_public_state` must be established by the implementer before the publication claim is called complete.
- `PlannerDecision.summary` has no length limit that I found; rule D is linear in its length times the number of unreleased records.
- Iter44 was read as a list of changed files at `916f5de`, not line by line. ENH-06 was read in its revision 2 and revised to revision 3 in the same task; the joint block was compared byte for byte between the two files after writing.
- The reviewer's text was read from the reviewer's session record, not from a file in the scratch directory. For ENH-06 that record holds no more than the verdict message.
- Whether `context_compaction.py:1172` needs to know the new item keys `followed_by_count` and `value_chars` was not checked.
- The Opus single-call turn count was not recounted under the definition of 1.1.
- The project memory was not searched for revision 4. For revision 5 it was searched once (checkpoint close, discovery release, output bound); the search returned general pages only and nothing was taken from it.
- **Revision 5.** Read at `8d60948` for this revision: `redaction.py:495-512`; `tools/executor.py:152-185, 262-370`; `engine/runtime.py:771-852, 1372-1410, 1565-1590, 2303-2313, 2585-2625, 2690-2722, 3960-3975`; `verdict_tiers.py:1278-1420`; `ToolOutput`, `ToolResult` and `PlannerDecision` in `types.py`; `planner/iterative.py:1585-1604`; `engine/manager.py:1060-1138`; `run_api_inventory.py:166-210, 418-470`. No test was run and no repository file was changed.
- The fixed key lists of 2.2 are not written out in this document. The top-level and `summary` keys can be read from the example and from `run_api_inventory.py:182-206, 445-470`; I did not enumerate the keys of an endpoint row and of a script row from the code. A-8 (e) is what keeps the lists and the handler together.
- Which keys the `api_inventory` handler always writes was not read for the sentence added to 2.3.
- Whether a lock is held where `planner_decision` is emitted (`runtime.py:1399`). The statement stands at the indentation of the loop body; I did not read the enclosing blocks above line 1100 for a `with`.
- Other public carriers of planner text. I searched `engine/`, `planner/` and `verdict_tiers.py` for readers of `decision.summary` and `decision.stop_reason` and found the public state, the `planner_decision` event, `final_error` and the planner payload. I did not search `ui_jobs.py`, `server/api.py`, `report/` or the settlement ledger for another copy, and did not check whether the settlement decision stores an error text. C-14 scans the whole reopened archive for that reason.
- Whether the final synthesis call is shown discovery values, and so whether `final_synthesis` can quote one, was not read.
- How many `return` statements of `_execute` have to return the pair of 2.1 was not counted. Each one that returns a result without a handler output returns it with no bound.
- Whether an existing test pins the `error` of an aborted run to the planner's text was not checked. Such a test keeps passing as long as no record is quoted.
- **Revision 6.** Read at `3ccaec9` for this revision: `ui_node_trace.py:1-103, 150-312, 400-552`; `ui_jobs.py:4486-4512, 4580-4640`; `engine/manager.py:509-519`; `engine/runtime.py:466-486, 1392-1409`; `model/exchanges.py:94-150`; `PlannerAction` and `PlannerDecision` in `types.py` (`:1449-1468`). `planner/iterative.py:811` was found by search and its surroundings were not read. No test was run and no repository file was changed.
- The reviewer's note for revision 6 was read from the reviewer's session record. It has three sentences; the account of the defect in 6.2 and in Appendix E is my reading of the lines it cites.
- The public state as the trace receives it. That `manager.get_state` returns the installed snapshot of a finished or failed entry, that the archive's result restores `discovery_withheld_count` and the decision texts as the report holds them, and whether an entry can be without a state, were not read. A state the hunk cannot obtain gives the restricted trace, and C-14 fails if a count is lost on the way.
- The wire form of a decision. I read the dataclass and the action enum, not the planner's response schema or the client's parser. Whether a client accepts a decision wrapped in other text was not checked; in a restricted trace such an attempt reads `[withheld]`.
- When the exchange database counts as closed. The reader refuses it only while a sidecar holds pending writes (`model/exchanges.py:139-145`), so a live run can show turns between two writes. The trace rule does not depend on when the trace is read.
- The web client that renders `turns[].content` was not read. In a restricted trace the string is a JSON object with other keys, or `[withheld]`.
- Other readers of the exchange database. A search of `src/base_harness` found `run_db_cli.py:310`, an operator command on the host, and `judge_post_run.py:134, 421`, which gives the post-run judge its input. Neither was read. Whether a judge rationale shown by `read_judge_summary` can repeat planner text is not known. It would be model text outside the decision (S-2, S-28).
- The existing tests of the trace (`tests/test_ui_node_trace.py`) were not read. Those that expect the content of a planner turn have to give the reader a state.
- The project memory was searched twice for revision 6 (the planner trace and withheld discoveries; a checkpoint close at loop exit). The searches returned general pages only and nothing was taken from them.
- `vuln-lab-study-answer-key.md` was not opened and no `.env` content was read.

---

## Appendix A. Re-review of revision 3 (`ctx_d436f936c2dc`) and where each point is answered

| Review point | Answer |
|---|---|
| 1. A handled `FAILED` outcome publishes normal projections at `runtime.py:2602, 2605, 2696` and the status at `:2720`; C-14 tests the exception only; apply one failed projection to all three | The seal: one sealed decision for state, artifacts and the last snapshot; the failure projection for `FAILED`, an exception and a seal that cannot verify (3.3); tests C-14, C-18 |
| 2. The memory is keyed by ID while notes and sources differ per worker; recheck each complete record or share one canonical record | Record keys; the ID rule; the ledger refuses a changed note or source (3.3); tests C-3, C-17 |
| 2. Section 13 misplaces `round_lock`; callbacks are delivered after `state_lock` and installed unconditionally; specify atomic read and projection plus ordered delivery | Corrected citation (1.2, 13); numbered snapshots installed in order and closed by the seal (3.3); test C-6 |
| 2. H5 prebuilds text before a dispatch pause and a queued worker consumes it later; recheck at delivery | Items are built at delivery, after any pending pause (3.3); test C-12; the remaining window is stated (10) |
| 2. The display record passes a model-supplied `kind` before validation | A member of `DISCOVERY_KINDS` or `<invalid>` (3.3, 4.1); test C-7 |
| 3. The rule checks the whole stored value although the planner gets 300 chars; replay can keep a summary about a newly suspended record that was never released; check outgoing messages for both | Needles are the shown text and the note; rule D does not depend on an earlier release; the release stamp `(withdrawals, scrubbed)` (6.2, K7); test C-10 (a) to (d), on the messages as sent |
| 4. Chars compared with a cap promised in bytes; no parse validation after literal masking | One unit; steps 2 to 4 of rule 2.1; shape checks for both inventory tools (2.1, 2.2, 2.3); tests 0-1, A-8 |
| 4. Lookup-failure text and executor remasking for `http_extract`; bound the complete response at final emission | The cut is the projection of the result's own bound, after the executor's masking, on all three paths; 20 IDs in a lookup failure (5); tests B-2, B-3, B-5 |
| 4. Cache, planner-list and routed-item budgets exist | Kept unchanged (8.5, J-8) |
| 5. Sections 8.2 to 8.4 target ENH-06 revision 1; its revision 2 commits before H4, gives withheld IDs class Z and shares `transactions`, `manager` and the existing `tests/test_run_secret_coverage.py`; Iter44-first holds | Joint contract, identical in both RFCs (8.5): order J-1, owners J-2, checkpoint order J-3, stored state J-4, restore J-5, interface J-6, shared test J-7 |

## Appendix B. Re-review of revision 2 (`ctx_d9106475be73`) and where each point was answered in revision 3

| Review point | Answer |
|---|---|
| 1. Removals of handles, denylist, `run_notes`, merged status: keep | Kept unchanged (0, 3.1, 4.4, 7) |
| 2. Predicate consults the index only; durable reconciliation and its exception path missing; releases all when the gate is absent; admission uses another check | One policy for admission and release; coverage verified against index and durable count through one store function shared with both inventories; no policy releases nothing; closed policy releases nothing (3.3); tests 0-6, C-4, C-5 |
| 3. New summary public before the gate; `TOOL_CALL` preview; result artifacts; first-write graph node and the ID-only fallback; failure publication after the index is cleared | H1 before the summary is stored; H2 and H3 inside the two public builders; display projection without value, note or ID; private node without value and public graph filtered, no ID fallback; `withhold_all_discoveries` on the failure path (3.3, 4.1, 4.3); tests C-6, C-7, C-8, C-13, C-14 |
| 4. Reset mechanism sound; fresh snapshot quotes the value through `prior_decisions[].summary`; check the full request | Reset kept; decision-summary rule; test on the request as sent with a quoting decision and two twins; guarantee reworded (6.2, K7, 10); test C-10 |
| 5. Legacy fallback on projection failure; head without fitting rule; sizing before masking; containers capped, not contents; planner followers and source IDs; routed envelope; label, masking and error outside `_extract`; uncapped pointer | Executor rule with overflow document after masking; fitted head; content budgets for both caches; planner list, follower and call ID limits; item builder with valid bounded JSON; handler-level bound for `part=json` on success and error (2, 3.3, 5); tests 0-1, A-7, A-8, A-10, B-2, B-3, C-12 |
| 6. ENH-06 section 7 lines 447, 451-455, 469; Iter44 commits; no owner | State of both designs, shared hunks per file, amendments for ENH-06, order and owner (8); test C-16 |

Original nine dispositions after this revision:

| Disposition | Re-review said | Now |
|---|---|---|
| 1. Bounded inventories and measurement; other capabilities deferred | Partial: bounds open | Bounds closed at the emission point with terminal forms and content budgets (2, 5) |
| 2. No typed kinds, status or merge | Closed | Unchanged |
| 3. 2,000 admitted, 300 projected, one canonical ID, the same check at write, read and publication | Open | One policy at admission, every handoff, publication and failure; ledger makes reply and record agree, including the 51st (3.3) |
| 4. No denylist, no always-on handles | Closed | Unchanged |
| 5. Versioned output, six codes, internal shape untouched, public consumers named | Partial: fallback; handler-level test | No fallback; public assertions go through the executor (2.3, A-7) |
| 6. No ceiling increase; worker request measured separately | Accepted | Unchanged (K2, A-9) |
| 7. Offline archives and fixtures first | Closed | Unchanged |
| 8. Ownership at `73027f7` with an integration owner | Open | Section 8 |
| 9. Deferral kept; thresholds are prompts to investigate | Closed | Unchanged |

## Appendix C. First review (`ctx_c1a207dfcbca`): findings and where they were answered in revision 3

Section and test numbers are those of revision 3. The nine dispositions are in the second table of Appendix B.

| Review item | Answer |
|---|---|
| Source check: cut results still enter `evidence_ids` | 1.2 and 4.4 |
| Source check: metric definitions, attempts against confirmed reads, byte shares | 1.1 |
| Source check: logs do not show the missing handle caused the GETs, nor a followed mismatched ID | 1.1, stated as not established |
| Finding 1, disclosure parity | Handles, denylist and `run_notes` removed (0); per-consumer table (4.1); re-entry contract (7); parity gaps in existing code recorded (S-7) |
| Finding 2, secret coverage, auditing, retention | Host binding, decoded forms, note and identifiers, fail closed (3.3); argument logging precedes the handler, stated (1.2, 10); prospective withdrawal and immutable revisions (4.3); public and private surfaces (4.1); seal inside `engine.run` and the failure projection (3.3); closed SQLite with allowed twins (C-13, C-14); canonical value, old IDs kept, cap of 50 enforced by the ledger (3.3) |
| Finding 3, stored injection and evidence | Guard claim withdrawn (3.4); fixed diagnostics and quiet schema errors (2.4); planner and prerequisite paths tested with delimiters (C-12); no `verified`, no merge, one admitted source (3.1) |
| Finding 4, replay revocation | `withdrawals` reset for both client kinds and the decision-summary rule, request compared as sent (6.2, C-10); exact rebuild (K3, K4, C-11); planner tools, worker history and routed first message (K1, K5, 6.3) |
| Finding 5, output, memory and paging | Whole-result bounds after masking (2.1 to 2.3, 5); executor cap behaviour (2.1); terminal forms, no repeated cursor (2.2, A-6); fixed generation, opaque cursor (2.2); run-wide pages are not a continuation of the worker inventory (2.3); cache bounds by content (2.2, A-10); internal channel kept restricted (2.3); no compaction policy (6.3); `http_extract` parts deferred with a whole-result bound (7) |

## Appendix D. Joint review of revision 4 (`ctx_82c79edeb442`, Astra 6.3) and where each point is answered

The reviewer's final note and its three-sentence summary were read from the reviewer's own session record. The review passed J-1 to J-8 as byte-identical, the ownership table, the restore order and the manager's lock order, and named three points for this document.

| Review point | Answer |
|---|---|
| Section 2.2 (line 165 of revision 4) lets a page pass without `endpoints` after masking renamed the key, against A-8 (c) at line 644 (`redaction.py:503-507`) | `endpoints` is required in every listing form; structural keys are closed; the two fixed documents are held to their exact key sets (2.2). The projection of `api_inventory` fails on a missing or unknown handler key (2.3). Test A-8 (c) to (e) |
| Sections 3.3 and 6.2 (lines 302 to 309 and 462) leave an `ABORT` summary that quotes a released value in the public decisions and in `final_error`, against C-14 (`engine/runtime.py:1577-1582, 2609, 2716`; `verdict_tiers.py:1294-1300`) | Rule D applied to public decision text in the projection and in the failure projection, to the sealed `error`, and to the `planner_decision` event at the new handoff H7 (3.3, 6.2, 4.1, 4.3, 10; decision 12.15). Tests C-8 and C-14 |
| How a result's own bound survives normalization (`tools/executor.py:347-365`) | The bound travels beside the result out of `_normalise`; the rule measures the final text once, in `execute`; no early return goes around it; results the executor makes itself are stated as unbounded (2.1, "Across normalization"). Test 0-1 |

Two things in revision 5 were not asked for by the review and were added because the same text was involved. The review cited the result and the finish event for the `ABORT` text; the `planner_decision` event of the same decision carries the same two fields into the same archive (`runtime.py:1399-1409`), so it is covered at H7. The sentence added to 2.3 applies the key rule of 2.2 to the input of the `api_inventory` projection.

## Appendix E. Joint sign-off review of revision 5 (`ctx_d5b608f74a17`, Astra 6.3) and where its point is answered

The reviewer's note was read from the reviewer's own session record. It confirms the six edits of revision 5 and of ENH-06 revision 4 at `3ccaec9`: the listing keys, the bound's way through normalization, the lock order of a close, the refusal of an emptied store and the run ID of the fresh index. It confirms J-1 to J-8 as byte-identical with the hash it was given. It blocks each document on one point.

| Review point | Answer |
|---|---|
| The owner-facing planner trace returns the normalized decision JSON in `turns[].content`, independently of the H7 event and of the sealed report (`ui_node_trace.py:202-216, 288-291, 446-458`; `ui_jobs.py:4621-4631`). Extend rule D and C-14 to that display | The trace takes rule D's result from the run's public state and not from the private copy: open while that state reports no withheld discovery, a closed projection otherwise, with a decision text shown only where the public state shows the same text (6.2, "Rule D in the planner trace"; 4.1; 4.3; 10). Test C-14, the part "Trace". The files are `ui_node_trace.py` and one hunk in `get_node_trace` of `ui_jobs.py` (8.2, 8.3), with their ownership in J-1 and J-2 of 8.5 |

The review also settles two items that section 13 carried from revision 5. It found `event_lock` free where `planner_decision` is emitted (`runtime.py:1399`); the lock is taken inside `emit`. And its search for other public copies of planner text is what found the trace.

Three things in revision 6 go beyond the sentence of the review. The restricted projection leaves the intents out, because the private decision names discovery IDs that the public decision does not list (C-8). J-1 and J-2 change, identically in both documents, for the two trace files and for the statement ENH-06 revision 5 adds to `engine/runtime.py`; J-3 to J-8 are unchanged. And 6.2 and section 10 say what the trace rule does not cover: the planner's `reasoning`, the arguments of its tool calls and the worker turns.
