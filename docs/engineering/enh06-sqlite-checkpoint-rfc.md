# ENH-06 RFC, revision 5: round checkpointing and recovery of interrupted runs (Iter43-B)

작성 일시: 2026-12-12 09:38 KST (UTC+09:00)

- Baseline: `HEAD = 73027f7`, branch `ctype-lab/iter43b-enh06-rfc`, worktree `e2e-auth-reuse`, clean tree. `main` is `f28174c`, three commits later, none of which touches a file named here. Revisions 1 and 2 were written at the same commit.
- Status: **design only.** Statements about the code come from reading the source at that commit. No test was run, no repository file was changed, and no server or provider was contacted. Section 9 lists what is not verified, including the citations that were carried over without a second reading.
- Review input: Astra 6.2's independent review of revision 2 (`task_e426ab193195`, `ctx_14ee3e1a8ab0`, verdict DESIGN BLOCK: four findings and one ownership note), and its re-review of Iter43 revision 3 (`ctx_d436f936c2dc`) for the hand-off. For revision 2 the reviewer's record holds the verdict message and no longer text, so I read each finding through the lines it cites and confirmed it in the source. Appendix A gives my reading of each finding next to its answer.
- Revision 4 answers Astra 6.3's joint design review of revision 3 and of Iter43 revision 4 (`task_4be08a2b68b9`, `ctx_82c79edeb442`; DESIGN BLOCK for both documents, with the joint contract, the ownership table, the restore order and the manager's lock order passed). One blocking point and two contracts to be made explicit concern this document; Appendix D maps them. The review was made at `8d60948`, which has Iter44 merged, and every `file:line` introduced by revision 4 was read there. Under `src/base_harness` only `judge_cli.py`, `loop/agent_loop.py` and `model/openai_compat.py` differ between `73027f7` and `8d60948` (`git diff --stat`), so every other file cited here has the same lines at both commits.
- Revision 5 answers Astra 6.3's joint sign-off review of revision 4 and of Iter43 revision 5 (`task_ae023b065ff7`, `ctx_d5b608f74a17`). The review confirmed the six edits of the two revisions at `3ccaec9` and J-1 to J-8 as byte-identical, and blocked each document on one point. The point for this document is a close that is still unrecorded at loop exit, and Appendix E maps it. Every `file:line` introduced by revision 5 was read at `3ccaec9`. `engine/runtime.py` and `engine/permissions.py` do not differ between `8d60948` and `3ccaec9` (`git diff --stat`). Nine other files under `src/base_harness` do, among them `app.py`, `engine/manager.py` and `run_db.py`, and the citations earlier revisions made in those files were not read again (section 9).
- Written together with Iter43 revision 6. Section 7.2 is a joint contract whose text is byte-identical in both documents. J-3 to J-8 are the text the review passed, unchanged. J-1 and J-2 change in this revision, by one clause, three rows and one new row: Iter43's trace edit touches `ui_node_trace.py` and one method of `ui_jobs.py`, and the loop-exit check of this revision is one more statement of ENH-06 in `engine/runtime.py`. The change is the same in both documents.
- Per `AGENTS.md` this change touches verdicts, permissions and evidence preservation, so the design and the implementation each need their own independent review. This document is the input to the design re-review. A DESIGN PASS on it approves no implementation.
- Unchanged from revision 2: sections 2.2 to 2.4, 3.2, 3.3, 3.6, 4.4, 4.6, 4.7, 5.1 and 5.2. Section 1 keeps D1 to D6, N1 and N3; N2 is settled by the joint contract and N4 to N7 are new.
- Changed in revision 4, and nothing else: 3.5 (the index before generation 1, closing, locks, late secrets), the matching rows of 3.1, 5.4 (row 10a) and 7.1, one sentence in N4, tests AT-16, AT-27 and AT-32, the mutation list, items 19 to 22 of section 8, section 9 and Appendix D.
- Changed in revision 5, and nothing else: 3.5 (the paragraph "A close that can be recorded nowhere", with the loop-exit check, and one sentence each in "Who runs which step" and in the retry list), two rows of 7.1, J-1 and J-2 of 7.2, test AT-27 (d5), the mutation list, item 23 of section 8, section 9 and Appendix E.

## 0. Summary

**Revision 5.** The joint sign-off review confirmed the six edits of revision 4 and of Iter43 revision 5 and blocked this document on one point. Revision 5 closes it and changes nothing else.

| Review point | What was wrong in revision 4 | Resolution | Where |
|---|---|---|---|
| An unrecorded close at loop exit | A close that could be recorded nowhere was tried again, and the run cancelled, at the next commit site or dispatch record. When the three recording steps first fail at loop exit there is no next one. The run entered finalization, which calls the planner, with a store a recovery could still use and an archive that did not say the loop had ended. | The engine thread tries the close once more at a loop-exit check placed immediately before the post-loop cancellation check, and cancels a run that would otherwise go on to finalization. The existing check then settles it `CANCELLED` without a planner call. | 3.5, AT-27 (d5) |

Revision 4's summary follows unchanged.

**Revision 4.** The joint review of revision 3 and of Iter43 revision 4 passed the joint contract, the ownership table, the restore order and the manager's lock order. It blocked this document on one point and asked for two contracts to be written down. Revision 4 answers the three and changes nothing else.

| Review point | What was wrong in revision 3 | Resolution | Where |
|---|---|---|---|
| 1. A close rested on the witness | 3.5 assumed that a failed append of `checkpoint_closed` ends the run. `emit` raises to its caller and to nobody else. A late-secret close is called from the proxy's observer, which suppresses every exception, or from a tool handler's thread, where the executor turns an exception into a tool error. The run went on with a store a recovery would accept. | A close latches the writer, empties the store with its own SQLite transaction, emits the witness and unlinks the file. Each of the last three alone refuses every recovery, and none depends on the calling thread. A close that can be recorded nowhere stops the run. | 3.5, 3.1, 5.4 row 10a, AT-27 (d) |
| 2. Lock order on a close | A close decided inside a commit would have emitted under `event_lock`, a plain lock that `emit` takes itself. A late-secret close would have emitted, and written SQLite, on a thread that can hold the auth store's lock. | The latch is set where the close is decided. The other steps run with no lock held: on the engine thread after it left `event_lock`, or on the writer's closer thread. The lock order is written down. | 3.5 (Locks), AT-27 (f) |
| 3. No index before generation 1 | The proof requires `index_present`. A new transaction store has no index until its first capture, credential or gap, so generation 1 could not be proven. | The writer creates the empty index once, before generation 1, checks coverage, and never creates it again. | 3.5, AT-32 |

Revision 3's summary follows unchanged.

Revision 2 narrowed version 1 of the feature until its three claims followed from the design: the store holds no secret, one writer owns a run, and a refused recovery changes nothing. The review of revision 2 confirmed the lineage exclusion, the manager-only lock and the single admission. It found four paths on which a claim still failed, and a hand-off that no longer matched Iter43. Revision 3 closes those paths and widens nothing.

| Review point | What was wrong in revision 2 | Resolution | Where |
|---|---|---|---|
| 1. Proxy coverage | The proof asked the index only. A proxy capture is durable before it is indexed (`tools/transactions.py:340-350`), and a durable capture that never reaches the index leaves the index "complete"; both inventory tools already refuse in that state (`tests/test_run_api_inventory.py:139-170`). | The proof requires verified coverage with an index present, the same rule the inventories apply, before and after the probes of a commit. | 3.4 |
| 1. Objective node | `nodes` was stored whole. Its first element is the objective node, whose label is the resolved objective (`engine/run_state.py:410-418`), the text class X forbids. Two rows later the same node was called rebuilt. | The codec never exports a node of kind `objective`. Restore keeps the node the constructor built. | 2.1, 3.4 |
| 2. Retirement that can fail | Ending the store meant deleting it. A deletion can fail, and in two cases no later round makes a leftover store stale: a late secret inside a round, and loop exit, after which the run can spend its whole finalization reserve in a planner call (`runtime.py:3431`) before the first event the refusal looked for (`:3472`). | Closing the store is first a public event, `checkpoint_closed`. Once the archive holds it, every recovery is refused. Deletion follows and is retried. | 3.5, 5.4 |
| 3. Finalized finding events | In a run with an assurance policy the engine publishes each finalized finding, with its positional vulnerability ID, as a `worker_event` before `vulnerability_recorded` (`runtime.py:3921-3961`). The tail table accepted that event. | Such an event refuses the recovery, like `vulnerability_recorded`. Nothing is replayed and no ID is issued twice. | 4.3 |
| 4. Hot journal | The admission opened the store in place with `BEGIN IMMEDIATE`. With a hot journal SQLite rolls it back in place, before the admission is written and before `checkpoint_changed` can refuse. | A recovery never opens the store with SQLite in place. Changes are detected by comparing bytes. The first SQLite connection on any file of the run directory is the admission's append. | 5.3, 5.4 |
| 5. Ownership and hand-off | Section 7 disagreed with Iter43 on the checkpoint order, on what a checkpoint holds and on four files. | One joint contract, identical in both RFCs. | 7 |

The resolutions of revision 2 stand except where the table above changes them:

| Block (coordinator's numbering) | Resolution | Where |
|---|---|---|
| 1. Secret gate accepts unknown text | The gate over opaque blobs is replaced by a data contract. Every persisted field is on an allowlist with a provenance class. Free text is written only with a positive proof: the run's index exists, has no gap, every window of the text is a miss, the output sanitizer leaves the text unchanged, and no operator credential occurs in it. Text without that proof is not written in any form, and the store is closed (3.5): the run continues and is not recoverable. The resolved objective, `metadata` values and every digest of them are never written. A secret recognised after its text was written closes the store. | 3.1, 3.4, 3.5, 3.6 |
| 2. Lineage identifiers survive loss of exclusion coverage | The D3 exception is withdrawn and RFC v6 R9 stays as it is. A lineage run writes no checkpoint and its recovery is refused. No journal, lineage record, context-ID digest or epoch is persisted. | 1 (D3), 2.3, 5.4 |
| 3. File and writer ownership | A path is trusted only under an owner-controlled root with safe ancestors, walked by directory descriptor. Owner, type, mode and link count are checked for the store, its journal and the lock. SQLite opens through the pinned directory and the file identity is compared before and after the open. Each run has one kernel lock with one owner (the manager); every recovery requires it and no flag overrides it. The store carries its writer's token and a recovery deletes the store, so a superseded process fails its next write. | 3.2, 5.1 |
| 4. Recovery history can roll back | Round commits and dispatch records are links of one generation chain with a named head. A stale or rolled-back head is refused by reading the public archive, which the private store cannot rewrite: the events after the head may belong to one round only and to a closed set of event types. One recovery is admitted per run; the admission is written to the archive first and ends the store. | 3.3, 4.3, 5.5 |
| 5. Validation writes before refusal | `recover_run` validates on read-only snapshots and computes compatibility without constructing the engine. Its first write is the admission. A refusal leaves the run directory byte-identical, and the refusal audit goes to the caller's own sink outside the run directory. | 5.3, 5.4 |
| 6. Dispositions | D1, D2 and D5 are kept as approved, with the reviewer's conditions. D3 is removed. D4 and D6 are rewritten. File ownership is now the joint contract of 7.2. | 1, 7 |

**What the narrowing costs.** Version 1 recovers a run only when all of the following hold. In every other case the run stays `interrupted`, which loses nothing that exists today.

1. The run uses the default context mode `legacy` (`types.py:1031-1032, 1100`; `runtime.py:737`). Lineage runs are out.
2. Every text the engine holds at each commit could be proven clean, with secret coverage verified. An authenticated run registers its credentials in the index, and at least one tool registers a user ID next to the password (`tools/builtin/xss/cookie_login.py:350`). A summary that names that user fails the proof and closes the store. I could not measure how often this happens; decision N1 below makes that measurement a gate.
3. The process died before the interrupted round published a host result (a recorded vulnerability, a finalized finding event, a sweep transition) and before the loop ended.
4. The run has not been recovered before.
5. The run's writer lock exists and can be verified.
6. No discovery was withheld at any commit (7.2, J-4).

The four findings of revision 1 stand; the review confirmed each at `73027f7`.

| # | Finding | Evidence |
|---|---|---|
| F1 | `run.sqlite3` is the public, portable archive. A table outside the whitelist makes it unreadable, and `backup()` copies the whole file. The state to checkpoint is host-private. | `run_db.py:882-897, 1521-1537, 2052-2067`; `types.py:644-665` |
| F2 | `POST /runs/{run_id}/resume`, `RunManager.resume_run` and the event `run_resumed` already mean "leave the paused state". | `server/api.py:954-955`, `ui_jobs.py:235`, `engine/manager.py:457-471`, `types.py:2208` |
| F3 | The run's secret index and the auth store are RAM-only and cannot be rebuilt. Lineage mode forbids a restart (R9) and faults when the exclusion epoch moves backwards. | `tools/secret_index.py:48-62`, `tools/auth.py:292-311`, `traffic/store.py:562-566`, `engine/run_state.py:534-538`, `intent_context.py:1886-1911`, `docs/engineering/intent-context-lineage-rfc-v6.md:1077, 1575` |
| F4 | The state of a run is `_RunAccumulator` plus about 20 local variables of `ExplorationEngine.run()`. The review accepts this as an approximate inventory. | `engine/runtime.py:870-898, 932-938, 1098-1109` |

The existing defect also stands: a UI-started run whose server died, with no manager, no published head, no current decision and no end time, reads `running` forever (`ui_jobs.py:4066-4072, 4092-4105, 4125-4131, 4203-4217`).

## 1. Decisions

| # | Question | Review | Revision 2 |
|---|---|---|---|
| D1 | Where does checkpoint state live? | Approve, subject to the data contract. | Private store `<run_dir>/private/run_checkpoint.sqlite3`, new module `run_checkpoint.py`. `run_db.py` is not changed. The contract is section 3.4. The alternative of a public marker table (revision 1, section 3.5) is dropped. |
| D2 | Route and names | Approve; keep ownership checks and the read-only policy for CLI runs. | `POST /runs/{run_id}/recover`, `RunManager.recover_run`, event `run_recovered`, CLI `--resume-run <run_dir>`. `/resume` keeps its meaning. A read-only preflight, `GET /runs/{run_id}/recovery`, is added (5.3). Authorization runs before any other step (5.3, step 0). |
| D3 | Lineage runs | **Reject** the exception. | Withdrawn. A lineage run writes no checkpoint (`recovery.reason = context_mode`) and is refused with `resume_unsupported_context_mode`. R9 and `enable_lineage` are not touched. `intent_context.py` leaves the ENH-06 file list. |
| D4 | The interrupted round | Modify: keep uncertainty, never replay uncertain work, record that impact is possible, keep authoritative evidence, refuse ambiguous boundaries. | Section 4.3. The round is never dispatched again. Its intents are recorded as `interrupted` (impact possible) or `result_lost` (completion observed, result not checkpointed). The tail is classified by a default-deny table, and any boundary the table cannot explain is refused. |
| D5 | Startup | Approve detection only; separate unknown liveness from confirmed interruption. | Detection only. The read model gains `liveness` with the values `live`, `terminated` and `unknown`. Only `terminated` reads `interrupted`. Detection opens nothing under `private/` (5.2). |
| D6 | Repeated recovery | Modify: an admission limit per run, not a bound on external effects; test counter loss, concurrent admissions and repeated crashes. | The admission limit is **one** per run in version 1 (5.5). It follows from blocks 1 and 2: a recovered run cannot prove its text clean again, so it cannot write a checkpoint, so a second recovery could only reuse a stale one. The limit bounds admissions. It does not bound effects on the target, which the archive records. |

New decisions for the coordinator:

| # | Question | Recommendation |
|---|---|---|
| N1 | Is the recoverable share of real runs high enough to build the rest? | Slice R1 ships the prover in shadow mode: it computes, per round, whether a commit would have succeeded, and logs only a reason code. The coordinator sets the threshold on at least four recorded runs of the kind that matter (authenticated, with a proxy) before R3 starts. If the share is too low, stop and design a "withhold" class (section 8, item 2). Do not weaken the proof. |
| N2 | Who integrates with Iter43 slice C? | Settled by the joint contract (7.2). The order is J-1: Iter44, Iter43 slice 0, slices A and C, then ENH-06 R3. The design that merges second owns the rebase and the shared test (J-7). One coordinator holds the queue. |
| N3 | Is one recovery per run acceptable for version 1? | Yes. Raising it needs a sound way to re-establish secret coverage after a restart, and none exists at `73027f7`. The tracker's default of three is not kept. |
| N4 | May closing a store add a public event? | Yes. Every run that had a store gets one `checkpoint_closed` event with a reason code and no other content (3.5). It is the only place that outlives a failed deletion and travels with the archive. A marker file under `private/` would fail with the same I/O error as the deletion it stands in for. A reason such as `late_secret` or `unproven_text` says that the host recognised a secret; it names no value and no location. Shadow mode emits nothing. Revision 4: the witness is no longer the only record of a close. The store is emptied first (3.5), so a close holds when the witness cannot be written; the witness stays the record that travels with the archive. |
| N5 | Finalized finding events: refuse, or replay? | Refuse in version 1 (4.3). A replay needs the event's payload, which the archive does not keep, or a change in the order of public events. Both are proposals in section 8 (items 14 and 15). The refusals this adds cover a few statements per finished worker. |
| N6 | Is "closed means closed" acceptable? | Yes. Revision 2 recovered one case that revision 3 refuses: a kill right after a commit failed, before the next round published anything. Keeping that case would need a second kind of close that the archive does not witness, which is the defect of review point 2. |
| N7 | Checkpoint order relative to Iter43's handoffs | The commit stays the first statement of a loop iteration and begins with its own release refresh (7.2, J-3). The brief suggested a commit after H4; J-3 gives the two reasons against it. If the coordinator prefers that order, the tail rules of 4.3 and the pause behaviour of 4.7 must change with it. |

## 2. Inventory: what is checkpointed, what is rebuilt

Two labels per item.

**State class.** **C**: written to the store. **R**: rebuilt on recovery from the named source. **Z**: must be empty or at its default at a commit; the writer checks it and closes the store otherwise (3.5). **D**: derived from the objective or the engine configuration, which the store binds (3.6).

**Data class** (section 3.4). **K**: closed grammar (integer, boolean, enum member, timestamp, identifier minted by the harness). **A**: free text of model, target or planner origin, written only with a proof. Mapping keys carry a class like values.

Rule for derived state, unchanged from revision 1: a value is rebuilt only when it is a pure function of checkpointed collections. `record_findings_and_snapshots` calls an external revalidator and its vulnerability IDs are positional and already published (`run_state.py:1084`), so its outputs are stored, never replayed.

### 2.1 `_RunAccumulator` (`engine/run_state.py:332-424`)

| Field | State | Data | Note |
|---|---|---|---|
| `run_id` | bind | K | Must equal the archive identity. |
| `assurance_policy`, `_xss_evidence_progress_only` | D | — | In the compatibility document or derived from the objective. |
| `round_index`, `steps_used`, `tool_calls_used`, `planner_steps_used`, `planner_tool_calls_used`, `intents_executed`, `no_progress_rounds` | C | K | Budgets and counters. |
| `token_usage` | C | K | The engine normalizes its keys; the codec accepts only the normalized key set. |
| `reserved_intents/steps/tool_calls`, `active_intent_ids` | Z | — | The dispatch generation carries the reservation of a wave in flight (3.3). |
| `decisions`, `summaries`, `assets`, `nodes`, `edges`, `activity` | C | A | Order is part of the state. The objective node is excepted (next row). At a commit `summaries[].discoveries` holds released records only (7.2, J-4). |
| the objective node: `nodes[0]`, kind `objective`, ID `objective:<run_id>` (`run_state.py:410-418`) | R, never exported | X | Its `label` is `spec.objective`, the resolved objective that class X forbids (3.4). Revision 2 stored `nodes` whole and, eleven rows later, called this node rebuilt; both could not hold. The codec skips the node of kind `objective`. A commit is a contract violation when `nodes[0]` is not that node or when a second node of that kind exists. Restore keeps the node the constructor built from the rebuilt spec and puts the stored nodes after it. The node's ID stays in `_seen_nodes` and in edges; it holds the run ID and nothing else. |
| `public_findings`, `_public_worker_findings`, `findings` | C | A | |
| `vulnerabilities`, `snapshots` | C | A, IDs K | Positional IDs; see the rule above. |
| `worker_artifacts` | C | A | Includes the fields that `to_jsonable` drops: `verified_bola_read_executions`, `host_attestations`, `assessments`, `engine_token_counts`, `verifier_subjects` (`types.py:644-665`). The provider's own `usage` keys are class A keys. Whether `masked_transactions` has a reader after record time is open (section 9); until shown otherwise it is stored. |
| `skipped_intent_ids`, `incomplete_work`, `last_no_progress_candidates` | C | A | Intent IDs are planner-chosen strings, so they are class A, not K. |
| `final_synthesis`, `synthesis_status`, `assessed_outcome` | Z | — | Changed from revision 1. Finalization is not recoverable in version 1 (4.3), so inside the loop these are at their defaults. |
| `abandoned_intents`, `late_results_discarded`, `late_events_dropped` | C | K | A non-zero `abandoned_intents` is reported on recovery (4.3). |
| `lineage_journal` | Z | — | Must be `None`. A lineage run never reaches a commit (2.3). |
| `supersession` | R | — | Refreshed at every round issue (`runtime.py:1158-1177`). |
| `_verifier_subjects`, `input_candidates`, `candidate_assessments`, `bola_candidates`, `e2e_observations` | C | A | Host-private inputs. They never leave the private store. |
| every `_seen_*` set | C | A | Stored as sorted lists. Version 1 stores all of them instead of proving each derivation. |
| scope seeding: the target assets, their nodes and their `seeded` edges (`run_state.py:419-424`) | C | A | Stored like any asset; the target URLs are already public in `engine_run_started`. After restore they must equal what the constructor seeded from the rebuilt spec; a difference is `checkpoint_spec_mismatch`. |
| Iter43 slice C: `ExplorationState.discovery_release` | `withdrawals` C; `withheld_ids`, `suspended` and the sealed decision Z | K | Not in `73027f7`. The joint contract of 7.2 (J-4 to J-6) is the whole rule: a commit needs a quiescent release state, the store holds the one integer, and restore withholds every restored ID before the first snapshot. No ID and no text of a record that is not released is written. |

### 2.2 Loop state outside the accumulator (`engine/runtime.py`)

All of it is class K unless noted. Line numbers are those of revision 1; the review confirmed `870-898`, `932-938` and `1098-1109`.

| Variable | State | Note |
|---|---|---|
| `started_at` | C | The recovered result keeps the original start. |
| `seq_counter` | R | `max(seq)` of `public_events` after the admission wrote `run_recovered` (5.3). |
| `lineage_round_input`, `lineage_handoff` | Z | `None` outside lineage mode. |
| `rejected_only_decisions`, `rounds_started`, `permission_round_handled`, `consecutive_planner_errors` | C | |
| `work_step_limit`, `intent_caps`, `planner_takes_sweep`, `available_tools` | D | The tool list is bound by the capability digest (3.6). |
| `work_deadline` | C | As `work_elapsed_s`. Time while the run was dead is not charged. |
| `final_status`, `final_reason`, `planner_terminal_outcome`, `final_error`, `planner_failure` | Z | Changed from revision 1: they are set when the loop ends, and that point is not recoverable. |
| `cancel_emitted` | Z | A run with a pending cancellation is refused (4.7). |
| `xss_replans`, `unavailable_xss_decisions`, `refused_retry_decisions`, `bola_replans`, `blocked_bola_decisions` | C | Replan limits. |
| `sweep_latched`, `sweep_rounds_total`, `sweep_rounds_left`, `sweep_open`, `sweep_held_outcome` | C | A sweep transition published after the last commit refuses recovery (4.3), so a second `final_review_sweep_started` cannot occur. If `sweep_held_outcome` carries text, it is class A. |
| `last_bola_pending`, `coverage_scope`, `sqli_declared_scope` | C | Class A. Stored unless the implementer shows they are never reassigned. |
| `rounds` iterator | R | Starts at the resume round (4.3). |
| `PauseControl._total_paused` | C | So `max_total_pause_s` spans the recovery. Needs two small accessors in `engine/pause.py`. |

### 2.3 Lineage

Nothing of lineage mode is persisted: no journal entry, no `IntentContextStore` record, no epoch, no token standing for a suppressed ID, no digest of a context ID. The reason is the review's finding 2. `excluded_identifier` excludes an identifier that *contains* an ever-registered context ID and accepts a probe miss for a closed-grammar token (`intent_context.py:905-920`), while free text fails closed on an unknown answer (`893-903`). A digest of whole identifiers cannot reproduce a substring rule, callers may supply their own context IDs (`tools/auth.py:1184-1202`), the application registers the fixed ID `experiment_auth` (`app.py:3441-3443`), and an epoch floor proves that counts did not fall, not that the excluded set is the same. `RunManager.start_run` therefore creates no store for a run whose `context_mode` is `intent_lineage`, and 5.4 refuses its recovery before anything else about the store is read.

### 2.4 State owned by other components

| Component | Today | On recovery |
|---|---|---|
| `_ManagedRun` | RAM | R: identity and `last_seq` from the archive, `started_at` from the store, new `CancellationToken`, `PauseControl` and `PermissionWindow`. |
| `_RunSecretIndex`, `TransactionStore` raw records | RAM (`tools/secret_index.py:48-62`) | Lost. Operator secrets are registered again when the engine is built. Harvested secrets are gone, so coverage is marked incomplete before the first recovered round (4.5). |
| `AuthContextStore` | RAM (`tools/auth.py:292-311`) | Lost on purpose (4.6). Only one integer is carried over: the highest login count any account had. No account ID is written: by the neighbouring declarations (`tools/auth.py:300-304`) the keys of `_login_counts` include the private account ID, which may be a login name. |
| `PlannerRoundSession` | RAM | Nothing to do: a planner without a base sends a snapshot. |
| `RunDB`, `TrafficStore`, `SettlementStore`, `ExchangeCapture` | SQLite | Read through snapshots during validation, reopened for append after the admission (4.4). |
| BOLA registries (`bola_*.sqlite3`) | SQLite rows plus RAM dictionaries that start empty | Reopened after the admission. Rows from before the crash are not loaded, so the stage repeats. This costs traffic and never accepts stale proof. |
| `ObjectiveSpec` | The resolved objective is not durable anywhere. `_runtime_objective` substitutes named secrets into it (`run_plan.py:1630-1640`) and `metadata` is an arbitrary string mapping (`types.py:1360, 1372-1376`). | **Never stored, in any form.** The entry point rebuilds the spec from the bound, non-secret effective record and the operator's environment at that moment (3.6). |

## 3. The checkpoint store

### 3.1 Threat model and guarantees

The review asked for the tampering model to be stated. These are the cases the design answers, and the ones it does not.

| In scope | Answer |
|---|---|
| The process is killed at any instruction. | Commits are single SQLite transactions with `synchronous=FULL`; the tail rules of 4.3 decide what the last commit still describes. |
| The operating system crashes or power is lost. | Refuse when the archive is behind the store (5.4). The archive and the traffic store do not use `FULL` (`traffic/store.py:534`), so this case can refuse a run that a process crash would not. |
| Another local user (a different UID, not root) reads, replaces or plants files. | Path and file rules of 3.2. |
| Operator mistakes: a store copied from another run, an older copy of the store put back, two recoveries started, a live run recovered. | Run binding (3.6), tail rules (4.3), the lock and the admission witness (5.1, 5.5). |
| Disk full or an I/O error while writing. | The store is closed (3.5). The run continues, unless the close can be recorded nowhere (3.5). |
| A value turns out to be a secret after text containing it was written. | The store is closed when the index learns the value, and the archive says so (3.5). |
| The process is killed while a store is being closed, or the deletion fails. | Once the store is emptied, unlinked or witnessed, row 10a, 9 or 5a of 5.4 refuses. Before the first of the three, the tail rules of 4.3 decide, as for a kill one instruction earlier. |
| The archive refuses the `checkpoint_closed` event, or the code that called the close swallows the failure (the proxy's observer, a tool handler). | The close does not depend on the event or on its caller: the writer is latched and the store is emptied by its own transaction (3.5). |

| Out of scope | Why |
|---|---|
| An actor running as the service's UID, or root. | It can read the process memory and can replace the archive and the store together. The digests in the store carry no key: they detect damage and mix-ups, not forgery. A key stored next to the data would add nothing. |
| A whole run directory replaced by an older, consistent copy of itself. | It is indistinguishable from the older state. |
| A run directory shared between hosts. | `flock` proves exclusion among the processes of one host only (5.1). |
| Blocks that the filesystem or the device keeps after a file is deleted. | Closing the store removes the file; it cannot scrub the medium. |
| A process that dies after the index learned a value and before the close is recorded in the store, in its directory or in the archive. | The store then holds that value inside text that was proven when it was written, and no later process can know the value (3.5). |
| A secret the host never learned. | "Proven clean" means clean against everything the run's index and the operator's credential set knew at commit time. No surface of the harness can say more. |

Guarantees, each with the section that establishes it and the test that would catch its loss:

| # | Guarantee | Section | Test |
|---|---|---|---|
| G1 | The store holds only allowlisted fields. Free text is present only with a proof made at commit time, under verified secret coverage. The resolved objective, including the label of the objective node, `metadata` values and digests of either are absent. | 2.1, 3.4, 3.6 | AT-05, AT-17, AT-30, AT-31 |
| G2 | The store is not used after its use or its proof has ended. On a failed proof, a late secret, a write failure and loop exit the writer is latched, so this process commits nothing more, and the close is recorded in three independent places: the store is emptied, the archive records `checkpoint_closed`, and the file is unlinked. Each alone refuses every later recovery, and none depends on what the calling thread does with an exception. Failed steps are retried and a leftover is reported. A close that can be recorded nowhere stops the run. | 3.5, 3.7, 5.4 rows 5a, 9 and 10a | AT-05, AT-16, AT-27 |
| G3 | The file the process writes is the file it checked, owned by the service user, in a directory only that user can change. | 3.2 | AT-20 |
| G4 | At most one process writes a run, and a recovery is admitted only to the holder of the run's kernel lock. | 5.1 | AT-07, AT-21 |
| G5 | A stale store is never used: the archive after the head explains exactly one round, with no host result published in it, or the recovery is refused. One recovery per run. | 4.3, 5.5 | AT-07, AT-22, AT-28 |
| G6 | A refused recovery, a preflight and startup detection leave every file in the run directory unchanged, a hot journal included. | 5.2, 5.3 | AT-06, AT-08, AT-24, AT-29 |

### 3.2 Location, path trust and file identity

The store is `<run_dir>/private/run_checkpoint.sqlite3`. Revision 1 said it would follow the rules of `ExchangeCapture`. The review showed those rules are not enough: `_private_file` and `_check_directory` check mode, type and link count but not the owner, and `_connect` then opens by pathname (`model/exchanges.py:71-89, 223-236`); the permission log applies `0600` only when it creates the file (`engine/permissions.py:144-152`). The store gets its own helper, `private_files.py`, with these rules. A failed rule at start means the run gets no store (`recovery.reason = path_untrusted`); at recovery it means refusal.

1. **Trusted root.** The run root (the manager's output directory) and every ancestor up to `/` must be owned by root or by the effective UID. An ancestor that group or others can write is accepted only with the sticky bit set.
2. **Walk by descriptor.** `run_dir` and then `private` are opened with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, each relative to the descriptor of its parent. `fstat` must show a directory owned by the effective UID; `private` must have mode `0700` exactly; `run_dir` must not be writable by group or others. The descriptor of `private` stays open for as long as the store is in use, so no later rename of an ancestor can redirect it.
3. **Files.** The database, its `-journal` and `<run_dir>/.run.lock` are checked with `stat(name, dir_fd=…, follow_symlinks=False)`: regular file, owned by the effective UID, link count 1, mode `0600`. The database is created with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0600` relative to the directory descriptor, and that descriptor is closed before SQLite opens the file. No second descriptor on the database exists while SQLite has it open: closing any descriptor of a file drops the process's POSIX locks on it, and SQLite depends on those.
4. **Opened-file identity.** SQLite is given the path `/proc/self/fd/<private_fd>/run_checkpoint.sqlite3`. The directory part is the pinned inode, and SQLite derives the journal name from the same string. The `(st_dev, st_ino)` of the name is read before the open and again after it; a difference closes the connection and fails the rule. Between the two reads only the owner of a `0700` directory could have swapped the name, which is the out-of-scope actor of 3.1.
5. **No fallback.** Where `O_NOFOLLOW`, `flock` or `/proc/self/fd` is missing, the run gets no store (`recovery.reason = platform_unsupported`). The run itself is not affected.

Pragmas: `journal_mode=DELETE`, `synchronous=FULL`, `secure_delete=ON`, `temp_store=MEMORY`, `trusted_schema=OFF`, `user_version=1`. A connection lives for one transaction. Revision 1 chose WAL to match `ExchangeCapture`; `DELETE` is chosen now because the store is then closed at rest: between two commits there is one file and no sidecar, and a reader needs no write access. A read-only connection to a WAL database creates `-shm` and `-wal` files, and an `immutable` one ignores a pending log (`model/exchanges.py:118-126`); both would break G6.

The store is not part of the portable archive. `RunDB.backup()` does not copy it, so a backup can be read anywhere and recovered nowhere. That is intended.

### 3.3 Schema

```sql
CREATE TABLE checkpoint_meta(
  singleton         INTEGER PRIMARY KEY CHECK (singleton = 1),
  run_id            TEXT NOT NULL,
  format_version    INTEGER NOT NULL,           -- layout of this file (1)
  created_at        TEXT NOT NULL,              -- ISO 8601 UTC
  writer_token      BLOB NOT NULL,              -- 16 random bytes of the process that created the store
  effective_sha256  TEXT NOT NULL,              -- bytes of experiment.effective.json (3.6)
  spec_shape_sha256 TEXT NOT NULL,              -- closed fields of the spec only (3.6)
  criteria_sha256   TEXT NOT NULL,              -- equals settlement runs.criteria_hash
  capability_digest TEXT NOT NULL,              -- equals engine_run_started.capability_digest
  compat_json       BLOB NOT NULL,              -- closed-grammar document (3.6)
  compat_sha256     TEXT NOT NULL,
  head_generation   INTEGER NOT NULL,
  head_sha256       TEXT NOT NULL
);

CREATE TABLE generations(
  generation        INTEGER PRIMARY KEY,        -- 1, 2, 3, ...; a gap is corruption
  kind              TEXT NOT NULL CHECK (kind IN ('round', 'dispatch')),
  round_index       INTEGER NOT NULL,           -- 'round': last finished iteration; 'dispatch': the round being dispatched
  wave              INTEGER NOT NULL,           -- 'dispatch': 0, 1, ...; 'round': 0
  committed_at      TEXT NOT NULL,
  event_seq         INTEGER NOT NULL,           -- public_events watermark at commit
  events_sha256     TEXT NOT NULL,              -- digest of the ordered (seq, event name) pairs up to event_seq
  traffic_seq       INTEGER NOT NULL,           -- TrafficStore.last_seq(run_id)
  items_sha256      TEXT NOT NULL,              -- digest of (participant, collection, ordinal, body_sha256) in key order
  body              BLOB NOT NULL,              -- canonical JSON, see below
  prev_sha256       TEXT NOT NULL,              -- row_sha256 of generation - 1, '' for the first
  row_sha256        TEXT NOT NULL               -- digest of every column above
);

CREATE TABLE checkpoint_items(
  participant       TEXT NOT NULL,              -- 'accumulator', 'loop', 'pause', 'auth_budget'
  collection        TEXT NOT NULL,              -- 'decisions', 'worker_artifacts', ...
  ordinal           INTEGER NOT NULL,           -- position in the collection
  generation        INTEGER NOT NULL,           -- generation that last wrote the row
  body              BLOB NOT NULL,              -- canonical JSON of allowlisted fields, at most 1 MiB
  body_sha256       TEXT NOT NULL,
  PRIMARY KEY (participant, collection, ordinal)
) WITHOUT ROWID;
```

Notes on the layout:

- **One chain for every write.** Revision 1 chained round rows only; dispatch records and the recovery table stood outside every digest. Now a round commit and a dispatch record are both generations, numbered without a gap and linked by `prev_sha256`, and `checkpoint_meta` names the head. There is no recovery table: an admission ends the store (3.7).
- **Items hold the current state, not a history.** At a round commit the writer compares what each participant exports with the digests it wrote last, upserts new or changed positions and deletes positions beyond a shrunken collection. Superseded bodies are deleted, with `secure_delete`, instead of kept. Restore reads every row, and must equal the export at the head byte for byte. Cost per round stays proportional to the change.
- **Body by kind.** `round`: `{participant: {version, scalars}}`, class K only. `dispatch`: the intent IDs of the wave and their reserved intents, steps and tool calls; on wave 0 also the effective decision. IDs and decision text are class A and need the proof like any other text.
- **A BLOB is a container, not a licence.** What may be inside `body` is fixed by the field table of 3.4. There is no encoder for an object the table does not name.
- **`events_sha256` covers `(seq, event name)` only.** The manager rewrites event bodies before it stores them (for example the settlement fields of the finish event, `manager.py:928-939`), so a digest of bodies computed by the engine would not match the archive. The pair list binds the watermark to this archive's history, and that is all the check needs.

### 3.4 Data contract

**Rule.** The store may hold a value only if the field table names its field and gives it a class, and the value meets the condition of that class.

| Class | What it is | Condition to write |
|---|---|---|
| K | Integers, booleans, enum members, timestamps, identifiers minted by the harness (`snap-…`, `vuln-…`, worker run IDs) | The value matches the type or pattern declared for the field. A mismatch is a contract violation. |
| A | Free text of model, target or planner origin, and every mapping key of such origin | **Proof**, below. |
| X | Never written, in any form, including digests and lengths | — |

Class X, with the reason each could have been written:

| Never written | Why |
|---|---|
| The resolved `ObjectiveSpec.objective`, `ObjectiveSpec.metadata` values, and any digest of them | The runtime objective has named secrets substituted in (`run_plan.py:1630-1640`) and `metadata` is arbitrary text (`types.py:1360`). A SHA-256 of a text that holds a short secret lets anyone test guesses offline. Revision 1 stored both `spec_json` and `spec_sha256`. |
| The label of the objective node | It is the resolved objective (2.1). |
| `_RunSecretIndex.key` and `fingerprints` | `(length, HMAC)` with the key beside it is the same offline test. |
| `AuthContextStore` contexts, leases, `_snapshot_key`, cookie sessions, account IDs | They are the credentials or name the accounts. |
| `TransactionStore` raw records and request bodies | Raw traffic is never durable. |
| Lineage journal, lineage records, suppressed IDs, grants, fences, admission receipts | Lineage runs have no store (2.3). |
| IDs and text of discoveries that are not released | A discovery ID is a digest of its kind and value (2.1). A commit needs a quiescent release state (7.2, J-4). |

**Proof for class A.** A text is written only if all three hold. Otherwise it is not written, in any form.

1. **Coverage and index.** `run_text_proven_clean(run_id, text)` is true. It is a function of `run_checkpoint.py`, not a store method (7.2, J-2), and it is built from three store calls:
   - `run_secret_coverage(run_id)` (Iter43 slice 0) returns `verified` and `index_present`, and both must be true. `verified` is the rule both inventory tools apply today (`run_api_inventory.py:106-137`): the index has no gap, and the number of the run's durable captures whose source is not `reference`, from every worker and from the proxy, equals the number of captures the index counted (`tools/secret_index.py:55, 72`; `tools/transactions.py:634`); a count that cannot be read is not verified. This is the half revision 2 lacked. A proxy capture is written to the durable store before it is indexed (`transactions.py:340-350`), and a durable capture that never reaches the index, the case of `tests/test_run_api_inventory.py:139-170`, leaves the index "complete" while a secret it carried is unknown. The per-worker term the inventories add (`run_api_inventory.py:126`) concerns one worker's local list and is not part of this run-wide rule.
   - `run_text_contains_secret(run_id, window)` is `False` for every window of 8,192 characters taken every 4,096 characters. Indexed forms are anchors of at most 32 characters or their case-folded form (`tools/secret_index.py:22, 43-45, 88-94`), so every occurrence lies inside one window. The probe alone cannot be the proof: it returns `False` when the run has no index at all, and `None` for a gap or for a text over 8,192 characters (`transactions.py:302-316`). `index_present` and the window size close both.
   - The coverage result and `run_secret_epoch(run_id)` (`:318-322`) are read before the first window and after the last. If either differs, the proof is void.
   A coverage result that is unverified only because the two counts differ is read again, up to three times at intervals of 50 ms, because the proxy ordering makes that state momentary. An index gap is final at once.
2. `sanitize_output_text(text) == text`, the test settlement already applies to a receipt (`settlement.py:1855-1856`).
3. No member of the operator credential set occurs in the text. The index harvests values of four characters or more (`tools/secret_index.py:74`), so a shorter operator password is invisible to step 1. The credential set is what `_event_secrets` returns (`app.py:1518-1525`) together with `ExchangeCapture.redaction_keys` when a capture exists (`model/exchanges.py:189-203`). Slice R2 must confirm that every value `_runtime_objective` substitutes is in that set and add the registration in `run_plan.py` if it is not; I did not verify this.

A void proof (step 1) means the index or the durable store moved during the commit, for example because a worker that was abandoned earlier is still feeding it. The commit is tried once more and then given up with reason `index_unstable`. A coverage that stays unverified gives up with `coverage_unverified`.

**The codec is a table, not a traversal.** `to_jsonable` is not used. Each stored type has an explicit encoder that reads the fields the table lists, in the table's order, and raises on a field it does not know. Mapping keys go through the same classes as values, which is the "key position" case the review asked for: the provider-reported keys of `RunResult.usage` are class A. The census test AT-17 fails when a dataclass field reachable from a participant has no row.

**Cost.** `contains` computes one HMAC for every position and every indexed length (`tools/secret_index.py:104-112`). Only new or changed text is proven at a commit. My estimate, not a measurement: a round that adds 200 kB of text against 20 indexed lengths needs about four million HMACs, a few seconds. A commit that exceeds `checkpoint_proof_budget_s` (default 5) is given up. Shadow mode (N1) records the real figure.

**What the proof does to availability.** A failed proof does not redact, mask or mark anything. It ends recoverability (3.5). Version 1 takes this position on purpose: with two outcomes, restored state is either equal to exported state or absent, and no consumer needs a rule for half-restored items. Revision 1's `tainted` mark is gone with it. The price is item 2 of the cost list in section 0.

### 3.5 Commit protocol and closing the store

Four call sites:

1. **Before the first iteration:** generation 1, kind `round` with `round_index = 0`. It begins with the index initialization described below.
2. **First statement of each loop iteration** (`runtime.py:1100-1104`): the previous iteration, kind `round`. One site covers every `continue` in the loop body. It runs before the pause gate (`:1120`), so a run parked between rounds has its last round on disk, and before `planner_round_started` (`:1151`), so the head's watermark holds no event of the next round. The order relative to Iter43's handoffs is J-3 of 7.2.
3. **Before workers start:** the top of `_execute_round_intents` (`runtime.py:3633`), reached by the ordinary, ordered and permission-recovery paths, writes kind `dispatch` before the first `intent_scheduled` event. If this write does not succeed, the store is closed and the wave is dispatched as today.
4. **First statement after the loop** (before `end_sweep`, `runtime.py:2403-2405`): the store is closed with reason `loop_exit`.

**The index before generation 1.** The proof needs `index_present` (3.4). In a new `TransactionStore` the map of run indexes is empty (`tools/transactions.py:142`), and attaching the durable sink creates no entry (`:172-175`). An index appears with the first tool capture (`:607-610`), the first proxy capture (`:346`), the first registered credential (`:502-505`) or the first recorded gap (`:521-524`). A run that reaches call site 1 before any of these has no index, so generation 1 could not be proven and the store would close with `coverage_unverified` before the first round. Revision 3 did not say how the index comes to exist. The rule:

1. *Created once, explicitly.* Call site 1 begins with `ensure_run_index()`, a callable bound in `app.py` next to the proof and called inside the writer's first commit. It calls `TransactionStore.register_run_secrets(run_id)` with no value, under the run ID the proof asks about. At `8d60948` that call creates an empty index when the run has none, indexes nothing and records no gap (`:497-511`). It is the call the auth store already makes for its credentials (`app.py:3114-3116`). No store method is added, so the split of `tools/transactions.py` in J-2 is unchanged. The index is the in-memory object of `tools/secret_index.py:48-57`; it has no file and no schema, and creating the object is the whole initialization.
2. *Checked, not assumed.* Immediately afterwards `run_secret_coverage(run_id)` must report `index_present` and `verified`. For a fresh run that is a true statement: nothing was captured and nothing is unindexed, zero durable captures against zero indexed ones. If it is false, for example because the durable store already holds captures under this run ID, generation 1 is not written and the store is closed with `coverage_unverified`.
3. *Never again.* `ensure_run_index` runs at call site 1 and nowhere else. An index that is missing at a later commit was discarded (`clear_run_secret_index`, `:330-338`; the store's cleanup of a run, `:840-848`). A new empty one would answer "complete, nothing captured" about text it never saw, which is the state 4.5 guards against after a recovery. That commit closes the store with `coverage_unverified`. A recovered engine does not call `ensure_run_index`: it marks coverage incomplete, which creates the index with the `resumed` gap, and it has no writer.
4. *Nothing else changes.* With no index and with an empty, complete index the existing readers give the same answers: `run_secret_index_state` `(True, 0)` (`:282-288`), `candidate_contains_run_secret` `False` (`:294-300`), `run_text_contains_secret` `False` (`:310-316`), `run_secret_epoch` `(0, True)` (`:318-322`). The observer of the late-secret rule receives an empty batch and ignores it. Shadow mode (N1) creates the index the same way, so its figures are not dominated by this case.

AT-32 covers the four points.

A round commit, in order:

1. `acc.refresh_release()`, Iter43's handoff H6, before any lock of the writer is taken (J-3).
2. Take `event_lock` (`runtime.py:771`). `emit` holds it while the manager persists the event (`:791-826`), so no event is published between reading the watermark and the commit.
3. Fence: the writer is not closed; the name under the pinned directory still has the identity recorded at creation; `writer_token`, `head_generation` and `head_sha256` equal the writer's copy in memory. Otherwise close with reason `superseded` (5.1).
4. Check the Z fields of section 2, including the quiescence of the release state through `export_release_checkpoint` (J-4, J-6).
5. Export every participant through the codec, prove every new or changed class A value, write items, the generation row and the head in one `BEGIN IMMEDIATE` transaction on a fresh connection. Immediately before `COMMIT` the writer checks its closed flag once more and rolls back if it is set. Commit, close. The transaction, and nothing else of the commit, runs under the writer's I/O lock. A step of this list that fails latches the close and returns its reason; nothing that runs under `event_lock` emits (Closing and Locks, below).

Ordering guarantee, unchanged: public events with `seq <= event_seq` were handed to the archive before the generation row was written. The two files are not committed atomically and do not need to be; 4.3 and 5.4 decide what a mismatch means.

**Closing.** Revision 2 called this retirement and made it a deletion that "does not have to succeed", on the argument that a leftover store is stale as soon as the next round starts. The review showed two closings for which no next round comes in time. A late secret is recognised inside a round, and a process that dies in that round leaves a store the tail rules accept. Loop exit is followed by finalization, which calls the planner (`runtime.py:3431`) and publishes `final_synthesis` only when that call has returned (`:3472`); until then nothing in the archive says the loop has ended. Revision 3 answered with a witness in the archive and let everything rest on it. The joint review showed that the witness cannot carry that weight alone. `emit` hands a failed append to its caller and to nobody else (`runtime.py:807-826`; the manager's append has no handler around it, `engine/managed_run.py:122-123`). The callers of a late-secret close are the proxy's handler, which suppresses every exception of the observer (`traffic/proxy.py:1317-1321`), and a tool handler's thread, whose exception the executor turns into a tool error (`tools/executor.py:276-277, 343-344`). On those paths a failed witness ended nothing: the run went on, and a kill in the same round met a store that the tail rules accept. So a close no longer depends on `emit`, on the archive or on what the calling thread does with an exception. It has four steps. Step 1 stops this process. Each of steps 2, 3 and 4 alone stops every later process.

1. **Latch.** Under the writer's flag lock the writer sets `closed` and records the reason. The first close wins and a later one is ignored. The latch is never cleared for the life of the process. From here every commit site returns at once, and a commit that is already past its checks finds the latch immediately before `COMMIT` and rolls back. This step does no I/O and cannot fail.
2. **Empty the store.** One `BEGIN IMMEDIATE` transaction on a fresh connection deletes every row of `checkpoint_items` and of `generations` and sets `head_generation = 0` and `head_sha256 = ''` in `checkpoint_meta`. It is plain SQLite on the store. It does not call `emit` and does not touch the archive. A store whose head is 0 holds nothing to recover and row 10a of 5.4 refuses it; the schema of 3.3 does not change. With `secure_delete` the text, a late secret included, leaves the file in the same transaction.
3. **Witness.** `checkpoint_closed` is emitted with `reason`, an enum member, and nothing else, through the engine's emit function, which the writer is given when it is created. It is a public event and reaches `run.sqlite3` through the path every event takes. The witness counts as written only when `emit` returned a record with `seq > 0`. An exception means the archive refused it. `seq == 0` means the run was already settled and the event was dropped (`runtime.py:808-812`). From the moment the archive holds the witness, row 5a of 5.4 refuses every recovery of the run, whatever is left under `private/`.
4. **Unlink.** The database and its journal are unlinked and the reason code is written to the run's private log.

**Who runs which step.** Step 1 runs where the close is decided, on any thread and under any lock; it takes the flag lock only. Steps 2 to 4 are one function, `finish_close`, and only a thread that holds no lock enters it:

- *A close decided on the engine thread* (a commit site, the dispatch record, loop exit). The commit function latches and returns the reason. Its caller leaves `event_lock` and then calls `finish_close` before it does anything else. At loop exit the store is therefore emptied and the witness emitted before finalization begins. When none of the three steps can be recorded there, the loop-exit check below stops the run before finalization begins.
- *A close decided anywhere else* (a late secret, on a capturing thread). The observer callback latches and wakes the writer's *closer*: a daemon thread that is created with the writer, waits on a condition and does nothing but call `finish_close`. The callback itself never runs steps 2 to 4. The manager stops and joins the closer after settlement, when it runs the last retry itself.

`finish_close` is idempotent. A step that succeeded is recorded under the flag lock and is not repeated. A step that failed is recorded as pending and is tried again at each later commit site, at loop exit (call site 4 and the loop-exit check below), after settlement and at manager shutdown. The writer catches every exception of a step, so none reaches the code that caused the close: the proxy answers its client, the tool returns its result and the engine continues, as they do without a writer.

What each failure leaves:

| Failure | What is left | Why a recovery is still refused |
|---|---|---|
| The process dies between step 1 and step 2 | The store as its last commit left it; no witness | Nothing was recorded. At loop exit this is a crash at the end of the last round, and the tail rules of 4.3 decide. For a late secret, see the last paragraph of this section. |
| The emptying transaction fails (disk full, I/O error) | A store with content; the witness and the unlink are still tried | Row 5a once the witness is written. Row 9 once the unlink succeeds, and an unlink needs no free space. |
| The witness fails, is swallowed or is dropped | An empty store, or no file | Row 10a or row 9. The witness is tried again while the run is unsettled, so the archive still explains the close when it can. |
| The unlink fails | An empty store and usually the witness. The read model reports `recovery.state = unavailable` with the reason and `scrub_pending: true` | Row 5a or row 10a. The leftover is reported, not hidden. |
| Steps 2, 3 and 4 all fail | The store as its last commit left it, in a process that will never commit again | The run is stopped; see the next paragraph. |

**A close that can be recorded nowhere.** When none of steps 2 to 4 has succeeded, the store's file, its directory and the archive each refused a write. The writer records `close_unrecorded` and the read model reports it. The engine thread gives the close one more attempt at the next of two boundaries, whichever it reaches first, and stops the run when that attempt records nothing either.

- *Inside the loop:* the next commit site or dispatch record. The engine thread runs `finish_close` once more. If that still records nothing, the engine starts no further wave and cancels the run through its `CancellationToken` with the fixed reason `checkpoint_close_unrecorded`, the mechanism the fence already uses (5.1).
- *At loop exit:* the **loop-exit check**, one statement immediately before the post-loop cancellation check (`runtime.py:2429-2430`), below `end_sweep`, the sweep fallback and the pause wake (`:2403-2428`). If the writer is latched and no step of its close is recorded, the engine thread runs `finish_close` once more; the attempt before it was call site 4. If that records nothing and the loop ended `COMPLETED`, it calls `token.cancel("checkpoint_close_unrecorded")`.

Revision 4 had the first boundary only, and the joint sign-off review showed the case it misses. When the three steps first fail at call site 4, or a close decided in the last round is still unrecorded when the loop ends, no commit site and no dispatch record follows. The run went on into finalization with `close_unrecorded` set. Finalization calls the planner (`runtime.py:3431`), so for the length of that call a kill met the store as its last commit left it and an archive that did not say the loop had ended. That is the window the close at loop exit exists to shut.

Why the check stands where it does:

- *The existing check does the rest.* The statement after it is `if not capture_failed() and token.is_cancelled(): handle_cancel()` (`:2429-2430`). `handle_cancel` sets `CANCELLED`, takes the token's reason as the error and emits `cancel_requested` (`:949-956`). The synthesis is entered only by a run that is still `COMPLETED` (`:2489-2523`), so no planner call follows. The check adds no branch to the settlement path. A run whose model capture failed is `FAILED` at that statement (`:940-947`) and does not enter the synthesis either.
- *No later place works.* The token is read once more, by `_close_for_settlement` (`:2525`), and that is after the synthesis.
- *The token accepts the request.* Admission closes in `_close_for_settlement` and not before (`engine/permissions.py:60-84`). A run its caller had already cancelled keeps the caller's reason and settles `CANCELLED` all the same.
- *No lock is held.* `end_sweep` leaves `event_lock` when its `emit` returns (`:913-922`), so the engine thread may enter `finish_close` there (Locks, rule 1).
- *Only a run that would go on.* A loop that ended `FAILED` or `CANCELLED` does not enter the synthesis and settles directly, so the check requests nothing for it. A cancellation there would replace the run's status and reason (`:949-953`), and with the status the failure projection that Iter43 applies at its seal. For a loop that ended `COMPLETED` the check does not work out whether the synthesis would run: that condition is spread over `:2487-2503`, and a second copy of it would drift. Such a run settles `CANCELLED` even where no synthesis would have followed.

After the cancellation a recovery is refused by row 7 of 5.4 once `cancel_requested` is in the archive, by row 4 once the run is settled, and by row 10a or row 9 once the manager's retry after settlement empties or unlinks the store. If the archive refuses `cancel_requested` as well, `emit` raises out of `handle_cancel`, the run leaves `run()` by that exception, and the manager settles it through its failure path like any run that ends by an exception (below).

This is the one case in which closing a store ends a run, and the writer's own state decides it, not the thread that happened to see an exception. With the two boundaries no run starts a wave, and none starts finalization, while its close is recorded nowhere. What neither boundary can change is stated in 3.1: a process that dies while a close is unrecorded leaves the files as they were. At loop exit the check shortens that window from a planner call to the settlement of a cancelled run.

Reasons, all logged strings: `unproven_text`, `state_not_quiescent`, `withheld_state`, `coverage_unverified`, `index_unstable`, `proof_budget`, `contract_violation`, `write_failed`, `late_secret`, `loop_exit`. With reason `superseded` no witness is emitted and the store is neither emptied nor unlinked: `run_recovered` is already in the archive and the store is no longer this process's. An admission ends the store with its own witness, `run_recovered` (5.3). Every run that had a store, was not superseded and reaches the end of its loop therefore emits at most one `checkpoint_closed`, and exactly one when the archive accepts it. In shadow mode (N1) there is no store and no event; the reason goes to the private log only.

A run that leaves the loop by an exception does not reach call site 4. The manager settles it through its failure path, row 4 of 5.4 refuses from then on, and the manager empties and unlinks the store after settlement (steps 2 and 4; the engine's emit function is gone by then).

**Closed means closed.** Revision 2 could still recover one case after a close: a kill right after a commit failed, before the next round published anything, with the last proven round still in the store. That case is refused now, because the store is empty and the witness is in the archive. A close that the archive does not witness is the defect of review point 2, and a second kind of close for this one window would bring it back (decision N6).

**A closed store never fails the run**, with the one exception above: a close that can be recorded nowhere. Checkpointing protects availability. A full disk under `private/` must not end a healthy scan, and it does not, because the unlink needs no space there.

**Locks.** A close meets the writer's two locks and three kinds of lock that are not the writer's.

| Lock | Kind and owner | Held around |
|---|---|---|
| `event_lock` | A plain `Lock` of the engine (`runtime.py:771`); not reentrant | `emit`, including the manager's append under `entry.lock` (`:807-826`, `manager.py:912-940`); steps 3 to 5 of a round commit |
| I/O lock | A plain `Lock` of the writer | One SQLite transaction or one unlink of the writer: the write of a commit, the emptying of step 2, the unlink of step 4 |
| Flag lock | A plain `Lock` of the writer; a leaf | Reading and setting the latch and the step records; the mirror |
| Locks of a capture site | Not the writer's. Known: the auth store's `RLock`, held around its secret observer (`tools/auth.py:293, 368-369, 1243-1248, 1579-1580`), and that observer is `register_run_secrets` (`app.py:3114-3116`). Unknown: whatever a proxy handler or a tool handler holds | The observer callback, as the writer sees it |

Rules:

1. *No emit under `event_lock`.* The lock is not reentrant and stays that way. Code that runs while a commit or a dispatch record holds it never calls `emit`: a close decided there performs step 1 and returns. `finish_close` raises when the current thread is inside a commit, which the commit function marks in a thread-local, so a mistake fails a test and does not hang a run.
2. *No emit, no SQLite and no waiting in the observer callback.* The callback searches the mirror, latches and wakes the closer. It takes the flag lock and nothing else. One of its callers is known to hold the auth store's lock. An `emit` there would wait for `event_lock` while the engine thread, inside a commit, holds `event_lock` and waits for the auth store's lock to read the login floor. The closer holds nothing when it starts.
3. *Order.* `event_lock`, then the I/O lock, then the flag lock. Inside `event_lock` a commit may also take the release lock (`export_release_checkpoint`), the auth store's lock (the login floor) and the transaction store's lock (the proof); each is released before the I/O lock is taken. `finish_close` takes the I/O lock for step 2 and releases it, calls `emit` for step 3 with nothing held, and takes the I/O lock again for step 4. Nothing takes `event_lock` while it holds the I/O lock, the flag lock or a lock of a capture site.
4. *One witness.* `finish_close` claims each step under the flag lock before it runs it, so the engine thread and the closer cannot both emit.
5. *The proof and the export stay outside the I/O lock.* The emptying of step 2 therefore never waits for a proof, which can take seconds. It waits for one write transaction at most, and that transaction rolls back when it finds the latch.

**Late secrets.** The index can learn a value after text containing it was committed, for example a token quoted in a summary in round 3 and set as a cookie in round 5. The writer keeps a mirror, in memory, of every class A value the file holds, including the values of a commit in progress; the mirror shares the string objects of the accumulator, so it costs references, not copies. `TransactionStore.set_run_secret_observer(run_id, callback)` registers the writer (7.2, J-2). After `add_values` indexed new forms (`tools/secret_index.py:78-102`) and after the store lock is released, the capturing thread passes those forms, which exist in memory at that moment anyway, to the callback. The writer searches the mirror with plain substring search, which matches what `contains` would match, keeps nothing, and on a hit latches the close with reason `late_secret` on that thread and wakes the closer, which runs steps 2 to 4 (Closing and Locks, above). The callback does nothing else: it opens no database and emits no event, because it cannot know which locks its caller holds. A batch with no form, such as the one the index initialization produces, is ignored. A callback that raises latches the close as well. A commit running on the engine thread at the same moment is stopped by the latch before its `COMMIT`, or its proof is void because the epoch moved. The cost is one search over a few megabytes per new secret.

One case cannot be closed and is stated in 3.1: a process that dies after the index learned a value and before the close is recorded in the store, in its directory or in the archive. The window is the closer's wake-up and one transaction. The store then holds that value inside text that was proven when it was written, and the next process has no way to know the value. This is the position of a secret the host never learned.

### 3.6 Binding and versioning

The store binds a run without holding its objective.

| Column | What it binds | Why it is safe to hold |
|---|---|---|
| `effective_sha256` | The bytes of `experiment.effective.json` as the entry point wrote them (`ui_jobs.py:3612-3615`, `run_plan.py:2605`) | The record is non-secret by contract: named secrets are resolved for the model input only, "never for the effective config" (`run_plan.py:1631`). The file sits in the run directory with wider permissions than the store, so a digest of it discloses nothing the file does not. |
| `spec_shape_sha256` | Canonical JSON of the closed parts of the spec: `scope`, `constraints`, `required_work`, `document_hashes`, and the values of a fixed list of enum-valued `metadata` keys | `scope` and `constraints` are already public in `engine_run_started` (`runtime.py:853-859`). The objective text and other `metadata` are not in it. |
| `criteria_sha256` | The criteria | Equal to the value the settlement ledger already stores. |
| `capability_digest` | The pinned profile and tool snapshot (`app.py:4005`) | Already public in `engine_run_started` (`runtime.py:855`). |
| `compat_json` | `format_version`, each participant's name and state version, the harness package version, the settlement evaluator version, `context_mode`, the assurance policy ID | Closed grammar. |

How a recovery uses them: the entry point reads `experiment.effective.json` through the bounded, no-follow reader (`ui_jobs.py:313-328` uses it today), compares its digest, rebuilds the configuration and the spec from that record and the operator's environment at that moment, and compares the shape and criteria digests of the rebuilt spec. Secrets therefore come from the environment at recovery time and never from disk. A rotated password is picked up; a changed scope, budget or criterion is refused.

Three consequences:

- `RunManager.start_run` gets an optional `recovery_binding` argument carrying the record's digest. A caller that passes none, such as a library user with a hand-built spec, gets a run without a store (`recovery.reason = unbound_source`).
- No loader exists today that turns the effective record back into a configuration. The review is right that `_read_effective_objective` returns display text only; `EFFECTIVE_CONFIG_NAME` has two writers and that one reader. Slice R4 has to build the loader and prove by test that the rebuilt spec has the stored shape digest. Until it does, every recovery ends in `checkpoint_spec_mismatch`, which is the safe failure.
- There is no migration in version 1. A store from another version is refused with the first differing key named. A participant bumps its own version when its state changes shape; nobody edits a global number.

### 3.7 Lifetime

The store is created by `RunManager.start_run` after the lock is held, the path rules pass and a binding was supplied, for a run in `legacy` context mode. It ends at the first of: a close for any reason of 3.5, which includes loop exit; the admission of a recovery. It is never recreated. So a store is usable only while it could still be needed and while everything in it is proven, and the archive says when that ended.

## 4. Engine recovery entry point

### 4.1 Shape

```python
# engine/checkpoint.py (new)
class CheckpointParticipant(Protocol):
    name: str                     # 'accumulator', 'loop', 'pause', 'auth_budget'
    version: int
    def export(self) -> ParticipantState: ...        # class K scalars + named collections of table-encoded items
    def restore(self, state: ParticipantState) -> None: ...   # raises CheckpointError

@dataclass(frozen=True)
class ResumePlan:
    run_id: str
    checkpoint_round: int                            # N: the last 'round' generation
    resume_round: int                                # first round index the loop will use
    states: Mapping[str, ParticipantState]
    interrupted: tuple[str, ...]                     # dispatched, no completion event in the tail
    result_lost: tuple[str, ...]                     # completion event in the tail, result not checkpointed
    reserved: Mapping[str, Reservation]              # per dispatched intent, charged in full
    tail_events: tuple[int, int]                     # (first, last) seq after the head watermark; (0, 0) if none
    tail_traffic: tuple[int, int]                    # traffic rows after the head watermark
    start_paused: bool                               # 4.7

# engine/runtime.py
def run(self, objective_spec, ..., resume: ResumePlan | None = None) -> EngineRunResult
```

A `ResumePlan` is built only by the validator of 5.3, from snapshots, before any write. `run()` keeps one body; with `resume=None` it behaves exactly as today. The participants live in `engine/checkpoint.py` and read and replace the accumulator's collections from outside. ENH-06 does not edit `engine/run_state.py`; the release state is read and restored through the two functions of 7.2 (J-6), which Iter43 owns.

### 4.2 What `run(resume=plan)` does differently

| Step | Fresh run | Recovery |
|---|---|---|
| Settlement | `settlement_store.start(...)` (`runtime.py:757-767`) | Same call. It is idempotent and raises when the stored criteria or evaluator differ, a second check behind the digest. |
| Event sequence | `seq_counter = 0` (`772`) | `max(seq)` from the archive, which already includes `run_recovered`. |
| Accumulator | `_RunAccumulator(...)` (`828`) | Constructed the same way. Then the participant replaces its collections and keeps the constructor's objective node (2.1), and `restore_release_checkpoint` withholds every restored discovery (7.2, J-5). |
| Lineage | `enable_lineage()` in lineage mode (`830-835`) | Never reached: a lineage run is refused before the engine exists. |
| First event | `engine_run_started` (`853-859`) | None. `run_recovered` was written by the admission (5.3), and `engine_run_started` is not emitted again. |
| Secret coverage | Complete until a gap occurs | Marked incomplete before anything else (4.5; 7.2, J-5). |
| First snapshot | Whenever `notify_state` is first called | Only after the release state was restored (J-5, step 4). |
| Checkpoint writer | Active | Absent. A recovered run writes no checkpoint (4.5). |
| Loop locals, deadline | Initial values | From the `loop` participant; the deadline is the configured one minus `work_elapsed_s`. |
| Interrupted round | None | Applied before the loop (4.3). |
| Loop | From round 1 | From `resume_round`. |

### 4.3 The tail (D4)

Let N be the round of the last `round` generation and E its event watermark. The tail is every public event with `seq > E`. Because a round commit is the first statement of every iteration, a tail that the head still describes holds events of round N+1 only.

**Classification is default-deny.** Every tail event must match a row of this table. The table lists every member of `EngineEventType` at `73027f7` (`types.py:2193-2219`) and the three members the designs add: `run_recovered`, `checkpoint_closed` and Iter43's `discovery_release_changed`. AT-17 fails when a new member has no row.

| Event in the tail | Condition | Meaning |
|---|---|---|
| `planner_round_started`, `planner_tool_call`, `planner_tool_result`, `planner_decision`, `planner_decision_adjusted`, `planner_round_timeout`, `planner_round_retry`, `permission_decision`, `intent_skipped` | `round_index = N+1` | Planning of the round that will be burned, including intents the host decided not to run. |
| `intent_scheduled`, `intent_started`, `worker_event` | `round_index = N+1`, the intent is named by a dispatch generation of round N+1, and for a `worker_event` neither of the next two rows applies | The intent was dispatched. Its effect on the target is **possible**. |
| `worker_event` whose stored inner `event` is `finding`, in a run whose compatibility document names an assurance policy | — | Refuse, `tail_state_published`. A finalized finding (below). |
| `worker_event` whose `seq` is above the `intent_completed` of the same intent | — | Refuse, `tail_state_published`. The engine published something about a finished worker (below). |
| `intent_completed` | Same | The worker finished and the archive says so. Its private result was not checkpointed. |
| `run_paused`, `run_resumed` | Any | Pause state (4.7). They do not make the tail non-empty for the rule below. |
| `discovery_release_changed` (Iter43) | Any | A release was withdrawn or suspended after the commit. The restore withholds every restored record in any case (7.2, J-5). It does not make the tail non-empty. |
| `worker_event`, `late_result_discarded` with `round_index <= N` | The stored `abandoned_intents` is above zero, and a `worker_event` is not a `finding` of a run with an assurance policy | Late output of a worker abandoned before the commit. |
| `vulnerability_recorded`, `final_review_sweep_started`, `final_review_sweep_finished`, `report_updated`, `revalidation_completed` | — | Refuse, `tail_state_published`. |
| `final_synthesis` | — | Refuse, `finalization_started`. |
| `checkpoint_closed` | — | Refuse, `checkpoint_closed`. Row 5a of 5.4 finds it first. |
| `cancel_requested` | — | Refuse, `cancel_pending`. |
| `engine_run_finished` | — | Refuse, `run_settled`. |
| `run_recovered` | — | Refuse, `recovery_limit_reached`. |
| `engine_run_started`, any other name, any event with `round_index > N+1` | — | Refuse, `tail_unclassified` or `tail_spans_rounds`. |

Why `tail_state_published` refuses instead of repairing. These events announce a host result that the store does not hold and that the recovered run could not reproduce or take back. The clearest case: vulnerability IDs are positional and run-wide (`vuln-{run_id[:8]}-{len + 1}`, `run_state.py:1084`), and `vulnerability_recorded` is emitted per finished worker inside the round (`runtime.py:3951`). A recovered run restored to the shorter list would give the next finding an ID the archive already used for another. Published revisions are immutable, so the boundary is refused. `report_updated` and `revalidation_completed` come from operator actions in the manager (`manager.py:717, 727`); a revalidation changes state the store has not seen.

**Finalized finding events.** Revision 2 missed one publication of the same kind. In a run with an assurance policy a worker's own finding events are held back (`runtime.py:3723-3730`). When the worker's summary has been recorded, the engine calls `record_findings_and_snapshots`, which assigns the positional vulnerability IDs (`:3921-3923`). It then emits one `worker_event` per created vulnerability, carrying the finalized finding and its `vulnerability_id` (`:3927-3948`), and only afterwards `vulnerability_recorded` (`:3949-3961`). A process killed between the two loops leaves a tail with a published host verdict, a published positional ID and no `vulnerability_recorded`. Revision 2 read that tail as "the intent was dispatched" and would have recovered: the finding would be gone from the state, and the next finding would have received an ID the stream had already used.

The archive cannot repair this. `append_events` keeps only `seq`, `event`, `ts` and `run_id` of a worker event (`run_db.py:1562-1573`), so the stored row no longer says which finding or which ID it announced. What the row still says is enough to refuse: its inner event name, and its position after the `intent_completed` of its intent. No event of a worker's own run can have that position, since `intent_completed` is emitted after the worker returned (`:3907`) and late output of an abandoned worker is dropped (`:3720-3722`). The two refusing rows overlap on purpose. The second does not depend on the compatibility document, and it also covers anything the engine may later publish about a finished worker.

So a finalized finding event is neither checkpointed nor replayed. The recovery is refused. Nothing is lost that a recovery could have kept, because the result that produced the finding existed in memory only; the archive keeps every event it has; and no ID is issued twice, because the run issues no further ID. The run stays `interrupted` (section 8, item 1). The refusals this adds cover the few statements between `:3929` and `:3951`.

In a run without an assurance policy a worker `finding` event is the worker's candidate, emitted while it runs (`:3731-3737`). It falls under the dispatched-intent row, and the engine's `vulnerability_recorded` for it refuses as before.

**Binding rules**, each a refusal:

- An intent-level event whose intent no dispatch generation of round N+1 names: `tail_unaccounted`.
- A dispatch generation with no tail event after its own watermark that names one of its intents: `tail_unbound`. The record says workers were about to start, the archive does not show that any did, and the engine cannot tell which is true. This is the "recorded dispatch with no public event" of the review.
- Dispatch generations after the head that are not for round N+1, or whose waves are not 0, 1, 2 in order: `checkpoint_corrupt`.

**Effect of an accepted tail.**

| Tail | Recorded as | Resume at |
|---|---|---|
| Empty, or pause events only | Nothing | N+1 |
| Planning events only | `IncompleteWork(intent_id="planner-round-<N+1>", reason="interrupted")`, following the `round_timeout` convention (`types.py:1846-1849`) | N+2 |
| Dispatched intents | Wave 0's stored effective decision goes through `acc.record_decision`. Each dispatched intent is charged its full reservation and added to `incomplete_work`: reason `interrupted` when the tail has no `intent_completed` for it, reason `result_lost` when it has. | N+2 |

The round index N+1 is never used again and nothing in it is dispatched again. An intent recorded as `interrupted` or `result_lost` can never count as a clean completion, even if a later decision reuses its ID, because `unconfirmed_required_work` excludes every ID in `incomplete_work` (`run_state.py:282-291`). Required work it belonged to is confirmed only through another of that work's allowed intents (AT-10).

**What is said about impact, and where.** `AGENTS.md` requires observed and possible impact to be kept apart. The `run_recovered` event carries: `checkpoint_round`, `resume_round`, the tail's event range, `interrupted_intents` and `result_lost_intents` (the IDs in the form the tail already published, never from the private record), `tail_traffic` (the sequence range of traffic rows after the watermark: observed), `impact: "possible"` whenever an intent was dispatched or a planner tool was called (requests may have reached the target without leaving a row), `abandoned_before_checkpoint` (a worker abandoned before the commit can still act afterwards; `runtime.py:29-34` says its raw side effects are not guarded), and `secret_coverage: "incomplete"`. Nothing in the tail is deleted or rewritten. Traffic rows after the watermark stay citable as archive evidence. No finding, snapshot or receipt is rebuilt from them.

`interrupted` and `result_lost` are new values of the free-text `IncompleteWork.reason`. They are additive and must be listed in the docstring and in the README contract notes.

**What the tail rules cost.** A round takes minutes. The recoverable part of it runs from its start to the first recorded vulnerability or sweep transition. A crash after that is refused. Committing after each recorded worker result would close most of that window; it needs round-end logic to run on a partial round and is left as a later proposal (section 8, item 3).

### 4.4 Stores reopened for append

All of this happens after the admission (5.3, step 7). Before it, the same files are only read, through snapshots.

| Store | Recovery rule |
|---|---|
| `RunDB` (`run.sqlite3`) | `recover_run` does not call `initialize` and does not touch the ledger creation path (`manager.py:249-251`). It checks the identity and appends. |
| `TrafficStore` | The sequence continues (`traffic/store.py:855-860`). `traffic_seq` in the head is a lower bound that must hold. |
| `SettlementStore` | Idempotent `start`. A settled run, or one whose `receipts` already has rows, was refused earlier. |
| `ExchangeCapture` | `prepare` handles an existing file (`model/exchanges.py:217-249`). No change. Its path checks are weaker than 3.2 (section 8, item 5). |
| `bola_*.sqlite3` | Opened by the engine factory as today. Old rows are not loaded. `list_claims` has the key `(run_id, intent_id)`, so a planner that reuses an intent ID from before the crash gets a constraint error; AT-15 covers it. |
| `.permission-review.jsonl` | Append-only open (`engine/permissions.py:144-152`). No change. |
| `workers/*/*.events.jsonl` | New workers get new IDs. Old files stay. |

### 4.5 Secret coverage after a recovery

After a restart the host cannot recognise secrets it harvested before. Two rules keep that from failing open.

1. **Coverage is marked incomplete before the first recovered round**: `TransactionStore.mark_run_secret_coverage_incomplete` (`tools/transactions.py:513-525`) with a new `CoverageGap.RESUMED = "resumed"` (`tools/secret_index.py:30-40`; the enum is a log contract and the addition is additive). From then on a probe miss is `None`, not `False`, and consumers that check the probe fail closed, for example the sqlmap value check. Without the mark, an empty new index would report complete coverage and a miss would be trusted. The order relative to the restore is 7.2 (J-5).
2. **A recovered run writes no checkpoint.** With a gap, secret coverage is not verified, so no proof of 3.4 holds and no commit could succeed. The writer is not created, and the read model says `recovery.state = unavailable`, reason `recovered`. This is also why the admission limit is one (5.5).

Cost, stated plainly: for the rest of its life a recovered run is as conservative as any run with a coverage gap. Tools that test values against the index may refuse values they would have accepted. Once Iter43 slice C is merged, the restore withholds every discovery made before the crash, and the gap suspends the release of every later one (7.2, J-5; Iter43 section 3.3). A recovered run therefore routes no discovery text to workers and shows its planner only the count. AT-13 checks that a scripted planner still makes progress; how a real planner copes is not verified.

### 4.6 Auth contexts through Iter42 `ensure`

- The new `AuthContextStore` is empty, so every earlier context is in the state the Iter42 table calls missing, for which `ensure` refuses and sends nothing. No lease is revived from disk because none is on disk.
- The first worker that needs an account logs in; later workers call `ensure`. The engine adds no special case.
- The login budget must span the recovery. `max_account_logins` is enforced from counts in memory (`app.py:3113-3120`, `tools/auth.py:304`). The `auth_budget` participant stores one integer, the highest count any account had, and `AuthContextStore.restore_login_floor(n)` applies it to every account. That is stricter than the truth for accounts that logged in less, and it stores no account name.
- Restored summaries may name context IDs that no longer exist. The planner learns this from the `interrupted` entries, whose fixed detail text says that auth contexts were reset.

### 4.7 Planner conversation and pending operator requests

**Planner.** Nothing is stored. A new planner has no base, so the first recovered round is sent as a snapshot built from the restored state.

**Cancellation.** A `cancel_requested` event anywhere in an unsettled archive refuses the recovery with `cancel_pending`. The operator asked for the run to stop; `manager.py:838-839` states that a stop request must not turn into more scanning. A cancellation that was requested in memory and never reached the archive (`manager.py:352-366` sets the token before any event) is lost with the process. The run then reads `interrupted` and stays so unless the operator chooses to recover it.

**Pause.** If the last pause event in the archive is `run_paused`, the plan has `start_paused = true`. `recover_run` requests a pause on the new `PauseControl` before it submits the engine, so the run parks before its first planner call and reads `paused`. The operator continues it with the existing `/resume`. A pause that was requested and not yet reached is lost in the same way as a cancellation. The cumulative pause time is restored (2.2).

**Permissions.** Grants are not revived: a new `PermissionWindow` and grant index start empty, so every interactive approval is asked again. A denial recorded before the head is already part of the stored state (skipped intents, incomplete work, `permission_round_handled`), and its line stays in `.permission-review.jsonl`. A decision or an unanswered request in the tail belongs to the burned round and is not asked again for that round. Work that did not depend on the denied request continues from round N+2, which is what `AGENTS.md` asks of a denial.

## 5. `RunManager` and `ui_jobs.py`

### 5.1 Writer ownership: one lock, one owner, no override

Today only `run-plan` holds `<run_dir>/.run.lock` (`run_plan.py:2343-2371`, taken at `2724`, released at `2759`), and the function returns `None` where no lock can be had, so a run may exist without one. UI runs rely on a lock on the service's state directory (`ui_jobs.py:2567-2578`), which says nothing about one run. Revision 1 let a recovery proceed on that service lock or on a flag, `--assume-not-running`. Both are removed.

- **One module.** `run_lock.py` offers `acquire_new` (today's link-once behaviour), `acquire_existing` (open the existing file with `O_NOFOLLOW` relative to the run directory's descriptor, check it as in 3.2, compare `fstat` with the name as `ui_jobs.py:4172` does, then `flock(LOCK_EX | LOCK_NB)`) and `probe` (the shared, non-blocking probe of `ui_jobs.py:4166-4180`). The file is never unlinked or replaced.
- **One owner.** `RunManager.start_run` takes the lock before it creates `run.sqlite3`, which keeps the ordering promise of `run_plan.py:2722-2723`, and `recover_run` takes it as its first step after the path check. The manager releases it after the run's last archive write, and at `shutdown`. `run_plan.py` stops taking the lock itself. The review's point is why: an `flock` belongs to an open file description, so a second acquisition in the same process through a new descriptor would be refused by the first.
- **Every recovery needs it.** No lock file, a lock file that fails the checks, or a platform without `flock`: `run_ownership_unverifiable`. That covers every run written before this change. There is no flag to override it.
- **A fresh run without a lock still runs.** As today, a lock that cannot be taken never fails a run. Such a run gets no store (`recovery.reason = no_writer_lock`).
- **Fence, as a second line.** The kernel lock is the proof. The fence of 3.5 is for the case where the lock did not exclude, which 3.1 puts outside the supported environment. A recovery deletes the store at its admission, so a process that still believes it owns the run fails the fence at its next commit or dispatch record: it writes nothing more to the store, does not start the wave it was about to record, and cancels its run through its `CancellationToken` with a fixed reason. Limit of the claim: that process still settles through the normal path and so still writes to an archive it no longer owns. Stopping that needs a writer epoch inside `run.sqlite3`, which is a contract change (section 8, item 6).

### 5.2 Detection at startup (read-only)

The read model gains one field, `liveness`, for a run that this process does not manage and that has no settlement:

| `liveness` | Evidence | Status shown |
|---|---|---|
| `live` | The shared probe on a verified lock file is refused: another process holds it. | `running` |
| `terminated` | The lock file passes the checks of 3.2 and the shared probe succeeds, before and after the archive is read again. | `interrupted` / `process_terminated` (`ui_jobs.py:163-164`; the strings are reused) |
| `unknown` | No lock file, a lock file that fails the checks, or an error while probing. | Whatever the read model shows today, including the freshness rule for old CLI runs (`ui_jobs.py:4160-4161, 4184-4197`). This change does not turn `unknown` into `interrupted`. |

The change in `ui_jobs.py` is to the classification at `4096-4105`, which today applies to CLI runs only: it applies to every run without a manager, for any source. The review's note is kept: `_read_unpublished_run_verdict` (`4203-4217`) cannot classify liveness by itself, so it is not changed, and the probe stays outside the read snapshot followed by a second read (`4125-4131`).

Detection opens nothing under `private/` and issues no SQL against the store. It reports `recovery.state = unknown`. Whether a run can be recovered is answered by the preflight of 5.3, when an operator asks. A UI run from before this change has no lock file and stays `unknown`; section 8, item 1 is the way to close such runs.

This read-model fix does not depend on the rest of ENH-06 and should merge first (slice R0).

### 5.3 `RunManager.recover_run(run_id, spec, *, after_run=None)`

`start_run` refuses any existing run directory (`manager.py:234-240`), and its comment says a restart never schedules another job under an existing identity (`247-248`). `recover_run` is the one explicit exception and the comment is amended to say so.

Revision 1 built the engine at step 3, before the compatibility check and the attempt limit, while claiming that a refusal builds nothing. The review showed the factory is not free of effects: constructing `AccountDiscoverySeedRegistry` creates directories, creates tables and changes the file mode (`app.py:3131-3138`, `tools/builtin/bola/discovery_seed.py:249-260`). The order is now validate, admit, build.

| Step | What happens | Writes |
|---|---|---|
| 0 | **Authorization**, in the entry point, before the manager is called: the UI checks the owner record and refuses CLI-sourced runs with `cli_run_read_only` (`ui_jobs.py:3992-4002`); the route sits under the same cross-site guard as the other lifecycle routes. | None |
| 1 | **Path trust** (3.2) for the run directory, `private/`, the lock and the store. `stat` calls only. | None |
| 2 | **Lock**: `acquire_existing`. It creates nothing. Held: `run_active`. | None |
| 3 | **Snapshots.** The validation reads copies. The store and its `-journal` are always copied into a scratch directory, by plain file reads through the pinned descriptors, and opened only there. Every other database file of the run directory (the archive, the settlement ledger, the traffic store) is read in place through `mode=ro&immutable=1` when it has no sidecar at all, and is otherwise copied with its `-wal` and `-shm` and opened in scratch. For each source file the step records identity (`st_dev`, `st_ino`), size, modification time and the names of its sidecars, and for the store and its journal the SHA-256 of their bytes. A hot journal of the store and a pending WAL of the archive are recovered by SQLite inside the copy, never in place. A rollback journal beside the archive, the ledger or the traffic store refuses the recovery (row 3a). No SQLite connection is opened on a file that has a sidecar in the run directory. The scratch directory is `0700`, lies under the service's state directory (UI) or under the run root beside the run directory (CLI), never inside the run directory, and is removed in `finally`; leftovers are swept at the next start. | Scratch only |
| 4 | **Validate** on the snapshots, in the order of 5.4: archive state, store integrity and chain, archive against store, tail classification. The result is a `ResumePlan` in memory. | None |
| 5 | **Bind**: the entry point's rebuilt spec against the shape and criteria digests (3.6). | None |
| 6 | **Compatibility without the engine.** A new pure function, `Harness.describe_engine(spec)`, returns the compatibility document and the capability digest from configuration alone. It also checks what can be checked without the network: providers are configured and every named secret resolves. If it cannot be made pure for some input, that input makes the run unrecoverable; the engine is not built to find out. | None |
| 7 | **Admission**, in three parts. (a) *Change check, without SQLite.* Every file recorded in step 3 is examined again by plain file calls through the pinned descriptors. Identity, size, modification time and the set of sidecars must be equal, and so must the SHA-256 of the store and of its journal. A difference is `checkpoint_changed`, and nothing has been written. (b) *Witness.* One transaction on `run.sqlite3` appends `run_recovered`. Inside it, before the insert, `max(seq)` and the digest of the `(seq, event name)` pairs are compared with the validated values; a difference rolls the transaction back and is `checkpoint_changed`. This is the **first SQLite connection** a recovery opens on a file of the run directory that has a sidecar, and the insert is the recovery's **first write**. (c) *Store.* The database and then its journal are unlinked by name relative to the pinned directory, and the directory is synced. The store is never opened by SQLite in place during a recovery, so a hot journal beside it is never rolled back in place; it is deleted with the database. | Archive, then unlink |
| 8 | **Build the engine** through the same factory as a fresh run (`manager.py:954`). Credentials come from the operator's configuration at this moment. | Stores opened for append |
| 9 | Create the `_ManagedRun` (`last_seq` from the archive), request a pause if `start_paused`, and call `engine.run(..., resume=plan)` on the pool with the same `on_event`, `on_state`, completion and `after_run` hooks as `_execute_run`. | — |

A failure in step 8 or 9 leaves the attempt spent. The run reads `interrupted` and is not recoverable. The preflight exists so that an operator finds configuration problems before step 7.

Why the admission changed. Revision 2 began it with `BEGIN IMMEDIATE` on the store in place and compared the head inside that transaction. A store whose writer was killed inside a commit has a hot journal, and the first statement of any connection that can write makes SQLite roll that journal back in place. The run directory would have changed before the admission was written, and a `checkpoint_changed` refusal after it would have broken G6. The host already has a rule for this situation: `tests/test_reporter_workflow.py:1257-1272` pins that a read path answers `rollback_journal_present` and leaves the files alone, and shows in the same test that a plain SQLite client removes the journal with its first `SELECT`. A recovery now follows the same rule. For the store it uses bytes: the hash of step 3 against the hash at the admission. For the archive the admission's own transaction is the first connection, after every refusal has been decided; a pending WAL that it reads is committed content of the archive, not a rollback. Under the lock of step 2 the comparison inside the transaction cannot fail; it is made because it costs one query.

If an unlink in part (c) fails, the witness is already in the archive and row 6 refuses every later attempt. The manager retries the unlink when the recovered run ends and at shutdown, and reports `scrub_pending` as in 3.5.

Entry points:

| Entry | Behaviour |
|---|---|
| `GET /runs/{run_id}/recovery` | Preflight: steps 0 to 6, then release the lock. Returns `{state: "available"}` or `{state: "unavailable", code}`. It admits nothing and writes nothing in the run directory. While it holds the lock, a concurrent liveness probe may read `live` for a moment. |
| `POST /runs/{run_id}/recover` | New route beside `server/api.py:954-955`. `202` with the snapshot; `404` unknown run; `409` with a `code` from 5.4. The UI rebuilds the objective from the bound effective record (3.6). |
| `POST /runs/{run_id}/resume` | Unchanged: pause to running, for a live run only. |
| `run-plan --resume-run <run_dir>` | Loads the effective record, rebuilds the spec, calls `recover_run`, and exits with `objective_exit_code`. `--check` runs the preflight only. A refusal prints the code and exits with a distinct non-zero status. It cannot be combined with a plan file. |

### 5.4 Refusal matrix

Every row refuses. A refusal builds no engine and no planner, sends no request, and leaves every file in the run directory byte-identical: nothing is created, and no SQLite connection is opened on a file of the run directory that has a sidecar (5.3, step 3). The refusal is recorded with time, run ID and code in the caller's own sink: the UI service's state directory, or standard error for the CLI. Revision 1 wrote an audit file under `private/`; the review's point stands that an audit inside a path that was just found unsafe proves nothing, and a refusal should not write there in any case. There is no fallback to an older generation.

Checks run in this order and the first failure decides the code.

| # | Condition | Code |
|---|---|---|
| 1 | Caller is not allowed; run is CLI-sourced and the caller is the UI | HTTP 403 or 404; `cli_run_read_only` |
| 2 | A path rule of 3.2 fails | `path_untrusted` |
| 3 | No lock file, or it fails its checks; lock held | `run_ownership_unverifiable`; `run_active` |
| 3a | A rollback journal (`-journal`) lies beside the archive, the settlement ledger or the traffic store | `archive_journal_present` |
| 4 | Archive has a settlement or `engine_run_finished` | `run_settled` |
| 5 | `receipts` has rows for the run, or the archive holds `final_synthesis` | `finalization_started` |
| 5a | The archive holds `checkpoint_closed` | `checkpoint_closed`, with the event's `reason` in the refusal record |
| 6 | The archive holds `run_recovered` | `recovery_limit_reached` |
| 7 | The archive holds `cancel_requested` | `cancel_pending` |
| 8 | `context_mode` in `engine_run_started` is `intent_lineage` | `resume_unsupported_context_mode` |
| 9 | No store | `checkpoint_missing` |
| 10 | `user_version` or `format_version` unknown | `checkpoint_format_unsupported` |
| 10a | The store is empty: `head_generation` in `checkpoint_meta` is 0 | `checkpoint_empty` |
| 11 | `PRAGMA integrity_check` fails; a generation is missing or its digest or link differs; the head named in `checkpoint_meta` is not the last generation; `items_sha256` differs; a body does not decode; an unknown participant, collection or field; restored state fails a class K pattern | `checkpoint_corrupt` |
| 12 | `run_id` differs from the archive identity or the directory | `checkpoint_run_mismatch` |
| 13 | `max(seq)` in the archive is below the head's `event_seq`; `events_sha256` differs; traffic is behind `traffic_seq` | `archive_behind_checkpoint` |
| 14 | A tail rule of 4.3 | `tail_spans_rounds`, `tail_unaccounted`, `tail_unbound`, `tail_state_published`, `tail_unclassified` |
| 15 | Effective record missing, unreadable, or its digest differs; shape digest differs; criteria differ | `checkpoint_spec_mismatch`, `checkpoint_criteria_mismatch` |
| 16 | Capability digest or compatibility document differs | `checkpoint_compat_mismatch` |
| 17 | A provider is not configured or a named secret does not resolve | `recovery_config_unavailable` |
| 18 | A file recorded in step 3 changed before the admission, or the archive moved before the append (5.3, step 7) | `checkpoint_changed` |

Rows 4 to 8 come before the store is looked at, so the operator gets the reason that matters, and the archive explains every closed store: row 5a for a failed proof, a late secret, a write failure and loop exit, the other rows for finalization, an earlier recovery and lineage. `checkpoint_missing` remains for a run that never had a store, and for a store that a close unlinked when the archive could not take the witness (3.5). Row 10a is the store's own record of a close: a head of 0 means the store holds nothing to recover, because a close emptied it or because its run ended before generation 1. It is read from the scratch copy, like every other row about the store, and it stands before row 11 so that an emptied store is not reported as corrupt. Row 3a exists because the archive is opened for the admission only: a rollback journal beside it means a writer died inside a transaction, and opening the file would roll it back in place. The read path already refuses that state (`rollback_journal_present`, `tests/test_reporter_workflow.py:1257-1272`). Rows 5a and 6 make the same point from two sides: a store is used at most once, and never after the archive said it was closed.

### 5.5 Admission limit and idempotency (D6)

**One admission per run.** The witness of an admission is the `run_recovered` event in the archive. The event is written first. The store is unlinked after it and is never opened in place (5.3, step 7), so:

| Crash or mistake | What the next attempt sees | Result |
|---|---|---|
| Crash after the event, before the unlink | The event; the store still present | Row 6 |
| Crash after the unlink, before the engine starts | The event; no store | Row 6 |
| The store is put back from an older copy | The event | Row 6 |
| The recovered run crashes later | The event | Row 6 |
| Two requests at once | The lock admits one | `run_active` for the other; row 6 once the first has run |
| The request repeated while the recovered run lives; after it settles | — | `run_active`; `run_settled` |

So an attempt that was lost still counts, and no later state restores the allowance. Putting back older copies of both the archive and the store is the out-of-scope case of 3.1.

What the limit is, and is not. It bounds admissions: at most one process after the first ever continues a run. It does not bound effects on the target. The requests of the interrupted round and of the recovered run's own rounds are recorded in the archive and governed by the run's budgets, as for any run. The stored budgets plus the full reservation of the interrupted wave are charged, so a recovery can never spend more than the original run was allowed.

## 6. Acceptance tests

All use real SQLite files and scripted models. A pass does not validate any provider or a live target (section 9). Expected values are fixed when the scenario is written or taken from an uninterrupted reference run, never read back from the database under test. "Kill" means `SIGKILL` of a child Python process at a named fault point, then recovery in a new process. "Tree digest" means the sorted list of every path under the run directory with its type, size, mode, modification time and content hash. None of these tests has been written or run.

IDs AT-01 to AT-19 keep their meaning from revision 1 so that the review's references still resolve; their content is revised. AT-20 onward are new.

| ID | Protects | Scenario and assertions | Twin that rules out "always refuse" or "always pass" |
|---|---|---|---|
| AT-01 | Recovery reaches the same verdict | Kill between rounds N and N+1; recover. Finding, snapshot and vulnerability IDs, settlement verdict and unfinished list equal the reference. The closed archive is moved away from its directory and read by a separate process. | Reference run without a kill. |
| AT-02 | No replay of uncertain work (D4) | Kill while workers of round N+1 run and none has completed. The target mock sees each state-changing request once; the intents are `interrupted`; budgets equal the stored value plus the full reservation; the loop continues at N+2; tail events and traffic rows are byte-identical to before; `run_recovered` carries `impact: "possible"` and the traffic range. | (a) Empty tail: continues at N+1, no incomplete work. (b) One worker completed without a finding: that intent is `result_lost`, the others `interrupted`. (c) One worker recorded a vulnerability: refused, `tail_state_published`. |
| AT-03 | Loop counters | Kill after each `continue` path (BOLA replan, refused retry, rejected-only decision). The replan limit trips after the same total as in the reference. | — |
| AT-04 | Final REVIEW sweep | Kill inside the sweep, after the round that latched it was committed. The whole log has one `final_review_sweep_started` and one `final_review_sweep_finished`; rounds left and the held outcome are honoured. | Kill in the round that latched the sweep, before its commit: refused, `tail_state_published`. |
| AT-05 | G1, G2: the store holds no secret | By construction first: AT-17 shows no field reaches the file outside the table. Then one scenario per way a secret could arrive, each asserting that the round's commit did not happen, the archive holds `checkpoint_closed` with the expected reason, the store and its journal are gone, the run finished with the reference verdict, and a scan of every file under `private/` and the scratch directory finds the value in none of plain, base64, hex, percent-encoded and case-folded form: (a) a known secret inside a summary; (b) clean text under a coverage gap; (c) a run with no index at all; (d) a secret straddling a window edge of a 20,000-character text; (e) a secret as a mapping key (`usage`); (f) a three-character operator password; (g) a value committed in round 3 and registered as a secret in round 5; (h) an objective with a substituted secret and a `metadata` value: neither they nor their SHA-256 in hex or raw bytes appear, in a run whose commits all succeed. The scan is a regression net, not the proof. | A clean 20,000-character text is committed and restored equal. The same scanner finds the values in a deliberately ungated fixture. |
| AT-06 | G6: refusal has no side effect | One case per row of 5.4. Each: the exact code; one line in the caller's sink; zero requests; zero planner calls; a spy on the engine factory records zero calls; the tree digest of the run directory is equal before and after. | The untouched copy recovers. |
| AT-07 | G4, G5: admission | Two concurrent `recover_run` calls start one engine. `/recover` on a live run and on a settled run give their codes. A second attempt after the recovered run was killed gives `recovery_limit_reached`. Counter loss: the store is put back from a copy taken before the admission while the archive holds `run_recovered`: refused. A kill between the archive append and the store commit: refused. `/resume` still un-pauses a paused live run and still refuses an interrupted one. | The first attempt is accepted. |
| AT-08 | Startup detection (D5) | Restart the service over an unsettled UI run that has a lock: `interrupted` / `process_terminated`, `liveness: terminated`, tree digest unchanged. At `73027f7` the same case reads `running`. | (a) The lock is held by another process: `running`, `live`. (b) No lock file: `liveness: unknown` and the status is what it was before the change. |
| AT-09 | Public archive stays public | After a recovered run settles: `backup()` to another directory without `private/`, read in a separate process, report bytes equal the expectation, `_check_tables` passes, the backup contains no marker seeded into private state. | — |
| AT-10 | Settlement is the verdict | Required work W may be completed by intent a or intent b. Intent a is `interrupted`. (1) The planner answers `COMPLETE` after recovery: the run settles `incomplete` and the unfinished list names W, the obligation, through `required_work_unfinished` (`run_state.py:470-480`, `runtime.py:2635-2639`). (3) Intent a is issued again under the same ID and completes cleanly: W is still unconfirmed. | (2) Intent b completes cleanly after recovery: W is confirmed and the run settles `achieved`, with a still listed as `interrupted`. |
| AT-11 | Auth | After recovery, `ensure` for an account published before the crash refuses and sends nothing; after a new login it succeeds. Every account starts at the highest login count stored. The store holds no account ID. | Cap one higher: one more login is allowed. |
| AT-12 | D3: lineage is refused | A lineage run creates no store file. Its recovery is refused with `resume_unsupported_context_mode` and the tree digest is unchanged. `enable_lineage` on a non-empty accumulator still raises. | The same scenario in `legacy` mode recovers. |
| AT-13 | A recovered run is fail-closed and still works | After recovery the index reports the `resumed` gap; a probe miss is `None`; the sqlmap value check refuses; no store file is created; the read model says `recovery.state = unavailable`, reason `recovered`. A scripted planner completes a further round. | The same checks on a fresh run report complete coverage. |
| AT-14 | Planner session | The first recovered planner request is a snapshot. | The second is a delta. |
| AT-15 | BOLA stores | A verification that needs a list receipt from before the crash is refused; list then verify passes; a reused intent ID does not crash the run. | — |
| AT-16 | Checkpoint failure is not run failure | Inject an `OSError` at a commit: the run ends with the reference verdict, the archive holds `checkpoint_closed` with reason `write_failed` and the store is gone. Then the same with the unlink failing as well: the read model reports `scrub_pending`, the file that remains is an empty store, a kill at any later point is refused with `checkpoint_closed`, and without a kill a later commit site removes the file. | The same run without the injected error keeps its store, and a kill in the next round is recovered. |
| AT-17 | Nothing is forgotten later | Census, by reading the source tree: every attribute assigned in `_RunAccumulator.__init__` and every loop-state name has a state class; every dataclass field reachable from a participant has a data class; every member of `EngineEventType` has a row in the tail table. An unclassified name fails. Codec round trip for every stored type, including `serialize: False` fields. | — |
| AT-18 | Store crash consistency | Kill inside a commit transaction: validation works on a scratch copy, rolls the journal back there, and recovers from the previous generation; the files in the run directory, the hot journal included, are byte-identical until the admission, which unlinks the store and its journal without opening them (AT-29). | — |
| AT-19 | CLI | `--resume-run` on an interrupted CLI run completes with the mapped exit code; `--check` prints the preflight result and changes nothing; on a settled run it prints `run_settled` and exits non-zero. The rebuilt spec has the stored shape digest. | A record edited to widen the scope is refused with `checkpoint_spec_mismatch`. |
| AT-20 | G3: path and file ownership | One case each: `private/` is a symlink; the store is a symlink; the store has a second hard link; mode `0644`; another owner (injected `stat` result); an ancestor writable by group without the sticky bit; the name is swapped between the two identity checks (fault hook); the lock file is a symlink. At start: the run proceeds without a store. At recovery: `path_untrusted` or `run_ownership_unverifiable`, tree digest unchanged. | A clean directory works. |
| AT-21 | G4: one lock, one owner | A CLI run takes the lock exactly once (a spy counts acquisitions) and it is released after the archive closes. A run directory without a lock file is refused with `run_ownership_unverifiable`; no command-line flag changes that. Fence: delete the store under a running writer; its next dispatch record fails, no worker of that wave starts, and the run is cancelled with the fixed reason. | A second process cannot take the lock while the first holds it. |
| AT-22 | G5: generation chain | Remove the last generation and repoint the head (a clean suffix rollback) with later events in the archive: refused by a tail rule. Remove a dispatch generation: `tail_unaccounted`. A dispatch generation with no event after it: `tail_unbound`. A gap in the numbering: `checkpoint_corrupt`. | The untouched store recovers. |
| AT-23 | Pending operator requests | A cancellation in the archive before the kill: `cancel_pending`. A run paused at the kill: the recovered run parks before its first planner call and reads `paused`; `/resume` continues it; the pause budget counts time from before the crash. | A run that was not paused starts running. |
| AT-24 | Preflight | `GET …/recovery` returns the code `/recover` would return for each row of 5.4, the tree digest is unchanged, and a recovery afterwards is still admitted. | — |
| AT-25 | Iter43 hand-off (after slice C) | The shared test of 7.2 (J-7), `tests/test_recovery_discovery_handoff.py`. It is Iter43's C-16. | In J-7. |
| AT-26 | Shadow mode (N1) | With the writer in shadow mode no file is created under `private/`, and the private log holds one line per round with a reason code and a duration, no text and no digest. | — |
| AT-27 | G2: a closed store is never used, whether or not it could be deleted | (a) *Finalizing run.* Kill inside the finalization planner call, after loop exit and before `final_synthesis`, with the unlink of the store forced to fail: the archive holds `checkpoint_closed` with reason `loop_exit`, the store file is still present, and a recovery is refused with `checkpoint_closed`; the tree digest is unchanged. On the revision 2 design the tail is empty and the recovery is admitted (mutation check). (b) *Late secret.* A value committed in round 3 is registered in round 5 with the unlink forced to fail; kill later in round 5: the archive holds `checkpoint_closed` with reason `late_secret` and the recovery is refused. (c) *Scrub retry.* Without a kill, the next commit site removes the file, the read model stops reporting `scrub_pending`, and the run ends with the reference verdict. (d) *Witness cannot be written, on every calling thread.* A fault hook makes the archive refuse the append of `checkpoint_closed`, and the close is caused (d1) on the engine thread by a failed proof, (d2) by a late secret that arrives through the proxy's observer (`traffic/proxy.py:1317-1321`), (d3) by a late secret registered inside a tool handler (`tools/executor.py:262-277`), (d4) by a late secret registered through `AuthContextStore` under its lock (`tools/auth.py:1243-1248`). In each case: the calling code behaves as it does without a writer (the proxy answers its client, the tool result is not an error, the context is registered, the engine continues); the store is empty, with head 0 and no generation or item row; a spy on the writer's transactions shows that no generation is written afterwards; a kill at any later point is refused with `checkpoint_empty`, or with `checkpoint_missing` once the file is unlinked, and the tree digest is unchanged; and when the hook is removed the next commit site emits exactly one `checkpoint_closed`. On the revision 3 design (d2) and (d3) leave a store that a kill in the same round recovers (mutation check). (d5) *Nothing can be recorded.* The emptying transaction, the unlink and the witness all fail. *Inside the loop*, with the close decided at a commit that another round follows: the read model reports `close_unrecorded`, no wave starts after the next dispatch record, and the run is cancelled with the fixed reason `checkpoint_close_unrecorded`. *At loop exit*, with a loop that ends `COMPLETED` on a stop reason that leads to the synthesis and with the three steps failing first at call site 4: a spy records one more `finish_close` immediately before the post-loop cancellation check (`runtime.py:2429-2430`); the run settles `CANCELLED` with the reason `checkpoint_close_unrecorded`; the scripted planner receives no call after the last round and the archive holds no `final_synthesis`; a recovery attempted after the settlement is refused with `run_settled`; and once the hooks are removed the manager's retry after settlement removes the store. The same holds when the close was decided by a late secret in the last round and is still unrecorded when the loop ends. On the revision 4 design the planner is called for the synthesis while `close_unrecorded` is set, and a kill inside that call leaves the store as its last commit left it, with no `checkpoint_closed` in the archive (mutation check). Twins: with the hooks removed between call site 4 and the check, the check's attempt records the close, the run is not cancelled, the synthesis runs and the archive holds exactly one `checkpoint_closed` with reason `loop_exit`; a loop that ended `FAILED` with nothing recordable is not cancelled and settles `FAILED` with its own reason. (d6) The witness is dropped because the run is already settled (`seq == 0`): it is not counted as written, and the recovery reads `run_settled`. (e) A run in shadow mode emits no `checkpoint_closed`. (f) *Lock order.* (f1) A close decided inside a round commit: a spy on `emit` records that `event_lock` is free and the thread is outside the commit when `checkpoint_closed` is emitted; the test runs under a two-second watchdog. With the emit moved into the commit the thread blocks on its own lock and the watchdog fails the test (mutation check). (f2) The engine thread is held at a barrier inside a commit, holding `event_lock`, immediately before it reads the login floor; another thread registers an auth context whose credential occurs in committed text. The registration returns, the commit rolls back when the barrier opens, the store is empty and the archive holds one `checkpoint_closed` with reason `late_secret`. With steps 2 to 4 run on the registering thread the two threads deadlock (mutation check). (f3) Two threads close at the same moment with different reasons: one reason is kept and one witness is emitted. (f4) Structure test: the observer callback and the functions it calls contain no call to `emit` or `sqlite3.connect` and take no lock other than the flag lock; `finish_close` raises inside a commit. | A kill in the last round before loop exit, with no close: recovered. A run that ends normally holds exactly one `checkpoint_closed`. |
| AT-28 | G5: a finalized finding is never lost or numbered twice | A run with an assurance policy. Kill between the finalized `worker_event` of a finding and `vulnerability_recorded` (fault point after `runtime.py:3948`): the recovery is refused with `tail_state_published`, the tree digest is unchanged, and the archive still holds the finalized event. Kill after the first of two finalized events: the same. Then with the first refusing row disabled, to show the second row alone refuses. | The same kill in a run without an assurance policy, where the worker's own `finding` event is a candidate: recovered, the intent is `interrupted`, and the next vulnerability ID is the reference ID. On the revision 2 table the first scenario recovers and issues an ID twice (mutation check). |
| AT-29 | G6: no rollback in place | Kill inside a commit so that the store has a hot journal. For each refusal row that can follow (rows 4 to 17 as applicable) and for the preflight: the bytes, size, modification time and inode of the store and of its journal are the same before and after, and a spy on `sqlite3.connect` shows no connection whose target is a file of the run directory. Then `checkpoint_changed`: the store is replaced between step 3 and step 7 (fault hook): refused, the journal untouched, no `run_recovered` in the archive. A rollback journal beside `run.sqlite3`: `archive_journal_present`, the journal still there. | The untouched copy is admitted: the first connection the spy records is the archive append, and afterwards neither the store nor its journal exists. A fixture that opens the store in place with `BEGIN IMMEDIATE` removes the journal (shows the spy and the byte comparison can fail). |
| AT-30 | G1: the objective node | An objective with a substituted secret and a distinctive sentence: no item of the store contains the sentence, the secret or the label; after a recovery `nodes[0]` is the constructor's objective node with the label of the rebuilt spec, the restored nodes follow it in stored order, and the public graph equals the reference. A commit with a second node of kind `objective` closes the store with `contract_violation`. A recovery with a spec whose targets differ: `checkpoint_spec_mismatch`. | With the codec's skip removed, the scanner finds the sentence in the store (mutation check). |
| AT-31 | G1: proxy coverage | The fixture of `tests/test_run_api_inventory.py:139-170`: a proxy capture is durable and not indexed. A commit of a text that contains the captured value does not happen, and the store is closed with `coverage_unverified`; the scan of AT-05 finds the value nowhere. A capture that is indexed 20 ms after it became durable: the commit succeeds on a later read of the coverage. A coverage that changes between the first and the last window: the proof is void and the commit is retried once. | The same text with every durable capture indexed is committed and restored equal. With the proof asking the index only, the first scenario writes the value (mutation check). |
| AT-32 | The index exists before generation 1, and is created once | (a) A run with no credential and no capture before its first round: after call site 1 `run_secret_coverage` reports `index_present` and `verified`, generation 1 is in the store, and a kill in round 1 is recovered. Without `ensure_run_index` generation 1 is not written and the store closes with `coverage_unverified` before the first round (mutation check). (b) The index is discarded in round 2 (`clear_run_secret_index`, through a fault hook): the next commit closes the store with `coverage_unverified` and the run has no index afterwards. With `ensure_run_index` called at every commit the store stays open over text the new index never saw (mutation check). (c) The durable store already holds a capture under the run ID before call site 1: no generation is written. (d) `run_secret_index_state`, `candidate_contains_run_secret`, `run_text_contains_secret` and `run_secret_epoch` return the same values before and after the initialization, both inventory tools return base bytes, and the observer ignores the empty batch. (e) A recovered engine does not call `ensure_run_index`; its index carries the `resumed` gap. | (a) is the allowed case for (b) and (c). A run whose first act is to register a credential, so that the index already exists, commits generation 1 the same way. |

Mutation checks to record with the implementation. Each must fail at least one test above: treat a missing index as clean; accept `None` as clean; skip the proof for mapping keys; drop the credential-set check; drop the late-secret observer; write the resolved objective's digest; dispatch the interrupted round again; classify an unknown tail event as allowed; skip the lock; admit a second recovery; build the engine before validation; skip the coverage mark; open the store by plain path. Added in revision 3: ask the index only and skip the coverage rule; export the objective node; treat a failed unlink as the end of closing and emit no witness; move the loop-exit close below the finalization call; accept a finalized `finding` event in the tail; open the store in place during validation or admission; restore without withholding the restored discoveries; commit without the release refresh. Added in revision 4: rely on the witness and skip the emptying transaction; count an `emit` that raised or returned `seq == 0` as a written witness; clear the latch after a failed step; emit the witness inside a commit; run steps 2 to 4 inside the observer callback; let an exception of a closing step reach the code that caused the close; skip `ensure_run_index`; call `ensure_run_index` at a later commit. Added in revision 5: leave an unrecorded close at loop exit to a later commit site or dispatch record; place the loop-exit check after the post-loop cancellation check.

## 7. File ownership and parallel work

Revision 2 reconciled this section against Iter43 revision 2. Iter43 changed in its revision 3, and the review of both documents found that the two no longer agreed on the checkpoint order, on what a checkpoint holds of the discovery release, and on four files. The fix is structural: everything the two designs share is stated once, in 7.2, and that text is the same in both documents. 7.1 and 7.3 hold only what belongs to ENH-06 alone.

Iter44 (ENH-07) stays file-disjoint. Its branch `ctype-lab/iter44-enh07-preexit-gate` (head `916f5de` when this was written; revision 2 saw `a14e0a4`) differs from `73027f7` in `loop/agent_loop.py`, `judge_cli.py`, `tests/test_judge_post_run.py` and `tests/test_pre_exit_format_gate.py` only. ENH-06 touches none of them.

### 7.1 What ENH-06 changes

Who may edit a file is J-2 of 7.2. This table says what ENH-06's edits are.

| File | ENH-06 change | Slice |
|---|---|---|
| `run_checkpoint.py` (new) | Store, codec and field table; `run_text_proven_clean`; the writer with its mirror, its latch and its two locks, the closing steps of 3.5 and the closer thread; shadow mode | R1 |
| `private_files.py`, `run_lock.py` (new) | Path rules and snapshot copies by descriptor; the run lock | R0, R1 |
| `engine/checkpoint.py` (new) | Participants, `ResumePlan`, validator, tail table; the calls to `export_release_checkpoint` and `restore_release_checkpoint` | R2, R3 |
| New test files, one per group of section 6, and `tests/test_recovery_discovery_handoff.py` (J-7) | Section 6 | With their slices |
| `engine/runtime.py` | `resume=`; the restore branch in the setup block, in the order of J-5; the commit call as the first statement of the loop body; the close as the first statement after the loop; the loop-exit check before the post-loop cancellation check (3.5); the dispatch record at the top of `_execute_round_intents`; the emit of `checkpoint_closed` | R3 |
| `app.py` | Writer and proof wiring where the engine is constructed, including `ensure_run_index` (3.5); the pure `describe_engine`; the credential-set callable | R3, R4 |
| `types.py` | `EngineEventType.RUN_RECOVERED` and `CHECKPOINT_CLOSED`; the reasons `interrupted` and `result_lost` in the `IncompleteWork` docstring | R3 |
| `tools/transactions.py` | `set_run_secret_observer` and the call that notifies the observer. Nothing existing changes, and nothing Iter43 slice 0 adds changes | R1, after Iter43 slice 0 |
| `tools/secret_index.py`, `tools/auth.py`, `engine/pause.py` | `CoverageGap.RESUMED` and the new-forms return of `add_values`; `restore_login_floor`; pause-total accessors | R1, R2 |
| `engine/manager.py`, `ui_jobs.py`, `server/api.py`, `run_plan.py` | Section 5; the effective-record loader; the scrub retries after settlement and at shutdown (3.5). In `ui_jobs.py` nothing inside `get_node_trace`, which holds Iter43's hunk (J-2) | R0, R4 |
| Existing tests | `tests/test_ui_cli_runs.py` and `tests/test_ui_cli_run_liveness.py` pin the interrupted classification and the lock; `tests/test_run_secret_coverage.py` gets the value `resumed` in its pinned list of gap values (`:66-76`). ENH-06 does not edit `tests/test_contracts.py`: a search at `73027f7` found no reference to `EngineEventType` or `CoverageGap` in it, and no test that pins the exact set of event names | R0, R1 |
| `README.md` contract notes | Two events, the reasons of `checkpoint_closed`, two `IncompleteWork` reasons, the new gap, the `liveness` and `recovery` fields, the refusal codes, among them `checkpoint_empty` (revision 4), the cancel reason `checkpoint_close_unrecorded` and the read-model flag `close_unrecorded`. Its own subsection, following `README.md:640` and `docs/AGENTS.md` | R5 |
| `docs/engineering/known-issues.md`, a new `docs/engineering/enh06-*.md` | Status, commands, observations, unverified scope. The lineage RFC v6 is **not** amended | R5 |
| `run_db.py`, `engine/run_state.py`, `intent_context.py`, `loop/agent_loop.py`, `judge_cli.py`, `tools/executor.py`, `tools/builtin/**`, `planner/*`, `model/exchanges.py`, `engine/permissions.py` | None. `run_db.py` accepts a new event name without an edit, because it checks names against the enum (`run_db.py:734`) | — |

### 7.2 Joint contract with Iter43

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

### 7.3 Slices inside ENH-06

| Slice | Content | Can start |
|---|---|---|
| R0 | Read-model fix of 5.2; `run_lock.py` with the manager as the single owner | Now. Independent and useful alone. |
| R1 | `private_files.py`, store, codec and field table, the proof function, **shadow mode**; AT-05, AT-17, AT-18, AT-20, AT-26, AT-30, AT-31. Its hunk in `tools/transactions.py` (the observer) and the proof's use of `run_secret_coverage` | New files now. The `tools/transactions.py` hunk and the proof after Iter43 slice 0 (J-1). |
| — | **Gate N1**: the coordinator reads the shadow results | After R1 has run on real runs. |
| R2 | Participants, pause accessors, login floor, credential-set check for substituted values | After N1. |
| R3 | Engine hooks, closing protocol, validator, tail table; AT-01 to AT-04, AT-10 to AT-16, AT-22, AT-23, AT-25, AT-27, AT-28, AT-32 | After Iter43 slices 0 and C are merged. |
| R4 | `describe_engine`, effective-record loader, `recover_run`, routes, CLI; AT-06 to AT-09, AT-19, AT-21, AT-24, AT-29 | After R3. |
| R5 | Contract notes, docs, independent implementation review | Last. |

R1 can test its prover against a stand-in for `run_secret_coverage` before Iter43 slice 0 is merged. The N1 measurement on real runs starts after slice 0, because a proof without the coverage rule is the proof the review rejected.

## 8. Proposals beyond the defect

In the order I would do them. None is part of the ENH-06 acceptance.

1. **Close interrupted runs honestly.** Revisions 2 and 3 leave more runs unrecoverable than revision 1 did: lineage runs, runs from before the lock, runs whose store was closed, runs with a published result in the interrupted round, runs already recovered once. Each stays unsettled forever. Add an operator action that settles such a run as failed with a `process_terminated` stop reason and publishes the report from what the archive holds. It needs a new `EngineStopReason` value and so the contract procedure. This now matters more than raising the recovery rate.
2. **A "withhold" class, only if N1 asks for it.** If shadow mode shows that most authenticated runs fail the proof, the next step is to let single items be left out instead of closing the store. The obligations of such a design: an item is left out whole, never masked in part (the index holds anchors of 32 characters, so masking a match would leave the rest of a long token on disk); every reader of a left-out item fails closed, and the list of readers is checked by a structure test as in Iter43 section 4.1; restored state is then no longer equal to exported state, so verdict equivalence has to be argued per reader. That is a separate RFC.
3. **Commit at result boundaries.** The largest avoidable loss in 4.3 is a crash after the first recorded vulnerability of a round. Committing after each recorded worker result would shrink that window to the commit itself. It needs the round-end logic to run on a partly restored round, which is not possible while the loop state is 20 local variables.
4. **Give the loop state a type.** After Iter43 lands, extract a `RoundLoopState` dataclass in a behaviour-neutral change. The `loop` participant then exports that object instead of reading locals by name, AT-17 no longer parses function bodies, and item 3 becomes possible.
5. **One helper for every private file.** `private_files.py` should replace the ad hoc checks elsewhere: `ExchangeCapture` checks no owner and opens by pathname (`model/exchanges.py:71-89`); the permission log sets its mode only on creation (`engine/permissions.py:144-152`); the BOLA registries create their database with the process umask and change the mode afterwards (`tools/builtin/bola/discovery_seed.py:249-260`), so the file is briefly readable more widely than intended. One helper, one test matrix (AT-20) for all of them.
6. **A writer epoch in the public archive.** 5.1 states the limit of the fence: it stops a superseded process from dispatching, not from writing its settlement. An epoch column that `append_events` checks would close that. It changes `run.sqlite3` and needs the contract procedure.
7. **Split the engine factory into "describe" and "open".** ENH-06 adds only the pure half it needs (`describe_engine`). Making the split general gives `run-plan check`, the UI's validation and the tests a way to validate a configuration without creating a single file, and makes "what does building an engine touch?" a question with a typed answer.
8. **One three-state secret probe.** `run_text_contains_secret` answers "no" for a run without an index and "unknown" in two different ways. Iter43 slice 0 adds `run_secret_coverage` and ENH-06 builds its proof from three calls (3.4). They should become one API with the outcomes clean, secret and unknown-with-reason, and every caller should say which outcomes it accepts (Iter43 S-3).
9. **Stop registering identifiers as secrets.** `cookie_login` registers the user ID next to the password. That makes lineage exclude, and the checkpoint proof fail on, every text that names the user. If identifiers had their own class in the index, both features would lose less. It changes exclusion semantics and needs its own review.
10. **A census for every closed set.** AT-17 makes three sets self-checking: accumulator fields, stored dataclass fields, event types. The same pattern fits `CoverageGap` consumers and the readers of `.discoveries` that Iter43 lists. A feature like this one decays with the first new field unless the test says so.
11. **A shared fault-point helper.** One `crash_at(name)` hook, driven by a child process, serves AT-01 to AT-04, AT-16, AT-18 and AT-22 and can replace ad hoc kills in `tests/test_portable_run.py`.
12. **Suspend instead of cancel on graceful shutdown.** `shutdown` cancels paused runs today (`manager.py:834-855`). A planned restart could stop at the next round boundary and leave the run recoverable. With one recovery per run this spends the run's only recovery, so it should stay off by default until item 2 or a better coverage story exists.
13. **One ordered-delivery primitive for events and snapshots.** The engine orders events by calling the observer under `event_lock`, and Iter43 revision 4 adds a second mechanism for snapshots. ENH-06 depends on both orders: the watermark of a commit and the first snapshot of a recovered run. One small channel type used by both, with the sequence number handed to the observer, would give the manager a way to check order itself and would put the lock order in one place.
14. **Keep a marker for finalized events in the archive.** `append_events` reduces a worker event to four fields, so the archive cannot tell a finalized finding from a candidate. Storing one more closed field, for example `origin: worker | host`, would let readers and the tail table tell them apart without the two overlapping rules of 4.3. It is a change of the archive contract and needs the contract procedure.
15. **Publish the verdict before its echo.** If `vulnerability_recorded` were emitted before the finalized worker events of the same result, every interrupted publication would begin with an event that names what was published. The tail rule would be one row, and a later design could replay the echo from the recorded vulnerability. This changes the order of public events and should be measured against report readers first.
16. **Witness first, then delete, as a general pattern.** The closing protocol of 3.5 separates "this may no longer be used" (a record in the append-only archive) from "this is gone" (a deletion that can fail). The same pattern fits other private files that must not outlive a decision: exchange captures after a retention decision, BOLA stores after a run is settled, the lock file of an abandoned run.
17. **Cheaper snapshots.** Step 3 of 5.3 copies the archive when it has a WAL. For large archives a reflink copy (`FICLONE`, with a fall back to a byte copy) keeps the preflight fast. It belongs in `private_files.py` so that every reader of a live database gets it.
18. **A typed handle for "may this run still be recovered".** Four places now answer the question from different inputs: the read model, the preflight, the writer's flag and the tail table. One function over the archive that returns the first refusing row of 5.4, used by all four, keeps them from drifting. The preflight is already close to it.
19. **A run lifecycle in the transaction store.** The index of a run is created lazily at four places (`tools/transactions.py:346, 502-505, 521-524, 607-610`) and removed at two, and revision 4 has to use `register_run_secrets` with no value to make it exist. An explicit `open_run(run_id)` and `close_run(run_id)` would make "this run has an index" a fact of the run's lifetime, would let `index_present` mean "open" instead of "something happened to be captured", and would give Iter43's S-11 probe its third answer. It changes the split of J-2, so it belongs after both designs have landed.
20. **Observers called outside the caller's lock.** `AuthContextStore` calls its secret observer under its own lock at three sites (`tools/auth.py:368-369, 1246-1247, 1579-1580`), and every observer added later inherits that lock without seeing it. The rule of 3.5, latch and hand off, protects the writer only. Collecting the values under the lock and notifying after it is released would protect every observer; it has to keep the property that the index knows a credential before the context can be used.
21. **An `emit` that says what happened.** `emit` returns a record with `seq == 0` when the run is settled and raises when the archive refuses, and it advances the sequence counter before the callback runs (`runtime.py:808-826`), so a refused append leaves a gap. A caller that needs to know whether its event is in the archive, as the witness does, has to know these three conventions. A small result type (appended, dropped after settlement) and a counter that advances only on success would make the next witness-style event safe by default.
22. **A tested lock order.** With this revision the engine has `event_lock`, `state_lock`, Iter43's release lock and observer lock, the writer's two locks, the transaction store's lock, the auth store's lock and the manager's `entry.lock`, and their order is prose in two RFCs. A lock wrapper that records acquisition order in tests and fails on an edge outside one declared order would turn the Locks table of 3.5 and Iter43's S-19 into something a refactoring cannot break silently.
23. **One boundary between the loop and finalization.** After the loop the engine runs `end_sweep`, the sweep fallback, the pause wake and the cancellation check as separate statements (`runtime.py:2403-2430`), and revision 5 adds the loop-exit check among them. The defect it closes came from a rule that was written for places inside the loop, "the next commit site or dispatch record", and had no counterpart after it. The fence has the same shape: 5.1 checks it at a commit or a dispatch record, so a process that was superseded during its last round still finalizes. One named step, `leave_loop()`, at which each participant states what must hold before finalization (the writer: its close is recorded; the fence: the store is still this process's; the pause gate: woken), with one test that no planner call follows a participant that failed, would make the next rule of this kind complete by construction. It reorders nothing and can follow R3.

## 9. Not verified

- No test or command that exercises the code was run. Line numbers of revisions 1 to 3 were read at `73027f7`. The citations revision 4 introduces were read at `8d60948`; under `src/base_harness` the two commits differ only in `judge_cli.py`, `loop/agent_loop.py` and `model/openai_compat.py`.
- **Carried over from revision 1 without a second reading in this revision:** the field lines of 2.1 (`run_state.py:332-424`); the loop-variable lines of 2.2 other than those the review confirmed; `engine/pause.py`; `planner/round_session.py`; the BOLA registries other than `discovery_seed.py:235-278`; that `settlement_store.start` is idempotent and that `criteria_sha256` equals `runs.criteria_hash`; `runtime.py:1105` and `1158-1177`; `manager.py:896-1165`.
- Bodies not read: `_execute_round_intents` outside `3719-3765` and `3841-3961`; `_execute_ordered_round_intents`; the permission-denial handling; `_finalize_synthesis` beyond `3392-3480`; `read_runs.py`.
- **How often the proof fails on real runs**, and what it costs in time. Both are estimates until shadow mode has run (N1). This decides whether version 1 is useful, not whether it is safe.
- Whether the values `_runtime_objective` substitutes are in the credential set of 3.4, step 3.
- Whether `masked_transactions` of a worker artifact has a reader after record time. If it has none, it should not be stored.
- Whether `describe_engine` can be pure. The capability digest is `planner.snapshot.digest` (`app.py:4005`), which today exists after the planner is built. I did not check that the snapshot can be computed without constructing a store.
- Whether the effective record can reproduce the spec of a UI run and of a CLI run. No loader exists, so this is new code with its own test (AT-19).
- That SQLite, through Python's `sqlite3`, opens `/proc/self/fd/<fd>/name` and derives the journal name from it as described, and the remark about POSIX locks and second descriptors. Both come from how SQLite documents its file handling, not from a test here.
- Where the pause gate sits relative to the top of the loop body, and whether a pause requested before the engine is submitted parks it before the first planner call.
- **The tail table.** I classified events by name and by the emit sites I found (`runtime.py:956, 1004, 3472, 3684, 3908, 3951`; `manager.py:378, 717, 727, 1018-1022`). For revision 3 I read what `intent_completed` and the finalized `worker_event` carry (`runtime.py:3907-3948`), which moved the finalized finding to the refusing rows. I did not read what the other allowed events carry. Slice R3 has to read every emit site before the table is frozen.
- Whether a positional identifier other than `vuln-…` is published inside a round. Snapshot IDs include the first eight characters of the worker run ID (`run_state.py:1005`), so a new worker does not repeat one except by a collision of that prefix.
- How degraded a recovered `legacy` run is under the `resumed` gap: I did not list every caller of the probe.
- What an abandoned worker can still do after a commit beyond what `runtime.py:29-34` states.
- Whether planner tools can send requests to the target. 4.3 already reports impact as possible when the tail holds a planner tool call.
- Durability of `run.sqlite3` across an operating-system crash; row 13 of 5.4 refuses that case.
- Whether any retention job removes `<run_dir>/private/`, and whether anything else writes into the run root where the CLI scratch directory would go.
- Which existing tests pin the event enum or the gap enum. I searched file names only.
- **New in revision 3.** I read `runtime.py:3719-3765` and `3888-3961`, `run_db.py:1556-1583`, `run_state.py:410-424`, `tools/transactions.py:282-352`, `run_api_inventory.py:106-137`, `tests/test_run_api_inventory.py:139-172`, `tests/test_reporter_workflow.py:1250-1280` and `tests/test_run_secret_coverage.py:1-80` for this revision. The statements of 0, 2.1, 3.4, 3.5, 4.3 and 5.3 about them rest on that reading.
- **The reviewer's text for revision 2.** The reviewer's record holds the verdict message only. Each finding in Appendix A is my reading of its citations. If the reviewer meant something else by one of them, that finding is not answered.
- **The joint review's text** (`ctx_82c79edeb442`). The reviewer's session record holds a final note and a three-sentence summary. Appendix D is my reading of them and of the lines they cite.
- **Read for revision 4 at `8d60948`:** `emit` and its lock (`engine/runtime.py:771, 791-826`); the manager's `on_event` and `record_events` (`engine/manager.py:912-940`, `engine/managed_run.py:122-127`); the proxy's observer call (`traffic/proxy.py:1303-1321`); the executor's handler thread and `_normalise` (`tools/executor.py:262-277, 339-369`); the three observer sites of the auth store and its lock (`tools/auth.py:293, 368-369, 1243-1248, 1579-1580`); the construction of the stores (`app.py:3111-3120`); the index code (`tools/transactions.py:142-175, 282-338, 497-525, 598-616, 838-852`; `tools/secret_index.py:48-112`). The statements of 3.5 about them rest on that reading.
- `record_events` has no handler around the append, so a failed append raises out of `emit` to its caller. I did not read `RunDB._v2_write` (`run_db.py:1556-1557`) for a path that swallows a failure. The close no longer depends on the answer: the witness counts only when `emit` returned a positive `seq`, and the emptied store refuses without it.
- `emit` advances its sequence counter before the callback runs (`runtime.py:813-825`), so a refused append leaves a gap in `seq`. Whether every reader of the archive tolerates a gap was not checked. `events_sha256` is computed from the archive's own pairs and does.
- Which locks a capture site holds when the observer callback runs. I found one, the auth store's lock, and did not trace the callers of every capture and of the proxy handler. The callback takes the flag lock only, so the close no longer depends on the answer; anyone who adds another observer still does.
- That the login-floor accessor ENH-06 adds to `tools/auth.py` takes the auth store's lock. It is new code. Rule 2 of the lock list gives it as the reason; the rule holds without it.
- The run ID of `ensure_run_index`. It must be the ID under which captures and credentials are indexed. `app.py:3114-3116` registers credentials under `run_dir.name`; I did not trace the engine's effective run ID to that name. AT-32 (a) fails if they differ.
- Whether `RunManager.start_run` writes the `checkpoint_meta` row before generation 1, and with which head. Row 10a reads a head of 0 as empty in either case.
- The closer is one more thread for each run that has a store. Its start and its join are described in one sentence each and are not designed further.
- Whether an emptying transaction can wait on SQLite's own file lock, beyond the I/O lock, was not examined. The writer opens one connection at a time, so I expect not.
- Whether worker events of a run without an assurance policy can be emitted after `intent_completed` for the same intent by any path other than the finalized loop. The second refusing row of 4.3 assumes not, apart from abandoned workers, whose late events are dropped (`runtime.py:3720-3722`). If such a path exists the row refuses too much, never too little.
- Whether the compatibility document of 3.6 names the assurance policy in a form the validator can read without the engine. The first refusing row of 4.3 uses it; the second does not.
- The journal mode and the path of the settlement ledger. Row 3a treats it like the archive; I confirmed WAL for `run.sqlite3` (`run_db.py:1460-1490`) and the traffic store (`traffic/store.py:522-534`) only. The joint review reports that for a managed run the settlement ledger and the traffic store share the WAL archive (`engine/managed_run.py:118-123`, `app.py:3695`, `run_db.py:1490`); I did not read those lines again.
- That a SQLite connection opened with `mode=ro&immutable=1` on a file without sidecars takes no lock and creates no file, on the SQLite build the project uses. The design relies on the documented behaviour.
- The cost of hashing the store and its journal twice per recovery and of copying an archive that has a WAL. Both are linear in file size and happen once per attempt.
- How long a count disagreement from the proxy ordering lasts on real runs. The three reads 50 ms apart are a guess; shadow mode (N1) reports `coverage_unverified` per round and will show whether it is enough.
- Iter43 and Iter44 code. Iter43 has no code; its ownership comes from its revision 4, written in the same task, and the joint block of 7.2 was compared byte for byte between the two files after writing. Iter44's comes from its branch diff at `916f5de`. For revision 4 the joint block was compared again after the edit: J-1 to J-8 are byte-identical in the two files and equal to the text the review passed. Iter44 is merged at `8d60948`.
- Real providers, live targets and the proxy path. Scripted-model tests will not show how a real planner behaves on the first snapshot round after a recovery.
- **Read for revision 5 at `3ccaec9`:** the block after the loop (`engine/runtime.py:2399-2430`); `end_sweep`, `capture_failed` and `handle_cancel` (`:913-956`); the entry to the synthesis and the settlement's reading of the token (`:2486-2526`); `CancellationToken` (`engine/permissions.py:51-100`). The statements of 3.5 about the loop-exit check rest on that reading. No test was run and no repository file was changed.
- **The sign-off review's text** (`ctx_d5b608f74a17`). The reviewer's session record holds a note of three sentences. Appendix E is my reading of it and of the lines it cites.
- What a run that is cancelled at the post-loop check does before it is settled. I read that the synthesis is not entered. I did not read the rest of the settlement path for a call that can take long, so the window that remains after the check is not measured.
- Which status each way out of the loop leaves. The check cancels a loop that ended `COMPLETED`, and the synthesis requires that status (`runtime.py:2489-2490`), so a way out with another status cannot reach the planner. I did not list the ways out.
- Whether a report or the UI presents the cancel reason `checkpoint_close_unrecorded` as a cancellation by the user. The reason is a logged string and is in the README row of 7.1.
- Citations of earlier revisions in the files that differ between `8d60948` and `3ccaec9` were not read again for revision 5. The sign-off review confirmed the six edits of revision 4 at `3ccaec9`, including the run ID of `ensure_run_index`, which it found equal to `run_dir.name`.
- For revision 5 the joint block was compared again after the edit: J-1 to J-8 are byte-identical in the two files. J-1 and J-2 differ from the text the review passed by one clause, three rows and one new row; J-3 to J-8 are that text.

## Appendix A. Review of revision 2 (`ctx_14ee3e1a8ab0`) and where each finding is answered

The reviewer's record gives each finding as a title with citations. The middle column is my reading of the finding from those lines.

| Finding as given | What the cited lines show | Answered in |
|---|---|---|
| Proxy coverage and objective-node alias (sections 2.1 and 3.4, lines 80, 91, 245, 254, against `tests/test_run_api_inventory.py:139` and `engine/run_state.py:415`) | The proof asked the index only, while a durable proxy capture that is not indexed leaves the index complete; `nodes` was stored whole although `nodes[0]` carries the resolved objective, which class X forbids, and line 91 called the same node rebuilt | 3.4 (proof step 1, class X), 2.1 (objective node row, scope seeding row), AT-30, AT-31 |
| Failed retirement of late secrets or a finalizing run (section 3.5, lines 273, 284 to 288, against `engine/runtime.py:3431, 3472`) | A deletion that fails leaves a store that no later round makes stale: inside the round of a late secret, and between loop exit and `final_synthesis`, which follows a planner call | 3.5 (closing: flag, witness, scrub), 5.4 row 5a, 3.1 (G2 and the stated limit), AT-27, AT-16 |
| Accepted tier-finalized worker finding events before `vulnerability_recorded` (section 4.3, lines 369 to 373, against `engine/runtime.py:3929, 3942, 3951` and `run_db.py:1569`) | The engine publishes finalized findings with positional IDs as worker events before `vulnerability_recorded`; the tail table accepted them as worker output; the archive does not keep their payload | 4.3 (two refusing rows and their explanation), AT-28, section 8 items 14 and 15 |
| In-place hot-journal rollback before admission or `checkpoint_changed` (sections 5.3 and 5.4, lines 483 to 487 and 527, against `tests/test_reporter_workflow.py:1270-1272`) | `BEGIN IMMEDIATE` on the store in place rolls a hot journal back before the admission is written and before the head comparison can refuse | 5.3 (steps 3 and 7 and the note after the table), 5.4 (rows 3a and 18), 5.5, AT-29, AT-18 |
| Ownership (from the re-review of Iter43 revision 3, point 5): the two documents disagree on the commit order, on class Z for withheld IDs, and on `transactions`, `manager` and `tests/test_run_secret_coverage.py` | Confirmed against both documents | 7.2 (joint contract), 2.1, 3.5, 4.2, 4.5, AT-25 |
| Confirmed by the review and unchanged | Lineage exclusion, the manager-only lock, the single admission | 2.3, 5.1, 5.5 |

## Appendix B. Review of revision 1 and where its findings were answered in revision 2

Section and test numbers are those of revision 2. Where revision 3 changed an answer (retirement became closing, section 7 became the joint contract), Appendix A and section 0 say so.

| Review item | Answered in |
|---|---|
| Citations F1 to F4 confirmed; "keep the re-read after probing; the helper at 4217 alone cannot classify liveness" | 0; 5.2 |
| 1. The gate admits unknown text: `None` for oversized input and gaps, `False` for a missing index; only indexed anchors are checked | 3.4 (proof, steps 1 to 3) |
| 1. Named secrets in the runtime objective, arbitrary `metadata`, a hash of the objective as an oracle; exclude resolved specs, free-form blobs and guessable digests | 2.4, 3.4 (class X), 3.6 |
| 1. Allowlisted data of known provenance; required ambiguous state is unrecoverable | 3.4 (rule, codec), 3.5 (retirement) |
| 1. AT-05: oversized, unknown, key-position and late-recognised values, all sidecars; a marker scan cannot establish zero persistence | AT-05 (d), (b) and (c), (e), (g); 3.2 (no sidecar at rest); 3.1 G1 and AT-17 (construction, not scan) |
| 2. Identifier rule, substring match on context IDs, supplied and fixed IDs, epoch floor; keep R9 | 1 (D3), 2.3, 5.4 row 8, AT-12 |
| 3. Owner not checked, pathname reopen, `0600` only on create; trusted path, safe ancestors, opened-file identity, checks for database, lock, audit and sidecars | 3.2, 5.1, AT-20 |
| 3. Refusal audit outside an unsafe path | 5.4 (caller's sink) |
| 3. WAL read side effects and stale immutable reads against the no-write claim | 3.2 (journal mode), 5.2, 5.3 step 3, AT-06, AT-08 |
| 4. `--assume-not-running` and the service lock; exclusive per-run ownership; unverifiable runs ineligible; CLI and manager must not both take the lock | 5.1, 5.4 row 3, AT-21 |
| 5. Digests cover neither dispatches nor recoveries; a clean suffix rollback | 3.3 (one chain), 4.3, AT-22 |
| 5. The disabled flag dies with the process and an old checkpoint is selected after later activity | 3.5 (retirement does not have to succeed), 4.3 (`tail_spans_rounds`), AT-16 |
| 5. A second crash after `run_recovered`; lost attempts must not restore the allowance | 4.5 rule 2, 5.5, AT-07 |
| 5. Refuse ambiguous, stale, unbound or multi-attempt tails, including a recorded dispatch with no public event | 4.3 (table and binding rules), 5.4 row 14 |
| 5. State the tampering threat model | 3.1 |
| 5. A finalization crash before the first receipt | 2.1 and 2.2 (final state is Z), 3.5 site 4, 5.4 row 5 |
| 5. Preserve pending cancellation and denial as well as published settlement | 4.7, 5.4 rows 4 and 7, AT-23 |
| 6. Engine construction before the compatibility and limit refusals; constructors that create files | 5.3 (order; steps 6 to 8), AT-06 (factory spy) |
| 6. Operator ownership before any writable factory | 5.3 step 0 |
| 6. `_read_effective_objective` does not establish spec reconstruction | 3.6 (loader is new work; safe failure until it exists), AT-19 |
| 6. Missing evidence or unknown schema refuses before side effects | 5.4 rows 9 to 12 |
| D1 approve, subject to the data contract | 1, 3.4 |
| D2 approve; keep ownership checks and the CLI read-only policy | 1, 5.3 step 0 |
| D3 reject | 1, 2.3 |
| D4 modify | 4.3 |
| D5 approve; unknown liveness is not confirmed interruption | 5.2, AT-08 |
| D6 modify: admission limit, not an effect bound; counter loss, concurrent admissions, repeated crashes | 5.5, AT-07 |
| AT-10: name the obligation and exercise its alternative completions | AT-10 |
| Ownership: stale against Iter43 section 8; slice C shares `run_state.py`, `runtime.py`, `app.py`; `withheld_discovery_ids` must stay withheld; no slice W | 7 (table and hand-off), 2.1, AT-25 |
| Iter44 is file-disjoint | 7 (checked at `a14e0a4` for revision 2 and at `916f5de` for revision 3) |
| AT-05 to AT-08 and AT-18 are proposed, not executed | 6 (first paragraph) |

## Appendix C. Removed since revision 1

| Removed | Replaced by |
|---|---|
| `spec_json`, `spec_sha256` | Binding by the effective record and the spec's closed parts (3.6) |
| The gate's "store after sanitizing" branch and the `tainted` mark | Proof or nothing (3.4) |
| Lineage restore: `restore_lineage`, `IntentContextStore.restore`, the `auth_epoch` digests, the R9 amendment, AT-12 and AT-13 as written | Refusal (D3) |
| The `loop_exit` checkpoint and recovery into finalization | The store ends at loop exit (3.5) |
| The `recoveries` table and `max_recoveries` | One admission, witnessed in the archive (5.5) |
| `--assume-not-running` and the service-lock fallback | The run lock, or no recovery (5.1) |
| `private/recovery.audit.jsonl` | The caller's sink (5.4) |
| WAL journal mode; items kept as a history | `DELETE` mode; items hold the current state (3.2, 3.3) |
| Per-account login counts | One floor for all accounts (4.6) |
| Section 3.5 of revision 1 (a public marker table) | Dropped with D1 approved |

## Appendix D. Joint review of revision 3 (`ctx_82c79edeb442`, Astra 6.3) and where each point is answered

The review passed J-1 to J-8 as byte-identical, the ownership table, the restore order and the manager's lock order, and confirmed that a managed run's settlement ledger and traffic store share the WAL archive. It named one blocking point and two contracts for this document. The middle column is my reading of each from the lines it cites.

| Point as given | What the cited lines show | Answered in |
|---|---|---|
| Section 3.5 (lines 313 to 333 of revision 3) and AT-27 (d) assume that a failed append of the close event settles the run (`engine/runtime.py:807-826`, `traffic/proxy.py:1317-1321`, `tools/executor.py:276-277, 343-344`) | `emit` raises to its caller only. The proxy suppresses the observer's exceptions and the executor turns a handler's exception into a tool error, so a late-secret close whose witness failed left the run going with a usable store | 3.5 (closing in four steps: latch, empty the store, witness, unlink; who runs which step; the failure table; a close that can be recorded nowhere), 3.1 (two rows and G2), 5.4 row 10a, AT-27 (d1) to (d6), AT-16 |
| No close may re-enter the plain event lock during J-3 or emit under the outer auth lock (`engine/runtime.py:771`, `tools/auth.py:1243-1248`, `app.py:3114`) | `event_lock` is a plain `Lock` that a commit holds and `emit` takes; the auth store calls its observer, `register_run_secrets`, under its own lock, and the late-secret callback runs inside that call | 3.5 (Locks: the table, rules 1 to 5; the closer thread; the late-secret callback), AT-27 (f1) to (f4) |
| Fresh index initialization before generation 1, because sections 3.4 and 3.5 require `index_present` and the store starts empty (`tools/transactions.py:142, 172-175`) | A new store has no index for the run, and attaching the durable sink creates none | 3.5 (the index before generation 1: created once, checked, never again, no change for other readers), AT-32 |

J-3 and J-4 are not changed by any of this. J-3 fixes what happens under `event_lock`; revision 4 adds that a close decided there is finished after the lock is left. J-4 says the store is closed when the release state is not quiescent; the close is the one of 3.5.

## Appendix E. Joint sign-off review of revision 4 (`ctx_d5b608f74a17`, Astra 6.3) and where its point is answered

The review confirmed the six edits of revision 4 and of Iter43 revision 5 at `3ccaec9`, among them the lock order of a close, the refusal of an emptied store and the run ID of the fresh index. It confirmed J-1 to J-8 as byte-identical with the hash it was given. It blocked this document on one point. The middle column is my reading of the point from the lines it cites.

| Point as given | What the cited lines show | Answered in |
|---|---|---|
| Section 3.5 (line 357 of revision 4) defers the cancellation of an unrecorded close to the next commit or dispatch, which never comes when all three recording steps first fail at loop exit. Require the retry and the cancellation at that boundary, before `engine/runtime.py:2429-2430`, and cover it in AT-27 (d5) | After the loop there is no commit site and no dispatch record. `:2429-2430` is the last reading of the token before the synthesis; the next one, `_close_for_settlement` (`:2525`), comes after it | 3.5 ("A close that can be recorded nowhere": the two boundaries, the loop-exit check and why it stands where it does; one sentence each in "Who runs which step" and in the retry list), AT-27 (d5), the mutation list, 7.1 and J-2 (the hunk in `engine/runtime.py`) |

Two things in revision 5 go beyond the sentence of the review. The check cancels only a loop that ended `COMPLETED`: a failed or cancelled loop does not reach the synthesis, and cancelling it would replace its status. And J-1 and J-2 change, identically in both documents. J-2 names the loop-exit check among ENH-06's hunks in `engine/runtime.py`. It also carries the ownership of the two files of Iter43's trace edit: `ui_node_trace.py`, and the method `get_node_trace` of `ui_jobs.py`, which ENH-06 does not edit. J-3 to J-8 are unchanged.
