# RFC v6: `IntentContextStore` and composable intent-lineage context

작성 일시: 2026-12-09 03:01 KST (UTC+09:00)

> 저장소 사본 안내: Iteration 3 slice S4에서 원본 RFC v6(설계 작업 공간의 `intent_context_rfc_v6.md`)을 옮겨 왔다. 바뀐 것은 이 머리말(작성 일시와 이 안내)과 `Repository` 줄(작업 공간의 절대 경로를 "this repository"로 바꿈)뿐이고 나머지 바이트는 원본 그대로다. 따라서 본문이 인용하는 SHA-256 값과 줄 번호는 원본 RFC 바이트 기준이다. 구현 이후의 변경은 [RFC 수정 기록](intent-context-lineage-amendments.md)에 있다.

- **Status**: Design, fifth revision. **Not approved.** Astra's Round 5 verdict on v5 was REVISE_DESIGN with three open items: the admission identity of the exclusion state (section 1), a rejected ID recorded through `permission_intents` on a decision recorded before G1 (section 3), and the gap between selecting an approval and spending it (section 4). Sections 2, 5 and 6 were verified. v6 closes the three with surgical patches (§0) and changes nothing else. It needs an independent design review, and the implementation needs its own review afterwards (AGENTS.md, "변경과 독립 검토").
- **Date**: 2026-12-08 (KST)
- **Author**: Mythos (dispatched worker, task_3a2f913dedbe)
- **Repository**: this repository, branch `ctype-lab/intent-context-lineage`, baseline commit `298520b`. Python paths are relative to `src/base_harness/`; `profiles/` and `prompts/` are at the repository root.
- **Kind**: design only. No repository file was edited. §13 lists what was read and what was run.
- **Self-contained**: v6 supersedes v5 and revisions 4, 3 and 2 completely. Nothing in an earlier revision applies unless it is restated here; v6 contains no reference that needs an earlier revision to resolve. Outside the passages listed in §0 the text is v5's, byte for byte, and where that carried text says "v5" it means this RFC. Line numbers written as "v5 nnn" in §0 refer to the v5 bytes Astra reviewed (SHA-256 `dc31025f14992cab640ec8f482cc1cdee1297d7eb3d5f2fb2f7ddf4af4851676`); those written as "RFC nnn" in §0.1 refer to the revision 4 bytes (SHA-256 `fcf7d8813131c3e4defc1e386b663e3d30c704592351bab2cbdc464d9e851001`).

## 0. Closure of Astra's Round 5 review

Three patches. They amend P1, P3 and P4 of v5, and one test sentence of P2 is clarified as the review asked. P2, P5 and P6 were verified in Round 5 and are carried byte for byte, as are the ten wire lines W-1 to W-10 and their SHA-256 values (§6.7), the 37-byte heading, the 535-byte minimal view, display-only selectors, the prefix splice, the combined cap of 150 and the Wave 3 parser gate.

| # | Round 5 finding | Decision in v6 | Patch | Where |
|---|---|---|---|---|
| 1a | The input binding covers the exclusion **epoch**, two counts and a Boolean (v5 318–327, 359–370), not the admitted exclusion state or its bound probe. Replacing only the input's exclusion state by another host state of the same run with equal counts changes own-ID and composed-label checks while all seven verifier comparisons pass | `LineageHandoff` retains the **exact `ExclusionState` object** the engine read from the host and gave to `issue_round_input` for the admitted input. Every entry compares it by identity (`is`), as comparison 8 with the existing fault `exclusion`. `rebind_handoff` accepts only the fresh state the engine read at that G2, by identity, and only at a strictly advanced epoch, so an equal-epoch state is refused at entry and at rebind. No digest, wire line or enum string changes. T1-7 gains the equal-epoch substitution control. | P1 | §3, §3.1, §4.1, §5.5, T1-1b, T1-7 |
| 1b | T1-7 (v5 1437) expects `LineageFault` from the direct planner calls, while v5 621 and 1458 specify the public `PlannerError` | T1-7 expects `LineageFault` from `disclose_prior_intent` and `check_prior_intent_refs`, and `PlannerError("intent lineage context unavailable: <fault>")` from `Planner.decide` and `Planner.validate_decision`. | P1 | T1-7 |
| 2 | Verified. Clarify the last negative control of D-5c (v5 1485): P already started in wave one | The assertion reads "zero **additional** starts at wave two; the start list stays `[P]`". Nothing else of P2 is touched. | P2 (wording) | D-5c |
| 3a | G0 leaves the submitted `permission_intents` in the working decision for G1 (v5 889). If a rejected own ID is also a mapped owner, immediate cancellation runs `record_decision(replace(decision, intents=()))` before G1 (`engine/runtime.py:996-1007`), which keeps the owner tuples; the accumulator keeps the decision and publishes it in state (`engine/run_state.py:375-377`, `:825`). The I15 exception for a decision recorded before the exclusion existed cannot cover an ID already rejected at G0 | The submitted mapping lives only in `RoundAdmission.owners`, private to the admission object, and G1 closes over that. The working decision carries a **public mapping** from G0 on: every owner that is not the own ID of a `received` entry is replaced by a placeholder, position by position. Every decision the engine can record before G1 descends from the working decision, so none records a G0-rejected ID as an owner. D-2d makes the rejected IDs permission owners and inspects the recorded decisions and the published state as well as the event stream. | P3 | §2 (I15), §5.4, §5.5, D-2d |
| 3b | D-2e should recognise the pre-registration G0 audit on both paths, next to the already documented pre-registration recovery decision | An ID that was legal at G0 is listed in that round's `PLANNER_DECISION` event, emitted before the registration, on the main path and in recovery. This is stated as a limit next to the recovery decision of `:1827` and asserted in D-2e; the "not the ID" assertions apply to outputs made after the registration. | P3 | §2 (I15), §5.6, D-2e, R19 |
| 4 | The read guard copies its matches under its lock and spends from the copy under a second acquisition (`policy/guard.py:116-139`, `:168-170`, `:222-245`); the ledger collects matches before taking its spending lock (`policy/approvals.py:145-185`). A withdrawal that finishes between selection and spend can be followed by a spend of the withdrawn ref, after its final usage was reported | **Liveness is tested under the lock that increments usage**, in both structures, immediately before the increment; a candidate that is no longer live is skipped. Each withdrawal removes the ref and reads the final usage in one critical section of that same lock. A spend is therefore either complete before the withdrawal and counted in it, or refused. D-5b gains an in-flight read check and an in-flight mutating check parked between selection and spend, with the independent allow control and the real proxy case kept. | P4 | §5.5, §9.1, §9.3, D-5b, R18 |
| 5 | Verified (both numerical repairs) | Carried unchanged. | P5 | — |
| 6 | Verified within review scope (wire and architectural contracts) | Carried unchanged; the ten lines of §6.7 were re-hashed from the v6 bytes (§13). | P6 | — |

Changes of substance against v5: `LineageHandoff.exclusion` and the `exclusion` keyword of `freeze_handoff` and `rebind_handoff`; verifier comparison 8; the public `permission_intents` mapping of G0 step 3 and the owner placeholder `lineage:r<round>:q<request>:o<position>`; a liveness test inside the existing spending sections of `DefaultPolicyGuard._consume_read_permission` and `ApprovalLedger.check`; D-5b (vi) and (vii); I15 reworded; R18 and R19 extended; R20 added. R20 is a gap of the same kind as 3a that was found while applying P3 and is outside the Round 5 finding; it is stated and not closed.

### 0.1 Round 4 closure, carried from v5

This table is the Round 4 closure as v5 stated it, kept for traceability. Where a row is amended above (1a by P1, 3 and 5b by P3, 4b by P4), §0 governs.

Six patches, P1 to P6. Every other contract of revision 4 is carried byte for byte (P6): the eight pinned wire lines and their SHA-256 values, the 37-byte heading, the 535-byte minimal view, display-only selectors, the prefix splice, the combined cap of 150 and the Wave 3 parser gate.

| # | Round 4 finding | Decision in v5 | Patch | Where |
|---|---|---|---|---|
| 1a | `disclose_prior_intent` and direct planner entry receive no independent expectation: two internally valid inputs for the same run, round and producer that differ in their skipped set are indistinguishable there | The engine freezes a `LineageHandoff` at the trusted handoff: run, round, `policy_id`, the assurance bit, the **executed triples and skipped tuples of prior rounds taken from the journal**, and the binding of the one input it admitted. Every boundary, including direct `Planner.decide`, `validate_decision`, `check_prior_intent_refs` and `disclose_prior_intent`, takes the handoff next to the input and compares all of it. T1-7 tests direct-call substitution. | P1 | §3, §4.1, §5.2, §5.3, T1-7 |
| 1b | Recovery checks must use the prior-round membership frozen at handoff, even after the accumulator gains current-round summaries | G1 and G2 verify against the frozen handoff only and never re-read `acc.summaries`. A re-issued input (epoch change) is verified against the same frozen membership and the handoff is rebound to it. | P1 | §4.1, §5.5 |
| 2a | `AuthContextStore.register_xss_cookie_session` (`tools/auth.py:193-235`) inserts a context without passing through `register`; the hook missed it | Every insertion into `_contexts` goes through one private helper that records the ID in the ever-registered set inside the same `with self._lock` block. Both insertion sites of the baseline (`:227`, `:840`) use it; a source check forbids any other. Tested through both APIs with an ID distinct from every cookie value. | P2 | §3.4, T1-6, D-8 |
| 2b | A later recovery wave reuses views rendered at epoch E0 after an earlier wave saw E1 | Each cached own-ID check and view set carries the epoch it was produced under (`RoundAdmission.checked`). An epoch advance revalidates **every outstanding** intent of the decision at once; independently, no batch is dispatched unless each item's cached epoch equals the epoch read by that batch's G2. D-5c is the two-ready-wave test. | P2 | §3.4, §5.5, D-5c |
| 3 | `PLANNER_DECISION.intent_ids` (`engine/runtime.py:978-991`) and the immediate cancellation branch (`:996-1009`) run before the replacement of rejected IDs | New gate **G0 (receipt)** at `engine/runtime.py:981-982`, before the first decision audit event: it freezes the receipt identities of the accepted batch and classifies every own ID. The event, the cancellation branch and every later exit use the sanitized public IDs. D-2d asserts the sentinel absent from the whole host-authored event stream, including immediate cancellation. | P3 | §5.4, §5.5, §5.6, D-2d |
| 4a | Substituting `None` at the handoff (RFC 816) turns a `policy` or `membership` fault into `missing` | The engine never substitutes `None`. A fault found at the handoff ends the run there with the actual fault in `final_error`; the planner is not called. | P4 | §5.5, D-7 |
| 4b | An approved request whose owners all failed G2 is not "unused": a multi-owner grant has the empty binding (`app.py:2882-2893`) and the guard admits any matching worker (`policy/guard.py:109-149`); the claim rested on `_with_approved_http_scope`, which is guidance only | **Grant fence.** When every mapped owner of a granted request is removed, at least one for a lineage code, and none was dispatched, the engine withdraws the grant's remaining allowance from the run guard, the proxy guard and the approval ledger before the next worker of that decision starts. This covers a revised grant committed in recovery. D-5b asserts the guard's refusal, the remaining allowance and an independent allow control. The scope-text argument is deleted. | P4 | §5.5, §9.1, D-5b |
| 5a | Cancellation between decision acceptance (`:968-977`) and G1 leaves the journal empty while the baseline has real skipped work | Receipt identities are frozen at G0 for the whole accepted batch, before any branch. Reconciliation compares the journal with the batch received at G0. D-2b adds the case against an independently fixed expected list. | P3 | §5.5, §5.6, D-2b |
| 5b | An ID legal at G1, with a receipt and an attempt, that becomes excluded before G2: placeholder with attempt zero (RFC 810, 869) or unstarted attempt (RFC 850-854)? | One rule: the entry keeps its journal identity, internal ID and attempt; `rejected_id` is assigned only at G0. Finality follows the state reached (`not_admitted` on the main path, `unstarted` in recovery). Public outputs carry the placeholder; the sealed record is a tombstone. A second seal appends nothing. | P3 | §5.6, D-2e |
| 6 | Neither the legacy payload nor the round input says whether an assurance policy exists; an empty first round cannot be told apart | `LineageRoundInput.assurance_policy_present`, set by the host from `acc.assurance_policy is not None`, inside the binding digest, checked against the handoff, passed to decide and finalize. Slice B reads the availability flags from it and from nothing else. W-9 and W-10 pin the no-policy empty cases next to W-1 and W-2. | P1 | §3, §3.5, §6.4, §6.7, B-5 |
| 7a | B-5 asks for 25 `(verdict, profile)` groups; only 7 × 3 = 21 are reachable | B-5 uses all **21** reachable groups: 20 fold rows and exactly one omitted group. | P5 | §6.4, B-5 |
| 7b | T1-11 and W-7 cannot reach the zero-outcome minimal form under the 2,048-byte renderer | `render_worker_view` takes a tighten-only test budget. T1-11 forces the minimal form with 600 bytes on the maximum-size fixture and reproduces W-7 with its own length (290); separately it asserts the surviving outcome count under the production limit (`>= 1`; 8 on the maximum-size fixture). W-7 is labelled as a forced-reduction fixture; its bytes and hash are unchanged. | P5 | §4.4, §6.7, T1-11 |
| 7c | The W1 gate for recorded baseline payloads and independent repeated-compaction expectations remains necessary | Unchanged and still an exit condition: §9.2 entry gate and the hand-written compaction fixtures. Reproducing the pinned hashes verifies the literals only. | P6 | §9.2 |

Changes of substance against revision 4: `LineageHandoff` and the `handoff` parameter on every verifying function; `LineageRoundInput.assurance_policy_present`; `SnapshotFault` gains `assurance` and `binding`; gate G0 and the journal field `id_suppressed`; per-intent cached epochs in `RoundAdmission`; the grant fence (`DefaultPolicyGuard.revoke_permission`, `ApprovalLedger.revoke`, an `app.py` grant index); one insertion helper in `tools/auth.py`; `render_worker_view(..., max_bytes=)`; fixtures W-9 and W-10; invariants I14 and I15; risks R18 and R19.

### 0.2 Round 3 closure, carried from revision 4

This table is the Round 3 closure as revision 4 stated it. It is kept for traceability. Where a row is amended by a patch above (2b by P2, 4 by P4, 5 by P3, 7f by P5), the Round 4 table governs.

| # | Round 3 finding | Decision in v4 | Where |
|---|---|---|---|
| 1a | Membership checked intent IDs only; accounts and policy were not bound to the snapshot | One host-issued `LineageRoundInput` binds run, round, `policy_id`, exclusion epoch, snapshot, exact execution tuples `(intent_id, worker_run_id, attempt)`, skipped membership and `AccountStates` (which now carries `run_id` and `round_index`) under one digest. `policy_id` and the exclusion epoch are part of `snapshot_id`. Its constructor recomputes every binding, so an inconsistent input cannot exist; every boundary re-verifies it against the caller's own values. | §3.5, §4.1 |
| 1b | Private task with no artifact went through the skip builder; errored public producer unspecified; minimal view form could re-add denied keys | Privacy is a property of the task, decided before the artifact is looked at. A private task, started or not, is built by `build_private_record`, which receives identity scalars only. The planner/worker allowance for a `NOT_CLEAN` producer is one table. Reduction step 3 emits keys of granted classes only. | §3.2, §4.4 |
| 2a | Oracle selection card still asks for an auth context ID | Lineage mode overrides the `pentest_oracle` card's `prerequisites` text inside the decision schema (slice B owns the text, slice A applies it). `profiles/workers/pentest_oracle.json` is not edited, because its text is part of the legacy system prompt (I1). The test reads the composed lineage system prompt. | §6.6 |
| 2b | I3 counterexamples: static-token collisions, direct inputs, late registration, private visibility overwritten | Schema constants are listed and exempt; every data value is checked; a colliding **required** value turns the record into a tombstone; a colliding composed label rejects the ref. Exclusion is an `ExclusionState` with a monotone epoch. Records are sealed under one state and **re-projected at issue time** when the epoch moved; delivery re-checks against a fresh state. Slice B receives the state for its direct inputs. Suppression never changes `visibility`. | §3.4 |
| 3a | `_stored_record` returns the consumer's local record regardless of the selector | All three pointer kinds are **display-only selectors**. v4 guarantees neither existence nor ownership of what a tool returns for them. `tools/builtin/common/http.py` is untouched; the read boundary of `tools/transactions.py:861-900` still applies to remote reads. | §4.3 |
| 3b | Refs-only message costs 37 bytes more than the stated maximum; numeric ranges undefined | Per-view wrap is `130 + len(intent_id)` (194 at 64 bytes); the first prerequisite block of a message adds a 37-byte heading. Bundle bound is 5 × 2,242 + 37 = **11,247**. Every integer is in `[0, 9_999_999]`; the minimal view is at most **535** bytes, computed from those ranges. No surviving-row guarantee is claimed. | §3 constants, §4.4 |
| 3c | `id` and `depends_on` errors, repair labels, salvage reasons and skip events echo values; A-5 scope; "every ref" vs six entries | In lineage mode, schema and host errors on `id`, `depends_on`, `prior_intent_refs` and `permission_intents` owners are index-and-code only, labels are index-only, salvage reasons for those causes are codes, and a rejected ID is replaced by a host placeholder in events and `IncompleteWork`. A-5 covers host-authored text, not the model's own replayed response. Legacy mode returns one `lineage_disabled` entry. | §5.4 |
| 4 | Whole-round fault vs per-ref code inconsistent; closure lost across fit, delivery and recovery | A snapshot or binding fault is always the exception `LineageFault`, never a per-ref code; `unavailable` and `foreign_run` are removed from `RejectionCode`. One `RoundAdmission` object per decision holds the original owner and dependency maps and the removed-ID set; it is seeded by G1, by every fit (`fit.dropped`) and by every delivery re-check, and closes before each reservation. Reindexing, committed approvals, independent work and the recovery all-rejected case are specified. | §5.2, §5.5 |
| 5 | Replay could assign attempt 2; `id_final` could not be recorded; live exclusion changed rebuilt records; exits without a skip | Each journal entry has identity `(round_index, entry_seq)` and its attempt, assigned once at receipt. Sealing appends by identity and never rebuilds. An ID that is final, malformed or excluded gets journal kind `rejected_id`: no record, no attempt. Each seal uses one frozen `ExclusionState`. Entries move `received → recorded → dispatched → terminal`; the skip kind is derived from the state reached, and `settle` reconciles every received entry on every exit, including the recovery cancellation return at `engine/runtime.py:2234-2236`. | §3.3, §5.6 |
| 6 | No-policy rule left blockers | With no assurance policy: no outcome rows and **no blocker rows of any class**, in cards and in the registry, with `*_available: false` and zero totals and omissions. `incomplete_work` and the legacy `findings` key are unchanged. | §3.2, §6.4, §6.5 |
| 7a | Ledger total preceded the ledger; no whole-request prefix | `intent_ledger` is the first round-varying key. Every count follows it. I9 is restated over the whole serialized payload. | §6.1 |
| 7b | 150 plain plus 20 fold rows; ties; re-folding | One cap: plain rows + fold rows ≤ 150. One fold kind, a count-free total order, and a merge rule that counts each source row once under repeated projection. | §6.4 |
| 7c | Blocker semantics sourced from v2; unbounded counts; "every list has a total" | Blocker classes, triggers, codes and retry texts are in §6.4. Integer and ASCII bounds are in §6.2. Every capped list is paired with its count key in one table. | §6.2, §6.4 |
| 7d | `legacy` accepted in W1 | The key `context_mode` is absent from both parsers until the Wave 3 enabling commit; before it, any value is rejected by the baseline unknown-key error. | §8 |
| 7e | No complete, pinned wire examples | §6.7 gives complete lineage segments for decide and finalize, a normal decide segment and three worker views as exact bytes with SHA-256 values; §9.2 makes their reproduction the Wave 1 exit gate. | §6.7, §9.2 |
| 7f | Acceptance oracles (AE1-1/1c, CH2, C-5, A-5, T1-7, D-3b, B-5) | Each is rewritten in §10. | §10 |

Changes of substance against v3: `LineageRoundInput` carries membership, policy and exclusion; `RejectionCode.UNAVAILABLE` and `FOREIGN_RUN` removed, `PRODUCER_REDACTED` and `ID_MALFORMED` added; `SnapshotFault` gains `policy` and `exclusion`; pointers are display-only; gates G2 and G3 merge into one post-fit gate; the journal is created at receipt and ledger order is decision order; sealing no longer rebuilds; `tools/auth.py` gains an append-only set of every ID ever registered; `LINEAGE_INPUT_ENABLED` is removed; the placeholder ID is `lineage:r<round>:i<index>`; the PASS-by-subject fold is removed.

## 1. Scope

In scope:

1. Opt-in mode `context_mode = "intent_lineage"` (default `"legacy"`), not selectable from any input parser until the Wave 3 enabling commit (§8).
2. A transient, per-run, in-memory `IntentContextStore` with one immutable record per intent attempt.
3. `IntentTask.prior_intent_refs`: planner-declared, host-validated references to intents of earlier rounds.
4. Worker prerequisite views built by one record-bound disclosure operation.
5. A planner payload that replaces `prior_summaries` and `executed_intent_ids` with `intent_ledger`, `lineage_unresolved`, `pinned_facts` and `active_intent_contexts`.
6. Compaction of those keys on the proactive, reactive and finalize surfaces.

Out of scope:

| Item | Status |
|---|---|
| Any change to `run.sqlite3`, `run_db.py`, `run_db_cli.py`, `judge.py`, `settlement.py`, `verdict_tiers.py`, the traffic schema, `tools/builtin/common/http.py` | Never in this RFC |
| Durable lineage artifact; rebuilding a store from an archive; a planner read-back tool; same-round refs; prose in worker views | Later RFC |
| Owner-verified transaction selection (making the transaction tools honour `source_worker_run_id` over a local hit) | Later change with its own review (§4.3) |
| A bound on the whole worker user message (`depends_on` blocks have no count limit, `planner/iterative.py:525-529`) | Not changed; v5 bounds its own contribution (§4.4) |
| Replacing or filtering the legacy `findings` or `incomplete_work` keys | Not changed (§6.5) |
| The planner restating what it was shown in task text (§4.5) | Stated boundary |

## 2. Invariants

Each has at least one test in §10.

| ID | Invariant |
|---|---|
| I1 | Legacy mode is byte-identical to `298520b`: planner system prompt (including profile cards), decision schema, user payload, retry message, worker prompts, events, published state and report bytes. |
| I2 | No table, column, index or file is added to any SQLite database. The store has no persistence code and is never rebuilt from an archive. |
| I3 | No lineage-owned emitted **data value** (§3.4) contains a context ID that was ever registered in the process's auth store, a `ctx-N` handle, or a value the run-secret index reports, as of the exclusion epoch of the emitting `LineageRoundInput`. A match suppresses the value; a colliding required value removes the record's content (tombstone); schema constants are exempt because they do not depend on run data. |
| I4 | A worker receives a host-built view of a prior intent only through `disclose_prior_intent`, run at planner validation, at gate G1 and again at gate G2 for every outstanding intent whose cached epoch is not the current one, each time against a `LineageRoundInput` verified against the engine's `LineageHandoff` and the caller's own run and round (§4.1). A view is delivered only under the epoch it was rendered at. Default deny. |
| I5 | A private task (pinned inputs, or a profile outside the sharing set) is never a producer or a consumer of a view. Its record holds identity scalars and fixed markers only, whether or not it started. A producer that did not end clean is never disclosed to a worker. |
| I6 | Outcome rows and blocker rows in any lineage key exist only when the run has an assurance policy. An outcome row comes only from a finalized public finding occurrence with a non-null assessment bound to that worker and ordinal. |
| I7 | A pointer is a display-only selector, not evidence and not an ownership claim. Delivery adds no consumer-owned entry to `accepted_evidence_ids` and upgrades no tier. |
| I8 | An intent with an invalid `prior_intent_refs` value, or an invalid, excluded or final ID, is never dispatched. Its not-yet-dispatched dependents and permission co-owners follow it; independent intents run. A ref is never silently dropped. |
| I9 | While no compaction step and no exclusion re-projection has changed an emitted card, the serialized planner user payload of round `r`, cut immediately before the closing bracket of `intent_ledger`, is a byte prefix of the payload of round `r+1` (§6.1). |
| I10 | A record's identity is its journal entry `(round_index, entry_seq)`; its `(intent_id, attempt)` is assigned once at receipt. The store accepts a second append of an existing identity only when its identity scalars are equal (no-op), and rejects a new attempt for an ID with a final earlier attempt. |
| I11 | Every round exit seals that round. After a seal every intent the engine received in that round (at G0, before the first decision audit event, §5.5) has exactly one terminal journal entry. A repeated seal appends nothing and never changes an attempt number. |
| I12 | Every accepted compaction step has a strictly shorter serialization and a non-greater token estimate than the previous one. For every capped lineage list, `kept + folded + omitted = total`, where `total` is the source cardinality and is the same after repeated compaction. |
| I13 | `verdict_tiers.py`, `settlement.py`, accepted evidence, `incomplete_work`, `skipped_intent_ids` and the published revision's finding and evidence content are the same function of the same worker outputs and the same executed set in both modes, for intents whose own ID is usable; an unusable ID appears under its placeholder (§5.4). Lineage bookkeeping (journal, settle, store) writes none of them. |
| I14 | A granted permission request whose mapped owners were all removed, at least one of them for a lineage code, with none dispatched, has no remaining allowance in the run guard, the proxy guard or the approval ledger before the next worker of that decision starts. A removal for a non-lineage cause alone changes no grant (baseline behaviour). |
| I15 | No host-authored event, `IncompleteWork` row, `skipped_intent_ids` entry or recorded decision of a lineage run carries, as an intent's own ID or as a `permission_intents` owner, an ID that failed classification at G0, or an own ID that was found excluded at G2; each carries a placeholder (§5.4; §5.5, G0 step 3, for owners). Outside this claim: the model's own replayed text; an audit event or decision recorded before the exclusion existed, namely the G0 `PLANNER_DECISION` event on both paths and, in recovery, the decision recorded at `engine/runtime.py:1827` (R19); and a `depends_on` value inside an intent recorded before G1 (R20). |

## 3. Data model

New shared module `src/base_harness/intent_context.py`. It imports only `types` and `redaction` and joins `SHARED` in `tests/test_architecture.py:13-41`. Names, field order and enum strings below are frozen by this RFC; logged enum strings are a compatibility contract from first release.

```python
SCHEMA_VERSION = 1
POLICY_VERSION = "intent-lineage-policy-1"
MAX_WIRE_INT = 9_999_999                 # every lineage integer is an int (never bool) in [0, MAX_WIRE_INT]: at most 7 ASCII digits
MAX_PRIOR_INTENT_REFS = 5
MAX_CARD_OUTCOMES = 8
MAX_RECORD_OUTCOMES = 16
MAX_CARD_BLOCKERS = 3
MAX_TRANSACTION_POINTERS = 16            # evidence-cited first, then first 4 and last 12 of the rest
MAX_EVIDENCE_POINTERS = 12
MAX_DISCOVERY_POINTERS = 10
MAX_CARD_DISCOVERIES = 6
MAX_CARD_PARENTS = 12
MAX_DETAIL_BYTES = 4096                  # UTF-8, planner overlay only
MAX_WORKER_VIEW_BYTES = 2048             # one serialized view, UTF-8, before wrapping
WORKER_VIEW_WRAP_BYTES = 194             # per view at a 64-byte intent ID: 130 + len(intent_id)   (section 4.4)
WORKER_VIEW_SECTION_BYTES = 37           # heading added once when the message has no other prerequisite block
MAX_WORKER_VIEW_BUNDLE_BYTES = 11247     # 5 * (2048 + 194) + 37
MIN_VIEW_MAX_BYTES = 535                 # worst-case minimal view with all classes granted (section 4.4)
MAX_ACCOUNT_ROWS = 32
MAX_OPEN_REQUIRED_WORK = 32
MAX_TEST_MATRIX_ROWS = 150               # plain rows + fold rows together
TEST_MATRIX_FOLD_ROWS = 20
MAX_BLOCKER_ROWS = 40
MAX_OVERLAY_RECORDS = 16
MAX_OVERLAY_BYTES = 49152

INTENT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")        # always used with .match(): full string, no trailing newline
PROFILE_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
SAFE_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")    # worker run IDs, pointer IDs, discovery IDs
CHECK_TOKEN = re.compile(r"[a-z0-9_-]{1,48}\Z")
REASON_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
REJECTED_ID_PLACEHOLDER = "lineage:r{round}:i{index}"   # contains ':' so it can never equal a planner intent ID

class ReferenceKind(StrEnum):            # all three are display-only selectors (section 4.3)
    TRANSACTION = "transaction"
    EVIDENCE = "evidence"
    DISCOVERY = "discovery"

class EdgeKind(StrEnum):
    DEPENDS_ON = "depends_on"
    PRIOR_INTENT_REF = "prior_intent_ref"
    DISCOVERY = "discovery"

class Visibility(StrEnum):               # derived in this order; the first that applies wins (section 3.2)
    PRIVATE_DOCUMENT = "private_document"  # private task, started or not, failed or not
    SKIPPED = "skipped"                  # public task, no worker artifact
    NOT_CLEAN = "not_clean"              # public task, artifact fails the clean rule of engine/runtime.py:2385-2396
    SHAREABLE = "shareable"

class SkipKind(StrEnum):                 # derived from the journal state the entry reached (section 5.6)
    NONE = ""                            # the attempt has an artifact
    NOT_ADMITTED = "not_admitted"        # never part of a recorded decision; the ID stays reusable
    UNSTARTED = "unstarted"              # in a recorded decision, no worker call was started
    NO_ARTIFACT = "no_artifact"          # a worker call was started and no artifact came back

class DataClass(StrEnum):
    IDENTITY = "identity"
    OUTCOME = "outcome"
    POINTER = "pointer"
    PROSE = "prose"                      # reserved; a policy that grants it is rejected in v1

class RejectionCode(StrEnum):
    # per ref
    MALFORMED = "malformed"
    SELF = "self"
    DUPLICATE = "duplicate"
    OVER_LIMIT = "over_limit"
    SAME_ROUND = "same_round"
    UNKNOWN = "unknown"
    NOT_EXECUTED = "not_executed"
    PRODUCER_PRIVATE = "producer_private"
    PRODUCER_NOT_CLEAN = "producer_not_clean"
    PRODUCER_REDACTED = "producer_redacted"    # the record is a tombstone, or the composed label is excluded
    CONSUMER_PRIVATE = "consumer_private"
    PROFILE_DENIED = "profile_denied"
    VIEW_TOO_LARGE = "view_too_large"
    LINEAGE_DISABLED = "lineage_disabled"      # the run's mode is legacy; a function of the mode alone
    # per intent
    ID_MALFORMED = "id_malformed"              # own ID or a depends_on entry fails INTENT_ID
    ID_EXCLUDED = "id_excluded"                # own ID is excluded (section 3.4)
    ID_FINAL = "id_final"                      # own ID already has a final attempt
    DEPENDENCY_REJECTED = "dependency_rejected"
    SHARED_PERMISSION_REJECTED = "shared_permission_rejected"

class SnapshotFault(StrEnum):            # whole-round faults; never mapped to a RejectionCode (section 5.2)
    MISSING = "missing"
    FOREIGN_RUN = "foreign_run"
    WRONG_ROUND = "wrong_round"
    POLICY = "policy"
    MEMBERSHIP = "membership"
    EXCLUSION = "exclusion"              # no host (section 3.4), or the input's ExclusionState is not the object the engine admitted (section 4.1)
    ASSURANCE = "assurance"              # the assurance bit differs from the engine's handoff
    BINDING = "binding"                  # every named check passed and the input is still not the admitted one (accounts, epoch)

@dataclass(frozen=True, slots=True)
class OwnedPointer:
    owner_worker_run_id: str
    reference_kind: ReferenceKind
    reference_id: str

@dataclass(frozen=True, slots=True)
class OutcomeFact:
    finding_index: int       # ordinal among that worker's public findings; never emitted to a worker
    check: str               # CHECK_TOKEN, else the constant "other"
    verdict: str             # Verdict value
    reason_code: str         # REASON_TOKEN, else "other"
    assurance_tier: str      # member of types.ASSURANCE_TIERS
    producer_kind: str       # member of types.PRODUCER_KINDS

@dataclass(frozen=True, slots=True)
class LineageEdge:
    kind: EdgeKind
    target_id: str

@dataclass(frozen=True, slots=True)
class PointerOmission:
    reference_kind: ReferenceKind
    count: int

@dataclass(frozen=True, slots=True)
class IntentCompactCard:
    intent_id: str                           # "" only on a tombstone
    attempt: int                             # 1-based
    round_index: int
    profile_id: str                          # "other" on a tombstone
    worker_run_id: str                       # "" when no worker ran or on a tombstone
    label: str
    subject: str
    end: str                                 # StopReason value | "private_completed" | "private_failed" | "skipped:<code>" | "redacted"
    clean: bool
    visibility: Visibility
    skip_kind: SkipKind
    outcomes: tuple[OutcomeFact, ...]        # <= MAX_CARD_OUTCOMES
    outcomes_omitted: int
    blockers: tuple[tuple[str, str], ...]    # (class, code), <= MAX_CARD_BLOCKERS
    blockers_omitted: int
    txn_count: int
    evidence_count: int
    discovery_ids: tuple[str, ...]           # <= MAX_CARD_DISCOVERIES
    discovery_count: int
    parents: tuple[LineageEdge, ...]         # <= MAX_CARD_PARENTS
    parents_omitted: int
    suppressed: int                          # values emptied by section 3.4

@dataclass(frozen=True, slots=True)
class IntentContextRecord:
    schema_version: int
    root_run_id: str
    round_index: int
    entry_seq: int                           # with round_index: the journal identity (section 5.6)
    intent_id: str                           # kept on a tombstone for lookup; never emitted from a tombstone
    attempt: int
    profile_id: str
    worker_run_id: str
    visibility: Visibility
    redacted: bool                           # True: tombstone (section 3.4)
    card: IntentCompactCard
    edges: tuple[LineageEdge, ...]
    outcomes: tuple[OutcomeFact, ...]        # <= MAX_RECORD_OUTCOMES
    outcomes_omitted: int
    outcomes_available: bool                 # False: no assurance policy, private task, or tombstone
    pointers: tuple[OwnedPointer, ...]
    pointers_omitted: tuple[PointerOmission, ...]   # one entry per ReferenceKind, enum order
    detail_text: str
    detail_omitted_bytes: int
    error_code: str                          # "" | "error" | "tool_errors" | "document_worker_failed" | "redacted"

@dataclass(frozen=True, slots=True)
class DisclosureRule:
    producer_profile: str
    consumer_profile: str
    data_class: DataClass
    field: str

@dataclass(frozen=True, slots=True)
class DisclosurePolicy:
    version: str
    rules: frozenset[DisclosureRule]
    @property
    def policy_id(self) -> str: ...          # sha256 hex of canonical JSON [version, sorted rule tuples]

@dataclass(frozen=True, slots=True)
class WorkerPriorIntentView:               # built only inside disclose_prior_intent
    snapshot_id: str
    intent_id: str
    attempt: int
    round_index: int
    profile_id: str
    end: str
    clean: bool
    granted: tuple[str, ...]               # "identity", "outcome", "pointer:<kind>" in that fixed order
    outcomes: tuple[OutcomeFact, ...] | None           # None when the outcome class is not granted
    outcomes_omitted: int | None
    outcomes_available: bool | None
    pointers: tuple[OwnedPointer, ...] | None          # None when no pointer kind is granted
    pointers_omitted: tuple[PointerOmission, ...] | None   # granted kinds only

@dataclass(frozen=True, slots=True)
class PriorIntentDisclosure:
    producer_intent_id: str                # as requested; "" when the request itself was malformed
    snapshot_id: str
    rejection: RejectionCode | None
    view: WorkerPriorIntentView | None     # exactly one of rejection and view is set

@dataclass(frozen=True, slots=True)
class LineageRejection:
    intent_index: int                      # position in the decision as received; the ID may be unusable
    intent_id: str                         # the ID when it is valid and not excluded, else the placeholder
    stage: str                             # "planner" | "g0" | "g1" | "g2"
    codes: tuple[tuple[int, RejectionCode], ...]   # (ref position, code); position -1 for a per-intent code

@dataclass(frozen=True, slots=True)
class ExclusionEpoch:                      # monotone: no component ever decreases; complete only goes True -> False
    context_ids: int                       # number of context IDs ever registered in the process
    secrets: int                           # number of fingerprints in the run-secret index
    complete: bool                         # the index's own completeness flag

class ExclusionState:                      # immutable; built only by LineageHost.exclusion_state (section 3.4)
    run_id: str
    epoch: ExclusionEpoch
    context_ids: frozenset[str]
    def excluded(self, value: str) -> bool: ...

@dataclass(frozen=True, slots=True)
class RoundMembership:                     # derived from the snapshot's records, ledger order
    executed: tuple[tuple[str, str, int], ...]   # (intent_id, worker_run_id, attempt)
    skipped: tuple[tuple[str, int, str], ...]    # (intent_id, attempt, skip_kind)

@dataclass(frozen=True, slots=True)
class IntentContextSnapshot:               # created only by IntentContextStore.issue_round_input
    root_run_id: str
    for_round: int                         # the only round this snapshot may be consumed in
    policy: DisclosurePolicy
    exclusion_epoch: ExclusionEpoch        # every record below was checked under this epoch
    records: tuple[IntentContextRecord, ...]   # ledger order: (round_index, entry_seq)
    sealed_workers: tuple[str, ...]        # worker_run_id of each record as sealed, same order; never emitted (section 3.5)
    snapshot_id: str                       # sha256 over [SCHEMA_VERSION, root, for_round, policy_id, epoch, record digests in order]
    def get(self, intent_id: str) -> IntentContextRecord | None: ...   # the executed attempt, else the latest attempt

@dataclass(frozen=True, slots=True)
class AccountStateRow:
    origin: str
    account: str                           # operator-configured alias
    state: str                             # section 6.4

@dataclass(frozen=True, slots=True)
class AccountStates:
    run_id: str
    round_index: int                       # the round these rows were read for
    rows: tuple[AccountStateRow, ...]      # <= MAX_ACCOUNT_ROWS, sorted by (origin, account)
    total: int                             # rows the host returned before the cap and exclusion
    omitted_count: int                     # total - len(rows)

@dataclass(frozen=True, slots=True)
class LineageRoundInput:                   # the only lineage data object the engine hands the planner
    run_id: str
    round_index: int
    policy_id: str
    assurance_policy_present: bool         # host value: acc.assurance_policy is not None, fixed when the store is created
    exclusion: ExclusionState
    membership: RoundMembership
    snapshot: IntentContextSnapshot
    accounts: AccountStates | None         # None: the host has no account reader; finalize always passes None
    binding: str                           # sha256 over [SCHEMA_VERSION, run_id, round_index, policy_id, assurance_policy_present, epoch, snapshot_id, membership, accounts or null]

@dataclass(frozen=True, slots=True)
class LineageHandoff:                      # the engine's own expectations, frozen at the trusted handoff (section 4.1); never emitted
    run_id: str
    round_index: int
    policy_id: str
    assurance_policy_present: bool
    executed: tuple[tuple[str, str, int], ...]   # prior rounds only, read from the journal: (intent_id, worker_run_id, attempt), ledger order
    skipped: tuple[tuple[str, int, str], ...]    # prior rounds only, read from the journal: (intent_id, attempt, skip_kind), ledger order
    input_binding: str                     # binding of the one input the engine admitted for this round at the current epoch
    exclusion: ExclusionState              # the exact state object the engine read from the host and gave to issue_round_input for that input; compared with `is`, never by value

class IntentContextConflict(ValueError): ...
class LineageContractError(ValueError): ...   # a caller or wiring fault; never used for a bad ref
class LineageFault(LineageContractError):     # a whole-round fault
    fault: SnapshotFault
```

### 3.1 Trusted constructors

Every dataclass above has a `__post_init__` that raises `LineageContractError` unless:

- every container is a `tuple` or `frozenset` and every element has the declared type;
- every enum-typed field is a member of its enum; `verdict`, `assurance_tier` and `producer_kind` are members of the `types` sets;
- every ID matches its pattern with `.match` (so `"abc\n"` is rejected, which a `$`-anchored pattern such as `_ID_PATTERN`, `planner/iterative.py:110`, accepts); every string is within its byte cap (§6.2); every integer is an `int`, not a `bool`, in `[0, MAX_WIRE_INT]`;
- a record and its card agree on `attempt`, `round_index`, `visibility` and, unless `redacted`, on `intent_id`, `profile_id` and `worker_run_id`; a record with `skip_kind != NONE` has no outcomes and no pointers; a `PRIVATE_DOCUMENT` record and a tombstone have the fixed fields of §3.2 and §3.4;
- `PriorIntentDisclosure` has exactly one of `rejection` and `view`; a view's `None` fields match its `granted` tuple exactly;
- `DisclosurePolicy` grants whole classes only (§4.2) and no `PROSE` rule;
- `IntentContextSnapshot`: every record has `root_run_id == root_run_id` and `round_index < for_round`; records are in strictly increasing `(round_index, entry_seq)` order; `snapshot_id` equals the digest recomputed from the records;
- `LineageRoundInput`: the bindings of §3.5 hold.
- `LineageHandoff`: tuples of the declared shapes, every ID and worker run ID pattern-valid, every attempt in range, every skip kind a non-empty `SkipKind` member, `input_binding` 64 lowercase hex characters, `exclusion` an `ExclusionState` instance whose `run_id` equals the handoff's.

The last two rules are what "reject or revalidate direct construction" means in v5: Python cannot prevent a caller from constructing these types, so construction itself recomputes every digest and cross-field binding. An inconsistent snapshot or round input cannot exist as an object. A self-consistent object for the wrong run, round, policy or worker set is caught by `verify_round_input` (§4.1), which compares it with the engine's `LineageHandoff` and with the run and round the caller holds independently. A view is created only inside `disclose_prior_intent`. T1-1b tests each rule by adversarial construction.

### 3.2 Visibility first, then fields

Privacy is decided from the task alone, before the artifact is looked at:

```python
SHARING_PROFILES = frozenset({"general", "sqli_exposure", "sqli_proof", "xss_proof", "bola_idor", "pentest_oracle", "file_download_proof"})
def is_private_task(task: IntentTask) -> bool:
    return bool(task.inputs) or task.profile_id not in SHARING_PROFILES
```

| Order | Condition | Visibility | Builder | Receives |
|---|---|---|---|---|
| 1 | `is_private_task(task)`, whatever happened to it | `PRIVATE_DOCUMENT` | `build_private_record` | identity scalars only (below) |
| 2 | public task, no artifact | `SKIPPED` | `build_skipped_record` | the task, skip kind, reason code |
| 3 | public task, artifact fails `artifact_clean` | `NOT_CLEAN` | `build_record` | task, summary, artifact, assessed vulnerability rows |
| 4 | otherwise | `SHAREABLE` | `build_record` | same |

**Private tasks, started or not.** `build_private_record(*, root_run_id, round_index, entry_seq, intent_id, attempt, profile_id, depends_on, worker_run_id, skip_kind, reason_code, completed_ok)` has no parameter that can carry the task's `intent`, `task`, `instructions`, `target`, `inputs`, `discovery_ids` or `prior_intent_refs`, or the summary's `final_text`, findings, activities, discoveries, IDs or error text. Its record is fixed:

| Field | Value |
|---|---|
| `label`, `subject` | `"private document work"`, `""` |
| `end` | `private_completed` or `private_failed` when a worker ran; `skipped:<code>` otherwise, with `skip_kind` set |
| `clean`, `outcomes_available` | `False`, `False` |
| outcomes, blockers, pointers, discoveries, all counts, `detail_text` | empty or 0 |
| `error_code` | `""`, or `document_worker_failed` when a worker ran and did not complete |
| edges | `depends_on` IDs only |

So private/unstarted and private/no-artifact records never pass through the skip builder, which derives `label`, `subject` and all edge kinds from the task. This matches what the worker layer publishes for pinned inputs (`app.py:4983-5001`) and extends it to private profiles without inputs.

**Public tasks.** Field sources for `build_skipped_record` and `build_record`:

| Field | Source |
|---|---|
| `root_run_id`, `round_index`, `entry_seq`, `intent_id`, `attempt` | the journal entry (§5.6) |
| `profile_id`, `label`, `subject`, edges | the effective `IntentTask` noted in the journal entry |
| `worker_run_id`, `end`, counts, discoveries, pointers | `IntentExecutionSummary` (`types.py:1455-1503`) and the artifact's own `masked_transactions` keys |
| `clean` | `artifact_clean`, the rule of `engine/runtime.py:2385-2396` |
| `outcomes` | `VulnerabilityRecord` rows with `run_id == root`, `intent_id` and `worker_run_id` equal to the record's, in recording order (`engine/run_state.py:733-767`). Row `k` is used only when `assessment is not None`, `assessment.worker_run_id == worker_run_id` and `assessment.finding_index == k` (`types.py:503-504`). Any other row is counted in `outcomes_omitted`. |
| `blockers` | §6.4, from the intent's own tool-activity statuses, its own emitted outcomes and its own skip reason code |
| `detail_text` | `summary.final_text` after §3.4 |
| `error_code` | `""`; `tool_errors` when `tool_error_count > 0`; `error` when `summary.error` is non-empty or the stop reason is not `completed`. The text of `summary.error` is read only to test emptiness. |

**What a `NOT_CLEAN` producer exposes.**

| Audience | Exposed | Never exposed |
|---|---|---|
| Planner (ledger card, overlay record, registries) | the same fields as a `SHAREABLE` record: identity, `end`, `error_code`, assessed outcomes, counts, pointers, discoveries, parents, and `detail_text` (the worker's `final_text` after §3.4). Legacy `prior_summaries` already shows the planner this prose for failed workers. | the text of `summary.error` and of any exception; only `error_code` |
| Worker | nothing: `disclose_prior_intent` returns `producer_not_clean`, no view is built, and the consumer is rejected (§5.5) | everything |

**No assurance policy** (`_RunAccumulator.assurance_policy is None`, `engine/run_state.py:235-238`): every record has `outcomes_available = False`, `outcomes = ()`, `outcomes_omitted = 0`, `blockers = ()`, `blockers_omitted = 0`, and the same on its card. No lineage builder reads the worker's raw findings or derives a blocker. The store is created with `assurance_policy_present = acc.assurance_policy is not None` and stamps that bit on every round input it issues (§3.5), so a history with no record at all still states which case it is.

Nothing in a record reads later state: no follower list, no supersession, no required-work status, no active flag.

### 3.3 Store

```python
class IntentContextStore:
    """Per-run, in-memory, append-only, thread-safe. No persistence."""
    def __init__(self, root_run_id: str, policy: DisclosurePolicy, assurance_policy_present: bool) -> None: ...
    def check_identity(self, round_index: int, entry_seq: int, *, intent_id: str, attempt: int,
                       worker_run_id: str, skip_kind: SkipKind) -> bool: ...   # False: not stored; raises on a mismatch
    def append_sealed(self, batch: Sequence[IntentContextRecord], epoch: ExclusionEpoch) -> int: ...
    def issue_round_input(self, *, for_round: int, exclusion: ExclusionState,
                          accounts: AccountStates | None) -> LineageRoundInput: ...
    def __len__(self) -> int: ...
```

`append_sealed` is atomic: it validates the whole batch under the store lock and then commits all of it or nothing. Per record, keyed by `(round_index, entry_seq)`:

| Case | Result |
|---|---|
| identity not stored; `attempt == 1 +` (stored records with this `intent_id`); every stored earlier attempt of the ID has `skip_kind == NOT_ADMITTED`; the record sorts after every stored record | appended, counted |
| identity stored and `(intent_id, attempt, worker_run_id, skip_kind)` are equal | no-op, not counted. The stored record is kept; the offered one is not compared further and is discarded. |
| identity stored and one of those four scalars differs | `IntentContextConflict` |
| identity not stored and the attempt or finality rule fails, or the record sorts before a stored one | `IntentContextConflict` |
| `record.root_run_id` differs from the store's | `LineageContractError` |

`check_identity` applies the second and third rows without a record. The four scalars are compared against the values the entry was **sealed** with, which the store keeps beside the record; a later tombstone does not change them. The identity comparison uses host-assigned scalars only, so a replay under a later exclusion state cannot conflict on unchanged history. The store keeps, beside each record, the epoch it was last checked under and its `sha256` over canonical JSON. No digest of raw, unredacted build input is kept.

`issue_round_input` is the only producer of snapshots and round inputs, and stamps the store's `assurance_policy_present` on each. For each stored record whose checked epoch differs from `exclusion.epoch` it applies `reproject` (§3.4), stores the result as the record's current form with the new epoch and digest, and then builds the snapshot from the current forms. Re-projection can only remove content, so a record's current form is a function of its sealed form and the latest epoch it met.

Reuse rule in lineage mode, unchanged from the baseline: an ID is final once it was part of a recorded decision or has a summary (`planner/iterative.py:2633-2638`); an ID that was only ever `not_admitted` may be proposed again, and each attempt gets its own record. `required_work` names fixed intent IDs, so forbidding that reuse would make a budget-dropped required intent impossible to satisfy. A `prior_intent_refs` entry resolves to the executed attempt of its ID; an ID with only skipped attempts gives `not_executed`.

### 3.4 Exclusion: constants, data values, epochs

**Host inputs.** Context IDs follow no single pattern (`f"{context.run_id}-{label}"` at `tools/builtin/common/browser_login.py:1087`, `"experiment_auth"` at `app.py:3340`, `"ui-phpsessid"` at `auth_contract.py:8`); `register` accepts any non-empty unique ID (`tools/auth.py:793`). Run secrets are fingerprinted independently of model capture (`tools/transactions.py:512-526`).

```python
# protocols.py (Wave 1)
class LineageHost(Protocol):
    def exclusion_state(self, run_id: str) -> ExclusionState: ...
    def account_lease_states(self, run_id: str, origins: Sequence[str]) -> tuple[tuple[str, str, str], ...] | None: ...
        # (canonical origin, alias, state); None when no auth store is bound to this run
```

It is backed by:

- `AuthContextStore.ever_registered_context_ids() -> frozenset[str]`: a new append-only set, never removed from, read under the store lock. **Every successful insertion into `_contexts` records its ID in this set, in the same `with self._lock` block as the insertion.** The baseline has exactly two insertion sites: `register` (`tools/auth.py:835-840`) and `register_xss_cookie_session` (`:222-227`), which creates a context directly and never calls `register`. Both are changed to call one private helper, `_insert_context(context_id, context)`, which performs the dictionary assignment and the set insertion together; the helper is the only place in the module that assigns into `_contexts` (source check in T1-6). The set records the **context ID**, not a credential value: the cookie observer (`_secret_observer`, `:225-226`, `:838-839`) receives credential values, which need not contain the ID. A context that was registered and later released stays excluded, because its ID may already be in recorded text. An insertion that raises before the assignment (duplicate ID, reservation mismatch) records nothing. No existing method changes its behaviour, result or error.
- `TransactionStore.run_text_contains_secret(run_id, text) -> bool | None` and `TransactionStore.run_secret_epoch(run_id) -> tuple[int, bool]` (fingerprint count, `complete`). The first is `candidate_contains_run_secret` (`tools/transactions.py:333-343`) keyed by run ID, with a limit of 8,192 characters instead of 512; like it, it returns no value and no digest, and `None` for an incomplete index or an over-long text.

`ExclusionState` holds a frozen copy of the context-ID set, the epoch read at the same moment, and the bound probe. The index only grows (`_RunSecretIndex.add_values`, `tools/transactions.py:90-101`) and `complete` only falls, so a probe made later than the state's epoch can exclude more than the epoch implies and never less. That is the safe direction; determinism of sealed history does not depend on it, because sealing never rebuilds (§5.6).

`excluded(value)` is true when `value` contains a context ID of the state as a substring, contains a `ctx-N` handle (`redaction._PUBLIC_CONTEXT_HANDLE`), or the probe returns `True` **or `None`**. There is no exception for a value that is also a transaction, evidence or discovery ID.

**Schema constants (exempt).** These strings are emitted whatever the run contains, so emitting them conveys nothing about a registered ID or secret, and they are never passed to `excluded`:

- JSON keys; `true`, `false`, integers;
- members of the enums of §3, of `Verdict`, `StopReason`, `types.ASSURANCE_TIERS` and `types.PRODUCER_KINDS`; the account states, blocker classes and `active_by` names of §6;
- the fixed tokens `other`, `redacted`, `private_completed`, `private_failed`, the prefix `skipped:`, the closed skip reason codes of §5.6, the error codes, `private document work`, the fold marker, the retry texts and guidance files;
- the label prefix `prior_intent:` and the placeholder `lineage:r<round>:i<index>`, which is a constant plus host integers.

Registering `other` or `skipped` as a context ID therefore changes nothing that is emitted. T1-6 asserts it.

**Data values (always checked)** and the action on a match:

| Value | Required? | Action on a match |
|---|---|---|
| `intent_id` of a proposed intent (at planner validation, at G0 and again at G2) | yes | the intent is rejected with `id_excluded` and appears under the placeholder (§5.4). At G0: a `rejected_id` entry, no record. At G2: the entry keeps its identity and attempt and its record is a tombstone (§5.6). |
| `intent_id`, `profile_id`, non-empty `worker_run_id` of a record | yes | the record becomes a **tombstone** |
| composed block label `prior_intent:<id>`, checked as one string | yes | the ref is rejected with `producer_redacted` |
| pointer ID, pointer owner, discovery ID, parent edge target | no | entry dropped; counted in the matching `*_omitted` (parents: `parents_omitted`) |
| `label`, `subject` | no | set to `""`; `card.suppressed += 1` |
| `check`, `reason_code`, blocker code | no | set to `"other"`; `card.suppressed += 1` |
| `detail_text` | no | first `sanitize_output_text` (`redaction.py:723`) and `mask_known_secrets` when capture keys exist; then, on a match, `""` with `detail_omitted_bytes` equal to the full length. Suppressed, not masked: the index reports membership, not position. |
| account `origin` or alias | no | row omitted; counted in `accounts_omitted_count` |
| required-work ID (a direct input of slice B) | no | entry not emitted; counted in `open_required_work_omitted` |

**Tombstone (fail closed for an unrepresentable required value).** The record keeps its stored `round_index`, `entry_seq`, `attempt`, `visibility`, `skip_kind` and, internally, `intent_id` for lookup; `redacted = True`; `profile_id = "other"`, `worker_run_id = ""`, no edges, outcomes, pointers or detail, `outcomes_available = False`, `error_code = "redacted"`. Its card has `intent_id = ""`, `profile_id = "other"`, `end = "redacted"`, `clean = False`, `suppressed = 1` and every list empty and every count 0. A tombstone stays in the ledger (cardinality and order are unchanged), is never an overlay candidate, contributes to no registry row, and answers a ref with `producer_redacted`. Suppression never changes `visibility`: a private record stays `PRIVATE_DOCUMENT` and still answers `producer_private`, because §4.1 checks privacy before redaction. v3's rule that an excluded worker ID turned a record into `NOT_CLEAN` is deleted.

**When each check runs.**

| Moment | State used | Effect |
|---|---|---|
| Seal (§5.6) | one `ExclusionState` read at the start of that seal call | records are built under it and stored with its epoch |
| Issue (`issue_round_input`, before every `decide` and before `finalize`) | a state read by the engine immediately before the call | records with an older epoch are re-projected; the snapshot states its epoch. Slice B receives the same state inside `LineageRoundInput.exclusion` and applies it to its direct inputs. |
| Planner validation, G0, G1 | the round input's state | own-ID checks (planner validation and G0) and label checks; views rendered from the snapshot (G1); each result cached with this epoch |
| G2, before each reservation (§5.5) | a fresh state `S`, compared with the epoch cached **per intent** | if the round input's epoch differs from `S`, a new input is issued and every outstanding intent of the decision is re-checked and re-rendered; an item whose cached epoch still differs from `S` is re-checked on its own; nothing is dispatched under an epoch other than `S` |

A late registration between sealing and the next planner call is therefore applied before that call's payload is built; one between G1 and delivery is applied at G2. Registrations after G2 and before the worker's first model call, and during a planner call, are not seen by that emission (R15). A re-projection changes earlier cards, so I9 is stated only while none happened.

**Absent host.** In lineage mode `ExplorationEngine.run` raises `LineageFault(EXCLUSION)` before the first planner call when no `LineageHost` was supplied. An incomplete secret index does not stop the run; it suppresses every checked data value and turns records into tombstones (the `None` rule), which the planner sees as `redacted` cards and `suppressed` counts (R14). Neither case falls back to pattern scrubbing.

**Claim.** I3 as worded. It is not a claim that no secret of any kind can appear, and no provider experiment is offered as evidence of confidentiality.

### 3.5 `LineageRoundInput`: one binding for the whole round

`issue_round_input` builds, and `LineageRoundInput.__post_init__` re-derives and compares:

| Binding | Rule |
|---|---|
| run | `snapshot.root_run_id == run_id` and `exclusion.run_id == run_id` |
| round | `snapshot.for_round == round_index` |
| policy | `policy_id == snapshot.policy.policy_id` |
| assurance | `assurance_policy_present` is a `bool`. When it is `False`, every record of the snapshot has `outcomes_available == False`, no outcomes and no card blockers. `True` with no outcome-bearing record is legal: an empty first round, private work, tombstones. |
| exclusion | `snapshot.exclusion_epoch == exclusion.epoch` |
| membership | `membership` equals the value derived from `snapshot.records`: executed tuples `(intent_id, worker_run_id, attempt)` for records with `skip_kind == NONE`, skipped tuples `(intent_id, attempt, skip_kind)` for the rest, each in ledger order. Tombstones are included with their internal `intent_id` and stored `worker_run_id` taken from the store's sealed form. |
| accounts | `accounts is None`, or `accounts.run_id == run_id` and `accounts.round_index == round_index` and `omitted_count == total - len(rows)` |
| digest | `binding` equals the recomputed digest; `snapshot_id` was already recomputed by the snapshot's own constructor |

Two snapshots with the same records and different grants have different `policy_id`, so different `snapshot_id` and `binding`. Two inputs that differ only in `assurance_policy_present` have different `binding` values; with identical accounts, root, round, grants and (empty) membership this is what separates the two empty first rounds (W-1 and W-9, §6.7). Account rows read for another run or round cannot be attached: the constructor refuses them.

For the membership of a tombstone the snapshot carries, per record, the sealed `worker_run_id` in a parallel tuple `sealed_workers` that is not emitted anywhere; this keeps worker substitution detectable after redaction.

## 4. Disclosure and worker views

### 4.1 Verification, then one record-bound operation

```python
def freeze_handoff(round_input: LineageRoundInput, *, run_id: str, round_index: int, policy_id: str,
                   assurance_policy_present: bool, journal_membership: RoundMembership,
                   exclusion: ExclusionState) -> LineageHandoff: ...
    # Engine only. `exclusion` is the object the engine itself read from the host for this issue. Compares round_input with
    # every given value and its state with `exclusion` by identity (raises LineageFault with the first fault), then freezes them.

def rebind_handoff(handoff: LineageHandoff, reissued: LineageRoundInput, *, exclusion: ExclusionState) -> LineageHandoff: ...
    # Engine only, at a G2 re-issue. `exclusion` is the fresh state the engine read at that G2. Same comparison against the
    # frozen fields; requires `reissued.exclusion is exclusion` and a strictly advanced epoch; returns a copy with the new
    # input_binding and that state.

def verify_round_input(
    round_input: LineageRoundInput | None, handoff: LineageHandoff | None, *,
    expected_run_id: str, round_index: int, expected_policy_id: str,
    executed: Sequence[tuple[str, str]] | None = None,
) -> SnapshotFault | None: ...

def require_round_input(round_input, handoff, **same_keywords) -> LineageRoundInput:
    """Returns the input or raises LineageFault(fault)."""

def disclose_prior_intent(
    round_input: LineageRoundInput, handoff: LineageHandoff, *, expected_run_id: str, consumer_round_index: int,
    expected_policy_id: str, producer_intent_id: str, consumer_profile: str, consumer_has_private_inputs: bool,
) -> PriorIntentDisclosure: ...
```

**The handoff object.** Internal consistency of a round input is enforced by construction (§3.5), but consistency is not admission: two internally valid inputs for the same run, round and requested producer can differ in their skipped set, in one worker run ID, in an attempt, in their account rows or in the assurance bit, and recomputing a supplied digest authenticates neither of them. The engine therefore freezes, at the trusted handoff, what it expects from sources other than the input: `acc.run_id`; the round about to be planned (or `acc.round_index + 1` for finalize); `POLICY_1_ID`; `acc.assurance_policy is not None`; and the membership of **prior rounds** derived from the journal (§5.6), as execution triples with attempts and as skipped tuples with kinds. `freeze_handoff` compares the issued input with these values and, only when all agree, returns the `LineageHandoff`, which also records that input's `binding` and the exact `ExclusionState` object the engine read from the host and passed to `issue_round_input` for it. From then on the pair `(round_input, handoff)` travels together through every lineage call of the round.

**Exclusion-state identity.** The binding digest covers the exclusion **epoch**, whose components are two counts and a Boolean (§3). It does not cover the state's context-ID set or its bound probe, and two host states of the same run can have equal counts and different contents. An input that differs from the admitted one only in its `exclusion` object is therefore internally valid, has the admitted `binding`, and passes comparisons 1 to 7 below, while its own-ID and composed-label answers differ. The handoff closes this by identity, not by value. `freeze_handoff` receives the state object the engine itself obtained from `LineageHost.exclusion_state` immediately before the issue (§3.4), requires `round_input.exclusion is exclusion`, and stores that reference; every later verification requires `round_input.exclusion is handoff.exclusion`. Identity is meaningful because neither object is serialized, copied or sent across a process boundary (I2; the handoff is never emitted), and `ExclusionState` defines no `__eq__`, so no equal-looking substitute exists. `rebind_handoff` is the only operation that changes the reference: it requires `reissued.exclusion is exclusion`, where `exclusion` is the fresh state the engine read at that G2, and requires that state's epoch to be a strict advance of `handoff.exclusion.epoch` in the monotone order of `ExclusionEpoch` (no component moved backwards, at least one changed). A state of **equal epoch** that is not the admitted object is thus refused at every entry and at rebind, with the fault `exclusion`. The digest identifies every value the input carries; the reference identifies the one component the digest covers only through its epoch.

`verify_round_input` returns the first fault in this order:

| # | Fault | Condition |
|---|---|---|
| 1 | `missing` | `round_input is None` or `handoff is None` |
| 2 | `foreign_run` | `round_input.run_id` or `handoff.run_id` differs from `expected_run_id` |
| 3 | `wrong_round` | `round_input.round_index` or `handoff.round_index` differs from `round_index` |
| 4 | `policy` | `round_input.policy_id` or `handoff.policy_id` differs from `expected_policy_id` |
| 5 | `assurance` | `round_input.assurance_policy_present != handoff.assurance_policy_present` |
| 6 | `membership` | `round_input.membership.executed != handoff.executed` or `round_input.membership.skipped != handoff.skipped`, compared exactly: IDs, worker run IDs, attempts, skip kinds and order. Or, when `executed` is given, the handoff's triples projected to `(intent_id, worker_run_id)` differ from it as sorted sequences. |
| 7 | `binding` | `round_input.binding != handoff.input_binding`: every named field agrees and the object is still not the admitted one (other account rows, another epoch) |
| 8 | `exclusion` | `round_input.exclusion is not handoff.exclusion`: the binding agrees, so the epoch is equal, and the state object is still not the one the engine admitted |

It compares identities, never counts. The engine raises the same fault `exclusion` when no host is supplied (§3.4).

| Boundary | What it passes |
|---|---|
| **Engine handoff** (the trusted handoff): after `seal_round` and `issue_round_input`, before every `decide` and before `finalize` | `freeze_handoff` with the values listed above. The journal membership is read here once; the resulting tuples are immutable. The `ExclusionState` passed is the object the engine read for this issue, never one taken from the input. |
| `Planner.decide` / `finalize` / `validate_decision` entry, before any payload is built, including a **direct call** that does not come from the engine | the input and the handoff it was given; `normalized_state.run_id`; the round being planned; `POLICY_1_ID`; and `executed` = `(intent_id, worker_run_id)` of `state.summaries`. `ExplorationState` has no skipped list (`types.py:1652-1677`), so the planner cannot re-derive skipped membership itself; the handoff supplies it, and a caller that passes no handoff gets `missing`. |
| `lineage_decision_payload`, `lineage_finalize_payload`, `check_prior_intent_refs`, `disclose_prior_intent` | the input, the handoff, and run, round and policy passed explicitly by their caller; each calls `require_round_input` first, with `executed=None` |
| `admit_round`, `recheck_batch` (G1 and G2, main path and recovery) | the input and the round's handoff held by `RoundAdmission`, with `executed=None`. **They never read `acc.summaries`.** During a round, and above all during permission recovery, the accumulator gains the summaries of the current round; the membership a round is checked against is the prior-round membership frozen at the handoff, which those appends cannot change. After an epoch change the re-issued input has the same snapshot membership (the current round is not sealed yet); `rebind_handoff` verifies it against the frozen fields, and its state against the fresh state by identity, and replaces `input_binding` and `exclusion` together and nothing else. |

`POLICY_1_ID` is the `policy_id` of the v1 default policy (§4.2). Tests that exercise other policies pass their own expected ID.

**Trust root.** Python cannot stop a caller from constructing a `LineageHandoff`. The claim is the one AGENTS.md asks for, stated by producer and verifier: in production the only constructor calls are `freeze_handoff` and `rebind_handoff` in `engine/lineage.py` (source check, T1-7); the planner, the payload builder and the disclosure function verify and never build one. A caller that fabricates both the input and the handoff is outside the model, exactly as a caller that fabricates the accumulator is.

A fault at any boundary is a whole-round failure and is always the exception `LineageFault`: the planner converts it to `PlannerError("intent lineage context unavailable: <fault>")` and emits nothing lineage-derived; the engine handles it as in §5.5. No function converts a fault into a per-ref code, and no caller replaces a faulty input by `None`.

`disclose_prior_intent` then evaluates in this order and returns the first failure as `rejection`, with `view = None`:

| # | Check | Rejection |
|---|---|---|
| 1 | `producer_intent_id` matches `INTENT_ID` | `malformed` |
| 2 | `exclusion.excluded("prior_intent:" + producer_intent_id)` is false | `producer_redacted` |
| 3 | a record with that ID exists | `unknown` |
| 4 | the ID has an executed attempt | `not_executed` |
| 5 | visibility is not `PRIVATE_DOCUMENT` | `producer_private` |
| 6 | visibility is not `NOT_CLEAN` | `producer_not_clean` |
| 7 | the record is not a tombstone | `producer_redacted` |
| 8 | the consumer has no pinned inputs and its profile is in the sharing set | `consumer_private` |
| 9 | the policy grants the `identity` class for `(record.profile_id, consumer_profile)` | `profile_denied` |

When all pass it builds the view from that same record. No public function accepts a decision and a record separately. The disclosure carries `producer_intent_id` and `snapshot_id`, so a caller can check that a view answers the request it made. Every record of a verified snapshot belongs to the expected run and to an earlier round (§3.1), so there is no per-ref `foreign_run` or round check.

### 4.2 Policy `intent-lineage-policy-1` and partial grants

Sharing profiles are `SHARING_PROFILES` (§3.2). Every other profile, including profiles added later, is never a producer or a consumer.

A grant is per class, never per field of a class. `DisclosurePolicy.__post_init__` rejects a rule set in which a profile pair holds a strict subset of a class:

| Class | Fields (all or none) | View when not granted |
|---|---|---|
| `identity` | `intent_id`, `attempt`, `round_index`, `profile_id`, `end`, `clean` | no view at all (`profile_denied`) |
| `outcome` | `check`, `verdict`, `reason_code`, `assurance_tier`, `producer_kind` | keys `outcomes`, `outcomes_omitted`, `outcomes_available` are absent |
| `pointer` | one grant per kind: `transaction`, `evidence`, `discovery` | pointers of an ungranted kind are not emitted and that kind has no entry in `pointers_omitted`; with no kind granted the keys `pointers` and `pointers_omitted` are absent |

A denied class leaves no trace in any form of the view, including the reduced and minimal forms: no empty list, no zero, no count. `granted` lists what the view holds, in the fixed order `identity`, `outcome`, `pointer:transaction`, `pointer:evidence`, `pointer:discovery`. `finding_index`, `label`, `subject`, `detail_text`, `blockers`, `error_code`, `suppressed`, `worker_run_id` of the producer other than as a pointer owner, and discovery values are in no class and are never in a view. The default policy grants all three classes and all three pointer kinds for every ordered pair of sharing profiles.

### 4.3 Pointers are display-only selectors

| Kind | Built from | Owner written in the pointer |
|---|---|---|
| `transaction` | keys of the producer artifact's own `masked_transactions` (the source of `summary.transaction_ids`, `app.py:6247`) | that artifact's `worker_run_id` |
| `evidence` | `summary.evidence_ids` (`app.py:6062-6063`); an ID that is also a `masked_transactions` key is emitted once, as `transaction` | same |
| `discovery` | `summary.discoveries` (`types.py:1409-1423`), only when `discovery.source_worker_run_id` equals the record's `worker_run_id`; otherwise dropped and counted | same |

**Contract.** A pointer tells the consumer which ID a producer reported and which worker run reported it. It is a hint for the consumer's own tool calls. v5 guarantees neither that the ID still resolves nor that what a tool returns for it belongs to the named owner, and it changes no tool.

The reason is the baseline read path, which v5 leaves untouched. The transaction tools call `_stored_record` (`tools/builtin/common/http.py:1076-1095`), which reads the consumer's local store first and returns a local hit whatever `source_worker_run_id` says; only a local miss reaches `TransactionStore.resolve_reference` (`tools/transactions.py:861-900`). Astra's probe showed a local record returned with `resolve_reference` never called. So:

| Situation | What the baseline tool does (unchanged) |
|---|---|
| The consumer has a local transaction with the same ID | returns the consumer's own record, without a reference header |
| No local hit; the ID exists in an earlier worker's durable traffic of the same run and scope | `resolve_reference` returns a masked copy whose header names the source worker (`_reference_label`, `http.py:1098`) and caches it per worker |
| The consumer already resolved that ID from another owner | refused: "cannot be re-pointed to another worker" (`:878-885`) |
| No binding, no sink or no scope | the existing "unknown transaction_id" texts (`:886-895`) |

The lineage guidance (§6.6) tells the planner and the worker exactly this: a pointer is a selector; the worker must read the reference header of what its tool returns and recapture when the header does not name the expected worker or the ID does not resolve. Making the tools honour the selector over a local hit, or fail closed on a local collision, is a change to `http.py` with its own acceptance criteria and is out of scope.

`accepted_evidence_ids` is a run-level set of `collected-<worker>-<call>` IDs derived from each artifact's own captures (`verdict_tiers.py:892-903`). A producer-owned entry may already be in it. I7's claim is that delivering a view adds no consumer-owned entry and no tier upgrade. Deduplication between evidence and transaction IDs uses the producer artifact only.

### 4.4 Rendering and exact byte bounds

```python
def render_worker_view(view: WorkerPriorIntentView, *, max_bytes: int = MAX_WORKER_VIEW_BYTES) -> tuple[str, str] | RejectionCode:
    """("prior_intent:<intent_id>", <JSON>) with len(JSON) <= max_bytes, or VIEW_TOO_LARGE.
    max_bytes is a tighten-only test seam: 1 <= max_bytes <= MAX_WORKER_VIEW_BYTES, else LineageContractError.
    No production call passes it."""
```

View JSON: fixed key order, `separators=(",", ":")`, `ensure_ascii=False`; every value is ASCII by pattern. Outcome row: `[check, verdict, reason_code, assurance_tier, producer_kind]`, ordered FAIL, REVIEW, PASS, then `finding_index`. Pointer row: `[owner_worker_run_id, kind, reference_id]`. Exact examples are in §6.7.

Integer ranges and worst-case sizes, from the constants of §3 (bytes, compact separators):

| Item | Maximum |
|---|---|
| any integer | 7 digits (`MAX_WIRE_INT`) |
| one outcome row | 172 (`check` 48, `REVIEW` 6, `reason_code` 64, `specialist_verifier` 19, `model_directed_rule` 19, 16 bytes of punctuation) |
| one pointer row | 277 (owner 128, `transaction` 11, ID 128, 10 bytes of punctuation) |
| minimal view, all classes granted (64-byte ID, 64-byte profile, 48-byte `end`, `clean` false, three 7-digit omission counts) | **535** = `MIN_VIEW_MAX_BYTES` |

16 maximum outcome rows alone need 16 × 173 − 1 = 2,767 bytes, more than the limit, so reduction covers outcomes as well as pointers. It runs in this fixed order and stops as soon as the view fits:

| Step | Action | Count effect |
|---|---|---|
| 1 | drop pointers one at a time: `transaction` from the end, then `evidence` from the end, then `discovery` from the end | `pointers_omitted[kind] += 1` each |
| 2 | drop outcome rows one at a time from the end of the view order (PASS first, FAIL last) | `outcomes_omitted += 1` each |
| 3 | minimal form: identity and `granted`; **for each granted class only**, its list empty and its omitted counts equal to the record's totals. Keys of a class that is not granted stay absent, exactly as in the full form. Steps 1 and 2 stop as soon as the view fits, so step 3 is reached only when no pointer and no outcome row is left; it is defined directly so that its key set does not depend on how the rows were removed. | counts equal the record's totals |
| 4 | the minimal form is still too large | `VIEW_TOO_LARGE`; the consumer is rejected (§5.5), never dispatched with a missing view |

`MIN_VIEW_MAX_BYTES (535) <= MAX_WORKER_VIEW_BYTES (2048)`, so step 4 is reachable only through a contract violation or a tightened test budget. T1-11 recomputes 172, 277 and 535 from the constants and enum members rather than trusting this table. **Under the production limit a granted, non-empty outcome list never reaches zero rows**: the largest minimal view plus one largest outcome row is 535 + 172 = 707 bytes, far below 2,048, and reduction stops as soon as the view fits. The contractual minimum is one surviving row; the maximum-size fixture of T1-11 keeps 8. The zero-outcome minimal form is therefore exercised only through `max_bytes` (T1-11, W-7).

**Wrap bytes.** The worker layer builds the user message in `_build_worker_user_message` (`app.py:4593-4616`): each prerequisite is `[prerequisite id=<label>]\n` plus `fence_untrusted(text, boundary, label="UNTRUSTED_PREREQUISITE")`; blocks are joined with a blank line; and when at least one prerequisite exists the whole group is prefixed once with `Upstream worker output (unverified):\n` and joined to the task with a blank line (`:4608`, `:4616`). With a 16-hex boundary (`app.py:4811`):

| Component | Bytes |
|---|---|
| label line `[prerequisite id=prior_intent:<id>]\n` | 32 + `len(id)` |
| opening fence line | 46 |
| newline and closing fence | 50 |
| separator before the block (between blocks, or between the task and the group) | 2 |
| **per view** | **130 + `len(id)`**; 194 for a 64-byte ID |
| group heading, once, only when the message has no other prerequisite block | **37** |

So the lineage increment of one message is `sum(len(json_i) + 130 + len(id_i)) + (37 if the consumer has no depends_on or discovery block else 0)`, at most `5 × (2,048 + 194) + 37 = 11,247 = MAX_WORKER_VIEW_BUNDLE_BYTES`. Measured for this RFC on the real function with 64-byte IDs and 2,048-byte bodies: 2,242 and 11,210 for one and five views beside an existing prerequisite, 2,279 and 11,247 with none (§13). `escape_fence_delimiters` changes only `<<<` and `>>>` runs; a view contains neither (asserted, not assumed).

This bounds the lineage blocks of one consumer, not the user message: `depends_on` has no `maxItems` and each existing block is capped only per block at 4,096 characters (`engine/runtime.py:210-224`). v5 does not change, reorder or drop an existing block. Lineage blocks are appended after them.

**Trust.** The view stays inside the untrusted fence although the host built it, because `check` and `reason_code` can originate from a model. Nothing from a view is copied into a system prompt, tool schema, approval record or audit reason.

### 4.5 What I4 covers

| Channel into a worker prompt | Author | Governed by |
|---|---|---|
| `prior_intent:<id>` view | host | **I4** |
| `depends_on` prose block (`engine/runtime.py:233-242`) | upstream worker, same round | existing rules (clean prerequisite, no pinned inputs, `:2426-2430`); unchanged |
| `discovery:<id>` block (`engine/runtime.py:243-271`) | upstream worker | existing `discovery_ids` validation; unchanged |
| `intent`, `task`, `instructions` (`app.py:4593-4616`, `:4791`) | planner | **not I4.** The planner may restate what it was shown; the control is on what the planner is shown. |

In lineage mode the lineage keys show the planner no data class it does not already see in legacy mode, and less for private tasks and excluded values. The planner-to-worker text channel is neither widened nor closed by this RFC (R12).

## 5. `prior_intent_refs`, admission and sealing

### 5.1 Type, schema and ID validation

```python
# types.py, last field of IntentTask
prior_intent_refs: tuple[str, ...] = dc_field(default=(), metadata={"omit_default": True})
```

`to_jsonable` omits it at its default (`types.py:654-664`). `decision_to_json` (`planner/iterative.py:2868-2895`) uses `asdict` and must drop the empty tuple next to `xss_chain` and `bola_candidate_id`, or a legacy decision fails its own round trip (`additionalProperties: False`, `:484`).

In lineage mode only, the intent item schema gains:

```python
"prior_intent_refs": {"type": "array", "maxItems": MAX_PRIOR_INTENT_REFS, "uniqueItems": True,
                      "items": {"type": "string", "pattern": _ID_PATTERN}}
```

The schema pattern is not the control: `_ID_PATTERN` ends in `$`, accepts a trailing newline, and cannot change without changing the legacy system prompt. The control is `INTENT_ID.match` in host code, applied in lineage mode to every intent `id`, every `depends_on` entry, every `prior_intent_refs` entry and every `permission_intents` owner: by `validate_decision_payload` after schema validation, again by the engine on the constructed `IntentTask` values (gate G0 for the own `id`, gate G1 for `depends_on`, refs and owners), and a third time by the constructors of §3.1. A label is interpolated only from an ID that passed and is not excluded.

### 5.2 One check function; faults are never codes

```python
def check_prior_intent_refs(
    *, context_mode: str, round_input: LineageRoundInput | None,
    handoff: LineageHandoff | None, expected_run_id: str, round_index: int, expected_policy_id: str,
    intent_id: str, refs: Sequence[object], round_intent_ids: frozenset[str],
    consumer_profile: str, consumer_has_private_inputs: bool,
) -> tuple[tuple[int, RejectionCode], ...]:
    """At most MAX_PRIOR_INTENT_REFS + 1 entries, in every mode; () when all refs are valid."""
```

| Step | Condition | Result |
|---|---|---|
| 0 | `refs` is empty | `()`; nothing else is touched |
| 1 | `context_mode` is `legacy` | exactly one entry `(0, lineage_disabled)`, whatever the number of refs and whatever `round_input` is |
| 2 | lineage mode: `require_round_input(round_input, handoff, ...)` | raises `LineageFault` on any fault, including a missing input or a missing handoff. No per-ref code describes the state of the snapshot. |
| 3 | per ref at position `n < 5`, first match wins: not a `str` matching `INTENT_ID` → `malformed`; equal to `intent_id` → `self`; seen earlier → `duplicate`; member of `round_intent_ids` → `same_round`; otherwise `disclose_prior_intent(...).rejection`; if that is `None`, `render_worker_view` → possibly `view_too_large` | one entry per invalid ref |
| 4 | more than 5 refs | one `(5, over_limit)` entry; later refs are not examined |

`round_intent_ids` is always the ID set of the **original** decision batch, supplied by the caller. There is one meaning per code across the planner validator, salvage and both engine gates, because all of them call this function with a verified input and all of them let `LineageFault` propagate.

### 5.3 The same input on every planner path

`Planner.decide` receives `intent_context: LineageRoundInput | None` and `lineage_handoff: LineageHandoff | None` once, verifies the pair (§4.1) and passes those two objects by explicit keyword to every validating call. Wherever the table below says `intent_context`, the handoff travels with it as `lineage_handoff`. No closure captures it implicitly and no path re-reads the store.

| Path | Code | What v5 passes |
|---|---|---|
| message build | `build_decision_messages`, `planner/planning.py:878-891` | `intent_context` |
| primary and final parse | `parse_decision`, `planning.py:1448-1459` | `intent_context`; `round_intent_ids=None`, meaning "the IDs of this payload" |
| salvage after a raised attempt, and after a rejected parse | `_salvage_intents`, `planning.py:1432-1435`, `:1490-1493` | `intent_context` |
| singleton validation inside salvage | closure at `planning.py:1921-1936` | `intent_context` and `round_intent_ids` = string IDs of the rejected batch (the `known` set of `iterative.py:2817`), computed once per rejected response |
| parse of the salvaged content | `planning.py:1448` on `salvage.content` | `intent_context` and the same `round_intent_ids`, carried on `IntentSalvage` |
| public revalidation | `validate_decision`, `planning.py:2132-2153` | new keyword `intent_context`, verified at entry and forwarded |

`validate_decision_payload` gains `intent_context: LineageRoundInput | None = None`, `lineage_handoff: LineageHandoff | None = None` and `round_intent_ids: frozenset[str] | None = None`. The singleton copy (`iterative.py:2806-2812`) holds one intent, so without the second keyword a same-round ref would be reported as `unknown`. Stage 1 repair (`iterative.py:202-252`) does not touch `prior_intent_refs`. Stage 2 keeps the ref in the singleton; an intent with a bad ref is dropped with its coded reason, and its dependents and permission co-owners follow under the existing rules (`iterative.py:2834-2844`).

In lineage mode the planner validator also runs the per-intent checks of G0 that need no engine state: `id_malformed`, `id_excluded` (with `intent_context.exclusion`) and the existing reuse check, reported as `id_final`.

### 5.4 Diagnostics: indexes and codes, from first parse to audit

Baseline paths that carry a model-supplied ID or value into host-authored text:

| # | Baseline site | What it carries | Where it goes |
|---|---|---|---|
| a | `_schema_error_message`, `planner/iterative.py:289-297`: `error.message[:300]` | the offending instance, for example a bad `id` or `depends_on` item, on first parse (`:2434-2440`), before any host check runs | `PlannerError` text → `MODEL_ERROR` event `error=` (`planning.py:1472-1481`), retry prompt (`:1504-1507`), salvage reason (`iterative.py:2816`) |
| b | repair labels, `iterative.py:225-229`: `intents[i](<id>)` when the ID matches the `$`-anchored `_REPAIR_ID_PATTERN` (`:169`) | the ID, including one with a trailing newline | repair events (`planning.py:1468`) |
| c | salvage labels, `iterative.py:2790-2794` | the ID | `planner_intents_salvaged` event `dropped[].intent` (`planning.py:1866-1878`) |
| d | salvage reason, `iterative.py:2835`: `depends on dropped or unknown intent: <ids>` | lost dependency values | same event, `dropped[].reason` |
| e | reuse error, `iterative.py:2638`: `intent IDs already used in prior rounds: <ids>` | the IDs | as (a) |
| f | engine skip events and `IncompleteWork` | `intent_id` | event log, `incomplete_work` in the next planner payload |
| g | `PLANNER_DECISION` event, `engine/runtime.py:983-993`: `intent_ids=[item.id for item in decision.intents]`, emitted right after the decision is accepted (`:968-977`) and before any engine check; then the immediate cancellation branch (`:996-1009`), which writes each ID to `skipped_intent_ids`, to `IncompleteWork` and to an `INTENT_SKIPPED` event | every proposed ID, as submitted | event log, published state |

In lineage mode each is replaced as follows; legacy mode is untouched.

| # | Lineage-mode text |
|---|---|
| a | For a schema error whose `absolute_path` is `intents.<i>.id`, `intents.<i>.depends_on[.<n>]`, `intents.<i>.prior_intent_refs[.<n>]` or `permission_intents.<k>[.<n>]`: `invalid decision at <path>: <kw>` where the path is rebuilt from integers and those four fixed key names only, and `<kw>` is the validator keyword mapped to `type`, `pattern`, `max_items`, `min_items`, `unique_items`, `max_length`, `min_length`, else `other`. `error.message` is not used. |
| a′ | Host checks of §5.1 and §5.2: `intent #<i>: id_malformed`, `intent #<i>: id_excluded`, `intent #<i>: id_final`, `intent #<i>: depends_on[<n>]:id_malformed`, `permission_intents.<k>[<n>]: id_malformed`, and `prior_intent_refs rejected for intent #<i>: ref[<n>]:<code>[, ...]` |
| b, c | labels are always `intents[<i>]`; the ID is never interpolated |
| d | `depends_on[<n>]:dependency_rejected` with positions only |
| e | `intent #<i>: id_final` |
| f | when the intent's own ID is malformed or excluded, events and `IncompleteWork.intent_id` carry `lineage:r<round>:i<index>`, where `<index>` is the entry's journal `entry_seq` (G0 assigns it in decision order, §5.6); the same placeholder is used for `id_final`, so that an `IncompleteWork` row cannot attach to the ID's earlier, possibly clean, attempt (`unconfirmed_required_work` reads `incomplete_work` by intent ID, `engine/run_state.py:211-225`). `IncompleteWork.detail` is `prior_intent_ref:<code>`; no exception text is used. |
| g | Gate G0 (§5.5) runs at `engine/runtime.py:981-982`, **before** the `PLANNER_DECISION` emit. `intent_ids` lists the public ID of every receipt in decision order: the ID itself when it is usable, the placeholder otherwise. The cancellation branch and every later exit iterate the sanitized working decision and the receipts; no engine code path reads an ID from the decision as submitted after G0. The working decision's `permission_intents` is the public mapping of G0 step 3, so a rejected ID is not recorded as a permission owner either. |

Bounds: at most `MAX_PRIOR_INTENT_REFS + 1` entries per intent in every mode (a 1,000-item list yields one `max_items` schema line, or one `over_limit` entry); the existing `_MAX_REPORTED_ERRORS = 10` (`iterative.py:2352`) still bounds the whole message. `planner_intents_salvaged.kept` lists IDs that passed every check, including exclusion.

**Scope of the claim (A-5).** It covers host-authored text: the `PlannerError` message, the host's user message in the retry, repair and salvage labels and reasons, event fields (the **entire host-authored event stream** of the run, `PLANNER_DECISION` and the immediate-cancellation skips included), `skipped_intent_ids`, `IncompleteWork`, and the `permission_intents` of every recorded decision. It does not cover the assistant message of the retry request, which is the model's own rejected response replayed verbatim (`planning.py:1503`); the model is shown what it wrote. It does not cover schema errors on other paths, which keep the baseline text in both modes (R11).

### 5.5 Engine admission: one round-wide object, two gates

```python
# engine/lineage.py (slice D)
@dataclass(frozen=True, slots=True)
class Receipt:                                  # one per intent of the accepted decision, created at G0
    entry_seq: int
    intent_index: int                           # position in the decision as accepted
    public_id: str                              # the ID when usable, else the placeholder
    code: RejectionCode | None                  # id_malformed | id_excluded | id_final, or None

@dataclass(frozen=True, slots=True)
class CheckedIntent:                            # what G1 or G2 established for one outstanding intent
    epoch: ExclusionEpoch                       # the epoch of the own-ID check and of every block below
    input_binding: str                          # binding of the round input they were produced from
    blocks: tuple[tuple[str, str], ...]         # rendered prerequisite blocks; () when the intent has no refs

class RoundAdmission:
    """One per decision, created at G0, used on the engine thread until the round ends."""
    receipts: tuple[Receipt, ...]               # frozen at G0; decision order
    owners: Mapping[int, tuple[str, ...]]       # ORIGINAL request index -> owner IDs as submitted, never narrowed; private: never emitted, recorded or copied into a decision
    depends: Mapping[str, tuple[str, ...]]      # intent ID -> depends_on, from the decision as received
    removed: dict[str, str]                     # intent ID -> cause; lineage codes and non-lineage causes
    dispatched: set[str]                        # IDs handed to an executor
    checked: dict[str, CheckedIntent]           # per outstanding intent; replaces the per-round view cache
    round_input: LineageRoundInput              # replaced when the exclusion epoch moves
    handoff: LineageHandoff                     # frozen prior-round expectations; only input_binding and exclusion are ever rebound, together
    grants: list[GrantedBatch]                  # committed gate batches: the request tuple presented and, per position, the ORIGINAL request index
    fenced: set[int]                            # ORIGINAL request indexes whose grant was withdrawn

    def note_removed(self, ids: Iterable[str], cause: str) -> None: ...        # non-lineage removals
    def note_granted(self, requests: tuple[Mapping[str, Any], ...], original_indexes: tuple[int, ...]) -> None: ...
    def reject(self, rejections: Iterable[LineageRejection]) -> tuple[LineageRejection, ...]: ...
    def recheck_batch(self, items: tuple[IntentTask, ...], host: LineageHost
                      ) -> tuple[tuple[IntentTask, ...], tuple[LineageRejection, ...]]: ...
    def fence_orphaned_grants(self, fence: GrantFence) -> tuple[tuple[int, GrantWithdrawal], ...]: ...
    def mark_dispatched(self, ids: Iterable[str], epoch: ExclusionEpoch) -> None: ...

def receive_decision(decision: PlannerDecision, *, round_index: int, round_input: LineageRoundInput,
                     handoff: LineageHandoff, final_ids: frozenset[str], acc: _RunAccumulator,
                     ) -> tuple[PlannerDecision, RoundAdmission]: ...              # G0

def admit_round(decision: PlannerDecision, admission: RoundAdmission, *, context_mode: str,
                expected_run_id: str, round_index: int,
                ) -> tuple[PlannerDecision, tuple[LineageRejection, ...]]: ...     # G1

# engine/permissions.py (slice D)
@dataclass(frozen=True, slots=True)
class GrantWithdrawal:
    grants: int                                 # guard entries withdrawn (run guard and proxy guard); 0 when none was live
    max_calls: int                              # sum of max_calls over those entries
    used_calls: int                             # calls consumed from them before the fence; not undone
    withdrawn_calls: int                        # max_calls - used_calls

GrantFence = Callable[[tuple[Mapping[str, Any], ...], int], GrantWithdrawal]   # (requests as presented to the gate, position)
```

None of them raises for a ref or ID problem. `admit_round` and `recheck_batch` let `LineageFault` propagate; `receive_decision` verifies nothing and cannot fault.

**Closure rule (LA).** `reject` adds the given intents to `removed` with their first code and then repeats until stable, over the original maps and over every intent of the decision that is **not yet dispatched and not already removed**: an intent whose `depends_on` names an intent removed for a lineage code gets `dependency_rejected`; an intent that owns a request together with an intent removed for a lineage code gets `shared_permission_rejected`. It returns the rejections it added. A lineage code is any `RejectionCode`. Removals noted with `note_removed` (budget, permission denial, cancellation, BOLA and XSS gates) are **seeds of knowledge, not of propagation**: they keep `reject` from skipping an intent twice and let the closure see that an owner is already gone, but they do not themselves reject a co-owner. That is the baseline behaviour (a budget-dropped intent's co-owner runs today, `types.py:1633-1636`, `engine/runtime.py:1356-1396`), and I13 keeps it; a dependent of a budget-dropped intent is still skipped by the existing executor rule (`engine/runtime.py:2426-2431`, `:2226-2229`).

**G0, receipt.** In the main loop at `engine/runtime.py:981-982`, immediately after `decision = replace(decision, round_index=round_index)` and `acc.round_index = round_index`, and **before** the `PLANNER_DECISION` emit (`:983-993`), `notify_state` (`:994`) and the cancellation test (`:996`). Nothing between the acceptance of the decision (`:968-977`) and this point emits or records an intent ID; `_model_capture.accept_decision` (`:969-974`) stores the model's own response and is outside the host-authored claim (§5.4).

1. For every intent of the accepted decision, in decision order, create its journal entry (§5.6): this assigns `entry_seq` and the attempt once, for the whole batch, before any branch can leave the round.
2. Classify each own ID under `round_input.exclusion`: fails `INTENT_ID` or repeats an ID of this decision → `id_malformed`; excluded → `id_excluded`; in `final_ids` → `id_final`. Such an entry is journaled as `rejected_id`, terminal, with the placeholder `lineage:r<round>:i<entry_seq>` as its ID. Every other entry is journaled as `received` under its own ID.
3. The **working decision** replaces the accepted one for all engine code from here on: the intents with a rejected ID are removed from `decision.intents`, and `permission_requests` is left as submitted. The submitted `permission_intents` mapping is copied unchanged into `RoundAdmission.owners`, which is private to the admission object and is the only mapping G1 closes over. The working decision carries the **public mapping** instead: the same keys and tuple lengths, and in each owner tuple, position by position, every owner string that is not the own ID of a `received` entry of this decision is replaced. An owner submitted as the ID of a `rejected_id` receipt becomes that receipt's `public_id` (the first such receipt in decision order); an owner that names no intent of the decision becomes `lineage:r<round>:q<request index>:o<position>`. Both are a constant plus host integers, neither can match `INTENT_ID`, and neither is passed to `excluded`, for the reason §3.4 gives for the placeholder. For engine code that runs before G1, a replaced owner behaves as the submitted string of a removed intent would: it equals no intent ID of the working decision, and because lengths are kept a request co-owned by a rejected and a usable intent does not look singly owned. `RoundAdmission.receipts` keeps one `Receipt` per accepted intent. G0 is the only point where the accepted decision is visible, so **every decision object the engine can record before G1 descends from the working decision** by `replace` or by narrowing and carries the public mapping or a subset of it: the immediate cancellation record `record_decision(replace(decision, intents=()))` (`:996-1007`), the completion and abort records (`:1051-1062`), the blocked-BOLA and unavailable-XSS records (`:1112`, `:1140`) and the all-denied record (`:1266`). No G0-rejected ID therefore reaches `decision.permission_intents`, `acc.decisions` or the published state (`engine/run_state.py:375-377`, `:825`).
4. The `PLANNER_DECISION` event is emitted with `intent_ids=[receipt.public_id ...]` in decision order. Immediately after it, each `rejected_id` receipt produces its skip: an `INTENT_SKIPPED` event with reason `input_unavailable`, an `IncompleteWork` with detail `prior_intent_ref:<code>`, and a `skipped_intent_ids` entry, all three under the placeholder.

Every exit after G0 therefore finds the journal populated. The immediate cancellation branch (`:996-1009`) records the working decision with no intents and with the public mapping of step 3, and skips each intent of the working decision through `note_skipped` (§5.6): the entries are `RECEIVED`, so their kind is `not_admitted`, their reason is `cancelled`, and `skipped_intent_ids`, `IncompleteWork` and the events hold the same IDs as a legacy run of the same script. The same holds for every exit between `:1010` and G1 (completion handling, the BOLA and XSS gates, the "no time left" branch at `:1322-1330`): they iterate the working decision, so a rejected ID cannot reach them and a usable one already has its receipt.

**G1, pre-permission.** In the main loop, before the first permission gate call and before the branch into permission recovery, so before `acc.record_decision` at `engine/runtime.py:1827`. Own IDs were classified at G0; G1 works on the received intents:

1. `require_round_input(admission.round_input, admission.handoff, ...)` with `executed=None` (§4.1).
2. For each received intent: `depends_on` entries must match `INTENT_ID` (`id_malformed`); then `check_prior_intent_refs`, which also renders the views. The result is stored as `checked[id] = CheckedIntent(epoch, input_binding, blocks)` for **every** received intent, with or without refs, because the own-ID exclusion check of G0 has an epoch too.
3. A request with an owner that is not a received intent of this decision (unknown, or rejected at G0) counts as having a rejected owner. Owners are read from `admission.owners`, never from `decision.permission_intents`, which since G0 holds the public mapping.
4. `reject(...)`: closure over the whole decision. Nothing is dispatched yet, so at G1 the rule is fully atomic: every request ends with all of its owners admitted or all of them rejected.
5. The decision is replaced: rejected intents removed; a request is kept only when all of its owners survive; kept requests are **reindexed densely in their original relative order**, and `permission_intents` is rewritten to the new indexes with each owner tuple unchanged. A kept request has only surviving owners, so its tuple equals the submitted one and no placeholder owner exists after G1. `RoundAdmission.owners` keeps the original indexes for diagnostics and for the fence.

Every permission step after G1 (the gate call, `request_hash`, the recovery window's `original_batch`, `request_index`, revision) sees only the reindexed decision. No approval, revision or grant is ever requested for a rejected owner. When a gate batch is committed (the main-path grant at `engine/runtime.py:464-466`, a revised grant at `:2160-2165`), the engine calls `note_granted` with the exact request tuple it presented and the original index of each position.

**G2, post-fit, before every reservation.** After each `fit_intents_to_budget` call and before the matching `acc.reserve`:

| Path | Fit | G2 placed | Reserve |
|---|---|---|---|
| main | `engine/runtime.py:1356-1361` | immediately after the fit, before `xss_workflow_issue` (`:1362`) and before `effective` is built (`:1370`) | `:1411` |
| recovery `schedule` | `:1918-1928` | after the existing `skip(item, "budget")` loop (`:1929-1930`), before `:1933` | `:1933` |

Steps:

1. `note_removed(fit.dropped, "budget")`.
2. `recheck_batch(fit.kept, host)`. Read a fresh `ExclusionState` `S`.
   - **Epoch advance: revalidate everything outstanding.** If `S.epoch != round_input.exclusion.epoch`: issue a new round input under `S`, `rebind_handoff(handoff, reissued, exclusion=S)` (which verifies it against the frozen membership and against `S` by identity, §4.1), and re-run the own-ID exclusion check and `check_prior_intent_refs` for **every outstanding intent of the decision**: received, not removed, not dispatched, whether it is in this batch or will come up in a later ready wave. Each result replaces `checked[id]` with epoch `S.epoch`.
   - **Per-intent epoch: never trust the round-level comparison.** Then, for each item of this batch, if `checked[item.id].epoch != S.epoch` the item is revalidated now, in the same way. This rule does not depend on which call replaced the round input.
   - Failures go to `reject`, which closes over all not-yet-dispatched intents of the decision. An own ID found excluded here is handled as in §5.6.
3. `fence_orphaned_grants(fence)` (below).
4. The batch that remains is the admitted batch: only it is reserved, journaled as recorded (main path) and dispatched. `mark_dispatched(ids, S.epoch)` raises `LineageContractError` when any ID's `checked` epoch differs from `S.epoch`, so a block rendered under an older epoch cannot reach an executor even if step 2 were implemented wrongly. The blocks delivered are `checked[id].blocks`. Nothing was reserved for a rejected intent, so nothing is released.

The defect this closes: with one view cache per round and one stored round epoch, G1 renders two recovery batches at E0; the epoch moves to E1 before the first wave's G2, which re-issues the input and re-checks only its own batch; the second wave then reads E1, finds it equal to the stored round epoch, and delivers its E0 views, before its own G2 and outside the R15 window. With `checked`, the second wave's views were already replaced when the first wave saw E1, and had they not been, their cached epoch E0 differs from E1 and forces the re-check. D-5c pins both, with no registration between the waves.

On the main path the whole fitted decision passes G2 at once, before any dispatch, so LA is atomic there too. In recovery, owners can come up in different ready batches (`engine/runtime.py:2218-2234`). `schedule` and the pending loop therefore first drop every item found in `admission.removed`, with the existing `skip` helper and reason `input_unavailable`. In addition, immediately after a revised grant is committed (`permission_window.commit` returning true, `:2163`) and before the first `schedule` call, the engine runs steps 2 and 3 with an empty batch, so an epoch change that happened during the review is applied to every outstanding intent, and to the grant, before any wave. Atomicity across recovery waves is established at G1 and re-established at every epoch advance, which revalidates all outstanding intents at once. The one remaining gap: if a co-owner was already dispatched in an earlier wave, it is not recalled (R16).

**Approvals already committed: the grant fence.** G2 never rewrites `decision.permission_requests`, the mapping, a recorded decision or a recorded window entry. It does act on the grant itself, because the grant is what the execution layer honours. The baseline binds a grant to an intent only when the request has exactly one mapped owner; a multi-owner grant, and every grant made through the recovery gate (which passes no mapping, `app.py:3012-3014`), gets the empty binding (`app.py:2882-2893`). For an interactive request with no bound approval among the matches, `DefaultPolicyGuard.check` admits every matching permission without an intent filter (`policy/guard.py:109-149`). Removing the owners, or the scope text that `_with_approved_http_scope` adds to a worker's instructions (guidance only, `engine/permissions.py:130-137`), therefore leaves the allowance usable by any worker whose call matches the method and URL, including an unrelated independent intent.

| Rule | Definition |
|---|---|
| When a request is orphaned | it has a committed grant (`admission.grants`), its ORIGINAL index is not in `fenced`, **every** owner in `owners[q]` is in `removed`, **none** is in `dispatched`, and at least one was removed for a lineage code |
| What the engine does | `fence(requests, position)` for that request, on the engine thread, in step 3 of G2: after the closure, before the reservation and before any worker of this batch starts. The index joins `fenced`; a second call for the same request is a no-op returning `grants == 0`. |
| What the fence does (`app.py`, slice D) | The assembly layer keeps a run-local **grant index**: inside `grant_all`, each committed approval is recorded as `(batch key, position, guard, approval_ref)`, where the batch key is the SHA-256 of the canonical JSON of the request tuple the gate received. `fence` looks up the most recently committed live entries for `(batch key, position)`, calls `revoke_permission(approval_ref)` on each guard that holds one (the run guard, and the proxy guard for the derived `http_proxy` grant of `app.py:2912-2923`), marks them dead and returns the summed `GrantWithdrawal`. "Most recent" is exact: a decision's G2 runs after its own commit and before any later gate call, on the same thread. In legacy mode the index is `None` and `grant_all` records nothing. |
| Liveness is tested where usage is incremented (`policy/guard.py`, `policy/approvals.py`) | The baseline selects and spends in separate steps. The guard copies its matches under `_permission_lock` (`policy/guard.py:116-139`), releases it, and `_consume_read_permission` later spends from that copy under a second acquisition (`:168-170`, `:222-245`). The ledger builds `matches` while holding no lock (`policy/approvals.py:145-164`) and takes `_lock` only for the spending loop (`:172-188`). A withdrawal that completes between the two steps would otherwise be followed by a spend of the withdrawn ref. Rule, for both: **inside the critical section that increments a usage counter, before the increment, each candidate is tested for liveness against the collection as it is at that moment, and a candidate that is not live is skipped.** Live means that an entry with the candidate's `approval_ref` is present in `_http_permissions` (guard, under `_permission_lock`, counter `_permission_used`), respectively in `_approvals` (ledger, under `_lock`, counter `_used`). In `_consume_read_permission` the filter is the first statement under the lock, before the expiry filter; in `ApprovalLedger.check` it is the first test inside the loop at `:176`. When candidates had been selected and none is live at the spend, the guard returns its existing missing-grant denial (rule `permission`, code `PERMISSION_NOT_GRANTED`, the text of `:216-220`) and the ledger its existing no-record denial (`APPROVAL_RECORD_MISSING`, `:165-171`); no counter moves. At the baseline both collections only grow (`policy/guard.py:89`, `policy/approvals.py:98`) and in legacy mode nothing calls a revoke method, so there the filter removes nothing and both methods return what they return at `298520b` (I1). |
| What revocation means (`policy/guard.py`, `policy/approvals.py`) | `DefaultPolicyGuard.revoke_permission(approval_ref) -> tuple[int, int]` does its guard-side work in **one** acquisition of `_permission_lock`, the lock `_consume_read_permission` increments under: it removes every entry with that ref from `_http_permissions`, removes its `_permission_intents` binding, and reads `_permission_used.get(approval_ref, 0)`. It then releases that lock and calls `ApprovalLedger.revoke(approval_ref) -> tuple[int, int]`, which in **one** acquisition of the ledger's `_lock`, the lock `check` increments under, removes an approval that was added through `grant` during this run (never one configured in `PolicyConfig.approvals`) and reads `_used.get(approval_ref, 0)`. The two locks are never nested, as in `check` today. **Ordering.** For each counter, the removal and the final usage read are one critical section, and every spend tests liveness inside a critical section of the same lock. A spend of that ref is therefore either complete before the removal, and included in the value read, or it runs after the removal and is refused. The value read is the final usage: no check that selected the ref earlier can raise it afterwards. A mutating spend that lands after the guard-side section and before the ledger-side one precedes the ledger's removal and is in the ledger's read. `revoke_permission` returns after both sections with `(max_calls, used)`: `max_calls` summed over the removed guard entries, `used` the sum of the two reads. An approval names one tool and a `ToolSpec` is either mutating or not (`types.py:267`); a non-mutating call spends from the guard counter (`policy/guard.py:168-170`) and a mutating one from the ledger counter (`:154-156`), so one of the two reads is 0. The counters are kept, so nothing can resurrect the allowance. Unknown or already revoked ref: `(0, 0)`, no change. The fence returns only after `revoke_permission` has returned on every guard that held the ref. |
| What a worker then observes | Exactly what it would observe had the request never been approved: for an interactive tool under `require_http_permissions`, the existing denial `PERMISSION_NOT_GRANTED` (or the existing code of another grant that matches by its own rules); for a mutating call that reaches the ledger, the ledger's existing denial for a call with no approval; `has_available_approval` is false. A check that had already selected the grant when the fence ran and reaches its spend afterwards is refused at the spend with the same existing codes (the liveness row above) and leaves usage unchanged. **No new denial code, event type or skip reason string.** |
| Audit | The `INTENT_SKIPPED` event of the first rejected owner, in decision order, of each fenced request gains `permission_fenced=[[request_index, withdrawn_calls, used_calls]]`, with the reindexed request index the gate saw. No approval ref and no URL is added. The field is absent when nothing was fenced. |
| What is not changed | A request with **some** owners removed keeps serving the owners that run; as in the baseline, its empty binding also lets other matching workers draw on it (R18). A request whose owners were all removed for non-lineage causes only (budget, denial, cancellation) is not fenced: that is baseline behaviour and I13 keeps it. Calls consumed before the fence are counted in `used_calls` and not undone. |

On the main path no worker of the round is running between the commit and G2, so `used_calls == 0` and `withdrawn_calls == max_calls`. In recovery the fence runs at the commit-time step above and again at each wave's G2; a worker that was already running may have drawn on an unbound grant between its commit and the fence, which `used_calls` reports (R18). On a `LineageFault` at G1 or G2, every committed grant of the decision with no dispatched owner is fenced before the run ends.

**What a rejection produces**, at either gate: an `INTENT_SKIPPED` event with the existing reason string `input_unavailable`; an `IncompleteWork` with reason `input_unavailable` and detail `prior_intent_ref:<first code>`; a journal transition (§5.6). The event, the `IncompleteWork` and `skipped_intent_ids` carry the intent ID or, for an own-ID code at G0 and for `id_excluded` found at G2, the placeholder (§5.4, §5.6). No new `EngineEventType` and no new skip reason string. `INTENT_SCHEDULED` (`engine/runtime.py:2511-2521`) gains `prior_intent_refs=[...]` only when the tuple is non-empty.

**All intents rejected.**

| Where | Behaviour |
|---|---|
| G1 leaves no intent | `acc.record_decision(replace(decision, intents=()))`, one more consecutive rejected-only decision, `continue` to the next planner round; at two in a row the run ends as an incomplete planner completion. This is the existing pattern for blocked BOLA decisions (`engine/runtime.py:1110-1121`), with its own counter. |
| main-path G2 leaves no intent although `fit.kept` was non-empty | `effective` is recorded once, with no intents (`:1370-1371`); then the same rejected-only branch, instead of the budget stop at `:1397-1406` |
| recovery G2 leaves a wave empty | `schedule` returns `None`, as it does for an empty fit. **No further decision is recorded**: the original decision was recorded at `:1827` and stays as it is. The rejected items are `unstarted` skips. The function's existing return logic (`:2252-2278`) decides the stop reason; with nothing completed it returns `MAX_ROUNDS` "original work unfinished" as today. The rejected-only counter is not touched. |

**`LineageFault` in the engine.** The actual fault is preserved at every site; the engine never replaces a faulty input by `None`, because the next verifier would then report `missing` for what was a `policy`, `assurance`, `membership` or `binding` fault. **At the handoff** (seal, issue or `freeze_handoff` raising before a `decide`): the planner is **not called**; the run ends with `RunLifecycleStatus.FAILED`, `EngineStopReason.PLANNER_ERROR` and `final_error = "intent lineage context unavailable: <fault>"`, the same status, stop reason and text the planner-error path produces, with the fault that was found. Before `finalize` (the post-loop seal, issue or `freeze_handoff` failing): lineage is unavailable for finalize, the fault is recorded under its actual name in the run's final error, and settlement is not altered (§5.6). `missing` is reported only when no input object exists at all, for example a planner invoked directly in lineage mode with no `intent_context` or no `lineage_handoff`. **At G1 or G2**: every intent of the decision that is not yet dispatched is journaled as skipped with reason `input_unavailable`, orphaned grants are fenced, nothing more is dispatched, and the run ends with the same status, stop reason and text. No new stop reason string.

**All three execution paths use `admission.checked[id].blocks`.** Today the sites build prerequisites under different conditions: the unordered main path only for `item.discovery_ids` (`engine/runtime.py:1437-1441`), the recovery path and the ordered executor for `item.depends_on or item.discovery_ids` (`:1953-1959`, `:2458-2461`). v5 adds one helper, `merge_prerequisites(existing, views)`, called at all three, which appends the views after the existing blocks; the unordered path's condition becomes `item.discovery_ids or admission.checked[item.id].blocks`.

### 5.6 Journal identity, dispositions and `seal_round`

**Journal.** In lineage mode `_RunAccumulator` owns one append-only list, guarded by its own lock. In legacy mode it is `None` and the methods below do only what the call sites do today.

```python
# engine/run_state.py (slice D)
class EntryState(StrEnum):               # journal-only, never emitted
    REJECTED_ID = "rejected_id"          # terminal; no attempt, no record
    RECEIVED = "received"
    RECORDED = "recorded"                # part of a decision passed to record_decision
    DISPATCHED = "dispatched"            # the worker call was started
    EXECUTED = "executed"                # terminal
    SKIPPED = "skipped"                  # terminal

@dataclass(slots=True)
class LineageJournalEntry:
    round_index: int
    entry_seq: int                       # position among this round's entries; assigned once, never reused
    intent_id: str                       # the placeholder for REJECTED_ID
    attempt: int                         # 0 for REJECTED_ID; else 1 + earlier non-REJECTED_ID entries with this ID
    task: IntentTask | None              # the effective task; replaced by the fitted task at dispatch
    state: EntryState
    skip_kind: SkipKind
    reason_code: str
    summary_index: int                   # index into acc.summaries, or -1
    id_suppressed: bool                  # set once, at G2, when a received ID is found excluded; public outputs then use the placeholder
```

| Method | Called from | Effect |
|---|---|---|
| `note_received(task, round)` / `note_rejected_id(index, round, code)` | **G0** (§5.5), for the whole accepted batch, before the `PLANNER_DECISION` event and before any exit | creates the entry, assigns `entry_seq` and `attempt` |
| inside `record_decision` | every existing call | entries of that round whose ID is in `decision.intents` and whose state is `RECEIVED` become `RECORDED` |
| `note_dispatched(intent_id, task)` | `run_one`, after its two early returns (`engine/runtime.py:2541-2556`), where `active_intent_ids` is updated (`:2558-2559`) | `RECORDED → DISPATCHED`; stores the fitted, harness-stamped task |
| `note_executed(intent_id, summary_index)` | next to the single `record_summary` call (`:2721`) | `→ EXECUTED` |
| `note_skipped(intent_id, round, reason_code)` | replaces each of the eleven `acc.skipped_intent_ids.append` calls (`:712, 999, 1100, 1131, 1241, 1292, 1327, 1389, 1862, 2400, 2701`) | performs the same append, then `→ SKIPPED` with the skip kind **derived from the state the entry had**: `RECEIVED → not_admitted`, `RECORDED → unstarted`, `DISPATCHED → no_artifact` |
| `settle(through_round, cancelled)` | first step of `seal_round` | every entry of a round `<= through_round` that is not terminal becomes `SKIPPED`, kind by the same derivation, reason `cancelled` when the token is cancelled, else `unsettled`. It writes no canonical state (I13): no `skipped_intent_ids`, no `IncompleteWork`, no event. |

Deriving the kind from the state, instead of from the call site, is what separates the cases that reach `engine/runtime.py:2690-2702` with no artifact:

| Case | Baseline code | State reached | Kind |
|---|---|---|---|
| `run_one` returned before starting: capture failed, cancelled, abort after a worker failure | `:2542-2550` | `RECORDED` | `unstarted` |
| `run_one` returned before starting: no time left | `:2551-2556` | `RECORDED` | `unstarted` |
| queued future cancelled at shutdown, never run | `:2671-2681` | `RECORDED` | `unstarted` |
| worker started and raised, or was abandoned on timeout | `:2633`, `:2672-2675` | `DISPATCHED` | `no_artifact` |

The other sites follow the same rule without a table: a skip before the decision is recorded (`:712, 999, 1100, 1131, 1241, 1292, 1327, 1389`, and G1 and main-path G2 rejections) finds the entry `RECEIVED`, so `not_admitted` and the ID stays reusable; a skip by the recovery helper (`:1862`) or the ordered executor's helper (`:2400`) finds it `RECORDED`, so `unstarted` and the ID is final. This agrees with the baseline reuse check, which treats exactly the recorded IDs as used.

The reason code is a member of the closed set `{budget, cancelled, timeout, skipped, worker_error, input_unavailable, permission_denied, bola_candidate_route_mismatch, xss_chain_unavailable, xss_workflow_replanned, unsettled}`; anything else is stored as `other`. At `:2701` it is the `code` variable of `:2692-2700`, never the `reason` text, so the exception text built at `:2633` never reaches the journal.

**Retry disposition of an unusable ID (classified at G0).** A proposal whose own ID is final, malformed or excluded **when the decision is received** gets a `rejected_id` entry: it has an `entry_seq`, the placeholder as its ID, attempt 0, and **no record**. It therefore cannot collide with, increment, or conflict with the attempts of the ID it tried to reuse, and the store's finality rule is never asked to accept it. It is visible in the event log, in `skipped_intent_ids` and in `incomplete_work` under the placeholder. `rejected_id` is assigned at G0 and nowhere else. A proposal dropped by planner salvage never reaches the engine and has no entry.

**An ID that was legal at G0 and is excluded before G2.** Its entry already has a real receipt and attempt, and recovery may already have recorded it. There is one rule for the main path and for recovery:

| Aspect | Rule |
|---|---|
| Journal identity | unchanged: the same `(round_index, entry_seq)`, the same internal `intent_id`, the same `attempt`. The entry is **not** converted to `rejected_id` and its attempt is not reset to 0; an attempt once assigned is never rewritten (I10). |
| Transition | `id_suppressed = True` (set once; a second G2 finding it again changes nothing), then `note_skipped` with reason `input_unavailable`. `LineageRejection(stage="g2", codes=((-1, id_excluded),))` with the placeholder as `intent_id`. Its dependents and permission co-owners follow by the closure rule under their own, usable IDs. |
| Internal finality | derived from the state reached, as for every skip: on the **main path** the entry is `RECEIVED` (G2 precedes `record_decision`), so `not_admitted`, and the attempt is non-final; in **recovery** the entry is `RECORDED` (`:1827`), so `unstarted`, and the attempt is final. Either way the ID cannot run again in this run: exclusion is monotone, so any later proposal of it is classified `id_excluded` at G0 and gets its own `rejected_id` entry. |
| Public representation | the placeholder `lineage:r<round>:i<entry_seq>`, a pure function of the journal identity, in the `INTENT_SKIPPED` event, the `IncompleteWork` row, `skipped_intent_ids` and any `planner_intents_salvaged` field. At seal the record is built under a state in which its required `intent_id` is excluded, so by §3.4 it is a **tombstone**: card `id: ""`, `end: "redacted"`, `suppressed: 1`, with the stored `round`, `attempt`, `visibility` (`skipped`) and skip kind. The ledger keeps its cardinality and order. A ref to it answers `producer_redacted`. |
| Second seal | `check_identity` finds `(round_index, entry_seq)` stored with equal sealed scalars `(intent_id, attempt, worker_run_id = "", skip_kind)`: nothing is rebuilt, 0 appended, no event is emitted again, and the placeholder is the same string. A later seal under a later epoch cannot conflict, because the comparison uses the sealed scalars. |
| Stated limit | on both paths the `PLANNER_DECISION` event emitted at G0 preceded the registration and lists the ID in `intent_ids`; in recovery the decision recorded at `:1827` also preceded it and still contains the ID. Neither the event log nor a recorded decision is rewritten (R19) |

**Order.** Ledger order is `(round_index, entry_seq)`: rounds in order, and inside a round the order in which the engine received the intents, which is decision order. It does not depend on worker completion order or on which executor ran the intent.

**Operation.**

```python
# engine/lineage.py
def seal_round(store: IntentContextStore, acc: _RunAccumulator, *, through_round: int,
               host: LineageHost, known_secrets: tuple[str, ...], cancelled: bool) -> int: ...
```

1. `acc.settle(through_round, cancelled)`.
2. Read one `ExclusionState`. It is the only state this call uses.
3. For every record-bearing entry with `round_index <= through_round`, in ledger order: call `store.check_identity` with the entry's four identity scalars; if the identity is stored, nothing is rebuilt (a mismatch raises `IntentContextConflict`); otherwise build its record under the state of step 2.
4. `store.append_sealed(batch, state.epoch)`, atomically. Return the number appended.

Properties: a second call with unchanged history appends nothing and leaves every attempt number as assigned at receipt; a later registration cannot make it conflict, because stored entries are not rebuilt; a builder exception in step 3 leaves the store unchanged, and the next call builds the same entries again from the same journal; a changed identity scalar for a stored entry raises `IntentContextConflict`.

**Reconciliation.** After step 1 the journal satisfies, and `seal_round` asserts: every entry of a round `<= through_round` is terminal, and the multiset of entries per round equals the intents of the decision the engine **accepted and received at G0** for that round (`RoundAdmission.receipts`), not what later reached G1. Because G0 precedes every branch, a cancellation between decision acceptance and G1 cannot leave both sides empty while the baseline has skipped work: the receipts exist, the cancellation branch skips them through `note_skipped`, and D-2b compares the result with a list fixed in the fixture. The membership the engine freezes into the handoff (§4.1) is derived from the journal, not from the store.

**Call sites.**

| Site | Covers |
|---|---|
| top of each loop iteration, before `acc.build_state()` (`engine/runtime.py:788`), `through_round = round_index - 1` | every `continue`: planner error recovery, XSS replan (`:1367-1368`), rejected-only decisions, normal completion of a round |
| once after the loop, before `acc.review_required_work` (`:1569-1570`), `through_round = acc.round_index` | every `break` and every return of the permission-recovery function into the loop, including its cancellation returns at `:2200` and **`:2234-2236`**, where later dependents are still pending with no skip and no summary; `settle` gives each of them an `unstarted` entry with reason `cancelled` |
| first statement of `_finalize_synthesis` (`:2280`) | finalize; a no-op after the previous site |

The second site runs whether or not finalize runs. A conflict or a fault after a seal is handled as a `LineageFault` at the handoff (§5.5). After the loop a seal failure makes the lineage unavailable for finalize and is recorded in the run's final error; it does not alter settlement.

**Resumed or non-empty state (R9).** A store is created only when `acc` has no decision, summary or skip. If lineage mode starts on a non-empty accumulator the engine raises `LineageContractError("lineage unavailable on resumed state")`. Nothing is reconstructed from an archive.

## 6. Planner projection

### 6.1 Key order, serializer and the prefix property

The planner payload is serialized by the existing code paths and nothing else: `json.dumps(payload, ensure_ascii=False)` with default separators when there is no budget (`planner/iterative.py:1235`, `:1611`) and `context_compaction._json_text`, the same call, when there is one (`context_compaction.py:117-118`).

The legacy payload is built first, exactly as today. The lineage transform is then an order-preserving splice: the key `prior_summaries` is replaced, at its position, by the nine-key **lineage segment**; `executed_intent_ids` and `prior_summaries_guidance` are deleted; every other key keeps its value and position (`oracle_guidance` keeps its key and position and is loaded from the lineage file, §6.6).

Decide, top-level order in lineage mode:

```text
 1. objective, required_work?, scope, metadata, document_inputs, configured_credential_ids?   unchanged; run-invariant
 2. intent_lineage_guidance          string, static file                                       run-invariant
 3. intent_ledger_schema             1                                                         run-invariant
 4. intent_ledger                    [card | rollup row, ...] in ledger order                  append-only  <- I9 ends here
 5. intent_ledger_total              int
 6. lineage_unresolved               object, section 6.4
 7. pinned_facts                     object, section 6.4
 8. active_intent_contexts           [overlay record, ...] in ledger order
 9. active_intent_contexts_total     int
10. active_intent_contexts_omitted   {"o4":n,"o3":n,"o1_latest":n,"o1_older":n,"o2":n,"detail_trimmed":n}
11. prior_decisions, findings, round_index, remaining_budgets and every later legacy key     unchanged
```

`prior_summaries` sits immediately after the run-invariant fields in the baseline for exactly this reason (comment at `planner/iterative.py:1104-1107`), so the splice puts `intent_ledger` in the same place. **No round-varying value precedes `intent_ledger`**: its total, every other count and every registry follow it. Because `json.dumps` writes a dict in insertion order, the whole serialized user message of round `r`, cut immediately before the `]` that closes `intent_ledger`, is a byte prefix of the message of round `r+1` whenever round `r+1` only appended cards. That is I9, now a statement about the request, not about an array in isolation. It stops holding for a run after a ledger rollup (§7) or an exclusion re-projection (§3.4), and it says nothing about `prior_decisions`, which also only grows but lies after the first varying byte.

Finalize: the baseline order is `objective, scope, metadata, mode, remaining_steps, prior_summaries, discovered_assets, findings, incomplete_work, required_work?, required_work_status?` (`planner/iterative.py:1594-1607`). The same splice applies at `prior_summaries`; the segment is the same except that `pinned_facts` has no `accounts*` key. Finalize is one request, so no prefix claim is made for it.

### 6.2 Cards, caps and bounds

Ledger card, every key always present, in this order (exact bytes in §6.7):

`id, attempt, round, profile, worker, label, subject, end, clean, vis, skip, outcomes, outcomes_omitted, blockers, blockers_omitted, txn, evidence, discoveries, discovery_count, parents, parents_omitted, suppressed`

Card outcome order: host-produced before model-produced, then FAIL, REVIEW, PASS, then `finding_index`. A card blocker is `[class, code]`; a parent is `[edge kind, target ID]`. A rollup row (§7) is `{"rollup": true, "rounds": [lo, hi], "count": n, "end_counts": {...}, "fail": n, "review": n, "not_clean": n, "skipped": n, "redacted": n}` with at most 12 keys in `end_counts` and the rest summed under `other`.

Bounds on every lineage-owned value. Strings are UTF-8 bytes; all pattern-bound strings are ASCII.

| Value | Bound | Over the bound |
|---|---|---|
| any integer: counts, totals, `round`, `attempt`, `entry_seq`, per-row counts | `int`, not `bool`, `0..9_999_999`, rendered as a JSON integer of at most 7 digits | the constructor raises `LineageContractError`; sealing fails and lineage becomes unavailable (fail closed). No count saturates, because a saturated count would break `kept + folded + omitted = total`. |
| intent ID | 64, `INTENT_ID` | rejected |
| `profile` | 64, `PROFILE_TOKEN` | the record is built as `PRIVATE_DOCUMENT` with profile `other` |
| `worker`, pointer ID, pointer owner, discovery ID | 128, `SAFE_TOKEN` | pointer or discovery dropped and counted; a record whose own `worker_run_id` fails becomes a tombstone |
| parent edge target | 64, `INTENT_ID` | edge dropped and counted |
| `label` | 240, control characters removed first | cut on a character boundary |
| `subject` (`scheme://host[:port]/path`; no query, fragment or userinfo) | 200 | `""`, `suppressed += 1` (a cut URL would name another resource) |
| `end` | 48 | built from enums and the closed reason set; cannot exceed |
| `check` | 48, `CHECK_TOKEN` | `"other"` |
| `reason_code`, blocker code | 64, `REASON_TOKEN` | `"other"` |
| `verdict`, `assurance_tier`, `producer_kind`, blocker class, account state | enum members | rejected |
| `detail_text` | 4,096 | cut, `detail_omitted_bytes` exact |
| account `origin` / alias | 200 / 64 | row omitted and counted |
| required-work ID | 64, ASCII `[A-Za-z0-9_-]{1,64}`: already enforced on the spec by `normalize_required_work` (`types.py:928-943`); lineage re-checks with `INTENT_ID.match` | entry not emitted, counted |
| guidance and retry texts | static files and constants | not data |

Capped lists and the key that accounts for what was left out. A list not in this table is complete by construction (`granted`, `active_by`, a blocker row's class).

| List | Cap | Count keys | Identity |
|---|---|---|---|
| `intent_ledger` | none before compaction | `intent_ledger_total` | cards + sum of rollup `count` = total |
| card `outcomes` | 8 | `outcomes_omitted` | |
| card `blockers` | 3 | `blockers_omitted` | |
| card `discoveries` | 6 | `discovery_count` (total) | |
| card `parents` | 12 | `parents_omitted` | |
| overlay / view `outcomes` | 16 | `outcomes_omitted` | |
| overlay / view `pointers` | 16 + 12 + 10 by kind | `pointers_omitted` per kind | |
| `active_intent_contexts` | 16 records, 48 KiB | `_total`, `_omitted` (five drop keys) | kept + sum of drop keys = total |
| `accounts` | 32 | `accounts_total`, `accounts_omitted_count` | kept + omitted = total |
| `test_matrix` | 150 rows, plain + fold | `test_matrix_total`, `test_matrix_omitted_count` | plain + sum of fold `count` + omitted = total |
| `blockers` | 40 | `blockers_total`, `blockers_omitted_count` | kept + omitted = total |
| blocker row `intent_ids` | 3 | the row's `count` (total) | |
| `open_required_work` | 32 | `open_required_work_total`, `open_required_work_omitted` | kept + omitted = total |
| rollup `end_counts` | 12 keys | `other` | sum = rollup `count` |

### 6.3 Overlay: membership and one drop order

A record of round `s` is an overlay candidate when planning round `r` if a rule holds. Records with visibility `SKIPPED` or `PRIVATE_DOCUMENT`, and tombstones, are never candidates; their card is the whole record.

| Rule | Condition |
|---|---|
| O4 required work | the intent ID is listed under a required-work entry that is still open. "Open" is the planner's existing computation (`_required_work_status`, `planner/iterative.py:1521-1537`), passed to the payload builder by slice A. It is not derived from the card's `clean` flag. |
| O3 retryable, unresolved | `end ∈ {max_steps, max_tool_calls, output_truncated, timeout, model_error}`, or the card's `error_code` is `tool_errors`; and `r - s <= 4`; and no later record with the same non-empty `subject` and the same `profile` ran and ended clean. A later skipped or failed attempt does not resolve it. |
| O1 recency | `s >= r - 3` |
| O2 referenced | named in `depends_on ∪ prior_intent_refs` of a candidate by O4, O3 or O1 (one hop) |

O3 reads records only; v3's use of `state.incomplete_work` here is removed, so the overlay has no direct input besides the open-work set. "Same subject and profile" is a presentation grouping (R8).

Each candidate has one rank, the first row that applies; `active_by` on the wire lists every rule that holds.

| Rank | Class | Drop key |
|---|---|---|
| 1 | O4 | `o4` (dropped last) |
| 2 | O3 | `o3` |
| 3 | O1 with `s = r - 1` | `o1_latest` |
| 4 | O1, older | `o1_older` |
| 5 | O2 only | `o2` (dropped first) |

Selection: sort candidates by `(rank, round descending, entry_seq descending)`, a total order, and keep the first 16. Then, while the serialization exceeds 48 KiB: cut `detail_text` to 1,200 characters and then to empty, walking the kept records from the worst rank upward (each cut counted in `detail_trimmed`); if it still exceeds, drop the last kept record in that order and repeat. Emit in ledger order. `active_intent_contexts_total = kept + sum of the five drop keys`.

Overlay record keys, always present, in order: `id, attempt, round, profile, worker, active_by, end, clean, vis, outcomes, outcomes_omitted, outcomes_available, pointers, pointers_omitted, detail_text, detail_omitted_bytes, error_code`. Outcomes and pointers use the row forms of §4.4; `pointers_omitted` is an object with the three kinds.

### 6.4 `lineage_unresolved` and `pinned_facts`

```text
lineage_unresolved: {incomplete_intent_count, open_required_work, open_required_work_total, open_required_work_omitted}
pinned_facts (decide):   {accounts_available, accounts, accounts_total, accounts_omitted_count,
                          test_matrix_available, test_matrix, test_matrix_total, test_matrix_omitted_count,
                          blockers_available, blockers, blockers_total, blockers_omitted_count}
pinned_facts (finalize): the same without the four accounts keys
```

**`lineage_unresolved`.** `incomplete_intent_count` is the number of records with `skip_kind != ""` or `error_code != ""`. `open_required_work` holds at most 32 pairs `[work_id, listed_intent_count]` in the order of `spec.required_work`; an excluded entry (§3.4) or one beyond 32 is counted in `open_required_work_omitted`; `open_required_work_total` is exact. Worst case: 32 pairs of at most 77 bytes plus separators and keys, under 2,700 bytes. No compaction step removes the object, and if the payload cannot fit with it the round fails closed with the existing error.

**Accounts.** Row `{origin, account, state}`. `AuthContextStore.account_lease_states(run_id, origins)` canonicalises and de-duplicates the origins with `canonical_http_origin`, takes the store lock once, and for every `(run_id, origin, account)` key of `_account_contexts` in those origins returns one state:

| Host condition (fields of `tools/auth.py:100-112`) | State |
|---|---|
| bound context missing from `_contexts`, or the binding was removed by `release_unpublished_worker_logins` (`:352-380`) | not returned |
| `invalidated` | `invalidated` |
| not invalidated, `observed_principal_id` empty: bound by `finish_account_login` (`:331-350`), identity never published | `unpublished` |
| observed, `verified_until > now` (what `verified_accounts` lists, `:484-500`) | `lease_fresh` |
| observed, lease expired, `revalidation_pending` | `revalidation_pending` |
| observed, lease expired, not pending (what `revalidation_candidate` accepts, `:502-516`) | `needs_revalidate` |

```python
def collect_account_states(host: LineageHost, run_id: str, round_index: int, origins: Sequence[str],
                           exclusion: ExclusionState) -> AccountStates | None:
    """None when the host has no account reader for this run. Rows sorted by (origin, account), capped at MAX_ACCOUNT_ROWS;
    total is what the host returned; omitted_count covers the cap, the exclusion rule and the size rule."""
```

The engine calls it immediately before each `decide`, with that round's index and exclusion state, and passes the result to `issue_round_input`, which binds it (§3.5). The rows exist only in that round's payload: not stored, not carried forward, not in any card, record or view. The host itself is mandatory in lineage mode (§3.4); when it has no account reader for the run: `accounts_available: false`, `accounts: []`, both counts 0. `login_results` and `account_ref` are not read. The rows are a scheduling signal only.

**`test_matrix`: one cap.** Source rows: the latest outcome per key `(subject, check, profile)` over non-tombstone records. `test_matrix_total` is the number of source rows. Plain row: `{subject, check, profile, verdict, reason_code, assurance_tier, intent_id, round, attempts}`, where `attempts` counts the records with an outcome for that key. Fold row: `{"fold": true, "verdict", "profile", "count"}`.

- **Rank** of plain rows, a total order: verdict FAIL, REVIEW, PASS; then `round` descending; then `subject`, `check`, `profile` ascending by bytes. The key is unique, so there are no ties.
- **Projection with caps `(P, F)`**, where `P + F <= 150`: if `total <= P + F`, every row is plain and there is no fold row. Otherwise keep the first `P` rows by rank as plain rows; group the rest by `(verdict, profile)`; order the groups by verdict rank and then `profile` ascending by bytes (count-free, so equal counts cannot tie); the first `F` groups become fold rows with `count` = group size; rows of the remaining groups are added to `test_matrix_omitted_count`. The normal projection uses `(130, 20)`.
- **Emitted order**: plain rows by rank, then fold rows in group order. Always `len(plain) + len(fold) <= P + F <= 150` and `len(plain) + sum(fold.count) + omitted = total`.
- **Re-folding an already projected list** to smaller caps `(P', F')` (§7): plain rows beyond `P'` leave in reverse rank order; each joins the fold row of its `(verdict, profile)`, creating it if absent, `count += 1`. Then, if there are more than `F'` fold rows, the fold rows beyond `F'` in group order are removed and their `count` values added to `test_matrix_omitted_count`. A fold row is never split, and a count once added to the omitted count stays there. Every source row is therefore counted exactly once, in exactly one of plain, fold or omitted, after any number of projections; `test_matrix_total` is never rewritten.

Examples the tests pin: 100 FAIL and 100 REVIEW under one profile give 130 plain rows (100 FAIL, the 30 newest REVIEW), one fold row `REVIEW` with count 70, omitted 0, 131 rows. 200 FAIL under one profile give 130 plain rows and one fold row `FAIL` with count 70. At most 7 × 3 = 21 `(verdict, profile)` groups exist, because only the seven sharing profiles (§3.2) produce outcomes. A 200-row fixture whose 70 lowest-ranked rows fall into all 21 groups (7 FAIL rows, one per profile; 28 REVIEW rows, four per profile; 35 PASS rows, five per profile) gives 130 plain rows, 20 fold rows whose counts sum to 65, and the 5 rows of the one remaining group, `(PASS, xss_proof)`, in the omitted count: 150 rows, 130 + 65 + 5 = 200.

**`blockers`: classes, triggers, codes and retry texts.** These five classes are the complete v1 set. Each is derived from one record's own data, when the record is built; the registry aggregates card blockers and reads no other input.

| Class | Trigger in the record | `code` | Fixed `retry` text |
|---|---|---|---|
| `policy_blocked` | a tool activity with `ToolStatus.BLOCKED` | the activity's `tool_name` when it matches `REASON_TOKEN`, else `other` | `different tool or in-scope target` |
| `permission_denied` | a skipped record with reason code `permission_denied` | `permission_denied` | `narrower request only` |
| `waf` | an emitted outcome whose `reason_code` starts with `BLOCKED_BY_WAF` | that `reason_code` | `none in this run for the same subject and check` |
| `baseline_unreachable` | an emitted outcome whose `reason_code` contains `BASELINE_UNREACHABLE`, `BASELINE_BLOCKED` or `BASELINE_NOT_REPRODUCED` | that `reason_code` | `a new baseline under a current context` |
| `tool_unavailable` | a tool activity with `ToolStatus.UNKNOWN_TOOL` (code `unknown_tool`), or a skipped record with reason code `input_unavailable` (code `input_unavailable`) | as stated | `a different profile, or valid inputs` |

Registry row: `{scope, class, code, count, first_round, last_round, intent_ids, retry}`. `scope` is the card's `subject` (possibly `""`); rows group by `(scope, class, code)`; `count` is the number of contributing records; `intent_ids` are the at most three newest contributing IDs. Order, a total order: `last_round` descending, then class in the table's order, then `code`, then `scope` ascending by bytes. At most 40 rows; `blockers_total` is the number of groups. Private records and tombstones contribute nothing.

**No assurance policy.** The two availability flags are `round_input.assurance_policy_present`, read from the verified round input and from nothing else: not from `policy_id` (which names the disclosure grants and is the same with or without assurance), not from record flags (an empty history has none), not from the legacy payload. The same bit is used on decide and on finalize. When it is false: `test_matrix_available: false` and `blockers_available: false`; `test_matrix: []`, `blockers: []`; all four totals and omitted counts are 0; every card has `outcomes: []`, `outcomes_omitted: 0`, `blockers: []`, `blockers_omitted: 0`. This holds for **all five blocker classes**, including `permission_denied`, `policy_blocked` and `tool_unavailable`, which do not read outcomes: without a policy the lineage keys make no assessed or derived statement about why work did not finish. The planner still receives the unassessed facts where it received them before: `incomplete_work`, unchanged.

### 6.5 `findings` and `incomplete_work` stay as they are

`build_decision_messages` and `build_finalize_messages` put `_planner_findings(state.findings)` under `findings` (`planner/iterative.py:1119`, `:1602`) and `to_jsonable(state.incomplete_work)` under `incomplete_work` (`:1163`, `:1603`). In lineage mode both keys are **unchanged**: same content, same position, same compaction. `findings` are the workers' own proposals; `incomplete_work` is the engine's canonical list. Neither is part of the lineage projection, neither is filtered by the no-policy rule, and v5 does not claim the planner payload as a whole is finalized.

The claim is I6: no lineage-owned key and no worker view contains an outcome row that did not come from a finalized, assessed occurrence, or any blocker row without a policy. The lineage guidance tells the planner that `findings` are unassessed proposals and `pinned_facts.test_matrix` is the assessed view. Settlement, judge inputs and accepted evidence read none of these keys.

### 6.6 Prompt contract per mode

The baseline prompts name the keys lineage mode removes (`prompts/planner/iterative_system.md:11`, `:14`, `:21`; `required_work_terminal.md:1`; the retry text at `planner/planning.py:1511-1512`) and ask for an auth context ID in two places: `prompts/planner/oracle_guidance.md:3` and the `pentest_oracle` selection card, `profiles/workers/pentest_oracle.json:11` ("…and an auth_context_id when the call needed a session"). The card reaches the planner inside the decision schema: `planner_profile_field` embeds every card in `x-available_profiles` with the instruction to meet prerequisites (`worker_profiles.py:515-533`), and the schema is embedded in the system prompt (`planner/iterative.py:869-882`). An instruction in one trusted message cannot be reliably overridden by another, so each is replaced at its source in lineage mode and left byte-identical in legacy mode.

| Legacy source | Lineage source | Difference |
|---|---|---|
| `planner/iterative_system.md` | `planner/iterative_system_lineage.md` | lines 11, 14, 21 name `intent_ledger`, `active_intent_contexts`, `lineage_unresolved`; untrusted-data list updated |
| `planner/required_work_terminal.md` | `planner/required_work_terminal_lineage.md` | points to `lineage_unresolved.open_required_work` and the overlay record's `end` and `error_code` |
| `planner/oracle_guidance.md` | `planner/oracle_guidance_lineage.md` | bullet 3: "…the kind, and the account alias from pinned_facts.accounts when the baseline used a session. Never write an auth context ID." |
| `pentest_oracle` card `prerequisites` (profile JSON) | **override in the lineage decision schema** | `lineage_profile_card_overrides()` (slice B) returns `{"pentest_oracle": {"prerequisites": "A recorded normal HTTP call containing the parameter (baseline_call_id), the parameter name and location, an oracle kind enabled for this run, and, when the call needed a session, the account alias listed in pinned_facts.accounts. The worker obtains the session with auth_context_handoff; do not write an auth context ID."}}`. `decision_schema(..., context_mode="intent_lineage")` (slice A) applies it to the matching `x-available_profiles` entry after `planner_profile_field` returns. `x-capability-digest` is unchanged: it identifies the capability snapshot, which is the same. |
| retry message text | lineage variant | "…that do not appear in prior_decisions or intent_ledger." |
| — | `planner/intent_lineage_guidance.md` | static: how to read the ledger, `active_by`, `attempt`, `suppressed`, `redacted`; how to use `prior_intent_refs`; pointers are selectors and what the worker must check (§4.3); `findings` versus `test_matrix`; accounts are a scheduling hint |

The profile JSON is not edited, because its text is part of the legacy system prompt (I1). The `pentest_oracle` profile already allows `auth_context_handoff` (`profiles/workers/pentest_oracle.json:6`), whose acquire path takes the account alias (`tools/builtin/common/auth_handoff.py:44-47`). B-7 checks the **composed** lineage system prompt, not only the new files. Whether the oracle path performs as well with an alias is a model-behaviour question for the live check of §11 (R7); it is not a confidentiality control, which is §3.4.

### 6.7 Wire contract: exact bytes

These are complete and exact. Each block is one line on the wire; the bytes are what `json.dumps(value, ensure_ascii=False)` produces for the planner segment (default separators) and what `json.dumps(value, ensure_ascii=False, separators=(",", ":"))` produces for a worker view. The SHA-256 is over the UTF-8 bytes of that one line without a trailing newline. In a fixture, the value of `intent_lineage_guidance` is the literal `@intent_lineage_guidance`, standing for the static file.

**W-1. Decide segment, round 1, empty, with an assurance policy and an account reader.** SHA-256 `669c8b0b9b32a13a6e3d8bbf65770b3b8c180b6f197eb7e83fed1450f3c83562`

```json
{"intent_lineage_guidance": "@intent_lineage_guidance", "intent_ledger_schema": 1, "intent_ledger": [], "intent_ledger_total": 0, "lineage_unresolved": {"incomplete_intent_count": 0, "open_required_work": [], "open_required_work_total": 0, "open_required_work_omitted": 0}, "pinned_facts": {"accounts_available": true, "accounts": [], "accounts_total": 0, "accounts_omitted_count": 0, "test_matrix_available": true, "test_matrix": [], "test_matrix_total": 0, "test_matrix_omitted_count": 0, "blockers_available": true, "blockers": [], "blockers_total": 0, "blockers_omitted_count": 0}, "active_intent_contexts": [], "active_intent_contexts_total": 0, "active_intent_contexts_omitted": {"o4": 0, "o3": 0, "o1_latest": 0, "o1_older": 0, "o2": 0, "detail_trimmed": 0}}
```

**W-2. Finalize segment, empty.** Identical to W-1 without the four `accounts*` keys. SHA-256 `4442e9dbbd5fc95b0bd504a927a34ba3344cf95cf0cfe75f043a50a5692339c8`

```json
{"intent_lineage_guidance": "@intent_lineage_guidance", "intent_ledger_schema": 1, "intent_ledger": [], "intent_ledger_total": 0, "lineage_unresolved": {"incomplete_intent_count": 0, "open_required_work": [], "open_required_work_total": 0, "open_required_work_omitted": 0}, "pinned_facts": {"test_matrix_available": true, "test_matrix": [], "test_matrix_total": 0, "test_matrix_omitted_count": 0, "blockers_available": true, "blockers": [], "blockers_total": 0, "blockers_omitted_count": 0}, "active_intent_contexts": [], "active_intent_contexts_total": 0, "active_intent_contexts_omitted": {"o4": 0, "o3": 0, "o1_latest": 0, "o1_older": 0, "o2": 0, "detail_trimmed": 0}}
```

**W-3. Decide segment, round 2, no assurance policy, no account reader, one executed intent whose worker reported a FAIL finding and one permission-denied skip.** Outcomes and blockers are absent from every lineage key although the inputs contain both. SHA-256 `74d68866f79e75c3a9960020b0f8d338a8ff829f61f58f594769b281e91d3a7c`

```json
{"intent_lineage_guidance": "@intent_lineage_guidance", "intent_ledger_schema": 1, "intent_ledger": [{"id": "r1_scan", "attempt": 1, "round": 1, "profile": "general", "worker": "w-1a2b", "label": "scan notices search", "subject": "https://bank.example/api/notices/search", "end": "completed", "clean": true, "vis": "shareable", "skip": "", "outcomes": [], "outcomes_omitted": 0, "blockers": [], "blockers_omitted": 0, "txn": 1, "evidence": 0, "discoveries": [], "discovery_count": 0, "parents": [], "parents_omitted": 0, "suppressed": 0}, {"id": "r1_admin", "attempt": 1, "round": 1, "profile": "general", "worker": "", "label": "admin export check", "subject": "https://bank.example/admin/export", "end": "skipped:permission_denied", "clean": false, "vis": "skipped", "skip": "not_admitted", "outcomes": [], "outcomes_omitted": 0, "blockers": [], "blockers_omitted": 0, "txn": 0, "evidence": 0, "discoveries": [], "discovery_count": 0, "parents": [], "parents_omitted": 0, "suppressed": 0}], "intent_ledger_total": 2, "lineage_unresolved": {"incomplete_intent_count": 1, "open_required_work": [], "open_required_work_total": 0, "open_required_work_omitted": 0}, "pinned_facts": {"accounts_available": false, "accounts": [], "accounts_total": 0, "accounts_omitted_count": 0, "test_matrix_available": false, "test_matrix": [], "test_matrix_total": 0, "test_matrix_omitted_count": 0, "blockers_available": false, "blockers": [], "blockers_total": 0, "blockers_omitted_count": 0}, "active_intent_contexts": [{"id": "r1_scan", "attempt": 1, "round": 1, "profile": "general", "worker": "w-1a2b", "active_by": ["o1"], "end": "completed", "clean": true, "vis": "shareable", "outcomes": [], "outcomes_omitted": 0, "outcomes_available": false, "pointers": [["w-1a2b", "transaction", "call_3"]], "pointers_omitted": {"transaction": 0, "evidence": 0, "discovery": 0}, "detail_text": "Search endpoint reflects the q parameter.", "detail_omitted_bytes": 0, "error_code": ""}], "active_intent_contexts_total": 1, "active_intent_contexts_omitted": {"o4": 0, "o3": 0, "o1_latest": 0, "o1_older": 0, "o2": 0, "detail_trimmed": 0}}
```

**W-4. Decide segment, round 6, normal:** an executed shareable intent with one outcome and one parent, a `not_admitted` skip, one overlay record, one test-matrix row, one blocker row, one account. SHA-256 `00eeae6c2e05202b15222e23f5157dbcc4e0f252407c220acdb4bad806035f9e`

```json
{"intent_lineage_guidance": "@intent_lineage_guidance", "intent_ledger_schema": 1, "intent_ledger": [{"id": "r3_recon_notices", "attempt": 1, "round": 3, "profile": "general", "worker": "w-77aa", "label": "recon of notices", "subject": "https://bank.example/api/notices", "end": "completed", "clean": true, "vis": "shareable", "skip": "", "outcomes": [], "outcomes_omitted": 0, "blockers": [["policy_blocked", "http_request"]], "blockers_omitted": 0, "txn": 1, "evidence": 0, "discoveries": [], "discovery_count": 0, "parents": [], "parents_omitted": 0, "suppressed": 0}, {"id": "r5_params_notices", "attempt": 1, "round": 5, "profile": "general", "worker": "w-9f0c", "label": "param_discover on notices search", "subject": "https://bank.example/api/notices/search", "end": "completed", "clean": true, "vis": "shareable", "skip": "", "outcomes": [["sqli", "REVIEW", "UNVERIFIED_CANDIDATE", "specialist_verifier", "verifier"]], "outcomes_omitted": 0, "blockers": [], "blockers_omitted": 0, "txn": 2, "evidence": 1, "discoveries": [], "discovery_count": 0, "parents": [["prior_intent_ref", "r3_recon_notices"]], "parents_omitted": 0, "suppressed": 0}, {"id": "r5_export", "attempt": 1, "round": 5, "profile": "general", "worker": "", "label": "export probe", "subject": "", "end": "skipped:budget", "clean": false, "vis": "skipped", "skip": "not_admitted", "outcomes": [], "outcomes_omitted": 0, "blockers": [], "blockers_omitted": 0, "txn": 0, "evidence": 0, "discoveries": [], "discovery_count": 0, "parents": [], "parents_omitted": 0, "suppressed": 0}], "intent_ledger_total": 3, "lineage_unresolved": {"incomplete_intent_count": 1, "open_required_work": [["login_and_list", 2]], "open_required_work_total": 1, "open_required_work_omitted": 0}, "pinned_facts": {"accounts_available": true, "accounts": [{"origin": "https://bank.example", "account": "alice", "state": "lease_fresh"}], "accounts_total": 1, "accounts_omitted_count": 0, "test_matrix_available": true, "test_matrix": [{"subject": "https://bank.example/api/notices/search", "check": "sqli", "profile": "general", "verdict": "REVIEW", "reason_code": "UNVERIFIED_CANDIDATE", "assurance_tier": "specialist_verifier", "intent_id": "r5_params_notices", "round": 5, "attempts": 1}], "test_matrix_total": 1, "test_matrix_omitted_count": 0, "blockers_available": true, "blockers": [{"scope": "https://bank.example/api/notices", "class": "policy_blocked", "code": "http_request", "count": 1, "first_round": 3, "last_round": 3, "intent_ids": ["r3_recon_notices"], "retry": "different tool or in-scope target"}], "blockers_total": 1, "blockers_omitted_count": 0}, "active_intent_contexts": [{"id": "r3_recon_notices", "attempt": 1, "round": 3, "profile": "general", "worker": "w-77aa", "active_by": ["o1", "o2"], "end": "completed", "clean": true, "vis": "shareable", "outcomes": [], "outcomes_omitted": 0, "outcomes_available": true, "pointers": [["w-77aa", "transaction", "call_4"]], "pointers_omitted": {"transaction": 0, "evidence": 0, "discovery": 0}, "detail_text": "Listed the notices API.", "detail_omitted_bytes": 0, "error_code": ""}, {"id": "r5_params_notices", "attempt": 1, "round": 5, "profile": "general", "worker": "w-9f0c", "active_by": ["o1"], "end": "completed", "clean": true, "vis": "shareable", "outcomes": [["sqli", "REVIEW", "UNVERIFIED_CANDIDATE", "specialist_verifier", "verifier"]], "outcomes_omitted": 0, "outcomes_available": true, "pointers": [["w-9f0c", "transaction", "call_17"], ["w-9f0c", "transaction", "call_18"], ["w-9f0c", "evidence", "call_21"]], "pointers_omitted": {"transaction": 0, "evidence": 0, "discovery": 0}, "detail_text": "Parameter q is a candidate.", "detail_omitted_bytes": 0, "error_code": ""}], "active_intent_contexts_total": 2, "active_intent_contexts_omitted": {"o4": 0, "o3": 0, "o1_latest": 0, "o1_older": 0, "o2": 0, "detail_trimmed": 0}}
```

**W-5. Worker view, all classes granted.** SHA-256 `da767f1b14cb32154f314033126c7f09e40dc29d8b4ff511b824b9129179f117`

```json
{"v":1,"intent_id":"r5_params_notices","attempt":1,"round_index":5,"profile_id":"general","end":"completed","clean":true,"granted":["identity","outcome","pointer:transaction","pointer:evidence","pointer:discovery"],"outcomes":[["sqli","REVIEW","UNVERIFIED_CANDIDATE","specialist_verifier","verifier"]],"outcomes_omitted":0,"outcomes_available":true,"pointers":[["w-9f0c","transaction","call_17"],["w-9f0c","transaction","call_18"],["w-9f0c","evidence","call_21"]],"pointers_omitted":{"transaction":0,"evidence":0,"discovery":0}}
```

**W-6. Worker view, identity only.** The same form is the minimal form (step 3) under that grant. SHA-256 `c483c36e0abda511fa3b32950f332afd1758c42a6ee13684355f6386988708ad`

```json
{"v":1,"intent_id":"r5_params_notices","attempt":1,"round_index":5,"profile_id":"general","end":"completed","clean":true,"granted":["identity"]}
```

**W-7. Worker view, minimal form after forced reduction (minimal-form serializer fixture), identity + outcome + `pointer:transaction` granted.** It is produced by `render_worker_view(view, max_bytes=290)`, 290 being this line's own length; under the production limit of 2,048 bytes the same input keeps outcome rows (§4.4, T1-11); the producer had 16 outcomes, 9 transaction, 4 evidence and 2 discovery pointers. The ungranted kinds have no key and no count. SHA-256 `3f8d0deff150aaa833c8d77b359711ba39068ad3c5be3419b4873c3dd07c7146`

```json
{"v":1,"intent_id":"r7_wide_scan","attempt":1,"round_index":7,"profile_id":"sqli_exposure","end":"completed","clean":true,"granted":["identity","outcome","pointer:transaction"],"outcomes":[],"outcomes_omitted":16,"outcomes_available":true,"pointers":[],"pointers_omitted":{"transaction":9}}
```

**W-8. A tombstone card and a folded `test_matrix` tail** (two elements of their lists). SHA-256 `5aa963fb19e2e0e953c5c94f2d9ed7f5e40d97dd24a48b7842f42d3d8c092256`

```json
[{"id": "", "attempt": 1, "round": 4, "profile": "other", "worker": "", "label": "", "subject": "", "end": "redacted", "clean": false, "vis": "shareable", "skip": "", "outcomes": [], "outcomes_omitted": 0, "blockers": [], "blockers_omitted": 0, "txn": 0, "evidence": 0, "discoveries": [], "discovery_count": 0, "parents": [], "parents_omitted": 0, "suppressed": 1}, {"fold": true, "verdict": "REVIEW", "profile": "general", "count": 70}]
```

**W-9. Decide segment, round 1, empty, no assurance policy, with an account reader.** The pair of W-1: identical accounts, root, round, grants and membership; only `assurance_policy_present` differs, so only the two availability flags differ. SHA-256 `6de2f1feb89919ddfb5087131a42e1604a1ce612ee4c49f19f146492b2366b95`

```json
{"intent_lineage_guidance": "@intent_lineage_guidance", "intent_ledger_schema": 1, "intent_ledger": [], "intent_ledger_total": 0, "lineage_unresolved": {"incomplete_intent_count": 0, "open_required_work": [], "open_required_work_total": 0, "open_required_work_omitted": 0}, "pinned_facts": {"accounts_available": true, "accounts": [], "accounts_total": 0, "accounts_omitted_count": 0, "test_matrix_available": false, "test_matrix": [], "test_matrix_total": 0, "test_matrix_omitted_count": 0, "blockers_available": false, "blockers": [], "blockers_total": 0, "blockers_omitted_count": 0}, "active_intent_contexts": [], "active_intent_contexts_total": 0, "active_intent_contexts_omitted": {"o4": 0, "o3": 0, "o1_latest": 0, "o1_older": 0, "o2": 0, "detail_trimmed": 0}}
```

**W-10. Finalize segment, empty, no assurance policy.** The pair of W-2. SHA-256 `f05889c912f5d012cce8749119820e5231c2ac74f69aae60fbacfdc728ab9ef8`

```json
{"intent_lineage_guidance": "@intent_lineage_guidance", "intent_ledger_schema": 1, "intent_ledger": [], "intent_ledger_total": 0, "lineage_unresolved": {"incomplete_intent_count": 0, "open_required_work": [], "open_required_work_total": 0, "open_required_work_omitted": 0}, "pinned_facts": {"test_matrix_available": false, "test_matrix": [], "test_matrix_total": 0, "test_matrix_omitted_count": 0, "blockers_available": false, "blockers": [], "blockers_total": 0, "blockers_omitted_count": 0}, "active_intent_contexts": [], "active_intent_contexts_total": 0, "active_intent_contexts_omitted": {"o4": 0, "o3": 0, "o1_latest": 0, "o1_older": 0, "o2": 0, "detail_trimmed": 0}}
```

W-1 to W-8 are the lines and hashes of revision 4, unchanged. Complete request fixtures are these segments spliced into legacy payloads recorded from `298520b` (§9.2).

### 6.8 Cache claim

Claimed: I9 only. Not claimed: any token saving or provider cache hit rate. Before any default change: serialized bytes per round, common prefix between consecutive rounds, estimated input tokens, and provider-reported cached tokens where reported, legacy against lineage on one frozen state, with measured and unavailable values in separate columns.

## 7. Compaction

### 7.1 Steps

A payload is a lineage payload when it has the key `intent_ledger`. Any other payload runs exactly today's steps (I1). The baseline ladder addresses history by the literal keys `prior_summaries` and `prior_decisions` (`context_compaction.py:1120`, `:1606`) and its terminal step bounds selected keys (`:1680-1775`), so the lineage steps are additions:

| # | Strategy | Action on lineage keys |
|---|---|---|
| 1 | `lineage_overlay_trim` | `detail_text` of overlay records outside the latest round to 768 characters (256 when aggressive) |
| 2 | `aggressive_trim` | existing step |
| 3 | `history_digest_k24` | existing step; reads the latest round from the overlay when `prior_summaries` is absent |
| 4 | `turn_rollup` | existing step |
| 5 | `lineage_overlay_window` | drop overlay records of rank 5, then rank 4 |
| 6 | `lineage_registry_tail` | `test_matrix` re-folded to `(60, 20)`, then `(40, 20)`; `blockers` to 10 by their order |
| 7 | `history_digest_k12/6/0` | existing steps |
| 8 | `lineage_ledger_rollup` | oldest cards, in aligned chunks of 32, become one rollup row each; the newest 32 cards stay |
| 9 | `hard_bound` | existing ceiling, plus: all rollup rows and every card older than the newest 12 merge into **one** rollup row; overlay to at most 6 records of ranks 1–3 with 400-character detail; `test_matrix` at `(40, 20)`; `blockers` at 10; `accounts` and `lineage_unresolved` unchanged |

Rules across the steps:

- **Totals are written once.** Every `*_total` key is written by the payload builder and never rewritten. Each step moves rows from kept to folded or omitted and keeps the identities of §6.2. A second compaction of a compacted payload, or a reprojection from the original, cannot double count. For the ledger: `sum(rollup.count) + number of cards = intent_ledger_total` after every step, including between the 32-card and 12-card tails, where 20 cards move into the rollup row.
- **Monotonicity as the code defines it.** A step is accepted only if its serialization is strictly shorter and its token estimate is not greater (`consider`, `context_compaction.py:1813-1830`). v5 claims that, per accepted step. After step 9 the lineage-owned keys have a maximum size that follows from §6.2 (every list a maximum length, every element a maximum size, every integer 7 digits); the rest of the request is bounded only by what the existing step does.
- **Shed last**: `lineage_unresolved`, `accounts`, `permission_denied` blockers, FAIL rows.
- `_pinned_references` reads latest-round intent IDs from `active_intent_contexts` when `prior_summaries` is absent. `_mark_compacted_state` writes a lineage variant of `state_compaction_guidance` that names the lineage count keys.
- If step 9 does not fit, the existing errors are raised unchanged.

### 7.2 The three surfaces

| Surface | Code | Lineage behaviour |
|---|---|---|
| Proactive | `build_decision_messages`, `planner/iterative.py:1234-1258` | normal projection, then aggressive, then `planner input exceeds…`; unchanged control flow |
| Reactive preflight | `Planner.decide`, `planner/planning.py:877-904` | the seam replaces `user_payload` before `payload_out.update` (`iterative.py:1232-1233`), so `original_payload` is the uncompacted lineage payload and `reproject_initial_user` re-projects it aggressively. The recovery still accepts only a shorter, fitting replacement (`iterative.py:1778-1789`). |
| Final synthesis | `build_finalize_messages`, `planner/iterative.py:1610-1636` | normal projection, then aggressive, then its own terminal error; both attempts and that error text are preserved. No reactive retry exists here and none is added. |

## 8. Flag and parser gating

```python
# types.py (Wave 1)
CONTEXT_MODE_LEGACY = "legacy"
CONTEXT_MODE_INTENT_LINEAGE = "intent_lineage"
CONTEXT_MODES: tuple[str, ...] = (CONTEXT_MODE_LEGACY, CONTEXT_MODE_INTENT_LINEAGE)
# RunConstraints, after max_consecutive_planner_errors
context_mode: str = dc_field(default=CONTEXT_MODE_LEGACY, metadata={"omit_default": True})
# __post_init__: ValueError("context_mode must be one of legacy, intent_lineage") for any other value
```

**Until the Wave 3 enabling commit, neither input parser knows the key.** Wave 1 and Wave 2 do not touch `run_plan.py` or `server/api.py`. A run plan with `budgets.context_mode`, with any value including `"legacy"`, is rejected by the baseline unknown-field check (`run_plan.py:577-587`, reached from `:989-991`); HTTP constraints with the key are rejected by `_check_keys` (`server/api.py:505-513`). The rejection is the baseline's own error for an unknown key, so before Wave 3 the public input surface is byte-identical to `298520b`. There is no `LINEAGE_INPUT_ENABLED` constant.

Two things are deliberately different and must not be confused:

| Surface | Before the enabling commit | After |
|---|---|---|
| Public input (run plan JSON, HTTP `constraints`) | key rejected, any value | key accepted: `type(v) is str and v in CONTEXT_MODES`, else a fixed error that does not echo the value; omitted from the serialized plan at its default (beside `run_plan.py:433-434`); not added to `_CONSTRAINT_NONNEG_INTS` |
| Direct constructor, `RunConstraints(context_mode="intent_lineage")` | available: this is the test seam that slice and integration tests use | available |

The enabling commit (§9.4) adds the string branch to both parsers together with their tests. A lineage run publishes `"context_mode": "intent_lineage"` inside its serialized constraints and `prior_intent_refs` inside serialized decisions that use them: JSON values inside existing columns. No table, column or archive version changes (I2).

## 9. Files, owners and waves

### 9.1 Files

| File | New / modified | Owner | Change |
|---|---|---|---|
| `src/base_harness/intent_context.py` | new | W1 | §3, §4, §5.2, `collect_account_states`, `reproject` |
| `src/base_harness/types.py` | modified | W1 | `IntentTask.prior_intent_refs`; `CONTEXT_MODE*`; `RunConstraints.context_mode` |
| `src/base_harness/protocols.py` | modified | W1 | `LineageHost`; optional keywords `intent_context` and `lineage_handoff` on `IntentPlanner.decide` and `IntentFinalizer.finalize` |
| `src/base_harness/tools/auth.py` | modified | W1 | append-only ever-registered set written by one private helper `_insert_context`, used by both insertion sites (`register`, `register_xss_cookie_session`); read-only `ever_registered_context_ids`, `account_lease_states` |
| `src/base_harness/tools/transactions.py` | modified | W1 | read-only `run_text_contains_secret`, `run_secret_epoch` |
| `tests/fixtures/intent_lineage/wire/*`, `tests/lineage_fakes.py`, `tests/lineage_wire_reference.py` | new | W1 | §6.7 fixtures; `FakeLineageHost`, record and round-input builders; the reference serializer of §9.2 |
| `tests/test_architecture.py` | modified | W1 | `intent_context` in `SHARED` |
| `src/base_harness/planner/iterative.py`, `planner/planning.py` | modified | W2-A | §5.1, §5.3, §5.4; payload seams; prompt-name and card-override call sites |
| `src/base_harness/planner/lineage_payload.py` | new | W2-B | §6.1–6.5; `lineage_prompt_names(context_mode)`; `lineage_profile_card_overrides()` |
| `prompts/planner/*_lineage.md`, `prompts/planner/intent_lineage_guidance.md`, `prompts/CHANGELOG.md` | new / modified | W2-B | §6.6 |
| `src/base_harness/context_compaction.py` | modified | W2-C | §7 |
| `src/base_harness/engine/lineage.py` | new | W2-D | §5.5, §5.6, rendering and wrap accounting |
| `src/base_harness/engine/runtime.py`, `engine/run_state.py` | modified | W2-D | gates, journal, seal call sites, `merge_prerequisites`, `artifact_clean` |
| `src/base_harness/app.py` | modified | W2-D | one `LineageHost` adapter over the run's `AuthContextStore` and `TransactionStore`; the run-local grant index written inside `grant_all` (`:2882-2923`) and the `GrantFence` callable built over it; both passed to the engine at its two construction sites. No change to worker prompt building, to what is granted, or to legacy behaviour (the index is `None` in legacy mode). |
| `src/base_harness/policy/guard.py`, `policy/approvals.py` | modified | W2-D | additive `DefaultPolicyGuard.revoke_permission` and `ApprovalLedger.revoke`; a liveness test inside the existing spending critical sections of `DefaultPolicyGuard._consume_read_permission` and `ApprovalLedger.check` (§5.5). No other existing method changes; the revoke methods are not called in legacy mode, where the liveness test removes nothing. |
| `src/base_harness/engine/permissions.py` | modified | W2-D | `GrantWithdrawal`, `GrantFence` types |
| `src/base_harness/run_plan.py`, `src/base_harness/server/api.py` | modified | **W3 enabling commit only** | §8 |
| `tests/test_intent_lineage_*.py`, docs, `docs/reviews/defect-register.md` | new / modified | W3 | integration, acceptance, records |

Not modified by any wave: `run_db.py`, `run_db_cli.py`, `judge.py`, `settlement.py`, `verdict_tiers.py`, `redaction.py`, `worker_profiles.py`, `traffic/`, `profiles/`, `tools/builtin/` (including `common/http.py`), the legacy prompt files, and in `app.py` everything except the adapter, the grant index lines inside `grant_all`, the fence callable and the constructor arguments. In `policy/guard.py` and `policy/approvals.py` the only change to an existing method is the liveness test of §5.5 in `_consume_read_permission` and `ApprovalLedger.check`. The implementation review checks `git diff 298520b` on those paths.

Seam owners: lineage prompt text, the card override and `lineage_prompt_names` belong to slice B, and slice A only calls them at the existing `load_prompt` sites (`planner/iterative.py:869-882`, `:1212-1213`), in `decision_schema` and at the retry message. Wrap-byte verification against the real `_build_worker_user_message` and the `app.py` adapter, the only source of exclusion inputs, belong to slice D.

### 9.2 Wave 1: contracts, fixtures, seams (one worker, serial)

**Entry gate.** Before any lineage code: record from `298520b`, with the baseline builders, the legacy decide and finalize payload bytes and the legacy system prompt for the fixed fixture spec and states of `tests/lineage_fakes.py`, and commit them as `legacy_*.json`. Later waves cannot regenerate these from changed code.

**Deliverables.** The W1 rows above, fully implemented, with no raising stub, plus:

- `tests/lineage_wire_reference.py`: a test-only transcription of the key tables of §6.1, §6.2 and §6.4 (no caps logic beyond the constants, no compaction), independent of slice B.
- Fixture files, each an input (typed records, account rows, open-work set, legacy payload) and its expected bytes:

| Fixture | Content | Expected bytes come from |
|---|---|---|
| `decide_empty`, `finalize_empty`, `decide_no_policy`, `decide_normal`, `decide_empty_no_policy`, `finalize_empty_no_policy` | W-1 to W-4, W-9 and W-10 spliced into the recorded legacy payloads | the literal lines of §6.7, pinned by their SHA-256 |
| `worker_view_full`, `worker_view_identity`, `worker_view_minimal` | W-5 to W-7 (W-7 with `max_bytes=290`) | same |
| `tombstone_and_fold` | W-8 | same |
| `decide_partial_grant`, `decide_accounts_unavailable`, `decide_over_caps` (overlay 17 candidates; test matrix 200 rows; 40 open work entries; 33 accounts) | forms not written out in §6.7 | the reference serializer, reviewed and committed in W1 |
| `decide_compacted_step<n>`, `decide_compacted_twice`, `finalize_compacted` | one per lineage step of §7.1 and one repeated compaction | written by hand from §7.1 for the small fixture; slice C must reproduce them |

**Exit gate.** `uv run pytest` passes; T1-16 shows that the ten literal lines of §6.7 have the pinned SHA-256 values and that the reference serializer reproduces them byte for byte from their typed inputs; T1-9 shows legacy bytes unchanged; no lineage path is reachable from an input parser (T1-15). Slices B and C start only after this gate, and treat the fixture files, not prose, as the contract.

The planner-to-payload and engine-to-lineage calls go through two seams that W1 defines as named parameters with fakes in tests: `payload_builder` in slice A's functions and `lineage_ops` in slice D's. Production defaults are wired in §9.4.

### 9.3 Wave 2: four slices, parallel, contract-tested only

No file is in two slices. Each slice's tests use W1 fixtures and fakes and must pass on the W1 commit plus that slice alone, in any merge order. A slice test does not go through `ExplorationEngine.run` with a real planner or through `Planner.decide` with a real payload builder; those belong to W3.

- **A — planner decision contract and wiring.** §5.1, §5.3, §5.4; `decision_schema(..., context_mode=)` including the card override; `validate_decision_payload` keywords; `decision_to_json`; seams in `build_decision_messages` and `build_finalize_messages` after the legacy payload is complete and before `payload_out.update`; `Planner.decide/finalize/parse_decision/validate_decision/_salvage_intents` keywords (`intent_context` and `lineage_handoff`); verification of the pair at entry; passes the open-work set from `_required_work_status` to the payload builder.
- **B — planner payload and prompts.** §6. Pure functions of `(legacy_payload, LineageRoundInput, LineageHandoff, expected_run_id, round_index, expected_policy_id, open_required_work)`. The round input carries the snapshot, the accounts, the `ExclusionState` and `assurance_policy_present`, which alone decides the two availability flags on decide and on finalize; B applies the state to its one direct data input, the required-work IDs, and reads no store, no auth state and no `state.incomplete_work`.
- **C — compaction.** §7. Public signatures of `compact_planner_payload` and `compact_finalize_payload` unchanged. Consumes the fixtures; does not import B.
- **D — engine and host wiring.** §5.5 (G0, G1, G2, the handoff and the grant fence), §5.6, §3.4 at seal, issue and G2; the `app.py` adapter, grant index and fence; the two additive revoke methods and the liveness test at the two spend sites. The clean rule moves into `artifact_clean`, called from `engine/runtime.py:2385-2396` and `:1871-1882` with no behaviour change.

### 9.4 Wave 3: integration, then enabling, then acceptance (one worker, serial, after A–D merge)

1. **Wire** the production defaults of the two seams and run INT-* with `RunConstraints(context_mode="intent_lineage")` constructed directly.
2. **Repeat on final files**: T1-14 over `intent_context.py`, `engine/lineage.py` and `planner/lineage_payload.py`; the I1 byte checks; the "not modified" diff.
3. **Enable**: one commit that adds the `context_mode` branch to both parsers with its tests (§8). Before it no operator input can select the mode or name the key.
4. **Acceptance**: AE and CH rows, the §6.8 measurement, and the verification record AGENTS.md requires (commands, environment, observations, unverified scope).

Merge check before each merge: `git diff --name-only <W1>..<slice>` is a subset of that slice's files plus its tests.

## 10. Test matrix

Conventions from AGENTS.md apply to every row: expected values come from the contract or from inputs fixed in the fixture; every denial checks the audit record and the absence of the side effect on the protected resource (canonical state, reservations, grants, worker starts, evidence) and is paired with an allow case; scripted-model results are not provider verification; a test count is not a requirement count.

**Wave 1**

| ID | Protects | Case and assertion |
|---|---|---|
| T1-1 | deep immutability | every §3 dataclass is frozen with slots; a recursive walk finds only `str/int/bool/None/StrEnum/tuple/frozenset`/frozen dataclass (and `ExclusionState`) |
| T1-1b | trusted constructors | a list where a tuple is declared; unknown enum members; `"id\n"`; an over-cap string; `True` as a count; `10_000_000` as a count; a card/record mismatch; a disclosure with both or neither of `rejection` and `view`; a view whose `None` fields disagree with `granted`; a policy with a partial class or a `PROSE` rule; a snapshot with a tampered record, a wrong `snapshot_id`, a record of another root or of `for_round`; a `LineageRoundInput` with a wrong `binding`, a membership that does not match its snapshot, accounts of another run or round, a `policy_id` or epoch that does not match its snapshot, **`assurance_policy_present = False` over a snapshot that holds an outcome row**, a non-`bool` assurance value; a `LineageHandoff` with a list, a malformed ID, an empty skip kind, a short `input_binding` or an `exclusion` that is not an `ExclusionState` → each raises `LineageContractError`. Control: the canonical instances construct. |
| T1-2 | I10, store | attempt 1 `not_admitted` then attempt 2 executed → both stored, `get` returns attempt 2; a new attempt after `unstarted`, `no_artifact` or an executed attempt → conflict; second append of the same identity with equal scalars → 0 appended, stored record unchanged; with a different `worker_run_id` → conflict; a batch whose third record conflicts → nothing of the batch is stored; other root → `LineageContractError` |
| T1-3 | snapshot identity | equal contents, policy and epoch → equal `snapshot_id`; one differing field, another `for_round`, **another policy with identical records**, or another epoch → different; an issued input is unchanged by later appends |
| T1-4 | §3.2 sources | golden record from a fixed task, summary, artifact and vulnerability list; `profile_id` and edges from the task; `summary.error` text absent, `error_code` set |
| T1-4b | private before derivation | three private tasks, each with a distinct sentinel in `intent`, `task`, `instructions`, `target` and an input name: (a) ran and failed with sentinels in `final_text`, a finding, a discovery and the error; (b) **unstarted**; (c) **dispatched, no artifact**. Each → `PRIVATE_DOCUMENT` with the fixed record, the right `end` and skip kind, no sentinel anywhere in record, card or serialized ledger. `build_private_record`'s signature has no parameter that could carry those fields. Control: a public unstarted task → `SKIPPED` with its label and subject. |
| T1-4c | errored public producer | public task, `tool_error_count = 1`, sentinels S1 in `final_text`, S2 in `summary.error`, S3 in an assessed finding's `check`: planner overlay has S1 in `detail_text` and the S3 outcome, `error_code = tool_errors`; S2 is nowhere; `disclose_prior_intent` → `producer_not_clean`, no view object exists |
| T1-5 | caps and counts | 30 findings, 40 transactions, 20 discoveries, 5 blockers → capped tuples, exact omission counts, evidence IDs that are transaction keys emitted once as `transaction` |
| T1-6 | I3 | (a) **data values**: for each of `final_text`, label, target path, `check`, `reason_code`, pointer ID, pointer owner, discovery ID, parent ID, account alias, account origin, a required-work ID — seed in turn a `<worker>-<label>` context ID, `experiment_auth`, `ui-phpsessid`, a `ctx-7` handle and a registered run secret, with capture keys present and absent; the value is absent from record, card, overlay, registries, `lineage_unresolved` and view, and the documented count moved. (b) **required values**: an excluded `profile_id` or `worker_run_id` → tombstone with the stored `visibility`; a private record stays `PRIVATE_DOCUMENT` and still answers `producer_private`; an excluded proposed ID → `id_excluded`. (c) **composed label**: registering `prior_intent` → every ref answers `producer_redacted`; registering `intent:r3` rejects only `r3…` producers. (d) **constants**: registering `other`, `skipped` and `shareable` changes no emitted byte. (e) **late registration**: seal, then register an ID that occurs in a stored label, then issue → the label is `""` in the new snapshot, the epoch and `snapshot_id` differ, the sealed store entry's identity is unchanged and a re-seal appends 0. (f) **incomplete index** (`None`) → data values suppressed, records tombstoned. (g) released context ID still excluded. (h) **both insertion APIs**, on a real `AuthContextStore` with `register` wrapped by a call counter: a context created by `register_xss_cookie_session` (after `begin_xss_cookie_login`), under a context ID that is not a substring of any cookie name or value, is returned by `ever_registered_context_ids`, moves `ExclusionEpoch.context_ids` by one, and is excluded from a label that contains it, while the counter on `register` stays 0; the same through `register`; a registration that raises (duplicate ID, reservation mismatch) records nothing. Source check: the only assignment into `_contexts` in `tools/auth.py` is inside `_insert_context`. Controls: ordinary IDs survive; an authenticated account row with an ordinary alias is emitted; no host → `LineageFault(exclusion)`. |
| T1-7 | §4.1 | **Faults**, each from `verify_round_input` and as `LineageFault` from `disclose_prior_intent`: `missing` (no input; an input with no handoff); `foreign_run` (run B's valid input and handoff in run A); `wrong_round` (previous round's pair, same size); `policy` (same records, other grants); `assurance` (identical accounts, root, round, grants and empty membership, the bit flipped); `membership` for same root, same round, same intent IDs with one `worker_run_id` substituted, for a changed attempt, for one extra skipped attempt with zero executions, and for a changed skip kind; `binding` for the same membership with different account rows of the same run and round; `exclusion` for an input that differs from the admitted one only in its `exclusion` object (below). **Direct-call substitution**: build the admitted input X and its handoff H; for each membership variant above build an internally valid X′ for the same run, round and requested producer. Called directly with `(X′, H)` and otherwise identical arguments, `disclose_prior_intent` and `check_prior_intent_refs` raise `LineageFault(membership)`, and `Planner.decide` and `Planner.validate_decision` raise the public `PlannerError("intent lineage context unavailable: membership")` (§4.1, A-6); none returns or emits anything lineage-derived; with `(X, H)` each succeeds. The two inputs cannot both be disclosed under one handoff. **Equal-epoch state substitution**: the fake host yields, for the same run, two states S and S′ with equal `ExclusionEpoch` (equal counts, equal `complete`) and different context-ID sets: S′ holds an ID that is a substring of the requested producer's ID, S does not. X is issued under S and admitted with `freeze_handoff(..., exclusion=S)`, giving H; X″ is X rebuilt with `exclusion=S′`. Preconditions asserted first, so that the case cannot pass through another comparison: X″ constructs, `X″.binding == H.input_binding`, and comparisons 1 to 7 report nothing. Then `verify_round_input(X″, H)` returns `exclusion`; `disclose_prior_intent` and `check_prior_intent_refs` raise `LineageFault(exclusion)`; `Planner.decide` and `Planner.validate_decision` raise `PlannerError("intent lineage context unavailable: exclusion")`; no view, code or payload is produced. `freeze_handoff(X″, ..., exclusion=S)` and `rebind_handoff(H, X″, exclusion=S)` raise `LineageFault(exclusion)`, and so does `rebind_handoff(H, X‴, exclusion=S′)` for an input X‴ genuinely issued under S′, because the epoch did not advance. Controls: `(X, H)` succeeds at every entry and the producer is disclosed; a genuine re-issue X1 under a state S1 of advanced epoch rebinds to H1 with `H1.exclusion is S1`, `(X1, H1)` succeeds and `(X, H1)` reports `binding`. Negative control, on a verifier with comparison 8 removed: `(X″, H)` is accepted and the ref to that producer answers `producer_redacted` where `(X, H)` returns a view, which is the defect. **Frozen membership**: after two current-round summaries are appended to the accumulator, G2 verification of X with H, and of an input re-issued after an epoch change with `rebind_handoff(H, ·, exclusion=·)`, reports no fault; negative control: the pairs of `acc.summaries` at that moment differ from H's projection, which is why the engine gates do not read them. **Construction binding**: run A's snapshot with run B's genuine account rows, and with A's rows of another round → the input cannot be constructed. **Trust root**: source check that `LineageHandoff(` is called only inside `freeze_handoff` and `rebind_handoff`, and those only from `engine/lineage.py`. **Rejections**: one case per row of the rejection table with the exact code. Allow control: `general → pentest_oracle` returns the full view. |
| T1-8 | I5 | producer with inputs; each private producer profile; private consumer profile; consumer with inputs; producer with `tool_error_count=1`; a profile not in the policy → the specific code |
| T1-8b | partial grants | identity only → the view equals W-6 in key set; identity + `pointer:transaction` on a rich record → only transaction pointers and only that key in `pointers_omitted`; a rich and an empty producer have the same key set under the same grant; **after forced reduction to the minimal form, the key set is still exactly that of the grant** (W-7) |
| T1-9 | I1 | `to_jsonable` of `IntentTask` without refs and of `RunConstraints()` equal literals recorded from `298520b` |
| T1-10 | I6 | no policy → record, card and view have no outcome and no blocker, `outcomes_available False`, although the summary has a FAIL finding, a `BLOCKED` activity and an `UNKNOWN_TOOL` activity; with policy, two findings with the same `check` at ordinals 0 and 1 → two rows; a misaligned assessment → row omitted and counted |
| T1-11 | view bytes | Recompute 172, 277 and 535 from the constants and enum members and compare with §4.4. **Production limit (2,048 bytes, no `max_bytes`)**: the maximum-size fixture (64-byte ID and profile, 48-byte `end`, 16 outcome rows of 172 bytes, no pointers, 7-digit counts) renders at most 2,048 bytes with exactly **8** surviving rows and the exact `outcomes_omitted`; for every fixture view with the outcome class granted and a non-empty record, the surviving outcome count is **`>= 1`**. **Forced reduction (test budget)**: the same maximum-size fixture with `max_bytes=600` → zero outcome rows, `outcomes_omitted` equal to the record total, byte-equal to the minimal-form serializer's output (534 bytes for this fixture, at most 535; one surviving row would need 706); the W-7 input with `max_bytes=290` → exactly the W-7 line; with `max_bytes=289` → `view_too_large`. A mixed oversized view walks steps 1–3 in order, observed through the intermediate omission counts: transaction, evidence, then discovery pointers, then outcome rows from the end, then the minimal form. `max_bytes` of 0 or 2,049 raises `LineageContractError`; no call under `src/` passes `max_bytes` (AST check). Bytes, not characters, are measured. |
| T1-12 | §5.2 | each row with exact positions; legacy mode, with and without an input, with 1 and with 1,000 refs → exactly `((0, lineage_disabled),)`; lineage mode with no input, a foreign-run input and a wrong-round input → `LineageFault`, never a code; 1,000 refs in lineage mode → at most 6 entries ending in `(5, over_limit)`; `"r1\n"` → `malformed`; empty refs → `()` with a `None` input and no exception |
| T1-13 | accounts | real `AuthContextStore` with `time.monotonic` patched as imported by `tools/auth.py`: bound but unverified → `unpublished`; verified → `lease_fresh`; expired → `needs_revalidate`; expired with revalidation reserved → `revalidation_pending`; invalidated → `invalidated`; released → absent; other run or origin → absent; duplicate and non-canonical origins → one set of rows; 33 accounts → 32 rows, `total == 33`, `omitted_count == 1`; `AccountStates` carries the run and round it was read for; no context ID in the result |
| T1-14 | import guard | `intent_context.py` imports neither `sqlite3`, `run_db` nor `pathlib` (AST). An import guard only; W3 repeats it on the final files. |
| T1-15 | flag and gate | `RunConstraints(context_mode="x")` raises; **both parsers reject the key `context_mode` with the values `"legacy"`, `"intent_lineage"`, `1` and `null`**, with the same error they give for any other unknown key; `run_plan.py` and `server/api.py` are byte-identical to `298520b`; `RunConstraints(context_mode="intent_lineage")` constructs |
| T1-16 | wire | the ten lines of §6.7 hash to the pinned values (W-1 to W-8 as in revision 4; W-9 and W-10 differ from W-1 and W-2 in the two availability flags only); the reference serializer reproduces each from its typed input; every fixture satisfies the identities of §6.2; in `decide_normal` and `decide_empty` the bytes before `intent_ledger` are equal |

**Wave 2**

| ID | Slice | Protects | Case and assertion |
|---|---|---|---|
| A-1 | A | I1 | legacy schema (including every profile card), system prompt and retry message equal bytes recorded from `298520b`; a legacy decision carrying refs is rejected |
| A-2 | A | I8 | X (unknown ref) and Y (no ref): the error names the intent index and `ref[0]:unknown` and contains neither ID; a valid ref validates and the task carries the tuple |
| A-3 | A | salvage | the same decision through salvage: kept [Y]; X dropped with the coded reason; Z depending on X dropped with `depends_on[0]:dependency_rejected`; W sharing a request with X dropped by the existing rule; Y's own request unchanged. A same-round ref in a singleton reports `same_round`. |
| A-4 | A | one input | a spy records the `intent_context` and `lineage_handoff` identities and `round_intent_ids` at primary parse, both salvage call sites, the singleton validations, the parse of salvaged content and `validate_decision`: the same two objects and the original batch IDs each time, including on a second attempt |
| A-5 | A | host diagnostics | lineage mode, each with a unique sentinel as the rejected value: bad `id` pattern, `id` with a trailing newline, non-string `id`, bad `depends_on` item, `depends_on` naming a dropped intent, a reused ID, an excluded ID, a malformed `permission_intents` owner, and `prior_intent_refs` of wrong type, 1,000 items, duplicates and a bad pattern. Assert the sentinel is absent from: the `PlannerError` text, the **host-authored user message** of the retry, repair labels, salvage `dropped[].intent` and `dropped[].reason`, and the `MODEL_ERROR` and `planner_intents_salvaged` events; the texts are those of §5.4; entry counts are capped. Stated non-assertion: the retry's assistant message is the model's own response and does contain the sentinel. Control: legacy mode produces the baseline texts byte for byte. |
| A-6 | A | fail closed | lineage mode with no input, with an input and no handoff, and with inputs faulty by run, round, policy, assurance bit, executed membership (one worker substituted) and skipped membership (one extra skip) against a fixed handoff → `PlannerError` naming that fault, before any payload is built (the fake payload builder is not called); legacy mode ignores a supplied input and produces legacy bytes |
| A-7 | A | reprojection | `payload_out` holds the uncompacted lineage payload; an actual reactive retry replaces the user message with a shorter fitting projection of the same structure |
| A-8 | A | prompt and card selection | in lineage mode each `load_prompt` site, the retry text and the `pentest_oracle` card use what slice B's functions return; in legacy mode the legacy names and card |
| B-1 | B | I9 | synthetic 60-round sequence under the real serializer, budget on and off: the **whole user message** of each round, cut before the `]` of `intent_ledger`, is a prefix of the next round's; negative control: after a re-projection that changes an old card the property fails for that step and holds again afterwards |
| B-2 | B | wire | output equals each `decide_*` and `finalize_*` fixture byte for byte; removed keys absent; untouched keys, including `findings` and `incomplete_work`, equal the legacy payload's |
| B-3 | B | O1–O4 | one fixture per rule with the member set written out; O3 not resolved by a later skipped or failed attempt and resolved by a later clean one; O4 follows the open-work input, not `clean`; tombstones and private records never candidates |
| B-4 | B | overlay bound | 17 latest-round intents with empty detail → 16 kept and `o1_latest: 1`; 30 mixed candidates → kept set and each drop key as computed by hand from the rank table; byte overflow trims then drops from the worst rank; `total = kept + drops` |
| B-5 | B | registries | **test matrix**: 100 FAIL + 100 REVIEW, one profile → 130 plain (100 FAIL, the 30 newest REVIEW), one fold row `REVIEW` count 70, omitted 0, 131 rows; 200 FAIL, one profile → 130 plain, one fold row count 70; the 200-row fixture of §6.4 whose 70 lowest-ranked rows fall into all **21** reachable `(verdict, profile)` groups (7 sharing profiles × 3 verdicts) → 130 plain, **20** fold rows with counts summing to 65, exactly **one** omitted group, `(PASS, xss_proof)`, whose 5 rows are the omitted count, **150 rows**; a 22nd group cannot be constructed (a private profile contributes no outcome), which the fixture builder asserts; 150 rows exactly → all plain; in every case `plain + sum(count) + omitted = total` and `rows <= 150`; rows with equal round order by key. **Blockers**: one input per class produces its row with the fixed `retry` text of §6.4; two groups with equal `last_round` order by class, code, scope; 41 groups → 40 rows, omitted 1. **No policy**: an input containing a raw FAIL finding, a `permission_denied` skip, a `BLOCKED` activity, an `UNKNOWN_TOOL` activity and an `input_unavailable` skip → output equals W-3's shape: both `*_available` false, both lists empty, all four counts 0, no card outcome or blocker; `incomplete_work` and `findings` equal the legacy values. **Policy-present control**: the same input yields the `permission_denied`, `policy_blocked` and `tool_unavailable` rows. **Unresolved**: 40 open entries → 32 pairs, omitted 8, total 40; an excluded work ID counted, not emitted. **Accounts**: no reader (`None`) → `accounts_available false`. **Empty first round**: two round inputs with identical accounts, root, round, grants and empty membership, `assurance_policy_present` true and false → W-1 and W-9 on decide, W-2 and W-10 on finalize; the builder is shown not to read `policy_id`, record flags or the legacy payload for the flags (equal outputs when those are varied with the bit fixed). |
| B-6 | B | I3, I6 | payload from the T1-6 state has none of the seeded values in a lineage key; the builder applies the round input's exclusion state to the required-work IDs with capture off |
| B-7 | B | prompt contract | the **composed lineage system prompt**, built through the real `build_decision_messages` with a capability snapshot that contains `pentest_oracle`: the oracle card's `prerequisites` equals the override text; neither that card nor `oracle_guidance_lineage.md` contains `auth_context_id`; no lineage prompt file contains `prior_summaries` or `executed_intent_ids`; legacy prompt files and `profiles/workers/pentest_oracle.json` are byte-identical to `298520b` |
| C-1 | C | I1 | non-lineage payloads compact exactly as recorded from `298520b` |
| C-2 | C | I12 monotonic | 150-intent fixture under shrinking budgets: each accepted step strictly shorter and not more estimated tokens; strategy names as §7.1 |
| C-3 | C | I12 counts | after every step, after compacting a compacted payload (`decide_compacted_twice`) and after an independent reprojection: the identities of §6.2 for ledger, overlay, test matrix and blockers; a fold row's count only grows; the omitted count only grows; totals are byte-equal to the uncompacted payload's; the 32→12 tail moves 20 cards into the rollup count |
| C-4 | C | hard bound | 150, 600 and 2,400 intents and a registry made only of mandatory rows (all FAIL, all `permission_denied`): the lineage-owned keys serialize to at most the bound computed from §6.2; `lineage_unresolved`, `accounts` and FAIL rows present |
| C-5 | C | fail closed at the real minimum | for the 150-intent fixture, let `H` be the hard-bound output and `t` its token estimate as the send gate computes it. Budget `t` → fits and equals `H`. Budget `t - 1` → `fits_budget` false and the existing error. The test does not compare against a worst-case constant. |
| C-6 | C | finalize | a finalize fixture that fits normally; one that fits only aggressively; one that fits neither → the existing finalize error text |
| D-1 | D | I1 | scripted legacy run: events, state and worker prompts equal a run recorded from `298520b`; the planner double receives no `intent_context` keyword; the journal is `None` |
| D-2 | D | order and kinds | scripted round with workers finishing in reverse order, one budget drop, one worker exception, **one queued future cancelled before start and one `run_one` early return**: ledger order is decision order; kinds `not_admitted`, `no_artifact`, `unstarted`, `unstarted`; the exception text is absent and the code is `worker_error`. Expected values are written in the fixture, not read from the journal. |
| D-2b | D | reconciliation on every exit | one scripted run per exit: cancel before dispatch, cancel during a round, deadline, worker failure with stop, capture failure, budget stop, XSS replan, verified goal, permission denial, permission-recovery completion, **cancellation during the first approved recovery wave with an unscheduled dependent** (`engine/runtime.py:2234-2236`), planner complete, planner abort, and **cancellation between decision acceptance and G1** (the token is cancelled after `accept_decision` and before the permission gate, so the branch at `engine/runtime.py:996-1009` runs). In each: every intent the engine received has exactly one terminal entry and one record with the expected `end` and skip kind; in the recovery case the dependent has an `unstarted` record with reason `cancelled`, while `skipped_intent_ids`, `incomplete_work` and events equal a legacy run of the same script. In the acceptance-to-G1 case the expected list is written in the fixture (three intents, each one `not_admitted` entry with reason `cancelled`, attempts 1, in decision order) and is compared with the journal, the sealed records and the legacy run's skips; an empty journal fails the test. |
| D-2c | D | idempotence | a second `seal_round` appends 0 and every attempt is unchanged, **for a round that holds a single `not_admitted` skip**; a builder that raises on the third entry leaves the store unchanged and the next seal stores all entries with the same identities; a registration between two seals changes no stored identity and raises nothing; a changed `worker_run_id` for a sealed entry → `IntentContextConflict`; no direct `skipped_intent_ids.append` remains in `engine/runtime.py` (source check) |
| D-2d | D | unusable IDs, before the first audit | a direct decision that resubmits an executed ID, an `unstarted` ID, a malformed ID carrying a unique sentinel and an excluded ID carrying a second sentinel, beside one valid intent. The decision has three permission requests: request 0 is owned by the malformed-ID intent alone, request 1 by the excluded-ID intent alone and request 2 by the valid intent alone, so **both sentinels are also `permission_intents` owners**. Assert: four `rejected_id` entries created at G0, no record and no attempt change for the reused IDs; the `PLANNER_DECISION` event's `intent_ids` holds four placeholders and the valid ID in decision order; events, `skipped_intent_ids` and `IncompleteWork` carry `lineage:r<round>:i<entry_seq>` and no submitted value; **neither sentinel occurs anywhere in the host-authored event stream of the run, in the `permission_intents` of any recorded decision (`acc.decisions`), or in the serialized published state**; the permission gate double sees exactly one request, the valid intent's, at index 0; the earlier clean attempt still satisfies its required work; the valid intent runs. **Immediate cancellation variant**: the token is cancelled before the decision is processed → the same assertions on `PLANNER_DECISION` and on the skip events of `:996-1009`, and the valid intent has one `not_admitted` entry with reason `cancelled`; the decision recorded at `:997` has no intents and its `permission_intents` equals the value written in the fixture, `{0: (placeholder of the malformed entry,), 1: (placeholder of the excluded entry,), 2: (the valid ID,)}`; neither sentinel occurs in that recorded decision or in the serialized state. **Private closure control**: a variant in which the excluded-ID intent co-owns request 2 with the valid intent → on immediate cancellation the recorded tuple is `(placeholder, valid ID)`, and without cancellation G1 still rejects the valid intent with `shared_permission_rejected`, which it can only know from `RoundAdmission.owners`. An owner that names no intent of the decision and carries a third sentinel is recorded as `lineage:r<round>:q<request index>:o<position>`. Negative control: with the public mapping of G0 step 3 replaced by the submitted one, the cancellation variant's recorded decision contains the second sentinel. Stated non-assertion: the model exchange capture holds the model's own response. Control: the legacy run of the valid-only decision emits the baseline events byte for byte. |
| D-2e | D | legal at G0, excluded before G2 | intent A passes G0 and G1 with attempt 1; a context ID that is a substring of A's ID is registered before G2. **Main path**: A is rejected `id_excluded` at stage `g2`, never started, nothing reserved; its entry keeps `(round, entry_seq)`, the internal ID and attempt 1, has `id_suppressed`, state `SKIPPED`, kind `not_admitted`; the `INTENT_SKIPPED` event, `IncompleteWork` and `skipped_intent_ids` carry the placeholder and not the ID; the sealed record is a tombstone with `vis: "skipped"`, `attempt: 1`; a dependent of A is rejected `dependency_rejected` under its own ID; an independent intent runs. **Recovery path**, A recorded at `:1827` and the registration made during the review: the same, with kind `unstarted`; the recorded decision still contains A's ID (R19, asserted as the stated limit). **Pre-registration G0 audit, both paths** (R19, asserted as the stated limit): on the main path and in recovery, the `PLANNER_DECISION` event emitted at G0 precedes the registration and lists A's ID in `intent_ids`; every host-authored event that contains A's ID was emitted before the registration, and no event emitted after it does. **Second seal** in both: 0 appended, attempt still 1, no event emitted again, the same placeholder string; a third seal after another registration raises nothing. A later proposal of A's ID gets its own `rejected_id` entry and A's entry is unchanged. Expected values are written in the fixture. |
| D-3 | D | delivery | round-2 intent with a valid ref: the worker double receives the existing blocks unchanged and first, then one `prior_intent:<id>` block equal to W-5 |
| D-3b | D | wrap constants | through the real `_build_worker_user_message` with a 16-hex boundary, 64-byte IDs and 2,048-byte views, against the same message without lineage: beside an existing prerequisite 1 and 5 views add **2,242 and 11,210** bytes; with no other prerequisite **2,279 and 11,247**; with a 3-byte ID and a 2-byte body, 135 and 172; escaping changes nothing |
| D-4a–c | D | I8, three paths | bad-ref intent beside an independent one, refs only and refs mixed with `discovery_ids`/`depends_on`, through the unordered main path, the ordered executor and the permission-recovery scheduler: the bad one is never started, reserves nothing, has one skip event, one `IncompleteWork` with `prior_intent_ref:<code>` and one record; the independent one runs with its view; budgets reconcile |
| D-5 | D | closure before permission | a bad-ref intent X that owns request 0, shares request 1 with W, and is a dependency of Z; Y owns request 2 alone: the permission gate double sees exactly one request, Y's, at index 0, with the hash of that one request; W and Z are rejected with `shared_permission_rejected` and `dependency_rejected`; narrower-request recovery for Y still works |
| D-5b | D | closure, and the grant fence, across fit, delivery and recovery | A and B share request 0, C depends on A, I is independent and owns request 1 alone, for a different path; all pass G1. The guards are real `DefaultPolicyGuard` instances with `require_http_permissions=True` and a worker-intent resolver; grants are made as `app.py:2882-2893` makes them, so request 0 has the **empty binding** and request 1 is bound to I. Precondition, asserted on a twin guard so that nothing is consumed: before any fence, a call by I's worker matching request 0's method and URL is **allowed** (this is the defect). (i) **fit keeps A, drops B** (budget): A runs, B is a budget skip, as in a legacy run of the same script; nothing is rejected for lineage, nothing is fenced, request 0's allowance is intact. (ii) **epoch change before the main-path G2 makes A's ref fail**: A `producer_redacted`, B `shared_permission_rejected`, C `dependency_rejected`, none started, none reserved; request 0 is fenced once with `GrantWithdrawal(grants=1, max_calls=N, used_calls=0, withdrawn_calls=N)`; then, while I runs, **the guard refuses** I's call matching request 0 with rule `permission` and code `PERMISSION_NOT_GRANTED`, `has_available_approval` is false for it, the ledger holds no run-granted approval with that ref, and the `INTENT_SKIPPED` event of A carries `permission_fenced=[[0, N, 0]]`; **allow control**: I's call under its own request 1 is allowed and its `approval_remaining` drops by exactly one; `effective` holds only I. (iii) **the same in recovery** with a revised grant committed through the recovery gate (unbound), A and B in different ready waves, the epoch change made during the review: the commit-time step rejects A, B and C as `unstarted` before any wave is scheduled, no second decision is recorded, the committed grant is fenced with `used_calls == 0`, the guard refuses I as in (ii), and I's own permitted call is allowed. (iv) recovery, B dispatched in wave 1 and the change found at A's wave 2: A and C rejected, B's result stands, request 0 is **not** fenced because an owner was dispatched, and its remaining allowance equals `max_calls` minus B's calls (the stated limits, R16 and R18). (v) mutating request: the same as (ii) for a `POST` grant made through `grant_approval`: the guard denies I (`PERMISSION_NOT_GRANTED` under `require_http_permissions`; with the flag off, the ledger's existing denial for a mutating call with no approval), `ApprovalLedger.has_available` is false, and the proxy guard's derived `http_proxy` entry is withdrawn too. (vi) **in-flight read check**: the state of (ii) just before G2, with one real check in flight. On a second thread I's worker calls `check` for a non-mutating interactive tool matching request 0; a test wrapper around `_consume_read_permission` parks that thread after selection has returned (the wrapper asserts that request 0's ref is among its candidates) and before the spending lock is taken. The fence then runs on the engine thread and returns `GrantWithdrawal(grants=1, max_calls=N, used_calls=0, withdrawn_calls=N)`; only then is the thread released. Its decision is a denial with rule `permission` and code `PERMISSION_NOT_GRANTED`, with no `approval_ref` and no `approval_remaining`; `_permission_used` for the ref reads 0 before the park, when the fence returns and after the join. (vii) **in-flight mutating check**: the state of (v), with a mutating call matching request 0 in flight on the run guard, parked inside `ApprovalLedger.check` after `matches` was built with the ref in it and before `_lock` is taken (a lock proxy that parks the checking thread and no other); and, as **the real proxy case**, an `http_proxy` call parked the same way in the proxy guard's ledger for the derived entry of `app.py:2912-2923`. After the fence returns and both threads are released, each is denied with the ledger's existing no-record denial (`APPROVAL_RECORD_MISSING`), each ledger's `_used` for its ref equals the usage the withdrawal reported (0), and `has_available` stays false. **Ordering controls** for (vi) and (vii): the same parked check released with no fence is allowed and its counter reads 1; a check that completes its spend before the fence is allowed, the withdrawal then reports `used_calls=1` and `withdrawn_calls=N-1`, and the counter still reads 1 afterwards. **Independent allow control** in (vi) and (vii): I's call under its own request 1, made while the other thread is parked and again after the fence, is allowed and its `approval_remaining` drops by exactly one each time. Negative control for the ordering: on a guard and a ledger whose two spend methods are the `298520b` bodies, the released checks of (vi) and (vii) are allowed after the fence and the counters read 1 against a reported `used_calls` of 0. Negative control: with the fence seam replaced by a no-op, the refusal assertion of (ii) fails. Each case asserts grants, withdrawals, recorded decisions, skips, reservations, the guard decisions and the worker double's start list. |
| D-5c | D | two ready waves, per-intent epoch | recovery with two ready waves: wave 1 holds P (no ref), wave 2 holds Q (a ref to producer R, whose view at E0 contains a pointer ID `ptr-ctx9`) and Q2 (a ref to producer R2, whose own ID contains `ctx9x`). G1 renders all three at E0. One registration, of context ID `ctx9`, is made after G1 and **before wave 1's G2**; **no registration happens between the waves**. Assert: P starts at wave 1 with no lineage block; at wave 2, Q starts and the bytes of its `prior_intent:R` block equal the fixture rendered from the E1 projection (the pointer dropped, `pointers_omitted.transaction` one higher), and `ctx9` occurs nowhere in Q's prompt; Q2 is rejected `producer_redacted` and never starts; the worker double's start list is exactly `[P, Q]`; `checked[Q].epoch` equals the epoch read at wave 2. The E0 bytes of the R block are in the fixture and are asserted **not** delivered. Second variant: `recheck_batch` is replaced by a double that revalidates only its own batch → wave 2 still delivers the E1 bytes through the per-intent rule. Third variant: the per-intent rule is also disabled → `mark_dispatched` raises `LineageContractError` at wave two and there are zero **additional** starts there: P already started in wave one, so the start list stays `[P]`. Control: no registration → both waves deliver the E0 bytes and nothing is re-rendered. |
| D-6 | D | all rejected | G1 rejects every intent → decision recorded with no intents, next planner round runs; twice in a row → incomplete planner completion; main-path G2 rejects every fitted intent → the same branch, not a budget stop; recovery wave fully rejected → no extra decision, the function's existing stop reason |
| D-7 | D | modes and faults | legacy run with refs → one `lineage_disabled` skip; lineage run whose handoff finds the fault `policy`, and one that finds `membership` (a journal entry altered by the test between seal and handoff) → the planner double is **not called**, no dispatch, `PLANNER_ERROR` stop, and `final_error` ends in `policy` and `membership` respectively, never `missing`; a planner called directly with no input → `missing`; a `LineageFault` raised at G2 → no further dispatch, `PLANNER_ERROR` stop with the fixed text |
| D-8 | D | host wiring | the `app.py` adapter returns every ID ever registered in the run's auth store, through `register` **and through `register_xss_cookie_session`**, including a released one, and reflects a secret registered through `register_run_secrets` with capture off; its epoch moves on each; engine in lineage mode without a host raises before the first planner call; non-empty accumulator → `LineageContractError` |
| D-9 | D | clean rule | `artifact_clean` agrees with both previous inline copies on the existing same-round dependency cases |

**Wave 3 integration and acceptance**

| ID | Case and assertion |
|---|---|
| INT-1 | A+B+C+D on real entry points, mode set by direct construction: a three-round scripted run produces the `decide_normal` shapes on the wire and delivers a view; T1-14 and the "not modified" diff pass on final files |
| INT-2 | the enabling commit: both parsers accept `legacy` and `intent_lineage`, reject a non-string and an unknown string with the fixed message and no echo, and omit the default on output; on the parent commit T1-15 still passes |
| INT-3 | The grant fence through the real assembly layer: a lineage run with the real `permission_gate` of `app.py`, a scripted reviewer that approves, and the D-5b(ii) and D-5b(iii) scripts → the grant index holds one entry per approval, the fence withdraws exactly the orphaned request's refs from the run guard and the proxy guard, the independent worker's tool call matching the orphaned request is denied by the real guard with the existing code and recorded as a blocked tool activity, and its own approved call succeeds. A legacy run of the same script has no grant index and identical grants to `298520b`. |
| AE1-1 | Denied both ways, per recipient. A private producer's document text, `final_text` and finding carry a unique forbidden sentinel. (a) document producer → scan consumer; (b) scan producer → consumer with pinned inputs. **The denied consumer never runs**, so the assertions are: no `INTENT_SCHEDULED` event, no worker start and no model call for it, no reservation, one skip record; and the sentinel is absent from the planner's lineage keys. Prompt and exchange contents are asserted on recipients that did run: the planner, and an **independent executed control intent** in the same round, whose prompt contains no view and no sentinel. Asserted present, as in legacy: the producer's intent ID in the ledger, and the engine's fixed public marker (`app.py:4989`) in the public archive. Allow control: `general → pentest_oracle` transfers exactly the expected view. Canonical state and evidence are unchanged by the denial. |
| AE1-1c | Capture evidence exists before absence is asserted. `ExchangeCapture.bind` skips `ScriptedClient` (`model/exchanges.py:248`), so this test drives the models through a local recording transport that the capture supports. It asserts non-empty `attempts` rows for the planner and for the executed control intent, **asserts that no row exists for the denied consumer**, and only then asserts the sentinel's absence from the rows that exist. |
| AE1-2 | Selectors through the actual transaction tool: (i) the consumer holds a local transaction with the producer's ID → the tool returns the consumer's own record, with no reference header, and `resolve_reference` is not called; the test asserts this as the documented limit, not as ownership; (ii) no local hit → a masked copy whose header names the producer; (iii) the same ID under two owners resolved in both orders → the first succeeds and the second is refused at the existing boundary; (iv) another run or no scope → the existing unknown-ID text; a non-transaction evidence ID resolves nowhere. Also: an input of another run → fault, no payload; expired lease → `needs_revalidate` in `accounts` and nothing in any view. |
| AE1-3 | Hostile content: `final_text`, `check`, `reason_code` and a discovery note with instruction-like text, a forged fence and a forged `[prerequisite id=…]` line → the view holds only pattern-valid tokens; the label line is the fixed prefix plus a validated ID; non-ASCII detail is cut on a UTF-8 boundary with the exact omitted byte count |
| AE1-4 | Evidence: a consumer that cites a view pointer as its own evidence gains no consumer-owned entry in `accepted_evidence_ids` and no tier upgrade; the producer-owned entry that existed before delivery is still there |
| AE2-1 | The pair "rejected consumer + independent intent" through direct validation, Stage 1 repair, Stage 2 salvage, a fitted batch and permission recovery, plus an all-denied decision: only the independent intent runs; reservations, approvals, audit reasons and `incomplete_work` reconcile to fixture totals |
| AE2-2 | Attempts: an intent budget-dropped in round 2 and re-proposed with the same ID in round 3 → cards `attempt 1` (skipped, `not_admitted`) and `attempt 2` (executed); a ref resolves to attempt 2; sealing round 2 twice before round 3 leaves the round-3 attempt at 2; a permission-denied follower and a failed follower get cards and are not referenceable; a round-2 clean intent that left the overlay is referenced in round 30 and delivered |
| AE3-1 | Projection parity: one frozen state with compaction off, proactive, reactive and finalize: every intent is in a card or a rollup count, and every identity of §6.2 holds |
| AE3-2 | Archive, by direction (§11). (a) **Old reader, isolated**: the `298520b` tree is exported to a temporary directory and run in a subprocess whose `PYTHONPATH` contains only that tree. It opens the closed lineage `run.sqlite3` moved to a separate directory, and separately a consistent backup of it: table check and backup pass; the raw bytes of the selected revision and its owned evidence references equal the values frozen with the fixture inputs; typed decode, export and approval verification run where the baseline supports them. (b) **Current reader, old archive**: a pre-lineage archive opens; no store or lineage file appears beside it. (c) **Cross-mode**: lineage and legacy runs over the same worker outputs give equal settlement results, accepted evidence sets, `incomplete_work` and `skipped_intent_ids`, compared semantically; bytes are compared only within one revision, because the serialized constraints differ by mode. A same-process test that imports the new dataclasses is not an old-reader test. |
| AE3-3 | Missing or bad data: no input → planner error, no dispatch; wrong root cannot be appended; conflict → error; restored state containing only skips → `LineageContractError` |
| AE4-1 | Sources over a full round: `profile_id` and parents come from the effective task after fitting; edge kinds distinct; every capped list has its count |
| CH1 | recon → `param_discover` → `pentest_oracle`: R3, R5 (refs R3), R9 (refs R5), R27 (refs R5). R5, R9 and R27 workers receive the producer's `transaction` pointer naming the producer as owner; at R27 neither R3 nor R5 is in the overlay and both are in the ledger; `test_matrix` at R27 shows the R9 outcome. Authenticated variant: lease expiry shows `needs_revalidate` before dispatch; the composed planner prompt's oracle card and guidance ask for the alias; a `BASELINE_UNREACHABLE` outcome appears as a `baseline_unreachable` blocker with its fixed retry text. |
| CH2 | login A/B → list → `bola_idor`: R4 logins; R9, R15, R22 inconclusive; R25 FAIL. `accounts` shows `unpublished` before publication and `lease_fresh` after. **Alias rule, by source**: the alias is emitted only as `pinned_facts.accounts[].account`; no card, record, registry row or view has a field sourced from an account alias, a context ID or `account_ref`. The test seeds a distinctive registered context ID and a distinctive `account_ref` and asserts both absent from every lineage key and view. It does not assert that the alias string cannot occur in free text such as a label or `detail_text`: an ordinary alias is not excluded by I3. The R25 result is asserted on the round-26 planner input (`attempts = 4`, the FAIL row); the round-25 input holds only the three earlier attempts. `bola_candidates` is byte-equal to legacy mode. |
| CH3 | discovery → `file_download_proof`: R8 discovery; R39 with `prior_intent_refs=[R8]` and `discovery_ids` → the existing `discovery:<id>` block unchanged plus the R8 view, no group heading added twice; `unfollowed_discovery_ids` as in legacy mode |

## 11. Compatibility directions and review procedure

| Direction | Status | Basis |
|---|---|---|
| Old reader ← lineage archive (physical schema, backup) | supported | no schema change; allowlist enforced at `run_db.py:1499-1514`, `:2016-2032` |
| Old reader ← lineage archive (typed decode) | supported for reading; not byte-preserving on re-serialization | reported by Astra in Round 2: the decoder at `run_db.py:1123-1168` enumerates known fields and ignores the two additive keys. Revision verification and export use the original bytes. AE3-2(a) verifies. |
| Old build ← lineage **input** (a plan or constraints with `context_mode`; a decision with `prior_intent_refs`) | **not supported**, rejected | unknown-field rejection (`run_plan.py:577-587`, `server/api.py:505-513`) and `additionalProperties: False` (`planner/iterative.py:484`) |
| Current reader ← pre-lineage archive | supported | AE3-2(b) |
| Legacy vs lineage run, same inputs | same settlement, accepted evidence, `incomplete_work`; different constraints bytes and digest | I13; approval criteria bound to exact objective bytes are compared within one revision only |

Procedure:

1. **Design review** of this document against `298520b` by an independent reviewer, recording base commit, findings and disposition. A design approval does not cover the implementation.
2. **Implementation** W1 → W2 (A–D) → W3, committed by feature, staging only each slice's changes, with what was tested equal to what is committed.
3. **Implementation review**, separate from 1, including the "not modified" diff and the enabling commit.
4. **Verification record** in the PR or `docs/reviews/defect-register.md`: commands, environment, observations, unverified scope.
5. **Before any default change**: the §6.8 measurement and one live-provider lineage run on an authorised target.

## 12. Residual risks and unverified points

| # | Item | Status |
|---|---|---|
| R1 | Prose older than three rounds is invisible to the planner (no read-back tool). | Accepted opt-in loss; omission counts are exact. |
| R2 | A record's pointers are a capped selection, and a pointer is only a selector: the tool may return the consumer's own same-ID record, or nothing. | Stated contract (§4.3); guidance tells the worker to check the reference header and recapture. Owner-verified selection is a separate change. |
| R3 | Context-ID formats. | Closed by design: the exclusion set is every ID ever registered, not a pattern. |
| R4 | Finding order per worker. | The assessment's worker and ordinal must match (§3.2, T1-10). |
| R5 | Strict readers. | Answered by direction in §11; AE3-2 verifies the supported ones. |
| R6 | Overlay and registry bounds, card size, the cost of the secret probe (up to 8,192 characters per value, once per value per epoch) and every token figure are unmeasured. | §6.8; re-projection runs only when the epoch moved. |
| R7 | The oracle path with an alias instead of a context ID is untested model behaviour. | Live check, §11 step 5. Not a confidentiality control. |
| R8 | `subject` is origin plus path, not a route template. | Used for presentation grouping and O3's resolution test only. |
| R9 | Process restart loses the store. | Lineage mode refuses a non-empty accumulator and never reconstructs. |
| R10 | Provider cache behaviour. | Deferred measurement; I9 is a byte property only. |
| R11 | Schema errors on paths other than the four of §5.4 still echo rejected values to the model in both modes (`planner/iterative.py:289-297`). | Pre-existing, unchanged, outside lineage-owned fields. Worth its own change. |
| R12 | The planner can restate what it was shown in task and instruction text (§4.5). | Stated boundary, not closed by this RFC. |
| R13 | The exit list of §5.6, the gate placements of §5.5 (G0 at `:981-982` included) and the commit sites recorded for the grant fence were derived by reading `engine/runtime.py`, not by executing it. | `settle` makes a missed exit show as an `unsettled` record instead of a missing one; D-2b, D-2d, D-4, D-5b and INT-3 decide. |
| R14 | An incomplete secret index, or a very short registered context ID, suppresses most data values and tombstones most records for the rest of the run. | Fail closed by choice; visible as `redacted` cards and `suppressed` counts. |
| R15 | A registration after G2 and before the worker's first model call, or during a planner call, is not applied to that emission. | Stated window. Closing it needs a check inside the worker prompt builder, which v5 does not modify. |
| R16 | In permission recovery, an exclusion-epoch change found after a co-owner was dispatched cannot recall that co-owner. | The only exception to the closure rule; D-5b(iv) pins the behaviour. The grant is then not fenced, because an owner ran. |
| R17 | In lineage mode the settled entries of an exit that the baseline leaves without a skip (for example `engine/runtime.py:2234-2236`) appear in the ledger and not in `skipped_intent_ids`. | Deliberate (I13): the planner cannot re-derive skipped membership, the engine handoff verifies it (§4.1). |
| R18 | The grant fence withdraws what is left, not what was spent. A worker already running in recovery can draw on an unbound grant between its commit and the fence; and a multi-owner or recovery grant with at least one running owner stays unbound, so, as in the baseline, any worker whose call matches its method and URL shares the allowance. | The first is reported in `used_calls` and the event field; on the main path it is always 0. The second is baseline guard behaviour (`policy/guard.py:138-139`), not introduced or widened by lineage mode; binding multi-owner grants to their owner set is a guard change with its own review. Consumption is ordered against the fence by the spending lock (§5.5): a spend completed before the withdrawal is in `used_calls`, and a check that selected the grant before the withdrawal and spends after it is refused, so `used_calls` is final when the fence returns (D-5b vi, vii). A later `refund_read_permission` for a call consumed before the fence can lower the guard counter below the reported value; the ref is no longer live, so no allowance returns. |
| R19 | An output made before a registration still contains an ID that the registration later excludes. On both paths the `PLANNER_DECISION` event emitted at G0 lists the ID in `intent_ids`; in recovery the decision recorded at `engine/runtime.py:1827` contains it. The event log, the legacy key `prior_decisions` and the published decision are not rewritten. | Same class as R15: an emission made before the exclusion existed. Every lineage-owned output made afterwards uses the placeholder or a tombstone (I15, D-2e). |
| R20 | G0 rewrites own IDs and permission owners, not `depends_on` values. A decision recorded before G1 **with** its intents can therefore record a `depends_on` value equal to an ID rejected at G0. Of the `record_decision` sites read for v6, leaving aside the effective record (`engine/runtime.py:1371`) and the recovery record (`:1827`), which follow G1, only the completion and abort records (`:1051-1062`) keep `decision.intents`; the others record none (`:708`, `:997`, `:1112`, `:1140`, `:1266`, `:1290`, `:1325`, `:1349`). After G1 the dependent itself is removed (`dependency_rejected`). | Found while applying P3; outside Astra's Round 5 finding and **not closed** here. I15 excludes it by name. Closing it means applying the owner rule of G0 step 3 to `depends_on` in the working decision, with `RoundAdmission.depends` keeping the originals; that changes a field of a dispatched task and needs its own review. |

## 13. Verification scope of this document

- **Read for revision 4 and carried** at `298520b`, clean worktree, read-only: `app.py:4593-4616`; `tools/builtin/common/http.py:1076-1095`, `:1324-1340`; `tools/transactions.py:73-111`, `:325-343`, `:512-526`, `:861-902`; `tools/auth.py:785-800`; `tools/builtin/common/auth_handoff.py` (matched lines only); `planner/iterative.py:110`, `:169`, `:220-297`, `:865-885`, `:1100-1130`, `:1163`, `:1594-1613`, `:2352-2364`, `:2425-2445`, `:2625-2645`, `:2780-2850`; `planner/planning.py:1460-1515`, `:1860-1880`; `types.py:192-199`, `:467-472`, `:928-945`, `:1186-1197`, `:1455-1503`, `:1551-1564`, `:1620-1640`, `:1652-1677`; `engine/runtime.py:1108-1124`, `:1225-1300`, `:1318-1445`, `:1820-2292`, `:2380-2470`, `:2535-2560`, `:2665-2730`; `engine/run_state.py:211-225`, `:345-367`; `worker_profiles.py:510-533`; `run_plan.py:575-590`, `:655-670`, `:985-1000`; `server/api.py:500-516`; `context_compaction.py:112-120`; `profiles/workers/pentest_oracle.json`; `prompts/planner/oracle_guidance.md`. Other `file:line` citations are carried from the v3 reading of the same commit and were not reopened.
- **Read for v5** at `298520b`, clean worktree, read-only: `tools/auth.py:185-240`, `:780-800`, `:826-846`, and every assignment into `_contexts` (two sites, `:227` and `:840`); `engine/runtime.py:436-475`, `:955-1015`, `:1296-1330`, `:2070-2108`, `:2150-2170`; `app.py:2488-2530`, `:2860-2940`, `:3005-3018`; `policy/guard.py:30-260`; `policy/approvals.py:77-125`; `engine/permissions.py:1-160`; `engine/run_state.py:226-240`. The remaining gate and commit placements are carried from the earlier reading (R13).
- **Read for v6** at `298520b` (`HEAD` is `298520b604b641b979a0c87b540fee1f9f22ab59`, clean worktree), read-only: `policy/guard.py:30-250`; `policy/approvals.py:70-193`; every line of those two files that names `_http_permissions`, `_approvals`, `_permission_used` or `_used` (both collections are assigned only at construction and by appending, `guard.py:38`, `:89`, `approvals.py:90`, `:98`; no other module touches them); `engine/runtime.py:700-716`, `:962-1012`, `:1036-1066`, `:1076-1146`, `:1180-1200`, `:1258-1296` and the list of every `record_decision` call (`:708, 997, 1051, 1056, 1062, 1112, 1140, 1266, 1290, 1325, 1349, 1371, 1827`); `engine/run_state.py:368-380`, `:818-830`; `types.py:1160-1200`; `app.py:2860-2930`. Where G1 falls among `:1180-1272` was not re-derived (R13); the owner rule of G0 step 3 does not depend on it.
- **Run for revision 4 and carried**: one in-memory probe, `../pentest-ai-oracle/.venv/bin/python -B` with `src` on the path, calling the real `_build_worker_user_message` with a 16-hex boundary, 64-byte intent IDs and 2,048-byte bodies and subtracting the same message without lineage blocks. Observed: 2,242 and 11,210 bytes for one and five views beside an existing prerequisite; 2,279 and 11,247 with none; 135 and 172 for a 3-byte ID with a 2-byte body. The sizes 172, 277 and 535 of §4.4 and the eight lines and hashes of §6.7 were produced by serializing literal values outside the repository; they are arithmetic on this document's own schema, not measurements of an implementation.
- **Run for v5**, outside the repository, on this document's own schema: the eight lines W-1 to W-8 were re-hashed from the revision 4 bytes and match their pinned SHA-256 values; W-9 and W-10 were derived from W-1 and W-2 by changing the two availability flags and hashed; a script serialized the maximum-size view of T1-11 and found 8 surviving outcome rows (1,917 bytes) under 2,048, zero rows (534 bytes) under 600 with 706 needed for one row, and W-7 at 290 bytes. These are arithmetic on literals, not measurements of an implementation.
- **Run for v6**, outside the repository: the ten lines W-1 to W-10 were extracted from the v6 bytes, compared byte for byte with the same lines of v5 and re-hashed; all ten match their pinned SHA-256 values. Nothing else was run for v6.
- **Not run**: any repository test, prototype, SQLite archive, provider call or target interaction. No repository file was edited. Astra's probe results (local-first `_stored_record`, legacy decoder tolerance, parser rejection, trailing-newline acceptance, error echo, the XSS cookie registration that bypasses `register`, the 2,242/11,210/2,279/11,247 increments and the 535-byte minimal view) are cited as reported; the guard and ledger behaviour described in §5.5 was read, not executed, and the lock-ordering argument there is reasoning over the pinned source, not a concurrency test.
- **Still required**: an independent design review of v6, then implementation, then a separate implementation review (§11).
