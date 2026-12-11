# Iter42 Architecture RFC: REVIEW supersession, host-side account/baseline helpers, planner stable prefix

- Baseline: `base-harness` `HEAD = 484956b`, branch `ctype-lab/intent-context-lineage` (worktree clean apart from two pre-existing untracked files).
- Status: **design only**. Nothing in the repository was modified, no test was run, no provider or target was contacted. Per `AGENTS.md` ("설계와 구현을 별도로 평가"), this document is the design record; each implementation needs its own independent review before it is called reviewed.
- Evidence base: source reading at 484956b, plus read-only measurements on recorded runs under `runs/` (`private/model_exchanges.sqlite3` of run `…-b179fd4f`, published reports in the eleven run databases under `runs/ui/`, five of which hold enough rows to tabulate). Section 7 lists what was not verified.

## 0. Summary for the coordinator

| # | Item | Recommendation | Main risk | Biggest surprise found |
|---|------|----------------|-----------|------------------------|
| 1 | REVIEW supersession | Build one pure module (`supersession.py`) that links an older REVIEW to the first later host-settled result on the same host-derived subject. Publish the link as **additive** data; never change verdict rows or raw tallies. | A PASS hiding an unrelated REVIEW through a key collision. Controlled by fail-closed key rules (section 1.4). | Settled supersession alone removes only 13–19% of REVIEW rows on frontier runs and **0 of 94** on the Qwen4 run. Repeated REVIEWs on the same subject are 23–45% of rows. Section 1.7 adds a display-only "restated" grouping for those. |
| 2 | Host-side account context `ensure` + baseline helper | Add `action="ensure"` to the existing `auth_context_handoff` tool (one call replaces acquire / revalidate / identity GET / publish) and one read-only helper tool that records a baseline request and returns a ready checker call. Both go through the normal executor and policy guard. | A host-sent GET bypassing a gate that `http_request` is subject to. Controlled by a parity invariant with paired tests (section 2.3). | The identity-check validator and the baseline-usability predicate already exist; the work is extraction and reuse, not new policy. |
| 3 | Planner stable prefix | Reuse the existing cross-round delta conversation (`PlannerRoundSession`) for stateless Responses clients, opt-in per provider file. Replay on the recorded run puts 75–94% of each continued round in the byte-stable prefix. | The server may not retain the prefix across the worker phase; local models may misread deltas. | **Measured cross-round cache reuse stops at the system-prompt boundary (6,198 tokens) on 4 of 6 rounds even though the next 55K characters of the user message are byte-identical.** Serialization is not the only limit; server-side retention must be probed first (section 3.2). |

Decisions I need from you are collected in section 6.

---

## 1. Automatic supersession of stale REVIEW findings

### 1.1 What exists today

- `types.Finding` (`types.py:170`) has a frozen field set: `RetryRequestFinding`'s docstring records that verifier tools and the loop compare `dataclasses.asdict(finding)` with stored bytes. **No new field may be added to `Finding`.**
- One `VulnerabilityRecord` per finding occurrence is created in `engine/run_state.py` `record_findings_and_snapshots` (line 955; record built at line 1067, ID `vuln-{run8}-{n}` in recording order).
- `report/summary.py` `summarize_findings` counts raw verdicts. `verdict_tiers.py` binds them: `_BOUND_SUMMARY_KEYS` (line 1414), `_binding_digest` (1491), `validate_public_assurance` (1537) require the tier summary to equal the rows.
- Three partial "same work" rules already exist, each with a different key and none shared with the report:

| Where | Key | Effect |
|-------|-----|--------|
| `retry_requests._key` (line 374) used by `build_retry_ledger` (422) | (`_normal_target(target)`, `check.lower()`) | A decided outcome marks open retry requests of the key `RESOLVED`, which removes them from `lineage_unresolved.retry_requests` and from `sweep_candidates` (1059). |
| `lineage_payload._matrix_source` (line 519) | (card subject, check, profile) | `test_matrix` shows the latest outcome per key. |
| `lineage_payload._resolved_by_later_clean` (258), `ledger_folding._resolved` | (card subject, profile) | Overlay rule O3 and ledger folding. |

None is parameter-aware or family-aware, and the published report applies none of them.

### 1.2 Measurements (read-only, prototype key)

Latest published revision of each run under `runs/ui/`. Prototype key = (specialist family or normalized check, origin, path); a REVIEW counts as "settled later" when a later row with the same key is PASS or FAIL, "restated" when only later REVIEW rows share the key.

| Run | Rows | REVIEW | Settled later | Restated later | No key |
|-----|------|--------|---------------|----------------|--------|
| claude-cli-opus-5-5 …14f39847 | 43 | 27 | 5 (4 FAIL, 1 PASS) | 10 | 1 |
| claude-cli-opus-5-5 …150a7e11 | 43 | 31 | 4 (3 FAIL, 1 PASS) | 14 | 1 |
| claude-cli-opus-5-5 …2837db70 | 60 | 36 | 6 (4 FAIL, 2 PASS) | 11 | 2 |
| mythos-qwen4-opus-hybrid …19751271 | 268 | 141 | 7 (4 FAIL, 3 PASS) | 33 | 0 |
| spark-vllm-qwen4 …27b5430f | 113 | 94 | **0** | 35 | 5 |

Reading the 27b5430f rows directly:

- Model-authored rows (`report_finding`) carry free-text `check` values (whole Korean sentences) and free-text targets (several URLs, annotations, `"BOLA case"`). A key built from model text almost never matches, so the key must be host-derived.
- Verifier rows carry canonical checks (`sqli`, `ssti`, `open_redirect`, `unescaped_reflection`, `bola`, `xss`) and URL targets, but the tested parameter is in the tool arguments, not in the finding: two `pentest_oracle` rows of one intent on `/api/catalog/search` have the same check, title and target and come from two different tool calls, so nothing in the finding tells them apart.
- 10 REVIEW rows are host-demoted claims (`assessment.proposed_verdict` is PASS on 7 and FAIL on 3). A demoted FAIL claim must not be closed by a later PASS.
- The run also holds the reverse order (an early verifier PASS, later REVIEW rows on the same route from another tool). The brief asks only for "later settles older"; this RFC keeps it that way (section 1.6).

### 1.3 Design: one pure module, additive projections

New file `src/base_harness/supersession.py`. Pure functions over host data; no I/O.

```python
SUPERSESSION_RULE = "supersession-1"          # logged and published; a compatibility string

@dataclass(frozen=True, slots=True)
class SubjectKey:
    family: str                 # specialist family, a verifier's canonical check, or "check:<normalized>"
    origin: str                 # scheme://host[:port], lower-cased
    route: str                  # URL path, trailing slash removed, no templating
    parameters: frozenset[str] | None   # None = unknown; frozenset() = whole route
    authenticated: bool | None  # None = unknown (treated as True on the REVIEW side)

@dataclass(frozen=True, slots=True)
class Occurrence:               # one VulnerabilityRecord as the module reads it
    index: int                  # position in recording order
    vulnerability_id: str
    intent_id: str
    worker_run_id: str
    verdict: str                # the published (host-effective) verdict
    assurance_tier: str
    producer_kind: str
    proposed_verdict: str | None
    disputed: bool              # revalidation refuted or inconclusive
    subject: SubjectKey | None
    claim_key: tuple[str, str] | None   # (normalized URL target, check.lower()); None unless the target is one absolute URL
    retry_chain: tuple[str, ...]        # intent IDs reached through host-validated retry_of, nearest first

@dataclass(frozen=True, slots=True)
class SupersessionLink:
    superseded_id: str
    by_id: str
    relation: str               # "settled" | "restated"
    match: str                  # "host_subject" | "answered_retry" | "exact_claim"

def subject_key(record: VulnerabilityRecord, *, host_family: str) -> SubjectKey | None: ...
def build_links(occurrences: Sequence[Occurrence]) -> tuple[SupersessionLink, ...]: ...
```

Where the subject comes from, in priority order:

1. **Verifier stamp.** Host verifier tools write `collection["subject"] = {"origin", "route", "parameters", "authenticated"}` when they build their `Finding` (`collection` is an existing `dict` field; `chain_evaluation` and `read_attestation` are precedents, so the `Finding` field set is unchanged). The stamp is trusted **only** when `assessment.producer_kind == "verifier"` and `assessment.producer_tool` is in the stamping registry; both are host-written. A `collection.subject` on a model-authored row is ignored.
2. **URL-shaped target** of any other row: origin and path from the target when the whole target is one absolute URL; `parameters` = the query's key names when the query is non-empty, else `None`; `authenticated = None`.
3. Otherwise `None`: the row can neither supersede nor be superseded through rule M1.

Family: `verdict_tiers.resolve_family(check, host_family=host_family_for_intent(...))`. Ambiguous → no key. No specialist family → the verifier's canonical check for verifier rows, else `"check:" + "".join(_words(check))`.

### 1.4 Rules (fail closed)

A REVIEW occurrence **R** is superseded by the **first** later occurrence **S** for which every eligibility rule and at least one match rule holds.

Eligibility:

- **E1** The run is tier-aware: both rows carry a host assessment. A legacy run (no assurance policy) gets no links.
- **E2** `S.verdict` is FAIL or PASS (the published verdict, after host assessment) and S is not disputed by revalidation.
- **E3** A PASS supersedes only with `S.assurance_tier == "specialist_verifier"`. A model-assessed PASS never closes a REVIEW.
- **E4** `R.verdict == "REVIEW"` and `R.index < S.index`. Same worker is allowed (an `auto` REVIEW followed by a `boolean` FAIL in one worker).
- **E5** If `R.proposed_verdict == "FAIL"` (a failure claim the host demoted), S must be FAIL.

Match (any one):

- **M1 host subject.** Both have a `SubjectKey`; family, origin and route are equal; `R.parameters` and `S.parameters` are both known and `R.parameters ⊆ S.parameters`; and for a PASS, not (R authenticated-or-unknown while S is anonymous).
- **M2 answered retry.** `R.intent_id` is in `S.retry_chain` (the planner dispatched S through a host-validated `retry_of`), the families are equal, and origin and route are equal on whichever of subject or claim key both rows have.
- **M3 exact claim.** `R.claim_key == S.claim_key`, both non-null. This is today's retry-ledger rule restricted to URL-shaped targets.

Collision analysis:

| Collision | Outcome under the rules |
|-----------|-------------------------|
| Same route, different parameter | M1 fails (subset test), M3 fails when the query differs. Not superseded. |
| Same route, parameter unknown on either side | M1 fails. Only M2 or M3 can link. |
| Verifier PASS as anonymous, REVIEW was an authenticated concern | M1 refuses the PASS direction. |
| Different check on the same URL (CORS REVIEW, SQLi PASS) | Family differs. Not superseded. |
| Free-text model check | Family is `check:<text>`; matches only an identical normalized check. In practice not superseded. |
| Non-URL target such as `"BOLA case"` | No subject, no claim key. Not superseded. |
| Model-supplied `collection.subject` | Ignored (stamp trusted only from the verifier registry). |
| S later refuted by revalidation | E2 fails when that revision is computed; the link is absent from that revision. |
| Later REVIEW after S | Does not reopen R; the later REVIEW is its own open row. |

Monotonicity: a link points to the first qualifying S, so adding findings never changes an existing link within one revision lineage. Only a revalidation revision that disputes S can remove one.

### 1.5 Where links are stored and shown (append-only preserved)

Nothing existing is rewritten. Verdict rows, `status`, `summary.verdicts`, `review_findings`, `by_assurance`, public events and traffic stay exactly as they are.

| Surface | Change | Owner file |
|---------|--------|------------|
| Engine state | `RunState` recomputes `build_links` after each `record_findings_and_snapshots` call and keeps `self.supersession`. | `engine/run_state.py` |
| Event log | One appended event per new `settled` link: `EventType.FINDING_SUPERSEDED = "finding_superseded"`, body `{superseded, by, relation, match, rule}` (IDs and fixed tokens only). Adding an enum value follows README "계약 변경 절차"; existing strings are untouched. | `types.py`, `engine/run_state.py` |
| Result | `EngineRunResult.supersession: tuple[SupersessionLink, ...] = ()` with `metadata={"omit_default": True}`, so a run with no link publishes today's bytes. | `types.py` |
| Published JSON | Superseded row gains `"supersession": {"relation", "by", "match", "rule"}`. `summary.supersession = {"rule", "superseded_review_findings", "restated_review_findings", "open_review_findings"}`, present only when at least one link exists. | `report/exporter.py` (rev 0), `report/reporter.py` (rev N), `report/summary.py` |
| Published Markdown | REVIEW line becomes "추가 확인 필요 (REVIEW): 94 (후속 판정으로 대체 7 · 미해결 87)". Superseded rows move to a closing "대체된 REVIEW" section, each naming its superseding row. | `report/exporter.py`, `report/reporter.py` |
| Assurance binding | `_binding_digest` adds a `"supersession"` member (the summary object and each row's link) **only when the document carries supersession data**, so every historical digest is unchanged. `validate_public_assurance` checks: superseded row is REVIEW; `by` names a later row whose verdict is PASS or FAIL; summary counts equal the rows. | `verdict_tiers.py` |
| Retry ledger | `build_retry_ledger(..., superseded: Set[str] = frozenset())`: a request whose source finding is superseded becomes `RetryState.RESOLVED` (existing state). `settled_keys`, charging and caps are unchanged. Effect: it leaves `lineage_unresolved.retry_requests` and `sweep_candidates`. | `retry_requests.py`, `planner/iterative.py` `retry_ledger()` (line 641) |
| Planner findings | `ExplorationState.superseded_finding_indexes: tuple[int, ...] = ()` (omit-default). `_planner_findings` (`iterative.py:1807`) drops those rows in lineage mode and adds `findings_superseded_count`; legacy mode is untouched. | `types.py`, `planner/iterative.py` |

Explicit non-effects (acceptance criteria): links never feed settlement, `objective_outcome`, required work, coverage ledgers, verifier gates or exit codes. A superseded REVIEW still counts in `verdicts.REVIEW`.

Gating: links are computed only when the run has an assurance policy **and** `context_mode == intent_lineage`. Everything else keeps today's bytes.

### 1.6 Edge cases

- **Older PASS, later REVIEW** (present in 27b5430f): not linked. A later doubt is new information.
- **PASS and FAIL on one subject**: R links to whichever came first. The contradiction between the two settled rows is a separate reporting gap (section 5, S-3).
- **Tombstoned or excluded intents**: an occurrence whose intent is excluded from the lineage snapshot is skipped on both sides, so no event names an excluded identifier.
- **Restored runs**: links are recomputed from the restored rows. The published revision is canonical for that revision; a mismatch with recomputation is reported as a read warning, never silently repaired.
- **Abbreviated publications** (`finding_detail.available == false`): no links, no summary object.
- **Verifier stamp missing** on an old worker artifact: subject falls back to source 2 or `None`.

### 1.7 Extension worth taking: "restated" grouping (display only)

Because repeated REVIEWs dominate, add `relation="restated"`: an older REVIEW and a later REVIEW with equal family, origin, route **and equal known parameters** (M1 with equality) or equal claim key. A restated row stays open and stays in every count. The Markdown report lists the newest row of each group and folds the earlier ones under it ("이전 시도 N건"). No event is emitted and the retry ledger is not touched. This is the part that would have changed the 27b5430f report: up to 35 of 94 rows under the prototype key, fewer under the stricter equal-parameters rule until model-authored rows carry a host subject (section 5, S-2).

### 1.8 Test plan (slice 1)

New `tests/test_supersession.py` (pure, table-driven; expected values written from section 1.4, not from the implementation):

1. Allow/deny pair per rule: E1 legacy run; E2 REVIEW superseder; E2 disputed superseder; E3 model-tier PASS; E4 order reversed; E5 demoted FAIL claim with PASS versus with FAIL.
2. One row per line of the collision table in 1.4, each paired with the nearest case that does link.
3. Same-worker sequence: REVIEW at `finding_index` 0, FAIL at 1 → linked by M1.
4. Retry chain: source REVIEW, retry intent PASS (verifier tier) with a differently worded target → linked by M2; same without `retry_of` → not linked.
5. Monotonicity: appending occurrences never changes earlier links (property test over a shuffled suffix).
6. Stamp trust: `collection.subject` on a `producer_kind="model"` row is ignored.

Existing files to extend:

- `tests/test_retry_requests.py`: a superseded source becomes `RESOLVED`; charging, caps and `settled_keys` are equal to the run without `superseded`; an always-resolve implementation is caught by a non-superseded twin.
- `tests/test_final_review_sweep.py`: a superseded request is no sweep candidate; a non-superseded one still is.
- Report tests (rev 0 and rev N): a fixture with no link is byte-identical to the stored expectation; a fixture with one link shows the additive keys and unchanged `verdicts` / `by_assurance`.
- Binding: a historical document validates with an unchanged digest; editing a link, or pointing `by` at a REVIEW row, fails `validate_public_assurance`.
- Real SQLite (AGENTS.md storage rule): publish, close `run.sqlite3`, copy it elsewhere, reopen; compare the revision's JSON and Markdown bytes with expectations stored at input time; confirm the `finding_superseded` event was appended and no earlier `public_events` row changed (row digests before and after).
- Planner payload: lineage mode drops the superseded row and reports the count; legacy-mode payload bytes are unchanged.

---

## 2. Host-side account context `ensure` and baseline helper

Scope note for implementers: this slice is session-lease plumbing and one recorded read-only GET. It adds no request generation logic and does not touch any checker tool's internals.

### 2.1 What exists today

- `auth_context_handoff` (`tools/builtin/common/auth_handoff.py:102`) has three model-driven actions. A worker that logs in must call `browser_login`, then `http_request` GET on the identity endpoint, then `publish` with five fields. A later worker calls `acquire`; after the five-minute lease it must call `revalidate`, the identity GET, then `publish` again.
- The store (`tools/auth.py`) already enforces the contract: publish grace 300 s (`_ACCOUNT_PUBLISH_GRACE_S`, line 47), at most 3 identity attempts per context (`_IDENTITY_ATTEMPT_LIMIT`, line 81; counted in `inject`, line 1428), single-use proof IDs and principal stability (`verify_account`, line 538), one locked state read (`acquire_account_or_state` 632, `revalidation_candidate_or_state` 843).
- The identity GET is recognized inside the shared sender (`common/http.py` `_exchange`: `identity_check` at line 586, 401 invalidates at 651, `finish_identity_attempt` at 674). `send_recorded` (line 307) is "the one sending path" and is already called by host tools.
- The publish-side validator is inline in the handler (lines ~166–219): GET, bound context, canonical origin, identity field, status 200, complete body, timezone-aware timestamp no older than 60 s, duplicate-free JSON, canonical UUID principal.
- Refusal text is allow-listed (`_refusal`, `_PUBLIC_PUBLISH_REASONS`, `public_auth_reason`): no account name, context ID, principal or response text reaches the worker.
- Checker tools already accept a recorded baseline: `sqlmap_sqli_scan` resolves `baseline_call_id` (+ optional `source_worker_run_id`) through `ToolSpec.resolve_arguments` before the policy guard (`sqli/sqlmap.py:223`, `_resolve_request` 530); `pentest_oracle` takes `baseline_call_id`, `source_worker_run_id`, `target_param`, `auth_context_id` (`oracle/adapter.py:585`).

So the multi-step cost is protocol plumbing the host can already validate by itself.

### 2.2 Design A: `action="ensure"`

Same tool, same schema fields (`origin`, `account_id`); only the `action` enum grows. No profile or manifest change is needed because no tool is added.

```text
ensure(origin, account_id)                         network requests
  state == lease_fresh                          -> return context            0
  state in needs_revalidate|revalidation_pending -> candidate, identity GET,
                                                   validate, verify_account  1
  state == unpublished and the login is this worker's
                                                -> identity GET, validate,
                                                   verify_account            1
  state == unpublished (other worker) | login_in_progress
                                                -> AWAITING_PUBLICATION_MESSAGE (unchanged)
  state in missing|invalidated|unpublished_expired|revalidation_exhausted
                                                -> _no_context(state) (unchanged; names browser_login)
```

`ensure` never logs in. Login keeps its own tool, approvals and refresh budget.

Changes by file:

| File | Change |
|------|--------|
| `tools/auth.py` | `identity_url(context_id) -> str` (the one accessor for the identity endpoint, so the path constant `_IDENTITY_FIELDS` has a single reader). `publication_candidate_or_state(run_id, origin, account_id, *, worker_run_id)` returning `(context_id or None, state)`: returns the context ID only when the state is `unpublished` **and** `owner_worker_run_id == worker_run_id`; one locked read, like its two siblings. No change to existing methods. |
| `common/auth_handoff.py` | Extract the inline validator to `_verified_principal(record, *, auth, origin, context_id, identity_field) -> str` and call it from both `publish` and `ensure` (one validator, so `ensure` cannot be weaker). Add `ensure_account_context(auth, traffic, sender, context, origin, account_id) -> ToolOutput` (module-level, reusable). `auth_context_handoff_tool(auth, traffic, *, sender=None)`; with `sender is None` the `ensure` action returns a fixed "ensure is unavailable" error and the three old actions behave as today. |
| `tools/builtin/__init__.py` | Build `sender` as a closure over `send_recorded` with the **same** `store`, `limits`, `transport`, `proxy`, `auth_store`, `network_budget`, `bola_post_gate`, `bola_read_gate` that `http_tools` receives (line 264), and pass it at line 334. |

Output: `{"auth_context_id", "account_id", "state", "identity_transaction_id"}`. `state` is one of `fresh`, `revalidated`, `published`. `account_id` is the display label, as today. `identity_transaction_id` is the `ensure` call's own `call_id` (present only when a GET was sent) so the worker can cite the record. No token, cookie, password, principal or response text.

Policy guard: the identity URL is host-resolved. Use `ToolSpec.resolve_arguments` to add `identity_url` to the resolved arguments when `action == "ensure"`, declare `url_params=("identity_url",)`, and refuse a model-supplied `identity_url` in the resolver. The guard then checks scope on exactly the URL the host will fetch, before anything is spent (the executor re-validates resolved arguments against the schema, `tools/executor.py:203–224`, so the property is declared as optional).

### 2.3 Safety guarantees for `ensure` (acceptance criteria)

1. **Parity.** `ensure` sends nothing that this worker's own `http_request GET <identity_url>` with the same context would be refused: scope, proxy binding, redirect policy, body cap, network budget, BOLA read gate, the XSS exact-GET scope check that `executor.py` applies to `http_request` by name. Each gate gets an allowed/denied test pair.
2. **At most one request per call**, no retry loop, GET only, only the identity endpoint, only the bound origin.
3. **Same proof rules as publish**: single-use proof ID (`{run_id}:{call_id}`), freshness ≤ 60 s, complete 200 body, stable principal, one account per principal. The identity attempt budget (3) and the 60 s pending window apply because the request goes through `inject`.
4. **Lease semantics unchanged**: 300 s lease, `revalidation_pending` set and trusted principal cleared exactly where `revalidate` does it today; a failed attempt calls `finish_identity_attempt(complete=False)`; a 401 invalidates the context.
5. **No cross-worker publication**: an unpublished login owned by another worker is never published by `ensure`; the caller gets today's "awaiting publication" text.
6. **Secret redaction unchanged**: the identity response lives only in the transaction store under the existing capture provenance; every refusal passes through `_refusal`. New fixed reasons are added to the allow-list, never formatted from an exception.
7. **Concurrency**: a second `ensure` for the same context while one is in flight is refused by `send_recorded`'s auth-busy guard or by `inject`'s pending window and returns a fixed "retry shortly" text; after the first completes the second returns `fresh`. No state is left half-set: the existing `except` path releases the attempt.
8. **Fail closed on missing wiring**: no `sender` → fixed error, nothing sent.

Two optional steps for the same slice, each behind its own test set:

- **A2. Login publishes itself.** After a successful `finish_account_login` in `common/browser_login.py` (line ~1190), call `ensure_account_context` and add `"published": true|false` to the result. Failure leaves the login valid and unpublished; the worker can call `ensure`. This makes "log in and share" one call.
- **A3. Unambiguous default.** Allow `ensure` without `account_id` only when exactly one account binding exists for (run, origin); otherwise a fixed refusal that lists nothing. Identifiers are never fuzzy-matched. This removes the copying of 40-character labels in single-account work and refuses whenever two accounts exist (the BOLA owner/requester case).

### 2.4 Design B: baseline helper (the bounded "ladder")

New file `tools/builtin/common/verifier_baseline.py`, tool `verifier_baseline`, non-mutating, `url_params=("url",)`.

```text
verifier_baseline(url, parameter?, account_id?)
  1. account_id given -> ensure_account_context(...)   (never a login)       0–1 request
  2. one GET of url through send_recorded, with the context when step 1 ran  1 request
  3. classify with the predicate the checkers already use
     (real response, no transport error, status below the unusable threshold)
  -> {"baseline_call_id", "status", "usable", "parameter_present",
      "auth_context_id"?, "next": [{"tool": "...", "arguments": {...}}]}
```

`next` holds ready argument objects for the checker tools the worker's profile has (`baseline_call_id`, `parameter` or `target_param`, `auth_context_id`), with the choices the model must still make left out. The checker call then passes through its own unchanged gate and approval.

Bounds and guarantees:

- At most 2 network requests per call, GET only, the URL as given (no parameter rewriting), no retry, no login, no POST.
- The GET is recorded under the calling worker with `call_id` as transaction ID, so evidence ownership (`verdict_tiers.owned_http_anchor`) works as for `http_request`.
- The same parity invariant as 2.3 item 1.
- The usability predicate is **moved**, not copied: extract the baseline checks of `sqlmap._resolve_request` (lines ~557–575) into a shared function that both call. To keep slices disjoint, slice 2 adds the shared function in the new file and leaves `sqlmap.py` untouched; the follow-up that makes `sqlmap.py` import it is a one-line change after merge (section 4).
- Profiles: add the tool to the profiles that hold the checkers (`profiles/workers/sqli_proof.json`, `pentest_oracle.json`, `general.json`); follow the AGENTS.md rule for profile and manifest allow-lists.

Not in this iteration: an engine preflight that runs the helper before a worker's first model turn. It changes budget accounting, approval consumption without a model request, and evidence ownership; it should wait until A and B have run data (section 5, S-6).

### 2.5 Test plan (slice 2)

`tests/test_auth_context_handoff.py` and `tests/test_auth_context_store.py` (extend), new `tests/test_auth_ensure.py`, new `tests/test_verifier_baseline.py`. HTTP through `httpx.MockTransport`; real `AuthContextStore` and `TransactionStore`.

1. State table: one test per row of the flow in 2.2, asserting the returned state, the number of requests sent (0 or 1) and the store state afterwards.
2. Equivalence: for the revalidate and publish paths, the store fields after `ensure` equal the fields after the three-call sequence on a twin store (principal, lease, proof set, attempts).
3. Deny cases with side-effect checks: stale response (> 60 s), non-200, truncated body, duplicate JSON keys, non-UUID principal, principal changed, principal bound to another account, 401 (context invalidated), fourth attempt (budget), other worker's unpublished login. Each asserts the fixed refusal text, that no lease was granted, and that the attempt slot was released. Each is paired with the allowed twin so an always-refuse implementation fails.
4. Parity pairs for every gate in 2.3 item 1: when `http_request` on the identity URL is blocked, `ensure` sends zero requests.
5. Redaction: a marker placed in the identity response body, token and cookie never appears in tool output, refusal text or events.
6. Legacy bytes: the three existing actions return byte-identical outputs with and without `sender`; the tool's schema differs only by the enum value and the optional resolved property.
7. Concurrency: two threads calling `ensure` produce exactly one identity request and one proof.
8. Baseline helper: usable and unusable baselines (4xx/5xx above the threshold, transport error, timeout); out-of-scope URL refused before any send; `next` contains only tools of the worker's profile; request count ≤ 2; a non-GET cannot be expressed in the schema.
9. Prompt and skill text that describes the old three-step sequence is updated in the same change, with the `prompts/CHANGELOG.md` entry.

---

## 3. Planner stable prefix for stateless Responses providers

### 3.1 What exists today

- Every round, `planner/iterative.py` `build_decision_messages` (line 1267) builds `[system, user(json state)]`. The system message is fixed for the run; guidance rides in the user payload so that `messages[0]` stays fixed.
- `planner/round_session.py` already implements the cross-round shape the brief describes: snapshot on the first round, then `previous transcript + decision + one user message with only the state changes` (`round_delta`), with exact-rebuild checking and a full list of reset conditions. It is enabled only for `protocols.model_resumes_sessions(model)` (`round_session.py:106`), which today is the Claude CLI client (`model/claude_cli.py:270`).
- `model/responses.py` `ResponsesAdapter.payload` (line 49) serializes whatever message list it is given. A stateless client that receives the continued list would send the whole transcript, which is exactly what a prefix cache needs.
- `script/probe_prompt_cache.py` exists (variants `V_POS`, `V0`–`V4`) for synthetic two-request cache probes.

### 3.2 Measurements on run `…-b179fd4f` (Qwen4 planner, 11 planner requests)

Snapshot requests (first request of each round) and their in-round follow-ups:

| Request | Input tokens | Cached tokens | Share | User payload chars | Byte-identical with previous round's payload |
|---------|-------------|---------------|-------|--------------------|-----------------------------------------------|
| round 1 | 19,017 | 0 | 0% | 58,609 | — |
| round 2 | 25,202 | 16,969 | 67% | 72,871 | first 55,280 |
| round 3 | 34,842 | 6,198 | 18% | 95,256 | first 56,534 |
| round 4 | 50,683 | 6,198 | 12% | 135,109 | first 58,319 |
| round 5 | 59,102 | 6,198 | 10% | 155,870 | first 61,183 |
| round 5, correction turn | 63,189 | 59,098 | 94% | (transcript) | whole previous request |
| round 6 | 59,422 | 0 | 0% | 157,450 | first 55,411 |
| round 6, two correction turns | 62,415 / 65,511 | 59,418 / 62,411 | 95% | (transcript) | whole previous request |
| round 7 | 61,047 | 6,198 | 10% | 161,678 | first 55,308 |
| round 7, correction turn | 65,385 | 61,043 | 93% | (transcript) | whole previous request |

Run totals: planner 283,731 cached of 565,815 input tokens (50.1%); workers 93.8%.

What this shows:

1. **The 47–58% figure is an average of two very different cases.** In-round correction turns reuse 93–95%. First requests of a round reuse 0–18% after round 2.
2. **The payload already has a 55,260-character run-invariant head** (`objective` … seven guidance blocks … `intent_ledger_schema`). Every round diverges inside `intent_ledger`, which starts at character 55,262: its early cards are rewritten by folding, so the ledger is not append-only at the byte level. Behind it, `active_intent_contexts` (19.9K chars), `findings` (30.5K) and `prior_decisions` (8.3K) follow, then the small per-round fields.
3. **On four of six rounds the server reused only 6,198 tokens, which is the system message** (27,215 chars; the run's average is 4.5 chars per token), although the next 55K characters of the user message were byte-identical with the previous round. Between two rounds the same server handles 14–54 worker requests of this run. So on those rounds the binding limit was not serialization. I cannot tell from the recordings whether the cause is cache eviction under worker load or something specific to the serving stack. One more fact for whoever checks: the reported `cached_tokens` values are not multiples of 16, so they do not follow block-granular accounting.

Consequence: any layout work must be preceded by a retention probe, or it may deliver nothing on this server.

### 3.3 Replay of the existing delta machinery on the recorded rounds

I ran `round_delta.state_delta` / `apply_state_delta` (read-only import) over the seven recorded round states, with the session rules of `round_session.py`:

| Round | Delta chars | Delta / state | Rebuilds exactly | Guidance revoked | Transcript sent (chars) | Byte-stable prefix |
|-------|-------------|---------------|------------------|------------------|-------------------------|--------------------|
| 2 | 16,653 | 0.22 | yes | no | 105,701 | 84% |
| 3 | 25,474 | 0.26 | yes | no | 137,376 | 81% |
| 4 | 48,891 | 0.36 | yes | no | 196,803 | 75% |
| 5 | 32,648 | 0.20 | yes | no | 242,517 | 87% |
| 6 | 56,929 | 0.36 | yes | no | 310,851 | 82% |
| 7 | 20,349 | 0.12 | yes | no | 338,864 | 94% |

All six rounds would have continued (none exceeded `MAX_DELTA_SHARE` 0.5). Over the seven rounds 80% of all sent characters sit in the stable prefix, against 12–18% observed today on rounds 3–7. The cost: by round 7 the request is 339K chars instead of 189K (1.8×), all but the delta being prefix. The new text per round falls from the whole state to 17–57K chars.

### 3.4 Design

**Step 0 — retention probe (gate, small).** Extend `script/probe_prompt_cache.py`:

- `V5` "interleaved": `req1 = P + T1`, then `--churn-requests N` unrelated requests of `--churn-chars C` each (fresh salt per request), then `req2 = P + T2`. Same verdicts as `V0`.
- `V6` "transcript": `req1 = [system, user P]`, `req2 = [system, user P, assistant A, user D]`.
- Report the raw `cached_tokens` beside each verdict.

| `V_POS` | `V0` | `V5` | `V6` | Reading | Action |
|--------|------|------|------|---------|--------|
| hit | hit | hit | hit | Prefix survives worker-sized churn | Proceed with Step 1; investigate the 6,198 stall with two recorded-shape synthetic payloads. |
| hit | hit | system only / cold | any | The server drops the planner prefix during the worker phase | Step 1 still pays for in-round and hosted providers; cross-round gain on this server needs a serving change (more cache memory, or a planner-dedicated replica). Report to the operator. |
| hit | system only | — | — | The server does not reuse a prefix inside one user message | Step 1 is the only route (message-boundary reuse); check `V6`. |
| not hit | — | — | — | Probe inconclusive | Stop; fix observability first. |

**Step 1 — transcript replay for stateless clients (the main lever).** Opt-in per provider file; default off, so every existing run, fixture and byte-equality test is untouched.

| File | Change |
|------|--------|
| `config.py` | `ModelConfig.cross_round_delta: bool = False` and `cross_round_delta_rounds: int = 4` (1..8), parsed from the provider file, rejected for `api_format != "openai_responses"`. |
| `protocols.py` | `model_replays_transcript(model) -> bool` (`getattr(model, "replays_transcript", None) is True`) and `model_replay_rounds(model)` returning an int or None. `model_resumes_sessions` is unchanged. |
| `model/openai_compat.py` | `OpenAICompatClient.replays_transcript` / `replay_rounds` properties from its config. |
| `model/exchanges.py` | The capture wrapper forwards both, next to `resumes_sessions` (line 703). Without this the capability disappears whenever exchange capture is on, which is the default. |
| `planner/round_session.py` | `enabled = enabled and (model_resumes_sessions(model) or model_replays_transcript(model))`. `RoundTurn.start` sets `prompt_cache_key` only for a session-resuming client; a replay client keeps the provider file's static key (an unknown request field could be rejected by a local server). New bound `MAX_REPLAY_GROWTH = 2.0`: a replay round is not continued when the continued transcript is longer than twice the snapshot. `max_delta_rounds` comes from `model_replay_rounds` for a replay client. |
| `planner/planning.py` | Pass the replay round bound at line 562. Emit one planner-scope event per first request of a round through the existing sink (`kind="planner_round_shape"`: `mode`, `delta_rounds`, `prefix_chars`, `total_chars`) so expected and observed reuse can be compared from the run alone. No `types.py` change. |

Nothing else changes: `ResponsesAdapter` already serializes the list; the round budget check (`fits`, `planning.py:1063`) already measures the continued list; rebase, discard and accept are client-independent.

**Step 2 — snapshot layout hygiene (follow-up, after Steps 0–1 are measured).** Reordering sections by volatility and making ledger folding move in epochs would raise the snapshot-round prefix from the 55K head to roughly the head plus the append-only sections (about 66–75% of a late-round payload by the section sizes above). It touches `iterative.py`, `lineage_payload.py`, `ledger_folding.py` and the lineage wire fixtures, so it changes lineage-mode bytes and needs a policy version bump. It is deliberately **not** in the parallel slices (section 4).

### 3.5 Cache invalidation and fail-closed behavior

A replay round falls back to the whole state (a snapshot) in every case the session module already handles; the table states what the model has read afterwards.

| Event | Result | Why it is safe |
|-------|--------|----------------|
| A guidance value removed or replaced (`REVOCABLE = "guidance"`) | Snapshot | A revoked instruction is never left in the transcript for the model to subtract. |
| Guidance added | Delta | The update carries the new block; nothing stale remains. |
| Planner compaction of the round's payload | Snapshot | A compacted projection is not a state a later round can extend (`snapshot[1].content != state`). |
| A request of the round was a compacted projection | Not extended | `accept(sent_as_written=False)`. |
| Refusal retry on minimal context, salvaged or failed round, abandoned round | Snapshot | No accepted base. |
| Engine recorded a different decision than the model returned | Snapshot | `base.decision != recorded`. |
| System prompt changed | Snapshot | `base.transcript[0] != snapshot[0]`. |
| Change list does not rebuild the state exactly, or exceeds half the state | Snapshot | `_state_changes` returns None. |
| Round uses planner tools | Two-message form | `resumable=False`. |
| Transcript near the input budget, or longer than 2× the snapshot (new) | Snapshot | Bounded growth. |
| Delta rounds reach the bound (4 by default for replay) | Snapshot | Bounds how many change lists a local model must combine. |

Invariant kept from the existing design: the state the model has read always adds up to the state the host validates against.

Risks specific to replay:

- **Local models and change lists.** A 35B model must apply JSON changes to an earlier snapshot and ignore superseded values that remain visible. Mitigation: a small default bound (4), and an A/B on decision validity (invalid-decision rate, `retry_of` rejections, repeated intents) before enabling it in a provider file.
- **More input tokens.** Total input grows (1.8× by round 7 in the replay). On a local server the cost is prefill of the uncached part only if the prefix is retained; if it is not retained, replay is strictly worse than today. That is why Step 0 gates enabling it.
- **Reasoning content.** Earlier decisions are replayed as plain assistant text without reasoning items; the reusable prefix therefore ends at the previous request's input, which is the measured in-round behavior (93–95%).

### 3.6 Test plan (slice 3)

`tests/test_planner_round_session.py` (extend), `tests/test_model_responses.py` (extend), `tests/test_probe_prompt_cache.py` (extend), new `tests/test_planner_replay_session.py`.

1. Default off: a stateless client without the flag gets today's two messages every round (the existing test stays as is) and the request body is byte-identical with a stored expectation.
2. Flag on: round 2 sends `[system, user(state1), assistant(decision1), user(update)]`; the first three items are byte-identical with round 1's request plus its accepted reply; applying the update to state 1 rebuilds state 2 exactly.
3. One test per row of the table in 3.5, each paired with the neighbouring case that does continue.
4. No `prompt_cache_key` in a replay request unless the provider file sets one; a session-resuming client still gets its per-run key.
5. The capture wrapper forwards `replays_transcript` (wrapped and unwrapped clients behave the same).
6. Claude CLI regression: the existing CLI session tests pass unchanged; a CLI client never takes the replay path.
7. Growth bound: a transcript longer than 2× the snapshot starts again from the snapshot.
8. Config: the two keys parse, validate their ranges and are rejected for other API formats; an absent key leaves `ModelConfig` equal to today's.
9. Probe: `V5` and `V6` payload shapes, dry-run, churn salts unique, no secret in any payload; HTTP mocked.
10. Offline replay check (the script used for 3.3, turned into a test over a synthetic seven-round state sequence): stable-prefix share ≥ 0.75 on every continued round.

What the tests do not show: a scripted model passing is not provider verification. The observed cache share must be measured on the real endpoint and recorded with the command, endpoint origin and date.

---

## 4. Work slices (three parallel workers, disjoint files)

| | Slice 1 — supersession | Slice 2 — account context and baseline helper | Slice 3 — planner replay |
|---|---|---|---|
| New source files | `src/base_harness/supersession.py` | `tools/builtin/common/verifier_baseline.py` | — |
| Edited source files | `types.py`, `engine/run_state.py`, `retry_requests.py`, `verdict_tiers.py`, `report/summary.py`, `report/exporter.py`, `report/reporter.py`, `planner/iterative.py` (`retry_ledger`, `_planner_findings` only), verifier finding builders (`tools/builtin/sqli/sqlmap.py`, `oracle/adapter.py`, `bola/case.py`, the XSS verify tool) for the `collection.subject` stamp | `tools/auth.py`, `tools/builtin/common/auth_handoff.py`, `tools/builtin/common/browser_login.py` (A2 only), `tools/builtin/__init__.py`, `profiles/workers/*.json`, `prompts/**`, `skills/**` | `config.py`, `protocols.py`, `planner/round_session.py`, `planner/planning.py`, `model/openai_compat.py`, `model/exchanges.py`, `script/probe_prompt_cache.py` |
| Tests | new `test_supersession.py`; `test_retry_requests.py`, `test_final_review_sweep.py`, report and binding tests, `test_contracts.py`, `test_engine.py` | new `test_auth_ensure.py`, `test_verifier_baseline.py`; `test_auth_context_handoff.py`, `test_auth_context_store.py`, `test_prompts.py` | new `test_planner_replay_session.py`; `test_planner_round_session.py`, `test_model_responses.py`, `test_probe_prompt_cache.py` |
| Docs | new `docs/engineering/iter42-supersession.md` | new `docs/engineering/iter42-account-ensure.md` | new `docs/engineering/iter42-planner-replay.md` |

Rules that keep the merge conflict-free:

- `types.py` and `planner/iterative.py` belong to slice 1 only. `protocols.py` and `config.py` belong to slice 3 only. `prompts/CHANGELOG.md` and `tests/test_prompts.py` belong to slice 2 only; slice 3 reuses `prompts/planner/round_update.md` unchanged.
- No slice edits `docs/reviews/defect-register.md`. Each worker reports its verification commands, environment, observations and unverified scope in its own new doc; the coordinator consolidates after merge.
- Slice 2 does not edit `sqlmap.py` (slice 1 does). The shared baseline predicate is introduced in slice 2's new file; pointing `sqlmap.py` at it is a post-merge follow-up.
- Sequential follow-ups after all three merge: the predicate import above; section 3.4 Step 2; section 5 items.

Suggested order inside each slice: tests of the pure core first (they fail before the change), then wiring, then the publication or tool surface, then the real-SQLite or provider-facing check.

Baseline for regressions: the suite is run per file and the FAILED set is compared with a base worktree at 484956b (the repository has pre-existing failures and parallel collection breaks), not judged by a raw pass count.

One-paragraph briefs for the implementation workers:

- **Slice 1.** "Add a pure module that links an older 'needs review' result row to the first later settled row about the same subject, and expose that link as additive fields in the run report, an appended event and two planner projections. Never modify existing rows, counts or events. Follow sections 1.3–1.8 of the RFC."
- **Slice 2.** "Add an `ensure` action to the account-context handoff tool that performs the existing acquire / revalidate / identity-check / publish sequence in one host-side call, reusing the existing validator and lease rules, and add a read-only helper tool that records one baseline GET and returns ready arguments for the checker tools. Every request must pass the same gates as the ordinary HTTP tool. Follow sections 2.2–2.5."
- **Slice 3.** "Let the existing cross-round planner conversation (snapshot plus state deltas) run for stateless Responses-API clients behind a provider-file flag, add a bounded growth rule and a per-round shape event, and extend the cache probe script with two variants. Default behavior and the CLI session path must stay byte-identical. Follow sections 3.4–3.6."

---

## 5. Stewardship: further improvements I recommend

- **S-1 One owner for "same work".** Three keys exist (1.1). After slice 1 lands, move `_matrix_source` and the overlay O3 rule onto `supersession.SubjectKey` so the report, the retry ledger and the planner matrix cannot disagree.
- **S-2 Host subject on model-authored findings.** Add optional closed-grammar arguments to `report_finding` / `report_review` (`subject_url`, `subject_parameter`), validated against the worker's own recorded requests. Without it, most model rows have no parameter-level subject and stay outside rules M1 and "restated".
- **S-3 Conflicting settled results.** A PASS and a FAIL on one subject are both published with no cross-reference. The same index can emit a `conflicts` projection.
- **S-4 Non-URL targets in the retry key.** `retry_requests._normal_target` returns raw text for a non-URL target, and `bola_verify_case` findings all carry the literal target `"BOLA case"`, so every such finding shares one (target, check) key. I did not find a run where this settled a wrong request, and a request only comes from model-authored findings, so the exposure is narrow; it deserves a characterization test before any change.
- **S-5 Identity endpoint is a code constant.** `_IDENTITY_FIELDS = {"/api/users/me": "id"}` in `tools/auth.py` is target-specific. `identity_url()` (slice 2) gives it one reader; moving it to run configuration is then a contained change.
- **S-6 Engine preflight for prepared inputs.** Once the helper has run data, let the engine run it before a worker's first model turn for intents that carry a host selector. Needs its own acceptance criteria (budget, approval, evidence ownership).
- **S-7 Section registry for the planner payload.** `build_decision_messages` is about 500 lines mixing section assembly, the lineage transform and compaction; `iterative.py` is 3,791 lines. A registry of sections (name, builder, volatility class) would make Step 2 of section 3.4 a data change and make "which bytes are stable" testable.
- **S-8 Cache observability as a run metric.** Publish per-role cached and input token totals per round (the data is already in provider usage) so a cache regression shows up in the run report rather than in a private database query.

---

## 6. Decisions needed

1. **Additive publication (1.5).** Recommended: keep `review_findings` and `verdicts` as raw counts and add `open_review_findings`. The alternative, redefining `review_findings`, breaks the assurance binding's "summary equals rows" rule and changes the meaning of a published field.
2. **"Restated" grouping (1.7)** in slice 1 or deferred. Recommended: include; it is display-only and is where the local-model runs gain.
3. **Gating (1.5).** Recommended: tier-aware runs in intent-lineage mode only.
4. **A2 and A3 (2.3).** Recommended: A2 in, A3 in with the exactly-one rule.
5. **Live probe (3.4 Step 0).** Needs your authorization to send synthetic requests to the Spark endpoint. Recommended before enabling replay in any provider file; slice 3's code can be built in parallel because it is default-off.
6. **Replay bound for local models.** Recommended default 4 rounds, growth bound 2×, flag off in the checked-in provider files until the A/B is recorded.

---

## 7. Not verified

- No test was executed and no file in the repository was changed; the designs are unimplemented.
- No provider or target was contacted. The cause of the system-boundary cache stall (3.2 item 3) is not established.
- The supersession counts in 1.2 use a prototype key (family or normalized check, origin, path), not the rule set of 1.4; they indicate scale only. Published reports were read from the main database files; a pending write-ahead log, where present, was not applied.
- The replay table in 3.3 is a character-level simulation on one seven-round recording; token shares and model behavior on change lists are not measured.
- I did not confirm how a self-authorizing tool asks the policy guard, whether a builtin tool needs a manifest entry besides the profile lists, or where each verifier builds its `Finding` apart from `sqlmap.py:2877`; the implementing workers must read those sites.
- The Hindsight project memory contributed nothing to this document (its deep-reasoning query failed with an authentication error; the page search returned no relevant content).
- `vuln-lab-study-answer-key.md` was not opened.
