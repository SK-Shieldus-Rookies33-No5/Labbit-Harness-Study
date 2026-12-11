# Post-mortem & bottleneck analysis — Opus 5.5 `14f39847` and Spark Qwen4 `b179fd4f`

Task task_b9d737a9823c · read-only · analysed 2026-12-11 (KST) · code at `11ad865` (branch ctype-lab/intent-context-lineage)

## 0. How this was done, and one correction to the brief

- Both `run.sqlite3` and both `private/model_exchanges.sqlite3` were opened only with `?mode=ro&immutable=1`. No repository file was modified (`git status` is identical before and after), no answer-key file was read, no credential was printed. Worker `workers/*/*.events.jsonl`, `experiment.effective.json`, the `sqlmap/` artifact listing and source files were read as well.
- **The Qwen numbers in the brief are a truncated view.** `b179fd4f/run.sqlite3` has a 4.1 MB un-checkpointed WAL. `immutable=1` ignores the WAL, so it shows the state at the last checkpoint (seq 773, 63 traffic, 13 findings, mid-R5, ~54 min). I copied `run.sqlite3` + `-wal` + `-shm` to scratch and opened the copy; the run really reached **R7: 1,053 events, 80 traffic rows, 22 intents completed (+1 running), 25 findings (2 PASS / 23 REVIEW / 0 FAIL), last event 07:56:33 UTC = 71.6 min**. Everything below uses the full view; "seq" values above 773 exist only there. `archive.ended_at` is empty and there is no report row.
- Not done: nothing was executed against the target, no tests were run, and none of the recommendations below has been implemented or tried.

## 1. Spark Qwen4 `b179fd4f` — why 72 minutes bought 0 FAIL

### 1.1 Where the time went (wall 4,298 s)

| Bucket | Seconds | Share |
|---|---|---|
| Planner decisions (11 calls for 7 rounds) | 1,799 | 42% |
| — of which the 4 *rejected* decisions | 765 | 18% |
| Worker model latency (173 steps, strictly serial) | 2,406 | 56% |
| Tool execution (221 calls) | 71 | 1.6% |

The run is ~98% token decoding at 51.6 tok/s. HTTP volume is low because the model rarely gets to send anything, not because tools are slow.

- **`reasoning.effort: high` on a local model** (`providers/spark-vllm-qwen4.json`). Workers emitted 227K chars of reasoning for 46K chars of content. Planner R4 (exchange seq 69) wrote 65.9K chars of reasoning for a 13K-char decision: 393 s. Planner latency per round: 76 → 111 → 245 → 394 → 198+73 → 166+55+59 → 345+77 s. Repair attempts with short reasoning took 55–77 s, so first-pass reasoning is the cost, not prompt size.
- **`budgets.max_concurrency: 1`**: workers never overlap (start times are back-to-back; all `intent_completed` events land at round end). 56% of wall is serial decode that a vLLM server could batch.
- **Four planner validation rejections**, each a full regeneration: R5 seq 536 "intent dependencies must name distinct intents" (198 s); R6 seq 844/845 `retry_unchanged` ×2 (221 s); R7 seq 1012 `retry_target_changed` (345 s — the most expensive call of the run).
- Prefix cache: only 6,198 prompt tokens (the system prompt) hit the cache on the first attempt of each round; the 55–60K-token user payload is rebuilt each round.

### 1.2 Where turns and tool calls were wasted (59 of 221 tool calls errored = 27%)

1. **Auth-context handoff is a multi-step protocol with opaque failures.** `authed_get_survey_r5`: two steps of 177 s and 180 s (10.5K completion tokens each) fighting a mistyped 40-hex account label (`…efa3d9e087…` vs `…efa087…`; both answers were the generic "No verified account context is available"). Then revalidate → identity GET → **publish skipped** → six authed GETs all failed with the bare string `request failed: AuthContextError`. `http.py:639-644` reduces the message to the exception type whenever an auth context is used, so the host-authored reason ("identity GET is required before account reuse", `tools/auth.py:1412-1413`) never reaches the model. `authed_get_survey_r6` repeated the identical six failures with a 40-call budget.
2. **Requests that were never sent still debit approvals.** Those six calls have `approval_used` events with `approval_ref`s (worker log, 07:35:50) and traffic rows 27–28 etc. with `status_code = NULL`; the one retry was then `PERMISSION_BUDGET_EXHAUSTED`. 12 of the 80 traffic rows are unsent requests.
3. **test3 login took three rounds (28 min).** R4: `browser_login` with the same arguments that worked for test2 40 s earlier failed once with `login_form_activation: TimeoutError`; one attempt, no host retry, REVIEW. R5: `browser_login` blocked `[approval:PERMISSION_BUDGET_EXHAUSTED]` (three RUN grants exhausted). R6: success at 07:44:34. R7 (seq 1017) schedules `auth_login_test3_r7` *again* although test3 was published at 07:44:43 (see 1.3 for why the planner could not see that).
4. **ENH-01 conflates two budgets.** The R5 workers asked for retries with `retry_reason: budget_exhausted` and hints `precondition: call_budget_granted` / `http_request_get_approval_replenished` — an *approval* budget. The validator reads `budget_exhausted` as "larger max_tool_calls or max_steps than the source" (`retry_requests.py:126`), so the planner was rejected twice until it inflated worker budgets to 24/20 and 60/40, which changed nothing about the real blocker.
5. **`depends_on` requires zero tool errors.** `artifact_clean` (`intent_context.py:1167-1178`) demands `tool_error_count == 0`; `engine/runtime.py:2846` uses it as dependency readiness. `auth_login_test3` had one error, so `bola_account_list_seed` and `authed_get_survey` were skipped `input_unavailable` (seq 533–534) although test1 and test2 were usable. Cost: one full round.
6. **`report_finding` rejects absence claims with the wrong advice.** 10 of 14 `report_finding` errors are "quote not found … copy the exact text" on PASS-by-absence claims (no CORS header, no leak). The admissible form is a quote-less container field (`verdict_tiers.py:626-634`), which the error never mentions. Result: `api_passive_headers` (4 failed attempts) and `passive_disclosure_introspect` (2) recorded nothing; `headers_cors_baseline` downgraded its PASS to REVIEW after 3 failures.
7. **Inventory output does not fit the 20,000-char tool cap.** Five full inventories came back truncated at 20,032 chars; `api_route_inventory_plan` then paged by guessing prefixes `/users`, `/v`, `/w`, `/z`. (Opus did exactly the same; see 2.4.)
8. **SQLi never reached a verifier that can confirm.** `sqlmap_sqli_scan` was offered to `sqli_proof` and called **0 times**; the planner's task text prescribes "sqli_plan/sqli_verify or blind_* once". `sqli_notices_keyword` took a baseline with `keyword=notice` (31-byte body, i.e. no rows) and reported REVIEW after 191 s. The oracle then sent 18 payload probes to the same input and **all 18 returned HTTP 400 against a 200 baseline**, yet the verdict was `UNVERIFIED_CANDIDATE:ORACLE_NO_SIGNAL`. Opus confirmed this exact input as FAIL with two sqlmap calls totalling 5.7 s of tool time.
9. Smaller: `confirmed_impact` supplied on PASS/REVIEW findings (3 errors); `http_extract` on a worker_run_id instead of a transaction id (`unknown transaction_id …; stored: none`); six REVIEW findings from `authed_get_survey_r6` with `snapshot_ids: []` about routes it never reached.

### 1.3 The planner went blind from R6 on

In the R2–R5 planner payloads every lineage card has a URL `subject` and the account roster is listed. From R6 (exchange seq 150) **all 26 subjects are `""`, every `check`/`reason_code` is `"other"`, and `accounts: []` with `accounts_omitted_count == accounts_total`**. `ExclusionState.excluded` fails closed when the secret probe answers "unknown" (`intent_context.py:893-903`), and the card projection then blanks subject/check/reason (`intent_context.py:1764-1783`) and drops account rows (`planner/lineage_payload.py:487-505`). The pinned `test_matrix` is keyed on (subject, check, profile) (`lineage_payload.py:516-535`), so it collapses to one row per profile. Qwen's planner is stateless across rounds, so this is its only memory — which is why it re-scheduled a login that had succeeded. I could not identify what flipped it in R5: the gap reason (`tools/secret_index.py:30-40`) is never emitted as an event. In the Opus run the trigger is provable (2.3).

## 2. Opus 5.5 `14f39847` — 27 REVIEW, ENH-01/02, and the 18 unfinished items

### 2.1 Why 27 of 43 findings are REVIEW

| Bucket | Count | Findings |
|---|---|---|
| A. Stale: a later finding already settled the same subject, nothing supersedes the old one | 9 | #1→#2 FAIL, #4→#5 FAIL (same worker), #10→#11 FAIL (same worker), #15→#20 PASS, #26 (redone by r8), #27→#31 FAIL, #28→#32, #30→#33, #34→#39 FAIL |
| B. SQLi on just two inputs (`stats?groupBy`, `branches/search?query`) across R4/R5/R6/R19 | 9 | #7 #8 #16 #21 #42 · #12 #13 #22 #43 (3 of them are BUG-10: #8 #13 #16) |
| C. BOLA identity/ownership not established | 2 | #17 #18 `AUTHENTICATION_UNVERIFIED` |
| D. XSS tool gaps (not BUG-09) | 3 | #6 `XSS_API_SPA_EVIDENCE_INCOMPLETE`, #19 `XSS_API_SPA_RESPONSE_VALUE_MISSING`, #35 multipart stored write unsupported |
| E. Passive checks | 4 | #29 #33 `WITNESS_NOT_ADMISSIBLE`, #32 `ACCESS_POLICY_UNKNOWN`, #38 `PARAM_CONTRACT_UNCONFIRMED` |

Root causes behind those buckets, excluding BUG-07/09/10/12:

- **No supersession (9 findings).** Every tool call that returns a verdict becomes its own finding. A sqli worker's first `auto` scan (51 requests, `SQLMAP_INCONCLUSIVE`) stays a REVIEW even when its own second scan confirms FAIL two steps later (#4/#5, #10/#11). Five of the nine stale REVIEWs were created by auth-context loss (#15, #26, #27, #28, #34).
- **Two valid FAIL observations were silently downgraded (#29, #33).** `report_finding` answered "finding recorded: … [FAIL]" (r7_passive_checks, r8_passive_checks_retry); the published ledger says REVIEW / `WITNESS_NOT_ADMISSIBLE` because one evidence ref carried neither field nor quote (`verdict_tiers.py:591-635`, gate at `:790-814`). The worker summary, the planner's terminal summary and `final_synthesis` (seq 2236) all still list the transferGrade cookie and `/info` headers as confirmed FAIL. Narrative and ledger disagree.
- **SQLi inconclusives have a real cause that is only surfaced late.** `branches/search` is WAF-blocked (403); it was scanned three times (R4 ×2, R6) before the oracle named `BLOCKED_BY_WAF` in R19. `stats?groupBy` is an identifier-context input that level-1 payloads cannot close.
- **Target tokens expire after ~30 min and the harness learns it by failing.** Logins at 06:15:33–06:16:23; first 401 on `/api/users/me` at 06:46:04 and 06:49:17. R7 lost four workers to it, R8 spent three intents re-logging in. Login-type intents are 11 of 61 (345 s). Separately, `revalidate` on a still-fresh lease answers "No verified account context is available" (4×: 06:38:00, 06:43:33, 06:44:28, 06:45:52; `acquire` succeeded seconds later each time) because every exception path collapses to that one string (`auth_handoff.py:149-153`).
- **Whole pipelines produced nothing.** Seven E2E intents (r5, r6, r7, r11, r12, r13, r14; 381 s) ended with 19 catalog candidates pending and zero probe results: `Browser E2E discovery failed: TimeoutError` with no phase, `SessionUnavailable` reported as `invalid_args`, and r13 burning its 6-call budget on five `http_extract` "unknown transaction_id; stored: none". Both `file_download_proof` intents ended without calling `file_download_verify` and **recorded no finding at all**, so the family is absent from the ledger; that profile's tool list has no `auth_context_handoff`, and the target route needs auth.

### 2.2 ENH-01 and ENH-02

- **ENH-01 worked four times**: `r6_sqli_limits_accountid_retry` (→ PASS #20), `r6_sqli_stats_groupby_oracle`, `r8_attachment_disc_retry`, `r8_passive_checks_retry` (→ FAIL #31).
- **R10 friction (seq 1699–1701).** The source `r9_bola_attachment_download` was scheduled with target `https://bank.ctype.cloud/api/inquiries`; the retry named the concrete route `…/api/inquiries/83cdd953-…/attachments/download`. `retry_requests.py:805` wants the same target, and the message does not say what the source's target was, so the planner drew the same rejection three times (165 s; `budgets.max_consecutive_planner_errors` is 3) and then dropped `retry_of`. Knock-on effects: the renamed `r10_bola_attach_cross` was skipped `input_unavailable` (seq 1831) because `r10_login_test2` had one tool error — the "lease expired, use revalidate" hint it handled correctly; the FAIL finally came from `r11_bola_attach_t3` with no lineage to r9, so r9's retry request stayed open.
- **ENH-02 behaved as designed and stayed bounded**: `final_review_sweep_started` (seq 2232) with 3 ids, one planner round, `final_review_sweep_finished` `planner_completed`, `rounds_used: 1` (seq 2235). The limits are in its inputs: (a) candidates come only from the retry ledger (`retry_requests.py:1059-1077`), so the open `sqli`/`xss`/`bola` REVIEWs that never filed a retry request, and file_download with no ledger entry, were out of scope; (b) one of the three was the stale r9 row; (c) the other two need capabilities the run does not have (multipart stored write; an observed `filePath` value). Ending after one round was the correct call.
- **Unannounced override.** The planner declared `complete` at R15 (seq 2087) and the run simply continued to R16–R19. The BOLA replan gate (`engine/runtime.py:1458-1500`) rewrites COMPLETE to CONTINUE without emitting any event, unlike the sweep.

### 2.3 One budget-killed scan degraded the remaining 55 minutes of the run

- 06:27:20 and 06:29:33: the level-3 scans on `stats?groupBy` and `branches?query` hit the 200-request budget and were stopped (`sqlmap.py:827-829`). Their artifact folders (`sqlmap/d440ddeb…/call_a01b4d38…`, `sqlmap/98a09110…/call_81379d5a…`) contain **no `traffic.har` and no `report.json`**. No HAR means no attestation (`sqlmap.py:940-955`), which marks run-wide secret coverage incomplete (`sqlmap.py:311-314`).
- From then on: every `api_inventory`/`run_api_inventory` is withheld (`partial`, `secret_coverage_incomplete`, 0 endpoints: 06:34:15, 06:41:46, 06:45:11, 06:45:52, 06:56:51, 07:05:52; the last complete one was 06:24:46), and the planner's lineage projection is blanked from R5 (exchange seq 84) to R21 — at R21 the pinned `test_matrix` is five rows, one per profile, e.g. `sqli_proof → PASS` for 15 attempts whose findings include 2 FAIL and 10 REVIEW; `accounts: []`, 3 of 3 omitted.
- The code already knows this: `run_plan.py:1530-1535` says a sqlmap scan "marks the run's secret coverage incomplete, after which every api_inventory is partial and the BOLA ledger can never close", but only rejects the combination with `coverage_checks`. This run combined `planner_guidance: ["bola", …]` with sqlmap. BUG-10 makes the trigger rarer; a timeout or a killed process still reaches the same state.

### 2.4 `settlement.unfinished` (18) — why they were still open at R21

| Count | Kind | Why it could not close |
|---|---|---|
| 7 | `<worker>:<call>` JS capture "not inventoried" | The same bundle `assets/index-qIhDB-xk.js` captured by r1, r3, r4, r5, r7, r8, r9. A capture closes only through a *completed* inventory in its own worker or of the same URL+SHA-256 (`bola_coverage.py:441-472`). r1's inventory was output-truncated and then re-run with `max_results: 5` (partial); the 17 `run_api_inventory` calls that completed in r2 (102 endpoints) evidently did not discharge it; after 06:27 every inventory was withheld. |
| 4 | `bola-inventory-partial:<worker>` | r1 (truncation) plus three workers whose only inventory was the withheld one. |
| 3 | `bola_post_lead_review` | Password routes that `post_lead_skip_reason` (`bola_coverage.py:355-367`) deliberately refuses to test — yet `_record_bola_omissions` (`engine/runtime.py:4154-4240`) still files them as unfinished. |
| 4 | `bola_candidate_unassessed` | JS POST leads (savings deposits/subscriptions, recipient-inquiry, users/me) that need an observed normal POST; the only source of one is the E2E pipeline that failed seven times. No intent was ever bound to them. |

At least 14 of the 18 could not have been closed by any planner decision after 06:27, so `objective_outcome: incomplete` was fixed an hour before the run ended, and R16–R19 were spent under a gate with unclosable work.

### 2.5 Speed (wall 4,226 s)

Planner 1,022 s (24%). Worker model time 3,009 s (71%), of which **1,296 s (31% of wall) is the 61 final-summary steps** at ~21 s each. Tools 149 s (3.5%). The 15 sqli_proof intents cost 725 s of wall for scans that total 58 s. Budget stops: r1 (25/25 tools in 6 steps) and r2 (30/30 in 4 steps) both died paging the inventory.

## 3. Prioritised recommendations

### P0 — fix first (each one is cutting verdicts in both runs)

1. **Stop one unattested producer from poisoning the whole run.** (a) Attest sqlmap traffic from the gateway's own request log, which saw every forwarded request, instead of the HAR a killed process never writes (`tools/builtin/sqli/sqlmap.py:827-856, 940-973`); (b) scope a coverage gap to the producing worker's records rather than the run (`tools/transactions.py:513-525`); (c) do not run host-generated enums and query-less subjects through a fail-closed secret probe — reason codes such as `SQLMAP_CONFIRMED_SQLI` are constants (`intent_context.py:893-903, 1764-1783`; `planner/lineage_payload.py:487-535`); (d) emit a `secret_coverage_gap{reason, producer}` engine event; (e) until then, extend the guard at `run_plan.py:1530` to `planner_guidance` BOLA + sqlmap. Evidence: 2.3, 1.3.
2. **Make authenticated access one call with honest errors.** (a) A host-side `ensure` action (acquire → revalidate → identity GET → publish) so a worker cannot skip a step (`tools/builtin/common/auth_handoff.py`); (b) pass the host-authored `AuthContextError` reason through `http.py:639-644` and stop collapsing every handoff failure to one string (`auth_handoff.py:149-153`); (c) refund, or do not consume, an approval when the tool refuses before anything is sent — the grant is consumed before the handler runs and `approval_used` is emitted for it at `loop/agent_loop.py:863-870`; I did not trace the debit itself in the policy layer; (d) accept short account aliases everywhere and stop showing 40-hex labels; (e) keep the first successful login recipe and let the host log in the other accounts, retry one `TimeoutError`, and re-login on 401 or ahead of the observed ~30 min token life. Evidence: 1.2 items 1–3; Opus 06:46:04 401s and R8/R10/R11/R16.
3. **Replace "zero tool errors" as the dependency contract.** Readiness should be the declared outcome (e.g. "account X has a usable context"), not `artifact_clean` (`intent_context.py:1167-1178`, `engine/runtime.py:2846, 3284-3297`); record a detail on every `input_unavailable` skip. Evidence: Qwen seq 533–534; Opus seq 1831 and 2124.
4. **Tell the worker the admitted verdict at `report_finding` time.** Run the tier gate inside the tool and return what the ledger will publish plus the exact fix; name the quote-less container form for absence claims in the "quote not found" message (`tools/builtin/common/findings.py:413`, `verdict_tiers.py:591-635`). Add deterministic verifiers for response headers and cookie attributes so these checklist items become verifier PASS/FAIL. Evidence: #29/#33; Qwen 10 quote errors.

### P1 — largest gains in conversion rate and speed

5. **Run verifier ladders host-side.** For each queued input: seed a baseline that returns rows, run sqlmap `auto`, escalate to level-3 boolean on the "SQL error-coded 4xx" signal, then the oracle; one finding per (target, parameter). Have the oracle report an error-status differential instead of `ORACLE_NO_SIGNAL`. Evidence: 58 s of scans vs 725 s of sqli workers (Opus); Qwen 18/18 probes at 400 reported as no signal and zero sqlmap calls.
6. **Supersession key for findings** (family, normalised target, parameter): a later verdict closes the earlier REVIEW, including the tool's own escalation. Removes 9 of the 27.
7. **ENH-01 repairs** (`retry_requests.py:121-126, 805-837`): inherit the source's target when omitted, accept a same-origin path refinement, and print the expected value in the rejection; add an `approval_exhausted` reason validated against new permission requests; repair trivial decision errors host-side instead of regenerating (`planner/iterative.py:3227`); close a retry request when a later intent settles the same subject without `retry_of`. Evidence: 731 s of planner time on these rejections (Opus R10 165 s, Qwen R6 221 s, Qwen R7 345 s); the stale sweep row.
8. **BOLA settlement** (`engine/runtime.py:4141-4240`, `bola_coverage.py`): policy-skipped leads are terminal, not unfinished; let a completed run-wide inventory of the same bytes discharge a capture; emit an event when COMPLETE is rewritten to CONTINUE (`runtime.py:1458-1500`) and stop replanning when the open work is unclosable. Evidence: 2.4.
9. **Inventory paging**: a cursor or a one-line-per-endpoint projection under the 20,000-char cap (`config.py:408-414`, `tools/builtin/common/run_api_inventory.py`). Evidence: r1/r2 budget stops; identical `/users`,`/v`,`/w`,`/z` paging in both runs.
10. **A local-model run profile**: reasoning effort low/medium (ideally per phase), a cap on planner output tokens, `max_concurrency` above 1, schema-constrained decoding for planner decisions, and a stable-prefix planner payload for the vLLM cache. Evidence: 1.1.
11. **Shorter worker finals** (structured fields, or host-synthesised from the tool ledger). Evidence: 1,296 s in the Opus run.

### P2 — reliability, observability, hygiene

12. **E2E pipeline**: phase-level diagnostics for `TimeoutError`, `SessionUnavailable` as a state not `invalid_args`, and a host loop that probes pending catalog candidates.
13. **Every specialist intent ends with a ledger entry**: the host records a REVIEW with the blocker when a worker finishes without one; give `file_download_proof` `auth_context_handoff`.
14. **Cross-worker pointers**: make "unknown transaction_id; stored: none" say which ids are readable (11× Opus, 4× Qwen).
15. **Run DB durability**: checkpoint the WAL at round end and on shutdown, mark an interrupted run on recovery, and document that `immutable=1` misses WAL content (280 events here); `sqlite_snapshot.py` is the natural basis for an analyst snapshot command.
16. **Experiment parity**: the Opus UI job has no `checklist_pdf` block while the Qwen CLI run bound 55 active items, so the two are not comparable on checklist coverage.
17. **Evidence-free REVIEWs** (six from `authed_get_survey_r6` with no snapshots) should be recorded as not executed, not as findings.

## 4. Confidence

- Proven from artifacts plus code: 2.3 for Opus (missing HAR files, timing, code path), the approval debit on unsent requests, the dependency gate, the R10 target mismatch, the #29/#33 downgrade, the WAL truncation.
- Inferred: the ~30 min token lifetime (one expiry observed per account); that completed `run_api_inventory` calls do not discharge capture obligations (observed outcome, code path not traced); what flipped the exclusion state in the Qwen run (not identifiable from the record).
