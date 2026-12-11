# Iter42 Slice 2: account context `ensure`, login self-publication, and `verifier_baseline`

작성 일시: 2026-12-12 00:50 KST (UTC+09:00)
수정 일시: 2026-12-12 01:40 KST (UTC+09:00)

- Baseline: `HEAD = f11462a`, branch `ctype-lab/iter42-slice2-account-ensure`, worktree `e2e-auth-reuse`.
- Design source: `docs/engineering/iter42-architecture-rfc.md` sections 2.2–2.5 and 4.
- Status: **implemented and verified with scripted tests only.** No provider model, live target, or proxy was contacted. Per `AGENTS.md`, a change to permissions and evidence needs a separate independent review of the design and of the implementation. **Neither review has been done for this implementation**, so it is not marked as reviewed.

## 1. What changed, and who produces, records, reads and verifies what

| Item | Producer | Recorded where | Read / verified by |
|---|---|---|---|
| `auth_context_handoff` `action="ensure"` | The host, inside one worker tool call. It sends at most one identity GET to the context's `/api/users/me` through `send_recorded`. | The identity exchange is stored in the worker's transaction store under the call ID of the ensure call. A login's self-publication uses `<login call>.identity`, and a baseline helper uses `<baseline call>.identity`. Lease and proof state live in `AuthContextStore` (the same fields `publish` writes). | Verified by the extracted `_verified_principal` validator, which `publish` now shares, and by `AuthContextStore.verify_account` with proof ID `{worker_run_id}:{transaction}`. The worker reads `{auth_context_id, account_id, state[, identity_transaction_id]}`. |
| `browser_login` self-publication (A2) | The host, right after a successful login. It calls the same `ensure` path with the login worker as owner. | Same as above. The login result gains `published`, plus either `publish_error` or `identity_transaction_id`, and `identity_approval_ref` when a grant was spent. | The login worker and the planner (`published=true` means no further publish step is needed). |
| `account_id` omission (A3) | — | — | `AuthContextStore.sole_account_id`: allowed only when exactly one account has any login binding (in progress, unpublished, published, or invalidated) for this run and canonical origin. Otherwise a fixed refusal names no account. |
| `verifier_baseline` tool (new) | The host sends the GET exactly as given (no rewriting), at most once, plus an `ensure` first when `account_id` is given (two requests at most). | The transaction is stored under the helper's own call ID, so `baseline_call_id` is the evidence owner, as with `http_request`. | `sqlmap_sqli_scan` and `pentest_oracle` read it by `baseline_call_id`. The helper's `usable` flag is the same predicate as the checkers' baseline rule (`baseline_unusable_reason`, a copy of the rule in `sqli/sqlmap.py`, kept in step by a drift test). |

Wiring (`tools/builtin/__init__.py`): when `param_discover_authorize_for` is supplied (app.py always supplies it), one `HostGetSender` is built. It uses the same `send_recorded` bindings as `http_request`: store, limits, transport, proxy, auth store, XSS network budget, and BOLA gates. Its `authorize` is `param_discover_authorize_for(<the real http_request spec>)`, which is the policy guard check of a worker `http_request` GET (scope, interactive grant, spend). The handoff tool, the login tool, and `verifier_baseline` share it. Without that wiring, `ensure` is absent from the schema and description, the handler refuses with `ENSURE_UNAVAILABLE_MESSAGE`, and `verifier_baseline` is not registered. The handoff schema and description then stay byte-identical to the legacy ones.

## 2. Deviations from the RFC, and why

1. **Authorization path.** The RFC proposed `resolve_arguments` plus `url_params` on `auth_context_handoff`. That would route the identity GET through `guard.check` under the tool name `auth_context_handoff`, and `DefaultPolicyGuard` applies interactive grants only to `INTERACTIVE_HTTP_GUARD_TOOLS`. A human grant for `GET /api/users/me` on `http_request` would then not apply, and the call would also be checked as a non-HTTP tool. I followed the existing `param_discover` precedent instead: the handler calls the guard with the real `http_request` spec, and the spec is `self_authorizing`, so the spent grant is reported through `approval_ref`/`approval_remaining`.
2. **XSS exact GET check.** The host sender uses `param_discover_url_check`, which app.py binds to `xss_http_get_check` in every mode. The executor applies the same check to `http_request` only in exact mode. Host GETs are therefore equal to `http_request` in exact mode and **stricter** in origin mode. To make them equal in every mode, app.py should pass the executor's `http_request_url_check` (app.py is outside this slice).
3. **BOLA read claim.** `http_request` runs a preflight that admits reads the claim's grant covers. The host sender refuses whenever the worker holds a claim (`blocked by BOLA read case grant`), because an identity or baseline GET is never one of the granted case reads. This is stricter, never looser.
4. **Audit of A2 grant spend.** *Resolved by the review fixes in section 8 (fix 2); the text below describes 7b73a7a.* The loop emits `APPROVAL_USED` only from a tool result's `approval_ref`. `browser_login` already reports its own login approval there, so a grant spent by the login's identity GET is reported only as `identity_approval_ref` in the login result, not as a separate `APPROVAL_USED` event. Likewise, `verifier_baseline` with `account_id` can spend two grants but reports one `approval_ref`, the last, as `param_discover` already does. Fixing this needs a list-valued approval field in `ToolResult` (`types.py`, Slice 1 ownership).
5. **`next` is not filtered by profile.** *Resolved by the review fixes in section 8 (fix 7): the executor's call scope now names the worker's catalog, private host verifiers included; the text below describes 7b73a7a.* RFC test #8 expects `next` to list only checkers in the worker's profile. `ToolContext` carries no profile and the checkers are private tools added per task in app.py, so `next` always lists both `sqlmap_sqli_scan` and `pentest_oracle`. The worker can call only what its own tool list holds. The skill text says to use the entry for the tool it has.
6. **Identity endpoint.** `AuthContextStore.identity_url` fails closed with the existing public reason `untrusted identity endpoint` unless exactly one identity endpoint is configured (`_IDENTITY_FIELDS`). RFC S-5 (configurable endpoint) stays future work.

## 3. Invariants and how they are tested

| Invariant | Test (file::name) | Twin that rules out "always refuse" |
|---|---|---|
| ensure state table (fresh / revalidate / pending / own unpublished / foreign unpublished / in progress / missing / invalidated / expired unpublished / context ID as account) | `test_auth_ensure.py::test_own_unpublished_login_is_published_with_one_identity_get_then_fresh`, `test_expired_lease_is_revalidated_with_one_identity_get`, `test_pending_revalidation_is_finished_by_ensure`, `test_states_ensure_refuses_send_nothing[*]`, `test_context_id_passed_as_account_is_refused_without_naming_the_account` | each refusal case builds a twin whose own login publishes |
| ensure leaves the store exactly as the manual sequence does | `test_ensure_publication_leaves_the_store_as_the_three_call_sequence`, `test_ensure_revalidation_leaves_the_store_as_the_three_call_sequence` | — |
| one validator for publish and ensure | `test_identity_answers_are_validated_like_publish[*]` (403, duplicate key, non-UUID, upper-case UUID, non-JSON, 302), `test_identity_401_invalidates_the_context`, `test_truncated_identity_body_is_incomplete`, `test_stale_identity_response_is_refused`, `test_changed_principal_on_revalidation_is_refused`, `test_principal_bound_to_another_account_is_refused`, `test_fourth_identity_attempt_sends_nothing`; `test_auth_context_handoff.py::test_iter42_publish_and_ensure_share_one_validator` | the allowed 200 case; a corrected answer publishes after each refusal |
| parity with `http_request` (scope, interactive grant, XSS exact GET, BOLA claim, network budget) | `test_auth_ensure.py::test_parity_*[True/False]`, `test_verifier_baseline.py::test_parity_*` (with and without `account_id`) | the `False` parameter of each pair |
| spent grant is reported | `test_ensure_reports_the_identity_grant_it_spent`, `test_verifier_baseline.py::test_spent_grant_is_reported_for_the_audit`, `test_self_publication_needs_the_identity_grant` | — |
| concurrency: one identity GET and one proof | `test_two_concurrent_ensures_send_one_identity_get_and_one_proof` | — |
| redaction (token, cookie, body, principal UUID) | `test_no_token_cookie_body_or_principal_reaches_output_or_refusal` and helper assertions | — |
| unwired: no ensure, legacy schema/description, no sends | `test_unwired_tool_offers_no_ensure_and_sends_nothing`, `test_auth_context_handoff.py::test_iter42_original_actions_are_byte_identical_with_and_without_ensure`, `test_iter42_wired_schema_differs_only_by_ensure_and_optional_account` | — |
| A3 exactly-one | `test_account_may_be_omitted_only_when_exactly_one_account_logged_in`, `test_auth_context_store.py::test_sole_account_counts_every_login_binding_on_the_origin` | the single-account case |
| A2 | `test_browser_login_publishes_its_own_login`, `test_failed_self_publication_leaves_the_login_valid`, `test_self_publication_is_skipped_without_time_left`, `test_unwired_login_result_is_unchanged` | — |
| baseline usability equals the checker rule | `test_verifier_baseline.py::test_baseline_predicate_table`, `test_predicate_agrees_with_sqlmap_baseline_resolution` (calls `sqlmap._resolve_request`), `test_status_decides_usability_like_the_checkers`, `test_transport_failure_is_an_unusable_error_with_one_attempt` | the 2xx/3xx rows |
| read-only helper | `test_schema_cannot_express_a_write_or_another_scheme`, `test_credential_or_fragment_urls_are_refused_before_sending` | the GET URL accepted |

Mutation check (each applied to the source, run, and reverted; `git diff` confirmed the restore):

| Mutation | Failing tests |
|---|---|
| remove XSS url check from `HostGetSender.precheck` | 3 |
| remove BOLA claim check | 1 |
| skip the policy guard (`PolicyDecision.allow()`) | 6 |
| remove the per-account lock | 1 |
| ignore the owner in `publication_candidate_or_state` | 1 |
| replace the validator with a raw `id` read | 7 |

## 4. Verification commands and observations

Environment: Arch Linux (kernel 7.3.8), `uv run --locked` (project lock file), Python from the project venv. Every HTTP exchange used `httpx.MockTransport`, and the stores were the real in-memory `AuthContextStore` and `TransactionStore`.

```sh
uv run --locked pytest -q tests/test_auth_ensure.py tests/test_verifier_baseline.py \
  tests/test_auth_context_handoff.py tests/test_auth_context_store.py tests/test_prompts.py
uv run --locked ruff check <every new or modified Python file>
git diff --check
```

Regression comparison: the related test files were run one file at a time (`pytest -q -p no:cacheprovider tests/<file>.py`; xdist breaks collection here). The FAILED sets were compared with the same files run on a clean HEAD (`f11462a`) worktree. Results are in section 6.

## 5. Unverified scope

- No provider model has read the new descriptions, prompts, or skills. Whether a real worker calls `ensure` and `verifier_baseline` instead of the manual sequence is unmeasured. The RFC's call-count savings are still a projection.
- No live target or proxy was contacted. Proxy binding and attestation of host GETs rely on `send_recorded` being the same function `http_request` uses, which is tested in `test_http_tools.py`, not re-tested end to end here.
- The app.py wiring (`param_discover_authorize_for` and `param_discover_url_check` arguments) was checked only by import and by the default_tools tests, not by a full `app` run.
- The `APPROVAL_USED` audit gap in section 2 item 4 is documented, not fixed.

## 6. Results

Observed on 2026-12-12 00:50 KST:

- Required check (the five files above): 274 passed, 0 failed.
- New tests: `tests/test_auth_ensure.py` 45, `tests/test_verifier_baseline.py` 52. Extensions: `test_auth_context_handoff.py` +3, `test_auth_context_store.py` +5, `test_prompts.py` +5.
- `ruff check`: clean on every new or modified source and test file except `tests/test_prompts.py`, which has three E501 errors on lines 379, 385 and 399. All three are present unchanged at `f11462a` and were not touched here.
- Regression comparison over 104 related test files (every test file naming `auth_context_handoff`, `browser_login`, `default_tools`, `verifier_baseline` or `profiles/workers`, plus the architecture, catalog, compaction and lineage files): 3,701 passed and 43 failed with this change, against 3,591 passed and 43 failed at `f11462a`. The 43 FAILED node IDs are identical in both trees: no new failure, none fixed. They include `test_architecture` (8), `test_bola_route_message_fixtures` (21), and the legacy-byte tests of `test_intent_lineage_w2a`, `test_intent_lineage_w2b` and `test_intent_lineage_integration`.
- Tests outside the slice's file list, changed with coordinator approval (Orca messages `msg_be77ca1ea2e2` and `msg_28c3ab4dbe5d`):
  - `tests/test_worker_profiles.py`: general tool count 30 → 31.
  - `tests/test_oracle_profile.py`: the pentest_oracle tool tuple now includes `verifier_baseline`.
  - `tests/test_intent_lineage_integration.py`: `planner_window` 19,750 → 19,850.
  - `tests/test_intent_lineage_w2b.py`: the three files this slice rewrote are exempt from the 298520b byte pin; every other planner prompt stays pinned.

## 7. Technical debt and follow-up proposals

1. **Move `HostGetSender` into `common/http.py`** next to `send_recorded`, so "the one sending path" and its gate order (url check → BOLA claim → guard → send) live in one module. It sits in `auth_handoff.py` only to stay inside this slice's file ownership.
2. **Rename `param_discover_authorize_for` / `param_discover_url_check`** (app.py → `default_tools`) to names that say what they are, the authorization of a host-sent GET as `http_request`. Pass the executor's `http_request_url_check` there to remove deviation 2.
3. **`sqli/sqlmap.py` should import `baseline_unusable_reason`** from `verifier_baseline.py` instead of keeping its own copy. After that, `test_predicate_agrees_with_sqlmap_baseline_resolution` can be replaced by a plain identity check.
4. **Report every spent grant**: a list-valued approval field on `ToolResult`/`ToolOutput`, consumed by the loop's `APPROVAL_USED` emission (Slice 1 files). This closes deviation 4 for `param_discover` too.
5. **Profile-aware `next`**: put the worker's profile tool snapshot on `ToolContext` (`types.py`) so host helpers can offer only callable tools (RFC test #8).
6. **Configurable identity endpoint** (RFC S-5): `_IDENTITY_FIELDS` should move to `config.py`. `identity_url` already fails closed when there is more than one entry.
7. **Fragile compaction-window test**: `tests/test_intent_lineage_integration.py` depends on `planner_window` landing in a narrow band (19,850 passes; 19,800 and 19,900 fail). Every profile or tool-description change moves the band. The test should derive the window from the measured prompt size, or assert the compaction property directly.
8. **Frozen legacy-byte tests**: `test_intent_lineage_w2b.py::test_b7_legacy_prompts_and_profile_are_byte_identical_to_the_base_commit` pins every `prompts/planner/*` file and `pentest_oracle.json` to commit 298520b permanently. Any later prompt change breaks it, even though its purpose was to show that the lineage feature itself did not change legacy bytes. Several sibling legacy-byte tests (`test_intent_lineage_w2a` A1/A6, `test_intent_lineage_integration` I1) already fail at HEAD for the same reason. These should compare against the parent of the lineage change set, or against a recorded fixture updated with each CHANGELOG entry.

## 8. Astra 6.2 review of 7b73a7a: findings and fixes

Review record (AGENTS.md): the base snapshot is commit `7b73a7a`. The reviewer was Astra 6.2, relayed by the Orca coordinator as task `task_dd23cf24bd84`. It reported 7 BLOCK findings, covering design and implementation. All 7 were fixed in the commit after `7b73a7a`. That fix has not been independently re-reviewed, so this implementation is still **not** marked as reviewed.

### 8.1 The shared mechanism: the executor's call scope

`ToolContext` (`types.py`, Slice 1) carries no tool list, no handle on the executor's wait and no audit channel. The new module `src/base_harness/call_scope.py` carries those three facts. No model or log ever sees it.

| Producer | Recorded where | Read by, and for what |
|---|---|---|
| `RestrictedExecutor.execute` pushes its task catalog (`narrowed_to`). `DefaultToolExecutor._execute` opens one `CallScope` per call with that chain plus its own catalog and its timeout, and enters the scope in the handler thread (`serving`). | In memory, for the life of the call. | `HostGetSender`: the worker's own `http_request` spec (`CallScope.tool_spec`, which needs every catalog in the chain to hold it) and the time left. `verifier_baseline`: the checker specs the worker holds. |
| `HostGetSender` records each refusal and each spent grant (`report_host_policy_event`). The executor drops what the result already carries (`_not_carried`) and hands the rest to the loop (`deliver_host_policy_events`). | The loop's per-call list (`collect_host_policy_events`). | `AgentLoop._execute` writes one `APPROVAL_USED` or `POLICY_BLOCK` event per entry, with the same fields as the existing events. |
| The executor sets the scope's cancel flag when it stops waiting (timeout). | The scope. | `HostGetSender.get` starts no request with less than `MIN_REQUEST_SECONDS` (0.5 s) left. |

No scope means no executor is serving the call, for example a direct handler call. Host GETs then fail closed with `HTTP_REQUEST_UNAVAILABLE_BLOCK`.

### 8.2 Findings, fixes and paired tests

Every test below failed on `7b73a7a` and passes after the fix. The check ran the new test files against a clean `7b73a7a` worktree, with the two new refusal constants shimmed into the copied tests. The twin of each pair (the allowed case) passes on both.

| # | Finding | Fix | Tests (fail before → pass after) |
|---|---|---|---|
| 1 | A narrowed worker's host GETs used the run's global `http_request` spec. | `HostGetSender.precheck` reads the worker's `http_request` from the call scope. If it is absent, the refusal is `HTTP_REQUEST_UNAVAILABLE_BLOCK`. If its schema refuses the GET, the refusal is `HTTP_REQUEST_SCOPE_BLOCK`. A narrowed spec is authorized as itself (`authorize_for`). | `test_auth_ensure.py`: `test_ensure_needs_http_request_in_the_worker_tools[False]`, `test_ensure_is_held_to_the_worker_narrowed_http_request_spec[/api/search]`, `test_host_get_outside_an_executor_sends_nothing`, `test_self_publication_needs_http_request_in_the_login_worker_tools[False]`. `test_verifier_baseline.py`: `test_baseline_needs_http_request_in_the_worker_tools[False]`, `test_baseline_is_held_to_the_worker_narrowed_http_request_spec[False]`. |
| 2 | Grants spent and denials met by nested host GETs had no audit event: the A2 identity GET, and an ensure grant before a blocked baseline. | Call-scope events (8.1). | `test_login_and_identity_grants_are_both_audited`, `test_identity_denial_inside_a_successful_login_is_audited`, `test_grant_spent_on_identity_before_a_blocked_baseline_is_audited`, `test_both_grants_of_an_account_baseline_are_audited`. The twin `test_ensure_grant_is_audited_once` guards against double counting. |
| 3 | After the executor timed out, `verifier_baseline` could still send its second GET. | `HostGetSender.get` refuses with `CALL_TIME_EXHAUSTED` (nothing spent, nothing sent) once the scope is cancelled or less than 0.5 s remains. | `test_timed_out_call_starts_no_second_request[True]` |
| 4 | Parameter echoes and schema errors could quote secrets. | `verifier_baseline` schema errors are always quiet (`ALWAYS_QUIET_SCHEMA_TOOLS` in `executor.py`). A parameter holding a credential of the baseline or identity record (`display_secrets`) is never echoed, and `next` is then empty. | `test_schema_errors_never_quote_argument_values[*]` (3), `test_parameter_holding_a_record_credential_is_not_echoed[True]` |
| 5 | After an A2 identity 401, the result still claimed an authenticated context. | `ensure_account_context_outcome` reports what the identity GET showed. When it was answered and the context was invalidated (`identity_check: "invalidated"`) or not verified (`"unverified"`), `browser_login` returns an error with `authenticated: false`, `published: false` and no `auth_context_id`. An unverified login stays in the store, so `ensure` can publish it later. A GET that was never sent (policy, time) leaves `authenticated: true`. | `test_identity_401_after_login_claims_no_authenticated_context`, `test_unverified_self_publication_claims_no_authenticated_context` (replaces `test_failed_self_publication_leaves_the_login_valid`, whose 403 case claimed `authenticated: true`) |
| 6 | A3: the sole account was selected outside the lock that covers its use (TOCTOU). | `AuthContextStore.exclusive()` holds the store lock while the sole account is checked again and the lease or candidate is chosen (compare-and-select). The lock is never held across the GET. | `test_sole_account_is_rechecked_where_it_is_used[True]` |
| 7 | `next` offered checkers the worker does not hold, and arguments a checker refuses. | `checker_offers` includes a checker only if (1) it is in the worker's catalog and (2) its contract accepts the arguments. For `sqlmap_sqli_scan`, the contract is its schema plus its own `resolve_arguments` on the recorded baseline. For `pentest_oracle`, it is its schema (enabled locations and kinds), exactly one occurrence of the target in the recorded query (`oracle/baseline.py`) and no credential-named target. | `test_next_lists_only_checkers_in_the_worker_tools[*]` (3 fail before), `test_next_drops_arguments_a_checker_contract_refuses[*]` (4 fail before; the allowed twin passes on both) |

New fixed strings, logged or shown, are compatibility contracts: `HTTP_REQUEST_UNAVAILABLE_BLOCK`, `HTTP_REQUEST_SCOPE_BLOCK`, `CALL_TIME_EXHAUSTED`, and the `identity_check` values `invalidated` and `unverified`.

Test changes this fix required: the A2 tests now call `browser_login` through the real executor, because a host GET needs a call scope. They pass the schema's required selector, storage and method fields. The exception is `test_self_publication_is_skipped_without_time_left`, which keeps a direct 3 s handler call because the time check comes before any host GET. `_search_kit` registers the real `sqlmap_sqli_scan` and `pentest_oracle` specs. Their handlers never run.

### 8.3 Verification

Observed on 2026-12-12 01:15 KST, in the same environment as section 4:

- Required set: `uv run --locked pytest -q tests/test_auth_ensure.py tests/test_verifier_baseline.py tests/test_auth_context_handoff.py tests/test_auth_context_store.py tests/test_prompts.py tests/test_worker_profiles.py tests/test_oracle_profile.py tests/test_intent_lineage_w2b.py`. All pass except `test_intent_lineage_w2b.py::test_b7_composed_lineage_system_prompt`, which fails the same way on a clean `7b73a7a` (the legacy-byte pin of item 7.8).
- Regression comparison: 143 test files that name the executor, `RestrictedExecutor`, `AgentLoop`, `auth_context_handoff`, `browser_login`, `verifier_baseline` or `default_tools`, run one file at a time in both trees: 5,942 passed and 36 failed with this change, and 5,942 passed and 36 failed at `7b73a7a`. The FAILED node IDs are identical.
- `ruff check`: clean on every touched source and test file.
- Unverified: no provider model, live target or proxy. No full `app` run of the call-scope wiring. Coverage of `app.py`'s private-tool catalogs (`_task_tooling`) comes only from building the same `ToolRegistry` / `with_catalog` shapes in the tests.

### 8.4 Follow-ups found during the fix

1. **`param_discover` / `param_discover_post` have the fix-1 pattern.** They authorize every probe with the run's global `http_request` / `http_send` spec, even for a worker whose task lacks that tool. They should go through `HostGetSender` or read the call scope the same way. This was not changed here because it is outside the review's findings.
2. **Make the call scope a `ToolContext` field** (Slice 1, `types.py`) once that file can change. The context-variable channel then becomes an explicit argument, and the per-thread entry in the executor disappears.
3. **A list-valued approval field on `ToolResult`** would let the executor report every spent grant in the result itself, instead of using the loop-side collection (8.1).
4. **The executor's own XSS exact-GET check** should be the host GETs' `url_check` (deviation 2, `app.py`).

## 9. Astra 6.2 re-review of 7bcb388: edge cases and fixes

Review record (AGENTS.md): the base snapshot is commit `7bcb388`. Astra 6.2 re-reviewed the section 8 fixes. The Orca coordinator relayed the result as task `task_fb9d1ec4d40a`, with 6 remaining edge cases. Item 6 of section 8 (the A3 lock) passed. All 6 edge cases are fixed in the commit after `7bcb388`. That fix has not been re-reviewed, so the implementation is still **not** marked as reviewed.

### 9.1 What changed in the call-scope information flow

| Producer | Recorded where | Read by, and for what |
|---|---|---|
| `CallScope.tool_specs(name)` returns every distinct spec that the catalogs in the chain hold, outermost first. `tool_spec` still returns the dispatching spec. | In memory, for the life of the call. | `HostGetSender` requires the GET to fit **every** `http_request` spec in the chain. That means its schema, then its `resolve_arguments` on a copy, then the schema again on the resolved arguments, as `executor.py` `_execute` does. The guard is still asked once, for the dispatching spec. `checker_offers` requires every checker spec in the chain to accept the arguments. |
| `HostGetSender` runs each host GET decision inside `CallScope.deciding()`, the scope's decision gate: gates, deadline, guard, the record of a spent grant, and a second deadline check. The network send happens outside the gate. | The scope's event list. | When the executor ends the call (result, error or timeout), it calls `CallScope.close()`. `close` stops new requests, waits for a decision that is in progress, and returns the final snapshot that `_not_carried` filters for the loop. After `close`, no gate, guard or grant is consulted, and `record` drops what arrives. |
| `send_recorded` (`http.py`) invalidates the auth context on an identity GET's 401 **status**, before reading the body. | `AuthContextStore`. | `ensure_account_context_outcome` reports `invalidated` whenever the context is unusable after its sent identity GET, even if the request is "not answered". `browser_login` additionally checks `usable_for` before it claims an authenticated context. |
| `pentest_oracle_tool` (`oracle/adapter.py`) registers its pre-send baseline rule by handler. The rule covers enabled kinds and locations, approval scope and methods, and is applied through `resolve_baseline`. | A module-level `WeakKeyDictionary`. | `verifier_baseline` calls `accepts_baseline(spec, arguments, context)` before it lists `pentest_oracle` in `next`. A spec that `pentest_oracle_tool` did not build is never offered. |

### 9.2 Edge cases, fixes and paired tests

Each deny case below failed on `7bcb388` and passes after the fix. The check ran the new test files against a clean `7bcb388` worktree. The allowed twin of each pair passes on both.

| # | Edge case | Fix | Tests (fail before → pass after) |
|---|---|---|---|
| 1 | An inner (dispatching) catalog overwrote an outer narrowed spec. Host GETs also skipped the worker spec's `resolve_arguments`. | `tool_specs` intersection, and `_fits_http_request` runs the resolver. A resolver that raises, returns no object, or resolves to another URL, method or context refuses the GET with `HTTP_REQUEST_SCOPE_BLOCK`. `checker_offers` checks every spec in the chain. | `test_outer_narrowing_is_not_replaced_by_the_dispatching_catalog[/api/search]`, `test_host_get_runs_the_worker_http_request_resolver[refuses, rewrites]`, `test_next_honours_an_outer_narrowing_of_a_checker[False]` |
| 2 | A grant spent by a guard check that finished after the executor's timeout snapshot got no `APPROVAL_USED` event. | The decision gate plus `CallScope.close()` (9.1). | `test_grant_spent_around_the_timeout_is_audited[True]` (`[]` before, `["APR-me"]` after) |
| 3 | A slow authorization could push a host GET past the deadline. | The deadline is checked again after the guard answers. Below `MIN_REQUEST_SECONDS`, the result is `CALL_TIME_EXHAUSTED` with nothing sent. The spent grant is still reported, both in the result's approval fields and through the scope. | `test_no_request_starts_when_authorization_used_up_the_call[True]`, `test_slow_baseline_authorization_starts_no_second_request[True]` |
| 4 | Credential values of 1 to 3 characters in query parameters were not masked: the query harvest in `redaction.py` `_harvest_secrets` starts at 4 characters. The parameter name itself was never checked. | `next` is empty when the parameter is credential-named (`is_sensitive_name`) or equals the value of a credential-named query parameter in the URL or in the baseline or identity records, at any length. Header and cookie values were already masked at any length by `display_secrets`. | `test_short_or_credential_named_parameters_are_never_echoed[zz, p, api_key]`. The `password` row of `test_next_drops_arguments_a_checker_contract_refuses` now expects `[]`. Before, it expected `["sqlmap_sqli_scan"]`, and the change is intentional. |
| 5 | A 401 whose body read failed left the context usable, and `browser_login` returned it as authenticated. | Invalidation on the status, before the body read (9.1). `_failed_exchange` and the ensure error path then report `auth context was invalidated` / `identity_check: "invalidated"`. | `test_identity_401_with_an_unreadable_body_invalidates[401]`, `test_login_identity_401_with_an_unreadable_body_claims_no_context[401]` |
| 6 | `next` offered `pentest_oracle` for a baseline outside the oracle approval scope, or with a status below 200. | `_oracle_accepts` uses the tool's own `resolve_baseline` through `accepts_baseline`. | `test_next_applies_the_oracle_baseline_scope_and_minimum_status[/api/other/*, other.test, 199]` |

No new logged string was added. `CALL_TIME_EXHAUSTED`, `HTTP_REQUEST_SCOPE_BLOCK` and `identity_check: "invalidated"` were already contracts and now cover more cases.

### 9.3 Verification

Observed on 2026-12-12 01:36 KST, in the same environment as section 4:

- Required set: `uv run --locked pytest -q tests/test_auth_ensure.py tests/test_verifier_baseline.py tests/test_auth_context_handoff.py tests/test_auth_context_store.py tests/test_prompts.py tests/test_worker_profiles.py tests/test_oracle_profile.py` passed in full.
- Fail-before check: the 27 new and changed cases (17 deny cases, 10 twins) were run against a clean `7bcb388` worktree, using this tree's virtualenv with `PYTHONPATH` set to that worktree's `src`. Every deny case failed there and every twin passed on both trees.
- Regression comparison: 120 test files that name the executor, `RestrictedExecutor`, `send_recorded`, `pentest_oracle_tool`, `browser_login`, `http_tools`, `default_tools` or the call scope were run one file at a time in both trees. Files with `live` or `real_proxy` in the name were excluded. The FAILED node IDs are identical: 29 in each tree, all failures that were already there.
- `ruff check`: clean on every touched source and test file.
- Unverified: no provider model, live target or proxy. Items 2 and 3 are timing tests that use real sleeps (margins of 0.1 s or more), not an injected clock.

### 9.4 Follow-ups and design notes

1. **`RestrictedExecutor` does not hold a direct call to its own narrowed spec.** It checks only that the name is in its catalog, then dispatches the inner executor's spec. Host GETs are now stricter than the worker's own direct call when the two specs differ. The structural fix is for the restriction to dispatch its own spec, or to require that the specs are identical.
2. **Grant refund for authorized-but-unsent host GETs** (item 3). The grant is spent and audited, which is consistent with the executor's own timeout path. `DefaultPolicyGuard.refund_read_permission` could return it, because nothing was dispatched. That needs the guard wired into `HostGetSender` (`app.py`).
3. **The oracle baseline rule is published through a handler-keyed registry** because `ToolSpec` (`types.py`, Slice 1) has no field for it. Once `types.py` can change, a typed `ToolSpec` hook (for example a read-only `preflight`) should replace `_BASELINE_RULES`, and the sqlmap baseline check should move there too.
4. **One shared credential-value harvester.** `redaction._harvest_secrets` (4-character floor), `http._display_secrets` (no floor for headers) and `verifier_baseline._credential_query_values` each harvest credential values with different floors. A single harvester with an explicit `min_length` per source would end this class of gap.
