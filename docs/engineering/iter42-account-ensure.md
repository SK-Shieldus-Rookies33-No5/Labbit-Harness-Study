# Iter42 Slice 2: account context `ensure`, login self-publication, and `verifier_baseline`

작성 일시: 2026-12-12 00:50 KST (UTC+09:00)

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
4. **Audit of A2 grant spend.** The loop emits `APPROVAL_USED` only from a tool result's `approval_ref`. `browser_login` already reports its own login approval there, so a grant spent by the login's identity GET is reported only as `identity_approval_ref` in the login result, not as a separate `APPROVAL_USED` event. Likewise, `verifier_baseline` with `account_id` can spend two grants but reports one `approval_ref`, the last, as `param_discover` already does. Fixing this needs a list-valued approval field in `ToolResult` (`types.py`, Slice 1 ownership).
5. **`next` is not filtered by profile.** RFC test #8 expects `next` to list only checkers in the worker's profile. `ToolContext` carries no profile and the checkers are private tools added per task in app.py, so `next` always lists both `sqlmap_sqli_scan` and `pentest_oracle`. The worker can call only what its own tool list holds. The skill text says to use the entry for the tool it has.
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
