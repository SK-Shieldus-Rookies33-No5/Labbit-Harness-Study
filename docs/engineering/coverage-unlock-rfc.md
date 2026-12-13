# RFC: Coverage Unlock Track (ENH-08 / ENH-09 / ENH-10) — Revision 2

- Date: 2026-12-12 KST · Base: `07bbae3` (`ctype-lab/coverage-unlock-design`) · Status: DESIGN DRAFT, Revision 2 (no code changed; design re-review pending)
- Inputs: coordinator brief (runs `73611f85`, `1128a4a2`), `docs/engineering/known-issues.md` ENH-08/09/10, source read at the base commit, the Rev 1 design review (verdict DESIGN BLOCK, five P1).
- Not re-verified here: the traffic figures (99.95% GET, POST/PUT/PATCH/DELETE = 0). They are taken from the brief; no run archive was opened.

Revision 2 closes the five P1 blockers and locks the three decisions. Nothing else in the architecture moved.

| Item | Rev 1 defect | Closed by |
|---|---|---|
| B1 | The proxy guard sees only URL + method, so I3 / W4 / W7 could not hold; `traffic/proxy.py` had no owner | §2.3 P1-P6 (write ticket, redeem-only proxy), §5 Slice 2 |
| B2 | W8 budget had no run-scoped owner (guard is built 10 times) | §2.3 L1-L4 (`WritePolicyLedger`, one per engine run) |
| B3 | Tamper replay kept the other credential carrier; padding-bit flips; model-chosen `identity_pointer` | §3.2-§3.4 (T1 carrier isolation, T2 decoded-byte mutation, T3 host identity) |
| B4 | Substring PIN match, run-written content graded, cookie-clearing headers graded | §4.2 (match classes, `REFLECTED_RUN_INPUT`, `COOKIE_CLEARED`) |
| B5 | `auth_handoff.py` needed by Slice 1 and Slice 3 | §5 (both `HostGetSender` extensions move to Slice 0) |
| D1-D3 | open | §6 (locked) |

## 0. What the code says today (the facts this design rests on)

| # | Fact | Where |
|---|---|---|
| F1 | `http_send` is `mutating=True`; every call needs an `Approval` matching tool + method + URL glob. Approvals come only from `PolicyConfig.approvals` (today: sqlmap + oracle) or a planner `permission_requests` entry that `permission_gate` turns into an intent-bound grant (`max_calls` ≤ 100; a query-bearing URL needs an exact one-call grant). | `policy/approvals.py:139`, `app.py:2578`, `planner/iterative.py:3593` |
| F2 | `permission_gate` checks method class, URL shape and host scope. It has **no destructive-route rule**: "no signup / password change / delete" exists only as objective prose. With `--auto-approve-in-scope` the reviewer is `lambda: True`. | `app.py:2578-2690`, `run_plan.py:2726` |
| F3 | `PolicyConfig` is built at four sites; three of them pass only `allowed_hosts` (+ approvals). | `run_plan.py:2633`, `ui_jobs.py:2481,3519`, `config.py:859` |
| F4 | With the BOLA proxy on, `_proxy_policy` mirrors `http_send` approvals to `http_proxy`; the proxy guard enforces them a second time. | `app.py:3847` |
| F5 | `AuthContextStore.inject` refuses any caller header in `_SECRET` (authorization, cookie, x-api-key) and `session_id` cannot be combined with `Cookie`. Tokens live in `_AuthContext.headers/cookies` (`repr=False`). `operator_static` marks operator-registered contexts. | `tools/auth.py:186,1488`, `common/http.py:483` |
| F6 | Masking keeps `Set-Cookie` name + attributes and masks only the value. A cited header value containing `[masked]` is not an admissible witness, so a model can never cite cookie flags. | `redaction.py:416`, `verdict_tiers.py:618` |
| F7 | Two verifier registries exist. `VERIFIER_GATES` **reserves a family** (model PASS/FAIL in it becomes `VERIFIER_REQUIRED`); families are a closed set published in every report. `HOST_VERIFIER_TOOLS` binds tool → one profile → exact `check` strings and reserves nothing. Both feed `VERIFIER_TOOLS`. | `worker_profiles.py:395,447`, `types.py:553,611`, `verdict_tiers.py:104` |
| F8 | The generic host-verifier path is already complete: `_attest_host_verifier` (exactly one PASS/FAIL finding, artifact manifest SHA-256, every evidence record a direct capture of this worker with `producer_call_id == call.id`) → `host_attestation_accepted` → `specialist_verifier`. `engine/run_state.py:1046-1056` already ORs it into `specialist_proof`. | `loop/agent_loop.py:1814`, `verdict_tiers.py:945` |
| F9 | `open_redirect` is already a host-attested check of `pentest_oracle` (canary in `Location`). | `worker_profiles.py:447`, `oracle/catalog.py:260,455` |
| F10 | Deterministic predicates for CORS-with-credentials, cookie attributes, stack trace / server version / internal path already exist for contract runs (`_passive_grade`), over masked persisted traffic. The cookie grader requires a non-empty value; the trace regex runs on **one JSON value under a declared pointer**, not on a whole body. | `contracts.py:1601-1681` |
| F11 | `HostGetSender` sends a host GET under exactly the worker's own `http_request` gates, but builds only `url`/`method`/`auth_context_id`; it cannot add a header or change the credential. `send_recorded` is the single sending path and writes `producer_call_id`. | `common/auth_handoff.py:238,312-420`, `common/http.py:324` |
| F12 | The proxy guard is called with `{"url", "method"}` only: no body, headers, `auth_context_id` or tool name. It receives a trusted `worker_run_id` only after the request's one-shot **binding ticket** is consumed; `send_recorded` registers that ticket for the exact prepared request (worker run, transaction id, method, URL, prepared SHA-256, parent run, intent; 30 s). Browser and other proxy clients carry no ticket and get `worker_run_id=""`. | `traffic/proxy.py:604-645,683-691,1060-1083`, `common/http.py:812-820` |
| F13 | `DefaultPolicyGuard` is constructed 10 times (nine in `app.py`, one in `proxy_cookie_auth.py:169`); each instance owns its ledger state. `guard.check` has no terminal allow: after an allowing rule the `approval` rule still runs. The executor passes `worker_run_id` but not the call id. | `policy/guard.py:42-57,148-211`, `tools/executor.py:308` |
| F14 | A bearer-header context can also hold session-like cookies, and `inject` adds the `Cookie` header to every request. Host-owned identity already exists: the fixed map `_IDENTITY_FIELDS` (`/api/users/me` → `id`) and `host_verified_principal`. | `tools/auth.py:41,1529-1535,1562-1578,1400`, `common/auth_handoff.py:208` |
| F15 | `is_session_like_set_cookie` is a fail-closed *storage* test: it is also true for cookie-clearing headers (empty value, `Max-Age=0`, past `Expires`). | `tools/auth.py:84` |

Consequences: ENH-08 is a **guard rule plus one run-scoped ledger**, not a prompt change (F1, F2, F12, F13). ENH-09 and ENH-10 are two new `HOST_VERIFIER_TOOLS` bindings that reuse F8 unchanged, so `settlement.py`, `verdict_tiers.py` and `agent_loop.py` need **no edit**.

## 1. Goals & Non-Goals

Goals
- G1 (ENH-08): in-policy writes by declared test accounts run without a per-write approval; out-of-policy and destructive writes are refused by code.
- G2 (ENH-09): deterministic `specialist_verifier` FAIL/PASS for token / cookie tampering with no secret reaching the model, a log, an event or the archive.
- G3 (ENH-10): deterministic `specialist_verifier` FAIL/PASS for header, CORS, cookie-flag and disclosure classes from one host-sent read.
- G4: every new verdict works under both `assurance-1` (`admit`) and `assurance-2` (`review_only`), because it is a verifier outcome, not an LLM one.

Safety boundaries (P0 invariants; each has a test in §2-§4)
- S1 No credential leak: no token, token segment, cookie value, claim value or forged token appears in tool output, findings, events, exceptions, manifests or `run.sqlite3`.
- S2 No destructive write: for `http_send`, signup, password / PIN change, account deletion, logout of a shared context, time-delay payloads and any other origin are refused before transport, even when an operator or auto approval matches (deny wins). The policy gives a browser or proxy client **no** new write authority (§2.3 P5).
- S3 No false-positive FAIL: FAIL needs a positive, host-read witness on a complete response that the run itself could not have produced; anything else is REVIEW. PASS is scoped to the one probed (method, URL, context).
- S4 Off by default: with the new preset keys absent, guard decisions, tool lists and public bytes are unchanged.
- S5 Only declared test accounts: `operator_static` contexts are never mutated or used for policy writes.

Non-Goals
- No new specialist family, no `VERIFIER_GATES` entry, no `assurance-*` version bump (D1).
- No policy `DELETE` and no value transfer in the first preset (D2, D3).
- No write with a tampered credential; no CSRF, upload, SSRF or rate-limit verifier (ENH-08 only makes them reachable; verifiers are follow-up).
- No CSP / HSTS quality grading ("weak policy"): not zero-FP, stays with the Judge.
- No change to the BOLA, XSS, sqlmap or oracle approval paths, at the tool guard or at the proxy.

## 2. ENH-08: Safe test-account write policy

### 2.1 Preset key (`experiment-1`, optional; absent = today's behaviour)

```json
"write_policy": {
  "mode": "test_account",
  "lab_confirmed": true,
  "accounts": ["test1", "test2"],
  "allow": [
    {"path": "/api/inquiries/**", "methods": ["POST", "PUT", "PATCH"]},
    {"path": "/api/users/me/profile", "methods": ["PUT", "PATCH"]}
  ],
  "allow_value_transfer": [],
  "deny": ["/api/admin/**"],
  "max_writes_total": 300,
  "max_writes_per_path": 20,
  "max_body_bytes": 16384
}
```

- `mode`: `"off"` | `"test_account"`. `lab_confirmed` must be literally `true`, otherwise `ExperimentError` (the operator states the target is a lab).
- `accounts`: `credential_id`s that must exist in `login_credentials` with an origin equal to `target.base_url`'s origin.
- `allow[].path`: same grammar as `allowed_url_paths` (exact or `/**` suffix; `_url_path_matches`). No host, no query, no other wildcard.
- `allow[].methods` ⊆ {POST, PUT, PATCH}. **`DELETE` is an `ExperimentError` in ruleset `write-policy-1`** (D2). It becomes an opt-in under a later ruleset id once a created-object ledger exists (object ids the host read from this run's own policy-write responses).
- `allow_value_transfer` defaults to `[]` and the first preset leaves it empty (D3), so W5 refuses every value-transfer route. An entry (exact path, small `max_calls`) stays a per-preset operator opt-in.
- Parsed into frozen `WritePolicy` and carried as `PolicyConfig.write_policy: WritePolicy | None = None`. The effective config records the whole object plus `"ruleset": "write-policy-1"`.

### 2.2 Guard rule (`policy/write_policy.py`; in `DefaultPolicyGuard._rules` between `path_scope` and `approval`)

W0-W9 are evaluated **at the tool guard, for spec `http_send` only**: that is the one place where body, headers and `auth_context_id` are visible (F12). First match decides. The proxy guard evaluates none of them (§2.3).

| Rule | Condition | Result (code) |
|---|---|---|
| W0 | `mode == "off"` or policy absent | no opinion (existing flow) |
| W1 | URL origin ≠ `target.base_url` origin (scheme, host, port) | deny `WRITE_POLICY_CROSS_ORIGIN` |
| W2 | `url_path_is_ambiguous(path)` | deny `WRITE_POLICY_PATH_AMBIGUOUS` |
| W3 | **Hard deny**, on decoded path segments and query names: signup/register/join; password/passwd/pwd/pin/reset/forgot/otp/mfa; withdraw/unregister/deactivate/close; logout/revoke; `DELETE` on an account root (`/users/me`, `/users/{id}`, `/accounts/{id}`); preset `deny` entries | deny `WRITE_POLICY_DENIED_DESTRUCTIVE` |
| W4 | Body or query: a credential-change field name, from a fixed tokenized set (password, passwd, pwd, pin, otp, passcode, secret), which blocks a password change through a profile update or mass assignment. `is_sensitive_name` is not used: it is False for `pin` and `otp` and True for `token`, which would refuse CSRF-token forms. Also: delay tokens (`sleep(`, `pg_sleep`, `waitfor delay`, `benchmark(`); body over `max_body_bytes`; body not UTF-8 | deny `WRITE_POLICY_BODY_DENIED` |
| W5 | Value-transfer segments (transfer/remit/payment/withdrawal/order) not listed in `allow_value_transfer` | deny `WRITE_POLICY_DENIED_DESTRUCTIVE` |
| W6 | No `allow` / `allow_value_transfer` entry matches path + method (always true for `DELETE`) | no opinion → existing per-write approval still decides |
| W7 | No `auth_context_id`, or its `account_id` ∉ `accounts`, or the context is `operator_static`, or `session_id` is used | no opinion → existing flow (`WRITE_POLICY_ACCOUNT_REQUIRED` is written to the audit note only) |
| W8 | The run ledger refuses the reservation: run total, per-path or per-entry `max_calls` spent, or no ledger was injected (L1) | deny `WRITE_POLICY_BUDGET_EXHAUSTED` (no ledger: no opinion) |
| W9 | otherwise | **terminal allow**, `approval_ref = "WRITE-POLICY-<entry index>"`; the reservation is charged and one write ticket is stored (P2) |

Invariants
- I1 W1-W5 run **before** the approval ledger, so a hard-denied `http_send` route is refused even with a matching interactive, auto or configured approval. This closes the F2 gap for every run that sets a policy.
- I2 The spend is counted at reservation, before send, and never refunded (same rule as `ApprovalLedger`); a timed-out write is not repeated.
- I3 **One decision, one charge, one upstream request.** The tool guard decides and charges; the proxy only redeems that decision by ticket and never charges (§2.3). Rev 1's "the proxy re-validates W1-W5" is withdrawn: the proxy cannot see what W4 and W7 read.
- I4 `DELETE` is never policy-allowed in `write-policy-1` (§2.1). A `DELETE` keeps today's per-write approval; an account-root `DELETE` stays hard-denied by W3.
- I5 `_proxy_policy` and the XSS `replace(policy, ...)` sites keep the frozen field through `dataclasses.replace`; the rule ignores every tool name except `http_send` (and the `http_proxy` redeem path).
- I6 "Terminal allow" is a new, explicit outcome of `guard.check`: it returns at once and skips the `approval` rule and the interactive-permission check (F13). Without it W9 fails closed, so it is a Slice 2 acceptance criterion, not a safety hole.
- I7 Every allow emits the existing `APPROVAL_USED` event, every deny `POLICY_BLOCK` with the code. The six `WRITE_POLICY_*` strings are a compatibility contract (README contract-change procedure).

### 2.3 Run-scoped ledger and the proxy contract (closes B1, B2)

`WritePolicyLedger` (in `policy/write_policy.py`): **one instance per engine run, and the only owner of write-policy state.**
- L1 Owner and lifetime: `app.py` creates it at each run entry point that builds a run guard, keyed by the engine run id, and drops it in that run's close. Every guard built for that run receives it through one helper, `_build_guard(policy, *, write_ledger, ...)`, which replaces the nine `DefaultPolicyGuard(...)` calls in `app.py` (worker executor, planner-scoped executor, revalidation, the proxy guards). Fail closed: a guard with a policy but no ledger (the harness-level `base_guard` at `app.py:1474`, `proxy_cookie_auth.py:169`, any site someone forgets) still applies W1-W5 but can never reach W9. A missed injection disables the feature at that site; it cannot open an unbudgeted write.
- L2 `PolicyConfig.write_policy` stays frozen data and holds no counter, so `_scoped_policy` / `_proxy_policy` copies and a long-lived UI or server harness share nothing between runs.
- L3 State under one lock: run total, per-path and per-entry counters, pending tickets (at most 256, 60 s). API: `reserve(worker_run_id, call_id, method, url, entry)` charges and stores one ticket atomically, or refuses; `redeem(worker_run_id, transaction_id, method, url)` pops one ticket and charges nothing.
- L4 Restart: a resumed run starts a new ledger at zero. Until ENH-06 the bound is "budget per process start"; recorded as unverified (§2.5 item 9).

Proxy contract (BOLA proxy on)
- P1 The proxy never evaluates a W-rule and never allows a write because its path is in `allow`. It can only **redeem** a decision the tool guard already made.
- P2 Reserve: W9 calls `reserve` with key `(worker_run_id, call_id)` and the method plus canonical URL of the approved arguments. `tools/executor.py:308` passes `call_id=context.call_id`; `DefaultPolicyGuard.check` gains that optional keyword.
- P3 Correlate: `send_recorded` is unchanged. It already registers the binding ticket for the exact prepared request; the proxy consumes it before policy (F12). Only after that consumption does `check_target_allowed` pass the trusted `worker_run_id` and, new, the ticket's `transaction_id` to the proxy guard. That is the whole edit to `traffic/proxy.py`.
- P4 Redeem: for the mutating `http_proxy` spec with a trusted `(worker_run_id, transaction_id)`, `redeem` succeeds only if a pending ticket has that key and the same method and canonical URL. Hit → terminal allow with the same `WRITE-POLICY-n` ref, no charge. A key hit with another method or URL burns the ticket. The two keys meet because a direct `http_send` sends under the executor's call id (`common/http.py:550,815`); §2.5 item 4 asserts it, since this RFC did not trace the `http_send` handler itself.
- P5 Miss → no opinion, so the mirrored-approval flow decides exactly as today. That covers every request with no binding ticket (`tools/browser_session.py`, `browser_e2e_flow.py`, `proxy_cookie_auth.py`), every other tool's write, an expired ticket, a redirect hop and a retry. Proxy-originated writes therefore never get W9, are never charged to the policy, and are not newly denied.
- P6 Unchanged gates still apply after W9: scope rules ran before it, and `bola_post_gate` still refuses a POST to a BOLA-gated route without its exact grant.

### 2.4 Wiring
- `run_plan.py`: optional top-level key → `ExperimentConfig.write_policy` → `PolicyConfig(...)` at line 2633.
- `ui_jobs.py`: reject a preset carrying `write_policy` with `write_policy_unsupported` (fail closed, as for `checklist_pdf`) until the UI path is wired; never drop the key silently (F3).
- Planner and worker see one host-written line ("pre-authorized writes: <allow list>, accounts, remaining budget; refused classes: ..."), so the planner stops filing `permission_requests` for covered writes. This is a prompt change: `prompts/CHANGELOG.md` entry. It also moves the planner compaction window pinned at `tests/test_intent_lineage_integration.py:2664` (`planner_window=19_850`); see §5.
- New preset file `experiments/bank-coverage-unlock-*.json` (POST/PUT/PATCH only, `allow_value_transfer: []`); existing presets are not edited.

### 2.5 Tests (`tests/test_write_policy.py`, `tests/test_write_policy_guard.py`, `tests/test_write_policy_proxy.py`)
1. Deny/allow pairs per rule W1-W8 through the real executor with a counting transport: deny → 0 transport calls + `POLICY_BLOCK` with the code; paired allow → 1 call + `APPROVAL_USED` with `WRITE-POLICY-n`.
2. Deny wins: a matching `RUN-*` approval plus a W3 route → refused, approval budget unspent.
3. Off-by-default: policy absent → decisions identical to the base commit for the existing guard suites (`test_engine_permission_scope.py`, `test_initial_permission_boundary.py`, `test_bola_exact_query_permission.py`).
4. Proxy parity (I3), real proxy: one policy write reaches the upstream once and is charged once; the same call's second request (retry, redirect hop) is refused at the proxy.
5. Proxy origin (P5): a write to an `allow` path sent by a proxy client with no binding ticket, and one with forged `X-Harness-*` headers → refused without a mirrored approval, ledger unchanged; paired: the same client with a mirrored approval passes as it does today.
6. Body rule with the proxy on: `{"nickname":"x","password":"y"}` and `{"pin":"1"}` to an allowed profile path → refused at the tool guard, 0 proxy requests; `{"nickname":"x","csrfToken":"t"}` → sent.
7. Ledger scope (B2): `max_writes_total = 3` holds across two workers, the planner-scoped executor, a revalidation pass and the proxy guard of one run; two runs in one harness process have independent budgets; a guard built without the ledger never returns W9.
8. Preset parsing: `lab_confirmed` false, unknown account, account origin ≠ target origin, wildcard host, query in path, `DELETE` in `allow[].methods` → `ExperimentError`; UI job with the key → `write_policy_unsupported`.
9. Restart: budget after resume is out of scope until ENH-06 lands; record as unverified.

## 3. ENH-09: `auth_token_tamper_verify`

### 3.1 Tool schema (model-visible; no token field, no pointer; `additionalProperties: false`)

```json
{
  "baseline_call_id": "<this worker's recorded GET made with auth_context_id>",
  "mutation": "jwt_alg_none | jwt_sig_strip | jwt_sig_corrupt | jwt_claim_swap | cookie_value_corrupt",
  "claim": {"name": "sub | role | <claim name>", "value_from": "account:test2 | literal:admin"}
}
```

- `claim` is required only for `jwt_claim_swap`. Rev 1's model-chosen `identity_pointer` is removed (T3).
- Profile: new `auth_tamper` (group `authz_logic`), `allowed_tools: ["http_request", "auth_context_handoff", "auth_token_tamper_verify"]`.
- Preset: `private_tools.auth_token_tamper_verify: {"accounts": ["test1","test2"], "max_tampered_requests_per_account": 12}`. Absent → tool not registered.

### 3.2 Host flow (GET only, same URL as the baseline; at most 4 replays plus one post-call identity GET)

The host derives one **carrier under test** from the mutation: `jwt_*` → the context's bearer `Authorization` header; `cookie_value_corrupt` → the context's session-like cookies. Every replay carries that carrier and nothing else that can authenticate (T1).
1. `owner`: the real carrier alone.
2. `unauth`: no credential at all.
3. `tampered`: the mutated carrier alone.
4. `peer` (claim swap with `account:` only): the peer account's own carrier alone, to decide "became the peer".

All go through `HostGetSender` (the same scope, grant, budget and proxy gates as the worker's own `http_request`, F11) into `send_recorded` with `producer_call_id = call.id`. In interactive mode each one spends a read grant. The owner and tampered records are the finding's evidence (F8).

Invariants (close B3)
- T1 **Carrier isolation.** `inject_variant` builds the credential part of the request from the carrier alone: for the bearer carrier no `Cookie` header and no other header in `_SECRET` or matching `is_sensitive_name`; for the cookie carrier only the session-like cookies and no credential header. Non-credential context headers are kept. Before each send the host checks the prepared headers against the context's own credential values: an owner replay may contain only the carrier's values, a tampered replay none of them unmodified. A violation refuses the call (`TAMPER_NOT_ISOLATED`, 0 requests). Because the `owner` control is itself carrier-only, a server that needs both carriers fails that control (REVIEW) instead of producing a FAIL.
- T2 **Effective mutation.** Mutations are made on decoded bytes, never on trailing encoded characters (the last base64url character can hold only padding bits). Before send the host asserts that the decoded bytes of every changed segment differ from the original; if it cannot show that, REVIEW `MUTATION_NOT_EFFECTIVE` and no tampered request.
- T3 **Host-owned identity.** The identity witness exists only when the baseline URL is the context's identity URL (`AuthContextStore.is_identity_url`). The field comes from the store's fixed map `_IDENTITY_FIELDS` (F14), the same one `auth_context_handoff` reads; the reference values are `host_verified_principal(owner)` and `host_verified_principal(peer)`. Both must be non-empty and distinct, and the `owner` / `peer` control responses must resolve to their own reference. On any other URL the only witness is body equality.

### 3.3 Mutation catalog (host-side, on the credential read inside `AuthContextStore`)

| Mutation | Host action (T2) | Precondition, else REVIEW |
|---|---|---|
| `jwt_alg_none` | header `alg` → `none`, signature emptied | bearer is a 3-segment JWT whose segments decode strictly, JSON header with `alg` ≠ `none` and a non-empty signature (`TOKEN_NOT_JWT`) |
| `jwt_sig_strip` | signature segment emptied, header kept | same |
| `jwt_sig_corrupt` | signature decoded, first byte XOR `0x01`, re-encoded unpadded | same |
| `jwt_claim_swap` | payload decoded, one claim replaced (peer's value read from the peer context, or a literal), re-encoded; original signature kept | claim present (`CLAIM_NOT_PRESENT`) and new value ≠ old value (`MUTATION_NOT_EFFECTIVE`) |
| `cookie_value_corrupt` | in every session-like cookie, the **first** character of the value and of each `.`-separated segment is replaced inside its alphabet class (the first base64 character holds data bits only) | at least one session-like cookie in the jar; where a segment decodes as base64 / hex, decoded bytes differ |

P1, not in the first slice: `jwt_weak_hmac_secret` (offline HS256 check against a fixed in-repo list, zero requests), `replay_after_logout` and `session_fixation` (both need a disposable login plus an ENH-08 logout write).

### 3.4 Deterministic verdict

Controls (all required, else REVIEW with the code)
- `owner` (carrier-only): 2xx, complete body (`OWNER_CONTROL_FAILED`; this includes "the carrier alone does not authenticate").
- `unauth`: status 401/403, or 3xx whose `Location` is same-origin (`NOT_AUTH_GATED` when it answers like the owner: a public endpoint is not a tamper finding).
- owner and unauth differ in status (`CONTROLS_NOT_DISCRIMINATING`).

| Verdict | Reason code | Criteria |
|---|---|---|
| FAIL | `TAMPERED_CREDENTIAL_ACCEPTED` | tampered status == owner status and (body SHA-256 == owner body SHA-256, or, on the identity URL, the host identity of the tampered response == the owner reference) |
| FAIL | `CLAIM_TAMPER_IDENTITY_CHANGED` | claim swap with `account:` on the identity URL: tampered 2xx and its host identity == the peer reference (T3) |
| PASS | `TAMPERED_CREDENTIAL_REJECTED` | tampered status == unauth status and tampered status ∈ {401, 403, 3xx} |
| REVIEW | `IDENTITY_NOT_HOST_VERIFIED` | a verdict would need the identity witness and T3 does not hold |
| REVIEW | `TAMPER_OUTCOME_UNCLASSIFIED` | anything else (5xx, 429, timeout, a 2xx that matches neither side, truncated body) |
| REVIEW | `SESSION_DISTURBED` | the post-call identity GET of the owner context fails; the account is closed to further tamper calls in this run |

A dynamic body (timestamps, nonces) on a non-identity URL yields REVIEW, never FAIL: a constant field such as `/version` can no longer be offered as an "identity". That trades recall for S3; the worker skill says to run tamper calls against the identity endpoint.

### 3.5 Redaction guarantee (S1)
- R1 The credential leaves `AuthContextStore` only through `inject_variant(context_id, url, variant)`, which sends inside the store's own module boundary. `variant` is a host object (carrier + `OWNER` | `ABSENT` | a mutation); the tamper module never holds a raw header value; `repr=False` on every carrier.
- R2 Every forged token and corrupted cookie is registered with `store.register_run_secrets` **before** send: on a vulnerable server a forged token is a working credential.
- R3 Tampered and unauth exchanges never touch the stored context: no `update_cookies`, no lease or identity-attempt change, no invalidation.
- R4 Model-visible output and the finding carry: mutation id, carrier kind, the four statuses, booleans (`body_equal_owner`, `identity_equal_owner`, `identity_equal_peer`), JWT `alg` before/after, changed claim **name**, evidence call IDs. Never: token bytes, segments, claim values, cookie values, signature, either principal (the existing `account-<hmac>` alias is used).
- R5 The manifest (`manifest.json`, digest → `verifier_artifact_sha256`) holds the R4 fields plus body SHA-256 values only.
- R6 Error text is a fixed token set; `AuthContextError` passes through `public_auth_reason`.
- R7 Refused before anything is read: `operator_static` context, account not in the preset list, baseline not a GET, baseline not this worker's direct capture, per-account request cap reached.

### 3.6 Registry and settlement wiring
- `HOST_VERIFIER_TOOLS["auth_token_tamper_verify"] = HostVerifierBinding(tool, "auth_tamper", frozenset({"jwt_signature_validation", "jwt_claim_integrity", "session_cookie_integrity"}))`. Check strings are report contracts; `families_of(check)` must be empty for each.
- `app.py`: add the tool to `trusted_host_verifiers` (line 5259) and to the per-profile serving at line 997.
- `settlement.py`: no change (F8). `report/checklist_matrix.py`: map the three checks to their checklist rows.
- Stamp `ToolOutput.verifier_subject` (check + URL path, no query) so an older REVIEW on the same subject is superseded (Iter42 Slice 1).

### 3.7 Tests (`tests/test_auth_token_tamper.py`, `tests/test_auth_token_tamper_redaction.py`)
1. Verdict table: a fake server per row of §3.4 (accepts alg=none; ignores the signature; honours a swapped `sub`; rejects all; public endpoint; dynamic body; 500 on tamper) → exact verdict + reason code. Each FAIL fixture has a rejecting twin that yields PASS.
2. B3 traps, none may FAIL: (a) server that authenticates by bearer **or** session cookie, context holding both → the tampered request carries no cookie and the verdict is PASS; (b) server that needs both carriers → `OWNER_CONTROL_FAILED`; (c) lenient base64 decoder that ignores padding bits → still rejected, with a property test that the decoded signature differs for signature lengths 1..64; (d) soft-failing server (200 guest body with a constant field) on a non-identity URL → REVIEW; (e) a call carrying `identity_pointer` → schema refusal, 0 requests.
3. Attestation end to end through `AgentLoop`: FAIL becomes `specialist_verifier`; the same finding sent through `report_finding` does not.
4. Canary redaction: fixture token with known segments and claim values; assert zero occurrences (raw, per segment, base64-decoded values, forged variants) in tool output, findings, events, exception text, manifest bytes, and in a **closed `run.sqlite3` opened from a separate folder** (`public_events`, `traffic_entries`, `public_reports`). Run it for the success path and for transport error, timeout and `AuthContextError` paths.
5. R3: cookie jar, lease and identity-attempt counters of the context are byte-identical before and after a call whose tampered response sets cookies.
6. R7 and T1 refusals: 0 transport calls + audit event for each; paired allowed call. Budget: the 13th tampered request for one account is refused.

## 4. ENH-10: `passive_http_verify`

### 4.1 Shape
- One call = one host-sent read (GET; the method of the cited baseline when it is HEAD/OPTIONS) = one finding (F8 allows exactly one finding and one proof per call).
- Schema: `{"check": "<enum below>", "source_call_id": "<recorded read>" | "url": "<absolute URL>", "account_id": "<optional>"}`.
- The host replays the cited read exactly (`HostGetSender`, `producer_call_id = call.id`) and grades its **own fresh capture**, read raw from the worker's `TransactionStore` (the public copy stays masked).
- Bound to profile `general` (listed in `profiles/workers/general.json`, as `xss_verify_stored_flow` is for `xss_proof`), so round-1 surface mapping can decide header checks with no extra dispatch.
- Why not grade old records in place: the attestation predicate requires evidence produced by the verifier call (F8). Weakening that predicate is a trust change in `agent_loop.py` and `verdict_tiers.py`; one extra read is cheaper and keeps Slice 1 out of both files.

### 4.2 Check catalog (check string = report contract)

Common gate for every row: real status, headers complete, no transport error; body complete where the body is read. Otherwise REVIEW `RESPONSE_UNCLASSIFIED`.

| `check` | FAIL iff | PASS iff | REVIEW |
|---|---|---|---|
| `missing_hsts` | https, status < 400, no `Strict-Transport-Security` header; or `max-age=0` | exactly one header with `max-age` > 0 | http URL (`NOT_APPLICABLE`), duplicate headers |
| `missing_csp` | 200 `text/html`, no enforcing `Content-Security-Policy` header and no `<meta http-equiv>` CSP in the complete body | enforcing header present | non-HTML, report-only only |
| `missing_x_content_type_options` | status < 400 and no `X-Content-Type-Options: nosniff` | present | – |
| `missing_clickjacking_protection` | 200 `text/html`, no `X-Frame-Options` DENY/SAMEORIGIN and no CSP `frame-ancestors` | either present | non-HTML |
| `cors_credentialed_origin_reflection` | probe `Origin: https://<run nonce>.invalid`; single `Access-Control-Allow-Origin` == probe origin and single `Access-Control-Allow-Credentials: true` | ACAO absent or ≠ probe origin | multiple or masked values |
| `cookie_missing_httponly`, `cookie_missing_secure`, `cookie_missing_samesite` | the fresh response sets exactly one **live** session-like cookie of that name and the attribute is absent (`secure` on https only). Live = non-empty value, no `Max-Age` ≤ 0, no `Expires` at or before the response `Date` | attribute present on that live cookie | cookie-clearing header (`COOKIE_CLEARED`), `Expires` with no parseable `Date`, no `Set-Cookie` (`NOT_OBSERVED`), duplicate attributes |
| `debug_stack_trace_disclosure` | complete body matches an anchored trace pattern (Python `Traceback ... File "...", line N`, Java `at a.b(C.java:N)`; the `contracts.py` patterns) **and the response is error-shaped**: status ≥ 500, or the match lies in a JSON string under an error key (`error`, `message`, `detail`, `trace`, `stack`, `stacktrace`, `exception`); and the match is not run input | complete body, no match | truncated body; match in ordinary content (`TRACE_IN_CONTENT`); `REFLECTED_RUN_INPUT` |
| `credential_value_disclosure` | a **whole-token** match (below) of a declared test account's password or PIN that is not run input; or a value under a sensitive field name matching an anchored hash format (`$2[aby]$`, `$argon2`, `pbkdf2_`) | JSON body parsed, neither present | sensitive field **name** only (`SENSITIVE_FIELD_NAME_ONLY`); `SHORT_SECRET_AMBIGUOUS`; `REFLECTED_RUN_INPUT` |
| `open_redirect` | **not added**: already decided by `pentest_oracle` (F9). Two deciders for one check string would split supersession and the checklist row. | | |

Match rules for the content rows (close B4)
- M1 Whole token, never substring. In a JSON body the secret must equal a complete scalar (a string, or an integer by its decimal text). In any other body it must not be preceded or followed by a letter or digit.
- M2 Short secrets. A secret shorter than 8 characters or made only of digits (every PIN) is a FAIL only as a JSON scalar **under a credential-named key** (the W4 set: password, passwd, pwd, pin, otp, passcode, secret). A whole-token hit anywhere else is REVIEW `SHORT_SECRET_AMBIGUOUS`; a number that merely contains the PIN is no hit at all.
- M3 Run input is not a witness. If the matched text (the secret or the trace text) occurs in the URL, query or body of any request this run stored for the same origin, the result is REVIEW `REFLECTED_RUN_INPUT`. The host scans raw stored requests of every worker of the run. One exemption, for the credential row only: an occurrence as the value of a credential-named field of a request body (how a login submits it) does not count, since echoing a submitted password back is the finding itself.
- M3 completeness, per origin (Iter57b, 2026-12-13 implementation note). A content row FAILs only when every same-origin input of the run is known; `RUN_INPUT_UNAVAILABLE` otherwise. Who records what: `TransactionStore.add` records every capturing worker of the planner run; when a bound worker finishes, `TransactionStore.discard` keeps, per request, its canonical origin and a `RetiredInput` built by the summarizer `passive_http_verify` registers (whether the input was fully captured, plus only the input texts containing a stack-trace marker `Traceback (most recent call last):` or `.java:`; every `TRACE_PATTERN` match contains one), and the worker's durable non-reference row count. Durable proxy rows of that worker beyond its own captures (masked browser traffic) leave their own origin incomplete. Who reads it: the verifier (`run_requests`) treats the whole run as incomplete only when a capture cannot be attributed to an origin (a worker that captured and was unbound before `discard`, an unsummarized worker, durable rows of an unknown worker); a finished worker's inputs to another origin never affect the checked one. The trace row may FAIL after a same-origin worker finished cleanly (its kept trace texts still give `REFLECTED_RUN_INPUT`); the credential row stays incomplete for any finished same-origin request, because no secret-bearing text is kept.
- M4 Cookie rows parse with the exported `contracts.py` cookie grader, which keeps its non-empty-value guard (F10); `is_session_like_set_cookie` only selects candidate names (F15).

Notes
- Bearer tokens echoed by an introspection endpoint are **not** a FAIL class: returning a token to its holder is not deterministic misbehaviour. Only password/PIN class secrets and hash formats are.
- Cookie flags on a **login POST** response are out of reach of a GET-only replay, so the cookie rows will mostly answer `NOT_OBSERVED`. P1: a "cited capture" attestation mode (evidence = this worker's own direct capture, no `producer_call_id` match) for pure functions of one stored response; needs its own design + implementation review because it edits the attestation predicates. On the current bank target the session is a bearer token in `sessionStorage`, so P0 loses little.
- PASS wording is always scoped ("this response to this request"); the tool writes title and reason, the model cannot.

### 4.3 Wiring
- `HOST_VERIFIER_TOOLS["passive_http_verify"] = HostVerifierBinding(tool, "general", frozenset({<the 10 check strings>}))`; `trusted_host_verifiers` + serving as in §3.6; preset key `passive_http_verify: {"enabled": true}`.
- `settlement.py`: no change. `checklist_matrix.py`: map checks to rows. `verifier_subject`: check + origin for the four header checks (origin-level policy), check + path for the rest.
- The CORS probe uses the `HostGetSender` host-only `extra_headers` argument limited to `{"origin"}`, which Slice 0 provides (§5). The probe origin is a per-run nonce under `.invalid`, so nothing is ever resolved.
- `contracts.py`: export the existing predicates as three small public functions; do not copy the regexes (F10).
- Model-authored header findings stay `llm_assessed` as today (no family reserved), so nothing regresses on routes the verifier never visits.

### 4.4 Tests (`tests/test_passive_http_verify.py`)
1. Per check: FAIL fixture, PASS fixture, REVIEW fixture (truncated body, duplicate header, masked value, non-HTML) → exact verdict + reason.
2. B4 traps, none may FAIL: PIN `1234` against `{"balance": 123456}` (no hit) and `{"amount": 1234}` (`SHORT_SECRET_AMBIGUOUS`), paired with `{"pin": "1234"}` → FAIL; a traceback text and the account password that the run first POSTed under `memo` and then reads back → `REFLECTED_RUN_INPUT`; a traceback in a 200 article body → `TRACE_IN_CONTENT`, paired with the same text in a 500 → FAIL; the three clearing forms (empty value, `Max-Age=0`, past `Expires`) without flags → `COOKIE_CLEARED`, paired with a live flagless cookie → FAIL.
3. Zero-FP corpus: replay the stored responses of one real archive offline through the pure graders; every FAIL is listed in the PR for manual confirmation. Fixed input record, no live traffic.
4. Attestation through `AgentLoop`: FAIL → `specialist_verifier` under `admit` and `review_only`; a check outside the binding → not attested.
5. `families_of(check) == frozenset()` for every check string (the binding-consistency case in `tests/test_verdict_tiers.py` is Slice 0's).
6. Gate parity: a URL the worker's own `http_request` would be refused (scope, missing grant, BOLA read claim) → 0 transport calls + `POLICY_BLOCK`; paired allowed call.
7. `credential_value_disclosure`: passwords **and PINs** of declared accounts are in the run secret index before the finding is published; the published evidence and the manifest do not contain the matched value.

## 5. Implementation Slices & File Ownership

The three slices cannot be file-disjoint on their own: `worker_profiles.py`, `app.py`, `run_plan.py` and the `HostGetSender` / `send_recorded` sending seam are shared. A seam commit lands first and **fixes every cross-slice signature**; a later slice may fill a body the seam stubbed but may not change a signature. After it Slices 1-3 share no file and can run in parallel.

| Slice | Owns (only these) | Depends on |
|---|---|---|
| **0 Seam** (integrator, one commit, no behaviour change with keys absent) | `worker_profiles.py` (two `HOST_VERIFIER_TOOLS` entries), `app.py` (tool factories → `trusted_host_verifiers`, per-profile serving, `_build_guard` + per-run `WritePolicyLedger` creation and close), `run_plan.py` (keys `write_policy`, `passive_http_verify`, `private_tools.auth_token_tamper_verify`), `config.py` (`PolicyConfig.write_policy`), `ui_jobs.py` (fail-closed rejection), `report/checklist_matrix.py`, **`common/auth_handoff.py`** (both `HostGetSender` extensions: host-only `extra_headers` ⊆ `{"origin"}` and an opaque `credential_variant` handle), **`common/http.py`** (`send_recorded` forwards the handle to `AuthContextStore.inject_variant`; `None` = today's bytes), signature stubs (`inject_variant` raising `AuthContextError`, `WritePolicyLedger` shell, `DefaultPolicyGuard(write_ledger=None)` and `check(call_id="")` accepted and unused, the three tool factories), `tests/test_verdict_tiers.py`, `tests/test_coverage_unlock_seam.py` | – |
| **1 ENH-10** | `tools/builtin/passive/{__init__,checks,verify}.py`, `contracts.py` (three exports), `profiles/workers/general.json`, `skills/passive-verify/SKILL.md`, `tests/test_passive_http_verify.py` | 0 |
| **2 ENH-08** | `policy/write_policy.py` (rule + ledger body), `policy/guard.py` (rule slot, terminal allow, `call_id`), **`traffic/proxy.py`** (pass the consumed ticket's `transaction_id`; P3), `tools/executor.py` (pass `call_id`), `planner/iterative.py` + `prompts/**` + `prompts/CHANGELOG.md` (sole owner), `experiments/bank-coverage-unlock-*.json`, `tests/test_write_policy*.py` | 0 |
| **3 ENH-09** | `tools/builtin/auth/token_tamper.py`, `tools/auth.py` (`inject_variant` body, carrier isolation), `profiles/workers/auth_tamper.json`, `skills/auth-tamper/SKILL.md`, `tests/test_auth_token_tamper*.py` | 0 |
| **Close** (integrator) | `docs/engineering/known-issues.md`, `docs/reviews/defect-register.md`, `README.md` (contract strings), `docs/runtime/general-worker-profile.md`, `tests/test_intent_lineage_integration.py` (re-pin `planner_window` once) | 1-3 |

B5 resolution: `auth_handoff.py` and `common/http.py` belong to Slice 0 alone. Slices 1 and 3 only call the seam, so both keep gate parity through `HostGetSender` and neither edits it. Seam tests: with `extra_headers` empty and `credential_variant=None` the prepared request bytes equal the base commit's; a header outside `{"origin"}` and a variant on a store without the Slice 3 body are refused with 0 transport calls.

Known shared test: every slice changes planner input (a profile card in 1 and 3, a host line in 2), so the `planner_window=19_850` test fails in each slice alone. Each slice records that one failure; Close re-pins the constant once after all three merge, instead of three edits to the same line.

Order of value: Slice 1 first (no write, no secret, smallest trust surface), then 2, then 3. Slices 1 and 3 change no prompt file (tool description + skill only), which is what keeps the CHANGELOG single-owner.

Review rule (AGENTS.md): all three change verdicts, permissions or evidence. Each needs acceptance criteria written first (§2.5, §3.7, §4.4 are the starting list) and **separate** design and implementation reviews, recorded with the base commit. This RFC passing design review does not mark any slice reviewed.

Carried from the Rev 1 review as slice acceptance notes (non-blocking there, not redesigned here): N1 terminal allow → I6. N2 W1 also refuses an `http_send` GET to another in-scope origin and excludes split SPA/API origins: Slice 2 states the chosen scope. N3 W4 must tokenize JSON, form, multipart and XML bodies or refuse unknown content types. N4 the `allow` list, not the W3 account-root list, is the primary `DELETE` control (now moot for the policy, I4). N5 `missing_x_content_type_options` should need a 2xx with a body. N6 `tests/test_verdict_tiers.py` → Slice 0. N7 → improvement 1. N8, N9 → §4.2 notes, §4.4 item 7.

Track exit criteria (one full run on the new preset; live run, not covered by the scripted tests)
- Writes > 0 and 100% of them inside `allow`; 0 hard-denied requests reach the transport; 0 policy-charged writes that did not come from `http_send`.
- At least one `specialist_verifier` row from each new tool; 0 new-tool FAIL rejected on manual check.
- Canary / secret scan of the closed archive: 0 hits.

## 6. Locked decisions and codebase improvements

Decisions (locked by the coordinator for this track)
- **D1 Bindings only.** ENH-09 and ENH-10 ship as `HOST_VERIFIER_TOOLS` bindings with no new `VERIFIER_GATES` family: no `SPECIALIST_FAMILIES` member, no `VerifierRequirements` field, no `_FAMILY_MATCHERS` entry, `reserved_families` unchanged in every report, and model-reported header / CORS findings stay `llm_assessed`. Revisit only after a full run shows the verifier covers at least what the model reported.
- **D2 No `DELETE` in the first preset.** `write-policy-1` refuses `DELETE` in `allow[].methods` (§2.1, I4). The opt-in follows a created-object ledger and gets a new ruleset id and its own review.
- **D3 `allow_value_transfer` is empty by default** and empty in the first preset; amount tampering stays out of scope. An operator entry needs the lab's balance reset confirmed in writing.

Improvements worth scheduling (none is required by this track; 6-10 are new in this revision)
1. **One verifier registration record.** A verifier is wired today in five places (`VERIFIER_GATES` / `HOST_VERIFIER_TOOLS`, five `trusted_*` kwargs in `app.py:5251-5267`, three `_attest_*` and three `_verified_*` methods in `agent_loop.py`, five `_*_proofs` in `settlement.py`, `checklist_matrix.py`), and `report/retrospective_activity.py:_VERIFIERS` is a sixth, hand-kept list that already omits two verifiers. BUG-24 was a missed wiring. New verifiers should use only the generic host path, plus an architecture test: "every ToolSpec that can return a PASS/FAIL finding is registered", with `_VERIFIERS` derived from `VERIFIER_TOOLS`.
2. **One `PolicyConfig` factory.** Four build sites (F3) is how Iter35-A lost credentials on the UI path; `write_policy` would be the next casualty.
3. **Duplicated constants.** `permission_gate` hardcodes the 12 tool names that `PERMISSION_REQUEST_TOOLS` (`types.py:38`, "single source of truth") already holds; `check_families.py` and `verdict_tiers.py:176-208` each define the same family matchers.
4. **Method histogram as a run metric.** "POST = 0" was found by ad-hoc analysis. Publish method counts and write-policy allow/deny counts in the run summary so the next coverage wall is a number, not a discovery.
5. **Hard-deny rule for all runs.** W3 protects only `http_send` in runs that set a policy. Applying W1-W3 in `permission_gate` and at the proxy unconditionally would make "no signup / password change" code instead of prose for every preset and every client; it is a behaviour change (it would touch browser flows) and needs its own review.
6. **One run-scoped policy state object.** `_build_guard` (L1) should become the only place a guard is built, enforced by an architecture test that finds no other `DefaultPolicyGuard(` call. The same question applies to state that exists today: each of the 10 guards owns its own `ApprovalLedger` (F13), so whether a configured `max_calls` is a per-run or a per-guard limit is not written down anywhere. Not checked in this RFC; worth one targeted test before the ledger pattern is copied.
7. **Typed proxy request facts.** B1 happened because a rule assumed arguments one of its callers does not pass. Replace the ad-hoc `{"url", "method"}` dict with a small frozen type (method, URL, trusted worker run, transaction id, ticket state), and let each guard rule declare the argument keys it reads; a test then fails when a caller cannot supply them instead of the rule silently abstaining.
8. **One credential-name vocabulary.** W4 and M2 now share a fixed set that deliberately differs from `is_sensitive_name`. Give it one home and one test listing the differences (`pin`, `otp`, `token`), or the two will drift.
9. **Reason codes as a registry.** This track adds about 25 reason strings across three tools, and logged enum strings are compatibility contracts. Define them as one `StrEnum` per tool with a single test that compares the enums with the README contract table.
10. **Shared adversarial fixtures for host verifiers.** B3 and B4 are one class: a FAIL witness the run or a second carrier could produce. A common fixture set (reflected input, dual carrier, soft-fail 200, cookie clearing, truncated body) that every new host verifier must pass makes S3 a harness property instead of a per-RFC review finding.
