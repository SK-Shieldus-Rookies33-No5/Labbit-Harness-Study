# Host-Executed 1-Call Stored XSS Verifier (`xss_verify_stored_flow`) — Design

작성 일시: 2026-12-07 00:08 KST (UTC+09:00)
수정 일시: 2026-12-07 00:40 KST (UTC+09:00)

Design written 2026-12-06 KST (task task_f88ce4d72aae) and copied here unchanged apart from this header and section 9. Status: **phase 1 implemented (POST, no restore); sections 0–8 are the design as written before any code existed, section 9 records what the implementation does and where it differs.**
Read against: `ctype-lab/pentest-ai-oracle` working tree at `2310639` plus the other worker's then-uncommitted edits (`oracle/baseline.py` stray-percent check, `app.py`, `run_plan.py`). Those edits were committed as `cb89d71` while this document was being written; the content read is believed to be that commit's, but the cited line numbers were not re-checked against it. No file in that worktree was touched by this task.

## 0. Decisions in one screen

| # | Decision | Why |
|---|---|---|
| D1 | New module `tools/builtin/xss/stored_flow.py`; it **orchestrates** existing primitives and adds no verdict logic of its own. | `classify_browser_proof`, `BrowserObserver`, `send_recorded`, `resolve_baseline`/`rebuilt`/`is_replayable` already hold the strict bars. |
| D2 | Attestation is the existing **`HostVerifierAttestation`** path (`HOST_VERIFIER_TOOLS`), not `VerifiedXssExecution`. | `_verified_xss_execution` and settlement need one tool activity per evidence ID; a 1-call tool has one. The host path is already generic in `agent_loop._attest_host_verifier` and `verdict_tiers.host_attestation_accepted`. |
| D3 | Authorization = `resolve_arguments` (pure-read pre-flight) **+** `self_authorizing` (handler spends the write approval immediately before the write). | A mutating spec checked by the executor would spend the unit *before* the baseline observation. See 2.3. |
| D4 | Approvals are under the tool's **own name** (`xss_verify_stored_flow`, exact method + URL). | Precedent: `pentest_oracle`, `xss_send_planned_post`. An `http_send` approval must not be spendable by another tool. |
| D5 | `finding.evidence` holds only the HTTP transactions this call produced; browser observation IDs go in the manifest whose SHA-256 is attested. | The loop refuses any evidence ID that is not an owned HTTP anchor with `producer_call_id == call.id`. |
| D6 | Phase 1 is POST, automatic-trigger canary, exact queryless display URL. PUT, restore and the `stored_flow` chain are separate increments (section 6). | Each of those needs a contract change that should be reviewed alone. |

**Open items the coordinator must decide** are collected in section 7.

## 1. Reuse vs new code (0 new architecture edges)

### 1.1 Reused as is (no edits)

| Primitive | Location | Used for |
|---|---|---|
| `resolve_baseline`, `BaselineRequest.rebuilt`, `is_replayable`, `path_holds_secret`, `BaselineError` codes | `tools/builtin/oracle/baseline.py` | Resolve `write_baseline_call_id` (own record, else scope-checked reference), refuse truncated/lossy/nested/repeated bodies, rebuild with **one** field swapped. |
| `send_recorded(..., producer_call_id=)`, `RecordedSendRefused`, `display_secrets` | `tools/builtin/common/http.py` | Every host request; gives the same record, proxy binding, auth injection and body cap as `http_send`. |
| `BrowserObservationRequest/Result`, `BrowserObserver`, `_result_valid`, `_url_contains_probe`, `_PROBE_ID` | `xss/browser_runtime.py` | Baseline and post-write observation, including the observer's own reload. |
| `classify_browser_proof(observation, baseline_required=True)` | `xss/evidence_criteria.py` | The only PASS/FAIL decision. Same bar as `xss_verify_stored_generic`, plus the `baseline_*` fields `reflected_dom.py` already fills. |
| `_body_text`, `_successful`, `_write_values`, `_auth_key` | `xss/stored_generic.py` | Post-send self-check that exactly one write value carries the probe. |
| `_origin`, `_repeat_safe_plain_get`, `_sent_at` | `xss/http_chain.py` | Origin and repeat-safe checks, ordering. |
| `_admin_browser_policy`, `_plain_get_url`, `_created_id` | `xss/admin_stored.py` | Cross-origin (admin) display policy; create-vs-update test for restore. |
| `XssObservationStore._record_runtime`, `bind_xss_scan_finding` | `xss/verdict.py` | Observation records (exported by the existing JSONL export) and scan-target binding. |
| `OracleAuthorize` | `protocols.py` | Type of the `authorize(method, url, worker_run_id)` callable. |
| Artifact helpers (`artifact_directory`, `_atomic_bytes`, `_json_bytes`) | `oracle/adapter.py` | Import `artifact_directory` (exported); copy the two private 4-line helpers rather than import underscored names across packages. |

The legacy stored logic that is **not** reused: `stored_generic._linked` (requires one auth context for baseline, write and read, so it cannot express customer write + admin display) and `admin_stored._linked_admin` (bound to model-supplied call IDs and interaction actions). The flow module has its own `_flow_linked` built from the leaf helpers above.

### 1.2 New and changed files

| File | Change | Phase |
|---|---|---|
| `src/base_harness/tools/builtin/xss/stored_flow.py` | **New** (~450 lines): `xss_verify_stored_flow_tool(...)`, `_resolve`, `_flow_linked`, `_observe`, `_cleanup`, `_write_artifacts`. `ToolSpec(name="xss_verify_stored_flow", ...)` must use the **string literal** so `test_capability_consistency._declared_tool_names` finds it. | 1 |
| `src/base_harness/worker_profiles.py` | `XSS_STORED_FLOW_TOOL = "xss_verify_stored_flow"`; `HOST_VERIFIER_TOOLS[...] = HostVerifierBinding(tool, "xss_proof", frozenset({"xss", "stored_xss"}))`. `VERIFIER_GATES` unchanged. | 1 |
| `src/base_harness/types.py` | Add the name to `PERMISSION_REQUEST_TOOLS` and to the exclusion set of `INTERACTIVE_HTTP_GUARD_TOOLS` (as `browser_login` is). It then falls into `MUTATING_PERMISSION_TOOLS` (ledger grants). **Contract change.** | 1 |
| `src/base_harness/tools/builtin/__init__.py` | `default_tools(...)` registers the tool inside the `xss_live_browser` block when `xss_stored_flow_authorize` is supplied (new kwargs, same shape as `xss_stored_write_target_check`). | 1 |
| `src/base_harness/app.py` | Build the `authorize` closure with an internal guarded spec exactly like `_private_oracle_tool` (L1516–1566) and the `available` closure from `run_guard.has_available_approval`; artifact root `run_dir / "xss_flow"`; add `run_registry.get(XSS_STORED_FLOW_TOOL)` to the loop's `trusted_host_verifiers` (L4813); add the name to the POST-permission tool lists near L2496, L2518, L2891, L3623; refuse construction behind the HTTP forward proxy as the oracle does (L1354). | 1 |
| `profiles/workers/xss_proof.json` | Append the tool (38 → 39). Nothing removed. | 1 |
| `skills/xss-prove/SKILL.md` | Replace the stored section (section 4.2). | 1 |
| `prompts/tools/xss_verify_stored_flow/description.md` | **New**, loaded with `load_prompt` like `pentest_oracle` (exact prompt directory not checked). | 1 |
| `xss/payload_portfolio.py` | Additive `stored_img_onerror_canary(probe_id)`; a parity test pins it to the literal `probe_plan.stored_plan` emits. `probe_plan.py` itself is not edited. | 1 |
| `report/scan.py` (`verified_xss_event`, L1695), `report/retrospective_activity.py:23`, `report/xss_performance.py`, `planner/frontier.py:48`, `vuln_lab_score.py:24` | Name lists and the scan-report validator know only the legacy names. Each needs the new name or a flow branch. I did not trace what the scan report does with an unknown verifier name; confirm before relying on it. | 1 |
| `xss_workflow.py` + `planner/iterative.py` | New chain `stored_flow` (`CHAIN_TOOLS` and `XSS_CHAINS`, pinned equal by a test) stamping the narrow tool set of 4.3, with permission validation. **Contract change.** | 2 |
| `oracle/baseline.py`, `oracle/catalog.py` | Additive `location_methods` parameter so a body location may be PUT. Do this **after** the other worker's POST review lands; phase 1 does not edit these files. | 3 |
| `types.py` (`ToolOutput`/`ToolResult`) + `loop/agent_loop.py` | Only for restore: additive `approval_units: int = 1` so the `APPROVAL_USED` event records two spent units. **Contract change.** | 3 |

Not changed: `tools/executor.py`, `verdict_tiers.py`, `settlement.py`, `policy/guard.py`, the 38 existing tools, `_XSS_VERIFIER_EVIDENCE_KEYS`.

### 1.3 Architecture edges

`stored_flow.py` imports `config`, `protocols`, `redaction`, `types`, `worker_profiles`, `prompts` (all in `SHARED`) and `base_harness.tools.*` (its own module, including `tools.builtin.oracle.baseline`). `test_module_depends_only_on_shared_contracts[tools]` sees only top-level names, so the set of edges is unchanged. `worker_profiles.py`, `types.py`, `xss_workflow.py` gain constants, no imports, so `test_shared_contracts_do_not_depend_on_modules` holds. No `os.environ`. The xss → oracle import is inside `tools` but couples two packages; phase 3 moves the baseline to `tools/builtin/common/recorded_baseline.py` with an oracle re-export.

## 2. Tool contract

### 2.1 Model-facing schema

```json
{
  "type": "object",
  "properties": {
    "write_baseline_call_id":   {"type": "string", "minLength": 1, "maxLength": 128},
    "source_worker_run_id":     {"type": "string", "minLength": 1, "maxLength": 64},
    "location":                 {"type": "string", "enum": ["json_body", "form_body"]},
    "target_field":             {"type": "string", "minLength": 1, "maxLength": 128},
    "display_url":              {"type": "string", "minLength": 1, "maxLength": 2048},
    "read_url":                 {"type": "string", "minLength": 1, "maxLength": 2048},
    "write_auth_context_id":    {"type": "string", "minLength": 1, "maxLength": 64},
    "display_auth_context_id":  {"type": "string", "minLength": 1, "maxLength": 64},
    "cleanup_mode":             {"type": "string", "enum": ["none", "restore_original"], "default": "none"}
  },
  "required": ["write_baseline_call_id", "location", "target_field", "display_url"],
  "additionalProperties": false
}
```

`read_url` is the one addition to the brief's signature: the GET whose **response body** carries the stored value when that is not the display document itself (a JSON API a page loads). It defaults to `display_url`. The legacy chain has the same split (`read_call_id` vs `display_url`); without it every API-fed page ends as REVIEW.

`cleanup_mode` is shown in its final form. Phase 1 ships the enum as `["none"]` only, so a model cannot ask for a restore the host would not attempt; `restore_original` is added with phase 3 (section 6).

The model supplies no URL of the write, no method, no body, no header, no payload, no probe ID and no verdict.

ToolSpec: `mutating=False`, `url_params=("display_url", "read_url")`, `self_authorizing=True`, `resolve_arguments=_resolve`, `timeout_s=90`, `compaction=CompactionPolicy("pinned")`.

### 2.2 `resolve_arguments` contract (pure read, before the guard)

`_resolve(arguments, context)` reads the store and the auth store only. It returns the same keys (the schema is re-validated on the result), with `read_url` filled in and both URLs canonicalised. It raises `ValueError("<CODE>: <detail>")`; the executor turns that into `INVALID_ARGS` with nothing checked, spent or sent.

It raises for errors the model can correct:

| Code | Condition |
|---|---|
| `BASELINE_NOT_FOUND` / `BASELINE_AMBIGUOUS` / `BASELINE_OUT_OF_SCOPE` | From `resolve_baseline` (own record, else `store.resolve_reference`). |
| `BASELINE_NOT_A_REAL_EXCHANGE` | Synthetic, no final status, transport error, timeout, URL with userinfo. |
| `BASELINE_METHOD_UNSUPPORTED` / `BASELINE_LOCATION_MISMATCH` | Not a POST (PUT in phase 3), or the location does not fit the method. |
| `BASELINE_BODY_UNSUPPORTED` | Request body not `captured`, **truncated**, lossy, wrong media type, non-UTF-8, malformed form, nested or repeated JSON members, write URL with a query string, target not a string member. |
| `TARGET_PARAM_NOT_FOUND` / `TARGET_PARAM_REPEATED` | `target_field` absent or repeated at that location. |
| `XSS_FLOW_DISPLAY_URL_INVALID` | `display_url` or `read_url` is not plain http(s), has a query, fragment or userinfo, or `read_url` is on another origin than `display_url`. |
| `XSS_FLOW_AUTH_CONTEXT_UNKNOWN` | An `*_auth_context_id` that `auth_store.exists` does not know. |

Interim adapter (phase 1, no oracle edit): `resolve_baseline` takes `arguments["target_param"]`, a duck-typed `spec` (`.methods`, `.kind`) and an `approval_url` glob. The flow passes `{"baseline_call_id", "target_param", "location", "source_worker_run_id"}`, a two-field shim spec, and `approval_url = <recorded origin>/*`; real scope is enforced by `policy.url_scope_error` and the exact-approval check below, not by that glob.

After `_resolve` the executor's guard runs `url_scope` on `display_url` and `read_url`. The spec is not mutating and not in `INTERACTIVE_HTTP_GUARD_TOOLS`, so the executor spends nothing.

### 2.3 Approval contract

Required for one call:

| Approval | Form | Checked | Spent |
|---|---|---|---|
| Write | Ledger record `tool=xss_verify_stored_flow`, `method=<recorded>`, `url=<recorded URL, exact, no wildcard, no query>`, `max_calls>=1` (2 with restore), mapped to this worker's intent | Handler step 0 with `available(method, url, worker_run_id)` → `DefaultPolicyGuard.has_available_approval` (intent-scoped, expiry-aware, rejects `*`, **non-consuming**) | Handler step 2, by `authorize(method, url, worker_run_id)` → `guard.check(internal_spec, {"method","url"})`, immediately before the request is sent. One unit. |
| Display | `display_url` and `read_url` are in the run's confirmed `repeat_safe_get_targets` (`_repeat_safe_plain_get`), pass `policy.url_scope_error` and the run's `xss_repeat_safe_target_check` (the same exact-GET check `http_request` gets) | Handler step 0 | Not consumable. One call sends at most 3 HTTP GETs and 2 browser sessions (60 requests each) to these targets; `network_budget` still applies. |

Spending rules:

- `INVALID_ARGS` (2.2), `BLOCKED`, and every REVIEW reached before step 2 spend **nothing**. A test proves it by making a second call succeed on the same `max_calls=1` record.
- From the `authorize` allow onward the unit is spent whatever follows, including a timeout whose outcome is unknown (as `http_send`). The host never resends.
- A denial comes back as `ToolOutput(policy_blocked=True)`, so the executor reports `BLOCKED` and the loop writes `POLICY_BLOCK`; an allow comes back in `approval_ref`/`approval_remaining`, so the loop writes `APPROVAL_USED`. This is the existing `self_authorizing` path.

Rejected alternative: a mutating spec whose `resolve_arguments` injects `url`/`method` so the executor spends the ledger unit (the `sqlmap_sqli_scan` shape). It needs model-visible `url`/`method` properties, and it spends the write approval before the baseline observation, so a flaky browser baseline would burn a `max_calls=1` approval without a write.

Known gap (inherited from `browser_login`-class tools): `guard.check` computes intent-scoped `allowed_refs` only for interactive tools, so if two intents hold own-name approvals for the same exact URL the consumed record may be the other intent's. The pre-check is intent-scoped, so a worker with no grant of its own is always refused. See 7-Q3.

### 2.4 Auth-context separation

| Case | `write_auth_context_id` | `display_auth_context_id` | Rule |
|---|---|---|---|
| Anonymous write, anonymous display | omitted | omitted | Same origin required. |
| Self display (profile, nickname) | customer ctx | the same ctx, or omitted for a public page | Same origin required. Nothing is inherited: an omitted display context means an anonymous browser. |
| Customer write → admin display, other origin | customer ctx | admin ctx | Display context must be a verified XSS cookie session bound to the display origin (`xss_cookie_session_scope`, as `xss_verify_admin_stored` requires) and `auth_store.distinct(write, display)` must hold. Uses `xss_admin_browser_observer` with `_admin_browser_policy`. |
| Other origin without such a context | any | missing or not distinct | REVIEW `XSS_FLOW_AUTH_SEPARATION`, nothing sent or spent; `next_checks` points at the delayed-fire chain. |

- The write is sent with `{"auth_context_id": write_ctx}` through `send_recorded`; `AuthContextStore.inject` adds credentials at send time. The recorded `Cookie`/`Authorization`/`X-API-Key` are never copied: only `REPLAY_HEADERS` (`Accept`, `Accept-Language`, `X-Requested-With`) and the recorded `Content-Type`.
- Host GETs and the browser use only the display context (`auth_store.inject(display_ctx, url, {})` and `xss_browser_cookies`). The write context never reaches the browser.
- The model sees opaque context IDs only. Output, finding and manifest carry `context_ref` values and names of fields, never values; every artifact passes `mask_known_secrets` with the run's secrets plus `display_secrets` of the records.

Consequence of the header allowlist: a write that needs a CSRF **header** is answered 4xx (REVIEW `XSS_FLOW_WRITE_REJECTED`), and a body with a credential-named sibling (`csrf_token`, `password`) is unreplayable. Those forms stay on the legacy `xss_send_planned_post` chain.

## 3. Host execution sequence

Transaction IDs follow the oracle's `child_transaction_id` format `<call_id>.http.<nnnn>`; all are sent with `producer_call_id = call_id`. Browser observations are stored under `<call_id>.browser.baseline` and `<call_id>.browser.probe` with `observation_kind="stored_flow"`.

**Step 0 — Pre-flight and policy gate (no network, no spend).** After 2.2 has passed:

1. Observer configured, artifact directory `xss_flow/<worker>/<call>` does not exist (else tool error `XSS_FLOW_ARTIFACT_CONFLICT`).
2. Display gate of 2.3 → else `BLOCKED` `XSS_FLOW_DISPLAY_NOT_REPEAT_SAFE`.
3. `available(method, write_url, run_id)` → else `BLOCKED` `XSS_FLOW_WRITE_NOT_APPROVED`.
4. Replayability: `is_replayable(baseline, known_secrets)`, `not is_sensitive_name(target_field)`, the recorded target value is not a known secret → else REVIEW `XSS_FLOW_BASELINE_UNREPLAYABLE` (masked reference copy, credential-named sibling, secret in path or body).
5. Auth matrix of 2.4 → else REVIEW `XSS_FLOW_AUTH_SEPARATION`.
6. Mint `probe_id = "__xss_probe_" + token_hex(6)` and the canary `<img src="data:image/png;base64,AA" onerror="window.<probe_id>=1">` (the vetted stored template of `xss_probe_plan`).

**Step 1 — Baseline observation.** HTTP `GET read_url` (`.http.0001`, display context). Require 2xx, no redirect, complete body, and no `__xss_probe_` substring. Then the observer on `display_url` with the generic stored settings (`record_blocked_requests`, `require_queryless_subrequests`, `max_requests=60`, `timeout<=20`). Require a valid result with `probe_executed`, `dom_element_created`, `literal_value_visible` all false and the window property absent before, after and after reload. If less than the post-write budget (30 s) remains, stop here.

**Step 2 — Controlled single-field write.** `authorize(...)` (one unit spent). `url, body = baseline.rebuilt(target_field, canary)`; send once as `.http.0002` with the write context. Sibling fields keep recorded name, value and order (JSON numbers digit for digit). Require 2xx, no redirect, no error or timeout. Self-check on the **stored record**: `_write_values(record, probe_id)` has exactly one entry equal to the canary and every other field equals the baseline.

**Step 3 — Post-write observation and reload.** HTTP `GET read_url` (`.http.0003`): 2xx, complete, and `probe_id` present in the body. Observer on `display_url` with `observed_value=canary`; it renders, waits its window, reloads and observes again. The merged observation (post-write fields plus `baseline_*` from step 1, `response_modified=False`, `devtools_injected=False`) goes to `classify_browser_proof(..., baseline_required=True)`.

**Step 4 — Best-effort cleanup (phase 3; `NOT_REQUESTED` otherwise).** Only when `cleanup_mode="restore_original"` and the write was sent. Restoring is safe only for an update: recorded method PUT, or POST whose response is not 201 and holds no created ID (`_created_id(write) is None`). Then `authorize` a second unit, send `baseline.rebuilt()` unchanged (`.http.0004`), read again (`.http.0005`). The status is recorded as observed and **never changes the verdict**:

| `cleanup.status` | Meaning |
|---|---|
| `NOT_REQUESTED` | `cleanup_mode=none`, or no write was sent. |
| `RESTORE_UNSAFE_CREATE_SEMANTICS` | The write created an object; a second write would create another. Nothing sent. |
| `RESTORE_NOT_APPROVED` | No second unit. Nothing sent. |
| `RESTORE_SEND_FAILED` | Sent; refused, non-2xx, error or timeout. |
| `RESTORE_SENT_UNVERIFIED` | 2xx, but the follow-up read failed or still shows the probe. |
| `RESTORED_VERIFIED` | 2xx and the follow-up read no longer contains `probe_id`. |

Any status other than `RESTORED_VERIFIED` after a sent write adds a `limitations` line naming the display path where the inert canary remains.

**Step 5 — Attestation.** Write `request.json`, `observations.json`, `manifest.json` (masked, atomic). The manifest lists run, worker and call IDs, probe ID, template ID, verdict, reason code, each HTTP transaction (`transaction_id`, `role`, `status`, request and response body SHA-256`), each browser observation (ID, role, SHA-256 of its canonical JSON), `approval` refs with roles, `cleanup.status` and file digests. Return `ToolOutput(content=<summary JSON>, findings=(finding,), verifier_artifact_sha256=<sha256 of manifest bytes>, approval_ref=..., approval_remaining=...)`.

The one `Finding`: `check="xss"` (rebound by `bind_xss_scan_finding(variant="stored")`), `target` = display URL without query, `evidence = (.http.0001 "변경 전 조회", .http.0002 "프로브 쓰기", .http.0003 "쓰기 후 조회")`, `limitations` scoped to one syntax, one field, one display path and one observation time. The loop then writes the `HostVerifierAttestation` itself for PASS or FAIL with empty `missing_evidence`; a REVIEW gets none and stays `unassessed`.

### 3.1 Outcome table

| Stage | Outcome | `reason_code` | Sent | Unit spent |
|---|---|---|---|---|
| 0 | `INVALID_ARGS` | codes of 2.2 | nothing | no |
| 0 | `BLOCKED` | `XSS_FLOW_WRITE_NOT_APPROVED`, `XSS_FLOW_DISPLAY_NOT_REPEAT_SAFE` | nothing | no |
| 0 | tool error | `XSS_FLOW_OBSERVER_UNAVAILABLE`, `XSS_FLOW_ARTIFACT_CONFLICT` | nothing | no |
| 0 | REVIEW | `XSS_FLOW_BASELINE_UNREPLAYABLE` (also: recorded anti-CSRF header, see 9.5), `XSS_FLOW_WRITE_AUTH_REQUIRED` (9.5), `XSS_FLOW_AUTH_SEPARATION` | nothing | no |
| 1 | REVIEW | `XSS_FLOW_BASELINE_READ_FAILED` (non-2xx, redirect, truncated, error, timeout) | GET | no |
| 1 | REVIEW | `XSS_FLOW_BASELINE_SIGNAL_PRESENT` (probe marker in body or any baseline signal true) | GET, browser | no |
| 1 | REVIEW | `XSS_FLOW_BASELINE_BROWSER_INCOMPLETE` (observer exception, invalid result, blocked requests) | GET, browser | no |
| 1 | REVIEW | `XSS_FLOW_DEADLINE_BEFORE_WRITE` | GET, browser | no |
| 2 | `BLOCKED` | `XSS_FLOW_WRITE_NOT_APPROVED` (approval gone between step 0 and 2) | no write | no |
| 2 | REVIEW | `XSS_FLOW_WRITE_REFUSED` (`RecordedSendRefused`: auth context busy) | no write | **yes** |
| 2 | REVIEW | `XSS_FLOW_WRITE_REJECTED` (non-2xx, redirect, transport error, timeout: outcome unknown, never resent) | write | yes |
| 2 | REVIEW | `XSS_FLOW_WRITE_NOT_SINGLE_FIELD` (self-check failed; an invariant breach) | write | yes |
| 3 | REVIEW | `XSS_FLOW_READ_FAILED` | write, GET | yes |
| 3 | REVIEW | `XSS_FLOW_DISPLAY_NOT_LINKED` (probe not in the post-write read) | write, GET | yes |
| 3 | REVIEW | `XSS_BROWSER_BLOCKED_REQUESTS`, `XSS_BROWSER_INCOMPLETE`, `XSS_BROWSER_CONFLICT` (element without signal, no reload reproduction, text and execution both seen) | all | yes |
| 3 | **PASS** | `XSS_BROWSER_SAFE_RENDER` | all | yes |
| 3 | **FAIL** | `XSS_BROWSER_EXECUTION` | all | yes |
| 5 | REVIEW | `XSS_FLOW_ARTIFACT_WRITE_FAILED` (no manifest digest, so no verdict) | all | yes |
| 5 | REVIEW | `XSS_SCAN_SCOPE_MISMATCH` (existing) | all | yes |

Every REVIEW finding names in `missing_evidence` what was not observed and states `write_sent` and `approval_spent` in the summary. The new `XSS_FLOW_*` strings are recorded in logs and reports, so they are compatibility contract from the first release.

"Zero `window.__xss_probe_*` signals": the current observer reads only the property of the probe ID it is given. Phase 1 therefore checks the fresh probe ID in the browser and the `__xss_probe_` prefix in the HTTP read body. Enumerating every `window.__xss_probe_*` key needs an additive `BrowserObservationResult.foreign_probe_signals` field and an observer change (7-Q5).

## 4. Backwards compatibility and the simplified skill

### 4.1 What stays exactly as it is

- All 38 tools stay registered and listed; the profile grows to 39. `VERIFIER_GATES["xss"]`, `_XSS_VERIFIER_EVIDENCE_KEYS`, `settlement._XSS_VERIFIER_NAMES` and every existing `CHAIN_TOOLS` key are unchanged, so the legacy chains, their attestation and their settlement rows behave as today.
- `report_finding` stays restricted for the xss family: `VERIFIER_TOOLS` already includes every key of `HOST_VERIFIER_TOOLS`, so the new tool is a "verifier" producer automatically.
- `tests/test_oracle_wiring.py::test_private_host_tools_are_served_to_their_bound_profile_only` checks only the oracle and sqlmap names; it keeps passing because the flow tool is a run-registry tool, not a third private tool of `_task_tooling`.
- The legacy chains remain the route for what the flow refuses: CSRF-protected forms, multipart filename, state-changing GET, admin interaction probes (`click_payload`, `ctrl_z`, `attachment_preview`), dynamic admin detail pages, hash-routed displays.

Behaviour that differs and must be stated in the PR: a flow FAIL produces **no** `xss_verified_execution` settlement row (7-Q1).

### 4.2 Replacement for the "저장형 검증 순서" section of `skills/xss-prove/SKILL.md`

```markdown
## 저장형 검증 (호스트 1회 호출)

1. **탐색**: 이 워커의 정상 쓰기 요청(POST, JSON 또는 폼 본문)과 그 값이 보이는 표시 경로를 찾는다. 필요하면 무해한 ASCII 마커로 값이 표시되는지 먼저 확인한다.
2. **검증**: `xss_verify_stored_flow`를 한 번 호출한다. 인자는 쓰기 요청의 호출 ID(`write_baseline_call_id`), `location`(`json_body`/`form_body`), `target_field`, `display_url`이다. 값이 JSON API 응답에만 나타나면 그 GET을 `read_url`로 준다. 로그인이 필요하면 `write_auth_context_id`·`display_auth_context_id`에 불투명 ID만 준다.
3. 호스트가 기준 관찰 → 한 필드만 바꾼 쓰기 1회 → 표시·새로고침 관찰 → 판정을 수행하고 Finding을 직접 기록한다. URL·본문·페이로드·판정을 인자로 만들지 않으며 `report_finding`을 다시 호출하지 않는다.
4. 결과가 `BLOCKED`이면 부족한 승인을 보고하고 재시도하지 않는다. `REVIEW`이면 `reason_code`와 `write_sent`를 요약에 적는다. 같은 승인으로 쓰기를 반복하지 않는다.
5. 표시 경로를 이 실행에서 열 수 없으면(`XSS_FLOW_AUTH_SEPARATION` 등) 위의 "관리형 지연 발화 프로브" 절차로 넘긴다.
6. CSRF 필드가 있는 폼, 첨부 파일명, 관리자 클릭·단축키 동작은 이 도구가 다루지 않는다. 작업에 지정된 경우에만 기존 다단계 도구를 쓴다.
```

This replaces the six stored bullets and the two admin-stored bullets (the longest lines of the file) and removes six tool names from the stored path. Reflected, DOM and login sections are out of scope here.

### 4.3 Narrow tool set (phase 2, chain `stored_flow`)

The skill is still loaded whole and the worker still sees 39 tools unless the planner names a chain. `CHAIN_TOOLS["stored_flow"]` should stamp: `http_request`, `http_extract`, `xss_discover_inputs`, `xss_js_discover_inputs`, `xss_surface_map`, `xss_reflection_context`, `xss_verify_stored_flow` plus the existing support tools (`auth_context_handoff`, `browser_login`, `xss_cookie_session_handoff`). That is 10 tools instead of 39. Its plan validation requires exactly one own-name write permission (`max_calls` 1, or 2 for restore) mapped to the intent and a display target in the confirmed repeat-safe set.

## 5. Delayed and blind admin stored XSS: handoff to the fire collector

The flow tool proves execution only where the scanner's own browser can open `display_url`. It never embeds a collector URL: the `script_src_v1` fire payload loads an external script, which the confined observer blocks and `classify_browser_proof` then reads as incomplete. So the two mechanisms are never combined in one written value.

| Situation | Path |
|---|---|
| Display reachable with an approved context | `xss_verify_stored_flow` → attested PASS/FAIL. |
| Display on another origin with no verified admin session, or not in the repeat-safe set | Do not call the flow tool. If called, it ends at step 0 (`XSS_FLOW_AUTH_SEPARATION` or `XSS_FLOW_DISPLAY_NOT_REPEAT_SAFE`) with nothing sent or spent. Run `xss_fire_issue` → approved `http_send` → `xss_fire_bind` → `xss_fire_poll`. |
| Flow ended `XSS_FLOW_DISPLAY_NOT_LINKED` (stored, not shown on this path) | `next_checks` names the delayed-fire chain for the same field; a new write approval is needed. |

Interoperability rules:

- Same vocabulary: the flow's `location` and `target_field` equal `xss_fire_bind`'s `location` and `parameter` (`json_body`/`form_body`), and `write_baseline_call_id` is one of `xss_fire_issue`'s `response_call_ids`. A step-0 REVIEW summary carries `handoff: {"chain": "delayed_fire", "location", "parameter", "source_call_id"}` so the worker copies three values.
- Probe namespaces stay disjoint (`__xss_probe_<12 hex>` vs `__xss_fire_<32 hex>`), so a fire never satisfies the flow and the flow's baseline check never trips on a fire probe.
- Approvals stay per tool: the fire write is an `http_send` approval, the flow write an own-name approval. One cannot spend the other's.
- Trust stays as it is: a callback is a self-reported observation and never yields FAIL or a `HostVerifierAttestation`. When a fire names a display path the scanner can later open with an approved admin context, a fresh flow call on that path is what produces the attested verdict.

Phase 4 option: `xss_fire_send`, a host tool that builds the single-field write from `write_baseline_call_id` with the issued fire payload and binds it, sharing step 0 and step 2 of the flow. It would give the fire chain the same one-call shape (issue+send+bind); polling stays separate because it is asynchronous.

## 6. Increments

| Phase | Scope | Contract changes (README 계약 변경 절차) |
|---|---|---|
| 1 | POST, `json_body`/`form_body`, `cleanup_mode` enum `["none"]` only (accepting `restore_original` and answering `NOT_REQUESTED` would misreport, so the value is absent until phase 3), same-origin and cross-origin admin display, skill section, name lists | `PERMISSION_REQUEST_TOOLS`, `HOST_VERIFIER_TOOLS` entry, `XSS_FLOW_*` reason codes, manifest schema `base-harness-xss-flow-1` |
| 2 | Chain `stored_flow` and its permission validation | `XSS_CHAINS` enum |
| 3 | PUT, `restore_original`, baseline moved to `common/` | `approval_units` on `ToolOutput`/`ToolResult`, `APPROVAL_USED` event field, `cleanup.status` strings |
| 4 | `xss_fire_send`, foreign-signal enumeration in the observer | new tool name, observation field |

Per the repository rules this is a verdict, permission and evidence change: acceptance criteria (sections 2.3, 3.1 and 8) are written first, and the independent review assesses **design and implementation separately**.

## 7. Open questions for the coordinator

- **Q1 Settlement.** `xss_verified_execution` rows are built from `verified_xss_executions`, which need one tool activity per evidence ID. A flow FAIL is `specialist_verifier` by host attestation but does not settle an `xss_execution` goal. Recommended: accept for phase 1 and state it in the PR; a settlement predicate for host-attested XSS needs its own acceptance criteria.
- **Q2 Display reads without a consumable unit.** Recommended as designed (bounded, operator-declared repeat-safe, the same footing as today's browser observation tools). The alternative is to spend two `http_request` GET read grants per call for parity with the legacy chain, at the cost of a second approval reference per call.
- **Q3 Intent-scoped consumption.** Either accept the `browser_login`-class behaviour of 2.3, or add `DefaultPolicyGuard.spend_approval(tool, method, url, *, worker_run_id)` that consumes with intent-scoped `allowed_refs`. The second is a `policy/` change and would also fit `pentest_oracle`.
- **Q4 Binding profile.** Designed as `xss_proof` per the brief. A dedicated `xss_stored_flow` profile (10 tools, a 30-line skill) would shrink the prompt far more than the chain does and leave `xss_proof` untouched, as `pentest_oracle` did.
- **Q5 Baseline strictness.** Is the prefix check of 3.1 enough for phase 1, or is observer-side enumeration required before release?
- **Q6 PUT timing.** PUT needs an edit in `oracle/baseline.py` and `catalog.py`, the files the other worker is changing now.

## 8. Test plan

Each test names the contract it protects; expected values come from the fixture inputs, not from the code under test.

### 8.1 Unit — `tests/test_xss_stored_flow.py` (`httpx.MockTransport`, scripted observer callable)

| Test | Contract |
|---|---|
| FAIL, `json_body` | Requests are exactly `GET read`, `POST write`, `GET read`. POST body equals the recorded body with only `target_field` replaced (order, sibling literals, numbers digit for digit); `Content-Type` and allowlisted headers as recorded; no recorded `Cookie`/`Authorization`. Finding FAIL `XSS_BROWSER_EXECUTION`, evidence = the three transaction IDs, each record has `producer_call_id == call_id`. |
| FAIL, `form_body` | Same, with percent-encoding of the canary and untouched siblings. |
| PASS | Literal render → `XSS_BROWSER_SAFE_RENDER`, scoped `limitations`. Paired with the FAIL case so an always-FAIL or always-PASS implementation fails. |
| REVIEW table (parametrized over 3.1) | For each row: reason code, `write_sent`, number of POSTs (0 or exactly 1, never 2), no observation recorded where none was made. |
| Pre-flight refusals (parametrized) | Truncated body, masked reference copy, sibling named `password`, known secret in a sibling, JWT in path, nested JSON, repeated field, non-string target, write URL with query, GET baseline, display URL with query or fragment: zero requests, approval remaining unchanged, expected status (`INVALID_ARGS` vs REVIEW). |
| Auth separation | Write request carries only the write context; observer request carries only display cookies; cross-origin without a distinct verified admin session → REVIEW with zero requests. A seeded cookie value appears nowhere in output, finding or artifacts. |
| Duplicate call ID | `XSS_FLOW_ARTIFACT_CONFLICT`, nothing sent. |
| Canary parity | `stored_img_onerror_canary` equals the value `xss_probe_plan` (mode `stored`) returns for the same probe ID. |
| Cleanup (phase 3) | One test per `cleanup.status`; restore body byte-equal to the recorded body; verdict identical with and without cleanup. |

### 8.2 Policy and approval — `tests/test_xss_stored_flow_policy.py` (real `DefaultToolExecutor` + `DefaultPolicyGuard`, audit sink)

Deny cases check the audit event **and** the protected resource (request count, approval remaining); each has an allow twin.

| Deny | Allow twin |
|---|---|
| No approval → `BLOCKED`, `POLICY_BLOCK`, 0 requests | Exact own-name approval → `OK`, one `APPROVAL_USED` with that ref, remaining 0 |
| Approval only for `http_send` on the same URL → blocked | Own-name approval → allowed |
| Wildcard URL, expired, exhausted, other intent's approval → blocked | Fresh exact approval of this intent → allowed |
| Display URL outside scope → blocked by `url_scope`; not in repeat-safe set → `XSS_FLOW_DISPLAY_NOT_REPEAT_SAFE` | In scope and repeat-safe → allowed |

Spend accounting: (a) `INVALID_ARGS` leaves remaining unchanged; (b) a baseline-stage REVIEW leaves it unchanged and a **second call with a new call ID then succeeds on the same `max_calls=1` record**; (c) a write timeout spends the unit and a second call is blocked; (d) the model-supplied call arguments in the audit event are the original ones, not the resolved copy.

### 8.3 Attestation and wiring — `tests/test_xss_stored_flow_wiring.py`

- `AgentLoop` with a scripted model making one call: FAIL and PASS each leave one `HostVerifierAttestation` (tool, check, evidence IDs, manifest digest); REVIEW leaves none.
- Negative twins: a same-name spec that is not the trusted object, an evidence record without `producer_call_id`, a missing digest → no attestation.
- Engine: `host_attestation_accepted` is true and the finalized tier is `specialist_verifier`; with the proof removed it is `VERIFIER_OUTCOME_UNATTESTED`.
- Registration: only `xss_proof` lists the tool; `HOST_VERIFIER_TOOLS[tool].profile_id == "xss_proof"`; `XSS_STORED_FLOW_TOOL` equals the spec name; the tool is absent without a live observer or behind the forward proxy.
- Storage (real SQLite, per the repository rule): run the flow through the harness, close the run, copy `run.sqlite3` and the traffic DB to another directory, open the copy and compare transaction IDs, roles, producers and body hashes with values fixed in the test input; compare `manifest.json` bytes with the attested digest.

### 8.4 Playwright fixture — `tests/test_xss_stored_flow_browser.py` (`pytest.importorskip("playwright.sync_api")`, real `playwright_browser_observer`)

A threaded local app with an in-memory store on two ports:

| Route | Expect |
|---|---|
| `POST /api/notes` + `GET /notes` rendering with `innerHTML` | FAIL, signal reproduced after the observer's reload |
| `GET /notes-safe` rendering with `textContent` | PASS |
| `GET /notes-once` rendering the value on the first load only | REVIEW `XSS_BROWSER_CONFLICT` |
| `GET /notes-api` shell page fetching `GET /api/notes` (`read_url`) | FAIL through the API-fed path |
| Page that requests another origin | REVIEW `XSS_BROWSER_BLOCKED_REQUESTS` |
| Page already holding an old `__xss_probe_` value | REVIEW `XSS_FLOW_BASELINE_SIGNAL_PRESENT`, the server saw 0 POSTs |
| Admin page on the second port behind a cookie session | FAIL with distinct contexts; the customer cookie never reaches the admin origin (server-side request log) |
| `PUT /api/profile` + `GET /profile` (phase 3) | `RESTORED_VERIFIED`, stored value equals the original |

The fixture server's own request log is the expected-value source for "exactly one write".

### 8.5 Architecture and regression

```sh
uv run pytest tests/test_architecture.py tests/test_capability_consistency.py \
  tests/test_worker_profiles.py tests/test_profile_gated_verifiers.py \
  tests/test_oracle_wiring.py tests/test_verdict_tiers.py -q
uv run pytest tests -k "xss or oracle" -q      # every existing xss/oracle test, unmodified
```

Expected: `test_architecture.py` passes with `SHARED` and `MODULES` unedited (0 new edges); capability-consistency C5-1 finds the literal tool name; the equality test of `XSS_CHAINS` and `CHAIN_TOOLS` is updated only in phase 2. No existing test file needs an edit in phase 1 other than name-list expectations (not enumerated here: I found no test pinning the count 38, but did not search exhaustively).

### 8.6 Not covered by this plan

- A real 35B provider run. Scripted-model tests show the host sequence, not that a small model picks the right `write_baseline_call_id` and field. That needs a recorded provider run reported separately.
- A real target. The Playwright fixture is a local app.
- This document was produced by reading code only; no test or tool was executed.

## 9. Implementation record (phase 1)

Written by the implementing worker (task task_93ca92ba3c2f) on `ctype-lab/pentest-ai-oracle`, base `cb89d71`. Sections 0–8 describe the proposal; this section describes current behaviour. Where they differ, this section is what the code does.

### 9.1 What exists

| Part | Where | Who uses it |
|---|---|---|
| Tool `xss_verify_stored_flow` | `src/base_harness/tools/builtin/xss/stored_flow.py` | The `xss_proof` worker calls it; the executor runs `resolve_arguments` and the display-URL scope check; the handler asks the run's guard to spend the write approval. |
| Canary | `payload_portfolio.stored_img_onerror_canary` | The handler only. |
| Host verifier binding | `worker_profiles.XSS_STORED_FLOW_TOOL`, `HOST_VERIFIER_TOOLS` (`xss_proof`, checks `xss` and `stored_xss`) | The agent loop writes the `HostVerifierAttestation`; engine finalization reads it. |
| Registration | `default_tools(..., xss_stored_flow_authorize=, xss_stored_flow_available=, xss_stored_flow_artifact_root=, xss_stored_flow_secrets=)` | `app.py` supplies them for a run with a live browser, no forward proxy and at least one approval record of the tool's own name. |
| Artifacts | `<run dir>/xss_flow/<worker run>/<call>/{request.json, observations.json, manifest.json}` (masked) | Written by the handler; the SHA-256 of `manifest.json` is the attested digest. Operators read them; they are in no public report. |
| Profile and skill | `profiles/workers/xss_proof.json` (39 tools), `skills/xss-prove/SKILL.md` | Planner card and worker prompt. |

### 9.2 Differences from sections 1–4

| Design | Implemented | Reason |
|---|---|---|
| Add the tool to `PERMISSION_REQUEST_TOOLS` so the planner can request the write approval (1.2) | **Not done.** The write approval is an operator approval record (`policy.approvals`, tool `xss_verify_stored_flow`, method `POST`, exact URL), as for `pentest_oracle`. | The set is rendered into the planner prompt and pinned by `test_capability_consistency.py` and the frozen planner-message fixtures; changing it is a shared-contract change that needs its own review. Consequence: a planner cannot obtain this approval during a run. |
| Refuse construction behind the forward proxy (1.2) | The tool is not registered behind the forward proxy; nothing raises. | The tool is optional in every run, so absence is the safe default. |
| Description in `prompts/tools/xss_verify_stored_flow/description.md` (1.2) | Inline string in the module. | No new prompt asset to package. |
| Name lists in `report/scan.py`, `retrospective_activity.py`, `xss_performance.py`, `planner/frontier.py`, `vuln_lab_score.py` (1.2) | **Not changed.** | Not traced; see 9.4. |
| Replace the stored section of the skill (4.2) | A new section "저장형 검증 (호스트 1회 호출, 우선)" is placed before the existing one, which stays. | Runs without the approval record do not have the tool and still need the multi-step procedure. |
| Display reads sent with the run's network budget; browser observation too (2.3) | HTTP requests use the run's `network_budget`; the observer request does not pass one. | Same as `xss_browser_observe_stored_generic`. |
| `_flow_linked` helper (1.1) | No such helper: the handler performs the checks in sequence. | The host produces every record itself, in order. |
| Cross-origin admin display (2.4) | Implemented as designed, but **only the refusal is tested**. | A verified XSS cookie session fixture was not built for these tests. |

Unchanged from the design: the schema of 2.1 (`cleanup_mode` enum `["none"]`), the `resolve_arguments` codes of 2.2, the spend rule of 2.3 (checked without spending in step 0, spent immediately before the write), the sequence of section 3, the reason codes of 3.1, the manifest schema `base-harness-xss-flow-1`, D5 (evidence is the HTTP transactions of the call).

Phase 2 of section 6 (chain `stored_flow` in `XSS_CHAINS`/`CHAIN_TOOLS`) is **not implemented**: `XSS_CHAINS` is part of the planner decision schema, so adding a value changes the planner system prompt that the frozen message fixtures compare. PUT and restore (phase 3) are not implemented.

### 9.3 Verification performed

`tests/test_xss_stored_flow.py` (scripted target with `httpx.MockTransport`, scripted observer; real `resolve_baseline`, `send_recorded`, `TransactionStore`, `AuthContextStore`, `DefaultPolicyGuard`, `DefaultToolExecutor`, `AgentLoop` and engine finalization). It covers FAIL for `json_body` and `form_body`, the scoped PASS, each REVIEW of 3.1 reached before the write (with the proof that a `max_calls=1` approval then still pays for one valid call), rejected writes (401/403/500), missing or wrong approvals, auth-context separation, attestation and the `specialist_verifier` tier.

### 9.4 Not verified

- No Playwright run: the observer is scripted, so nothing here shows what a real browser reports for a real page (section 8.4 is not implemented).
- No real provider run, no real target, no run through `Harness.run_iterative`: the `app.py` registration path is covered only by an import and by `default_tools`.
- No SQLite save-and-restore test of the flow's transactions (section 8.3, storage).
- What the scan report, the retrospective activity list, the XSS performance report, the frontier and the vuln-lab score do with a finding produced by this tool name.
- Cross-origin admin display with a verified cookie session (positive case).
- 7-Q1 is as recommended: a flow FAIL produces no `xss_verified_execution` settlement row.

### 9.5 Review fix after `8b76e65`

Found in the independent review of `8b76e65` (report: `reports/stored-xss-one-call-opus-review.md` in the LLM-Scanner workspace). The handler reads the recorded write's request header **names** and its `auth_context_id`/`session_id` keys (a reference copy keeps the names while masking the values) and stops at step 0, before the display read, the browser and the spend:

- The recorded write was authenticated (an auth context, a cookie session, or a credential-named header such as `Authorization`, `Cookie`, `X-API-Key`) and the call gives no `write_auth_context_id` → REVIEW `XSS_FLOW_WRITE_AUTH_REQUIRED` (new reason code). Before the fix the host replayed it anonymously after spending the approval, and the target's 401/403 ended the call as `XSS_FLOW_WRITE_REJECTED` with the `max_calls=1` approval gone.
- The recorded write carried an anti-CSRF header (name containing `csrf` or `xsrf`) → REVIEW `XSS_FLOW_BASELINE_UNREPLAYABLE`. The host never copies that header and no auth context supplies it, so the replay was predictably refused after the spend (2.4 had accepted that outcome as `XSS_FLOW_WRITE_REJECTED`).

Not checked: whether the named `write_auth_context_id` is the same principal as the recorded write; a different principal is the model's choice and is still sent.

