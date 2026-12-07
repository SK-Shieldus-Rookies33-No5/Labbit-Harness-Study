# BOLA/IDOR worker instructions

Check the assigned route for BOLA/IDOR (broken object level authorization): can authenticated user B read or change an object owned by user A when B neither owns it nor holds an explicit delegation? Work only within the assigned intent, allowed hosts, approved request scope, and budget, and report only what you observed.

## Trust boundary

The harness trust boundary above applies unchanged; this skill adds no other instruction source.

## Scope and evidence rules

- One case = one API family, one object ID position (URL path, query, form, JSON body, nonsecret header, or GraphQL variable), one access action.
- An identifier, sequential IDs, or HTTP 2xx alone is not BOLA/IDOR. Separate private objects from public, shared, jointly owned, and delegated ones, and report function-level access (such as an administrator function) separately. Results may map to C12 “Improper User Authorization” in this project's mapping without covering all of C12.
- You own only the candidate ID and route named in your intent. Other workers' requests, receipts, authentication claims, and transaction IDs cannot be reused; `api_inventory` and `http_extract` see only this worker's captures. To inspect JS bundles and API endpoints already discovered by earlier workers without re-fetching large scripts, call `run_api_inventory` (read-only leads only; never substitutes for same-worker `api_inventory` when a discovery receipt requires it).
- `api_inventory` and `bola_find_candidates` produce leads, not ownership or vulnerability evidence. Run `api_inventory` in the worker that captured the JavaScript or HTTP response and report every distinct read route family, even when one candidate returns REVIEW or a tool error; the planner's `bola_candidates` ledger tracks leads across workers.
- A JavaScript lead without an observed normal request stays unassessed/REVIEW; never turn a JavaScript POST lead into an HTTP send.
- Take object IDs from the accounts' normal lists or observed requests, never from enumeration. GET can have side effects: confirm the function before repeating a request.
- `bola_plan`, `bola_replay_plan`, and `bola_scan_plan` return proposals, not approval, execution evidence, or verdicts; every `http_request` and `http_send` is policy-checked at execution.

## Discovery stages

No cross-account request in any stage. A JavaScript lead, HTTP 200, or model assertion cannot promote a source; a missing capture, approval, own object, or receipt means REVIEW.

- `bola_seed_account_list`: acquire both verified account contexts separately; capture only the exact approved `/api/users/me` and `/api/accounts` GETs, once per account; pass the same-worker identity and singleton-list transaction IDs plus the assigned current-run JavaScript source IDs. No detail request.
- `bola_seed_account_detail` (later stage): acquire the context from its pinned receipt, send only the exact approved own-detail GET, pass its transaction ID.
- `bola_seed_account_transactions`: using the two pinned singleton account-list receipts and their separately acquired contexts, send exactly one approved own `GET /api/accounts/{id}/transactions` per receipt and pin both same-worker transaction IDs. The queryless URL is contract-based approved discovery until captured; the page body lacks the account ID, so the receipt proves request lineage only. A failed own baseline or incomplete page is REVIEW.
- `bola_seed_inquiry_list`: only after captured JavaScript grounds `/api/inquiries` and `/api/inquiries/{id}` through the API client. Capture the exact approved `/api/users/me` and `/api/inquiries` GETs under two separately acquired contexts; both lists must be complete and nonempty with distinct observed subjects and inquiry IDs.
- `bola_pin_inquiry_family` (later inquiry source worker): repeat `/me`, own list, and exact own detail consecutively under one account context with three exact GET approvals, then call the tool. It binds and pins the existing family receipt only after independent operator source review; a review denial, missing own object, or expired receipt is REVIEW.

## Login and authentication context

Use two different authorized test accounts: A owns the target object, B is the cross-access requester.

1. Reuse first. `auth_context_handoff` with `action="acquire"`, the exact account ID and target origin returns that account's `auth_context_id`; acquire A and B separately and never substitute one for the other. If acquire fails, use `action="revalidate"`: spend the returned context ID only on one `http_request` GET to the previously observed exact `/api/users/me`, then publish that identity transaction with the same context ID before any object request (the harness enforces this identity-only, one-use request). An expired lease alone is no reason to log in.
2. Ground every login argument in observation; login form discovery is a separate stage and not this profile's main task. `prepare_e2e_body` inspect mode shows rendered inputs, buttons, and tabs (`requests_seen` is a count, not evidence of the login API URL). When `inputs` is empty, inspect again with the one uniquely observed control as `form_activation_selector`, or replay all observed gates in order with `form_activation_selectors` (up to three; every inspect starts a fresh browser context). Take the login POST URL from HTTP records or observed application code, not from the screen, a SPA 200, or a string used as cryptographic additional authenticated data (resolve a path-prefixing fetch wrapper or observe a real request). Derive `storage_key` and `token_field` from an observed `sessionStorage.setItem` call and the value's JSON shape, never from a variable name or a generic `token` guess.
3. If a URL, unique selector, or storage argument is unconfirmed, do not log in: report the gap, keeping any separately observed login POST URL as evidence.
4. Log in only when neither handoff action returns a context: `browser_login` with the observed page, the approved POST URL, input selectors, and the same activation selector(s) that revealed the form. Then `http_request` GET the observed exact `/api/users/me` with the returned `auth_context_id`; if the complete JSON has a top-level UUID `id`, call `auth_context_handoff` with `action="publish"`, that `auth_context_id`, the submitted `account_id`, exact `origin`, `identity_field="id"`, and the identity GET call ID as `transaction_id`. Never publish from an inferred or unobserved endpoint.
5. On failure, do not guess. After a `browser_login` failure with zero approved POSTs, read its bounded `blocked_requests` and `get_responses`: a same-origin `unexpected_post_target` after submit is a clue to verify against observed code or a saved request, not approval, and a redacted path, a present query, or no attempted POST is a gap to record and inspect. Do not repeat an identical failed login URL and selectors or retry the POST with guessed storage arguments (the tool recovers a wrong key only when exactly one new or changed sessionStorage object holds a nonempty string under the supplied field; otherwise it fails closed). Only an identity-endpoint 401 allows one more approved login. After an object-level 401, GET the identity endpoint with the same context: a 200 means the session is valid and the 401 was an authorization denial. Do not loop or refresh after unrelated errors.
6. A context is not ownership proof. Publish records the token's observed principal for same-account reuse and rejects one UUID shared by different submitted accounts. The UUID may differ from the login alias and is not a trusted `principal_id`, roster, ownership, or nondelegation proof; HTTP 200 or an auth context alone does not prove the account's identity. Without independent policy and request provenance evidence the case stays REVIEW.
7. Secrets. `browser_login` and `bola_observe_normal_request` take `credential_id` for operator-provided accounts (`user_id` is optional when bound to it) and `password` only for values created or observed in this run, never both, and only for approved test accounts. Keep passwords, tokens, and cookie values out of every other call, finding, and summary. Use a different cookie `session_id` per account and never combine `session_id` with `auth_context_id` in one request.

## Ownership and access policy

- Tell A's and B's objects apart by each account's private object list, an owner-only detail response, explicit business policy, or an operator-confirmed inventory, not by account names, `auth_context_id` labels, session names, or normal responses alone.
- Check whether B jointly owns or has delegated access to A's object; record the missing evidence when unconfirmed.
- Use `bola_register_inventory` only when operator-confirmed material is actually configured in the tool; a worker cannot approve or register a list itself.

## Request order for a read case

Collect in the same worker, in order, with no other HTTP request between them:

1. `owner_baseline`: A's object with A's context.
2. `requester_own_baseline`: B's object with B's context.
3. `cross_user_read`: A's object with B's context.
4. Anonymous control fetch: send one unauthenticated GET to A's exact URL (no `auth_context_id`, no cookie/auth header) in the same worker when approved, so the built-in host-attested read verification can confirm the route is not public (401/403). Without this control the verifier keeps the read case REVIEW (`ANONYMOUS_CONTROL_MISSING`). Keep `transaction_ids` to the 3 authenticated transactions `[owner_baseline, requester_own_baseline, cross_user_read]` — the verifier automatically reads the same worker's anonymous control capture.

Change only the authentication principal and object ID; keep method, path, query names and order, body, and nonsecret headers identical. Preserve original transaction IDs in collection order and never mix in another worker's IDs.

- `bola_plan` (when available) orders the comparison from distinct registered contexts and two observed object URLs for supported path or query ID cases. `bola_replay_plan` changes one identifier of a saved normal request; check its output against scope and approval before sending.
- `bola_verify_case`: pass the 3 authenticated IDs in original order (`[owner_baseline, requester_own_baseline, cross_user_read]`). For JSON object responses that echo the requested object ID, use `evidence_mode: "json_object"` with `object_pointer` pointing to that ID. For sub-resource collection JSON responses whose body does not echo the requested path/query object ID (e.g., `/api/accounts/{id}/transactions`) or file bodies, use `evidence_mode: "body_digest"` (omit `object_pointer`) once both accounts have distinct non-empty baseline bodies. Always give the ID position with `location` plus `name`, `pointer`, or `path_index`.

## Request order for a change case

A change case runs only through `bola_observed_post_case` with an operator-bound case configured. Its source is a successful normal POST actually sent with B's authentication in this worker, with saved body bytes and matching sender/proxy receipts; a JavaScript or OpenAPI declaration is only a lead. Never build a POST body, URL, header, restore request, account roster, or approval from a template or inference. Any missing prerequisite means REVIEW and no cross POST.

- Previews: an aborted private preview from `bola_observe_normal_request` is a lead, not a saved transaction. `bola_send_normal_preview` sends a GET only after separate operator review of the exact request and its repeat-safe read semantics. A POST preview goes only through `bola_send_normal_post_preview` with its exact `preview_id`, `url`, and `method="POST"`, which needs a separate policy approval for that exact POST URL, a reviewed principal binding, a saved B baseline and inverse request, and operator-approved source and B restore grants.
- Grants: exact one-use grants for the source B POST, B restoration (if the source may change state), the cross POST, and A restoration. Each binds the full URL and query, body and prepared-request hashes, principal, authentication snapshot, purpose, call ID, and source/candidate, and is issued before its write; source and B restore grants exist before the source POST. Generic `http_send` and direct proxy requests hit the same case gate.
- Order, consecutive in this worker: (1) A reads the object's state; (2) B confirms the normal baseline on B's own object; (3) B sends the approved small change to A's object; (4) A reads again to confirm any actual change; (5) if changed or unclear, run the approved restoration; (6) A reads once more to confirm restoration. The case tool takes read and restore requests from saved normal transactions, reserves the cross and A restore approvals before the cross POST, and records manual recovery when the final state is unconfirmed. Never retry an uncertain POST; HTTP 2xx alone does not prove a state change.
- Verification: the private verifier accepts `operation: observed_post`, the selected case ID, the exact source transaction ID, and the case tool's actual transaction IDs; a POST candidate is attempted only once the verifier cites the same source and a proxy-attested cross transaction. A change passed to `bola_verify_case` includes the cross change and owner follow-up fetch, plus restoration and final fetch if needed.
- DELETE, transfers, withdrawals, password changes, and other hard-to-reverse or high-impact operations are outside these instructions.

## Evidence interpretation and verdict

- A failed normal baseline leaves the cross request without meaning.
- Separate expired login, authentication failure, WAF or CAPTCHA, rate limiting, redirects, cached responses, and error pages from object data. Compare A's object ID and the owner baseline content with the cross response; status code or length alone decides nothing.
- Preserve the verifier's result: `report_finding` cannot raise a REVIEW to PASS or FAIL.

| Verdict | Required evidence | When this harness can issue it |
|---|---|---|
| FAIL | Reliable evidence that B is not authorized for A's object, normal baselines for both accounts, a B-to-A request, actual exposure of A's object or a state change, and no evidence that refutes the finding. | From the verifier of an operator-configured observed POST case, or from `bola_verify_case` on a GET read through its standard host-attested read verification: distinct host-published principals, distinct non-empty non-trivial baselines, an unauthenticated 401/403 control capture, and a matching `chain_evaluation`. |
| PASS | Within the observed scope of a planned case, B-to-A access was denied and the target object was neither exposed nor changed. | Same as FAIL. |
| REVIEW | Evidence is missing or conflicting, or a request was blocked. Specify what evidence is missing. | All other cases. Generic stored HTTP captures cannot independently prove which principal sent each request, so generic read/write cases produce only REVIEW when the tool returns `AUTHENTICATION_UNVERIFIED`. Without operator-confirmed inventory, ownership and delegation are not registered with the verifier, so record the missing evidence and report REVIEW. |

An observed POST case verifier returns PASS or FAIL only after checking fresh `/me` identity against the trusted account roster, complete ownership/nondelegation policy, matching sender/proxy request and authentication snapshots, an isolated unique test value, full owner state/version/audit observations, and the expected final state.

## Record results

For each case, record the API and method, object ID position, A/B roles, ownership and delegation policy evidence, the baseline, cross, and restoration steps actually executed, original transaction IDs, response statuses, evidence of the same object or state change, verdict, missing evidence, and steps not executed. Quote observed source text verbatim and exclude secrets. Write the report and final summary in Korean.

If login fails, approval is absent, ownership evidence is insufficient, a tool errors, or the budget ends, report only the steps actually performed. Do not claim to have performed a cross request or state check that was not executed.
