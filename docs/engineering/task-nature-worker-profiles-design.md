# Task-nature worker profiles: design (revision 4)
작성 일시: 2026-12-06 22:44 KST (UTC+09:00)
수정 일시: 2026-12-07 01:20 KST (UTC+09:00)

| Item | Value |
|---|---|
| Status | **Design proposal, revision 4. Not re-reviewed, not implemented.** Revision 1 (SHA-256 `58ec9b0b…48f172`), revision 2 (SHA-256 `a43df30c…6e8ca1`, 714 lines) and revision 3 (SHA-256 `232f827a…41d18a`, 1,028 lines) were each rejected by Astra's independent design review. Revision 4 applies the five required revisions and the two admission notes of the third review and changes nothing else (section 13.3). No revision changed production Python, a profile JSON, an experiment, a skill or a UI file. Approval of this design is not a review of any implementation (section 13). |
| Baseline | Branch `ctype-lab/pentest-ai-oracle`. Every line number was read at commit `cb89d71`, the commit the re-review read; paths starting with a package file name are relative to `src/base_harness/`. The branch head is now `338a99d`. Two commits after the baseline concern `xss_verify_stored_flow`: `8b76e65` added the host verifier to `xss_proof` (section 1.1), and `338a99d`, which landed while this revision was written, changed only the tool, its test, its design note and `skills/xss-prove/SKILL.md`. Of the files cited here, `8b76e65` changed `app.py` (cited lines move down by 1 up to line 3367 and by 9 to 52 after it), `worker_profiles.py` (by 4 to 7 after line 335), `profiles/workers/xss_proof.json` and one SHA pin. `run_plan.py`, `ui_jobs.py`, `engine/`, `planner/`, `text_tools.py`, `scan_selection.py` and `artex-web/` are identical at `cb89d71` and at the head. The working tree also holds uncommitted changes that belong to no commit (`pyproject.toml`, `uv.lock`, `providers/basalt-qwen4.json`). **Revision 4** keeps the `cb89d71` line numbers of revision 3 and adds citations read at the implementation base `338a99d`, the commit the third review read; each of them says "at `338a99d`". For `app.py` and `worker_profiles.py` the two numberings differ as described above; the other files cited at `338a99d` are byte-identical at both commits. `skills/xss-prove/SKILL.md` changed in both later commits: the file has 19,144 bytes at `cb89d71`, 21,090 at `8b76e65` and 21,231 at `338a99d`, and its body after the front matter, trimmed, has 18,852, 20,798 and 20,939 bytes (measured from the Git objects on 2026-12-07). That body is part of the `xss_proof` system prompt, which is why T2 anchors that one expectation at `338a99d` (section 11). |
| Reviews answered | First review: `/home/ctype/workspace/LLM-Scanner/reports/task-nature-profiles-astra-review.md`, verdict REJECT, answered by revision 2. Re-review: `/home/ctype/workspace/LLM-Scanner/reports/task-nature-profiles-astra-rereview.md`, verdict REJECT with five P1 findings, four P2 findings and corrections, answered by revision 3. Final review of revision 3: `/home/ctype/workspace/LLM-Scanner/reports/task-nature-profiles-astra-final-review.md`, verdict REJECT with five required revisions and two admission notes, answered by this revision. Section 13 lists every finding of the three reviews and where it is answered. |
| Scope | Group labels for the worker catalog, model-tier routing by group, protection of the shipped profile definitions, one frozen selection per run for every entry point, and the run's verifier policy. Verdict tiers, settlement, the approval ledger and attestation keep their contracts. |

## 0. The design in brief

Revision 1 merged the ten profiles into five and rebuilt each worker's authority by compiling a (profile, pack) pair. The review showed that this rule could not guarantee one authority per worker, could drop or add a reserved family, and changed stored and wire strings. Revision 2 removes it and adopts the simplification the review recommended and the user agreed to: **the label that classifies work and the definition that authorizes work are two separate things.**

1. **Five task-nature groups are labels.** `recon_auth`, `machine_oracle`, `browser_verify`, `authz_logic` and `evidence_review` organize the catalog, group the UI and give a default model tier. A group never grants a tool. No code path builds a worker catalog, a permission or a policy from a group or from a union of its members.
2. **Every worker runs under exactly one leaf definition.** The leaves are the ten profiles that exist today, under the IDs they have today: `general`, `pentest_oracle`, `sqli_proof`, `file_download_proof`, `xss_proof`, `bola_idor`, `sqli_exposure`, `capture_graph_review`, `document_summary`, `document_comparison`. No two leaves share an ID. A future one-call verifier is a new leaf with a new ID.
3. **One frozen selection per run.** It is created for one submitted objective by the admission step, before that run's resources exist, and it is never stored on a shared `Harness` (section 3.2). It maps each selected leaf ID to one definition and carries the run's verifier policy. Direct `Harness.run`, one-shot `PlannedTask`, iterative `IntentTask` and private text dispatch all authorize against it, and both consumers of the run policy read it (sections 3 and 4).
4. **Code owns the contract of each shipped leaf.** The loader and the profile editor enforce the same closed ceilings, required verifiers and reserved names (section 6).
5. **Nothing stored or sent changes its spelling.** `IntentTask`, `PlannedTask`, events, published revisions, `PLANNER_GUIDANCE_PROFILE`, `scan_profiles` and the ten profile files stay as they are. The only new syntax is behind an explicit opt-in, `worker_catalog_version: 2` (section 7).
6. **Two security claims of revision 1 are withdrawn.** `general` is not non-mutating, and `evidence_review` is not offline. Section 5 states what is enforced instead.

Removed from revision 1: capability packs, `compile_profile`, `IntentTask.capability`, the alias table, canonical profile files, two taxonomies in one tree, the phase 2 rename of `PLANNER_GUIDANCE_PROFILE` and of the shipped experiments, the phase 3 change of default, and skill fragments. Skill fragmentation and any model-tier performance claim are separate decisions that need their own evidence.

### 0.1 What revision 3 changes

The two-axis model, the leaf contracts, the stable wire names and the editor protection of revision 2 stand. The re-review found contradictions at real entry points. Revision 3 closes them.

| Re-review finding | Change in revision 3 | Section |
|---|---|---|
| P1-1 A comparison can complete with unpinned operands; the private spec has no trusted origin | Two named document modes (pinned and supplied-text); arity enforced at every point that claims pinned provenance; the one-shot refusal; the compatibility decision for unpinned version 1 work; a separate trusted origin for private text specs | 3.5, 5.5 |
| P1-2 A named direct leaf sends its input to the default model; a group key loses its cached credential | The named leaf's route and prompt on both direct branches, or a refusal before the model receives input; behaviour per mode; the raw routing key kept for the cached-credential check | 3.3, 7.4 |
| P1-3 The frozen selection has no per-run owner | `FrozenSelection` is per run; one admission owner per entry point; the order against resource allocation; startup refusals separated from in-run refusals and from the denial audit | 3.1, 3.2 |
| P1-4 Row 2 and row 14 overlap; reporting contract | Explicit precedence: scan metadata over caller-supplied tools, which keeps today's result; the reporting contract in three separately tested parts | 4.2, 4.3 |
| P1-5 An untouched Artex save renames and reorders | The form helper and the server merge are in the change list; a GET, untouched save, reread test | 9.1 |
| P2 Skill bytes are read twice | One bounded buffer is hashed and parsed | 3.1 |
| P2 The "authority digest" identifies a selection | Renamed `selection_digest`; what it does not identify is listed with its own check | 3.1 |
| P2 Two acceptance claims exceed their checks | The oracle's public tool is described by its method set; the socket observer runs with an inert provider; the test reference is T10 | 5.2, 5.5 |
| P2 The collision test omits a rule | T13 covers both creations, and 409 takes precedence over 422 | 6.2 |
| Corrections | `run_db.py` pointers; zero budget by entry point; the complete list of version 1 changes; `xss_verify_stored_flow` | 8, 3.4, 10.3, 1.1 |

Revision 4 keeps all of this and corrects five statements and two admission details that the third review found inaccurate against `338a99d`: the recipient under an injected model, the record that shows document provenance, the baseline of T2, the zero-budget catalog of a named direct leaf, and an explicitly empty route map on an untouched save; plus the ownership of pre-start artifacts and the digest each admission check compares. Section 13.3 maps each to its section.

## 1. Current state at `cb89d71`

### 1.1 The ten shipped leaves

Source: `profiles/workers/*.json`, loaded with the repository's interpreter on 2026-12-06. "Gate tools" are the members of `VERIFIER_GATES` (`worker_profiles.py:311-324`) that the file lists. The group column is the label proposed in section 2; it is not in any file today.

| Leaf | Proposed group | Public tools | Gate tools listed | Layers | Other attachment today |
|---|---|---|---|---|---|
| `general` | `recon_auth` | 21 | none | `legacy_full` | Made unrestricted in the run's copy for a harness built with caller-supplied tools (`app.py:1847-1855`) |
| `pentest_oracle` | `machine_oracle` | 1: `http_request` | none | `base`, `web_common`, `oracle_live` | Host tool `pentest_oracle` when declared (`app.py:977-982`) |
| `sqli_proof` | `machine_oracle` | 10 | `sqli_verify`, `blind_sqli_verify` | `base`, `web_common`, `sqli_live` | Host tool `sqlmap_sqli_scan` when declared |
| `file_download_proof` | `machine_oracle` | 7 | `file_download_verify` | `base`, `web_common`, `file_download` | none |
| `xss_proof` | `browser_verify` | 38 (39 at `8b76e65`) | the four `xss_verify_*` tools | `base`, `web_common` | `browser_login` swapped for the credential-reference variant; `auth_context_handoff` re-added after narrowing (`app.py:958-972`). Since `8b76e65`: the host verifier `xss_verify_stored_flow`, a run-registry tool the file lists. |
| `bola_idor` | `authz_logic` | 26 | `bola_verify_case` | `base`, `web_common` | `auth_context_handoff` re-added after stage narrowing (`app.py:958-961`) |
| `sqli_exposure` | `evidence_review` | 3: `read_file`, `http_extract`, `http_compare` | none | `base`, `sqli_core` | Added to a scan-only selection that includes `sqli_proof` (`scan_selection.py:18,68-69`) |
| `capture_graph_review` | `evidence_review` | 0 | none | `base` | Loaded by the offline CLI through `select_profile` (`capture_graph_review.py:124`) |
| `document_summary` | `evidence_review` | 0 | none | `base` | Exactly 1 pinned input when the intent declares inputs (`engine/runtime.py:1667,2211`); see 3.5 |
| `document_comparison` | `evidence_review` | 0 | none | `base` | Private text tool `text_compare_documents`. Exactly 2 pinned inputs when the intent declares inputs; without inputs the model supplies both operands (3.5). |

Because the leaf IDs do not change, none of the places that compare a profile ID (tool attachment, gates, run scope, planner validation, model routing, reports) changes its meaning. Revision 1's table of those places is therefore dropped; section 10 lists only the files this revision touches.

**After the baseline.** Commit `8b76e65`, which is under its own review, appended `xss_verify_stored_flow` to `xss_proof.json` (39 tools) and bound it in `HOST_VERIFIER_TOOLS` to `xss_proof` with the checks `xss` and `stored_xss`. Unlike `sqlmap_sqli_scan` and `pentest_oracle` it is not attached privately. It is a run-registry tool the profile lists, registered only for a live-browser run without the forward proxy that holds an approval record of the tool's own name, and trusted for attestation by spec identity. It is not a gate tool, so the `xss` family is reserved exactly as before. This design treats it as the third host verifier binding: the `xss_proof` contract row, invariant L3 and test T5 name it (2.2, 2.3, 11), and the leaf fixture of 2.3 is captured at the implementation base, not at `cb89d71`.

### 1.2 The four entry points today

| Entry point | Who names the leaf | What the worker can call today |
|---|---|---|
| Direct `Harness.run` (`app.py:1583`) | Nobody. One worker runs under the harness's system prompt. | No selection, or a harness built with caller-supplied tools: the whole registry and every gate on (`_selection_profiles` returns `None`, `app.py:1821-1832`). Explicit selection: the **union** of the selected leaves' tools (`_selection_tooling` with `scope_to_profiles=True`, `app.py:833-838`; called at `app.py:1634` behind the forward proxy and at `app.py:1667` otherwise). `_task_tooling` is not called. Both branches pass the harness prompt and no model (`app.py:1646-1659,1671-1681`), so the worker's input goes to the default model (`:1705`) whatever `worker_profile_models` holds. |
| One-shot `PlannedTask` (`_run_plan`, `app.py:1871`) | The plan JSON's `profile_id`; the dataclass default is `general` (`planner/planning.py:415`). `PlannedTask` has no input field and its schema refuses extra fields (`:408-415,673`). | `profile.tools_for(task.tools)`: the task lists its tools and an empty list means no public tool (`app.py:953-957` with `derive_from_profile=False`, called at `app.py:1903-1912`). Only `sqlmap_sqli_scan` is passed as a host tool; `pentest_oracle` is never served here. |
| Iterative `IntentTask` (`app.py:4712-4725`) | The planner's `profile_id`, required by the iterative schema (`planner/iterative.py:374`); the parser falls back to `general` (`:2254`). | The leaf's tools intersected with the registry, narrowed by harness-stamped `IntentTask.tools` (`effective_tools`, `worker_profiles.py:268-281`). The planner never selects tools (`planner/iterative.py:2245-2247`). |
| Private text dispatch (inside `_task_tooling`) | Same leaf as the task | An early return at `app.py:941-952`: with a tool budget and `private_tools`, the worker gets only a `PrivateTextCatalog`; no public tool, no host tool. |

Callers found by search: `run_worker.py:92` calls direct `run` on a harness built without a selection. The only two constructors that pass `worker_profile_ids` are `run_plan.py:2342` and `ui_jobs.py:3216`. The union branch of a direct run is exercised by `tests/test_profile_gated_verifiers.py:233,249`. The re-review followed both to an iterative manager (`run_plan.py:2412`, `ui_jobs.py:3358`); neither makes a direct run.

### 1.3 The run policy today

`verifier_requirements(profiles)` (`worker_profiles.py:373-393`) reserves a family when its gate profile ID is selected, or any selected profile is unrestricted, or any selected profile's **declared** list intersects the family's gate tools. `None` reserves all four. It has three call sites and two consumers:

| Consumer | Call site | What it produces |
|---|---|---|
| `report_finding` restrictions | `_selection_tooling`, `app.py:839-852` (direct and one-shot runs); `verifier_requirements=run_gates`, `app.py:3376` (iterative) | The `require_*_verifier` flags of the reporting tool |
| Published policy | `run_gates` at `app.py:2911-2915`, then `policy_from_requirements` at `app.py:2919-2922` | `assurance_policy.reserved_families` in the published revision |

The two are computed separately. Nothing forces them to agree.

The input of the rule is the run's effective profile map. A harness built with caller-supplied tools makes `general` unrestricted in its copy (`app.py:1847-1855`). Scan metadata then replaces the map with the scan leaves (`app.py:2386-2391`, `scan_selection.py:62-83`), which removes `general`. Executed on 2026-12-07 against the shipped files: caller-supplied tools with scan metadata `xss_proof` reserve `xss` alone; with `sqli_proof`, `sqli` alone; without scan metadata, all four.

Only three leaves list `report_finding`: `general`, `xss_proof` and `bola_idor`. A harness built with caller-supplied tools uses the caller's `report_finding` as supplied, if there is one (`app.py:833-834,2931-2932`). Only the iterative path returns an `EngineRunResult` with an `assurance_policy` and publishes a revision (`types.py:1988`). A direct run and a one-shot plan return worker reports (`RunResult`, `types.py:530`; `app.py:1765`).

### 1.4 The profile editor today

`ui_jobs.save_worker_profile` (`ui_jobs.py:2778-2880`) accepts `allowed_tools: null`, writes a `schema_version: 1` candidate, validates it by loading a staged copy of `profiles/workers`, `skills` and `text_tools` (`:2855-2867`), and replaces the file. Edits are refused only for `_IMMUTABLE_PROFILE_IDS` (`:176-179`), which omits `pentest_oracle`, `sqli_exposure` and `file_download_proof`. Deletion is refused only for `_RUNTIME_PROFILE_IDS` (`:169-172`), which omits `pentest_oracle`. The review verified the consequence: a caller authorized to edit profiles can widen `pentest_oracle` through the backend, and `evidence_review` is today a legal ID for a custom profile.

### 1.5 Facts the review verified

Revision 1 listed these as not traced. They are now inputs of the design.

| Question | Verified result (review section "§5.5 untraced items") | Used in |
|---|---|---|
| Can the editor widen a protected profile? | Yes for `pentest_oracle`; `sqli_exposure` and `file_download_proof` are editable too. The CRUD handlers share one save and delete service (`ui_jobs.py:4448,4526,4566`) and Artex proxies them (`artex-web/server.mjs:68,88,94-95`). | 6 |
| `read_file` | `url_params=()`, `path_params=("path",)`, not mutating, not self-authorizing. The policy checks the resolved path against `allowed_paths` (`policy/rules.py:22-34`). A permitted file is not a provenance-verified capture. | 5.5 |
| `http_extract`, `http_compare` | `url_params=()`, no path parameter, both flags false. They read stored transactions and can resolve a labelled reference to a transaction of an earlier worker of the same run. | 5.5 |
| Can the five `api_verify_*` tools read another worker's captures? | No. IDs must be unique and inside the current worker's evidence set (`tools/builtin/common/api_checks.py:16-28`, `api_lifecycle.py:34-49`). They can also emit findings of their own. | 5.1, D5 |
| How does the worker prompt name its profile? | It does not interpolate the profile ID. System text is layers, skills, run notes and assignment blocks; the header takes the intent ID and text. | 11 (T2) |
| Who writes and reads intent data? | More writers and readers than revision 1 listed: the iterative parser, host-built tasks, the separate one-shot `PlannedTask` contract, run state, events, the exchange audit, recursive dataclass serialization into public JSON, the exporter, the live API, and archive rehydration. | 8 |

### 1.6 Pins

| Pin | What it fixes | Consequence here |
|---|---|---|
| `tests/fixtures/bola_route_messages_3dcd473.json` with `tests/test_bola_route_message_fixtures.py` | Planner messages, stamped intents and worker first messages of the BOLA scenarios, byte for byte, apart from the 64-hex `x-capability-digest` and the documented path-specific expected-side edits (`:400-431`) | No legacy profile, skill or prompt file changes. The fixture's stamped-intent comparison projects named fields, so it cannot detect a new empty field in archive JSON; section 8 covers that with a separate test. |
| `_POST_REFACTOR_SHA256` (`:275-294`) | Nine digests: six prompt files, `skills/bola_idor/SKILL.md`, `profiles/workers/sqli_proof.json`, `profiles/workers/xss_proof.json` | All nine stay untouched and are not edited. |
| `tests/test_experiment.py:1782-1794` | For each shipped experiment, `PLANNER_GUIDANCE_PROFILE[family]` is in the raw `worker_profiles` list; an omitted list is allowed | The table and the shipped experiments keep their spelling, so the test body and its inputs stay unchanged. |
| `tests/test_architecture.py` | Layer rules | Fails at the baseline: 6 failed, 28 disallowed edges (section 10.2). |

### 1.7 Facts the re-review established

I re-read each of these at `cb89d71` for this revision.

| Fact | Used in |
|---|---|
| A document leaf runs with or without pinned inputs. The iterative parser checks the count only when inputs are present (`planner/iterative.py:2345-2349`), and the worker installs the pinned executor only then (`app.py:4727-4737`). A one-shot task cannot carry inputs. `tests/test_private_text_tools.py:115-143,286-315` run `document_comparison` on both paths with model-supplied operands and expect their diff. | 3.5 |
| A private text spec is built inside `PrivateTextCatalog` from a manifest (`text_tools.py:121-130,136-152`). It is never an object of the public built-in registry. | 5.5 |
| Both direct branches use the default model and the harness prompt. The per-leaf lookups exist only at `app.py:1920` (one-shot) and `:4713` (iterative). | 3.3 |
| The UI start records declared routes by raw key and asks for the cached key by resolved leaf ID (`ui_jobs.py:2477-2480,3102-3113`). | 7.4 |
| One `Harness` serves several concurrent objectives through `create_manager` (`app.py:2116-2195`). `RunManager.start_run` creates the run directory, the approval ledger and `run.sqlite3` (`engine/manager.py:216,232-234`) and calls the factory later, on the run's thread (`:876`). The synchronous `run_iterative` creates the directory and the database (`app.py:2058-2061`) before `_build_engine` applies scan metadata (`:2386-2391`). The UI start reserves the start (`ui_jobs.py:2971`), may ask for the scan and oracle approvals (`:3026-3060`), then checks profile IDs (`:3073-3088`), creates the run directory and writes the effective config (`:3293-3309`) and calls `start_run` (`:3358`). | 3.2 |
| An untouched Artex save of a scan-only job sends `worker_profiles` in catalog order (`artex-web/src/lib/scan-profiles.ts:87-98,132-136`, `job-sheet.ts:320-326`). The server keeps the stored key and order only when both scope keys are absent (`ui_jobs.py:1768-1779`). Model routes are rebuilt from provider IDs with `os.path.relpath`, and the per-leaf map is re-sorted (`ui_jobs.py:743,799,1587-1599`). | 9.1 |
| A skill file is read twice: once for the hash (`app.py:752`) and once for parsing (`app.py:755`, `tools/adapters/skill.py:190-191`). | 3.1 |
| The one-shot parser accepts `max_tool_calls` from 0 upward for every leaf (`planner/planning.py:699-703,757-781`). The iterative validator refuses a nonzero budget for a tool-free leaf (`planner/iterative.py:2353-2354`). | 3.4 |
| The profile API loads the catalog before any create, update or delete check (`ui_jobs.py:2826-2835,2883-2892`), and a manifest that names a missing eligible profile fails that load (`worker_profiles.py:212-216`). | 6.2 |

## 2. The model: two axes

### 2.1 Axis A: task-nature groups (labels)

A group answers "what kind of work is this, and which model tier suits it". It is used in exactly three places.

| Use | What it does | What it cannot do |
|---|---|---|
| Catalog organization | The profile list API and, in a version 2 run, each planner card carry the leaf's group | Change the planner's `profile_id` enum, add a field to an intent, or widen a card's tools |
| UI grouping | Artex groups leaves under five headings | Enable or select a leaf |
| Model-tier default | A `group:<label>` key of `worker_profile_provider_files` gives every **selected** leaf of that group a provider file unless the leaf has its own key (section 7.4) | Select a leaf, grant a tool, reserve or release a family, satisfy a permission mapping |

| Group | Leaves today | Nature of the work | Suggested tier (a configuration habit, not a measured result) |
|---|---|---|---|
| `recon_auth` | `general` | Discovery, login, baseline capture, and any work no specialist leaf covers | Default worker model |
| `machine_oracle` | `pentest_oracle`, `sqli_proof`, `file_download_proof` | A code-owned verifier decides; the worker picks the target and relays | Small and fast |
| `browser_verify` | `xss_proof` | Proof observed in a browser, in chains of several calls | Reliable over long tool chains |
| `authz_logic` | `bola_idor` | Comparison across two account contexts | Strongest reasoning model of the run |
| `evidence_review` | `sqli_exposure`, `capture_graph_review`, `document_summary`, `document_comparison` | Reading captures and documents after the fact | Small for the document leaves |

Group membership is code-owned data (section 2.3). It is not declared in a profile file, because a group key decides which model provider receives a worker's input, and for `evidence_review` that input is captured evidence. A custom profile has no group and is routed only by its own key.

The label `recon_auth` names a group and nothing else. There is no profile, file, alias or planner value of that name, and the label asserts no restriction on what `general` can do (section 5.1).

### 2.2 Axis B: leaves (the single executable authority)

A leaf is one `WorkerProfileDefinition` (`worker_profiles.py:42-74`) loaded from one file, under one ID. A worker's public tools, private text tools, host verifier tool, prompt layers, skills and input arity come from its leaf and from nothing else. Harness-stamped `IntentTask.tools` can narrow the public tools for one intent (XSS chain, BOLA discovery stage); nothing can widen them.

Invariants, each with a test in section 11:

- **L1.** The frozen selection of a run maps each leaf ID to exactly one definition object. No map in the harness is keyed by a group.
- **L2.** No function returns a tool set, a permission or a policy computed from more than one leaf, with one exception that is not a worker authority: the run's reserved families, which are a restriction and are computed over the whole selection (section 4).
- **L3.** Every host verifier tool in a worker catalog is bound to that worker's leaf: `HOST_VERIFIER_TOOLS[tool].profile_id` equals the leaf ID, and the leaf's contract names the tool. A catalog holds at most one privately attached host verifier (`sqlmap_sqli_scan` or `pentest_oracle`). `xss_verify_stored_flow` reaches `xss_proof` through the leaf's public list and the run registry, never through private attachment.
- **L4.** A display union (for example "tools of the `machine_oracle` group" in the UI) is rendered from the leaf definitions at display time and is never passed to the executor, the policy guard or the planner validator.
- **L5.** A `FrozenSelection` belongs to one run. It is not an attribute of a `Harness`, of a `RunManager` or of any other object that outlives the run. Two concurrent runs of one harness hold two objects (section 3.2).

### 2.3 The code-owned leaf contract

Proposed. One table, `capability_policy.LEAF_CONTRACTS`, in a new stdlib-only shared module (section 4.1). For each shipped leaf it fixes what an editable file must not change. The file may narrow the ceiling; it may not exceed it, and it may not drop a required tool.

| Leaf | Group | Tool ceiling | Required tools (the family's gate) | Expected family | Host tool | Private text tools | Pinned inputs (pinned mode, 3.5) | Attachment rules |
|---|---|---|---|---|---|---|---|---|
| `general` | `recon_auth` | The 21 names of `general.json` at `cb89d71` | none | none | none | none | 0 | Layers must be `legacy_full` (today's rule, `worker_profiles.py:196`) |
| `pentest_oracle` | `machine_oracle` | `http_request` | none | none | `pentest_oracle` (private; required in a version 2 run) | none | 0 | none |
| `sqli_proof` | `machine_oracle` | The 10 names of `sqli_proof.json` | `sqli_verify`, `blind_sqli_verify` | `sqli` | `sqlmap_sqli_scan` (private, optional) | none | 0 | none |
| `file_download_proof` | `machine_oracle` | The 7 names of `file_download_proof.json` | `file_download_verify` | `file_download` | none | none | 0 | none |
| `xss_proof` | `browser_verify` | The names of `xss_proof.json` at the implementation base: 38 at `cb89d71`, 39 at `8b76e65` | The four `xss_verify_*` tools | `xss` | `xss_verify_stored_flow` (listed in the file and registered by the run, optional; since `8b76e65`) | none | 0 | Credential-reference login; `auth_context_handoff` always kept |
| `bola_idor` | `authz_logic` | The 26 names of `bola_idor.json` | `bola_verify_case` | `bola` | none | none | 0 | `auth_context_handoff` always kept |
| `sqli_exposure` | `evidence_review` | `read_file`, `http_extract`, `http_compare` | none | none | none | none | 0 | Trusted local implementations only (5.5) |
| `capture_graph_review` | `evidence_review` | empty | none | none | none | none | 0 | none |
| `document_summary` | `evidence_review` | empty | none | none | none | none | 1 | none |
| `document_comparison` | `evidence_review` | empty | none | none | none | `text_compare_documents` | 2 | Pinned comparison executor in pinned mode |

The same module owns `TASK_NATURE_GROUPS` (the five labels) and `RESERVED_PROFILE_IDS`: the ten leaf IDs, the five group labels and `reporting_audit` (already reserved, `types.py:33`).

The expected values of this table are not taken from the new code. Before implementation, a script records the ten files at the implementation base commit (`8b76e65` or later; the fixture names the commit) into `tests/fixtures/worker_leaves_base.json`: ID, ordered tools, private tools, layers, skill paths and file SHA-256. For each leaf the script also records whether the file equals its bytes at `cb89d71`. Only `xss_proof.json` may differ, and only by the one appended tool. Test T1 compares both the table and the loaded files with that fixture. This is the "historical definition" the first review asked for: each leaf is compared with its own recorded file, and `general` is compared with `general.json`, not with a derived profile.

### 2.4 Where new vulnerability classes go

| The new class... | Becomes | Example |
|---|---|---|
| can be decided by the existing oracle in one replay | A kind: catalog data and a check string on the `pentest_oracle` binding (`worker_profiles.py:347-357`). No new leaf. | SSRF, XXE, OS command, SSI |
| needs its own one-call host verifier | A new leaf with a new ID, its own row in `LEAF_CONTRACTS`, its own `HOST_VERIFIER_TOOLS` binding, group `machine_oracle` | A future header-injection verifier |
| needs a browser, or two accounts | A new leaf in `browser_verify` or `authz_logic` | CSRF, privilege escalation |

Adding a leaf adds one card to runs that select it. It adds a group only when a new kind of model tier or catalog heading is needed, which is a separate decision. None of these future leaves exists; their placement is a proposal.

## 3. One frozen selection per run, four entry points

### 3.1 The frozen selection

Proposed. `worker_profiles.freeze_selection(...)` builds one immutable `FrozenSelection` for **one run**: one direct `run` call, one execution of a one-shot plan, or one submitted objective. A `Harness` keeps only its construction inputs (the selected IDs, the caller-supplied tools, the catalog version and the declared host tools). It never stores a `FrozenSelection`, because one harness serves concurrent objectives whose scan metadata differ (1.7). Section 3.2 says who creates the object and when.

| Field | Content |
|---|---|
| `selection_mode` | `unrestricted` (selection omitted, version 1 only), `explicit` or `scan_only` |
| `tool_source` | `builtin`, or `caller_supplied` for a harness built with caller-supplied tools (version 1 only). It is independent of the mode. Revision 2 had one mode `custom_tools`, which could not describe caller-supplied tools together with scan metadata (4.2). |
| `catalog_version` | 1 or 2 (section 7.1) |
| `leaves` | `Mapping[leaf_id, WorkerProfileDefinition]`: exactly one definition per ID. Each loaded definition is checked against `LEAF_CONTRACTS`. The `caller_supplied` override that makes `general` unrestricted in the run's copy (`app.py:1847-1855`) is applied here, after that check; it is a property of the run, not of the file. |
| `tools` | The private text manifests of the snapshot (`CapabilitySnapshot.tools`): the same objects the loader parsed (5.5) |
| `requirements`, `reserved_families` | The run's verifier policy, computed once by the truth table of section 4.2 |
| `file_digest` | The **raw file digest** (`raw_file_digest`): the `digest` of the snapshot `load_snapshot` returns, the identity of the capability files. It has this value in every mode, including `scan_only`; it is never the scan-view digest defined below. |
| `selection_digest` | SHA-256 over `file_digest`, `selection_mode`, `tool_source`, `catalog_version`, the sorted leaf IDs and the names of the declared host tools |
| `prompt_assets` | The per-file hashes of today's snapshot, forwarded in every mode |

**What `selection_digest` identifies, and what it does not.** Revision 2 called it an authority digest; that name claimed too much. The digest identifies which leaves and which declared host tool names were selected over which capability files. Two runs with equal digests can still differ in each of the following, and each keeps its own independent check.

| Not covered by the digest | Checked by |
|---|---|
| Approvals: tool, method, URL pattern and call count (`run_plan.py:365-376`) | The approval records, the policy guard and the ledger, per call |
| Scope: allowed hosts and target URLs | `_scoped_policy` and the guard |
| Budgets and loop limits | The planner limits and the loop |
| The registry a leaf's list is intersected with (`worker_profiles.py:68-74`) | `effective_tools` when each worker is built; row 11 of 4.2 in a version 2 run |
| Tool implementations, for example a caller-supplied `ToolSpec` | The trusted-origin rules of 5.5 for the leaves that claim E1; nothing for other caller-supplied tools |
| Model routes and credentials | `resolved_worker_routes` in the effective config (7.4) |

The digest is recorded in the effective config of a version 2 run and is compared at admission (3.2). It is never used as proof that two runs had the same permissions.

Who does what:

| Who | Creates | Where it is recorded | Who reads or checks it |
|---|---|---|---|
| Operator (person) | `worker_profiles`, `worker_catalog_version`, `scan_only`, `private_tools`, `llm_admission`, provider keys in the experiment JSON; approvals at run start | Experiment file; effective config in the run folder | `run_plan` and `ui_jobs` validate with one shared preflight before any approval is asked (3.2) |
| Loader (`worker_profiles`) | The capability snapshot | The digest of the view in the planner schema (`x-capability-digest`), with today's bytes: `raw_file_digest`, or `scan_view_digest` in a scan-only run (table below) | Admission, the planner, the engine |
| Admission (`app`, section 3.2) | The frozen selection of one run | `selection_digest`, mode, tool source and version in the effective config of a version 2 run (a version 1 effective config keeps its bytes) | The planner, the engine and the app read the one frozen selection of that run |
| Planner (model) | `profile_id` (a leaf ID) and instructions | Round decisions in `run.sqlite3`, unchanged shape | The harness validates the leaf against the frozen selection and stamps tools; it never trusts a tool list from the model |
| App (`_task_tooling`) | One worker catalog from one leaf | Worker events, unchanged shape | The executor enforces the catalog; the loop attests host verifier calls |
| Loop and engine | `HostVerifierAttestation` (in process only), `FindingAssessment` | Finalized finding and `assurance_policy` in the published revision | A reviewer (person) reads the report; nothing here feeds settlement |

The planner and the engine keep receiving a `CapabilitySnapshot`. It is a view built from the frozen selection, so `planner/iterative.py` and `planner/planning.py` validate a leaf against the same map without a code change. The view gains one in-memory field, `catalog_version` (default 1), which the engine and the worker read for the version 2 rules of 3.5. `CapabilitySnapshot` has four fields today and I found it constructed only in `worker_profiles.py` and at `scan_selection.py:76`; it is not written to any store.

Two digests exist because they answer different questions. `restrict_snapshot` keeps the file digest (`worker_profiles.py:396-413`), so two runs with different selections share it. A stored one-shot plan is checked against the file digest (`capability snapshot changed since planning`) and then revalidated task by task against the run's restricted snapshot (`Planner.validate`, `app.py:1879-1899`, `planner/planning.py:758,788-792`). A plan made under a wider selection is therefore already refused when a task names a leaf the current selection lacks. That stays; the snapshot the planner validates against is the view of the frozen selection. Revision 2 listed this as a change. It is existing behaviour.

**Which digest each check compares.** Revision 3 wrote "file digest" for two different values. At `338a99d` a scan-only run has both, and they differ (the third review confirmed it for `xss_proof` with a read-only check).

| Name | Who computes it, from what | Where it appears |
|---|---|---|
| `raw_file_digest` | `worker_profiles.load_snapshot`, over the capability files. It does not depend on the selection. | `FrozenSelection.file_digest` in every mode; the `digest` of the snapshot view in the `unrestricted` and `explicit` modes, because `restrict_snapshot` keeps it |
| `scan_view_digest` | `scan_selection.scoped_snapshot`: SHA-256 of `raw_file_digest`, a NUL byte and the sorted, comma-joined frozen leaf IDs including the companion (`scan_selection.py:73-75` at `338a99d`) | The `digest` of the snapshot view in the `scan_only` mode only (`:76-83`). No `FrozenSelection` field stores it; the view built from the frozen selection carries it, computed by the unchanged formula. |

| Check | Who compares | Left side | Expected value |
|---|---|---|---|
| Admission of a `proposed` selection in `start_run` (3.2, class A') | `Harness.admit` | `raw_file_digest` of a fresh `load_snapshot` at admission | `proposed.file_digest`, in every mode. A scan-only run is compared on the raw value as well. `admit` does not compare `scan_view_digest` separately: it is a function of the raw digest and the frozen leaf IDs, and the leaf IDs are covered by the request comparison of 3.2. |
| Input of `selection_digest` | `freeze_selection` | `raw_file_digest` | n/a: it is an input, never the view digest |
| `x-capability-digest` in the planner schema, and the capability digest in the run log | Planner and loop write; a reviewer (person) reads | The view's `digest` | `raw_file_digest` for `unrestricted` and `explicit`; `scan_view_digest` for `scan_only`. Both are today's bytes for the same files and selection. |
| Stored one-shot plan (`capability snapshot changed since planning`) | `Planner.validate` | The digest stored in the plan | The view's `digest` of the run that executes the plan, as today. A version 1 one-shot run is never scan-only (3.3), so this is `raw_file_digest`. In a version 2 scan-only harness it is `scan_view_digest`, so a plan made under another scan list is refused by this check. |
| Skill bytes | `_profile_instructions` | SHA-256 of the one buffer read | The file's entry in `prompt_assets`. Neither digest is used. |

Paired acceptance: for a scan-only objective whose capability files are unchanged between preflight and `start_run`, admission returns the `proposed` object itself, the view's digest equals the `scan_view_digest` the test computes from the raw digest and the sorted IDs (and differs from the raw digest), and the `x-capability-digest` bytes equal those captured before the change. T23 runs this case beside the changed-file refusal, so an `admit` that compared the wrong digest, and refused every scan-only start, would fail.

Two defects in the skill-byte check are fixed here.

1. **Scan-only runs skip the check.** `scan_selection.scoped_snapshot` builds its snapshot without `prompt_assets` (`scan_selection.py:76-83`; executed on 2026-12-07: the scoped snapshot's map is empty), so `_profile_instructions` skips the check in a scan-only run (`app.py:746-754`). Proposed: it forwards the map. Its digest formula (the `scan_view_digest` above), and therefore the `x-capability-digest` bytes of a scan-only run, do not change.
2. **The verified bytes are not the parsed bytes.** The check hashes one read of the file and parses another (`app.py:752,755`; `tools/adapters/skill.py:190-191`). A file replaced between the two reads supplies instructions other than the verified bytes. Proposed: `_profile_instructions` reads the file once into one buffer, bounded by the skill loader's limit (`max_bytes`, 32,768, plus one byte to detect an oversized file). It compares the SHA-256 of that buffer with `prompt_assets` and passes the same buffer to a new `SkillDefinition.from_bytes`, which holds the parsing that `from_file` does today. `from_file` becomes one read followed by `from_bytes`. A file over the limit is refused as today, before its hash matters. The nine SHA pins of 1.6 fix repository inputs and say nothing about this runtime property; test T17 covers it by counting reads and by replacing the file after the first read.

### 3.2 Admission: who validates an objective, when, and where the object lives

Proposed. **Admission** is the step that validates one submitted objective and returns its `FrozenSelection`. One function owns it: `Harness.admit(spec, *, proposed=None)`. For a direct run or a one-shot plan, which carry no objective metadata, `spec` is `None`. It creates no run resource. It reads the capability files, decodes the objective's scan metadata, calls `scan_selection.scoped_snapshot` when the objective is scan-only, and calls `worker_profiles.freeze_selection`. The scan step stays in `app.py`, above the profile module, because `scan_selection` imports `worker_profiles` (`scan_selection.py:10`) and the reverse import would close a cycle.

| Entry | Who admits, and when | Per-run resources that do not exist yet | Where the object lives |
|---|---|---|---|
| Direct `Harness.run` | `run` itself, as its first statement, replacing `_selection_profiles` (`app.py:1594`) | Traffic store, forward proxy, run registry, run log | A local of the call, passed to `_task_tooling` or `_selection_tooling` and to `_run` |
| One-shot `plan`, `run_plan`, `run_planned` | `plan` and `run_planned` before the planner call, and `_run_plan` before `Planner.validate` (`app.py:1879`) | Plan files, worker logs | A local of each call. A stored plan carries the file digest and is revalidated when it runs, as today. |
| Synchronous `run_iterative` | `run_iterative`, after the `ObjectiveSpec` is built and before the run ID (`app.py:2051-2055`) | Run directory and `run.sqlite3` (`:2058-2061`) | Passed as `selection=` to `_build_engine`, which no longer applies scan metadata itself (`:2386-2391`) |
| Managed `RunManager.start_run` | `start_run` calls an `admit` callback that `Harness.create_manager` supplies. The call comes after the run-ID syntax check and the document hashing, which are pure (`engine/manager.py:180-202`), and before the table lock under which the directory is created (`:216`), documents are pinned (`:226-229`), and the ledger (`:232-233`) and `run.sqlite3` (`:234`) are created. | Run directory, pinned documents, approval ledger, `run.sqlite3`, the manager's table entry | In that run's `_ManagedRun` entry. The factory call at `:876` becomes `factory(objective, run_dir, selection)`, and the harness's factory passes it to `_build_engine`. |
| CLI `run-plan` | `run_plan` calls the shared preflight (below) where it checks profile IDs today (`run_plan.py:2156-2172`), before the approval prompts (`:2248-2254`) and the run directory (`:2257-2258`). It passes the result to `start_run` as `proposed`. | Approval prompts, run directory, effective config, harness, manager | As for a managed run |
| UI start (`ui_jobs._start_job`) | The same preflight, after the job configuration is loaded and completed (`ui_jobs.py:2985-3002`) and before the start authorizer (`:3003`) and both approval prompts (`:3026,3045`). Today the profile check comes after them (`:3073-3088`). The result is passed to `start_run` as `proposed` (`:3358`). The start reservation (`:2971`) still comes first; it is a row of the service's start store, not a run resource. | Approval prompts, run directory and effective config (`:3293-3309`), harness, manager | As for a managed run |

`RunManager` treats the selection as an opaque object and imports nothing new. A manager constructed without an `admit` callback behaves exactly as today and calls `factory(objective, run_dir)`, so code that builds a `RunManager` with its own two-argument factory keeps working.

The preflight is `run_plan.preflight_selection(cfg)`. It builds the request the harness would build from the same configuration, applies the rules of 7.3 and 7.4, and returns a `FrozenSelection`. `run_plan` and `ui_jobs` both call it, so the two cannot disagree. When `start_run` receives `proposed`, `admit` does not build a second object. It checks that `proposed` was built from the request this harness and this objective produce (IDs, tool source, version, declared host tools, scan list) and that a fresh load of the capability files gives a `raw_file_digest` equal to `proposed.file_digest` (3.1 states this comparison for every mode, including scan-only), and it returns `proposed` itself. A caller that passes no `proposed`, such as a service or a test that calls `start_run` or `run_iterative` with only a spec, gets an object built by `admit`. Either way one object per run reaches the engine, and three readers use that one object: `_task_tooling` for each worker's catalog, the `report_finding` restrictions, and `policy_from_requirements` for the published policy (4.3).

Example of two concurrent runs: on one manager of one harness, `start_run(spec_a)` carries scan metadata `xss_proof` and `start_run(spec_b)` carries none. The two runs hold two objects with different leaves and different reserved families. Test T23 starts both before either finishes and compares each run's worker catalogs and published policy with its own object.

**Startup refusals and in-run refusals are different things.** Revision 2 said that every refusal happens "before any run resource, approval or worker exists". That holds only for class A below.

| Class | Examples | When | What a test asserts | Where the refusal is recorded |
|---|---|---|---|---|
| A. Startup refusal | An unknown or reserved ID in the selection; a group label in the list; malformed scan metadata; a version 2 rule of 7.3 or 4.2; a missing required host binding; an ambiguous or unsupported direct leaf (3.3) | At preflight or admission | None of the "do not exist yet" resources of the entry's row exists; no model received input; no approval prompt was shown | CLI: the error on standard error and the exit code. Python API: the raised exception. UI: the start row in the service's start store, marked failed before start with the refusal code (`_StartStore.mark_failed_before_start`, `ui_jobs.py:1987,3340-3343`). |
| A'. Capability files changed between preflight and start | The `raw_file_digest` of a fresh load no longer equals `proposed.file_digest` when `start_run` admits (3.1) | At admission inside `start_run` | **Manager-owned resources only:** no pinned document under `.documents`, no approval ledger, no `run.sqlite3`, no entry in the manager's table, no worker, and no directory created by the manager. **Caller-owned pre-start artifacts are asserted separately** and are not expected to be absent; the paragraph below lists them and their cleanup. | `ExperimentError` for the CLI; `start_failed` in the start store for the UI (`ui_jobs.py:3359-3371`) |
| B. In-run refusal | A planner decision in any round that names a leaf outside the frozen selection, or maps a permission to a leaf without the tool; a one-shot task that names such a leaf; a worker whose catalog cannot be built (L3, trusted origin, document arity) | After the run exists | No worker runs for the refused intent or task, and no model receives that worker's input. The run directory, the archive and earlier workers exist and stay. | In the run's own archive, by the existing paths: the planner validation error of that round (`planner/iterative.py:2350-2352` and the errors beside it), or the failed or skipped intent with its existing reason code (`input_unavailable` for document inputs) |

A malformed intent of a later round cannot be refused before the run exists, and this design does not claim that it is.

**Class A': what the manager owns and what the caller already wrote.** Revision 3 said the run folder "holds the effective config alone". That is not true for every start. Read at `338a99d`:

| Who wrote it, before `start_run` | Artifact | After a class A' refusal | What the test asserts |
|---|---|---|---|
| `RunManager.start_run` (owner: the manager) | The run directory when the caller did not create it (`mkdir(exist_ok=True)`, `engine/manager.py:216`), pinned documents, the ledger, `run.sqlite3`, the table entry (`:203-243`) | Never created: admission runs before the table lock | Absence of each |
| CLI `run_plan` (owner: the caller) | The run directory; the effective config; `contract_catalog.json` when the experiment has contract checks; `checklist_catalog.json` when it has a checklist (`run_plan.py:2299-2315`) | They stay. The CLI has no cleanup for a failed start today, and this design adds none. | For the selected experiment, the directory holds exactly the files `run_plan` wrote for it, with the bytes written, and nothing from the manager. An experiment with contract checks and a checklist is one of the cases, so "effective config alone" is not assumed. |
| UI `_start_job` (owner: the caller) | The run directory and the effective config (`ui_jobs.py:3293-3309`); the attachments, written by `reservation.write(attachments)` immediately before `start_run` (`:3355-3358`) | The existing failure path runs (`:3359-3368`): the manager and the harness are removed from the service's tables and closed; without a reservation the start row is marked `start_failed`; with a reservation whose archive is absent, `_fail_attachment_start` marks the row with cleanup pending and removes the attachments (`:2382-2401`). The run directory and the effective config stay. | One case without and one with attachments: the start row and its code; with attachments, that the cleanup ran and its pending marker is cleared; and, separately, the absence of the manager-owned resources. |

The class A row above is not affected: at preflight neither the manager nor the caller has written anything for the run.

Three kinds of record are kept apart in tests:

- **Pre-existing service stores** are not run resources: the UI job files, the start store, the provider catalog and the manager's base directory exist before any start. A class A test asserts that the start store gains its failure row and, as a separate assertion, that no run resource was created.
- **An approval the operator refuses at start** is not a selection refusal. It keeps its own record: `mark_denied` with `sqlmap_approval_denied` or `oracle_approval_denied` in the UI (`ui_jobs.py:3034,3054`), `ExperimentError` in the CLI (`run_plan.py:2250,2254`). After this change it can only happen once the selection was accepted.
- **A permission denied inside a run** keeps its ledger record, and the repository's rule for it stands: the independent intents continue.

### 3.3 Behaviour of each entry point

Proposed. Refusals are class A unless the row says otherwise.

| Entry point | Leaf the worker runs under | Catalog and model route | Refusals |
|---|---|---|---|
| **Direct `Harness.run(task, *, profile_id=None)`** | See the table of direct runs below | See below | See below |
| **One-shot `PlannedTask`** | `task.profile_id`; an omitted field is `general` (unchanged dataclass default) | Unchanged: `leaf.tools_for(task.tools)`; an empty list is no public tool; `sqlmap_sqli_scan` attaches to `sqli_proof` with a budget left; `pentest_oracle` is not served. Route: the unchanged lookup by `task.profile_id` (`app.py:1920`). | Unknown leaf, a leaf outside the run's selection, tools outside the leaf, stale file digest: as today. New in a version 2 run: a task for `pentest_oracle` is refused (`one-shot plans cannot serve host tool pentest_oracle`) instead of running without its verifier, and a task for a document leaf is refused (3.5). |
| **Iterative `IntentTask`** | `intent.profile_id`, validated against the frozen selection when the decision is parsed and again when the worker is built | Unchanged: `effective_tools(leaf, intent.tools, registry)`, then the leaf's attachment rules, then its host tool. Route: the unchanged lookup by `intent.profile_id` (`app.py:4713`). | Class B. Unknown leaf, or a permission mapped to an intent whose leaf lacks the tool: as today (`planner/iterative.py:2192-2207`). New in a version 2 run: a document intent without inputs (3.5). |
| **Private text dispatch** | The same leaf as the task; among the shipped leaves only `document_comparison` | Only the `PrivateTextCatalog` of the leaf's private text tools | Class B. Stamped public tools present, a non-default executor, a leaf with public tools or without a card, or a manifest that does not list the leaf: as today (`app.py:942-950`). New: a failed origin condition of 5.5, or a private text tool that a shipped leaf's contract does not name. |

**Direct runs.** A direct run is the one path where nobody named a leaf until now. The rule from here on: a leaf is named by `profile_id`, or, **only when `tool_source` is `builtin`**, by being the only leaf of the selection. With caller-supplied tools an omitted `profile_id` names no leaf even when the selection holds exactly one leaf: that call is the legacy unnamed run of the third row below, and nothing in this section claims a leaf identity, a route or a prompt for it. **A worker of a named leaf gets that leaf's catalog, that leaf's effective model route and that leaf's prompt, or the run is refused before any model receives input.** No code path pairs a named leaf with the whole registry or with a model other than its effective route. "Effective route" is defined under "Model route" below, including the case of an injected model.

| `selection_mode`, `tool_source` | `profile_id` omitted | `profile_id` given |
|---|---|---|
| `unrestricted`, `builtin` | The legacy unnamed run, unchanged: whole registry, harness prompt, default model, all four families reserved. No leaf identity is claimed or recorded. Refused when `catalog_version` is 2: `direct run needs an explicit selection`. | The leaf must be installed (`direct_run_leaf_unknown`) and supported (below). The worker gets that leaf's catalog, route and prompt. The reserved families stay all four, which is the policy of the mode. |
| `explicit`, `builtin` | One selected leaf: that leaf is the named leaf (the implicit-singleton rule, which exists only for built-in tools). Several: refused, `direct_run_leaf_ambiguous`, listing the selected IDs. | The leaf must be in the selection (`direct_run_leaf_unknown`) and supported. The reserved families come from the whole selection. |
| Any mode, `caller_supplied` | The legacy unnamed run, unchanged, **also when the selection holds a single leaf**: the caller's registry as supplied, harness prompt, default model (`_selection_profiles` returns `None`, `app.py:1828-1829`). No leaf is named. | Refused: `direct_run_leaf_needs_builtin_tools`. The direct path has no rule that scopes caller-supplied tools to a leaf, and it must not answer a named request with the whole caller registry. |
| `scan_only` | The rule of `explicit`, applied to the frozen leaves: the scan leaves and, with `sqli_proof`, the companion `sqli_exposure` | The leaf must be one of those leaves and supported |

When `scan_only` applies to a direct run: a direct run has no `ObjectiveSpec`, and in version 1 the scan list exists only as objective metadata, so a version 1 direct run is never scan-only. The two production constructors that serve scan-only jobs pass no IDs to the harness (`run_plan.py:2342`, `ui_jobs.py:3216`) and start no direct run. A direct call on such a harness follows the `unrestricted` row: with a `profile_id` it gets that leaf's catalog, route and prompt, never the whole registry. In a version 2 run the constructor receives the declared scan list together with `scan_only=True`, so the harness-level request is `scan_only` and the last row applies.

What "that leaf's catalog, route and prompt" means on both direct branches, the forward-proxy branch (`app.py:1634-1659`) and the plain branch (`:1667-1681`):

- **Catalog.** `_task_tooling` for the one leaf over the branch's registry (the per-run registry behind the proxy, the harness registry otherwise), with the harness's `max_tool_calls` as the budget. The union branch (`app.py:836-838`) is removed.
- **Model route.** `worker_profile_models.get(leaf_id, default)`, the same expression as the one-shot and iterative lookups (`app.py:1920,4713`), passed to `_run` as `model=` at `:1646` and at `:1671`. When the leaf has no route of its own, the default worker model is its configured route. Every configured client is passed as `extra_key_models`, as the one-shot path does (`:1882,1921`), so each provider key stays masked in the exchange capture.
- **Model route when a model is injected.** Current behaviour, read at `338a99d` (`app.py:1362-1400`): `Harness(config, model=client)` uses the injected client for the planner and for every worker, creates no client for any entry of `config.worker_profile_models`, and leaves the per-profile client map empty (`:1387-1400`). The lookup above therefore returns the injected client for every leaf, also for a leaf whose configured provider differs from `config.model`. Revision 3 did not say this, and its guarantee read as if the configured provider received the worker's input. Proposed:
  - **Version 1: the injected client is the effective route of every leaf, as today.** A named direct leaf, a one-shot task and an iterative intent send to it and to no other client. The one existing exception stays: a client passed for that leaf in the per-call `worker_profile_models` argument of the one-shot and iterative entry points takes precedence (`app.py:1807-1819` at `338a99d`); the direct run has no such argument. No provider named in `config.worker_profile_models` receives a call or a credential. This is unchanged behaviour and not an entry of 10.3. No record may name the configured provider as the recipient: a version 1 run writes no resolved-route record, and the UI start does not backfill provider models into the effective config when a model is injected (`ui_jobs.py:3303-3304` at `338a99d`).
  - **Version 2: early refusal.** `Harness.__init__` raises `injected_model_route_conflict`, listing the leaf IDs, when `model` is not `None` and some entry of `config.worker_profile_models` differs from `config.model`. It is a class A refusal, raised beside the existing constructor check (`app.py:1355-1361`) before any client or run resource exists. A version 2 document states its routes explicitly, so a harness that would send every leaf's input elsewhere is refused instead of run. With an injected model and no distinct per-leaf route the harness is accepted, and `resolved_worker_routes` records every leaf with the source `injected_model` and no file name (7.4).
- **Prompt.** `_static_prompt_parts(leaf, snapshot, override).system()`, passed as `system_prompt=` at `:1652` and at `:1677`: the leaf's layers or the caller's override, followed by the leaf's skills, under the skill-byte check of 3.1. For `general` this is byte-equal to today's harness prompt (executed on 2026-12-07: `general` has no skill, and its composed text equals `DEFAULT_SYSTEM_PROMPT`).
- **Record.** The capability digest is written to the run log, as on the one-shot path.

`direct_run_leaf_unsupported` is raised for a leaf whose contract needs something this path cannot build: `pentest_oracle` (its host tool is its purpose and this path never attaches it), `document_comparison` (private text tool and pinned inputs) and `document_summary` (pinned input). A leaf with an optional host verifier runs without it: `sqli_proof` without `sqlmap_sqli_scan`, and `xss_proof` without `xss_verify_stored_flow`, which the direct registries do not register. The test asserts the absence. Revision 2 refused every leaf with any host tool, which would now refuse `xss_proof` because of `8b76e65`.

Test T22 verifies the recipient with distinct inert recipients across all entry points:
1. **Direct construction without injection**: three clients are built from three distinct configurations (the default, the route of leaf A, the route of leaf B), and only the client of the named leaf's route receives a call.
2. **Injected client through direct construction AND through experiment starts (`run_plan.py:2220-2224`, `ui_jobs.py:3129-3140`)**: because both `run_plan` and `ui_jobs` build a default `HarnessConfig()` when a model is injected (and `run_plan` writes the effective config at `run_plan.py:2299-2303` before constructing the harness at `:2330`), the version 2 `injected_model_route_conflict` check MUST run at the experiment/UI entry point **before** `HarnessConfig()` drops the declared routes and **before** any effective config or run artifact is written. In version 1, an injected client beside a distinct configured route sends to the injected client alone; in version 2, both direct construction and experiment/UI start refuse with `injected_model_route_conflict` before any recipient is called or run artifact is written.
3. **Version 2 per-call client precedence (`app.py:1815-1820,1881,2385`)**: in version 1, a per-call client override is preserved as today. In version 2, a distinct per-call client passed beside an injected default model is **refused** with `injected_model_route_conflict` before any model receives input (both one-shot and iterative), so `resolved_worker_routes` (`source: "injected_model"`) always names the exact recipient that was actually called. T22 exercises both one-shot and iterative paths with an injected default and a distinct per-call inert client.

### 3.4 The order inside `_task_tooling`, and zero budget

The order stays as it is today (`app.py:938-988`) and is part of the contract. `_task_tooling` keeps its parameters and receives the snapshot view of the frozen selection where it receives a snapshot today; an existing test calls it directly (`tests/test_private_text_tools.py:218`).

| Step | Condition | Result | Later steps |
|---|---|---|---|
| 1 | Iterative or direct path and tool budget 0 | Empty catalog | Skipped. No private text tool and no host tool at zero budget. |
| 2 | Budget above 0 and the leaf has private text tools | `PrivateTextCatalog` only, under the origin conditions of 5.5 | Skipped. No public tool, no host tool. |
| 3 | Otherwise | Assigned public tools: the leaf's list (iterative, direct) or the task's list filtered by the leaf (one-shot) | Continue |
| 4 | Contract says `auth_context_handoff` is always kept | Re-added when the leaf lists it and the registry has it | Continue |
| 5 | Contract says credential-reference login | `browser_login` replaced or removed; return | Private host tools are not reached. `xss_verify_stored_flow`, when the run registered it, is already in the assigned list of step 3 and is re-registered here as the same spec object (`app.py:968-971`), so the identity the loop attests is kept. The loader refuses a contract that combines this rule with a privately attached host tool. |
| 6 | Budget above 0 and the run declared the leaf's private host tool | That one tool is added | New check: L3 |

Zero budget differs by entry point. Revision 2 stated the iterative rule as if it held everywhere.

| Entry point | `max_tool_calls == 0` | A tool-free leaf (`tool_free`, `worker_profiles.py:284-286`) |
|---|---|---|
| Iterative | The empty catalog of step 1: no public, private text or host tool | Must use budget 0. A nonzero budget is a validation error (`planner/iterative.py:2353-2354`). |
| One-shot | The catalog of the task's listed tools, without private text and host tools, because steps 2 and 6 need a budget. The loop's limit prevents every call. | Any budget from 0 to the loop limit is accepted (`planner/planning.py:699-703`; there is no tool-free check at `:757-781`). The task must list no tools (`:761-762`), so there is nothing to call. |
| Direct, named leaf (3.3) | No per-task budget exists. The harness's loop limits apply, and a limit of 0 gives the empty catalog of step 1. **This is a change**: at `338a99d` a direct run under an explicit single-leaf selection builds its catalog without reading the budget (`_selection_tooling`, `app.py:1635-1646,1668-1671`), so the leaf's tools are in the catalog and the loop's limit prevents every call (10.3, entry 2). | `capture_graph_review` runs with an empty catalog. The two document leaves are refused (3.3). |
| Direct, legacy unnamed run (3.3) | Unchanged. It does not pass through `_task_tooling`: the catalog is the whole registry, or the caller's registry, as supplied, also at a limit of 0, and the loop's limit prevents every call. | n/a: no leaf is named |

This is today's behaviour on the iterative and one-shot paths and for the legacy unnamed direct run, and it stays in both versions. The named direct leaf at zero budget is the one row that changes.

### 3.5 Document inputs: pinned mode, supplied-text mode, and what may be claimed

Revision 2 said that `document_summary` and `document_comparison` have "exactly 1" and "exactly 2 pinned inputs". That is true only when the intent declares inputs (1.7). A document leaf works in one of two modes, and only one of them has provenance.

| | Pinned mode | Supplied-text mode |
|---|---|---|
| Trigger | The intent declares `inputs` | No `inputs` |
| Where it is possible | Iterative intents of `document_summary` and `document_comparison` | Iterative intents of the two leaves on the ordinary scheduling path (not on the permission-denial path, see below) and one-shot tasks of the two leaves; every custom private text leaf, because a custom leaf cannot declare inputs (`planner/iterative.py:2346-2347`) |
| What the worker reads | The run-local bytes of each input, read by the hash the objective recorded (`app.py:4727-4733`) and shown under "Pinned document inputs in declared order" (`:4512-4518`) | Whatever text the task and the model supply |
| Comparison operands | Both are replaced at execution by the pinned texts, whatever the model wrote (`_PinnedComparisonExecutor`, `app.py:4478-4493`) | The model's own arguments |
| Claim a result may carry | "Summarized, or compared, the pinned documents" with their IDs | None about any document. The result is a summary or a diff of model-supplied text. |

A reader tells the modes apart without a new field, from two existing records. Revision 3 also named the scheduled event; that was wrong. Its emitter writes the intent ID, the intent text, the target, the profile and the stamped tools, and no inputs (`engine/runtime.py:2288-2299` at `338a99d`), and it gains no key (section 8).

| What | Who creates it | Where it is recorded | Who reads it, for what |
|---|---|---|---|
| The declared input IDs | The planner (model) writes `inputs` in its decision; the parser validates them | The stored decision of that round in `run.sqlite3`. `IntentTask.inputs` is non-empty in pinned mode. A reviewer matches it to the scheduled event and the worker by the unchanged `intent_id` and round. | A reviewer (person), to see which documents the intent declared |
| The binding of each ID to bytes | The host. `start_run` hashes the submitted documents into `document_hashes` and pins them; the engine and the worker read each input through the document reader by that hash (`engine/runtime.py:2226-2230`, `app.py:4727-4733`), and a read whose bytes do not match fails as `input_unavailable`. | The objective's `document_hashes` and the pinned files of the run | The engine before scheduling and the worker before its model call. The worker's first message then holds the "Pinned document inputs" block. |

The stored decision alone shows a declaration; the hash-checked read is what binds it to content. Neither is replaced by the model's text.

**Arity is enforced wherever pinned provenance is claimed.** The count comes from `LEAF_CONTRACTS` at every point.

| Point | Today | Proposed |
|---|---|---|
| Parser | Checks the count when inputs are present (`planner/iterative.py:2345-2349`) | Unchanged. A test asserts that its literal table equals the contract. |
| Engine scheduling | When inputs are present: count, no stamped tools, tool-free public list, each input readable by its hash, and at most 8,192 characters per comparison operand; otherwise `input_unavailable` (`engine/runtime.py:2210-2235`) | The count is read from the contract |
| Worker | Reads each input by hash. Checks the count and the size only for the comparison (`app.py:4727-4737`). | Checks the contract's count for both document leaves before the model is called. Installs the pinned executor by the tool name the contract gives. A failure is `input_unavailable`. |

**Refusals.**

| Case | Version 1 | Version 2 |
|---|---|---|
| One-shot task that names `document_summary` or `document_comparison` | Accepted as today, in supplied-text mode, with no document claim | **Refused** in `_run_plan` before any task runs: `one-shot plans cannot pin document inputs: <task id> names <leaf>`. A one-shot task has no field in which to declare an input. |
| Iterative intent of one of the two leaves without `inputs` | Accepted as today, in supplied-text mode | **Refused**, class B: the engine skips the intent with `input_unavailable` before a worker exists, and the worker repeats the check |
| Iterative intent with the wrong number of inputs | Validation error from the parser, as today: `document intent input count does not match profile` (`planner/iterative.py:2345-2349`). It is a planner validation error of that round, not an `input_unavailable` skip; no intent of the decision is scheduled by it. The engine and the worker repeat the count for a decision that reaches them otherwise, and they answer `input_unavailable`. | The same |
| Iterative document intent without `inputs`, handled on the permission-denial path | **Skipped with `input_unavailable`, as today** (below) | The same |
| Direct run that names one of the two leaves | Refused: `direct_run_leaf_unsupported` (3.3) | The same |
| Custom private text leaf, for example `tight_comparison` with `text_compare_tight` | Supplied-text mode, as today | Supplied-text mode; valid when the leaf is a closed definition |

**The permission-denial path already requires pinned inputs, and version 1 keeps that.** Read at `338a99d`: `_handle_permission_denial` defines `inputs_ready` (`engine/runtime.py:1666`). For a document leaf it is true only with exactly the expected number of inputs, no stamped tools, a document reader, a tool-free profile and inputs that can be read by their hashes; for every other leaf it is true only without inputs. It has two call sites. At `:1753` a document intent without dependencies, in a decision that carries a denied permission, continues as independent work only when its inputs are ready and is otherwise skipped with `input_unavailable`. At `:2012`, after an approved revision, each pending intent runs only when its inputs are ready. The ordinary scheduling path checks inputs only when the intent declares some (`:2210-2235`). So in version 1 today the same unpinned document intent runs in supplied-text mode on the ordinary path and is skipped on the permission-denial path. Both behaviours stay in version 1, with the count read from the contract in both places. This design does not widen the permission-denial path to supplied-text mode, and it does not narrow the ordinary path. The repository's rule for a denial is unaffected: the other independent intents continue. In version 2 the two paths agree, because an unpinned intent of the two leaves is refused on both.

**Compatibility decision (D10).** Unpinned document work that version 1 accepts today stays accepted in version 1, on the iterative ordinary scheduling path and on the one-shot path, with unchanged bytes; the permission-denial path keeps its existing requirement as stated above. `tests/test_private_text_tools.py:115-143` and `:286-315` pass without an edit. The reasons: those tests pin the behaviour; a diff of supplied text is the legitimate purpose of a custom manifest; and refusing it would be one more version 1 break that adds no safety, because an unpinned result never had provenance. What changes is the claim. This design, the documents and the UI no longer say that a document leaf has pinned inputs; they say that it has them in pinned mode. A version 2 run is new syntax with no existing caller, so it accepts the two shipped document leaves in pinned mode only.

### 3.6 Permitted customization

| Allowed | Not allowed |
|---|---|
| A custom leaf under a new, unreserved ID. In a version 1 run it may be unrestricted (`allowed_tools: null`) as today. | A custom leaf under a reserved ID, or any leaf with `allowed_tools: null` in a version 2 run |
| A shipped leaf file hand-edited to a subset of its ceiling that keeps every required tool | A shipped leaf above its ceiling, without a required tool, with another private text tool, or edited through the profile editor at all |
| A custom tool-free leaf with its own text tool manifest (5.5) | A manifest that pairs a shipped leaf with a tool its contract does not name |
| Harness-stamped narrowing of one intent | Any widening of one intent; any narrowing that changes the run's reserved families |
| Model routing by leaf key or group key | A group key that selects, enables or authorizes a leaf |

## 4. The run policy: reserved families

### 4.1 One lower-level owner, no import cycle

Today `verdict_tiers` imports the gate tables from `worker_profiles` and builds `VERIFIER_TOOLS` from them (`verdict_tiers.py:51-56,101-106`). Revision 1 asked the profile loader to read `verdict_tiers.VERIFIER_TOOLS`, which would have closed a cycle.

Proposed: a new shared module `src/base_harness/capability_policy.py` that imports only the standard library. It owns `VERIFIER_GATES`, `PRIVATE_VERIFIER_TOOLS`, `HOST_VERIFIER_TOOLS`, `HostVerifierBinding`, `VerifierRequirements`, `VERIFIER_TOOLS`, `LEAF_CONTRACTS`, `TASK_NATURE_GROUPS` and `RESERVED_PROFILE_IDS`. `worker_profiles` and `verdict_tiers` import from it and re-export the names they export today, so `from base_harness.worker_profiles import VERIFIER_GATES` and `verdict_tiers.VERIFIER_TOOLS` keep working. The recorded strings in those tables do not change.

Dependency direction after the change: `capability_policy` ← `worker_profiles` ← `verdict_tiers`, with `types` importing none of them. Test T19 imports each of `types`, `capability_policy`, `worker_profiles` and `verdict_tiers` first in a fresh interpreter, the way `test_types_import_does_not_pull_config` does. The module name is added to `SHARED` in `tests/test_architecture.py`; that one-line test edit is part of the reviewed change (section 10.2). A test asserts that the keys of `VERIFIER_GATES` equal `types.SPECIALIST_FAMILIES`, since the new module cannot import `types` to enforce it.

### 4.2 Truth table

"Today" was read from `worker_profiles.py:373-393`; the five selections marked "executed" in rows 6 to 9 were run against the shipped files on 2026-12-06, and rows 2a to 2c on 2026-12-07. A version 1 run keeps today's result in every row. "Refused" in the version 2 column is a class A refusal at admission (3.2).

**Precedence.** `verifier_requirements` is unchanged and has one input, the run's effective profile map. The map is built in today's order:

1. The installed leaves, or the explicit list (`restrict_snapshot`).
2. With caller-supplied tools, `general` becomes unrestricted in the run's copy when it is in the map (`app.py:1847-1855`).
3. With scan metadata on the objective, the map is replaced by the scan leaves and the companion (`scoped_snapshot`, `app.py:2386-2391`). This removes `general`, and with it the override of step 2.
4. The policy input is `None`, which reserves all four, only when there is neither an explicit list nor scan metadata (`app.py:2911-2915`). Otherwise it is the map.

So **scan metadata takes precedence over caller-supplied tools.** Revision 2's row 2 said that caller-supplied tools always reserve all four, which contradicted row 14 and would have changed a published version 1 policy. Rows 2a to 2c replace it.

| # | Case | Reserved today | Version 1 run (proposed) | Version 2 run (proposed) |
|---|---|---|---|---|
| 1 | Selection omitted (no `worker_profiles`, no `scan_profiles` metadata) | All four. The sentinel is `None`, not an empty mapping (`app.py:2911-2915`). | All four, unchanged; mode `unrestricted` | Refused: a version 2 run needs an explicit, non-empty selection |
| 2a | Caller-supplied tools; no explicit list; no scan metadata | All four: the policy input is `None` (executed) | All four, unchanged; `tool_source` `caller_supplied`, mode `unrestricted` | Refused: version 2 does not combine with caller-supplied tools |
| 2b | Caller-supplied tools; an explicit list that includes `general`; no scan metadata | All four: `general` is unrestricted in the run's copy (executed) | All four, unchanged | Refused, as 2a |
| 2c | Caller-supplied tools **and** scan metadata on an iterative objective, for example `scan_profiles=xss_proof` | Only the selected families: `xss` alone (executed). `sqli_proof` gives `sqli` alone, and its companion reserves nothing. | Only the selected families, unchanged. Row 14 governs; the caller-supplied tools add no family. | Refused, as 2a |
| 3 | Custom leaf, unrestricted (`allowed_tools: null`) | All four | All four, unchanged | Refused: the leaf is not a closed definition |
| 4 | Custom leaf whose declared list holds a gate tool, for example `sqli_verify` | That family (declared intersection) | That family, unchanged | That family. Its intents still have **no** host family (row 12); the two properties are tested separately. |
| 5 | Custom leaf with no gate tool | none from this leaf | unchanged | unchanged |
| 6 | Zero-public-tool leaves only beside `general`: `["general","document_summary","capture_graph_review"]` (executed) | none | none | none; a valid selection |
| 7 | `["general","pentest_oracle"]` (executed) | none: a host verifier tool reserves no family (`worker_profiles.py:347-349`) | none | none |
| 8 | Two siblings: `["general","pentest_oracle","sqli_proof"]` and `["general","sqli_proof","pentest_oracle"]` (both executed) | `sqli` in both orders | `sqli` in both orders | `sqli` in both orders. Each sibling keeps its own map key, so neither can hide the other. |
| 9 | Two gated siblings: `["general","sqli_proof","file_download_proof"]` (executed in this order) or reversed | `sqli`, `file_download`, emitted in `VERIFIER_GATES` order (`verdict_tiers.py:272-274`) | unchanged | unchanged |
| 10 | Shipped leaf whose file lacks a required tool, exceeds its ceiling or is unrestricted | Loads. A proof leaf stays reserved through its ID (`worker_profiles.py:386`) but can lose its verifier; an editable leaf such as `pentest_oracle` can be widened (1.4). | **Refused when the snapshot loads**, naming the file and the tool (section 6.1). A shipped leaf can no longer lose its verifier or gain a tool by an edit. | same |
| 11 | Shipped leaf whose required tool is declared but missing from the run's registry | Still reserved, because the rule reads the declaration; the worker has no verifier | Still reserved, unchanged (the restrictive direction) | Refused: `required verifier <tool> of leaf <id> is not registered in this run` |
| 12 | Conflicting host evidence on one intent, for example `profile_id="sqli_proof"` with a `candidate_id`, or an `xss_chain` beside a `bola_candidate_id` | `host_family_for_intent` returns `ambiguous` (`verdict_tiers.py:223-241`); a PASS or FAIL becomes REVIEW with `FAMILY_AMBIGUOUS` | unchanged | unchanged |
| 13 | Narrowed intent: a BOLA discovery stage or an XSS chain whose stamped tools hold no verifier | The run still reserves the family; the intent's `report_finding` is the run's restricted tool | unchanged; the frozen `requirements` are never recomputed per intent | unchanged |
| 14 | Scan-only selection, for example `["xss_proof"]` | Only the selected families, from the scoped snapshot (`app.py:2911-2915`); `sqli_exposure` joins a selection with `sqli_proof` and reserves nothing. The same with caller-supplied tools (row 2c). | unchanged | unchanged, with `scan_only: true` declared (section 7.3) |
| 15 | Declared host tool whose leaf is not selected | Refused for the oracle (`run_plan.py:1288-1292`); a scan-only run may leave `sqlmap_sqli_scan` unused (`:1284`) | unchanged | unchanged |
| 16 | `pentest_oracle` selected without `private_tools.pentest_oracle` | Accepted: no rule ties the leaf to the declaration (`run_plan.py:1278-1292` checks only the other direction). The worker has `http_request` and no verifier. | unchanged | Refused: the leaf's required host binding is missing. `sqli_proof` without `sqlmap_sqli_scan` stays valid, because that binding is optional. |

For every shipped experiment the result is today's result. The review computed the baseline over all 23 files: six reserve none, four each reserve only SQLi, only BOLA and only file download, three reserve only XSS, and two reserve all four. Test T8 pins that list as captured data.

### 4.3 Both consumers read the frozen value: the reporting contract

Proposed. `FrozenSelection.requirements` is the only source. `_selection_tooling` and the iterative assembly receive it instead of calling `verifier_requirements`, and `policy_from_requirements` receives the same object. `app.py` no longer calls `verifier_requirements` at all; a test asserts that by reading the module's syntax tree.

What can be compared depends on the leaf and on the entry point. Revision 2 asked one test to compare "the `report_finding` tool a worker receives" with "the published `reserved_families`" in every row. That comparison does not exist when the leaf has no `report_finding`, or when the entry point publishes nothing. The contract therefore has three parts, tested separately (T9).

| Part | Applies to | Assertion |
|---|---|---|
| R1. Absence | A worker whose effective catalog has no `report_finding`. Seven of the ten leaves never list it: `pentest_oracle`, `sqli_proof`, `file_download_proof`, `sqli_exposure` and the three leaves without public tools. A stamped stage can drop it for the other three. | The catalog holds no `report_finding`. There is no flag to compare, and the test does not construct one. |
| R2. Restrictions at dispatch | A worker with `tool_source` `builtin` whose catalog holds `report_finding` (`general`, `xss_proof`, `bola_idor`), on the direct, one-shot and iterative paths | The four `require_*_verifier` flags of the spec the worker is actually given equal `FrozenSelection.requirements` |
| R3. Published policy | A publishing path only: `run_iterative` and managed runs, which return `EngineRunResult` and publish a revision | `assurance_policy.reserved_families` of the result and of the published revision equal `FrozenSelection.reserved_families`, for every tool source, including the caller-supplied assembly (`app.py:2924-2975`) |

What is not asserted, because nothing provides it:

- **A caller-supplied `report_finding`.** The harness registers a caller's tools as supplied (`app.py:2931-2932`) and returns a caller-supplied catalog unchanged on the direct and one-shot paths (`:833-834`). The caller's tool may be absent, and when present it need not implement any flag. R2 makes no claim for it. On the iterative path the reservation still holds at the point that enforces it: engine finalization turns a model verdict in a reserved family into REVIEW with `VERIFIER_REQUIRED` under the frozen policy (rows 5 to 8 of 4.5), whatever the caller's tool did. T9 asserts that outcome for row 2c with a caller-supplied reporting tool that restricts nothing.
- **A published policy for a direct run or a one-shot plan.** They return `RunOutput` and `PlanOutput`, which wrap `RunResult` worker reports (`app.py:1765`, `types.py:530`). No revision is published and no `assurance_policy` exists, so R3 does not apply. With caller-supplied tools on these two paths, no host component enforces the reserved families at all. That is today's behaviour; it is stated here and is not presented as a guarantee.

### 4.4 The family of an intent stays host evidence

`host_family_for_intent` is unchanged. It reads the leaf ID through `VERIFIER_GATES`, the XSS candidate or chain and the BOLA candidate, and it reports a conflict as `ambiguous`. A leaf's `expected_family` in `LEAF_CONTRACTS` must equal the family whose gate names that leaf in `VERIFIER_GATES`; the loader refuses a mismatch. A custom leaf has no entry in `VERIFIER_GATES`, so its intents get a host family only from a candidate or a chain. That is today's behaviour and row 4 keeps it.

### 4.5 Attestation and the order of dispositions

Unchanged and outside this design's edits: the loop attests a host verifier outcome only for the trusted `ToolSpec` object of this run, the same call ID, an OK status, a check the binding lists, and captures that this call produced and this worker owns (`loop/agent_loop.py:986-1045`); the engine checks it again (`verdict_tiers.py:967-1000`). `loop/agent_loop.py` is not edited.

Test T7 asserts the disposition and the reason of each branch, in the order `verdict_tiers.py:740-790` applies them, in a `review_only` run:

| Order | Input | Expected disposition and reason |
|---|---|---|
| 1 | Producer verdict REVIEW | REVIEW, the producer's reason or `PRODUCER_REVIEW` |
| 2 | PASS or FAIL on an unsuccessful or synthetic tool output | REVIEW, `PRODUCER_OUTPUT_UNSUCCESSFUL` |
| 3 | Verifier tool outcome without attestation | REVIEW, `VERIFIER_OUTCOME_UNATTESTED` |
| 4 | Verifier tool outcome with attestation | PASS or FAIL, tier `specialist_verifier`, `VERIFIER_ATTESTED` |
| 5 | Model verdict, host family unresolvable (row 12 of 4.2) | REVIEW, `FAMILY_AMBIGUOUS` |
| 6 | Model verdict in a reserved family | REVIEW, `VERIFIER_REQUIRED` |
| 7 | Model verdict in a contract run from a producer that is not admitted | REVIEW, `PRODUCER_NOT_ADMITTED` |
| 8 | Any other model PASS or FAIL | REVIEW, `LLM_VERDICT_NOT_ADMITTED` |

Rows 2 to 7 must not report `LLM_VERDICT_NOT_ADMITTED`. The published `policy_version` is `assurance-2` for `review_only` and `assurance-1` for `admit` (`types.py:445-446`); the test asserts both.

## 5. What each leaf is allowed to do, stated honestly

A group label makes no security claim. The claims below are per leaf, and each is limited to what the executing boundary enforces.

### 5.1 `general` (group `recon_auth`)

`general` stays the executable identity, with its 21 tools, its `legacy_full` prompt and its bytes. It is the default of `IntentTask.profile_id` and of `PlannedTask.profile_id` and it is stored in every archive.

| Claim in revision 1 | Status | What is true and enforced |
|---|---|---|
| "The worker writes request bytes for observation only" | **Withdrawn** | `http_send` takes a worker-supplied method and body and is `mutating=True` (`tools/builtin/common/http.py:285`); `browser_login` is `mutating=True` (`browser_login.py:1293`). An approved mutation is still a mutation. `http_request` is limited to GET, HEAD and OPTIONS (`http.py:204-206`), which constrains the request form and not what the server does with it. |
| "Nobody decides a verdict" | **Withdrawn** | `report_finding` is in the list, and the five `api_verify_*` tools can emit findings of their own (`api_checks.py:65-80`, `api_lifecycle.py:141-148`). |
| "Cannot run an active scanner" | **Narrowed** | Enforced: the ceiling holds no gate tool of any family and the contract names no host tool, so the loader refuses a `general.json` that adds `sqli_verify`, and `_task_tooling` never attaches `sqlmap_sqli_scan` or `pentest_oracle` to it. Not claimed: that its HTTP tools cannot send a payload. |
| "A state-changing request needs an approval" | **Kept as a consistency test, not as a non-mutation claim** | Every tool of the ceiling with `mutating=True` is in `PERMISSION_REQUEST_TOOLS`. |

The caller-supplied-tools override (`app.py:1847-1855`) stays for version 1 harnesses and is `tool_source` `caller_supplied` of the frozen selection.

A read-only reconnaissance leaf is **not** defined by this design. If one is needed, it is a new leaf with its own ID and contract (a ceiling without any `mutating=True` tool and without a tool that takes a worker-supplied body) and its own review. `general` is not renamed, split or aliased to get it.

### 5.2 The three `machine_oracle` leaves

The group shares a model tier. It does not share an authority, and the three leaves differ in who writes the request:

| Leaf | Requests the worker can author | Requests the host authors | Who decides the verdict |
|---|---|---|---|
| `pentest_oracle` | `http_request`: GET, HEAD or OPTIONS with a worker-supplied URL and headers | The oracle replay of one recorded baseline. Since `2310639` the operator may approve GET, POST or both (`run_plan.py:740-744`). GET pairs with a query location, POST with `json_body` or `form_body`; the host writes the test value into the recorded request and sends the recorded method. | The oracle, under host attestation |
| `sqli_proof` | `http_request` and `http_send` with worker-supplied URL, headers and body (`profiles/workers/sqli_proof.json`) | Host-planned probes of `sqli_plan` and `blind_sqli_plan`; the scan of `sqlmap_sqli_scan` when declared | `sqli_verify`, `blind_sqli_verify`, or the attested scan |
| `file_download_proof` | `http_request` | Host-planned probes of `file_download_plan` | `file_download_verify` |

Revision 1 said that in this group "the host authors every request". That is false for all three leaves and is withdrawn.

**The oracle is no longer read-only by construction.** With a POST approval, a `pentest_oracle` worker causes the host to send a recorded POST carrying a test value, which can change state on the target. What stays true and is enforced:

| Property | Enforced by | Check |
|---|---|---|
| One approval record per approved method, spent per call | `EXPERIMENT-ORACLE-GET` and `EXPERIMENT-ORACLE-POST` for tool `pentest_oracle` (`run_plan.py:365-376`); the adapter asks the guard for the recorded method | M1: a POST baseline is sent only under the POST approval; a GET approval is never spent by a POST replay, nor a scan approval by an oracle call |
| POST is refused beside the BOLA forward proxy | `run_plan.py:2123-2128` before any reviewer, process or directory; `Harness` at `app.py:1354-1360` | Existing tests of `cb89d71` pass unchanged |
| The worker's own public tool is limited to the methods GET, HEAD and OPTIONS | The contract ceiling is `http_request` alone, whose schema admits only those methods (`tools/builtin/common/http.py:58,222`); the loader refuses a file that adds `http_send` or `report_finding` | M3: the shipped file equals the fixture of 2.3 and lists neither tool. M4: a file that adds either fails to load, naming the file. These checks establish an allowed method set for the request the worker authors. They say nothing about what the server does with a GET, and nothing about the host's POST replay, which has its own rows above. |
| Host tools bound to the exact leaf, and at most one private host tool per worker | `binding.profile_id == profile.id` (`app.py:977-982`) and the new L3 check | M2: for each of the five leaves `general`, `pentest_oracle`, `sqli_proof`, `file_download_proof`, `xss_proof` and each of (scan declared, oracle declared, both, stored flow registered): `pentest_oracle` gets only its tool, `sqli_proof` only the scan, `xss_proof` only `xss_verify_stored_flow` and only from the run registry, the others none |
| A model cannot earn a verifier tier by naming the tool | Attestation is bound to the dispatched `ToolSpec` object, call, check and owned captures (4.5) | M7: a `sqli_proof` worker that names `pentest_oracle` gets an unknown-tool result and no attestation |
| An explicit `llm_admission` beside the oracle | Tied to the declaration `private_tools.pentest_oracle` (`run_plan.py:862-869`), not to a leaf or a group | M8: without it, `llm_admission_required` |

Two outcomes that revision 1 treated as one are separate, and acceptance evidence must show both: a refused oracle approval at start raises `ExperimentError("private pentest_oracle approval was not granted")` before a run ID or directory exists (`run_plan.py:2251-2257`); `ORACLE_NOT_APPROVED` is a recorded tool outcome of the adapter inside a running worker.

Observed and not changed here: the `pentest_oracle` `ToolSpec` declares `mutating=False` and `self_authorizing=True` (`tools/builtin/oracle/adapter.py:519-523`) although the host may now send POST. This design does not rely on that flag for any claim.

`test_tools_that_can_send_non_get_requests_are_gated` enumerates the names in the public profile lists (`tests/test_capability_consistency.py:392-410`). `pentest_oracle` is attached privately and is in no list, so that test does not exercise the oracle's POST path. The oracle's POST guard rests on two rows of the table above: the method-specific approval (M1, T6) and the refusal beside the forward proxy (`run_plan.py:2123-2130`, `app.py:1354-1360`). Both keep their own tests, and T18 is not cited as evidence for either.

Secret handling, artifact folders (`<run_dir>/sqlmap`, `<run_dir>/oracle/<worker_run_id>/<call_id>/`) and the rule that `coverage_checks` cannot be combined with the scan are untouched code paths.

### 5.3 `xss_proof` (group `browser_verify`)

No boundary changes. The leaf holds mutating tools and says so. It logs in only with an operator credential reference (`app.py:962-972`). This design adds the contract row: the file cannot lose one of its four verifiers or exceed its ceiling. The profile API already refuses to edit it today.

Since `8b76e65` the leaf also lists the host verifier `xss_verify_stored_flow`. Its write spends an operator approval record of the tool's own name, and its verdict counts only under host attestation (1.1). That commit has its own review, and this design changes nothing in it.

### 5.4 `bola_idor` (group `authz_logic`)

No boundary changes. The leaf holds mutating tools and says so. A cross-account POST goes only through the reviewed, operator-bound path. This design adds the contract row: the file cannot lose `bola_verify_case` or exceed its ceiling. The profile API already refuses to edit it today.

### 5.5 The four `evidence_review` leaves: two properties, one of them not claimed

Revision 1 called this profile "zero network". The review showed that a metadata check cannot prove that, and that a worker's input reaches its model provider even with an empty tool catalog. This revision separates two properties.

**E1: no target traffic from worker tools. Claimed and enforced.** No tool in the catalog of an `evidence_review` leaf can cause a request to the target or to any other host.

| Layer | Enforcement |
|---|---|
| Closed contract | `sqli_exposure`: a subset of `read_file`, `http_extract`, `http_compare`. The three document leaves: no public tool. No host tool. Default-deny: a tool added to the registry later cannot enter by omission. Loader and editor both enforce it (section 6). |
| Trusted origin of public tools | When `_task_tooling` builds a catalog for one of these leaves, every public `ToolSpec` must be the identical object the harness's own built-in factory registered for this run. The harness records those objects when it builds the run registry; the check is `is`, the idiom the loop already uses for attestation (`dispatched_spec is not trusted`, `loop/agent_loop.py`). A caller-supplied `ToolSpec` of the same name is refused, because a spec supplies its own handler and its own `url_params`, `mutating` and `self_authorizing` defaults (`types.py:243-255`). With `tool_source` `caller_supplied`, a worker for `sqli_exposure` is refused when its catalog is built (class B of 3.2: no model receives its input); the leaves without public tools are unaffected. The three flags are asserted as well, as a second line that is not relied on. |
| Trusted origin of private text tools | A private text spec cannot pass the identity check above: it is created inside `PrivateTextCatalog` for one task (`text_tools.py:121-130,136-152`) and is never registered by the public factory. Its origin is therefore defined separately. `_task_tooling` serves a private catalog only when all of these hold. (1) `_task_tooling` itself builds the catalog in this call, and its type is exactly `PrivateTextCatalog`. (2) Each manifest is taken by name from the snapshot view of the run's frozen selection (`app.py:944`), which holds the `TextTool` objects the loader parsed from `text_tools/`; no manifest comes from the task, the model or a caller argument. (3) Each manifest's `primitive` is the identical object in the code-owned table `text_tools.PRIMITIVES`, so the handler is a closure over repository code: a manifest configures an operation and never implements one. (4) The checks `PrivateTextCatalog` already makes pass: not mutating, no URL or path parameter, schema equal to the primitive's (`text_tools.py:140-149`). (5) The executor is the harness's scoped `DefaultToolExecutor` (`app.py:942-943`), which is what refuses a caller-supplied executor. (6) For a shipped leaf, the manifest ID is the one `LEAF_CONTRACTS` names. Condition 3 is checked by `_task_tooling` and not inside `PrivateTextCatalog`, whose constructor stays as it is: an existing test builds a catalog from a hand-made manifest to exercise the output check (`tests/test_private_text_tools.py:237-242`). |
| Scoped reads | `read_file`: only paths inside the policy's `allowed_paths` (`policy/rules.py:22-34`). `http_extract` and `http_compare`: this worker's stored transactions, or a labelled read-only reference to a transaction an earlier worker of the same run captured. Document leaves in pinned mode: only the inputs pinned by hash for the intent (`app.py:4727-4737`), exactly 1 or 2 by contract, with both comparison operands bound to those bytes. In supplied-text mode a document leaf reads no file and no capture; it sees the text of its task and nothing else (3.5). |
| No permission path | A permission request must map to an intent whose leaf provides the tool (`planner/iterative.py:2192-2207`). These leaves provide no permission tool. |

The custom private-tool contract is kept apart from the shipped one. A custom tool-free leaf with its own manifest, such as `tight_comparison` with `text_compare_tight` in `tests/test_private_text_tools.py`, stays valid under today's two-sided rule (the manifest's `eligible_profiles` and the profile's `private_tools`) and under conditions 1 to 5. A custom leaf may also be made eligible for the shipped manifest `text_compare_documents`, as `tests/test_private_text_tools.py:212-223` does; the loader rule of 6.1 restricts only which shipped leaves a manifest may name. It has no contract row, never runs in pinned mode, and claims neither E1 nor document provenance. Conditions 2 and 3 are what make a custom manifest safe to accept: it can choose a primitive, its options and its input limit, and nothing else.

What E1 does not say: a file inside `allowed_paths` is readable whether or not it is a capture of this run, so `read_file` output is not provenance-verified evidence; and E1 is about tools, not about the process.

**E2: process-level offline. Not claimed and not provided.** Every worker, including a tool-free one, sends its system prompt, its task and whatever its tools returned to the configured model provider (client built at `app.py:1365-1398`; chosen per leaf at `app.py:1920` and `:4713`, and on the direct path by the rule of 3.3). For an `evidence_review` leaf that content is captured evidence. E2 would need both of the following, and neither is part of this design:

1. Local inference: every model route the run can use resolves to an endpoint on the same host.
2. An egress boundary enforced outside the Python process (network namespace, container policy or firewall), verified by an observer outside the harness.

Provider traffic is therefore permitted for these leaves, and it goes to the route the effective config records for the leaf. That second half is a requirement on all three paths: a worker of a named leaf never sends its input to a model other than that leaf's resolved route (3.3, T22).

Consequences that are part of this design:

- Cards, UI labels and documents describe these leaves as "sends no request to the target". The words "offline" and "zero-network" are not used for them.
- Because a `group:evidence_review` key decides which provider receives evidence, group membership is code-owned (2.1) and the effective config records the resolved route of every leaf (7.4).
- Test T10 uses an observer that is independent of the harness proxy: a socket-level guard in the test process records every outbound connection attempt. The observed run is driven by an inert, in-process scripted model that opens no socket, so every recorded attempt is tool traffic and the expected count is zero. With a real provider the same observer would record the provider connection, which E2 permits; T10 does not run in that configuration and says nothing about it. A quiet harness proxy would show only that the proxy saw nothing.

## 6. Protection of definitions: loader, editor, migration

D4 is decided: code owns the ceilings, the required verifiers, the private-tool eligibility and the refusal behaviour; an editable file may only narrow what the code permits.

### 6.1 Loader (`worker_profiles.load_snapshot`)

Proposed checks, in addition to today's. Each failure is a `ValueError` that names the file and the rule, and the snapshot does not load, so no run starts on a half-valid catalog.

| Rule | Refused example |
|---|---|
| A file whose `id` is a group label | `evidence_review.json` created as a custom profile |
| A file whose `id` is a shipped leaf but whose name is not `<id>.json`, or two files with one ID (today's duplicate rule) | `my_oracle.json` with `"id": "pentest_oracle"` |
| A shipped leaf with `allowed_tools: null`, with a tool outside its ceiling, or without one of its required tools | `pentest_oracle.json` listing `http_send`; `sqli_proof.json` without `sqli_verify` |
| A shipped leaf whose `private_tools` differ from its contract | `document_summary.json` gaining `text_compare_documents` |
| A text tool manifest whose `eligible_profiles` names a shipped leaf that the contract does not pair with that tool | `compare_documents.json` listing `sqli_exposure` |
| A contract row whose `expected_family` disagrees with `VERIFIER_GATES`, or that combines credential-reference login with a host tool | A programming error, caught at import by a unit test and at load |

Private-tool eligibility therefore has three sides for a shipped leaf: the manifest's `eligible_profiles`, the profile's `private_tools` (both required today, `worker_profiles.py:212-221` and `app.py:945-950`) and the contract. A custom tool-free leaf keeps today's two-sided rule.

A missing shipped leaf file is not an error at load, as today, unless a text tool manifest still names it as eligible, which already fails the load (`worker_profiles.py:212-216`; 6.2 and 6.3). Selecting a missing leaf is an error (`unknown worker profile`). Tests that load a reduced root of valid definitions keep working; 10.3 names the fixtures that are not valid.

These checks run on loaded files. The `caller_supplied` override of `general` is applied later, per run, by `freeze_selection` (3.1), and is not a file.

### 6.2 Editor (`ui_jobs.py`)

Proposed. The two hand-written ID sets are replaced by values derived from `capability_policy`, so the editor and the loader cannot drift apart.

| Request | Today | Proposed |
|---|---|---|
| `PUT` on a shipped leaf | Refused for seven IDs; **accepted** for `pentest_oracle`, `sqli_exposure`, `file_download_proof`; 404 when the file is absent | Refused for all ten, whether or not the file exists: 409 `profile_in_use` (the existing code string) |
| `DELETE` on a shipped leaf | Refused for nine IDs; **accepted** for `pentest_oracle`; 404 when the file is absent | Refused for all ten, whether or not the file exists: 409 `profile_in_use` |
| `POST` creating a group label | Accepted | Refused: 409 `profile_reserved` (new code string) |
| `POST` creating a shipped leaf ID whose file is absent | Accepted when the catalog loads; 422 when a manifest still names the missing leaf | Refused: 409 `profile_reserved` |
| `POST` of a shipped leaf ID whose file exists | 409 `profile_exists` | 409 `profile_reserved` |
| `POST` or `PUT` of a custom leaf | Accepted after staged validation | Unchanged, including `allowed_tools: null`, which stays valid for version 1 runs |
| List response | `editable`, `deletable` | Adds `group` (a label or `null`) and `protected` (boolean). Existing keys keep their meaning. |

**Order of checks, and which answer wins.** Both service entry points evaluate in this order, and the first failure answers.

| Step | Check | Answer |
|---|---|---|
| 1 | ID and payload syntax (`ui_jobs.py:2780-2825`) | 400 `invalid_profile`, as today |
| 2 | The requested ID against `RESERVED_PROFILE_IDS`, from code alone, without reading the catalog | `PUT` or `DELETE` of a shipped leaf: 409 `profile_in_use`. `POST` of any reserved ID: 409 `profile_reserved`. |
| 3 | The catalog loads (`:2826-2830,2883-2887`) | 422 `invalid_worker_profiles` with the `collisions` list of 6.3 |
| 4 | Today's remaining checks: `profile_exists`, `profile_not_found`, text-tool use, staged validation | As today |

So **a 409 for a reserved ID takes precedence over the catalog-wide 422.** Whether an ID may be created, edited or deleted through the API is decided by code and must not depend on whether the files on disk currently load. A client must also not read a 422 as "repair the catalog and this request will work".

The case the re-review named: `document_comparison.json` is missing while a manifest under `text_tools/` still lists the leaf as eligible, so the catalog does not load (`worker_profiles.py:212-216`). `POST document_comparison` answers 409 `profile_reserved`. The list endpoint, and every request for an unreserved ID, answer 422 with the collision `eligible_profile_missing`. The remedy is to restore the shipped file from the release, outside the API.

Putting step 2 before step 3 changes three existing answers for shipped IDs: the last `POST` row, and the two "file is absent" cases of `PUT` and `DELETE` (10.3).

The service entry points `save_worker_profile` and `delete_worker_profile` carry the checks, so the three HTTP handlers that share them (`ui_jobs.py:4448,4526,4566`) and the Artex proxy routes are covered without relying on the UI.

Staging: today the candidate root copies `profiles/workers`, `skills` and `text_tools` (`ui_jobs.py:2857-2860`), while the loader also reads `prompts/` under the root when it exists (`worker_profiles.py:240`). Proposed: one constant, `worker_profiles.MANIFEST_INPUT_DIRS`, lists every directory the loader reads; the loader iterates it and the editor copies exactly it. A test adds a directory to the constant in a temporary root and asserts that the staged validation sees it.

### 6.3 Migration of an installation that already collides

A collision can exist before the upgrade: a custom profile named like a group, or a shipped leaf that was widened through the editor. Nothing is renamed, shadowed or repaired automatically.

| Found at load | Diagnostic (written by `run-plan check`, by the server at start, and returned by the profile API as 422 `invalid_worker_profiles` with a `collisions` list of IDs, file names and reason codes, never a path) | Operator's remedy |
|---|---|---|
| Custom profile whose ID is a group label | `profile id 'evidence_review' in evidence_review.json is reserved for a task-nature group (reserved_id)`, followed by the experiments and UI jobs that name it in `worker_profiles` or `worker_profile_provider_files` | Rename the file and its `id`, update the listed experiments and jobs, or delete the profile |
| Shipped leaf above its ceiling, unrestricted, or without a required tool | `pentest_oracle.json: tool 'http_send' is outside the code-owned ceiling of pentest_oracle (ceiling_exceeded)`; `required_tool_missing`; `unrestricted_shipped_leaf` | Restore the shipped file, and move the customization to a custom leaf under a new ID |
| Shipped leaf narrowed within its ceiling, required tools intact | Loads. `run-plan check` prints `narrowed_from_shipped` as information. | None needed |
| A text tool manifest names a shipped leaf whose file is missing | `compare_documents.json: eligible profile 'document_comparison' has no profile file (eligible_profile_missing)`, with the manifest's file name and the leaf ID | Restore the shipped leaf file from the release |

While a collision exists, no run starts and the profile API returns the diagnostic. This is deliberate: a run on a catalog with a preempted `evidence_review` or a widened oracle is the failure the review described.

## 7. Configuration, wire names and routing

### 7.1 One opt-in: `worker_catalog_version`

There is one taxonomy and one spelling of every leaf, so there is nothing to mix and no default to switch. New syntax is still gated, so that an old document can never change meaning.

| `$.worker_catalog_version` | Meaning |
|---|---|
| Absent | Version 1. Every rule of today applies unchanged, in every release. An omitted `worker_profiles` stays "unrestricted, all four families reserved" permanently. |
| `2` (integer) | Version 2. Enables `group:` provider keys and the explicit `scan_only` flag, requires an explicit selection, and applies the stricter rows of 4.2 and the version 2 rules for direct runs and document leaves (3.3, 3.5). |
| Anything else (`1`, `"2"`, `true`, `3`) | Refused: `$.worker_catalog_version: must be 2 when present`. One spelling per meaning. |

The value is persisted in the experiment JSON, which is also the stored form of a UI job, and in the effective config of the run. An older harness refuses a version 2 document, because its loader rejects unknown top-level fields (`run_plan.py`, "unknown field(s) ... (no silent ignore)"). The key is written to the effective config only when it is 2, so the effective config of a version 1 run keeps its bytes.

### 7.2 What stays stable, without exception

| Wire or stored name | Where | Change |
|---|---|---|
| `PLANNER_GUIDANCE_PROFILE`, `COVERAGE_REQUIRED_PROFILE` | `types.py:916-930` | None, in any phase. `types.py` is not edited by this design. |
| `planner_guidance_dispatchable`, `run_planner_guidance`, `undispatchable_coverage` | `types.py:939-1012` | None. They compare leaf IDs, and no two families share a leaf ID, so the raw membership check stays exact. |
| `SCAN_PROFILE_IDS`, `validate_scan_profiles`, `encode_scan_profiles`, `decode_scan_profiles`, the ordered `scan_profiles` metadata string, the completion check, the `sqli_exposure` companion | `scan_selection.py:12-83`, `run_plan.py:335-345` | None, apart from forwarding `prompt_assets` (3.1) |
| The legacy input key `scan_profiles` | `run_plan.py:822-826` | Version 1: unchanged. Version 2: refused (7.3). |
| `IntentTask`, `PlannedTask`, `PlannerDecision` fields and defaults | `types.py:1088-1128`, `planner/planning.py:407-415` | None |
| Tool names, approval references, check strings, reason codes, `host-verifier-1`, `assurance-1`, `assurance-2` | various | None |
| The ten profile files, every skill, every prompt file, every shipped experiment | repository | None |

### 7.3 Selection: examples for every shape

In version 1, a list without `general` is a scan-only run (`run_plan.py:335-345,1268-1277`); that inference is kept for version 1 and replaced by an explicit flag in version 2, where `scan_only` is required.

| # | Document | Result |
|---|---|---|
| 1 | No `worker_profiles`, no version | Version 1, mode `unrestricted`: every installed leaf, all four families reserved. Today's behaviour. |
| 2 | `"worker_profiles": ["general", "sqli_proof"]` | Version 1, mode `explicit`. Today's behaviour. |
| 3 | `"worker_profiles": ["xss_proof", "sqli_proof"]`, or the same list under the legacy key `scan_profiles` | Version 1, mode `scan_only`: metadata `scan_profiles=xss_proof,sqli_proof`, `sqli_exposure` joins. Today's behaviour. |
| 4 | `"worker_profiles": ["general", "my_custom"]` | Version 1, mode `explicit`, when `my_custom` is an installed custom leaf. Today's behaviour. |
| 5 | `"worker_profiles": ["my_custom"]` | Version 1: refused as today, `without general, contains an unsupported scan profile`. |
| 6 | `"worker_catalog_version": 2, "scan_only": false, "worker_profiles": ["general", "pentest_oracle", "sqli_proof"]` | Version 2, mode `explicit`. |
| 7 | `"worker_catalog_version": 2, "scan_only": true, "worker_profiles": ["xss_proof"]` | Version 2, mode `scan_only`. Same metadata string, completion rule and companion as row 3. |
| 8 | Version 2 without `worker_profiles`, or with `[]` | Refused: `$.worker_profiles: required and non-empty when worker_catalog_version is 2` |
| 9 | Version 2 without `scan_only` | Refused: `$.scan_only: required when worker_catalog_version is 2` |
| 10 | Version 2, `scan_only: false`, list without `general` | Refused: `must include general` (today's rule, `worker_profiles.py:425`), and the message adds `or set scan_only to true for a scan-only run` |
| 11 | Version 2, `scan_only: true`, list containing `general` or anything outside the four scan IDs | Refused: `$.worker_profiles: a scan-only run lists one to four of xss_proof, sqli_proof, bola_idor, file_download_proof` |
| 12 | Version 2 with the legacy key `scan_profiles` | Refused: `$.scan_profiles: legacy name; use worker_profiles with scan_only` |
| 13 | Version 1 with `scan_only`, or with a `group:` key | Refused: `requires worker_catalog_version 2` |
| 14 | Any version, a list naming a group label such as `machine_oracle` | Refused: `$.worker_profiles[i]: machine_oracle is a group label, not a worker profile; list its leaves: pentest_oracle, sqli_proof, file_download_proof` |
| 15 | Version 2, a list naming an unrestricted custom leaf | Refused: `my_custom is unrestricted (allowed_tools: null); a version 2 run needs closed definitions` |

A leaf with no public tool (`document_summary`, `capture_graph_review`, `document_comparison`) is a valid member of a selection in both versions and reserves nothing.

`run_plan` and `ui_jobs` call one shared function for these rules, `run_plan.preflight_selection` (3.2). A test feeds each row to both entry points and compares the outcome.

### 7.4 `worker_profile_provider_files`

A key has one of two typed forms. There is no alias, so one target never has two spellings.

| Key form | Target | Allowed in |
|---|---|---|
| `<leaf_id>` (matches `WORKER_PROFILE_ID_RE`) | That leaf. Today's meaning. | Versions 1 and 2 |
| `group:<label>` | Every selected leaf of that group that has no key of its own | Version 2 only |

A colon is not legal in a profile ID, so a typed key can never be read as a leaf, and an older harness refuses it as `invalid worker profile id` instead of ignoring it.

Example:

```json
"worker_catalog_version": 2,
"scan_only": false,
"worker_profiles": ["general", "pentest_oracle", "sqli_proof", "bola_idor"],
"worker_profile_provider_files": {
  "group:machine_oracle": "../providers/spark-vllm-27b.json",
  "sqli_proof": "../providers/basalt-qwen4.json",
  "group:authz_logic": "../providers/openai-gpt-6-luna.json"
}
```

Resolved routes: `pentest_oracle` uses the group file, `sqli_proof` its own file (a leaf key beside its group key is a legal override, not a duplicate), `bola_idor` the `authz_logic` file, `general` the worker default.

Validation order. Steps 1 to 5 read only the experiment document and the profile snapshot, and they run whether or not a CLI override will replace the map. No provider file is opened before step 6.

| Step | Check | Refusal |
|---|---|---|
| 1 | Literal duplicate JSON keys | Today's duplicate-key failure of the experiment reader |
| 2 | Object shape, at most 32 entries, `reporting_audit` reserved (`run_plan.py:1430-1451`) | Today's messages |
| 3 | Key syntax: a leaf ID, or `group:` followed by one of the five labels | `...provider_files.group:machine_oracles: unknown group; groups: ...`. A `group:` key in a version 1 document: `requires worker_catalog_version 2`. |
| 4 | A bare key equal to a group label | `...provider_files.machine_oracle: is a group label; write group:machine_oracle` (version 2) or `group routing requires worker_catalog_version 2` (version 1). It can never be a leaf, because group labels are reserved IDs. |
| 5 | Membership. Version 1: every leaf key is in the declared list (today's rule, `run_plan.py:1293-1297`) and exists in the snapshot (`:2162-2172`). Version 2: every leaf key is a leaf of the frozen selection, which in a scan-only run with `sqli_proof` includes the companion `sqli_exposure`; every group key reaches at least one such leaf. | `group:browser_verify routes no selected profile` |
| 6 | Resolution to a per-leaf map, then provider files are opened | Today's provider-file errors |

Examples:

| Document | Outcome |
|---|---|
| Version 1, selection omitted, `{"sqli_proof": "a.json"}` | Accepted as today: an omitted selection permits every installed leaf |
| Version 1, `["general", "sqli_proof"]`, `{"sqli_proof": "a.json"}` | Accepted as today |
| Version 1, `["general", "my_custom"]`, `{"my_custom": "a.json"}` | Accepted as today; a custom leaf is routed only by its own key |
| Version 1, `{"machine_oracle": "a.json"}` | Refused at step 4. Today it is refused as an unknown profile unless a custom profile of that name exists, which section 6 no longer allows. |
| Version 2, `{"group:machine_oracle": "a.json", "sqli_proof": "b.json"}` | Accepted: group default with a leaf override |
| Version 2, `{"group:machine_oracle": "a.json", "pentest_oracle": "a.json"}` | Accepted: the targets differ (a group default and a leaf), so naming one file twice is not a conflict |
| Version 2, `{"group:evidence_review": "a.json"}` with no `evidence_review` leaf in the frozen selection | Refused at step 5 |
| Version 2, `scan_only: true`, `["sqli_proof"]`, `{"group:evidence_review": "a.json"}` | Accepted: the key routes the companion `sqli_exposure` |
| Version 2, `{"group:recon": "a.json"}` | Refused at step 3: unknown group |

CLI overrides keep today's semantics (`run_plan.py:1725-1738,2173-2195`): `--worker-provider-file` or `--provider-file` replaces the whole map, the overridden entries are reported on standard error, and their files are not opened. One difference from today: the check that a key exists in the snapshot reads the resolved selections (`run_plan.py:2162-2172`), which hold no per-leaf entry for an overridden map (`:1726-1732`). Proposed: steps 1 to 5 run on the declaration in every case, so a malformed declaration is refused even when its files are ignored. This is a real break for one input: a version 1 document whose overridden map names an unknown leaf runs today and is refused after the change (10.3). A valid declaration whose provider file is missing or unreadable stays accepted under an override, because its files are still not opened. T15 tests the two cases separately.

After step 6 the harness sees a plain `Mapping[leaf_id, ModelConfig]`, exactly the type of `HarnessConfig.worker_profile_models` today. `config.py` and the two existing lookups by `profile_id` (`app.py:1920,4713`) do not change, the direct path gains the same lookup (3.3), and no group value reaches the harness. The effective config keeps the operator's keys as written and adds `resolved_worker_routes` (leaf, source key, file name) in a version 2 run. When the writer was itself given a model to inject (`run_plan`'s test-only `model` parameter, `run_plan.py:2086`), each entry has the source `injected_model` and no file name, so the record never names a provider that received nothing; an injected model beside a distinct per-leaf route does not reach this point, because the constructor refuses it (3.3).

Two keys do not imply two clients: the harness pools model clients by `ModelConfig` (`app.py:1390-1398`), so two routes with an equal configuration share one. Test M6 therefore checks, for each selected leaf, the effective configuration its worker uses, and that the credential of one route is never sent on another route. It does not count clients.

**The raw routing key is kept beside each resolved route.** Resolution must not lose which declaration produced a route, because one existing check is made on the declaration. At a UI start without a one-time key, a leaf's client may use a cached catalog credential only when its declared route, as written, is a plain catalog file. `_declared_routes` records the raw values under `profile:<raw key>` (`ui_jobs.py:2477-2480`), and `_declared_key_for` walks the raw value without resolving aliases (`:2483-2500`). The start loop then asks for `profile:<resolved leaf id>` (`:3102-3113`). With `"group:machine_oracle": "../providers/a.json"` the declaration is stored under `profile:group:machine_oracle`, the lookup for `profile:pentest_oracle` finds nothing, and a stored version 2 job would start its oracle worker without the cached credential.

Proposed: `ProviderSelections` gains `worker_profile_sources`, a mapping from each resolved leaf ID to the raw key that routed it: the leaf ID itself for a leaf key, `group:<label>` for a group default. `worker_profiles` keeps its shape `{leaf_id: ("config", path)}` (`run_plan.py:1737,1748-1750`), so its other readers do not change. The start loop looks up `declared["profile:" + worker_profile_sources[leaf_id]]`. `_declared_routes` and `_declared_key_for` are not changed, so the rule stays what it is today: the credential is judged by the declared route, an alias or an external route gets no cached key, and the declared route must still resolve to the selected file. The same mapping feeds `resolved_worker_routes` in the effective config. In a version 1 document every source equals its leaf ID, and the lookup is the one made today.

T15 starts a stored version 2 job that routes `pentest_oracle` and `file_download_proof` by `group:machine_oracle` and `sqli_proof` by its own key, with a distinct cached credential per provider. Each worker's client must carry the credential of its declared route; a group key whose value is an alias must give no cached key to any leaf it routes; and no credential may appear on another route.

The Artex job field `worker_profile_provider_ids` stays leaf-only (`ui_jobs.py:780-799`). The summary of a version 2 job lists its leaf keys there and shows its group keys only in the diagnostic view of section 9.

### 7.5 `llm_admission`

D9 is decided: the requirement for an explicit `llm_admission` stays tied to the declaration of `private_tools.pentest_oracle`, in both versions. Extending it to runs that declare `sqlmap_sqli_scan` would change existing SQLi experiments and is a separately versioned public-policy change, not part of this design.

## 8. Encoding at every boundary

This design adds **no field** to `IntentTask`, `PlannedTask`, `PlannerDecision`, any event payload, any finding or the assurance policy. That is what keeps recursive dataclass serialization (`types.py:604-621`) from emitting a new key anywhere. The in-memory `CapabilitySnapshot` view gains `catalog_version` (3.1); it is not written to any store. The matrix states the encoding per boundary; "v1" is a run without `worker_catalog_version`.

| Boundary | Writer and reader | New v1 run after the change | Version 2 run | Old archive read after the change |
|---|---|---|---|---|
| Planner schema and first message | Planner builds; model reads | Byte-identical to today. BOLA fixture and its nine SHA pins unchanged. | The same schema; each card in `x-available_profiles` additionally carries `"group": "<label>"` when its leaf has one. The `profile_id` enum is the sorted leaf IDs, as today. | n/a |
| Planner decision JSON (model output, `decision_to_json`, revalidation) | Model writes; `planner/iterative.py:2239-2261,2391-2412` parse and reserialize | Unchanged keys. `profile_id` is a leaf ID. | Identical to v1. No `group` or `capability` key is accepted; the schema's `additionalProperties: false` refuses one. | n/a |
| One-shot plan JSON (`PlannedTask`) | Planner or operator writes; `planner/planning.py` parses | Unchanged separate contract: required `tools`, optional `profile_id` defaulting to `general` | Identical; plus the two refusals of 3.3 and 3.5 (`pentest_oracle`, document leaves) | A stored plan is refused on a changed file digest and revalidated against the run's selection, both as today |
| Run state and exchange audit | Engine writes (`engine/run_state.py:375-389,825`, `model/exchanges.py:202-210`) | Unchanged | Identical to v1 | n/a |
| Events (`run.sqlite3`, JSONL) | Engine writes (`engine/runtime.py:2288-2299` and others) | Unchanged. The scheduled event's `profile_id`, the permission purpose (`:1818`) and the repeated-action key (`:2827`) carry the leaf ID, so two siblings of one group stay distinguishable to a reviewer and to the no-progress check. | Identical to v1. No event type or key is added. | Stored strings are shown as stored |
| Effective config in the run folder | `run_plan` writes; operators and the UI read | Byte-identical for the same inputs | Adds `worker_catalog_version`, `scan_only`, `selection.mode`, `selection.tool_source`, `selection.selection_digest`, `resolved_worker_routes` | Read as stored |
| Live API result (`server/api.py:245,1168-1175`) | Server serializes result objects | Unchanged keys | Identical to v1 | n/a |
| Published revision JSON and Markdown | Reporter and exporter write (`report/reporter.py:661-673,2275`, `report/exporter.py:169,503-514`) | Unchanged keys; `assurance_policy` has the same fields and, for the same selection, the same values | Identical shape. `reserved_families` follows 4.2. | `RunDB.report` returns the selected revision's original bytes (`run_db.py:1958-1976`). They are never rewritten. |
| Rehydration and re-export of an archive | `RunDB.result` with `_decode_public_run_result` (`run_db.py:1978`, `:1123`), and the exporter (`report/exporter.py:1107,1152`) | n/a | n/a | The decoder passes only stored fields; because no dataclass gained a field, a rehydrated value re-renders without a new key. Tested separately from the byte comparison (T16). |
| Display of a historical `profile_id` | `report/summary.py:112-131`, `report/assessment_source.py:158-171`, Artex | Unchanged | Unchanged | The stored string is shown. A group heading in the UI is derived from today's table, labelled as the current catalog label, and absent for an ID the table does not know. |
| Authority of an archived task | nobody | n/a | n/a | Never inferred from today's profile files. Historical policy is read from the selected revision's `assurance_policy`. An archive read restores no executable worker. |

Encoding of the one new input key: absent means version 1; `2` means version 2; any other value is refused at load and is never written. `scan_only` is absent in version 1 and a required boolean in version 2.

The archive test follows the repository rule for restore contracts: an independently captured, closed `run.sqlite3` written by the code **before** the change is copied apart from its folder and reopened; the selected revision's JSON and Markdown bytes and its evidence references are compared with values kept when the archive was captured. Rehydration and export are asserted in separate cases. Agreement between two functions that read the same database is not evidence.

## 9. Artex UI

The UI is not untouched. It needs one fix and one guard, and it keeps working on every shape it supports today because the leaf IDs it compares (`artex-web/src/lib/scan-profiles.ts:34-37,110-129`, `job-sheet.ts:322-327,358-367,407`, the document-provider hint) do not change.

| Topic | Today | Proposed |
|---|---|---|
| Prompt layer enum | `PROMPT_LAYER_IDS` lacks `oracle_live` (`worker-profiles.ts:11-19`), which the backend's `LAYER_ORDER` has (`prompts.py:124-133`) and `pentest_oracle.json` uses. One unknown layer makes `parseWorkerProfile` return `null`, and one `null` rejects the whole list (`:76-81,125-130`). The profile page can therefore fail to open on the shipped catalog. | Add `oracle_live`. A contract test compares the frontend list with `LAYER_ORDER` exported by the backend. A profile the client cannot parse becomes a read-only row marked unsupported instead of rejecting the list. |
| Profile list | `editable`, `deletable` | Shows `group` and `protected` from the response; groups leaves under the five headings; the tool union shown under a heading is display only (L4). The backend refuses protected edits whatever the client sends (6.2). |
| Job scope the editor can represent | `unrestricted`, `scan`, and a read-only `explicit` list that an edit omits so the server keeps the stored value (`scan-profiles.ts:17-32,87-98`) | The same three shapes for version 1 documents. **Lossless untouched save**, which does not hold today for a scan-only list or for model routes: section 9.1. |
| A stored version 2 job | Not possible today | **Read-only until UI support lands.** The server adds `edit_guards.catalog` = `{"version": 2, "reason": "catalog_v2_unsupported"}` and refuses an update with 409 `job_catalog_unrepresentable`, leaving the file untouched. This follows the existing guards `job_route_unrepresentable` and `job_scope_unrepresentable` (`ui_jobs.py:1146-1175,1434-1438`). The UI shows the job without an edit form. Starting the job is allowed and goes through the shared validation of 7.3. |
| Diagnostic view of a version 2 job | n/a | For each `group:` key: the label, the selected leaves it routes, and the leaves of the group that have their own key or are not selected. For each leaf: its group and its resolved route. This shows that a group key names several leaves and which of them it reaches in this job. |
| Creating a version 2 job in the UI | n/a | Not offered until the form supports it. A create payload with `worker_catalog_version` is refused with the same 409. |

Support for editing version 2 jobs in Artex is a later, separately reviewed change. Until then the contract is: version 1 shapes round-trip without loss, and version 2 shapes are served read-only with an explicit reason.

### 9.1 Lossless save of an untouched version 1 job

Revision 2 promised a lossless round trip and described the scope editor as unchanged. The promise fails today in three ways for a job that the operator opens and saves without changing its scope or its routes (1.7):

1. A scan-only list is re-sent as `worker_profiles` in catalog order. A stored legacy key `scan_profiles` is replaced, and a stored order such as `["sqli_proof", "xss_proof"]` is rewritten, which changes the ordered `scan_profiles` metadata string of later runs.
2. Each model route is rebuilt from its provider ID, so a valid alternative spelling of the same catalog file is replaced by the canonical one.
3. The per-leaf route map is re-sorted.
4. An explicitly empty per-leaf route map, `"worker_profile_provider_files": {}`, is dropped. The reader accepts it (`run_plan.py:1430-1452` at `338a99d`), the form sends no `worker_profile_provider_ids` when no row has a value (`artex-web/src/lib/job-sheet.ts:338-343`), and the writer writes the raw field only for a non-empty map (`ui_jobs.py:1595-1599`). The run does not change, because an omitted map and an empty one resolve to the same routes; the key presence that this section promises does. The third review found this case.

| Who | Change |
|---|---|
| Form helper `buildWorkerScopeFields` (`artex-web/src/lib/scan-profiles.ts:87-98`) | For a stored scan-only list, an edit sends a scope field only when the selected set differs from the stored set. An unchanged selection sends neither `worker_profiles` nor `scan_profiles`, and the server keeps the stored raw section with its key and its order (`ui_jobs.py:1771-1776`). Ticking a box and unticking it again is not a change. A changed selection is sent as `worker_profiles` in catalog order, as today; that is an edit, and rewriting the key is its documented effect. An explicit list and an untouched omitted scope are omitted as today (`:95-96`). |
| Save path `buildJobSavePayload` (`artex-web/src/lib/job-sheet.ts:250`, call at `:320-326`) | The call is kept. `effectiveWorkerProfiles` returns the stored list for an omitted field, so the guidance, SQLMap and XSS rules that read it (`:327-329,357-359,407`) see the stored list. The acceptance test drives this function, not the helper alone. |
| Server merge (`ui_jobs._save_job_locked`, `ui_jobs.py:1587-1599`, and `_merge_judge_provider`) | Route fields keep the stored spelling when nothing changed. For `provider_file`, `planner_provider_file`, `worker_provider_file`, the judge route and each entry of `worker_profile_provider_files`: when the stored value has no route issue (`_route_issue`, `:1019-1060`) and resolves to the same catalog file as the provider ID in the payload, the stored string is written back unchanged. The stored key order of `worker_profile_provider_files` is kept for the keys that remain, and a new key is appended. A different provider ID, or a stored value with a route issue, is handled as today: rewritten, or refused by the edit guard. **Empty versus omitted** is decided by the table below. |

The client sends provider IDs and cannot know the stored spelling. That is why the route half of the fix is on the server and the scope half is in the form helper.

Empty versus omitted `worker_profile_provider_files`. The form is not changed: `buildJobSavePayload` keeps omitting `worker_profile_provider_ids` when no row has a value (`job-sheet.ts:338-343`). The server decides at `ui_jobs.py:1595-1599` from the stored raw document and the resolved payload map:

| Stored raw value | Payload entries after empty values are removed | Written | Why |
|---|---|---|---|
| Key omitted | None | Key omitted | Untouched, as today |
| `{}` | None | `"worker_profile_provider_files": {}` | Untouched. An empty stored map has no row an operator could have cleared, so a payload without entries can only be the untouched form. Today the key is dropped. |
| A non-empty map | None | Key omitted | An edit: the operator cleared every row. Today's result, unchanged. |
| Key omitted, or `{}` | One or more | The resolved map | An edit, as today |
| A non-empty map | One or more | The map, under the spelling and key-order rule above | As above |

The second row applies only to a stored value that is exactly an empty JSON object. Any other stored shape that is not a non-empty object of strings is a route issue and follows the existing edit guard.

Acceptance (T20) runs through the real handlers and the real form helper. For each stored job below: `GET` the job, build the payload from the untouched form state, `PUT` it, and reread the raw file.

| Stored job | Expected after the untouched save |
|---|---|
| `"scan_profiles": ["sqli_proof", "xss_proof"]`: the legacy key, in the reverse of catalog order | The same key and the same ordered list; no `worker_profiles` key |
| `"worker_profiles": ["file_download_proof", "bola_idor", "xss_proof"]`: scan-only, in a non-default order | The same ordered list |
| `worker_profiles` omitted | Still omitted |
| `"worker_profiles": ["general", "sqli_proof", "document_summary"]`: explicit, read-only in the form | The same ordered list |
| `"worker_provider_file": "./../providers/luna.json"` and `"worker_profile_provider_files": {"sqli_proof": "../providers/./basalt.json", "bola_idor": "../providers/luna.json"}`: alternative spellings of catalog files, with keys not in sorted order | The same strings and the same key order |
| `"worker_profile_provider_files": {}`: explicitly empty | The key is present and its value is `{}` |
| `worker_profile_provider_files` omitted | Still omitted. This row is the pair of the one above: a writer that always emitted `{}` would fail it. |

For every case the test compares the raw JSON values of the scope and route keys before and after, including key presence and key order, and it decodes the `scan_profiles` metadata that a start would produce from both documents. As a precondition it asserts that `_route_issue` accepts each stored spelling, so that the last row tests a valid alternative and not a refused one. A paired case changes one checkbox and one provider and asserts that exactly those fields change. Whole-file bytes are not promised equal: the save re-serializes the document and rewrites the sections the form owns.

## 10. Change list, behaviour changes and architecture

### 10.1 Files

| File | Change |
|---|---|
| `src/base_harness/capability_policy.py` (new, standard library only) | Gate tables, host verifier bindings, `VerifierRequirements`, `VERIFIER_TOOLS`, `LEAF_CONTRACTS`, `TASK_NATURE_GROUPS`, `RESERVED_PROFILE_IDS` |
| `src/base_harness/worker_profiles.py` | Imports and re-exports the moved names; contract and reserved-ID checks in `load_snapshot`; `MANIFEST_INPUT_DIRS`; `FrozenSelection` and `freeze_selection`; the in-memory `CapabilitySnapshot.catalog_version`; `planner_profile_field` adds `group` to cards for a version 2 selection only. `verifier_requirements` stays as the function `freeze_selection` calls. |
| `src/base_harness/verdict_tiers.py` | Imports the gate tables from `capability_policy`; re-exports `VERIFIER_TOOLS`. No logic change. |
| `src/base_harness/scan_selection.py` | `scoped_snapshot` forwards `prompt_assets` and `catalog_version` |
| `src/base_harness/run_plan.py` | `worker_catalog_version`, `scan_only`, typed provider keys and their validation order, resolved routes, `ProviderSelections.worker_profile_sources`, effective config, `preflight_selection` before the approval prompts, collision diagnostics in `run-plan check` |
| `src/base_harness/app.py` | `Harness.admit`, and no `FrozenSelection` attribute on the harness; `run(profile_id=...)` with the leaf's catalog, route and prompt on both branches, and its refusals; the union branch removed; `run_iterative` admits before the run directory; `create_manager` supplies `admit` and a three-argument factory; `_build_engine` takes the selection and stops applying scan metadata itself; both policy consumers read the frozen requirements; `_task_tooling` keeps its parameters, reads attachment rules from the contract and checks L3 and both trusted-origin rules; `_profile_instructions` hashes and parses one buffer; the worker checks document arity; the version 2 one-shot refusals |
| `src/base_harness/engine/manager.py` | `start_run` calls `admit` before it allocates and accepts `proposed`; the run entry stores the selection; the factory is called with it. Without an `admit` callback the manager behaves as today. |
| `src/base_harness/engine/runtime.py` | Input arity read from the contract (the same values as the literal table at `:1667,2211`); in a version 2 run a document intent without inputs is skipped with `input_unavailable` |
| `src/base_harness/tools/adapters/skill.py` | `SkillDefinition.from_bytes`; `from_file` becomes one read followed by `from_bytes` |
| `src/base_harness/ui_jobs.py` | Protected sets derived from `capability_policy`; `profile_reserved` and the order of checks of 6.2; staging by `MANIFEST_INPUT_DIRS`; `group` and `protected` in the list response; the version 2 edit guard; `preflight_selection` before the start authorizer and the approval prompts; the cached-credential lookup by raw routing key; stored route spellings kept on save (9.1); the `collisions` diagnostic |
| `artex-web/src/lib/scan-profiles.ts` | `buildWorkerScopeFields` omits the scope field for an unchanged scan-only selection (9.1) |
| `artex-web/src/lib/job-sheet.ts` | The save path `buildJobSavePayload` (`:250`): its call of `buildWorkerScopeFields` (`:320-326`) and the rules that read the effective list keep working with an omitted scope field; read-only handling of a version 2 job |
| `artex-web/src/lib/worker-profiles.ts` | `oracle_live`; a profile that cannot be parsed becomes a read-only row |
| `artex-web/src/lib/harness-jobs.ts`, the profile and job views | `group` and `protected` display; the diagnostic view of a version 2 job |
| `tests/test_architecture.py` | `SHARED` gains `capability_policy` |
| `tests/test_profile_gated_verifiers.py` | The direct-run cases at `:233,249`, which pin the union, are rewritten for the single-leaf rule. The first call at `:354` passes `profile_id="general"` and keeps its guarantee that a removed profile fails before a proxy opens. The refresh test at `:300-328` replaces its widened `general` by a contract-valid refreshed definition and keeps its refresh assertion. |
| `tests/test_ui_worker_profiles.py` | The fixtures at `:33-38,82-84` (an unrestricted `general`, an empty `bola_idor`) are replaced by contract-valid definitions; the CRUD assertions stay |
| `artex-web/src/lib/job-sheet.test.mjs` and the scope helper's tests | The untouched-save cases of 9.1 |
| `docs/runtime/general-worker-profile.md`, `README.md`, `experiments/README.md` | Groups, contracts, version 2 syntax, the two document modes, and what was and was not verified |

Not changed: `types.py`, `config.py`, `prompts.py`, `text_tools.py`, `planner/iterative.py`, `planner/planning.py`, `loop/agent_loop.py`, `run_db.py`, `report/`, `server/`, the oracle, sqlmap and stored-flow tools, settlement and publication, every file under `profiles/`, `skills/`, `prompts/`, `text_tools/` and `experiments/`, and `tests/test_private_text_tools.py`.

### 10.2 Architecture edges

Baseline, reproduced by the review with CPython 3.12.14 in the repository environment (`PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest tests/test_architecture.py -q --tb=line -p no:cacheprovider`) and again in the commit messages of `2310639` and `cb89d71`: **6 failures and 28 disallowed edges**. The exact edge set is the table in the review's "Architecture boundary check" (`engine/runtime.py` and the two planner files to `bola_coverage`, `coverage`, `scan_selection`; the `tools` files to `bola_post_gate`, `bola_read_gate`, `bola_coverage`, `policy`; `traffic/proxy.py`; `run_db.py` to `report`).

Criterion: with `SHARED` extended by exactly one name, **the set of disallowed edges after the change is a subset of those 28, and the same six tests fail for the same reasons or fewer.** `capability_policy` imports nothing from the package, so `test_shared_contracts_do_not_depend_on_modules[capability_policy]` passes by construction, and `types` gains no import, so `test_types_import_does_not_pull_config` is unaffected. The architecture test is not a cycle detector; T19 covers import order separately. `engine/manager.py` stores the selection as an opaque object and gains no import. `Harness.admit` lives in `app.py`, which already imports `scan_selection` and `worker_profiles`; `worker_profiles` does not import `scan_selection`. Neither adds an edge. The implementation PR records both edge sets, measured with the same interpreter. Pytest stops at the first illegal file of a module, so the PR compares edge sets and does not rely on the failure count. Repairing the 28 existing edges is out of scope.

### 10.3 Intended behaviour changes for version 1 inputs

Everything else in a version 1 run is meant to be byte-identical. The list is meant to be complete: an observable version 1 difference that is not on it is a defect of the implementation, and acceptance criterion 3 of section 11 checks the list, not a count. Each entry is a fail-closed tightening or a repair, and each has a test. Entries marked "new" were missing from revision 2's list of six or follow from a revision 3 change.

| # | Change | Who is affected | Test |
|---|---|---|---|
| 1 | A direct `Harness.run` with an explicit selection of several leaves and no `profile_id` is refused (`direct_run_leaf_ambiguous`) instead of running one worker with the union of their tools. | Programmatic callers. `tests/test_profile_gated_verifiers.py:233,249` for their multi-leaf parameters, and the first call at `:354` for both proxy values. `run_worker.py:92` builds its harness without a selection and is unaffected. | T4 |
| 2 (new) | A direct run under a named leaf (the only selected leaf of a harness with built-in tools, or the new `profile_id` argument) uses that leaf's effective model route and prompt instead of the default model and the harness prompt, and records the capability digest in its run log. For a selection of `general` alone the prompt bytes are unchanged, and the model changes only when `general` has its own route and no model is injected; with an injected model the recipient stays the injected client (3.3). **Zero budget:** when the harness's `max_tool_calls` is 0, the catalog of a named direct leaf is empty (3.4, step 1). At `338a99d` an explicit single-leaf selection, for example `general` alone, builds its catalog without reading the budget (`app.py:1635-1646,1668-1671`), and the loop records the catalog's names in the `tools` field of its run-start event (`loop/agent_loop.py:282`). After the change that field is `[]` and the model is offered no tool, where today it lists the leaf's tools and the loop's limit prevents every call. The legacy unnamed direct run (no selection, or caller-supplied tools) is a separate case and does not change: it keeps its whole catalog at zero budget and is under "not on the list" below. The refusals `direct_run_leaf_unknown`, `direct_run_leaf_unsupported` and `direct_run_leaf_needs_builtin_tools` can occur only with the new argument, or for a single selected leaf that the direct path cannot serve. | Programmatic callers with an explicit single-leaf selection | T4, T22 |
| 3 | The catalog no longer loads, for the whole installation and therefore also for jobs that select other leaves, when a shipped leaf is above its ceiling, unrestricted, without a required tool, or has private tools other than its contract's. | Installations that edited a shipped file (6.3). The fixtures of `tests/test_ui_worker_profiles.py:33-38,82-84` and the refresh test at `tests/test_profile_gated_verifiers.py:310-328` (10.1). | T12, T14 |
| 4 (new) | The catalog also no longer loads for a file whose `id` is a shipped leaf under another file name, or for a text tool manifest that pairs a shipped leaf with a tool its contract does not name (6.1). | Installations with such files | T12 |
| 5 | A profile whose ID is a group label no longer loads, even when no job selects it, and such an ID cannot be created. A bare group label as a selected ID or as a provider key is refused with the new message (7.3 row 14, 7.4 step 4). | Installations with a custom profile of that name. The diagnostic lists the experiments and UI jobs that select it or route it (6.3). | T12, T14, T15 |
| 6 | Profile API: `pentest_oracle`, `sqli_exposure` and `file_download_proof` can no longer be edited, and `pentest_oracle` can no longer be deleted. | UI and API users | T13 |
| 7 (new) | Profile API change record. New code `profile_reserved`. `POST` of an existing shipped ID answers `profile_reserved` instead of `profile_exists` (both 409). `PUT` or `DELETE` of a shipped ID whose file is absent answers 409 `profile_in_use` instead of 404. A request for a reserved ID answers its 409 even when the catalog does not load (today 422). The list response gains `group` and `protected`. The 422 body gains `collisions`. | API clients | T13 |
| 8 (new) | The editor's staged validation reads the same directories as the loader, including `prompts/` under the root when it exists (6.2). A candidate that validated only because the staged copy fell back to the packaged prompts is now judged against the root's own prompts. | Installations with a `prompts/` directory under the capability root | T13 |
| 9 | A scan-only run verifies skill bytes against the snapshot, like every other run. In every run the verified bytes are the parsed bytes. | A run whose skill file changes after the snapshot fails closed | T17 |
| 10 | An overridden provider map is still validated as a declaration. An unknown leaf key, ignored today under `--worker-provider-file` or `--provider-file` (`run_plan.py:1725-1732,2162-2172`), is refused. A valid declaration that names a missing provider file stays accepted under an override. | CLI users with a stale overridden map | T15 |
| 11 (new) | With caller-supplied tools, a worker for `sqli_exposure` is refused when its catalog is built (5.5). Today it runs with whatever the caller registered under the three names (`app.py:2924-2932`). | Programmatic callers and tests that run `sqli_exposure` on a harness with caller-supplied tools | T10 |
| 12 (new) | Selection errors surface earlier. Managed run: `start_run` raises before the run is registered, where today the run fails on its own thread after its directory, ledger and database exist. `run_iterative`: a scan-metadata error is raised before the run directory, where today it leaves a directory and a database. UI start: a selection error is answered before the start authorizer and the approval prompts, where today it comes after them. | Callers that observe when and how a bad selection fails. An operator is no longer asked to approve a start that is then refused for its selection. | T23 |
| 13 (new) | Artex: an untouched save keeps the scope key, the list order, the route spellings, the route key order and an explicitly empty `worker_profile_provider_files` map (9.1). Today it rewrites the first four and drops the fifth. | Operators; a job saved after the change keeps its declarations | T20 |

Not on the list, because they are not changes:

- **Revalidation of a stored one-shot plan against the run's selection.** It is today's behaviour (`app.py:1879-1899`, `planner/planning.py:758,788-792`). Revision 2 listed it in error.
- **Unpinned document work.** Version 1 keeps it on both paths (3.5, D10), so `tests/test_private_text_tools.py` passes unchanged.
- **Reserved families for caller-supplied tools with scan metadata.** Row 2c of 4.2 keeps today's result.
- **Zero-budget behaviour** on the iterative and one-shot paths, and of the legacy unnamed direct run, which keeps its whole catalog (3.4). The named direct leaf at zero budget is a change and is in entry 2.
- **The recipient under an injected model in version 1.** The injected client serves every leaf today and after the change (3.3). The version 2 refusal `injected_model_route_conflict` is new syntax, not a version 1 change.
- **The permission-denial path's input requirement.** An unpinned document intent is skipped there with `input_unavailable` today and after the change (3.5).
- **`RunManager` with a caller's own factory.** Without an `admit` callback it behaves as today (3.2).
- **`xss_verify_stored_flow`.** It arrived with `8b76e65`, not with this design.

### 10.4 Phases

| Phase | Content | Review |
|---|---|---|
| 1 | `capability_policy`, loader and editor protection with the order of checks of 6.2, migration diagnostics, the per-run frozen selection and admission (3.2), the four entry points including the direct run's route and prompt (3.3), the reporting contract (4.3), both skill-byte fixes, the pinned-mode arity checks (3.5), the Artex layer fix, tolerant list and lossless untouched save (9.1). No new input syntax. | Own implementation review |
| 2 | `worker_catalog_version: 2`: `scan_only`, `group:` keys with `worker_profile_sources` and the cached-credential lookup (7.4), the stricter rows of 4.2, the version 2 document and direct-run rules (3.3, 3.5), the card `group` key, the Artex read-only guard and diagnostic view | Own implementation review; does not start on the approval of phase 1 |
| Later, each with its own design | A new leaf; Artex editing of version 2 jobs; skill fragments; a read-only reconnaissance leaf; any E2 deployment profile | Separate |

There is no phase that renames a leaf, migrates a shipped experiment, changes a default or retires a legacy file.

## 11. Tests and acceptance

Expected values come from the files at `cb89d71` where those files are unchanged at the implementation base `338a99d`, from the files at `338a99d` where they differ (T2 names the one case), from the captured fixture of 2.3 and from values kept at input time, not from the new code. Every refusal is paired with an acceptance. A scripted model shows assembly and validation only; no test here is evidence about a real provider.

| # | Contract | Owner | Cases | Expected |
|---|---|---|---|---|
| T1 | Shipped leaves equal their recorded definition | `capability_policy`, `worker_profiles` | Ten leaves against `tests/fixtures/worker_leaves_base.json` (2.3) | Same ordered tools, private tools, layers, skill paths and file digest; each contract ceiling equals the file's list; each required set equals the file's gate tools; only `xss_proof.json` differs from `cb89d71`, by one appended tool |
| T2 | A version 1 run sends the same worker bytes as before | `app` | One intent per leaf, scripted model, controlled boundary text. For each leaf the test first hashes that leaf's input files (profile JSON, prompt layers, skills) and compares them with the hashes kept with its capture. | The system message and the first user message equal captured bytes, per leaf, from the commit that fixes that leaf's inputs. **Implementation base: `338a99d`.** The nine leaves other than `xss_proof` keep the capture from `cb89d71`; this is valid because their input bytes are identical at `cb89d71` and at `338a99d`, which the input-hash comparison asserts instead of assuming. **`xss_proof` is captured from `338a99d`**: its profile gained one tool in `8b76e65`, and the trimmed body of `skills/xss-prove/SKILL.md`, which feeds its system prompt (`app.py:748-760,806-815` at `338a99d`), grew from 18,852 bytes at `cb89d71` to 20,939 at `338a99d` through `8b76e65` and `338a99d`. A capture of that leaf from `cb89d71` would fail before any implementation change. An input hash that does not match its capture fails the test as a stale baseline, separately from a byte difference in a message. No field is masked. |
| T3 | Pinned legacy tests | planner, app | `test_bola_route_message_fixtures.py`, `test_prompts.py`, `test_oracle_*.py`, `test_worker_prompt_layers.py`, `test_experiment.py`, `test_private_text_tools.py` | Pass with no edit to the tests, fixtures, nine SHA pins or documented fixture exceptions |
| T4 | One leaf per worker at every entry point (L1, L2) | `app` | The rows of 3.3: a direct run in each mode with and without `profile_id`, on the plain and on the forward-proxy branch, including an unknown and an unsupported leaf and a named leaf with caller-supplied tools; one-shot; iterative; private text; zero budget per path (3.4) | The catalog equals the named leaf's tools exactly, and an optional host verifier is absent on the direct path. A class A refusal carries its code and created none of the resources 3.2 lists for that entry. A class B refusal leaves the run in place, is recorded in its archive, and no worker ran for it. |
| T5 | Host tools bound to their leaf (L3, M2) | `app` | Five leaves (`general`, `pentest_oracle`, `sqli_proof`, `file_download_proof`, `xss_proof`) × (scan declared, oracle declared, both, stored flow registered) | As in 5.2 and L3. `xss_verify_stored_flow` appears only in an `xss_proof` catalog and is the run registry's spec object. A catalog with two private host tools cannot be built. |
| T6 | Approvals do not cross tools or methods (M1) | policy, `run_plan` | Scan and oracle declared, oracle with GET and POST, one call each | Each call spends its own approval reference; a second call is blocked with the existing code and no request is recorded; POST beside the BOLA proxy is refused before a run directory exists |
| T7 | Disposition order and admission | `verdict_tiers`, `run_plan` | The eight rows of 4.5; the oracle declared without `llm_admission`; `review_only` and `admit` | The stated reason per row; `llm_admission_required`; `assurance-2` and `assurance-1`. A refused approval at start (`ExperimentError`, no run directory) and the adapter outcome `ORACLE_NOT_APPROVED` are two separate cases. |
| T8 | Reserved families | `worker_profiles`, `app` | Every row of 4.2, including 2a to 2c, in both versions; all 23 shipped experiments | The stated families or refusal; for the shipped files the captured baseline list. Row 2c: caller-supplied tools with scan metadata `xss_proof` reserve `xss` alone. Row 4 asserts the reservation and, separately, that the custom leaf's intents have no host family. Row 13 asserts that a narrowed intent's model PASS is REVIEW with `VERIFIER_REQUIRED`. |
| T9 | One policy source: the reporting contract of 4.3 | `app` | R1: each of the seven leaves without `report_finding`, and a stamped stage without it. R2: `general`, `xss_proof` and `bola_idor` with built-in tools on the direct, one-shot and iterative paths, for each row of 4.2 that starts a run. R3: iterative and managed runs for each such row, including row 2c with a caller-supplied `report_finding` that restricts nothing. | R1: the tool is absent. R2: the flags of the spec the worker is given equal the frozen requirements. R3: the published `reserved_families` equal the frozen value, and in row 2c a model PASS in the reserved family is REVIEW with `VERIFIER_REQUIRED`. No flag is asserted for a caller-supplied tool, and no published policy for a direct or one-shot result. `app.py` contains no call of `verifier_requirements`. |
| T10 | E1 and trusted origin for `evidence_review` leaves | loader, `app` | A file adding `http_request`; a caller-supplied `read_file` of the same name; `sqli_exposure` with caller-supplied tools; a worker naming `http_send`; `sqli_exposure` reading an earlier worker's capture. Private text, through `_task_tooling`: a snapshot view whose manifest carries a foreign primitive; a caller-supplied executor; a shipped leaf paired with a manifest its contract does not name; the custom leaf `tight_comparison`, alone and made eligible for the shipped manifest. | Load failure naming the file; refusal before the worker's model is called; unknown-tool result; the read succeeds. Each private-text violation is refused before the worker's model is called, and the custom leaf runs. During the accepted run, which is driven by an inert in-process model, the socket-level observer records no outbound connection. |
| T11 | `general` holds no verifier | loader, consistency test | `general.json` with `sqli_verify`; a mutating tool outside `PERMISSION_REQUEST_TOOLS`; the shipped file | Two failures; the shipped file loads. The test's name and text claim "no verifier and every mutating tool gated", not non-mutation. |
| T12 | Loader protection | `worker_profiles` | Each row of 6.1, each beside its valid twin | The stated failure naming file and rule; the twin loads |
| T13 | Editor protection and the order of checks (6.2) | `ui_jobs` | `PUT` and `DELETE` on each of the ten leaves, with the file present and absent. `POST` of each of the five group labels. `POST` of each shipped leaf ID with its file absent, once with a catalog that loads and once with a catalog that does not load because a manifest still names the missing leaf. `POST` of an existing shipped ID. In the catalog that does not load: `POST` of an unreserved ID, and the list endpoint. `POST` and `PUT` of a custom leaf. The staging constant. | 409 `profile_in_use` for every `PUT` and `DELETE`; 409 `profile_reserved` for every reserved `POST`, also when the catalog does not load; 422 `invalid_worker_profiles` with the collision `eligible_profile_missing` for the unreserved `POST` and for the list; success for the custom leaf. After each refusal the directory tree is byte-equal to the tree before it. The staged copy contains every directory of `MANIFEST_INPUT_DIRS`. |
| T14 | Migration diagnostics | `run_plan`, `ui_jobs` | A root with a custom `evidence_review.json`; a widened `pentest_oracle.json`; a narrowed `sqli_proof.json` | The stated diagnostics with ID, file name and reason code; no run starts for the first two; the third loads |
| T15 | Selection and provider keys | `run_plan`, `ui_jobs` | The fifteen rows of 7.3 and the six steps of 7.4 through both entry points; M6; a stored version 2 job with a group key, a leaf override and a group key whose value is an alias, started without a one-time key (7.4); an overridden map with an unknown leaf, and separately an overridden valid map that names a missing provider file | Equal outcomes from both entry points; the stated refusal with its JSON path; the resolved route and its raw source key per leaf; each worker's client carries the cached credential of its declared route, the alias gives none, and no credential of one route appears on another; the unknown leaf is refused and the missing file under an override is accepted |
| T16 | Encoding | `run_db`, report, server | The matrix of section 8: a v1 run before and after; a version 2 run; a closed pre-change archive reopened apart from its folder | Equal key sets and, for the archive, equal revision JSON and Markdown bytes and evidence references; rehydration and export asserted separately; no new key after a rehydrate and re-render |
| T17 | Scan-only and skill bytes | `scan_selection`, `app`, `tools/adapters/skill.py` | The four family IDs in version 1 and in version 2 with `scan_only: true`; a skill file changed after the snapshot; a skill file replaced after its first read, with reads counted | Same metadata string, completion rule and companion; the changed skill is refused in both; each skill file is read exactly once per prompt assembly, and the instructions are the bytes whose hash was compared |
| T18 | Capability consistency and shipped experiments | existing tests | `tests/test_capability_consistency.py`, `test_shipped_experiments_declare_only_families_they_can_dispatch` | Pass with unchanged bodies; the reachable tool set does not shrink. Not evidence for the oracle's POST guard (5.2). |
| T19 | Imports and architecture | `tests/test_architecture.py`, a new import-order test | Edge set before and after; each of four modules imported first in a fresh interpreter | After is a subset of the 28; no `ImportError` in any order |
| T20 | Artex | `artex-web` tests, `ui_jobs` | The layer list against `LAYER_ORDER`; an unparsable profile; the seven stored jobs of 9.1 through `GET`, untouched save and reread, including the explicitly empty `"worker_profile_provider_files": {}` and its omitted pair, and the paired changed case; a stored non-empty map whose rows are all cleared; a stored version 2 job | Equal lists; one read-only row and a usable list; for each stored job the scope and route keys keep their presence, spelling, list order and key order, and the changed case changes exactly the edited fields; the empty map is reread as a present key with the value `{}`, the omitted map stays omitted, and the cleared map is omitted as today; `edit_guards.catalog`, 409 `job_catalog_unrepresentable` and an untouched file |
| T21 | Document provenance (3.5) | `app`, `engine` | Pinned mode: `document_summary` with 1 input and `document_comparison` with 2, where the model supplies different operands; a wrong count at the parser, and separately at the engine and at the worker, each of which is handed a decision the parser did not validate; an input whose bytes changed after pinning. The record of 3.5: the stored decision and the scheduled event of one pinned intent. Supplied-text mode in version 1: the existing tests of `tests/test_private_text_tools.py`, unedited. The permission-denial path in version 1 (`engine/runtime.py:1666,1753,2012`): in one decision with a denied permission, an unpinned document intent, its pinned twin and an independent intent of another leaf. Version 2: a one-shot task and an iterative intent for each of the two leaves without inputs. | The diff is the diff of the pinned bytes, not of the model's arguments. **Parser:** the wrong count is the validation error `document intent input count does not match profile`, recorded as the planner validation error of that round; no intent is scheduled and no `input_unavailable` skip is recorded for it. **Engine and worker:** the wrong count and the changed input give `input_unavailable` with no model call. The three outcomes are asserted separately. The stored decision holds the declared input IDs; the scheduled event has exactly its existing keys and no `inputs`; the bytes the worker received are those of the recorded hashes. The version 1 tests pass unchanged. On the permission-denial path the unpinned intent is skipped with `input_unavailable`, the pinned twin runs, and the independent intent continues. Version 2 refuses with the stated message before any task runs (one-shot) or with `input_unavailable` (iterative), and no worker's model is called. |
| T22 | The model that receives a worker's input (3.3, 5.5) | `app`, `run_plan`, `ui_jobs` | Three distinct inert recipients built from three distinct configurations, with no injection: the default, the route of leaf A and the route of leaf B. A direct run under A on the plain branch and on the forward-proxy branch; under `general` with and without its own route; a one-shot task and an iterative intent under A; a direct `sqli_exposure` run whose input holds captured evidence; a refused direct run. **Injected model:** (a) direct `Harness(config, model=I)` where `config.worker_profile_models[A]` names a distinct inert recipient R; (b) a stored experiment/UI declaration with route R started with injected model I through both `run_plan` and `ui_jobs` (`run_plan.py:2220-2224,2299-2303`, `ui_jobs.py:3129-3140`); (c) an injected default model I beside a distinct per-call client P on both one-shot and iterative paths (`app.py:1815-1820,1881,2385`); (d) an injected model with no distinct route in version 2. **Singleton with caller-supplied tools:** a selection of one leaf and no `profile_id`. | Without injection only the client of the named leaf's route received a call, with that leaf's prompt; the other two received none. The refused run reached no client. Injected, version 1: only I (or per-call override P where preserved) received a call; R received no call and no credential; the effective config has its pre-change bytes and names no resolved route. Injected, version 2 with distinct route R (direct construction, `run_plan` start, and `ui_jobs` start) OR distinct per-call client P (one-shot and iterative): `injected_model_route_conflict` before any recipient is called and before any effective config or run artifact is written. Injected, version 2 without a distinct route or per-call conflict: I received the call and every `resolved_worker_routes` entry has the source `injected_model`. In each version 2 case that runs, the configuration named by the leaf's `resolved_worker_routes` entry is the configuration of the client that received the call. The singleton with caller-supplied tools runs as the legacy unnamed run: the caller's registry, the harness prompt, the default model, and no leaf identity recorded. |
| T23 | Per-run admission (3.2, L5) | `app`, `engine/manager.py`, `run_plan`, `ui_jobs` | Two concurrent managed runs of one harness with different scan metadata. Class A refusals through `start_run`, `run_iterative`, `run-plan` and the UI start. Class A': a capability file changed between preflight and `start_run`, for a scan-only and for a non-scan selection, through the CLI with contract checks and a checklist and through the UI without and with attachments. Its paired acceptance: a scan-only selection whose capability files are unchanged between preflight and `start_run`. A class B refusal in round 2. An approval refused at start. A manager built without `admit`. | Each run's catalogs and published policy match its own object, and the harness has no selection attribute. Class A: none of the resources listed for the entry exists, and as a separate assertion the UI start store holds the failure row with its code. Class A': the manager-owned resources are absent (pinned documents, ledger, database, table entry, a manager-created directory); as separate assertions, the caller-owned artifacts are exactly those 3.2 lists for the case, and the UI cleanup of attachments ran. The comparison that refused was `raw_file_digest` against `proposed.file_digest`. Unchanged scan-only files: the run is admitted with the proposed object itself, its view digest is the `scan_view_digest` computed by the test and differs from the raw digest, and its `x-capability-digest` bytes equal the pre-change capture. Class B: the run and its archive exist, the refusal is recorded there, and no worker ran for the refused intent. The refused approval keeps its own record and code. The manager without `admit` calls its two-argument factory as today. |

Acceptance of an implementation phase, reviewed separately from this design:

1. T3 and T18 pass with no change to any fixture, SHA pin, legacy profile, skill, prompt or shipped experiment. The fixture changes of 10.1 are the only test edits, and each keeps the assertion it protected.
2. Every other test of the phase passes with its refusal and its paired acceptance.
3. The changes listed in 10.3 are the only differences a version 1 input can observe; T2 and T16 show that the rest is unchanged. A difference found outside the list is a defect. It is not added to the list afterwards without review.
4. T19 holds, with both edge sets in the PR, measured with the same interpreter as the baseline. The existing runtime and scope tests are kept unchanged.
5. The full suite is compared with the baseline result of the same commit and interpreter; no test that passed before fails after. The number of test files that mention a leaf ID is not used as a measure of coverage.
6. The PR or the defect register records the commands, the environment, the observed results and what was not verified.

## 12. Decisions

The nine open decisions of revision 1 are closed. Each follows the review's recommendation.

| ID | Question | Decision | Where |
|---|---|---|---|
| D1 | Is `recon_auth` the canonical name, or does `general` stay? | **`general` stays the executable identity, permanently.** `recon_auth` is only a group label; it names no profile, file or alias and asserts no restriction. A read-only reconnaissance leaf would be a new leaf with its own review. | 2.1, 5.1 |
| D2 | Do the multi-step verifiers share a profile with the one-call oracle? | **They share a display group and a default model tier, never an authority.** `pentest_oracle`, `sqli_proof` and `file_download_proof` stay three leaves because request authorship and write privileges differ. No sixth label. | 2.2, 5.2 |
| D3 | Does the planner choose a profile and a capability? | **One field: `profile_id`, a leaf ID.** The group is derived from the code-owned table and is never an input. No `capability` field exists. Legacy callers keep their encoding because it is the only encoding. | 2.1, 8 |
| D4 | Are trust rules in code or in profile JSON? | **In code.** Ceilings, required verifiers, private-tool eligibility, group membership and refusal behaviour are code-owned; an editable file may only narrow. | 2.3, 6 |
| D5 | Where do the five `api_verify_*` tools belong? | **They stay in `general`, with their same-worker ownership rule.** They read the current worker's captures and can emit findings, so they are not passive review. Moving them across workers needs a separate evidence-transfer contract. | 1.5, 5.1 |
| D6 | Are legacy profile files and skills kept in place? | **Kept in place, with no retirement planned.** They are the leaves. Real jobs, the offline CLI and replay consumers read them, and nothing replaces them. | 7.2, 10.4 |
| D7 | May a group key be used in a legacy run? | **No.** `group:` keys need `worker_catalog_version: 2` and are refused in a version 1 document. CLI overrides keep their semantics, and a conflicting or malformed key is reported before any provider file is opened. | 7.4 |
| D8 | Is the selection optional in a new-format document? | **Required, explicit and non-empty in version 2**, including a selection of one leaf. A tool-free leaf is a valid member. Version 1 keeps the omitted default permanently. | 7.1, 7.3, 4.2 |
| D9 | Does the explicit `llm_admission` requirement extend to other host tools? | **No.** It stays tied to the `private_tools.pentest_oracle` declaration. Extending it is a separately versioned public-policy change. The published policy version and the order of reasons are under test. | 7.5, 4.5 |

Revision 3 adds six decisions. Each closes a contradiction the re-review found.

| ID | Question | Decision | Where |
|---|---|---|---|
| D10 | Is unpinned document work still accepted? | **In version 1, yes, unchanged, and with no document claim, wherever it is accepted today: the ordinary iterative scheduling path and the one-shot path. The permission-denial path keeps requiring pinned inputs. In version 2, no for the two shipped document leaves.** A one-shot task can never pin an input. Pinned provenance is claimed only for an intent that declares inputs, and arity is enforced at the parser, the engine and the worker. | 3.5 |
| D11 | What does naming a leaf on a direct run mean? | **That leaf's catalog, effective model route and prompt on both direct branches, or a refusal before any model receives input.** The unnamed legacy run stays for version 1 harnesses without a selection or with caller-supplied tools, also for a single selected leaf. A named leaf with caller-supplied tools is refused. With an injected model the effective route of every leaf is the injected client in version 1, and version 2 refuses an injected model beside a distinct per-leaf route (revision 4). | 3.3 |
| D12 | Who owns the frozen selection, and for how long? | **One object per run, created by `Harness.admit` and never stored on the harness.** A managed run is admitted inside `start_run` before it allocates. The CLI and the UI run one shared preflight before any approval prompt and hand its object to `start_run`. | 3.1, 3.2 |
| D13 | Caller-supplied tools together with scan metadata: which rule reserves the families? | **Scan metadata.** The run reserves the selected families only, which is today's result. | 4.2 |
| D14 | A request names a reserved profile ID while the catalog does not load: 409 or 422? | **409.** The reserved-ID check reads code alone and runs before the catalog loads. | 6.2 |
| D15 | Where is the lossless untouched save enforced? | **Scope in the form helper, which omits an unchanged selection; routes on the server, which keeps a stored spelling that still names the same catalog file and writes back a stored empty route map when the payload has no entries (revision 4).** | 9.1 |

## 13. Review record

| Item | Value |
|---|---|
| First review | Revision 1 of this file, 464 lines, SHA-256 `58ec9b0be2ec435fbfa12632186473c0a3af021ad4fb3e1cb05720ce3d48f172`, against `f5838bc0ec8a07c1ae4793cf5b3591f41480ec73`. Astra, independent design review, **REJECT**. |
| Re-review | Revision 2 of this file, 714 lines, SHA-256 `a43df30cd3bdc8bdaa61a8434192280665b897e5f38a2fe3765a5ebc456e8ca1`, against `cb89d71b76b69bb9f987dea7e846d70bb01b35c6`. Astra, independent design re-review, **REJECT**: no P0, five P1, four P2. |
| Final review of revision 3 | Revision 3 of this file, 1,028 lines, SHA-256 `232f827aed89a9d92c05491934840b38d97b143fa6e98ae2224d09599441d18a`, against `338a99d6400f9a839a53f605e374e30721a84f9e`. Astra, independent final design review, **REJECT**: five required revisions and two admission notes. P1-4, P2-1, P2-3 and P2-4 were judged closed in design; the others partly. |
| Review of revision 4 | Revision 4 of this file, 1,107 lines, SHA-256 `66a97777471fe8be730c210454bf82f68ce9394771117fa3389267d251da27f8`, against `338a99d6400f9a839a53f605e374e30721a84f9e`. Astra, independent design review, **APPROVE_WITH_REVISIONS** (6 of 7 items closed; item 1 required adding the experiment/UI start conflict check before `run_plan.py:2299` / `ui_jobs.py:3129` and v2 per-call client refusal in §3.3 & T22, now applied above). |

### 13.1 First review, answered by revision 2

| Finding | Disposition | Section |
|---|---|---|
| P1-1 One capability per worker is not an invariant of all entry points | Accepted. Union-as-authority removed; one frozen selection; exact behaviour of the four entry points, their early returns, zero budget and refusals | 2.2, 3 |
| P1-2 The family computation can drop or add a family | Accepted. Pack-based computation removed; truth table; one policy source for both consumers; host evidence of family unchanged | 4 |
| P1-3 The editor can widen the oracle; `evidence_review` is a free custom ID | Accepted. Contracts and reserved IDs enforced in the loader and in every editor entry point; staging by one constant; migration diagnostics | 6 |
| P1-4 Metadata cannot prove zero network | Accepted. E1 enforced by closed contract, trusted provenance and scoped reads; E2 not claimed; independent observer in the test | 5.5 |
| P1-5 Non-mutating reconnaissance and legacy parity are incompatible | Accepted. `general` kept; three claims withdrawn or narrowed; the "host authors every request" claim withdrawn | 5.1, 5.2 |
| P1-6 The migration changes meaning at two wire boundaries | Accepted. No wire name changes; explicit `worker_catalog_version`; explicit `scan_only` in version 2; examples for every shape | 7 |
| P1-7 Intent data has more writers and readers | Accepted. No dataclass field added; encoding matrix; isolated archive test | 8 |
| P1-8 "Web UI untouched" does not preserve canonical jobs | Accepted. Layer enum fix; lossless round trip for supported shapes; read-only guard and diagnostic view for version 2 | 9 |
| P2 Alias inventory and behavioural parity | Resolved by removal: no alias exists. T1 names the historical definition per leaf. Input arity, pinned operands and both sides of private-tool eligibility stay at the leaf. | 2.3, 3.3, 3.5, 6.1 |
| P2 M6 and M8 overstate | Accepted. M6 checks effective configuration and credentials, not client count; policy versions and the two approval outcomes separated | 5.2, 7.4, 4.5 |
| P2 A second manifest layer duplicates ten definitions | Accepted. No second layer; five labels over single definitions; display unions confer no authority; prompt fragments and tier claims out of scope | 0, 2 |
| P2 Provider conflicts need a validation order | Accepted. Typed keys, six ordered steps, override semantics; the "before any I/O" wording is dropped | 7.4 |
| P2 Digest scope and prompt pins | Accepted. File digest and selection digest separated (revision 2 named the second one an authority digest); `scoped_snapshot` forwards `prompt_assets`; nine pins and fixture exceptions intact | 3.1, 1.6 |
| P2 Recorded identity outside routing tests | Resolved: recorded `profile_id` stays the leaf ID, so siblings stay distinct; the offline CLI's flat lookup is unchanged; no file-count threshold | 8, 11 |
| The review's verification of the items revision 1 left untraced | Incorporated as inputs | 1.5 |
| D1 to D9 | Decided as recommended | 12 |
| Architecture: 28 edges and the import cycle | Accepted. One lower-level owner; `SHARED` gains one name; subset criterion on the exact edge set; import-order test | 4.1, 10.2 |
| Exact revisions 1 to 6 | 1: sections 2 and 3. 2: sections 5 and 6. 3: section 4. 4: sections 6 and 7. 5: section 8. 6: sections 9 and 10.2. | |

The re-review judged P1-3 and P1-7 resolved in design, P1-5 substantially resolved, and the other five partly resolved. Section 13.2 covers what remained.

### 13.2 Re-review of revision 2, answered by revision 3

| Finding | Disposition | Section |
|---|---|---|
| P1 (1) A comparison can complete using operands with no pinned document; the private spec cannot pass the identity check | Accepted. Pinned and supplied-text modes are named and only the first carries a document claim. Arity is enforced at the parser, the engine and the worker. A version 2 one-shot document task is refused, and so is a version 2 document intent without inputs. Unpinned version 1 work stays accepted with unchanged tests (D10). Private text specs get their own trusted origin, and the custom private-tool contract is kept separately. | 3.5, 5.5, T10, T21 |
| P1 (2) A named direct leaf can send evidence through the default model; a group key loses its cached credential | Accepted. A named leaf gets its catalog, route and prompt on both direct branches or the run is refused before any model receives input; each mode is specified (D11). The raw routing key is kept beside each resolved route for the unchanged cached-credential check. The recipient is verified with distinct inert clients. | 3.3, 7.4, T15, T22 |
| P1 (3) "Frozen before any resource or approval" lacks a per-run owner | Accepted. The selection is per run and never stored on the harness (L5, D12). Each entry point has one admission owner and a stated position before its allocations. Startup refusals, the changed-file case and in-run refusals are separate classes, and the denial records are asserted separately from the absence of run resources. | 3.1, 3.2, T23 |
| P1 (4) Row 2 and row 14 overlap; the reporting comparison does not always exist | Accepted. Scan metadata takes precedence over caller-supplied tools, which keeps today's published policy (D13; rows 2a to 2c, executed). The reporting contract is split into absence, restrictions at dispatch and published policy, with no claim for a caller-supplied reporting tool or for a result that publishes nothing. | 4.2, 4.3, T8, T9 |
| P1 (5) An untouched Artex save can rename and reorder the scan list | Accepted. The form helper omits an unchanged scan-only selection and the server keeps stored route spellings and key order (D15). The acceptance test goes through `GET`, an untouched save and a reread of the raw job, with a non-default order and alternative path spellings. | 9.1, 10.1, T20 |
| P2 Skill-byte verification has two reads | Accepted. One bounded buffer is hashed and parsed; a test counts reads and replaces the file after the first one. | 3.1, T17 |
| P2 The "authority digest" identifies a selection | Accepted. Renamed `selection_digest`. What it does not identify is listed with the check that covers each item. | 3.1 |
| P2 Two acceptance claims exceed what their checks observe | Accepted. The oracle's public tool is described by its allowed method set, and the consistency test is no longer cited for the private POST guard. The socket observer runs with an inert provider. The reference in 5.5 is T10. | 5.2, 5.5, T10, T18 |
| P2 The collision test omits one protection rule | Accepted. T13 covers creation of a group label and of an absent shipped ID, with a catalog that loads and one that does not; 409 takes precedence over 422 (D14). | 6.2, T13 |
| Residue of exact revision 1: zero budget differs by entry point | Accepted. The rule is stated per entry point. | 3.4 |
| Residue of P1-7: swapped `run_db.py` pointers | Corrected: original bytes at `run_db.py:1958-1976`; rehydration at `:1978` with `:1123`. | 8 |
| Assessment of the six version 1 changes, and "only six differences" | Accepted. The list has thirteen entries and names what is not a change. It includes the direct-run route and prompt, the `sqli_exposure` refusal with caller-supplied tools, the file-name and manifest restrictions, the API change record, the earlier surfacing of selection errors and the lossless save. Plan revalidation is removed because it is existing behaviour. The affected tests and fixtures are named. | 10.1, 10.3 |
| Architecture: keep scan-mode orchestration above the profile module; compare edge sets | Followed. `Harness.admit` in `app.py` calls `scoped_snapshot`; `worker_profiles` does not import `scan_selection`; `engine/manager.py` gains no import; the PR compares edge sets. | 3.2, 10.2 |
| Concurrent stored-flow feature (outside the re-review) | Noted as committed in `8b76e65`: a third host verifier binding on `xss_proof`. | 1.1, 2.2, 2.3, 3.4, 5.3, T5 |

### 13.3 Final review of revision 3, answered by revision 4

Closure table. Each row is one required revision or admission note of `task-nature-profiles-astra-final-review.md`. "Accepted" means the design text was changed; it is not a claim that the reviewer has seen the change.

| # | Item of the final review | Disposition in revision 4 | Section |
|---|---|---|---|
| 1 | Injected model (`app.py:1362-1400`): a named worker can reach the injected default client; the implicit-singleton rule contradicts the caller-supplied-tools row | Accepted. Version 1: the injected client is the effective route of every leaf, as today, and no record names the configured provider. Version 2: `injected_model_route_conflict` at construction for an injected model beside a distinct per-leaf route; otherwise the route record says `injected_model`. The implicit singleton names a leaf only with built-in tools. T22 uses distinct inert recipients and compares the recorded route with the actual recipient. | 3.3 (direct runs, "Model route when a model is injected", the `caller_supplied` row), 7.4, T22, D11, 10.3 "not on the list" |
| 2 | Document provenance cites a scheduled event that carries no inputs; T21 expects `input_unavailable` at the parser; the permission-denial path's requirement is unstated | Accepted. The declared IDs are read from the stored decision and the binding from the host's hash-checked read; the scheduled event keeps its keys. T21 asserts the parser diagnostic `document intent input count does not match profile` separately from the engine and worker `input_unavailable`. Version 1 keeps `inputs_ready` on the permission-denial path (`engine/runtime.py:1666,1753,2012`) beside supplied-text mode on the ordinary path. | 3.5 (record table, refusal table, permission-denial paragraph, D10), T21, 10.3 "not on the list", 14 |
| 3 | T2 requires bytes from `cb89d71` that `xss_proof` no longer produces | Accepted. `xss_proof` is anchored at the implementation base `338a99d` (skill body 18,852 to 20,939 bytes); the nine other leaves keep `cb89d71`, guarded by an input-hash comparison. | Baseline row of the header, 11 (introduction and T2) |
| 4 | 10.3 entry 2 omits the empty catalog of a named direct leaf at zero budget | Accepted. Entry 2 states the observable change (`app.py:1635-1646,1668-1671`, `loop/agent_loop.py:282`); the legacy unnamed direct run is a separate, unchanged row. | 10.3 entry 2 and "not on the list", 3.4 (two direct rows) |
| 5 | An explicitly empty `"worker_profile_provider_files": {}` is not preserved | Accepted. The server writes back a stored empty map when the payload has no entries; an omitted map stays omitted; a cleared non-empty map is omitted as today (`job-sheet.ts:338-343`, `ui_jobs.py:1595-1599`). T20 has the empty case and its omitted pair. | 9.1 (failure 4, the empty-versus-omitted table, the stored-job table), T20, 10.3 entry 13, D15 |
| 6a | Admission note: class A' says the effective config is the only file left | Accepted. Absence is asserted for manager-owned resources; caller-owned pre-start artifacts (`run_plan.py:2299-2315`, `ui_jobs.py:3355-3368`) and their cleanup are listed and asserted separately. | 3.2 (class A' row and the ownership table), T23 |
| 6b | Admission note: which digest admission compares | Accepted. `raw_file_digest` and `scan_view_digest` (`scan_selection.py:73-83`) are named, each check states its expected value, and an unchanged-file scan admission is tested beside the changed-file refusal. | 3.1 (`file_digest` row, "Which digest each check compares"), 3.2 (preflight paragraph), T23 |

The final review's remaining rows (P1-4, P2-1, P2-3, P2-4, the named cases of P1-5, and the corrected archive pointers) needed no change and received none.

## 14. Not verified by this revision

- No code was written. Every statement about new behaviour is a proposal. No test of section 11 exists.
- I ran no test suite for this revision. On 2026-12-07 I executed five read-only checks with the repository interpreter against the working tree, whose files under `src/` other than the stored-flow tool equal `8b76e65`: the ten shipped profiles load, with their tool counts and their `report_finding` membership; `verifier_requirements` for caller-supplied tools with and without scan metadata (1.3, rows 2a to 2c); a scoped snapshot has an empty `prompt_assets` map (3.1); `_static_prompt_parts` for `general` equals `DEFAULT_SYSTEM_PROMPT` (3.3); and the three bindings of `HOST_VERIFIER_TOOLS`. The five selections of 4.2 marked "executed" by revision 2 were run on 2026-12-06 and not re-run. The architecture figures are the reviews' and the commit messages'; I did not rerun them.
- Read at `cb89d71` for this revision: the cited ranges of `app.py`, `engine/manager.py`, `engine/runtime.py`, `planner/planning.py`, `planner/iterative.py`, `run_plan.py`, `ui_jobs.py`, `worker_profiles.py`, `scan_selection.py`, `text_tools.py`, `tools/adapters/skill.py`, `run_db.py`, `types.py`, `tools/builtin/common/http.py`, `artex-web/src/lib/scan-profiles.ts`, `artex-web/src/lib/job-sheet.ts`, and the cited ranges of the four test files. I read cited ranges, not whole files.
- Review facts that I cite without re-reading the code myself: the reference resolution of `http_extract` and `http_compare`, the ownership checks of the `api_verify_*` tools, the storage and report call sites in the matrix of section 8 other than the three `run_db.py` pointers, `artex-web/server.mjs` and `worker-profiles.ts`, the baseline of reserved families over the 23 shipped experiments, and the re-review's check of the nine SHA pins.
- Not traced, and therefore requirements on the implementation and not descriptions of existing behaviour:
  - how the engine records an exception raised while a worker's catalog is built, which is the class B record for L3, trusted-origin and arity failures (3.2);
  - what the planner loop does after a validation error, retry or end; class B says only that the error is recorded and that no worker runs;
  - the callers of `_handle_permission_denial` and the conditions under which a decision reaches it. Revision 4 read `inputs_ready` and its two call sites (`engine/runtime.py:1666-1682,1744-1758,1997-2016` at `338a99d`) and states their effect in 3.5; it did not trace every path on which an unpinned document intent is scheduled today;
  - whether the UI's route-issue check accepts a stored `"worker_profile_provider_files": {}` as editable (T20 asserts it as a precondition of the empty-map case), and what `run_plan` records about provider models when its `model` parameter is set;
  - every reader of `ProviderSelections.worker_profiles` other than the UI start loop and the snapshot check;
  - the callers of `start_run` under `server/`;
  - whether `_route_issue` accepts the two alternative spellings of 9.1 (T20 asserts it as a precondition);
  - the form component that sets the scan checkboxes (`experiment-config-sheet.tsx`), beyond the two library files;
  - which verifier tools the built-in registry registers only under some configurations, which decides how often row 11 of 4.2 refuses a version 2 run;
  - whether the `ui_jobs` start path duplicates other checks of `run_plan` that the shared preflight must absorb.
- `xss_verify_stored_flow` is committed in `8b76e65` and is under review by another session. A follow-up, `338a99d`, landed while this revision was written; it changes only the tool, its test, its design note and `skills/xss-prove/SKILL.md`. Revision 3 said that this design cites none of them; that was wrong for the skill file, whose body is part of the `xss_proof` prompt that T2 compares, and T2 is now anchored at `338a99d`. I read the diff of `8b76e65` for `worker_profiles.py`, `app.py`, `tools/builtin/__init__.py` and `xss_proof.json`, not the tool itself. If that review changes how the tool is registered or bound, the `xss_proof` row of 2.3, invariant L3, step 5 of 3.4 and T5 must be read again.
- Revision 4 changed this document only. For it I read, at `338a99d`, the ranges the final review cites: `app.py:1355-1402,1628-1682`, `loop/agent_loop.py:276-286`, `engine/runtime.py:1666-1682,1744-1758,1997-2016,2206-2238,2284-2299`, `engine/manager.py:196-245`, `planner/iterative.py:2340-2356`, `run_plan.py:1430-1452,2295-2315`, `ui_jobs.py:1585-1601,2382-2401,3286-3312,3350-3372`, `scan_selection.py:68-83`, `artex-web/src/lib/job-sheet.ts:332-346` and `harness-jobs.ts:526-538`. Of `app.py:1807-1819` I read only the lines that mention `worker_profile_models`, and the T2 citation `app.py:748-760,806-815` is the review's. I measured the three sizes of `skills/xss-prove/SKILL.md` from the Git objects and listed the files that differ between `cb89d71` and `338a99d`. I ran no test and executed no harness code. I did not reproduce the review's check that the raw and scan-view digests of `xss_proof` differ, nor its recomputation of the nine fixture hashes; both are cited from the review. The version 2 refusal `injected_model_route_conflict`, the `injected_model` source in `resolved_worker_routes` and the empty-map write-back are proposals of this revision that no reviewer has seen.
- No real model has read a card with a `group` key. That grouping helps a planner, and that a group suits a model tier, are expectations. The three shipped experiments that route a profile to a provider show a configuration, not a measured outcome.
- E2 (process-level offline) is not provided, not tested and not planned here.
- No real provider, no installed `ptai`, no active target, no isolated replay of a historical archive and no Artex build were exercised.
