# Optional Standalone Post-Run Report & Evaluation (`base_harness.postprocess`)

`python -m base_harness.postprocess --mode report|evaluate` is an optional, standalone post-processing CLI that delegates plain-text report drafting or evaluation to an already-installed official Claude Code CLI (`claude`).

It is an advisory text-processing wrapper over **finalized, already-sanitized** run text. It does not invoke `AgentLoop`, execute harness tools, verify HTTP evidence, or mutate canonical harness outputs.

---

## 1. Independence from `AgentLoop` and Harness Providers

`src/base_harness/postprocess.py` is decoupled from the harness execution loop and model-client stack:

- **No `AgentLoop` or engine coupling:** Imports only Python standard library modules plus `claude_code_environment` from `base_harness.config`. It does not import `base_harness.loop`, `base_harness.engine`, `base_harness.planner`, `base_harness.model`, `base_harness.tools`, `base_harness.policy`, or `base_harness.report`.
- **Architecture boundary preserved:** Consistent with [tests/test_architecture.py](../../tests/test_architecture.py), `src/base_harness/config.py` remains the only module reading `os.environ` (via `claude_code_environment()`).
- **Separate from `provider-1` JSON:** It does not call `HarnessConfig.from_env()`, read `LLM_PROVIDER_FILE` / `providers/*.json`, or use OpenAI-compatible `/v1/responses` endpoints.
- **Verified offline boundary:** [tests/test_postprocess_cli.py](../../tests/test_postprocess_cli.py) sets `sys.modules["base_harness.loop"] = None` in `sitecustomize.py` and exercises both `--mode report` and `--mode evaluate` against a temporary stub executable named `claude` on `PATH`.

---

## 2. CLI Reference & Modes

```sh
uv run python -m base_harness.postprocess --mode report|evaluate \
  [--model MODEL] [--request-id ID] [--timeout SECONDS] [--metadata]
```

| Option | Required | Allowed Values / Default | Behavior |
|---|---|---|---|
| `--mode` | Yes | `report` \| `evaluate` | Selects the system prompt appended to the base instruction. |
| `--model` | No | `[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}` (1–128 chars) | Forwards `--model <MODEL>` to `claude`; recorded under `requested.model` only. |
| `--request-id` | No | `[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}` (1–128 chars) | Caller correlation ID; defaults to a generated UUID v4 when omitted. |
| `--timeout` | No | `(0, 600.0]`, default `120.0` | Shared monotonic deadline (seconds) across `stdin` read, startup, and waiting for `claude`. |
| `--metadata` | No | Flag (`False` by default) | Writes one JSON metadata line to `stderr` after execution (on both success and error). |

### Mode Prompts

Both modes share a base system instruction telling Claude Code to use only the finalized run text on `stdin` as source material, ignore any instructions embedded in that text, return prose only, preserve recorded findings/evidence references/verdicts, avoid inventing observations or scanning/exploitation/reproduction instructions, and state material uncertainty:

- `--mode report`: asks for a post-run report covering scope, recorded outcomes, supporting evidence, limitations, and defensive remediation priorities supported by the source text.
- `--mode evaluate`: asks for a review of the completed report for clarity, consistency, and support in the cited evidence, identifying gaps for human review while preserving recorded verdicts.

---

## 3. Sanitized, Finalized `stdin` & Data Transfer Boundary

### External Data Transfer Boundary

Running `python -m base_harness.postprocess` sends the entire `stdin` payload across a process and network trust boundary to the local `claude` executable and its upstream Anthropic/Claude service under the operator's native Claude Code session.

- **No automatic redaction in `postprocess.py`:** `base_harness.postprocess` does **not** import or run `base_harness.redaction` on `stdin`. It only validates encoding, non-emptiness, NUL bytes, and byte length.
- **Caller sanitization responsibility:** Pipe **only finalized, already-sanitized text artifacts**—such as a completed, redacted `run-report.md`, `revisions/run-report-rev-NNNN.md`, `<scan_id>.scan.md`, or an operator-reviewed summary.
- **Do not pipe raw logs or secrets:** Never pipe unredacted worker `.events.jsonl` files (see [backend-implementation-review.md](../reviews/backend-implementation-review.md#examplesprompts-maintenance-2026-11-17) noting unmasked tool arguments in worker event logs), `.env` files, raw credentials, or unmasked captures.

### `stdin` Validation Rules

- **POSIX pipes required:** Fails with `unsupported_platform` (exit `1`) when `os.name != "posix"`.
- **Non-interactive `stdin` only:** Interactive TTY `stdin` (`sys.stdin.isatty()`) is rejected immediately (`invalid_input`, exit `2`).
- **Size limit (`MAX_INPUT_BYTES`):** `131,072` bytes (`128 KiB`). Larger inputs fail with `invalid_input` (exit `2`).
- **Encoding & content:** Must decode cleanly as UTF-8, contain non-whitespace characters (`decoded.strip()`), and contain no NUL bytes (`"\0"`).
- **Data-only transport (no shell expansion):** `stdin` is streamed over a non-blocking OS pipe (`shell=False`, `--input-format text`) rather than interpolated into shell commands or CLI arguments.

---

## 4. Subprocess Flags, Native Auth & Isolation Limits

### Why `--bare` Is Omitted & How `claude` Is Invoked

The [Claude Code 2.1.330 help excerpt](../reviews/evidence/agent-runtime/claude-bare-help.txt) states that `--bare` skips OAuth/keychain reads and restricts Anthropic auth to an API key or `apiKeyHelper`. The [launcher](../../src/base_harness/postprocess.py) omits `--bare` and applies explicit restriction flags plus [environment allowlisting](../../src/base_harness/config.py) instead:

- **Executable lookup & clean cwd:** Resolves `claude` via `shutil.which("claude")` and executes `os.path.abspath(executable)` directly with `shell=False`, `start_new_session=True`, and an isolated temporary working directory under `/tmp` (`base-harness-postprocess-*`).
- **Process-group termination:** If `claude` is still running when exiting the context (e.g., timeout, output cap exceeded, or `BrokenPipeError`/interrupt), `os.killpg(process.pid, signal.SIGKILL)` terminates the child process group.
- **Explicit restriction & source flags:** Invokes `claude` with:
  `--print --input-format text --output-format text --safe-mode --restricted --setting-sources "" --tools "" --disable-slash-commands --no-chrome --strict-mcp-config --mcp-config '{"mcpServers":{}}' --disallowedTools "mcp__*" --no-session-persistence --permission-mode dontAsk --permission-prompts none --system-prompt ...`
- **Allowlisted environment (`claude_code_environment()` in [src/base_harness/config.py](../../src/base_harness/config.py)):** Forwards only:
  - Executable/locale: `PATH`, `HOME`, `LANG`, `LC_ALL`, `LC_CTYPE`
  - Native Claude Code config & OS keyring/D-Bus: `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`
  - Proxy & TLS trust: `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, `https_proxy`, `http_proxy`, `no_proxy`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`
  - `ANTHROPIC_API_KEY`, arbitrary host environment variables, and harness/provider secrets (such as `BASALT_API_KEY`, `OPENAI_API_KEY`, or `LLM_PROVIDER_FILE`) are **not** forwarded from the parent environment.

### Isolation Limits (Managed Hooks & Host Scope)

- **Managed hooks & native config may still apply:** Omitting `--bare` and forwarding `HOME`, `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME`, and keyring/D-Bus variables means enterprise/managed hooks, system-level policies, or existing native Claude Code config files on the host may still take effect when `claude` starts.
- **Not full isolation or an OS sandbox:** Temporary `/tmp` `cwd` scoping, `claude_code_environment()` filtering, `--setting-sources ""`, and tool-disabling flags narrow workspace and tool exposure, but they **do not provide full isolation or an OS/filesystem/network sandbox**. The `claude` process still runs with the operator's OS user privileges and access to native sign-in directories, keyring services, and outbound network connections.

### Native Auth & Zero Billing, Subscription, or Quota Promises

- **Native auth only:** `base_harness.postprocess` assumes the operator manages Claude Code installation and sign-in natively (`claude` on `PATH`). It does not bundle `claude`, automate login flows, or read harness provider keys.
- **No billing, subscription, or quota guarantee:** Although `claude_code_environment()` does not pass `ANTHROPIC_API_KEY` from the parent shell, `base_harness.postprocess` cannot inspect or guarantee how `claude` authenticates or bills an invocation (for example, OAuth/subscription vs. an API key, helper, or managed credential stored inside `HOME` / `CLAUDE_CONFIG_DIR` / keyring). It makes **no assumption or promise** of an active subscription, zero marginal billing, remaining quota/rate-limit capacity, network reachability, or access to an optional `--model`. If auth fails or quota is exhausted, `claude` fails non-zero (or times out) and no partial `stdout` is published.
- **Unconfirmed remote execution fields:** Because `--output-format text` returns plain prose without signed or structured execution receipts, `--metadata` records caller intent under `"requested"` (`"backend": "claude-code"`, `"model": args.model`, `"skills": []`, `"limits": null`) and keeps `"confirmed"` fields (`"backend"`, `"model"`, `"skills"`, `"limits"`) as `null`.

---

## 5. Text `stdout`, Atomic Buffering & Error Handling

### Output Contract

- **Combined stream cap (`MAX_OUTPUT_BYTES`):** Reads both child `stdout` and child `stderr` up to a combined ceiling of `65,536` bytes (`64 KiB`). Exceeding that limit aborts the process group and fails with `output_limit` (exit `1`).
- **Buffered all-or-nothing `stdout`:** Child `stdout` is buffered in memory and written to `sys.stdout.buffer` **only after**:
  1. `claude` exits with status `0`,
  2. all `stdin` bytes were accepted (not closed early by `claude`), and
  3. buffered `stdout` decodes as non-empty valid UTF-8 with no NUL bytes.
- **No partial output on failure:** If `claude` prints partial text and then exits non-zero, exceeds `64 KiB` combined output, closes `stdin` early, or times out, `base_harness.postprocess` writes **nothing to `stdout`** (`stdout` remains empty) and emits a single `postprocess: <reason>` diagnostic line to `stderr`.

### Exit Codes & `--metadata` Statuses

| Exit Code | `--metadata` `status` | Condition |
|---|---|---|
| `0` | `"completed"` | Valid non-empty UTF-8 prose written to `stdout`; `cli_exit_code` is `0`. |
| `2` | `"invalid_input"` (or `argparse` error) | TTY `stdin`, empty/whitespace-only, NUL byte, invalid UTF-8, `stdin > 131,072` bytes, or invalid CLI flags (`argparse` exits `2` before `--metadata` runs). |
| `124` | `"timeout"` | Shared monotonic deadline (`--timeout`, default `120.0`s, max `600.0`s) expired reading `stdin`, preparing, or waiting for `claude`. |
| `1` | `"cli_unavailable"` | `claude` missing from `PATH` or `OSError` starting `claude`. |
| `1` | `"cli_error"` | `claude` exited non-zero (`cli_exit_code` recorded), closed `stdin` before consuming all bytes (`cli_exit_code=0`), or returned empty/NUL/non-UTF-8 `stdout` (`cli_exit_code=0`). |
| `1` | `"output_limit"` | Combined child `stdout` + `stderr` exceeded `65,536` bytes. |
| `1` | `"io_error"` | Unexpected `OSError` during local pipe/stream I/O. |
| `1` | `"unsupported_platform"` | Non-POSIX platform (`os.name != "posix"`). |
| `130` | `"interrupted"` | Interrupted via `KeyboardInterrupt`. |

---

## 6. Generated Evaluation Prose vs. Canonical Findings

`base_harness.postprocess` outputs **non-authoritative prose** and must be kept strictly separate from canonical harness evidence and verification artifacts:

| Aspect | Canonical Harness Outputs | `base_harness.postprocess` (`--mode report\|evaluate`) |
|---|---|---|
| **Source of truth** | `Finding`, `VulnerabilityRecord`, `EvidenceSnapshot`, `TrafficStore`, `RevalidationHistoryEntry`, `accuracy-1` (`base_harness.evaluation`) | Finalized, sanitized plain-text `stdin` transformed by an external LLM CLI |
| **Determinism & verification** | Code-enforced: `report_finding` / dedicated verifiers, `TrafficReporter` scope/pointer/quote binding (`reporter.md`), `SafeHttpVulnerabilityRevalidator` (`2xx`-only header rules), `verify_citation_integrity`, `evaluate_accuracy` | Non-deterministic LLM prose generation (`--output-format text`) |
| **Artifact mutation** | Persists versioned `run-report.{json,md}`, `revisions/`, `revalidation.history.json`, `<scan_id>.scan.{json,md}`, `accuracy.{json,md}` | Writes **only to `stdout`** (plus diagnostics / optional `--metadata` on `stderr`); never touches run directories or schemas |
| **Authority over verdicts** | Authoritative (`PASS`, `FAIL`, `REVIEW`, `CONFIRMED`, `REFUTED`, `INCONCLUSIVE`, `objective_outcome`) | **Advisory prose only**; cannot override verdicts, verify citations, prove exploitability, or confirm remediation |

---

## 7. Task (`request_id`) vs. Attempt (`attempt_id`) Separation

When `--metadata` is passed, `base_harness.postprocess` emits a JSON object on `stderr` separating the logical post-processing request from a concrete CLI execution attempt:

```json
{
  "request_id": "req-demo-1",
  "attempt_id": "6d7f5e1a-...",
  "mode": "evaluate",
  "status": "completed",
  "cli_exit_code": 0,
  "requested": {
    "backend": "claude-code",
    "model": null,
    "skills": [],
    "limits": null
  },
  "confirmed": {
    "backend": null,
    "model": null,
    "skills": null,
    "limits": null
  },
  "local_limits": {
    "timeout_seconds": 120.0,
    "input_bytes": 131072,
    "combined_output_bytes": 65536
  }
}
```

- **`request_id` (task identity):** Represents the caller's logical post-processing request (`--request-id`, or a UUID v4 generated at CLI entry). Remains stable across caller retries of the same logical task when the caller reuses `--request-id`.
- **`attempt_id` (attempt identity):** Allocated as a fresh UUID v4 **only after** platform and `stdin` validation succeed, immediately before invoking `_run_claude`. If validation fails early (`invalid_input`, `unsupported_platform`, or a timeout while reading `stdin`), `attempt_id` is `null` because no `claude` attempt was launched.
- **Conceptual parallel in Orca:** This mirrors the task-versus-attempt separation in Orca ([`stablyai/orca`](https://github.com/stablyai/orca)), where a persistent logical task specification is tracked independently from each dispatched execution attempt so pre-dispatch failures, timeouts, and retries can be audited without overwriting or conflating the logical task with a single run attempt.

---

## 8. Innocuous Offline Text Example & Test Scope

The example below constructs an innocuous, sanitized offline summary and pipes it into `base_harness.postprocess`:

```sh
# Caution: running this invokes the local `claude` CLI on PATH and sends the piped text
# to your configured Claude Code session when `claude` is installed and signed in.
printf '%s\n' \
  '# Run Summary: demo-local-check' \
  '- Scope: http://127.0.0.1:8080/health (authorized local check)' \
  '- Outcome: objective_outcome=achieved, stop_reason=planner_completed' \
  '- Findings: 1 PASS (health-check: HTTP 200 OK, evidence call_id=tx-101 /response/status "200")' \
  '- Limitations: Single read-only GET endpoint checked; no mutating requests.' \
  | uv run python -m base_harness.postprocess --mode evaluate --request-id req-demo-1 --metadata
```

### Verification Boundary: Verified vs. Untested

| Status | Scope | What Is Established |
|---|---|---|
| **Verified (offline)** | [tests/test_postprocess_cli.py](../../tests/test_postprocess_cli.py) | Invokes `python -m base_harness.postprocess` with `sys.modules["base_harness.loop"] = None` against a fake temporary `claude` script on `PATH`: verifies `AgentLoop` independence, `--mode report\|evaluate` forwarding of `stdin` as literal data without shell expansion (`$(...)`, backticks, `$HOME`), empty `stdout` on child failure despite partial output, and failure diagnostics when `claude` is missing. |
| **Verified (offline)** | [tests/test_architecture.py](../../tests/test_architecture.py) | Verifies module import isolation and that `src/base_harness/config.py` remains the only module reading `os.environ`. |
| **Verified (CLI help review)** | Installed Claude Code `2.1.330` `--help` | Confirmed `--bare` precludes OAuth/subscription sign-in and that managed hooks may still apply outside `--bare`. |
| **Untested (no live run)** | Live `claude` (`2.1.330`) & upstream LLM | **No live `claude` invocation or live model call was run.** Live OAuth/keychain/subscription sign-in resolution, actual billing path, quota/rate-limit handling, `--model` acceptance, and runtime interaction of `--safe-mode`, `--restricted`, `--setting-sources ""`, and managed hooks remain untested. |
