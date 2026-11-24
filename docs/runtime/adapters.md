# Scoped Skill, MCP, and Shell `ToolSpec` Adapters

The `base_harness.tools.adapters` package provides concrete, policy-scoped `ToolSpec` adapters for
local shell commands, local instruction-backed skills, and stdio MCP JSON-RPC 2.0 servers.
Every adapter plugs into the existing `ToolRegistry -> DefaultToolExecutor -> DefaultPolicyGuard`
pipeline (and `RestrictedCatalog -> RestrictedExecutor` for planner/worker tasks) without editing or
bypassing shared contracts.

## Integration Pipeline

```text
Caller / AgentLoop / RestrictedExecutor
  -> DefaultToolExecutor (Draft202012Validator + ToolLimits output/timeout caps)
    -> DefaultPolicyGuard (url_scope -> path_scope -> ApprovalLedger)
      -> ShellAdapter / SkillAdapter / MCPAdapter ToolSpec handler
```

- **No policy bypass:** Every exposed `ToolSpec` declares explicit JSON Schema (`additionalProperties: False`),
  `mutating`, `url_params`, and `path_params` metadata checked by `DefaultPolicyGuard`.
- **Resource lifecycle:** All three adapters support `close()`, `closed`, and context-manager
  ownership (`with adapter: ...`). Once closed, handlers fail closed with `ToolOutput(..., is_error=True)`.

---

## 1. Shell Adapter (`base_harness.tools.adapters.shell`)

`ShellAdapter` executes explicitly allowlisted binaries via `subprocess.Popen(..., shell=False)` with
process-group isolation and explicit working-directory/environment scoping.

### Key Types & API

- `ShellCommandSpec(name, executable, fixed_args=(), allowed_args=(), allow_extra_args=False, arg_pattern=None, max_args=16, mutating=False, description="")`
  - Resolves `executable` at construction time (`Path.expanduser().resolve()`) and requires an existing regular file (`ToolRegistrationError` otherwise).
  - Rejects empty tokens and control characters (`\x00`, `\r`, `\n`).
- `ShellAdapter(allowed_commands, working_dir, allowed_working_dirs=(), env=None, timeout_s=10.0, cleanup_grace_s=2.0, max_output_bytes=32_768, tool_name="shell_exec", mutating=None)`
  - `.as_tool_spec() -> ToolSpec`: single dispatch tool (`command` enum, `args`, optional `cwd`, optional `method` when mutating), declaring `path_params=("cwd",)`.
  - `.command_tool_specs() -> tuple[ToolSpec, ...]`: one `ToolSpec` per command preserving per-command `mutating` flags.
  - `build_shell_tool(...) -> ToolSpec`: convenience factory.
- `ShellExecutionResult`: immutable dataclass (`command`, `argv`, `cwd`, `exit_code`, `stdout`, `stderr`, `timed_out`, `truncated`, `duration_ms`).

### Security & Isolation Boundaries

- **No shell invocation:** Always executes `argv` directly with `shell=False` and `stdin=DEVNULL`.
- **Opt-in argv allowlist:** When `allow_extra_args=False` (default), every caller token must be in `allowed_args`; when `True`, tokens are still bounded by `max_args`, control-char rejection, and optional `arg_pattern`.
- **Restricted working directory:** `working_dir` and any optional `cwd` argument are resolved and verified against `allowed_working_dirs` (`path_params=("cwd",)` also lets `DefaultPolicyGuard.path_scope` enforce `PolicyConfig.allowed_paths`).
- **Restricted environment:** Never inherits host process environment variables. Starts only from `{"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}` and rejects secret-bearing variable names (`*password*`, `*secret*`, `*token*`, `*api_key*`, `*auth*`, `*cookie*`, `*credential*`) in explicit `env`.
- **Process group kill/reap:** Spawns each subprocess with `start_new_session=True`; on timeout, `close()`, or normal leader exit, unconditionally inspects `_pgid_alive(pid)` and terminates any surviving descendants via `os.killpg(pid, SIGTERM)` -> `SIGKILL` -> `wait()`. Even if the parent process exits early leaving background grandchildren alive in its process group, descendants are killed and reaped before `run_command` returns.
- **In-flight bounded output streaming:** Streams `stdout` and `stderr` over non-blocking OS pipes (`subprocess.PIPE` + `select.select`) without spilling unbounded temporary files to disk. Captures at most `max_output_bytes` per stream in memory during execution, discards excess bytes in-flight while draining pipes so children cannot deadlock on full pipe buffers, and scrubs inline credential patterns with `redact_event_data`.
- **Not an OS sandbox:** `cwd` and `env` restrictions scope invocation arguments and process environment for trusted allowlisted executables; they are **not** OS-level filesystem, chroot, container, or network sandboxing. An allowlisted binary or MCP server still executes with the host user's OS privileges.

---

## 2. Skill Adapter (`base_harness.tools.adapters.skill`)

`SkillAdapter` binds concrete local skill instructions (`SkillDefinition`) to configured `ToolSpec`
handlers while preserving schema validation, `PolicyGuard`, and `ToolExecutor` enforcement.

### Key Types & API

- `SkillDefinition(name, description, instructions, source_path=None, allowed_tools=())`
  - `SkillDefinition.from_file(path, *, skill_root, ...)` and `SkillDefinition.from_directory(directory, *, skill_root, filename="SKILL.md", ...)`: load markdown skill files (with optional YAML-style frontmatter), rejecting path traversal outside `skill_root`, empty bodies, or files exceeding `max_bytes` (`ToolRegistrationError`).
- `SkillAdapter(skill, *, tools, guard=None, executor=None, limits=None, max_steps=4, max_instruction_chars=8_000, max_output_chars=16_000, timeout_s=None, tool_name="", mutating=None)`
  - Validates all bound `tools` via `ToolRegistry` and enforces `skill.allowed_tools` parity when declared.
  - **No-bypass guard check:** Refuses to compose any `ToolSpec` with `mutating=True`, `url_params`, or `path_params` unless an explicit `guard` or `executor` is supplied (`ToolRegistrationError`).
  - `.as_tool_spec() -> ToolSpec`: supports `mode="instructions"` (returns bounded instructions + bound tool schemas), `mode="execute"` (runs one bound tool through `self._executor`), and `mode="pipeline"` (runs up to `max_steps` sequentially, threading successful `call_id`s into `evidence_ids`, propagating `Finding`s, and halting fail-closed on the first non-`OK` `ToolResult`).
  - **Single absolute pipeline deadline:** Computes one `deadline = monotonic() + min(self._timeout_s, context.timeout_s)` per skill invocation, caps each step's `DefaultToolExecutor` timeout (`_DeadlineCatalog`) to the remaining budget (`remaining_s`), and refuses to schedule any subsequent step once `remaining_s <= 0`.
  - **Cooperative nested-tool limit:** Subprocess-backed adapters (`ShellAdapter`, `MCPStdioTransport`) forcibly kill and reap OS process groups on timeout or `close()`. By contrast, pure Python in-process handlers run inside `DefaultToolExecutor` daemon threads: when an in-process step exceeds `remaining_s`, `DefaultToolExecutor` returns `ToolStatus.TIMEOUT` promptly and `SkillAdapter` guarantees no later pipeline steps start, though the already-running Python handler thread itself finishes cooperatively.
  - `.wrapped_tool_specs(prefix="") -> tuple[ToolSpec, ...]`: exposes each bound tool directly with its original `parameters`, `mutating`, `url_params`, and `path_params` intact so outer `DefaultPolicyGuard` / `RestrictedCatalog` enforce policy directly without double-consuming `ApprovalLedger`.
  - `build_skill_tool(...) -> ToolSpec`: convenience factory.

---

## 3. MCP Adapter (`base_harness.tools.adapters.mcp`)

`MCPAdapter` connects to an MCP server over an explicit `MCPTransport` (concrete `MCPStdioTransport`
for newline-delimited JSON-RPC 2.0 over stdio) and publishes only explicitly allowlisted tools as `ToolSpec`s.

### Key Types & API

- `MCPToolPolicy(name, alias="", description="", parameters=None, mutating=False, url_params=(), path_params=(), timeout_s=None)`
  - Declares host-side `mutating`, `url_params`, `path_params`, and optional `parameters` schema overrides per allowlisted remote tool.
- `MCPStdioTransport(command, working_dir, env=None, timeout_s=5.0, cleanup_grace_s=2.0, max_message_bytes=65_536)`
  - Spawns the stdio server lazily in an isolated working directory and sanitized environment (`shell=False`, `start_new_session=True`, `stderr=DEVNULL`) with non-blocking `stdin` and `stdout`.
  - Uses `select.select` + `os.write` / `os.read` with a single request deadline and `max_message_bytes` cap per JSON-RPC message (preventing pipe backpressure hangs if a server stops reading `stdin`); skips bounded server notifications (`<= 16`), kills and reaps the server process group immediately on timeout, oversize frame, or `close()`.
  - Separates fast `_state_lock` from `_io_lock`: `close()` marks closed and kills/reaps the process group before acquiring `_io_lock` to close pipe descriptors, so concurrent `close()` calls never block behind hung I/O.
  - **Not an OS sandbox:** Like `ShellAdapter`, `working_dir` and `env` isolation do not enforce OS-level filesystem or network sandboxing on the configured MCP server binary.
- `MCPAdapter(transport, *, allowed_tools, tool_prefix="mcp_", timeout_s=5.0, cleanup_grace_s=2.0, max_output_chars=16_000, protocol_version="2024-11-05")`
  - `.initialize()`: runs `initialize` + `notifications/initialized`.
  - `.tool_specs() -> tuple[ToolSpec, ...]`: calls `tools/list`, filters strictly to `allowed_tools`, validates every JSON Schema (`Draft202012Validator`, defaulting `additionalProperties: False` if omitted) and `url_params`/`path_params` presence in `properties`, and binds each `ToolSpec` with policy metadata.
  - `.call_tool(policy, arguments, *, timeout_s=None) -> ToolOutput`: executes `tools/call`, maps `isError`, `MCPProtocolError`, and `TimeoutError` into `ToolOutput(..., is_error=True)`, masks secrets via `redact_event_data`, and bounds output length to `max_output_chars`.

### Residual Limits

- `MCPStdioTransport` supports local stdio JSON-RPC 2.0 servers; HTTP/SSE remote MCP transports are intentionally excluded so no unapproved external network transport is added.
- If a `ToolSpec` call times out at the outer `DefaultToolExecutor` thread layer before the adapter's internal timeout fires, the adapter still enforces its own bounded `timeout_s` (`<= context.timeout_s - cleanup_grace_s`) so the underlying process group is terminated and reaped.

---

## Branch Inspection & Reuse Decisions

- Inspected `chanhyeong/day4-common-contract` (`180129a`) and `chanhyeong/day4-integration-contract` (`d853f7e`) via `git show` / `git diff` without checkout or merge:
  - `chanhyeong/day4-integration-contract` is already an ancestor of `main` and contains dataset evaluation scripts (`examples/run_day2_dataset.py`, `examples/summarize_day2_results.py` — historical; both scripts were removed in the examples cleanup, see `examples/README.md`); no adapter code exists there.
  - `chanhyeong/day4-common-contract` was already incorporated onto `main` as `a6640e1` (`docs/engineering/day4-integration-contract.md`, HTTP duplicate transaction ID protection); it defines the shared `ToolSpec` / `ToolContext` / `ToolOutput` / `ToolResult` contract and no adapter code.
- **Reuse decision:** Reused existing contracts on `main` (`ToolSpec`, `ToolContext`, `ToolOutput`, `ToolResult`, `ToolStatus`, `ToolCall`, `Finding`, `freeze_mapping`, `redact_event_data` in `base_harness.types`; `PolicyGuard`, `ToolExecutor`, `ToolCatalog` in `base_harness.protocols`; `ToolLimits` in `base_harness.config`; `ToolRegistrationError` in `base_harness.errors`; `ToolRegistry`, `DefaultToolExecutor` in `base_harness.tools`) and the process-group termination pattern from `src/base_harness/tools/builtin/sqli/sqlmap.py`.

## Integration Status and Optional Wiring

- **No shared contract edits were required or made:** All three adapters register directly into `ToolRegistry` and `Harness(..., tools=...)` via `ToolSpec`.
- **Not yet wired (optional future work):**
  1. Re-export adapter symbols in `src/base_harness/tools/__init__.py` if top-level `base_harness.tools` imports are desired.
  2. Add optional `Harness` / `RunManager` lifecycle cleanup hooks (e.g., closing caller-supplied `close()`-able adapters on shutdown) or config builders in `config.py` if adapters are later enabled via environment configuration.
