# Scoped Skill, MCP, and Shell `ToolSpec` Adapters
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 로컬 셸 명령, 로컬 지침 파일 기반 스킬, stdio MCP 서버를 하네스 도구로 붙이는 개발자를 위한 안내입니다. `base_harness.tools.adapters` 패키지가 제공하는 어댑터의 API와 지켜야 할 경계를 설명합니다. 핵심은 어댑터가 공유 계약을 고치거나 우회하지 않고 기존 도구 실행 경로에 그대로 꽂힌다는 점입니다.

## 이 문서에서 쓰는 말

- **어댑터(adapter)**: 셸 명령, 스킬, MCP 서버의 기능을 기존 도구 실행 경로에서 쓸 수 있도록 `ToolSpec`으로 감싸는 계층입니다.
- **`ToolSpec`**: 도구 이름, 입력 스키마, 정책 메타데이터를 담아 실행기에 등록하는 도구 사양입니다.
- **정책 가드(`DefaultPolicyGuard`)**: 도구를 실행하기 전에 호스트·경로 범위와 승인 기록을 확인하는 검사 계층입니다.
- **MCP·JSON-RPC 2.0**: MCP는 외부 도구 서버와 도구 목록·호출을 주고받는 규약입니다. 이 패키지는 stdio에서 줄 단위 JSON-RPC 2.0 메시지를 주고받습니다.
- **OS 샌드박스**: 파일 시스템, 네트워크, 권한을 운영체제 수준에서 가두는 격리입니다. 이 어댑터들의 작업 폴더·환경 제한은 여기에 해당하지 않습니다.

> **먼저 알아 두세요:** 어댑터는 정책을 우회하지 않습니다. `ToolSpec` 메타데이터와 기존 실행기가 정책을 그대로 집행합니다. 그리고 작업 폴더와 환경 변수 제한은 OS 샌드박스가 아닙니다.

`base_harness.tools.adapters` 패키지는 로컬 셸 명령, 로컬 지침 파일 기반 스킬, stdio MCP JSON-RPC 2.0 서버를 위한 구체적이고 정책 범위가 정해진 `ToolSpec` 어댑터를 제공합니다. 모든 어댑터는 기존 `ToolRegistry -> DefaultToolExecutor -> DefaultPolicyGuard` 실행 경로에 꽂힙니다. 플래너·워커 작업에서는 `RestrictedCatalog -> RestrictedExecutor` 경로를 씁니다. 어느 경우에도 공유 계약을 고치거나 우회하지 않습니다.

## Integration Pipeline

```text
Caller / AgentLoop / RestrictedExecutor
  -> DefaultToolExecutor (Draft202012Validator + ToolLimits output/timeout caps)
    -> DefaultPolicyGuard (url_scope -> path_scope -> ApprovalLedger)
      -> ShellAdapter / SkillAdapter / MCPAdapter ToolSpec handler
```

- **정책 우회 없음:** 노출하는 모든 `ToolSpec`은 명시적인 JSON Schema(`additionalProperties: False`), `mutating`, `url_params`, `path_params` 메타데이터를 선언하며, `DefaultPolicyGuard`가 이를 검사합니다.
- **자원 수명:** 세 어댑터 모두 `close()`, `closed`, 컨텍스트 관리자 소유(`with adapter: ...`)를 지원합니다. 한 번 닫은 어댑터의 핸들러는 `ToolOutput(..., is_error=True)`로 안전하게 실패합니다.

---

## 1. Shell Adapter (`base_harness.tools.adapters.shell`)

`ShellAdapter`는 명시적으로 허용 목록에 올린 바이너리만 `subprocess.Popen(..., shell=False)`로 실행합니다. 이때 프로세스 그룹을 분리하고 작업 폴더와 환경 변수 범위를 분명히 제한합니다.

### Key Types & API

- `ShellCommandSpec(name, executable, fixed_args=(), allowed_args=(), allow_extra_args=False, arg_pattern=None, max_args=16, mutating=False, description="")`
  - 객체를 만들 때 `executable`을 해석(`Path.expanduser().resolve()`)하고, 이미 존재하는 일반 파일인지 확인합니다. 아니면 `ToolRegistrationError`를 냅니다.
  - 빈 토큰과 제어 문자(`\x00`, `\r`, `\n`)를 거부합니다.
- `ShellAdapter(allowed_commands, working_dir, allowed_working_dirs=(), env=None, timeout_s=10.0, cleanup_grace_s=2.0, max_output_bytes=32_768, tool_name="shell_exec", mutating=None)`
  - `.as_tool_spec() -> ToolSpec`: 디스패치 도구 하나를 만듭니다(`command` enum, `args`, 선택적 `cwd`, `mutating`일 때 선택적 `method`). `path_params=("cwd",)`를 선언합니다.
  - `.command_tool_specs() -> tuple[ToolSpec, ...]`: 명령마다 `ToolSpec`을 하나씩 만들고 명령별 `mutating` 플래그를 유지합니다.
  - `build_shell_tool(...) -> ToolSpec`: 편의 팩토리입니다.
- `ShellExecutionResult`: 불변 데이터클래스입니다(`command`, `argv`, `cwd`, `exit_code`, `stdout`, `stderr`, `timed_out`, `truncated`, `duration_ms`).

### Security & Isolation Boundaries

- **셸 미사용:** `argv`를 `shell=False`, `stdin=DEVNULL`로 항상 직접 실행합니다.
- **선택적 argv 허용 목록:** `allow_extra_args=False`(기본값)이면 호출자가 넘긴 모든 토큰이 `allowed_args`에 있어야 합니다. `True`여도 토큰은 `max_args`, 제어 문자 거부, 선택적 `arg_pattern`의 제한을 받습니다.
- **제한된 작업 폴더:** `working_dir`과 선택적 `cwd` 인자를 해석해 `allowed_working_dirs`와 대조합니다. `path_params=("cwd",)` 덕분에 `DefaultPolicyGuard.path_scope`가 `PolicyConfig.allowed_paths`도 집행합니다.
- **제한된 환경:** 호스트 프로세스의 환경 변수를 상속하지 않습니다. `{"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}`에서만 시작하고, 명시한 `env`에 비밀 값을 담을 수 있는 변수 이름(`*password*`, `*secret*`, `*token*`, `*api_key*`, `*auth*`, `*cookie*`, `*credential*`)이 있으면 거부합니다.
- **프로세스 그룹 종료·회수:** 각 하위 프로세스를 `start_new_session=True`로 시작합니다. 타임아웃, `close()`, 리더의 정상 종료 때마다 `_pgid_alive(pid)`로 같은 프로세스 그룹에 살아남은 자손이 있는지 항상 확인합니다. 남아 있으면 `os.killpg(pid, SIGTERM)` -> `SIGKILL` -> `wait()` 순서로 정리합니다. 부모 프로세스가 먼저 끝나 백그라운드 손자 프로세스가 그룹에 남아 있어도, `run_command`가 반환하기 전에 자손을 종료하고 회수합니다.
- **실행 중 출력 크기 제한 스트리밍:** `stdout`과 `stderr`를 비차단 OS 파이프(`subprocess.PIPE` + `select.select`)로 읽습니다. 크기 제한 없는 임시 파일을 디스크에 쌓지 않습니다. 실행 중에는 스트림마다 메모리에 `max_output_bytes`까지만 보관합니다. 한도를 넘는 바이트는 읽는 도중 버리되 파이프는 계속 비워서, 자식 프로세스가 가득 찬 파이프 버퍼 때문에 막히지 않게 합니다. 그리고 `redact_event_data`로 인라인 자격 증명 패턴을 가립니다.
- **OS 샌드박스 아님:** `cwd`와 `env` 제한은 신뢰하는 허용 목록 실행 파일의 호출 인자와 프로세스 환경 범위를 좁힙니다. OS 수준의 파일 시스템, chroot, 컨테이너, 네트워크 샌드박스는 아닙니다. 허용 목록에 오른 바이너리나 MCP 서버는 여전히 호스트 사용자의 OS 권한으로 실행됩니다.

---

## 2. Skill Adapter (`base_harness.tools.adapters.skill`)

`SkillAdapter`는 구체적인 로컬 스킬 지침(`SkillDefinition`)을 설정된 `ToolSpec` 핸들러에 연결합니다. 이때 스키마 검증, `PolicyGuard`, `ToolExecutor` 집행은 그대로 유지합니다.

### Key Types & API

- `SkillDefinition(name, description, instructions, source_path=None, allowed_tools=())`
  - `SkillDefinition.from_file(path, *, skill_root, ...)`와 `SkillDefinition.from_directory(directory, *, skill_root, filename="SKILL.md", ...)`: 마크다운 스킬 파일을 읽습니다(선택적 YAML 형식 frontmatter 허용). `skill_root` 밖으로 나가는 경로 순회, 빈 본문, `max_bytes`를 넘는 파일은 `ToolRegistrationError`로 거부합니다.
- `SkillAdapter(skill, *, tools, guard=None, executor=None, limits=None, max_steps=4, max_instruction_chars=8_000, max_output_chars=16_000, timeout_s=None, tool_name="", mutating=None)`
  - 연결한 모든 `tools`를 `ToolRegistry`로 검증하고, `skill.allowed_tools`가 선언되어 있으면 그 목록과 같도록 강제합니다.
  - **가드 검사 우회 없음:** `mutating=True`, `url_params`, `path_params`가 있는 `ToolSpec`은 명시적 `guard`나 `executor`를 넘기지 않으면 구성하지 않고 `ToolRegistrationError`를 냅니다.
  - `.as_tool_spec() -> ToolSpec`: `mode="instructions"`(제한된 지침과 연결된 도구 스키마 반환), `mode="execute"`(`self._executor`로 연결된 도구 하나 실행), `mode="pipeline"`(최대 `max_steps`까지 순서대로 실행, 성공한 `call_id`를 `evidence_ids`로 넘김, `Finding` 전파, 처음 나온 `OK`가 아닌 `ToolResult`에서 안전하게 중단)을 지원합니다.
  - **파이프라인 전체에 하나의 절대 마감:** 스킬을 호출할 때마다 `deadline = monotonic() + min(self._timeout_s, context.timeout_s)`를 하나 계산합니다. 각 단계의 `DefaultToolExecutor` 타임아웃(`_DeadlineCatalog`)을 남은 예산(`remaining_s`)으로 줄이고, `remaining_s <= 0`이 되면 다음 단계를 예약하지 않습니다.
  - **협조적 중첩 도구 한도:** 하위 프로세스 기반 어댑터(`ShellAdapter`, `MCPStdioTransport`)는 타임아웃이나 `close()` 때 OS 프로세스 그룹을 강제로 종료하고 회수합니다. 반면 순수 Python 프로세스 안 핸들러는 `DefaultToolExecutor` 데몬 스레드에서 실행됩니다. 이런 단계가 `remaining_s`를 넘기면 `DefaultToolExecutor`가 곧바로 `ToolStatus.TIMEOUT`을 반환하고, `SkillAdapter`는 다음 파이프라인 단계를 시작하지 않습니다. 다만 이미 실행 중인 Python 핸들러 스레드 자체는 스스로 끝날 때까지 협조적으로 마칩니다.
  - `.wrapped_tool_specs(prefix="") -> tuple[ToolSpec, ...]`: 연결된 각 도구를 원래 `parameters`, `mutating`, `url_params`, `path_params` 그대로 직접 노출합니다. 그래서 바깥 `DefaultPolicyGuard` / `RestrictedCatalog`가 `ApprovalLedger`를 두 번 쓰지 않고 정책을 직접 집행합니다.
  - `build_skill_tool(...) -> ToolSpec`: 편의 팩토리입니다.

---

## 3. MCP Adapter (`base_harness.tools.adapters.mcp`)

`MCPAdapter`는 명시적 `MCPTransport`로 MCP 서버에 연결합니다. 구체 구현인 `MCPStdioTransport`는 stdio에서 줄 단위 JSON-RPC 2.0 메시지를 주고받습니다. 이 어댑터는 명시적으로 허용 목록에 올린 도구만 `ToolSpec`으로 공개합니다.

### Key Types & API

- `MCPToolPolicy(name, alias="", description="", parameters=None, mutating=False, url_params=(), path_params=(), timeout_s=None)`
  - 허용 목록에 올린 원격 도구마다 호스트 쪽 `mutating`, `url_params`, `path_params`, 선택적 `parameters` 스키마 덮어쓰기를 선언합니다.
- `MCPStdioTransport(command, working_dir, env=None, timeout_s=5.0, cleanup_grace_s=2.0, max_message_bytes=65_536)`
  - stdio 서버를 필요할 때 분리된 작업 폴더와 정리된 환경에서 시작합니다(`shell=False`, `start_new_session=True`, `stderr=DEVNULL`). `stdin`과 `stdout`은 비차단으로 엽니다.
  - `select.select` + `os.write` / `os.read`를 쓰며, 요청 하나에 마감 시간 하나와 JSON-RPC 메시지당 `max_message_bytes` 상한을 적용합니다. 그래서 서버가 `stdin`을 읽지 않아 파이프 압력이 쌓여도 멈추지 않습니다. 서버 알림은 정해진 개수(`<= 16`)까지만 건너뜁니다. 타임아웃, 프레임 크기 초과, `close()` 때는 서버 프로세스 그룹을 즉시 종료하고 회수합니다.
  - 빠른 `_state_lock`과 `_io_lock`을 분리합니다. `close()`는 닫힘을 표시하고 프로세스 그룹을 종료·회수한 뒤에 `_io_lock`을 잡아 파이프 디스크립터를 닫습니다. 그래서 동시에 들어온 `close()` 호출이 멈춘 I/O 뒤에서 기다리지 않습니다.
  - **OS 샌드박스 아님:** `ShellAdapter`와 마찬가지로, `working_dir`과 `env` 격리는 설정한 MCP 서버 바이너리에 OS 수준의 파일 시스템·네트워크 샌드박스를 강제하지 않습니다.
- `MCPAdapter(transport, *, allowed_tools, tool_prefix="mcp_", timeout_s=5.0, cleanup_grace_s=2.0, max_output_chars=16_000, protocol_version="2024-11-05")`
  - `.initialize()`: `initialize` + `notifications/initialized`를 실행합니다.
  - `.tool_specs() -> tuple[ToolSpec, ...]`: `tools/list`를 호출해 `allowed_tools`만 엄격히 남깁니다. 모든 JSON Schema를 검증(`Draft202012Validator`, 생략 시 `additionalProperties: False` 기본 적용)하고, `url_params`/`path_params`가 `properties`에 있는지 확인한 뒤 정책 메타데이터와 함께 각 `ToolSpec`을 연결합니다.
  - `.call_tool(policy, arguments, *, timeout_s=None) -> ToolOutput`: `tools/call`을 실행하고 `isError`, `MCPProtocolError`, `TimeoutError`를 `ToolOutput(..., is_error=True)`로 바꿉니다. `redact_event_data`로 비밀을 가리고 출력 길이를 `max_output_chars`로 제한합니다.

### Residual Limits

- `MCPStdioTransport`는 로컬 stdio JSON-RPC 2.0 서버를 지원합니다. HTTP/SSE 원격 MCP 전송은 승인되지 않은 외부 네트워크 전송을 추가하지 않으려고 의도적으로 제외했습니다.
- 어떤 `ToolSpec` 호출이 어댑터 내부 타임아웃보다 먼저 바깥 `DefaultToolExecutor` 스레드 계층에서 타임아웃되더라도, 어댑터는 자체 제한 `timeout_s`(`<= context.timeout_s - cleanup_grace_s`)를 계속 지킵니다. 그래서 기반 프로세스 그룹이 종료되고 회수됩니다.

---

## Branch Inspection & Reuse Decisions

- `chanhyeong/day4-common-contract`(`180129a`)와 `chanhyeong/day4-integration-contract`(`d853f7e`)를 체크아웃이나 병합 없이 `git show` / `git diff`로 조사했습니다.
  - `chanhyeong/day4-integration-contract`는 이미 `main`의 조상입니다. 이 브랜치에는 데이터셋 평가 스크립트(`examples/run_day2_dataset.py`, `examples/summarize_day2_results.py` — 과거 기록이며 두 스크립트 모두 예제 정리에서 삭제됨. `examples/README.md` 참고)가 있고, 어댑터 코드는 없습니다.
  - `chanhyeong/day4-common-contract`는 이미 `a6640e1`로 `main`에 반영됐습니다(`docs/engineering/day4-integration-contract.md`, HTTP 중복 트랜잭션 ID 보호). 이 브랜치는 공유 `ToolSpec` / `ToolContext` / `ToolOutput` / `ToolResult` 계약을 정의하며 어댑터 코드는 없습니다.
- **재사용 결정:** `main`의 기존 계약을 재사용했습니다(`base_harness.types`의 `ToolSpec`, `ToolContext`, `ToolOutput`, `ToolResult`, `ToolStatus`, `ToolCall`, `Finding`, `freeze_mapping`, `redact_event_data`; `base_harness.protocols`의 `PolicyGuard`, `ToolExecutor`, `ToolCatalog`; `base_harness.config`의 `ToolLimits`; `base_harness.errors`의 `ToolRegistrationError`; `base_harness.tools`의 `ToolRegistry`, `DefaultToolExecutor`). 그리고 `src/base_harness/tools/builtin/sqli/sqlmap.py`의 프로세스 그룹 종료 패턴을 재사용했습니다.

## Integration Status and Optional Wiring

- **공유 계약 수정 없음:** 필요한 공유 계약 수정은 없었고 하지도 않았습니다. 세 어댑터 모두 `ToolSpec`으로 `ToolRegistry`와 `Harness(..., tools=...)`에 직접 등록됩니다.
- **아직 연결되지 않음(선택적 후속 작업):**
  1. 최상위 `base_harness.tools` 가져오기를 원하면 `src/base_harness/tools/__init__.py`에서 어댑터 기호를 다시 내보냅니다.
  2. 나중에 환경 설정으로 어댑터를 켤 때를 위해 `Harness` / `RunManager` 수명 정리 훅(예: 종료 시 호출자가 넘긴 `close()` 가능 어댑터 닫기)이나 `config.py`의 설정 빌더를 추가합니다.
