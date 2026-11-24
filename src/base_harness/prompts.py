"""저장소 루트 `prompts/`의 프롬프트 파일을 읽는 최소 로더.

루트 `prompts/`가 유일한 원본이다. 리소스 이름은 `prompts/` 기준 상대 경로
(예: "planner/finalize_system.md", "tools/sqli/verdict.md")이며 하위 폴더를 허용한다.

디렉터리 해석 순서(명시적, 첫 번째로 존재하는 디렉터리를 쓴다):
1. `prompts_dir` 인자 (호출자가 직접 지정한 경우만).
2. 설치된 패키지에 포함된 사본 `base_harness/_prompt_files` (wheel 빌드가 루트 `prompts/`를
   그대로 복사해 넣는다. 수동 관리 사본이 아니다).
3. 소스 체크아웃의 저장소 루트 `prompts/` (이 파일 기준 `../../prompts`, editable 설치용).
현재 작업 디렉터리와 환경 변수는 사용하지 않는다.

치환: `{{name}}` 자리표시자만 단일 패스로 바꾼다. JSON 중괄호는 건드리지 않고, 치환된 값
안의 `{{...}}`는 다시 해석하지 않는다. 파일 끝의 개행 하나는 제거한다.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path, PurePosixPath

from base_harness.errors import HarnessError

__all__ = ["DEFAULT_SYSTEM_PROMPT", "PromptError", "load_prompt", "prompts_root"]

_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_PACKAGED_DIR = Path(__file__).resolve().parent / "_prompt_files"
_CHECKOUT_DIR = Path(__file__).resolve().parent.parent.parent / "prompts"


class PromptError(HarnessError, ValueError):
    """프롬프트 파일/이름/치환 값이 잘못됨."""


def prompts_root(prompts_dir: str | Path | None = None) -> Path:
    """프롬프트 루트 디렉터리를 모듈 docstring의 순서대로 해석한다."""
    if prompts_dir is not None:
        root = Path(prompts_dir)
        if not root.is_dir():
            raise PromptError(f"prompts directory not found: {root}")
        return root
    for candidate in (_PACKAGED_DIR, _CHECKOUT_DIR):
        if candidate.is_dir():
            return candidate
    raise PromptError(
        f"prompts directory not found (looked in {_PACKAGED_DIR} and {_CHECKOUT_DIR})"
    )


def _resolve(root: Path, name: str) -> Path:
    if not isinstance(name, str) or not name.strip():
        raise PromptError("prompt name must be a non-empty string")
    if "\\" in name or "\x00" in name:
        raise PromptError(f"invalid prompt name {name!r}: use '/' separated relative names")
    posix = PurePosixPath(name)
    if posix.is_absolute() or re.match(r"^[A-Za-z]:", name):
        raise PromptError(f"invalid prompt name {name!r}: absolute paths are not allowed")
    if any(part in ("..", ".", "") for part in name.split("/")):
        raise PromptError(f"invalid prompt name {name!r}: '.', '..' and empty segments rejected")
    path = (root / posix).resolve()
    if not path.is_relative_to(root.resolve()):
        raise PromptError(f"invalid prompt name {name!r}: resolves outside the prompts directory")
    return path


def load_prompt(
    name: str,
    /,
    *,
    prompts_dir: str | Path | None = None,
    **values: object,
) -> str:
    """`prompts/<name>`을 읽어 `{{key}}`를 `values[key]`(str로 변환)로 치환해 돌려준다.

    자리표시자와 값의 키는 정확히 일치해야 한다. 누락 또는 미사용 값은 `PromptError`.
    """
    path = _resolve(prompts_root(prompts_dir), name)
    if not path.is_file():
        raise PromptError(f"prompt file not found: {name} (resolved {path})")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PromptError(f"cannot read prompt file {name} ({path}): {exc}") from exc
    if not text.strip():
        raise PromptError(f"prompt file is empty: {name} ({path})")
    text = text.removesuffix("\n")

    placeholders = set(_PLACEHOLDER.findall(text))
    given: Mapping[str, object] = values
    missing = sorted(placeholders - given.keys())
    if missing:
        raise PromptError(f"prompt {name} ({path}) is missing values for placeholders: {missing}")
    unused = sorted(given.keys() - placeholders)
    if unused:
        raise PromptError(f"prompt {name} ({path}) has no placeholders for values: {unused}")
    return _PLACEHOLDER.sub(lambda m: str(given[m.group(1)]), text)


DEFAULT_SYSTEM_PROMPT = load_prompt(
    "worker/system.md",
    sqli_workflow=load_prompt("tools/sqli/workflow.md"),
    sqli_evidence=load_prompt("tools/sqli/evidence.md"),
    sqli_verdict=load_prompt("tools/sqli/verdict.md"),
    blind_sqli_verdict=load_prompt("tools/sqli/blind_verdict.md"),
)
