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
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from types import MappingProxyType

from base_harness.errors import HarnessError

__all__ = [
    "DEFAULT_SYSTEM_PROMPT",
    "LAYER_ORDER",
    "LEGACY_FULL",
    "LEGACY_FULL_ORDER",
    "WORKER_LAYER_FILES",
    "PromptError",
    "compose_worker_layers",
    "load_prompt",
    "normalize_prompt_layers",
    "prompts_root",
    "worker_layer_sources",
]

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


# --- 워커 프롬프트 레이어 -------------------------------------------------------------
#
# `worker/system.md`는 조각(fragment) 자리표시자만 담은 합성 템플릿이다. 각 조각은
# `worker/layers/<fragment>.md` 파일이며 정확히 하나의 레이어에 속한다(`role`은 예외:
# legacy_full은 `role_web`, 레이어 조립은 `role_scoped`를 쓴다). 템플릿의 자리표시자
# 순서와 사이 구분자("\n" 또는 "\n\n")가 정규 조각 순서와 단락 경계의 유일한 원천이다.
# SQLi 본문은 `tools/sqli/*.md`에만 있고 조각 파일은 `{{sqli_*}}` 자리표시자로 참조한다.

LEGACY_FULL = "legacy_full"
"""예약 레이어 선택값: `DEFAULT_SYSTEM_PROMPT`(전체 워커 규칙) 그대로."""

LAYER_ORDER: tuple[str, ...] = (
    "base",
    "web_common",
    "xss",
    "file_download",
    "sqli_core",
    "sqli_source_review",
    "sqli_live",
    "oracle_live",
)
"""정규 레이어 순서. 프로필의 선언 순서와 무관하게 이 순서(실제로는 템플릿 조각 순서)로 조립한다."""

_SYSTEM_TEMPLATE = "worker/system.md"
_LAYER_DIR = "worker/layers"
_ROLE_PLACEHOLDER = "role"
_ROLE_LEGACY = "role_web"
_ROLE_SCOPED = "role_scoped"
_FRAGMENT_LAYER: Mapping[str, str] = MappingProxyType({
    "base_head": "base",
    "web_common": "web_common",
    "base_http": "base",
    "xss": "xss",
    "file_download": "file_download",
    "sqli_source_review_head": "sqli_source_review",
    "sqli_core_evidence": "sqli_core",
    "sqli_source_review_captures": "sqli_source_review",
    "base_verdict": "base",
    "sqli_core_verdict": "sqli_core",
    "sqli_live": "sqli_live",
    "base_output": "base",
})
_SQLI_SOURCES: Mapping[str, str] = MappingProxyType({
    "sqli_workflow": "tools/sqli/workflow.md",
    "sqli_evidence": "tools/sqli/evidence.md",
    "sqli_verdict": "tools/sqli/verdict.md",
    "blind_sqli_verdict": "tools/sqli/blind_verdict.md",
})

# Layers that are not part of `worker/system.md`: their fragments follow the template's last
# one, in LAYER_ORDER, only for a profile that selects them. legacy_full never includes them,
# so DEFAULT_SYSTEM_PROMPT keeps its bytes.
_APPENDED_LAYERS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "oracle_live": ("oracle_live",),
})

LEGACY_FULL_ORDER: tuple[str, ...] = (_ROLE_LEGACY, *_FRAGMENT_LAYER)
"""`worker/system.md` 템플릿이 조각을 접합하는 순서(legacy_full = 389a2ff 원문과 바이트 동일)."""

WORKER_LAYER_FILES: Mapping[str, tuple[str, ...]] = MappingProxyType({
    layer: (
        *((f"{_LAYER_DIR}/{_ROLE_SCOPED}.md",) if layer == "base" else ()),
        *(f"{_LAYER_DIR}/{key}.md" for key, owner in _FRAGMENT_LAYER.items() if owner == layer),
        *(f"{_LAYER_DIR}/{key}.md" for key in _APPENDED_LAYERS.get(layer, ())),
    )
    for layer in LAYER_ORDER
})
"""레이어 ID → 그 레이어를 이루는 조각 파일(`prompts/` 기준 상대 경로, 템플릿 순서)."""


def _read_text(root: Path, name: str) -> str:
    path = _resolve(root, name)
    if not path.is_file():
        raise PromptError(f"prompt file not found: {name} (resolved {path})")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PromptError(f"cannot read prompt file {name} ({path}): {exc}") from exc
    if not text.strip():
        raise PromptError(f"prompt file is empty: {name} ({path})")
    return text.removesuffix("\n")


def _template_slots(root: Path) -> tuple[tuple[str, str], ...]:
    """템플릿을 (앞 구분자, 조각 키) 목록으로 해석한다. 첫 항목의 구분자는 빈 문자열."""
    text = _read_text(root, _SYSTEM_TEMPLATE)
    slots: list[tuple[str, str]] = []
    position = 0
    for match in _PLACEHOLDER.finditer(text):
        separator = text[position:match.start()]
        if separator not in (("",) if not slots else ("\n", "\n\n")):
            raise PromptError(f"{_SYSTEM_TEMPLATE}: only placeholders and line breaks allowed")
        slots.append((separator, match.group(1)))
        position = match.end()
    if position != len(text):
        raise PromptError(f"{_SYSTEM_TEMPLATE}: trailing text after the last placeholder")
    keys = tuple(_ROLE_LEGACY if key == _ROLE_PLACEHOLDER else key for _, key in slots)
    if keys != LEGACY_FULL_ORDER:
        raise PromptError(f"{_SYSTEM_TEMPLATE}: placeholders must follow {LEGACY_FULL_ORDER}")
    return tuple(slots)


def _render_fragment(root: Path, key: str) -> str:
    name = f"{_LAYER_DIR}/{key}.md"
    placeholders = set(_PLACEHOLDER.findall(_read_text(root, name)))
    unknown = sorted(placeholders - _SQLI_SOURCES.keys())
    if unknown:
        raise PromptError(f"prompt {name} has unknown placeholders: {unknown}")
    values = {item: load_prompt(_SQLI_SOURCES[item], prompts_dir=root) for item in placeholders}
    return load_prompt(name, prompts_dir=root, **values)


def normalize_prompt_layers(value: object) -> tuple[str, ...] | None:
    """프로필의 `prompt_layers` 값을 검증해 정규 순서 튜플로 돌려준다(`None` = legacy_full).

    문자열은 `"legacy_full"`만 허용한다. 리스트는 알려진 레이어 ID만, 중복 없이, `base`를
    반드시 포함해야 한다(신뢰 경계·출력 규칙 누락 방지).
    """
    if value is None or value == LEGACY_FULL:
        return None
    if isinstance(value, str):
        raise PromptError(f"prompt_layers string must be {LEGACY_FULL!r}")
    if not isinstance(value, (list, tuple)) or not value:
        raise PromptError("prompt_layers must be 'legacy_full' or a nonempty list of layer ids")
    if any(not isinstance(item, str) for item in value):
        raise PromptError("prompt_layers entries must be strings")
    unknown = sorted(set(value) - set(LAYER_ORDER))
    if unknown:
        raise PromptError(f"unknown prompt layers: {unknown}")
    if len(set(value)) != len(value):
        raise PromptError("duplicate prompt layers")
    if "base" not in value:
        raise PromptError("prompt_layers must include 'base'")
    return tuple(layer for layer in LAYER_ORDER if layer in value)


def compose_worker_layers(
    layers: Sequence[str] | str | None,
    *,
    prompts_dir: str | Path | None = None,
) -> str:
    """선택한 레이어로 워커 system 정적 부분을 조립한다.

    `None`/`"legacy_full"`/`LEGACY_FULL_ORDER`는 `worker/system.md` 템플릿 전체(=
    `DEFAULT_SYSTEM_PROMPT`)를 만든다. 레이어 목록은 정규 순서로 정렬되며, 같은 집합은
    항상 같은 바이트가 된다. 생략된 조각이 단락 경계("\\n\\n")를 갖고 있었다면 그 경계는
    다음에 포함되는 조각으로 넘어간다.
    """
    root = prompts_root(prompts_dir)
    slots = _template_slots(root)
    if layers is None or layers == LEGACY_FULL or tuple(layers) == LEGACY_FULL_ORDER:
        values = {
            key: _render_fragment(root, _ROLE_LEGACY if key == _ROLE_PLACEHOLDER else key)
            for _, key in slots
        }
        return load_prompt(_SYSTEM_TEMPLATE, prompts_dir=root, **values)
    selected = set(normalize_prompt_layers(list(layers)) or ())
    parts: list[str] = []
    pending = ""
    for separator, key in slots:
        if key == _ROLE_PLACEHOLDER:
            parts.append(_render_fragment(root, _ROLE_SCOPED))
            continue
        pending = max(pending, separator, key=len)
        if _FRAGMENT_LAYER[key] in selected:
            parts.extend((pending, _render_fragment(root, key)))
            pending = ""
    for layer in LAYER_ORDER:
        if layer in selected:
            for key in _APPENDED_LAYERS.get(layer, ()):
                parts.extend(("\n\n", _render_fragment(root, key)))
    return "".join(parts)


def worker_layer_sources(
    layers: Sequence[str] | str | None,
    *,
    prompts_dir: str | Path | None = None,
) -> tuple[str, ...]:
    """조립에 쓰이는 프롬프트 파일(`prompts/` 기준 상대 경로, 정렬)을 돌려준다(digest용)."""
    if layers is None or layers == LEGACY_FULL or tuple(layers) == LEGACY_FULL_ORDER:
        fragments = [f"{_LAYER_DIR}/{key}.md" for key in LEGACY_FULL_ORDER]
    else:
        selected = normalize_prompt_layers(list(layers)) or ()
        fragments = [name for layer in selected for name in WORKER_LAYER_FILES[layer]]
    sources = {_SYSTEM_TEMPLATE, *fragments}
    root = prompts_root(prompts_dir)
    for name in fragments:
        for item in _PLACEHOLDER.findall(_read_text(root, name)):
            if item in _SQLI_SOURCES:
                sources.add(_SQLI_SOURCES[item])
    return tuple(sorted(sources))


DEFAULT_SYSTEM_PROMPT = compose_worker_layers(LEGACY_FULL)
