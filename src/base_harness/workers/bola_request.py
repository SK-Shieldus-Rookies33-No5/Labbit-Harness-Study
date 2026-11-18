"""한국어 사용자 설명에서 BOLA 대상·URL 허가 범위·목표를 결정적으로 추출한다."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit


class BolaPromptError(ValueError):
    """설명에서 안전한 실행 범위를 한 가지로 확정할 수 없음."""


@dataclass(frozen=True, slots=True)
class BolaPromptSpec:
    origin: str
    allowed_url_paths: tuple[str, ...]
    seed_urls: tuple[str, ...]
    goal: str
    description: str

    @property
    def task(self) -> str:
        scope = ", ".join(self.allowed_url_paths)
        return (
            f"사용자 설명에 따른 BOLA/IDOR 점검. 대상: {self.origin}; "
            f"허가 URL 경로: {scope}; 목표: {self.goal}"
        )


def parse_bola_prompt(description: str, goal: str) -> BolaPromptSpec:
    """`대상:`과 `허가 범위:`가 명시된 설명만 실행 가능한 구조로 변환한다."""
    target = re.search(r"(?im)^\s*대상\s*:\s*(https?://[^\s]+)", description)
    scope = re.search(r"(?im)^\s*허가\s*범위\s*:\s*(.+)$", description)
    if not target or not scope:
        raise BolaPromptError("설명에 '대상:'과 '허가 범위:'를 모두 입력해야 합니다.")
    raw_target = target.group(1).rstrip(".,;)")
    parsed = urlsplit(raw_target)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise BolaPromptError("대상은 자격증명 없는 HTTP(S) URL이어야 합니다.")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    paths = _scope_paths(scope.group(1))
    if parsed.path not in {"", "/"}:
        paths = tuple(dict.fromkeys((parsed.path, *paths)))
    if not paths:
        raise BolaPromptError("허가 범위에 최소 한 개의 /경로 또는 /경로/**가 필요합니다.")
    if not goal.strip():
        raise BolaPromptError("목표를 입력해야 합니다.")
    seeds = tuple(origin + _seed_path(path) for path in paths)
    return BolaPromptSpec(origin, paths, seeds, goal.strip(), description.strip())


def _scope_paths(text: str) -> tuple[str, ...]:
    if re.search(
        r"(?:대상|같은)\s*호스트\s*(?:의\s*)?(?:전체|모든)\s*경로", text
    ) and not re.search(r"제외|않는다|금지", text):
        return ("/**",)
    candidates = re.findall(
        r"(?<![A-Za-z0-9가-힣:])/(?!/)[A-Za-z0-9._~!$&'()*+,;=:@%{}-]+"
        r"(?:/[A-Za-z0-9._~!$&'()*+,;=:@%{}-]+)*",
        text,
    )
    cleaned: list[str] = []
    for value in candidates:
        path = value.rstrip(".。)")
        if "?" in path or "#" in path or not path.startswith("/"):
            raise BolaPromptError("허가 경로에는 Query나 Fragment를 넣을 수 없습니다.")
        if path not in cleaned:
            cleaned.append(path)
    return tuple(cleaned)


def _seed_path(pattern: str) -> str:
    if pattern.endswith("/**"):
        return pattern[:-3].rstrip("/") or "/"
    return pattern
