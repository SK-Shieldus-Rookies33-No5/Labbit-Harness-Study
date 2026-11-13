"""도구 출력의 프롬프트 인젝션 의심 신호 탐지."""

from .injection import PatternOutputGuard

__all__ = ["PatternOutputGuard"]
