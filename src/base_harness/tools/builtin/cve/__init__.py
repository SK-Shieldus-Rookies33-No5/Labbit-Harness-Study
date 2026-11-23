"""CVE 후보의 적용 조건을 보수적으로 분류하는 오프라인 도구."""

from .applicability import cve_applicability_tool

__all__ = ["cve_applicability_tool"]
