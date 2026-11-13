"""기본 HTTP·파일 조회와 판정 기록 도구를 제공한다."""

from base_harness.types import ToolSpec

from .files import read_file_tool
from .findings import report_finding_tool
from .http import http_get_tool

__all__ = ["http_get_tool", "read_file_tool", "report_finding_tool", "default_tools"]


def default_tools() -> list[ToolSpec]:
    """기본 제공 도구를 등록 순서대로 반환한다."""
    return [http_get_tool(), read_file_tool(), report_finding_tool()]
