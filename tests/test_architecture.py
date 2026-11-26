"""README의 의존 규칙을 강제한다. 모듈이 서로를 import하면 여기서 실패한다."""

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent / "src" / "base_harness"
SHARED = {
    "types",
    "protocols",
    "errors",
    "config",
    "redaction",
    "prompts",
    "deadline",
    "worker_profiles",
    "text_tools",
    "original_receipts",
    "settlement",
    "run_db",
    "sqlite_snapshot",
    "capture_generation",
    "documents",
    "auth_contract",
    "xss_workflow",
    "xss_browser_evidence",
    "xss_discovery_followup",
}
MODULES = [
    "model",
    "tools",
    "policy",
    "audit",
    "report",
    "loop",
    "safety",
    "planner",
    "engine",
    "traffic",
    "server",
]


def _internal_imports(path: Path) -> set[str]:
    """파일이 import하는 base_harness 최상위 하위 모듈 이름."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            parts = node.module.split(".")
            if parts[0] == "base_harness" and len(parts) > 1:
                found.add(parts[1])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[0] == "base_harness" and len(parts) > 1:
                    found.add(parts[1])
    return found


@pytest.mark.parametrize("module", MODULES)
def test_module_depends_only_on_shared_contracts(module):
    for path in (SRC / module).rglob("*.py"):
        allowed = {module, "engine"} if module == "server" else {module}
        illegal = _internal_imports(path) - SHARED - allowed
        assert not illegal, f"{path.relative_to(SRC)} imports {sorted(illegal)}"


@pytest.mark.parametrize("name", sorted(SHARED))
def test_shared_contracts_do_not_depend_on_modules(name):
    assert _internal_imports(SRC / f"{name}.py") <= SHARED


def test_sqlite_snapshot_dependency_points_to_shared_helper():
    for path in (SRC / "run_db.py", SRC / "traffic" / "store.py"):
        assert "sqlite_snapshot" in _internal_imports(path)
    assert _internal_imports(SRC / "sqlite_snapshot.py") <= {"errors"}


def test_only_config_reads_environment():
    offenders = [
        str(path.relative_to(SRC))
        for path in SRC.rglob("*.py")
        if path.name != "config.py" and "os.environ" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []
