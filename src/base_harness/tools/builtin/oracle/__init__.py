"""Machine oracle tool: deterministic replay of code-owned recipes over a recorded request.

`catalog` holds the recipes and the host re-check of each oracle kind, `verdict` the verdict
table; both are pure. `baseline` resolves the recorded request, `gateway` is the only path from
the child process to the target, `runner_process` runs the child, `capsule` checks what it
returned, and `adapter` puts them together as the `pentest_oracle` tool.
"""

from .adapter import pentest_oracle_tool
from .runner_process import OracleProcesses

__all__ = ["OracleProcesses", "pentest_oracle_tool"]
