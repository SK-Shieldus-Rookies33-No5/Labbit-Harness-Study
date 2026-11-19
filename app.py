"""Run an experiment from the repository root.

Usage:
    python app.py experiments/bank-file-download.json
    python app.py experiments/bank-file-download.json --auto-approve-in-scope
    python app.py check experiments/bank-file-download.json
"""

import sys
from collections.abc import Sequence

from base_harness.run_plan import main as run_plan_main


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in {"run", "check"}:
        args.insert(0, "run")
    return run_plan_main(args)


if __name__ == "__main__":
    raise SystemExit(main())
