"""Build the test contract triage inventory from pytest collection output (repository root)."""

import argparse
import ast
import csv
import re
import sys
from collections import Counter
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("collection", type=Path)
parser.add_argument("output", type=Path)
args = parser.parse_args()
collected = Counter()
for line in args.collection.read_text().splitlines():
    if line.startswith("tests/") and "::" in line:
        file, node = line.split("[", 1)[0].split("::", 1)
        collected[file, node.split("::")[-1]] += 1
counts = Counter()
rows = []
for f in sorted(Path("tests").rglob("test_*.py")):
    tree = ast.parse(f.read_text())
    for n in ast.walk(tree):
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) or not n.name.startswith(
            "test_"
        ):
            continue
        asserts = [a for a in ast.walk(n) if isinstance(a, ast.Assert)]
        calls = [ast.unparse(c.func) for c in ast.walk(n) if isinstance(c, ast.Call)]
        conds = [a.test for a in asserts]
        flags = []
        if any(isinstance(c, ast.Call) and ast.unparse(c.func) == "all" for c in conds):
            flags.append("ALL")
        if any(
            isinstance(c, ast.Compare)
            and any(isinstance(o, (ast.Gt, ast.GtE, ast.Lt, ast.LtE)) for o in c.ops)
            and "status_code" in ast.unparse(c)
            for a in conds
            for c in ast.walk(a)
        ):
            flags.append("HTTP_RANGE")
        if any(
            any(
                isinstance(x, ast.Attribute)
                and x.attr
                in (
                    "call_count",
                    "assert_called_once",
                    "assert_called_once_with",
                    "assert_not_called",
                )
                for x in ast.walk(a)
            )
            for a in [n]
        ):
            flags.append("CALL_COUNT")
        if any(re.search(r"\.(exists|is_file|is_dir)\(", ast.unparse(c)) for c in conds):
            flags.append("PATH")
        if any(
            any(isinstance(x, ast.Constant) and x.value == "[masked]" for x in ast.walk(c))
            for c in conds
        ):
            flags.append("MASK")
        if not asserts and "pytest.raises" not in calls:
            flags.append("DELEGATED")
        if any(c in ("time.sleep", "sleep") for c in calls):
            flags.append("SLEEP")
        if any(
            isinstance(x, ast.Attribute) and x.attr.startswith("_") and not x.attr.startswith("__")
            for c in conds
            for x in ast.walk(c)
        ):
            flags.append("PRIVATE")
        if any("PROMPT" in ast.unparse(c) for c in conds):
            flags.append("PROMPT")
        num = collected.pop((str(f), n.name), 0)
        rows.append(
            (
                str(f),
                n.lineno,
                n.name,
                num,
                len(asserts),
                calls.count("pytest.raises"),
                ",".join(flags) or "—",
            )
        )
        counts.update(flags)
match = re.search(r"(\d+) tests? collected", args.collection.read_text())
if (
    collected
    or not match
    or int(match[1]) != sum(r[3] for r in rows)
    or any(not r[3] for r in rows)
):
    sys.exit("Collection does not match test function inventory; investigate before publishing")
with args.output.open("w", encoding="utf-8", newline="") as out:
    writer = csv.writer(out, delimiter="\t", lineterminator="\n")
    writer.writerow(
        (
            "파일",
            "행",
            "테스트 함수",
            "수집 사례",
            "assert 구문",
            "pytest.raises 호출",
            "정적 재검토 단서",
        )
    )
    writer.writerows(rows)
print(
    len(rows),
    sum(bool(r[3]) for r in rows),
    len({r[0] for r in rows}),
    counts,
    sum(r[-1] != "—" for r in rows),
)
