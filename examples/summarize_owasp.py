"""Evaluator-only aggregation, schema checks and dataset index; safe during execution."""

import argparse
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

from jsonschema import validate

from base_harness.tools.transactions import resolve_pointer


def summarize(root: Path, *, finished=False):
    labels = json.loads((root / "evaluator/labels.json").read_text())
    cases = json.loads((root / "plans/cases.json").read_text())
    schema = json.loads(
        (Path(__file__).resolve().parents[1] / "schemas/report-v2.schema.json").read_text()
    )
    counts = Counter()
    matrix = {"vulnerable": Counter(), "nonvulnerable": Counter()}
    rows, index, reviews = [], [], []
    groups = defaultdict(list)
    tokens = Counter()
    seconds = 0
    errors, bad_quotes = [], []
    for repeat in range(1, 4):
        for case in cases:
            name = case["id"]
            folder = root / "runs" / f"{name}-r{repeat}"
            path = folder / "result.json"
            if not path.exists():
                rows.append(
                    {
                        "case": name,
                        "repeat": repeat,
                        "status": "not_completed",
                        "reason": "Runner ended without result" if finished else "Pending",
                    }
                )
                continue
            result = json.loads(path.read_text())
            findings = result.get("findings", [])
            matching = [f for f in findings if f["check"] == "sqli" and f["target"] == case["url"]]
            verdict = matching[0]["verdict"] if len(matching) == 1 else "MISSING"
            incomplete = result["stop_reason"] != "completed" or len(matching) != 1
            counts[verdict] += 1
            counts["incomplete"] += incomplete
            matrix["vulnerable" if labels[name] else "nonvulnerable"][verdict] += 1
            groups[name].append(verdict if not incomplete else "INCOMPLETE")
            tokens.update(result.get("usage", {}))
            if result.get("ended_at"):
                seconds += (
                    datetime.fromisoformat(result["ended_at"])
                    - datetime.fromisoformat(result["started_at"])
                ).total_seconds()
            run_id = result.get("run_id")
            tx = []
            if run_id:
                report = folder / f"{run_id}.json"
                try:
                    validate(json.loads(report.read_text()), schema)
                except Exception as exc:
                    errors.append({"path": str(report.relative_to(root)), "error": str(exc)})
                transactions = folder / f"{run_id}.transactions.jsonl"
                if transactions.exists():
                    tx = [json.loads(line) for line in transactions.read_text().splitlines()]
            by_id = {t["transaction_id"]: t for t in tx}
            for finding in findings:
                for evidence in finding.get("evidence", []):
                    record = by_id.get(evidence["call_id"])
                    valid = record is not None
                    if valid and evidence.get("quote"):
                        try:
                            valid = evidence["quote"] in resolve_pointer(record, evidence["field"])
                        except Exception:
                            valid = False
                    if not valid:
                        bad_quotes.append({"case": name, "repeat": repeat, "evidence": evidence})
            row = {
                "case": name,
                "repeat": repeat,
                "run_id": run_id,
                "verdict": verdict,
                "stop_reason": result["stop_reason"],
                "incomplete": incomplete,
                "error": result.get("error", ""),
                "vulnerable_label": labels[name],
            }
            rows.append(row)
            reviews.append(
                {
                    "case": name,
                    "repeat": repeat,
                    "run_id": run_id,
                    "transactions": str(
                        (folder / f"{run_id}.transactions.jsonl").relative_to(root)
                    ),
                    "review_status": "pending_independent_evidence_review",
                    "note": "Schema/citation validation is not independent evidence review.",
                }
            )
            for category in ("model-http", "target-http"):
                records = sorted(
                    (folder / category).glob("*/request.json"),
                    key=lambda p: json.loads(p.read_text())["started_at"],
                )
                for ordinal, request in enumerate(records):
                    directory = request.parent
                    entry = {
                        "case": name,
                        "repeat": repeat,
                        "run_id": run_id,
                        "channel": category,
                        "ordinal": ordinal,
                        "path": str(directory.relative_to(root)),
                        "response_present": (directory / "response.body").exists(),
                    }
                    if category == "target-http" and ordinal < len(tx):
                        entry["tool_call_id"] = tx[ordinal]["transaction_id"]
                    index.append(entry)
    done = sum(counts[v] for v in ("PASS", "FAIL", "REVIEW", "MISSING"))
    tp, fp = matrix["vulnerable"]["FAIL"], matrix["nonvulnerable"]["FAIL"]
    fn, tn = matrix["vulnerable"]["PASS"], matrix["nonvulnerable"]["PASS"]
    full_groups = [v for v in groups.values() if len(v) == 3 and "INCOMPLETE" not in v]
    metrics = {
        "updated_at": datetime.now(UTC).isoformat(),
        "expected": 60,
        "finished": finished,
        "results": done,
        "pending_or_unattempted": 60 - done,
        "counts": dict(counts),
        "verdict_coverage": (done - counts["MISSING"]) / 60,
        "definite_coverage": (counts["PASS"] + counts["FAIL"]) / 60,
        "confusion": {k: dict(v) for k, v in matrix.items()},
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "precision_definite_only": tp / (tp + fp) if tp + fp else None,
        "recall_definite_only": tp / (tp + fn) if tp + fn else None,
        "metric_scope": (
            "Precision/recall exclude REVIEW and missing. Error-based selected subset only."
        ),
        "three_repeat_complete_cases": len(full_groups),
        "three_repeat_agree_cases": sum(len(set(v)) == 1 for v in full_groups),
        "three_repeat_agreement": (
            sum(len(set(v)) == 1 for v in full_groups) / len(full_groups) if full_groups else None
        ),
        "tokens": dict(tokens),
        "harness_elapsed_seconds_sum": seconds,
        "schema_errors": errors,
        "invalid_citations": bad_quotes,
        "unsupported_assertions": "Independent evidence review pending; not asserted to be zero.",
        "capture_records": dict(Counter(r["channel"] for r in index)),
    }
    reports = root / "reports"
    (reports / "metrics.json").write_text(json.dumps(metrics, indent=2))
    (reports / "outcomes.json").write_text(json.dumps(rows, indent=2))
    (root / "evaluator/evidence-review.json").write_text(json.dumps(reviews, indent=2))
    (root / "dataset-index.jsonl").write_text("".join(json.dumps(r) + "\n" for r in index))
    (reports / "summary.md").write_text(
        f"# OWASP SQLi pilot\n\n{done}/60 results; {60 - done} pending or unattempted.\n\n"
        f"PASS {counts['PASS']}, FAIL {counts['FAIL']}, REVIEW {counts['REVIEW']}, "
        f"missing {counts['MISSING']}, incomplete {counts['incomplete']}.\n\n"
        f"TP {tp}, FP {fp}, FN {fn}, TN {tn}. REVIEW is separate and is not a false negative.\n\n"
        "Error-based POST form SELECT subset only. This is not a full Benchmark score. "
        "Live independent sessions collect fresh HTTP samples each time. "
        "Independent evidence review remains pending.\n\n"
        "See metrics.json for scoped precision/recall, coverage, repeat agreement, usage, "
        "schema and citation validation. dataset-index.jsonl maps model/target HTTP archives "
        "to case, repetition and Harness run.\n"
    )
    return metrics


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("experiment", type=Path)
    p.add_argument("--finished", action="store_true")
    args = p.parse_args()
    print(json.dumps(summarize(args.experiment.resolve(), finished=args.finished), indent=2))
