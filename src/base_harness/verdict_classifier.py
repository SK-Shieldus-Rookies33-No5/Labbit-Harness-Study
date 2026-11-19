"""Offline advisory classification of exported evidence using a local llama.cpp encoder."""

import argparse
import json
import math
from collections import Counter
from pathlib import Path

import httpx

from base_harness.evaluation import _citation_problem
from base_harness.types import EvidenceRef, Verdict


def unit(vector):
    if (
        not isinstance(vector, list)
        or not vector
        or not all(type(x) in (float, int) and math.isfinite(x) for x in vector)
    ):
        raise ValueError("expected a finite embedding vector")
    norm = math.hypot(*vector)
    if not norm or not math.isfinite(norm):
        raise ValueError("invalid embedding norm")
    return [x / norm for x in vector]


def embed(client, model, sample):
    # Keep the input identical for training and prediction. Exclude prior verdicts.
    check, quotes = sample["check"], sample["quotes"]
    if not isinstance(check, str) or not check.strip():
        raise ValueError("check must be a nonempty string")
    if (
        not isinstance(quotes, list)
        or not quotes
        or not all(isinstance(q, str) and q.strip() for q in quotes)
    ):
        raise ValueError("quotes must contain evidence text")
    content = json.dumps({"check": check, "quotes": quotes}, ensure_ascii=False)
    response = client.post("/v1/embeddings", json={"model": model, "input": content})
    response.raise_for_status()
    body = response.json()
    if body["model"] != model or len(body["data"]) != 1:
        raise ValueError("unexpected encoder response")
    return unit(body["data"][0]["embedding"])


def fit(client, model, examples):
    sums = {}
    for sample in examples:
        label = Verdict(sample["label"])
        vector = embed(client, model, sample)
        previous = sums.setdefault(label, [0.0] * len(vector))
        sums[label] = [a + b for a, b in zip(previous, vector, strict=True)]
    if set(sums) != set(Verdict):
        raise ValueError("provide human-labelled examples for PASS, FAIL and REVIEW")
    centers = {label: unit(values) for label, values in sums.items()}
    if len({len(v) for v in centers.values()}) != 1:
        raise ValueError("encoder dimension changed during training")
    return {"version": 1, "model": model, "centers": centers}


def predict(client, profile, report):
    if profile["version"] != 1 or set(profile["centers"]) != set(Verdict):
        raise ValueError("invalid classifier profile")
    centers = {label: unit(v) for label, v in profile["centers"].items()}
    snapshots = report["evidence_snapshots"]
    ids = Counter(s["snapshot_id"] for s in snapshots)
    by_id = {s["snapshot_id"]: s for s in snapshots}
    results = []
    for record in report["vulnerabilities"]:
        finding = record["finding"]
        refs = record["snapshot_ids"]
        quotes = []
        for ref in refs:
            s = by_id.get(ref)
            if (
                not s
                or ids[ref] != 1
                or not (
                    s["run_id"] == record["run_id"] == report["run_id"]
                    and s["worker_run_id"] == record["worker_run_id"]
                    and s["intent_id"] == record["intent_id"]
                    and s["finding_check"] == finding["check"]
                    and s["finding_target"] == finding["target"]
                    and isinstance(s["quote"], str)
                    and s["quote"].strip()
                )
            ):
                break
            evidence = EvidenceRef(call_id=s["call_id"], field=s["field"], quote=s["quote"])
            if not s["transaction_id"] or _citation_problem(
                evidence, {s["transaction_id"]: s["masked_transaction"]}
            ):
                break
            quotes.append(s["quote"])
        scores = {}
        verdict = Verdict.REVIEW
        if quotes and len(quotes) == len(refs) and not finding.get("missing_evidence"):
            vector = embed(client, profile["model"], {"check": finding["check"], "quotes": quotes})
            scores = {
                label: sum(a * b for a, b in zip(center, vector, strict=True))
                for label, center in centers.items()
            }
            winners = [label for label, score in scores.items() if score == max(scores.values())]
            if len(winners) == 1:
                verdict = Verdict(winners[0])
        results.append(
            {
                "vulnerability_id": record["vulnerability_id"],
                "advisory_verdict": verdict,
                "snapshot_ids": refs,
                "cosine_scores": scores,
            }
        )
    return {"run_id": report["run_id"], "model": profile["model"], "results": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8081)
    commands = parser.add_subparsers(dest="command", required=True)
    train = commands.add_parser("fit")
    train.add_argument("examples", type=Path)
    train.add_argument("--model", required=True)
    evaluate = commands.add_parser("predict")
    evaluate.add_argument("profile", type=Path)
    evaluate.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        with httpx.Client(
            base_url=f"http://127.0.0.1:{args.port}", trust_env=False, timeout=30
        ) as client:
            if args.command == "fit":
                output = fit(client, args.model, json.loads(args.examples.read_text()))
            else:
                output = predict(
                    client,
                    json.loads(args.profile.read_text()),
                    json.loads(args.report.read_text()),
                )
        print(json.dumps(output, ensure_ascii=False))
    except (OSError, ValueError, TypeError, IndexError, KeyError, httpx.HTTPError) as exc:
        parser.exit(1, f"classification failed: {exc}\n")


if __name__ == "__main__":
    main()
