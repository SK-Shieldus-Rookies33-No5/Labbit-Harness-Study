"""Evaluator-only deterministic selection; never loaded by the model runner."""

import argparse
import csv
import hashlib
import json
import random
from html.parser import HTMLParser
from pathlib import Path


class Form(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields = {}
        self.select = None
        self.action = None
        self.method = None
        self.scripted = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.action, self.method = a.get("action"), a.get("method", "GET").upper()
        if tag == "input":
            if a.get("type") == "button":
                self.scripted = True
            if a.get("name") and a.get("type") not in {"button", "submit"}:
                self.fields[a["name"]] = a.get("value", "")
        if tag == "select":
            self.select = a.get("name")
        if tag == "option" and "selected" in a and self.select:
            self.fields[self.select] = a.get("value", "")
        if tag == "textarea" and a.get("name"):
            self.fields[a["name"]] = ""

    def handle_endtag(self, tag):
        if tag == "select":
            self.select = None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("source", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    output = args.output
    (output / "evaluator").mkdir(parents=True, exist_ok=True)
    (output / "plans").mkdir(exist_ok=True)
    labels = {
        r[0]: r[2] == "true"
        for r in csv.reader(
            args.source.joinpath("expectedresults-1.2.csv").read_text().splitlines()
        )
        if len(r) >= 3 and r[1] == "sqli"
    }
    eligible, excluded = [], []
    for path in sorted(args.source.glob("src/main/webapp/sqli-*/*.html")):
        name = path.stem
        if name not in labels:
            continue
        form = Form()
        form.feed(path.read_text())
        source = args.source / "src/main/java/org/owasp/benchmark/testcode" / (name + ".java")
        text = source.read_text()
        if (
            form.scripted
            or form.method != "POST"
            or not form.fields.get(name)
            or "request.getParameter" not in text
            or '"SELECT ' not in text
            or any(s in text for s in (".executeUpdate(", ".addBatch(", "getCookies()"))
        ):
            excluded.append({"id": name, "reason": "Outside plain POST parameter SELECT profile"})
            continue
        eligible.append(
            {
                "id": name,
                "url": "https://localhost:8443" + form.action,
                "parameter": name,
                "fields": form.fields,
                "form_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    rng = random.Random(20261113)
    chosen = []
    for label in (True, False):
        group = [c for c in eligible if labels[c["id"]] == label]
        print("eligible", label, len(group))
        chosen.extend(rng.sample(group, 10))
    rng.shuffle(chosen)
    selection = {
        "seed": 20261113,
        "selected": [c["id"] for c in chosen],
        "reason": "Seeded 10/10 sample of plain POST form SELECT cases; no live outcomes used",
        "excluded": excluded,
        "eligible_not_selected": [c["id"] for c in eligible if c not in chosen],
    }
    output.joinpath("evaluator/selection.json").write_text(json.dumps(selection, indent=2))
    output.joinpath("evaluator/labels.json").write_text(
        json.dumps({c["id"]: labels[c["id"]] for c in chosen}, indent=2)
    )
    output.joinpath("plans/cases.json").write_text(json.dumps(chosen, indent=2))
    plans = [
        {
            "id": c["id"],
            "check": "sqli",
            "target": c["url"],
            "task": "Use benchmark_plan, send ALL nine POST requests in order, inspect with "
            "http_extract and http_compare, then benchmark_verify. Finish without duplicating "
            "the finding. Do not request source code or expected labels.",
        }
        for c in chosen
    ]
    output.joinpath("plans/scan-plan.json").write_text(json.dumps(plans, indent=2))


if __name__ == "__main__":
    main()
