"""Pure row matching and reduction for the pinned vulnerable-lab benchmark."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import asdict, dataclass

from .contracts import route_matches

PROVENANCES = ("harness_verifier", "harness_contract", "retrospective_replay", "owner_supplied")
HEADLINE = frozenset(PROVENANCES[:2])
MODES = ("class_blind", "class_given")
SECONDARY = frozenset({"C3-06", "C3-13", "C3-20", "C4-13", "C5-13", "C5-20", "C6-27"})
VERIFIER_CLASSES = {
    ("sqlmap_sqli_scan", "sqli"): "SQL Injection",
    ("pentest_oracle", "sqli"): "SQL Injection",
    ("pentest_oracle", "open_redirect"): "리다이렉트",
    ("pentest_oracle", "ssti"): "SSTI",
    ("bola_verify_case", "bola"): "부적절한 이용자 인가",
    ("xss_verify_reflected", "xss"): "XSS",
    ("xss_verify_dom", "xss"): "XSS",
    ("xss_verify_stored", "xss"): "XSS",
    ("xss_verify_stored_generic", "xss"): "XSS",
    ("file_download_verify", "file-download-path-traversal"): "파일 다운로드",
}
RULE_CLASSES = {
    "sensitive_value": "중요정보 평문노출",
    "debug_disclosure": "시스템 운영정보 노출",
    "cors_credentials": "시스템 운영정보 노출",
    "directory_listing": "디렉토리 목록 노출",
    "cookie_attributes": "Cookie attributes",
}


@dataclass(frozen=True)
class Row:
    key: str
    method: str
    path: str
    category: str
    vulnerable: bool
    required_caller: str = "any"

    @property
    def opaque_id(self):
        return hashlib.sha256(("vuln-lab-v1/" + self.key).encode()).hexdigest()[:24]


@dataclass(frozen=True, order=True)
class Decision:
    method: str
    path: str
    category: str
    verdict: str
    provenance: str
    source: str
    # Single observations cannot establish that the whole control was exercised.
    exhaustive: bool = False
    screen_id: str = ""
    caller: str = "unclassified"
    record_id: str = ""


def match(rows, method, path, screen_id=""):
    if method == "화면":
        return next(
            (
                r
                for r in rows
                if r.method == method and r.opaque_id == screen_id and path == "/info"
            ),
            None,
        )
    matches = [r for r in rows if r.method == method and route_matches(r.path, path)]
    if not matches:
        return None
    best = min(r.path.count("{") for r in matches)
    winners = [r for r in matches if r.path.count("{") == best]
    if len(winners) != 1:
        raise ValueError("ambiguous route templates")
    return winners[0]


def _classify(row, d):
    if d.category == row.category or (
        row.key == "C4-06" and d.category == "시스템 운영정보 노출" and d.verdict == "FAIL"
    ):
        return "primary"
    if d.category == "시스템 운영정보 노출" and row.key in SECONDARY:
        return "secondary_label_hit"
    return "unlabeled_positive"


def _metrics(rows, provenances):
    pos = [
        r
        for r in rows
        if any(d["provenance"] in provenances and d["verdict"] == "FAIL" for d in r["primary"])
    ]
    vulnerable = sum(r["vulnerable"] for r in rows)
    controls = len(rows) - vulnerable
    tp = sum(r["vulnerable"] for r in pos)
    fp = len(pos) - tp
    return dict(
        tp=tp,
        vulnerable=vulnerable,
        recall=tp / vulnerable if vulnerable else None,
        fp=fp,
        controls=controls,
        fpr=fp / controls if controls else None,
        fpr_measurable=bool(controls),
    )


def score(rows, decisions, mode="class_blind"):
    if mode not in MODES:
        raise ValueError("unknown producer mode")
    by_id = defaultdict(list)
    unmatched = []
    for d in sorted(set(decisions)):
        if d.provenance not in (*PROVENANCES, "judge") or d.verdict not in (
            "PASS",
            "FAIL",
            "REVIEW",
        ):
            raise ValueError("invalid decision")
        row = match(rows, d.method, d.path, d.screen_id)
        if row is None or (row.required_caller != "any" and row.required_caller != d.caller):
            unmatched.append(d.source)
        else:
            by_id[row.key].append(d)
    results = []
    for row in sorted(rows, key=lambda r: r.opaque_id):
        buckets = {k: [] for k in ("primary", "unlabeled_positive", "secondary_label_hit", "judge")}
        outcome = "unresolved"
        for d in by_id[row.key]:
            kind = _classify(row, d)
            entry = {k: v for k, v in asdict(d).items() if k not in ("path", "method", "screen_id")}
            if d.provenance == "judge":
                buckets["judge"].append(dict(entry, attribution=kind))
                continue
            if kind == "primary" or d.verdict == "FAIL":
                buckets[kind].append(entry)
            if kind == "primary" and d.provenance in HEADLINE:
                if d.verdict == "FAIL":
                    outcome = "positive"
                elif d.verdict == "PASS" and d.exhaustive and outcome != "positive":
                    outcome = "demonstrated_control"
        results.append(
            dict(
                id=row.opaque_id,
                category=row.category,
                vulnerable=row.vulnerable,
                outcome=outcome,
                reason={
                    "positive": "admitted_violation",
                    "unresolved": "no_decisive_evidence",
                    "demonstrated_control": "obligation_demonstrated",
                }[outcome],
                **buckets,
            )
        )

    def summarize(group):
        return {
            **_metrics(group, HEADLINE),
            "outcomes": {
                k: sum(r["outcome"] == k for r in group)
                for k in ("positive", "demonstrated_control", "unresolved")
            },
            "by_provenance": {p: _metrics(group, {p}) for p in PROVENANCES},
            "decisive_controls": sum(
                not r["vulnerable"] and r["outcome"] != "unresolved" for r in group
            ),
            "unlabeled_control_rows": sum(
                not r["vulnerable"] and bool(r["unlabeled_positive"]) for r in group
            ),
            "secondary_label_rows": sum(bool(r["secondary_label_hit"]) for r in group),
            "judge": _metrics(
                [
                    dict(r, primary=[d for d in r["judge"] if d["attribution"] == "primary"])
                    for r in group
                ],
                {"judge"},
            ),
        }

    classes = sorted({r.category for r in rows})
    return results, dict(
        schema_version=1,
        admission_version=1,
        producer_mode=mode,
        **summarize(results),
        by_class={c: summarize([r for r in results if r["category"] == c]) for c in classes},
        unmatched_sources=sorted(set(unmatched)),
    )
