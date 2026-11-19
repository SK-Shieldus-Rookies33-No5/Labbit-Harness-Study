import json

import httpx

from base_harness.verdict_classifier import fit, predict


def test_profile_predict_and_missing_evidence():
    vectors = {"allowed": [1, 0], "denied": [0, 1], "unknown": [-1, 0]}

    def embeddings(request):
        assert request.url.path == "/v1/embeddings"
        data = json.loads(request.content)
        (quote,) = json.loads(data["input"])["quotes"]
        return httpx.Response(
            200, json={"model": data["model"], "data": [{"embedding": vectors[quote]}]}
        )

    examples = [
        {"check": "demo", "quotes": [q], "label": label}
        for q, label in zip(vectors, ("PASS", "FAIL", "REVIEW"), strict=True)
    ]
    common = {"run_id": "r", "worker_run_id": "w", "intent_id": "i"}
    snap = dict(
        common,
        snapshot_id="s",
        finding_check="demo",
        finding_target="t",
        call_id="c",
        transaction_id="c",
        field="/body",
        quote="denied",
        masked_transaction={"body": "denied"},
    )
    record = dict(
        common, vulnerability_id="v", snapshot_ids=["s"], finding={"check": "demo", "target": "t"}
    )
    report = {"run_id": "r", "evidence_snapshots": [snap], "vulnerabilities": [record]}
    with httpx.Client(base_url="http://localhost", transport=httpx.MockTransport(embeddings)) as c:
        profile = fit(c, "encoder", examples)
        assert predict(c, profile, report)["results"][0]["advisory_verdict"] == "FAIL"
        snap["quote"] = "absent"
        assert predict(c, profile, report)["results"][0]["advisory_verdict"] == "REVIEW"
