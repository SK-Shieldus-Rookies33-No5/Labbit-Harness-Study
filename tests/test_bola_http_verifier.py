"""두 사용자 HAR 기반 범용 JSON·파일 BOLA Worker 검사."""

from __future__ import annotations

import base64
import json

import httpx

from base_harness.types import Verdict
from base_harness.workers import run_bola_har_worker


def test_har_worker_replays_json_and_file_downloads_without_exporting_secrets(
    tmp_path,
) -> None:
    owner_har = tmp_path / "owner.har"
    requester_har = tmp_path / "requester.har"
    owner_har.write_text(
        json.dumps(
            har(
                "owner-secret",
                "account-a",
                "file-a.pdf",
                {"id": "account-a", "nickname": "owner"},
                b"OWNER PDF",
            )
        ),
        encoding="utf-8",
    )
    requester_har.write_text(
        json.dumps(
            har(
                "requester-secret",
                "account-b",
                "file-b.pdf",
                {"id": "account-b", "nickname": "requester"},
                b"REQUESTER PDF",
            )
        ),
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("Authorization")
        if request.url.path == "/accounts/account-a":
            return httpx.Response(
                200,
                json={"id": "account-a", "nickname": "owner"},
                headers={"Cache-Control": "no-store"},
            )
        if request.url.path == "/accounts/account-b":
            return httpx.Response(
                200,
                json={"id": "account-b", "nickname": "requester"},
                headers={"Cache-Control": "no-store"},
            )
        if request.url.path == "/files/file-a.pdf":
            assert token in {"Bearer owner-secret", "Bearer requester-secret"}
            return httpx.Response(
                200,
                content=b"OWNER PDF",
                headers={"Content-Type": "application/pdf", "Cache-Control": "private"},
            )
        if request.url.path == "/files/file-b.pdf":
            return httpx.Response(
                200,
                content=b"REQUESTER PDF",
                headers={"Content-Type": "application/pdf", "Cache-Control": "private"},
            )
        return httpx.Response(404, json={"code": "NOT_FOUND"})

    output = run_bola_har_worker(
        origin="https://bank.example",
        owner_har=owner_har,
        requester_har=requester_har,
        out_dir=tmp_path / "runs",
        transport=httpx.MockTransport(handler),
    )
    failures = [item for item in output.run.result.findings if item.verdict is Verdict.FAIL]
    assert {item.reason_code for item in failures} == {
        "BOLA_CASE_READ_CONFIRMED",
        "BOLA_CASE_FILE_READ_CONFIRMED",
    }
    assert output.candidates_path.exists()
    assert output.candidates_path.suffix == ".md"
    candidate_text = output.candidates_path.read_text(encoding="utf-8")
    assert "자동 생성한 사이트 연결 프로필" in candidate_text
    assert "https://bank.example/accounts/{object_id}" in candidate_text
    assert "json" not in output.run.reports
    exported = output.run.transactions_path.read_text(encoding="utf-8")
    assert "owner-secret" not in exported
    assert "requester-secret" not in exported
    assert '"sha256"' in exported


def test_har_worker_uses_bystander_to_downgrade_public_resources(tmp_path) -> None:
    owner_har = tmp_path / "owner.har"
    requester_har = tmp_path / "requester.har"
    bystander_har = tmp_path / "bystander.har"
    owner_har.write_text(
        json.dumps(har("owner-secret", "account-a", "file-a.pdf", {"id": "account-a"}, b"A")),
        encoding="utf-8",
    )
    requester_har.write_text(
        json.dumps(
            har("requester-secret", "account-b", "file-b.pdf", {"id": "account-b"}, b"B")
        ),
        encoding="utf-8",
    )
    bystander_har.write_text(
        json.dumps(
            har("bystander-secret", "account-c", "file-c.pdf", {"id": "account-c"}, b"C")
        ),
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        object_id = request.url.path.rsplit("/", 1)[-1]
        if request.url.path.startswith("/accounts/"):
            return httpx.Response(
                200,
                json={"id": object_id},
                headers={"Cache-Control": "no-store"},
            )
        return httpx.Response(
            200,
            content=object_id.encode(),
            headers={"Content-Type": "application/pdf", "Cache-Control": "private"},
        )

    output = run_bola_har_worker(
        origin="https://bank.example",
        owner_har=owner_har,
        requester_har=requester_har,
        bystander_har=bystander_har,
        out_dir=tmp_path / "runs-public",
        transport=httpx.MockTransport(handler),
    )
    assert not any(item.verdict is Verdict.FAIL for item in output.run.result.findings)
    assert any(
        item.reason_code == "PUBLIC_OR_SHARED_RESOURCE"
        for item in output.run.result.findings
    )


def test_har_worker_replans_and_requests_approval_for_reversible_write(tmp_path) -> None:
    owner_har = tmp_path / "owner-write.har"
    requester_har = tmp_path / "requester-write.har"
    owner_document = {"id": "account-a", "nickname": "owner"}
    requester_document = {"id": "account-b", "nickname": "requester"}
    owner = har("owner-secret", "account-a", "file-a.pdf", owner_document, b"A")
    requester = har(
        "requester-secret", "account-b", "file-b.pdf", requester_document, b"B"
    )
    owner["log"]["entries"] = owner["log"]["entries"][:1]
    requester["log"]["entries"] = requester["log"]["entries"][:1]
    owner["log"]["entries"].append(
        write_entry("owner-secret", "account-a", {"nickname": "owner"}, owner_document)
    )
    requester["log"]["entries"].append(
        write_entry(
            "requester-secret",
            "account-b",
            {"nickname": "requester"},
            requester_document,
        )
    )
    owner_har.write_text(json.dumps(owner), encoding="utf-8")
    requester_har.write_text(json.dumps(requester), encoding="utf-8")
    state = {"account-a": "owner", "account-b": "requester"}

    def handler(request: httpx.Request) -> httpx.Response:
        object_id = request.url.path.rsplit("/", 1)[-1]
        token = request.headers.get("Authorization", "")
        expected = {
            "account-a": "Bearer owner-secret",
            "account-b": "Bearer requester-secret",
        }[object_id]
        if request.method == "GET":
            if token != expected:
                return httpx.Response(
                    404,
                    json={"code": "NOT_FOUND"},
                    headers={"Cache-Control": "no-store"},
                )
            return httpx.Response(
                200,
                json={"id": object_id, "nickname": state[object_id]},
                headers={"Cache-Control": "no-store"},
            )
        state[object_id] = json.loads(request.content)["nickname"]
        return httpx.Response(
            200,
            json={"id": object_id, "nickname": state[object_id]},
            headers={"Cache-Control": "no-store"},
        )

    approvals = []
    output = run_bola_har_worker(
        origin="https://bank.example",
        owner_har=owner_har,
        requester_har=requester_har,
        out_dir=tmp_path / "write-runs",
        transport=httpx.MockTransport(handler),
        approval_prompt=lambda request: approvals.append(request) or True,
    )

    assert len(approvals) == 1
    assert approvals[0].method == "POST"
    assert approvals[0].url.endswith("/accounts/account-a")
    assert state["account-a"] == "owner"
    assert any(
        item.reason_code == "BOLA_CASE_WRITE_CONFIRMED"
        for item in output.run.result.findings
    )


def har(token: str, account_id: str, filename: str, account: dict, file_body: bytes) -> dict:
    return {
        "log": {
            "version": "1.2",
            "entries": [
                entry(
                    token,
                    f"https://bank.example/accounts/{account_id}",
                    "application/json",
                    json.dumps(account),
                ),
                entry(
                    token,
                    f"https://bank.example/files/{filename}",
                    "application/pdf",
                    base64.b64encode(file_body).decode(),
                    encoding="base64",
                ),
            ],
        }
    }


def entry(
    token: str,
    url: str,
    content_type: str,
    text: str,
    *,
    encoding: str = "",
) -> dict:
    content = {"mimeType": content_type, "text": text}
    if encoding:
        content["encoding"] = encoding
    return {
        "request": {
            "method": "GET",
            "url": url,
            "headers": [
                {"name": "Authorization", "value": f"Bearer {token}"},
                {"name": "Accept", "value": "*/*"},
            ],
            "cookies": [],
        },
        "response": {
            "status": 200,
            "headers": [
                {"name": "Content-Type", "value": content_type},
                {"name": "Cache-Control", "value": "no-store"},
            ],
            "content": content,
        },
    }


def write_entry(token: str, account_id: str, body: dict, response: dict) -> dict:
    item = entry(
        token,
        f"https://bank.example/accounts/{account_id}",
        "application/json",
        json.dumps(response),
    )
    item["request"]["method"] = "POST"
    item["request"]["headers"].append(
        {"name": "Content-Type", "value": "application/json"}
    )
    item["request"]["postData"] = {
        "mimeType": "application/json",
        "text": json.dumps(body),
    }
    return item
