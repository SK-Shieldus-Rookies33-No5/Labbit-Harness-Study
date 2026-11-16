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
    assert "json" not in output.run.reports
    exported = output.run.transactions_path.read_text(encoding="utf-8")
    assert "owner-secret" not in exported
    assert "requester-secret" not in exported
    assert '"sha256"' in exported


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
