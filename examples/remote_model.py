"""Audited curl model transport; secrets never enter argv or dataset files."""

import json
import os
import subprocess
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx
import openai
from dotenv import dotenv_values

from base_harness.config import ModelConfig
from base_harness.model import OpenAICompatClient


class CurlTransport(httpx.BaseTransport):
    def __init__(self, archive: Path, max_time_s: float = 600.0):
        self.archive = archive
        self.max_time_s = max_time_s
        archive.mkdir(parents=True, exist_ok=True)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        call = self.archive / uuid4().hex
        call.mkdir()
        payload = request.read()
        (call / "request.body").write_bytes(payload)
        metadata = {
            "started_at": datetime.now(UTC).isoformat(),
            "method": request.method,
            "url": str(request.url),
            "headers": {
                k: v
                for k, v in request.headers.items()
                if k.lower() not in {"authorization", "cookie", "x-api-key"}
            },
        }
        (call / "request.json").write_text(json.dumps(metadata, indent=2))
        with tempfile.TemporaryDirectory(prefix="benchmark-model-") as directory:
            headers = Path(directory) / "headers"
            header_input = "".join(f"{k}: {v}\n" for k, v in request.headers.items())
            command = [
                "curl",
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--connect-timeout",
                "15",
                "--max-time",
                str(self.max_time_s),
                "--request",
                request.method,
                "--header",
                "@-",
                "--dump-header",
                str(headers),
                "--data-binary",
                "@" + str(call / "request.body"),
                str(request.url),
            ]
            result = subprocess.run(command, input=header_input.encode(), capture_output=True)
            (call / "response.body").write_bytes(result.stdout)
            raw_headers = headers.read_text() if headers.exists() else ""
            safe_headers = "\n".join(
                line
                for line in raw_headers.splitlines()
                if not line.lower().startswith("set-cookie:")
            )
            (call / "response.headers").write_text(safe_headers)
            (call / "result.json").write_text(
                json.dumps(
                    {
                        "finished_at": datetime.now(UTC).isoformat(),
                        "curl_exit": result.returncode,
                        "error": result.stderr.decode(errors="replace"),
                    },
                    indent=2,
                )
            )
            if result.returncode:
                raise httpx.ConnectError(
                    f"curl transport exit {result.returncode}", request=request
                )
            lines = raw_headers.strip().split("\n\n")[-1].splitlines()
            status = int(lines[0].split()[1])
            pairs = [line.split(":", 1) for line in lines[1:] if ":" in line]
            return httpx.Response(
                status,
                headers=[(k, v.strip()) for k, v in pairs],
                content=result.stdout,
                request=request,
            )


def curl_model(config: ModelConfig, archive: Path) -> OpenAICompatClient:
    client = openai.OpenAI(
        api_key=config.api_key,
        base_url=config.base_url,
        timeout=config.timeout_s,
        max_retries=0,
        http_client=httpx.Client(transport=CurlTransport(archive, config.timeout_s)),
    )
    return OpenAICompatClient(config, client=client)


def isolated_env(key_file: Path, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Key-file examples: only BASALT_API_KEY plus the LLM_PROVIDER_FILE selector, nothing else."""
    secret = dotenv_values(key_file).get("BASALT_API_KEY")
    if not secret:
        raise ValueError("key file has no BASALT_API_KEY")
    env = {"BASALT_API_KEY": secret}
    selected = (os.environ if environ is None else environ).get("LLM_PROVIDER_FILE")
    if selected:
        env["LLM_PROVIDER_FILE"] = selected
    return env
