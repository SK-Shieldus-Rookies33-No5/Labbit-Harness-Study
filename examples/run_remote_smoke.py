"""Run the existing SQLite scan with an audited curl model transport."""

import sys
from dataclasses import replace
from pathlib import Path

from dotenv import dotenv_values
from remote_model import curl_model

from base_harness.app import Harness
from base_harness.config import HarnessConfig

if __name__ == "__main__":
    import run_scan

    destination = Path(sys.argv[1])
    values = dotenv_values(Path(__file__).resolve().parents[2] / "baslat_api")
    base = HarnessConfig.from_env(
        {
            "LLM_API_KEY": values["BASALT_API_KEY"],
            "LLM_BASE_URL": "http://192.168.50.199:8080/v1",
            "LLM_MODEL": "qwen3.8-flash-next",
            "LLM_REASONING_EFFORT": "none",
            "LLM_TIMEOUT": "600",
        }
    )

    class RemoteHarness(Harness):
        def __init__(self, config, **kwargs):
            config = replace(config, model=base.model)
            kwargs["model"] = curl_model(base.model, destination / "model-http")
            super().__init__(config, **kwargs)

    run_scan.Harness = RemoteHarness
    sys.argv = [sys.argv[0], "--live", "--out", str(destination)]
    run_scan.main()
