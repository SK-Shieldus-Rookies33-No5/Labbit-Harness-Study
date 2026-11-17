"""Run the existing SQLite scan with an audited curl model transport.

Model settings come only from a provider-1 JSON selected by --provider-file (wins) or
LLM_PROVIDER_FILE, e.g. providers/basalt-lan.example.json. The secret is read from the key file
into an isolated environment mapping; no other process environment value is used.
"""

import argparse
from dataclasses import replace
from pathlib import Path

from remote_model import curl_model, isolated_env

from base_harness.app import Harness
from base_harness.config import HarnessConfig

KEY_FILE = Path(__file__).resolve().parents[2] / "baslat_api"


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--provider-file", help="provider-1 JSON (wins over LLM_PROVIDER_FILE)")
    parser.add_argument("--key-file", type=Path, default=KEY_FILE)
    return parser.parse_args(argv)


def main(argv=None, *, environ=None) -> None:
    import run_scan

    args = parse_args(argv)
    destination = args.destination
    env = isolated_env(args.key_file, environ)
    base = HarnessConfig.from_env(env, provider_file=args.provider_file)

    class RemoteHarness(Harness):
        def __init__(self, config, **kwargs):
            config = replace(config, model=base.model)
            kwargs["model"] = curl_model(base.model, destination / "model-http")
            super().__init__(config, **kwargs)

    run_scan.Harness = RemoteHarness
    scan_argv = ["--live", "--out", str(destination)]
    if args.provider_file:
        scan_argv += ["--provider-file", args.provider_file]
    run_scan.main(scan_argv, env=env)


if __name__ == "__main__":
    main()
