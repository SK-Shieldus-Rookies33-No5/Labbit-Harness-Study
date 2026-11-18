"""Validate a local experiment file and print its effective configuration."""

import sys

from base_harness.run_plan import main as run_plan_main

if __name__ == "__main__":
    raise SystemExit(run_plan_main(["check", *sys.argv[1:]]))
