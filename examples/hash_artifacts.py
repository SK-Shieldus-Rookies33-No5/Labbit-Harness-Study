"""Rebuild a deterministic SHA-256 inventory for an experiment directory."""

import argparse
import hashlib
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", type=Path)
    args = parser.parse_args()
    root = args.experiment.resolve()
    if not root.is_dir():
        raise ValueError(f"not an experiment directory: {root}")
    hashes = {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.name != "sha256.json"
    }
    destination = root / "sha256.json"
    temporary = root / ".sha256.json.tmp"
    temporary.write_text(json.dumps(hashes, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(destination)
    print(json.dumps({"files": len(hashes), "path": str(destination)}))


if __name__ == "__main__":
    main()
