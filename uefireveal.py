#!/usr/bin/env python3
"""UEFIReveal command-line entry point.

Current release is analysis-only. Unlock modes produce a patch plan and never
flash hardware or claim to have modified bytes until a verified backend exists.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def build_plan(image: Path, mode: str) -> dict[str, object]:
    data = image.read_bytes()
    return {
        "input": str(image),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "mode": mode,
        "status": "preview",
        "patches": [],
        "skipped": [
            {
                "reason": "IFR patch backend is not installed yet",
                "action": "no bytes changed",
            }
        ],
        "output": None,
        "hardware_flashing": False,
        "warning": "This preview does not produce a flashable modified image.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(prog="uefireveal")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("analyze", "safe-unlock", "full-unlock"):
        command = sub.add_parser(name)
        command.add_argument("image", type=Path, help="input .CAP or .BIN image")
        command.add_argument("-o", "--output", type=Path, help="JSON report path")

    args = parser.parse_args()
    mode = {
        "analyze": "analyze",
        "safe-unlock": "safe",
        "full-unlock": "full",
    }[args.command]
    report = build_plan(args.image, mode)
    output = args.output or args.image.with_suffix(args.image.suffix + ".uefireveal.json")
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"UEFIReveal mode: {mode}")
    print(f"Input: {args.image}")
    print(f"SHA-256: {report['sha256']}")
    print(f"Status: {report['status']}")
    print(f"Report: {output}")
    print("No firmware was modified or flashed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
