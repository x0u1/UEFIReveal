#!/usr/bin/env python3
"""Read-only scanner for likely UEFI Setup strings.

This is an intermediate step before full IFR parsing. It never modifies the
input image and does not produce a flashable firmware file.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def utf16_strings(data: bytes, minimum: int = 4) -> list[dict[str, object]]:
    # UEFI HII strings are commonly UTF-16LE and often appear adjacent to IFR.
    pattern = rb"(?:[\x20-\x7e]\x00){%d,}" % minimum
    found = []
    for match in re.finditer(pattern, data):
        raw = match.group().decode("utf-16le", "replace").rstrip("\x00")
        if raw:
            found.append({"offset": f"0x{match.start():x}", "text": raw})
    return found


def scan(path: Path) -> dict[str, object]:
    data = path.read_bytes()
    strings = utf16_strings(data)
    terms = re.compile(
        r"advanced|setup|security|power|boot|cpu|memory|voltage|overclock|pch|sa|graphics|hidden",
        re.I,
    )
    candidates = [item for item in strings if terms.search(str(item["text"]))]
    return {
        "file": str(path),
        "size": len(data),
        "candidate_setup_strings": candidates,
        "notes": [
            "Candidate strings are not proof that an option is hidden or patchable.",
            "Full IFR opcode parsing is the next development step.",
            "The source image was read only and was not modified.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan UEFI images for Setup strings")
    parser.add_argument("image", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args()
    output = args.output or args.image.with_suffix(args.image.suffix + ".setup.json")
    report = scan(args.image)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"Found {len(report['candidate_setup_strings'])} candidate Setup strings")
    print(f"Report: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
