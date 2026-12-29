#!/usr/bin/env python3
"""Read-only first-pass analyzer for ASUS AMI UEFI images.

This tool does not modify or flash firmware. It accepts .CAP/.BIN files and
reports common UEFI structures and likely Setup/NVRAM modules.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path


KNOWN_MARKERS = (
    b"AMITSESetup",
    b"SetupUtility",
    b"Setup",
    b"MeSetupStorage",
    b"SecureBootSetup",
    b"IccAdvancedSetupDataVar",
)


def offsets(data: bytes, needle: bytes) -> list[int]:
    result: list[int] = []
    start = 0
    while True:
        pos = data.find(needle, start)
        if pos < 0:
            return result
        result.append(pos)
        start = pos + 1


def ascii_strings(data: bytes, minimum: int = 6) -> list[dict[str, object]]:
    pattern = rb"[ -~]{%d,}" % minimum
    return [
        {"offset": m.start(), "text": m.group().decode("ascii", "replace")}
        for m in re.finditer(pattern, data)
    ]


def analyze(path: Path) -> dict[str, object]:
    data = path.read_bytes()
    markers = {
        marker.decode("ascii"): [f"0x{x:x}" for x in offsets(data, marker)]
        for marker in KNOWN_MARKERS
    }
    markers = {key: value for key, value in markers.items() if value}

    fv_headers = offsets(data, b"_FVH")
    fpt = offsets(data, b"$FPT")
    # UEFI capsule GUIDs are not required for this report; the first bytes are
    # nevertheless useful for identifying non-raw ASUS capsule input.
    first_u32 = struct.unpack_from("<I", data, 0)[0] if len(data) >= 4 else None

    interesting = [
        item for item in ascii_strings(data)
        if re.search(r"(setup|advanced|hidden|security|power|overclock|voltage|memory|boot)",
                     str(item["text"]), re.I)
    ][:500]

    return {
        "file": str(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "first_u32_le": first_u32,
        "fpt_offsets": [f"0x{x:x}" for x in fpt],
        "firmware_volume_headers": [f"0x{x:x}" for x in fv_headers],
        "known_markers": markers,
        "interesting_ascii_strings": interesting,
        "notes": [
            "Read-only analysis; no bytes were changed.",
            "Offsets are file offsets and must not be used directly as NVRAM VarOffsets.",
            "A proper IFR extractor is required before generating a patch.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only ASUS UEFI image analyzer")
    parser.add_argument("image", type=Path, help="input .CAP or .BIN image")
    parser.add_argument("-o", "--output", type=Path, help="JSON report path")
    args = parser.parse_args()
    report = analyze(args.image)
    output = args.output or args.image.with_suffix(args.image.suffix + ".analysis.json")
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"Analyzed: {args.image}")
    print(f"Size: {report['size']} bytes")
    print(f"SHA-256: {report['sha256']}")
    print(f"Firmware volumes: {len(report['firmware_volume_headers'])}")
    print(f"Report: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
