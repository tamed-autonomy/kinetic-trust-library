"""Reject ambiguous JSON definitions in the provisional v3 source corpus."""

from __future__ import annotations

import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parent.parent
SOURCES = (
    ROOT / "src/kinetic_trust_library/v3/schemas",
    ROOT / "src/kinetic_trust_library/v3/catalog",
    ROOT / "spec/proposals",
)


def duplicate_members(raw: str) -> list[str]:
    duplicates: list[str] = []

    def check_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        seen: set[str] = set()
        for name, _ in pairs:
            if name in seen and name not in duplicates:
                duplicates.append(name)
            seen.add(name)
        return dict(pairs)

    json.loads(raw, object_pairs_hook=check_pairs)
    return duplicates


def main() -> int:
    failures: list[str] = []
    checked = 0
    for source in SOURCES:
        for path in sorted(source.glob("*.json")):
            checked += 1
            try:
                duplicates = duplicate_members(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                failures.append(f"{path.relative_to(ROOT)}: {exc}")
                continue
            for name in duplicates:
                failures.append(f"{path.relative_to(ROOT)}: duplicate JSON member {name!r}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"Checked {checked} v3 JSON definitions for duplicate members")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
