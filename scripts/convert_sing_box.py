#!/usr/bin/env python3
"""Convert Clash/Mihomo rule-provider YAML files in rules/ to sing-box
source-format rule-sets in rules/sing-box/. Stdlib only.

Supported: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, IP-CIDR6.
Commented-out lines are skipped; non-ASCII domains become punycode.
"""
import json
import re
import sys
from pathlib import Path

MAPPING = {
    "DOMAIN": "domain",
    "DOMAIN-SUFFIX": "domain_suffix",
    "DOMAIN-KEYWORD": "domain_keyword",
    "IP-CIDR": "ip_cidr",
    "IP-CIDR6": "ip_cidr",
}
LINE = re.compile(r"^\s*-\s*([A-Z0-9-]+)\s*,\s*([^,#\s]+)")

def to_ascii(value: str) -> str:
    try:
        return value.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return value

def convert(src: Path) -> dict:
    grouped: dict[str, list[str]] = {}
    for line in src.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = LINE.match(line)
        if not m:
            continue
        kind, value = m.group(1), m.group(2).strip()
        if kind not in MAPPING:
            print(f"warning: skipping unsupported {kind} in {src.name}", file=sys.stderr)
            continue
        value = to_ascii(value) if kind.startswith("DOMAIN") else value
        bucket = grouped.setdefault(MAPPING[kind], [])
        if value not in bucket:
            bucket.append(value)
    return {"version": 1, "rules": [grouped] if grouped else []}

def main() -> None:
    root = Path(__file__).resolve().parent.parent
    out_dir = root / "rules" / "sing-box"
    out_dir.mkdir(parents=True, exist_ok=True)
    for src in sorted((root / "rules").glob("*.yaml")):
        data = convert(src)
        dst = out_dir / (src.stem + ".json")
        dst.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"{src.name} -> rules/sing-box/{dst.name}")

if __name__ == "__main__":
    main()
