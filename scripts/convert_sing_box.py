#!/usr/bin/env python3
"""Convert Clash/Mihomo rule-provider YAML files in rules/ to:

- sing-box source-format rule-sets in rules/sing-box/<name>.json
- Quantumult X rule lists in rules/QuantumultX/<name>.list

Adding, editing, or deleting a rules/<name>.yaml and pushing to main
regenerates (or removes) both counterparts via GitHub Actions.
Stdlib only.

Supported rule types: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD,
DOMAIN-WILDCARD, IP-CIDR, IP-CIDR6, GEOIP, USER-AGENT.
Commented-out rules are skipped; section comments are kept in the
Quantumult X list. Non-ASCII domains become punycode in sing-box
output and stay as-is in Quantumult X output.

Quantumult X policy defaults by file name: Direct -> direct,
Apple-ota-block -> reject, everything else -> proxy. Override per
file with a comment in the YAML:  # quantumultx-policy: <policy>
"""
import json
import re
import sys
from pathlib import Path

SING_BOX_MAPPING = {
    "DOMAIN": "domain",
    "DOMAIN-SUFFIX": "domain_suffix",
    "DOMAIN-KEYWORD": "domain_keyword",
    "DOMAIN-WILDCARD": "domain_regex",
    "IP-CIDR": "ip_cidr",
    "IP-CIDR6": "ip_cidr",
}

QUANTUMULTX_MAPPING = {
    "DOMAIN": "host",
    "DOMAIN-SUFFIX": "host-suffix",
    "DOMAIN-KEYWORD": "host-keyword",
    "DOMAIN-WILDCARD": "host-wildcard",
    "IP-CIDR": "ip-cidr",
    "IP-CIDR6": "ip6-cidr",
    "GEOIP": "geoip",
    "USER-AGENT": "user-agent",
}

DEFAULT_POLICIES = {
    "Direct": "direct",
    "Apple-ota-block": "reject",
}

LINE = re.compile(r"^\s*-\s*([A-Z0-9-]+)\s*,\s*([^,#\s]+)(?:\s*,[^#]*)?\s*(?:#\s*(.*?))?\s*$")
POLICY_HINT = re.compile(r"^#\s*quantumultx-policy:\s*(\S+)\s*$", re.IGNORECASE)


def to_ascii(value: str) -> str:
    try:
        return value.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return value


def wildcard_to_regex(value: str) -> str:
    return "^" + re.escape(value).replace(r"\*", ".*") + "$"


def parse(src: Path) -> tuple[str, list]:
    """Return (policy, entries); entries are ('comment', text) or
    ('rule', kind, value, trailing_comment)."""
    policy = DEFAULT_POLICIES.get(src.stem, "proxy")
    entries: list = []
    for line in src.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        hint = POLICY_HINT.match(stripped)
        if hint:
            policy = hint.group(1)
            continue
        if stripped.startswith("#"):
            if not re.match(r"#\s*-\s*[A-Z0-9-]+\s*,", stripped):
                entries.append(("comment", stripped))
            continue
        m = LINE.match(line)
        if m:
            entries.append(("rule", m.group(1), m.group(2).strip(), (m.group(3) or "").strip()))
    return policy, entries


def to_sing_box(src: Path, entries: list) -> dict:
    grouped: dict[str, list[str]] = {}
    for entry in entries:
        if entry[0] != "rule":
            continue
        _, kind, value, _ = entry
        if kind not in SING_BOX_MAPPING:
            print(f"warning: skipping unsupported {kind} for sing-box in {src.name}", file=sys.stderr)
            continue
        if kind == "DOMAIN-WILDCARD":
            value = wildcard_to_regex(to_ascii(value))
        elif kind.startswith("DOMAIN"):
            value = to_ascii(value)
        bucket = grouped.setdefault(SING_BOX_MAPPING[kind], [])
        if value not in bucket:
            bucket.append(value)
    return {"version": 1, "rules": [grouped] if grouped else []}


def to_quantumultx(src: Path, policy: str, entries: list) -> str:
    lines = [
        f"# Auto-generated from rules/{src.name} by scripts/convert_sing_box.py",
        "# Do not edit manually; edit the YAML source instead.",
    ]
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        if entry[0] == "comment":
            if lines[-1] != entry[1]:
                lines.append(entry[1])
            continue
        _, kind, value, comment = entry
        if kind not in QUANTUMULTX_MAPPING:
            print(f"warning: skipping unsupported {kind} for Quantumult X in {src.name}", file=sys.stderr)
            continue
        if kind == "GEOIP":
            value = value.lower()
        key = (QUANTUMULTX_MAPPING[kind], value)
        if key in seen:
            continue
        seen.add(key)
        line = f"{QUANTUMULTX_MAPPING[kind]}, {value}, {policy}"
        if comment:
            line += f"  # {comment}"
        lines.append(line)
    return "\n".join(lines) + "\n"


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    sing_box_dir = root / "rules" / "sing-box"
    quantumultx_dir = root / "rules" / "QuantumultX"
    sing_box_dir.mkdir(parents=True, exist_ok=True)
    quantumultx_dir.mkdir(parents=True, exist_ok=True)

    sources = sorted((root / "rules").glob("*.yaml"))
    stems = {src.stem for src in sources}
    for src in sources:
        policy, entries = parse(src)
        json_dst = sing_box_dir / (src.stem + ".json")
        json_dst.write_text(
            json.dumps(to_sing_box(src, entries), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        list_dst = quantumultx_dir / (src.stem + ".list")
        list_dst.write_text(to_quantumultx(src, policy, entries), encoding="utf-8")
        print(f"{src.name} -> rules/sing-box/{json_dst.name}, rules/QuantumultX/{list_dst.name}")

    # Remove generated counterparts whose YAML source was deleted.
    for dst in sorted(sing_box_dir.glob("*.json")):
        if dst.stem not in stems:
            dst.unlink()
            print(f"removed orphan rules/sing-box/{dst.name}")
    for dst in sorted(quantumultx_dir.glob("*.list")):
        if dst.stem not in stems:
            dst.unlink()
            print(f"removed orphan rules/QuantumultX/{dst.name}")


if __name__ == "__main__":
    main()
