#!/usr/bin/env python3
"""Generate site/rules.json from the preflight CLI for the GitHub Pages catalog."""
import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(binary: list[str], *args: str):
    out = subprocess.check_output([*binary, *args], text=True, encoding="utf-8")
    return json.loads(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="preflight")
    args = ap.parse_args()
    binary = args.binary.split()
    adapters = run(binary, "rules", "-format", "json")
    catalog = []
    for adapter in adapters:
        detail = run(binary, "rules", "-adapter", adapter["name"], "-format", "json")
        catalog.append({
            "name": adapter["name"],
            "description": adapter.get("description", ""),
            "verified_version": adapter.get("verified_version", ""),
            "source_url": adapter.get("source_url", ""),
            "rules": detail.get("rules", []),
        })
    out = ROOT / "site" / "rules.json"
    out.write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(catalog)} adapters, {sum(len(a['rules']) for a in catalog)} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
