#!/usr/bin/env python3
"""Update Homebrew and Scoop manifests from a release SHA256SUMS file.

Usage:
  python3 scripts/update_packaging.py --version 0.3.4 --sums dist/SHA256SUMS
  python3 scripts/update_packaging.py --version 0.3.4 --sums dist/SHA256SUMS --check
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORMULA = ROOT / "Formula" / "preflight.rb"
BUCKET = ROOT / "bucket" / "preflight.json"

ASSETS = [
    "preflight_{v}_darwin_amd64",
    "preflight_{v}_darwin_arm64",
    "preflight_{v}_linux_amd64",
    "preflight_{v}_linux_arm64",
    "preflight_{v}_windows_amd64.exe",
    "preflight_{v}_windows_arm64.exe",
]


def parse_sums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        parts = raw.split()
        if len(parts) >= 2:
            digest, name = parts[0].lower(), parts[-1]
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                sums[name] = digest
    return sums


def render_formula(current: str, version: str, sums: dict[str, str]) -> str:
    out = current
    out = re.sub(r'(?m)^(\s*version\s+)"[^"]+"', rf'\g<1>"{version}"', out)
    out = re.sub(r'(releases/download/)v[^/]+/', rf'\g<1>v{version}/', out)
    out = re.sub(r'preflight_[0-9A-Za-z.+-]+_([a-z0-9_]+)', rf'preflight_{version}_\1', out)
    out = re.sub(r'preflight_[0-9A-Za-z.+-]+_\*', 'preflight_*', out)
    out = re.sub(r'"preflight [0-9A-Za-z.+-]+"', f'"preflight {version}"', out)
    # Replace each sha256 line with the digest of the asset URL immediately above it.
    lines = out.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r'releases/download/v[^/]+/(preflight_[^"]+)"', line)
        if m and i + 1 < len(lines) and "sha256" in lines[i + 1]:
            asset = m.group(1)
            if asset not in sums:
                raise SystemExit(f"missing checksum for {asset}")
            lines[i + 1] = re.sub(r'sha256 "[0-9a-f]{64}"', f'sha256 "{sums[asset]}"', lines[i + 1])
    return "\n".join(lines) + "\n"


def render_bucket(current: str, version: str, sums: dict[str, str]) -> str:
    data = json.loads(current)
    data["version"] = version
    arch = data.get("architecture", {})
    for key, suffix in (
        ("64bit", "windows_amd64.exe"),
        ("arm64", "windows_arm64.exe"),
    ):
        entry = arch.get(key)
        if not entry:
            continue
        asset = f"preflight_{version}_{suffix}"
        if asset not in sums:
            raise SystemExit(f"missing checksum for {asset}")
        entry["url"] = (
            f"https://github.com/Amirhosseing/preflight/releases/download/v{version}/"
            f"{asset}#/preflight.exe"
        )
        entry["hash"] = sums[asset]
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True, help="release version without leading v")
    ap.add_argument("--sums", required=True, type=Path, help="path to SHA256SUMS")
    ap.add_argument("--check", action="store_true", help="verify manifests are up to date without writing")
    args = ap.parse_args()
    version = args.version.lstrip("v")
    sums = parse_sums(args.sums)
    missing = [a.format(v=version) for a in ASSETS if a.format(v=version) not in sums]
    if missing:
        print("SHA256SUMS is missing: " + ", ".join(missing), file=sys.stderr)
        return 2
    for path, renderer in ((FORMULA, render_formula), (BUCKET, render_bucket)):
        current = path.read_text(encoding="utf-8")
        updated = renderer(current, version, sums)
        if args.check:
            if current != updated:
                print(f"{path} is out of date for v{version}", file=sys.stderr)
                return 1
        else:
            path.write_text(updated, encoding="utf-8", newline="\n")
            print(f"updated {path.relative_to(ROOT)} for v{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
