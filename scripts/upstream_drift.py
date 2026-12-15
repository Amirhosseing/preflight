#!/usr/bin/env python3
"""Detect upstream commits newer than the versions recorded in engine.go.

With --dry-run it prints the report. Otherwise it creates or updates a GitHub
issue labelled `upstream-drift` (uses GH_TOKEN/GITHUB_TOKEN and GITHUB_REPOSITORY).
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path


def request(url, token=None, method="GET", payload=None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "preflight-drift"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, headers=headers, data=data, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode())


def load_adapters():
    text = Path("internal/preflight/engine.go").read_text(encoding="utf-8")
    pattern = re.compile(
        r'Name:\s*"([^"]+)".*?VerifiedVersion:\s*"([0-9a-f]{7,40}).*?SourceURL:\s*"https://github\.com/([^"]+)"',
        re.S,
    )
    out = []
    for m in pattern.finditer(text):
        out.append({"adapter": m.group(1), "verified": m.group(2), "repo": m.group(3)})
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    drift = []
    errors = []
    for item in load_adapters():
        try:
            commits = request(f"https://api.github.com/repos/{item['repo']}/commits?per_page=1", token)
            latest = commits[0]["sha"] if commits else ""
            if not latest.startswith(item["verified"]):
                drift.append({**item, "latest": latest})
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{item['adapter']}: {exc}")

    lines = ["# Upstream drift report", ""]
    if drift:
        lines.append("| Adapter | Verified | Upstream latest | Repository |")
        lines.append("| --- | --- | --- | --- |")
        for d in drift:
            lines.append(f"| `{d['adapter']}` | `{d['verified']}` | `{d['latest'][:12]}` | https://github.com/{d['repo']} |")
    else:
        lines.append("No upstream drift detected.")
    if errors:
        lines.extend(["", "## Lookup errors", ""] + [f"- {e}" for e in errors])
    body = "\n".join(lines) + "\n"

    if args.dry_run:
        print(body, end="")
        return 0

    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        print("GITHUB_REPOSITORY is required", file=sys.stderr)
        return 2
    if not token:
        print("GH_TOKEN or GITHUB_TOKEN is required", file=sys.stderr)
        return 2

    try:
        request(
            f"https://api.github.com/repos/{repo}/labels",
            token,
            "POST",
            {"name": "upstream-drift", "color": "d93f0b", "description": "Upstream validation source changed"},
        )
    except urllib.error.HTTPError as exc:
        if exc.code != 422:
            raise

    issues = request(
        f"https://api.github.com/repos/{repo}/issues?state=open&labels=upstream-drift&per_page=10",
        token,
    )
    existing = next((i for i in issues if not i.get("pull_request")), None)
    if drift:
        payload = {"title": "Upstream drift detected", "body": body, "labels": ["upstream-drift"]}
        if existing:
            request(f"https://api.github.com/repos/{repo}/issues/{existing['number']}", token, "PATCH", {"body": body})
            print(f"updated issue #{existing['number']}")
        else:
            issue = request(f"https://api.github.com/repos/{repo}/issues", token, "POST", payload)
            print(f"created issue #{issue['number']}")
    else:
        print("no drift")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
