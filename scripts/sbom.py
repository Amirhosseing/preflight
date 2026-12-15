#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM from `go list -m -json all`."""
import json
import os
import subprocess
import sys


def main() -> int:
    version = os.environ.get("PREFLIGHT_VERSION", "0.0.0")
    proc = subprocess.run(
        ["go", "list", "-m", "-json", "all"],
        check=True,
        capture_output=True,
        text=True,
    )
    decoder = json.JSONDecoder()
    text = proc.stdout
    idx = 0
    modules = []
    while idx < len(text):
        while idx < len(text) and text[idx].isspace():
            idx += 1
        if idx >= len(text):
            break
        obj, end = decoder.raw_decode(text, idx)
        modules.append(obj)
        idx = end

    components = []
    seen = set()
    for mod in modules:
        path = mod.get("Path", "")
        if not path or path in seen:
            continue
        seen.add(path)
        version_part = mod.get("Version", "")
        comp = {
            "type": "library",
            "bom-ref": f"{path}@{version_part}",
            "name": path,
            "version": version_part or "unknown",
            "purl": f"pkg:golang/{path}@{version_part}" if version_part else f"pkg:golang/{path}",
        }
        if mod.get("Sum"):
            comp["hashes"] = [{"alg": "SHA-256", "content": mod["Sum"].split(":", 1)[-1]}]
        components.append(comp)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "preflight",
                "version": version,
            }
        },
        "components": sorted(components, key=lambda c: c["name"]),
    }
    json.dump(sbom, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
