"""Builds rules/atlas.json from the official MITRE ATLAS file: python make_atlas.py <ATLAS-2026.11.yaml>

Only ids, names and tactics are kept. Source: https://github.com/mitre-atlas/atlas-data, folder dist/v6 (Apache 2.0).
"""

import hashlib
import json
import sys
from pathlib import Path

import yaml

TARGET = Path(__file__).resolve().parents[1] / "rules" / "atlas.json"


def build(source: Path) -> dict:
    raw = source.read_bytes()
    data = yaml.safe_load(raw)
    links = data["relationships"]

    def targets(item: str, kind: str) -> list[str]:
        return [r["target"] for r in links.get(item, {}).get(kind, [])]

    techniques = {}
    for key, technique in data["techniques"].items():
        parent = next(iter(targets(key, "specializes")), "")
        name = f"{data['techniques'][parent]['name']}: {technique['name']}" if parent else technique["name"]
        techniques[key] = {"name": name, "tactics": targets(key, "achieves"), "platforms": technique["platforms"]}
    return {
        "version": data["collection"]["version"],
        "date": str(data["collection"]["modified-date"]),
        "source": f"https://github.com/mitre-atlas/atlas-data/blob/v{data['collection']['version']}/dist/v6/{source.name}",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "license": "Apache-2.0, Copyright 2021-2026 MITRE",
        "tactics": {key: tactic["name"] for key, tactic in data["tactics"].items()},
        "techniques": techniques,
    }


if __name__ == "__main__":
    result = build(Path(sys.argv[1]))
    TARGET.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"ATLAS {result['version']}: {len(result['tactics'])} tactics, {len(result['techniques'])} techniques -> {TARGET}")
