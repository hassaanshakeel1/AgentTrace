"""Builds rules/attack.json from the official MITRE ATT&CK file: python make_attack.py <enterprise-attack.json>

Only the ids and names of techniques that are in use are kept, so a test can find ids that MITRE has retired.
Source: https://github.com/mitre-attack/attack-stix-data, folder enterprise-attack.
"""

import hashlib
import json
import sys
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "rules" / "attack.json"


def build(source: Path) -> dict:
    raw = source.read_bytes()
    objects = json.loads(raw)["objects"]
    release = next(o for o in objects if o["type"] == "x-mitre-collection")
    names = {}
    for item in objects:
        if item["type"] == "attack-pattern" and not item.get("revoked") and not item.get("x_mitre_deprecated"):
            names[next(r["external_id"] for r in item["external_references"] if r["source_name"] == "mitre-attack")] = item["name"]
    return {
        "version": release["x_mitre_version"],
        "date": release["modified"][:10],
        "source": "https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack.json",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "license": "(c) The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
        "techniques": {k: f"{names[k.split('.')[0]]}: {v}" if "." in k and k.split(".")[0] in names else v for k, v in sorted(names.items())},
    }


if __name__ == "__main__":
    data = build(Path(sys.argv[1]))
    TARGET.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"ATT&CK {data['version']}: {len(data['techniques'])} techniques in {TARGET}")
