"""Compares the outputs of two analyses of the same case: python compare_outputs.py <case folder A> <case folder B> [--sample]

findings.json must be equal in every key, timeline.csv and iocs.csv byte for byte. With --sample (the synthetic
sample case, which writes its evidence files when it runs) the file times of the evidence may differ, nothing else;
that is printed as a note. Prints JSON: the number of findings, the parts that differ, and the notes.
"""

import json
import sys
from pathlib import Path


def _without_times(rows: list[dict]) -> list[dict]:
    return [{k: v for k, v in row.items() if k != "modified_utc"} for row in rows]


def main(first: str, second: str, sample: bool = False) -> int:
    a, b = Path(first), Path(second)
    different = [name for name in ("timeline.csv", "iocs.csv") if (a / name).read_bytes() != (b / name).read_bytes()]
    fa, fb = (json.loads((x / "findings.json").read_text(encoding="utf-8")) for x in (a, b))
    notes = []
    for key in sorted(set(fa) | set(fb)):
        if fa.get(key) == fb.get(key):
            continue
        if key == "evidence" and sample and _without_times(fa[key]) == _without_times(fb[key]):
            notes.append("evidence: same files, sizes, SHA-256 and MD5; only modified_utc differs (sample evidence is written at run time)")
            continue
        different.append(f"findings.json:{key}")
    print(json.dumps({"findings": fa.get("finding_total"), "different": different, "notes": notes}))
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], "--sample" in sys.argv[3:]))
