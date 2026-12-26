"""Copies the pictures of the tool, with their part of INDEX.md, into the release: python release_pictures.py <screenshots> <target>

Pictures of the lab stay out, because they show names and folders of this computer. So do pictures that are older than the final version.
"""

import csv
import re
import shutil
import sys
from pathlib import Path

FOLDERS = ("07_tool", "08_analysis_report", "09_validation")
SINCE = "captured 2026-12-23T04:50"  # UTC; the start of the final version (rules 2.4)
PRIVATE = ("550", "560")  # folders of the build computer


def main(source: str, target: str) -> int:
    lines, count = ["# Pictures of AgentTrace"], 0
    with (Path(source) / "manifest.csv").open(encoding="utf-8-sig", newline="") as handle:
        current = {r["file_name"] for r in csv.DictReader(handle) if r["status"] >= SINCE and r["status"].startswith("captured") and r["number"] not in PRIVATE}
    for part in re.split(r"\n(?=## )", (Path(source) / "INDEX.md").read_text(encoding="utf-8-sig").replace("\r\n", "\n"))[1:]:
        heading, *blocks = part.strip().split("\n\n")
        kept = []
        for picture, caption in zip(blocks[::2], blocks[1::2], strict=True):
            name = re.search(r"\]\((.+)\)", picture)[1]
            if name.startswith(FOLDERS) and Path(name).name in current:
                (Path(target) / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(Path(source) / name, Path(target) / name)
                kept += [picture, caption]
                count += 1
        lines += [heading, *kept] if kept else []
    (Path(target) / "INDEX.md").write_text("\n\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{count} pictures")
    return 0 if count else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
