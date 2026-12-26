"""AgentTrace without dissect, as the packaged program is shipped (dissect is AGPL-3.0 and installed by the user)."""

import re
import subprocess
import sys

from agenttrace.core.paths import TOOL

SCRIPT = """
import sys
sys.modules["dissect"] = None  # every import of dissect now fails
from pathlib import Path
from agenttrace import cli, sample
from agenttrace.core import disk, engine, needs, paths
from agenttrace.core import case as cases
from agenttrace.gui.api import Api
folder = Path(sys.argv[1])
paths.CASES = folder / "cases"
paths.is_administrator = lambda: False  # a new process, so the fixture of conftest.py does not reach it
assert not disk.AVAILABLE
assert not next(r for r in needs.check() if r["name"].startswith("Disk support"))["ok"]
ram, image = folder / "ram.vmem", folder / "disk.vmdk"
sample.build_memory(ram)
image.write_bytes(b"x")
run = engine.analyse_case(cases.create("ram", {"memory": ram}))
assert any("prompt-injection" in e.rules for e in run.events), "the RAM is still analysed"
for work in (lambda: engine.analyse_case(cases.create("image", {"image": image})), lambda: sample.run_sample("demo")):
    try:
        work()
    except disk.TargetError as error:
        assert "install_disk_support.ps1" in str(error)
    else:
        raise AssertionError("no message")
assert Api().about()["ok"]
print("done")
"""


def test_everything_except_disk_images_works_without_dissect(tmp_path):
    done = subprocess.run([sys.executable, "-c", SCRIPT, str(tmp_path)], capture_output=True, text=True, timeout=120, check=False)
    assert done.stdout.strip().endswith("done"), done.stderr[-3000:]


def test_only_one_module_imports_dissect():
    """So the packaged program starts without it."""
    for path in (TOOL / "src").rglob("*.py"):
        if path.name != "disk.py":
            assert not re.search(r"^\s*(from|import) (dissect|flow)\b", path.read_text(encoding="utf-8"), re.MULTILINE), path
