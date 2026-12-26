"""One run from the command line, as a user does it, in a separate process."""

import json
import os
import subprocess
import sys
import time

import pytest

from agenttrace.report import export


def test_selftest_command_and_all_formats(tmp_path):
    """Analyse the sample with the real program and export every format."""
    environment = {**os.environ, "AGENTTRACE_HOME": str(tmp_path), "PYTHONIOENCODING": "utf-8"}
    normal_user = "from agenttrace.core import paths; paths.is_administrator = lambda: False; "  # see normal_user in conftest.py
    code = normal_user + "from agenttrace import sample; import sys; p, e = sample.check_sample(); print(p, e); sys.exit(bool(e))"
    start = time.perf_counter()
    done = subprocess.run([sys.executable, "-c", code], env=environment, capture_output=True, text=True, check=False)  # noqa: S603
    assert done.returncode == 0, done.stdout + done.stderr
    assert time.perf_counter() - start < 60
    formats = export.FORMATS if export.find_edge() else [f for f in export.FORMATS if f != "pdf"]
    for name in formats:
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "agenttrace.cli", "report", "--case", "sample", "--format", name],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        assert (tmp_path / "cases" / "sample" / export.FILES[name]).stat().st_size > 100
    data = json.loads((tmp_path / "cases" / "sample" / "findings.json").read_text(encoding="utf-8"))
    assert data["evaluation"]["detection_rate"] == pytest.approx(71.4)
