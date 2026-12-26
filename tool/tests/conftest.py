"""Shared fixtures. Every test writes only to its own temporary folder."""

from pathlib import Path

import pytest

from agenttrace import sample
from agenttrace.core import paths
from agenttrace.detectors.rules import RuleSet

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session", autouse=True)
def normal_user():
    """Test machines such as GitHub's run as administrator, where the program refuses to analyse (rule R10, see test_audit.py)."""
    with pytest.MonkeyPatch.context() as patcher:
        patcher.setattr(paths, "is_administrator", lambda: False)
        yield


@pytest.fixture(scope="session")
def rules():
    return RuleSet()


@pytest.fixture
def cases_dir(tmp_path, monkeypatch):
    """Redirect cases/ to a temporary folder."""
    monkeypatch.setattr(paths, "CASES", tmp_path / "cases")
    monkeypatch.setattr(paths, "PROJECT", tmp_path)
    (tmp_path / "docs").mkdir()
    return tmp_path / "cases"


@pytest.fixture(scope="session")
def analysed(tmp_path_factory):
    """Analyse the synthetic case once. The tests only read the result: (case, run)."""
    with pytest.MonkeyPatch.context() as patcher:
        patcher.setattr(paths, "CASES", tmp_path_factory.mktemp("cases"))
        yield sample.run_sample()
