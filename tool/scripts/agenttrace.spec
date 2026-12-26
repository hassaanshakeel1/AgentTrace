# PyInstaller: two programs that share one folder. Started by build_exe.ps1, which prepares tool\build first.
import re
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

TOOL = Path(SPECPATH).parent
BUILD = TOOL / "build"
SRC = TOOL / "src"

datas = [
    (str(TOOL / "rules"), "rules"),
    (str(BUILD / "accuracy.json"), "."),  # the measured accuracy without the test texts; no test data is shipped
    (str(TOOL / "assets" / "icon.ico"), "assets"),
    (str(TOOL / "assets" / "icon.svg"), "assets"),
    (str(BUILD / "build_info.json"), "."),
    (str(SRC / "agenttrace" / "gui" / "web"), "agenttrace/gui/web"),
    (str(SRC / "agenttrace" / "report" / "report.html.j2"), "agenttrace/report"),
    *collect_data_files("docx"),
]
for package in ("jinja2", "typer", "python-docx", "pywebview"):
    datas += copy_metadata(package)

# dissect (AGPL-3.0) is not part of the package; the user installs it into the folder "components" (install_disk_support.ps1).
# It is analysed here all the same, so the package holds every module of Python that it needs, and it is taken out below.
hidden = [m for part in ("containers", "filesystems", "volumes", "loaders", "helpers", "plugins") for m in collect_submodules(f"dissect.target.{part}", on_error="ignore")]
for package in ("dissect.volume", "dissect.hypervisor", "dissect.ntfs", "dissect.regf", "dissect.eventlog", "dissect.evidence", "dissect.database", "dissect.util", "dissect.cstruct", "flow.record"):
    hidden += collect_submodules(package, on_error="ignore")
hidden += ["webview.platforms.edgechromium", "webview.platforms.winforms", "clr"]


def kept(entries):
    """Leave out dissect and flow.record. Names are modules (a.b) or files (a/b, a.b-1.0.dist-info)."""
    return [e for e in entries if not re.match(r"(dissect|flow)([._/\\]|$)", e[0])]


options = dict(
    pathex=[str(SRC), str(BUILD)],
    datas=datas,
    hiddenimports=hidden,
    excludes=["pytest", "hypothesis", "tkinter", "IPython", "numpy", "PIL", "volatility3", "PyInstaller"],
)
both = Analysis([str(SRC / "agenttrace" / "gui" / "app.py"), str(SRC / "agenttrace" / "cli.py")], **options)  # one analysis, because it is slow
archive = PYZ(kept(both.pure))


def start(leave_out):
    """Return the scripts of one program: everything but the start script of the other one."""
    return [s for s in both.scripts if s[0] != leave_out]


# uac_admin=False: the manifest asks for asInvoker, so the program runs as a normal user (R10).
look = dict(exclude_binaries=True, icon=str(TOOL / "assets" / "icon.ico"), version=str(BUILD / "version.txt"), upx=False, uac_admin=False)
gui_exe = EXE(archive, start("cli"), name="AgentTrace", console=False, **look)
cli_exe = EXE(archive, start("app"), name="agenttrace-cli", console=True, **look)
COLLECT(gui_exe, cli_exe, kept(both.binaries), kept(both.datas), name="AgentTrace", upx=False)
