# PyInstaller trial: agenttrace-cli as ONE file, to compare with the folder build (the main release).
# Uses the files that build_exe.ps1 prepared in tool\build. Run:
#   .venv\Scripts\python.exe -m PyInstaller --noconfirm --distpath build\onefile --workpath build\work_onefile scripts\agenttrace_onefile.spec
from pathlib import Path

exec((Path(SPECPATH) / "agenttrace.spec").read_text(encoding="utf-8").split("window = Analysis")[0])  # same options

console = Analysis([str(SRC / "agenttrace" / "cli.py")], **options)
EXE(
    PYZ(console.pure),
    console.scripts,
    console.binaries,
    console.datas,
    name="agenttrace-cli-onefile",
    console=True,
    icon=str(TOOL / "assets" / "icon.ico"),
    version=str(BUILD / "version.txt"),
    upx=False,
    uac_admin=False,
)
