"""Updates of the packaged program, from a folder of this computer or from the releases on GitHub.

Off by default, because a forensic program should not use the network by itself. A package is used only if its SHA-256 is
the published one. Only the files of the program are replaced: cases, evidence, settings and "components" stay as they are.

The running program cannot replace itself. So the new version is unpacked into <program>\\update, and after the window is
closed the new AgentTrace.exe is started from there with FINISH: it waits, replaces the files and keeps the old ones in
<program>\\previous_version. If one file cannot be replaced, everything is put back.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import subprocess  # nosec B404 - starts only the unpacked AgentTrace.exe
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

from agenttrace import __version__
from agenttrace.core import paths

log = logging.getLogger("agenttrace.update")
RELEASES = "https://github.com/hassaanshakeel1/AgentTrace/releases"
LATEST = f"{RELEASES}/latest"
HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")
PACKAGE = re.compile(r"AgentTrace-(\d+)\.(\d+)\.(\d+)-win64\.zip")
NEEDED = ("AgentTrace.exe", "agenttrace-cli.exe", "_internal/build_info.json")
OWN = ("update", "previous_version", "components", "cases", "evidence", "agenttrace_settings.json")  # never replaced by a package
FINISH = "--finish-update"
MAX_BYTES = 500 * 1024 * 1024
MAX_UNPACKED = 2 * 1024 * 1024 * 1024


class UpdateError(ValueError):
    """The update cannot be used. The text is for the user."""


def program_folder() -> Path | None:
    """Return the folder of the packaged program, or None when it runs from source."""
    return Path(sys.executable).resolve().parent if paths.FROZEN else None


def number(version: str) -> tuple[int, int, int]:
    """Return "v1.2.3" as (1, 2, 3)."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", str(version).strip())
    if not match:
        raise UpdateError(f"the version {str(version)[:30]!r} is not known")
    return int(match[1]), int(match[2]), int(match[3])


def current() -> dict:
    """Return the version and the build time of this program."""
    file = paths.TOOL / "build_info.json"
    built = json.loads(file.read_text(encoding="utf-8")).get("build_date", "") if file.exists() else ""
    return {"version": __version__, "build_date": built}


# ---- GitHub ----
def _allowed(address: str) -> str:
    parts = urlsplit(address)
    if parts.scheme != "https" or parts.hostname not in HOSTS:
        raise UpdateError("the update points to another server and was refused")
    return address


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, PLR0913
        return super().redirect_request(req, fp, code, msg, headers, _allowed(newurl))


def _open(address: str):
    request = urllib.request.Request(_allowed(address), headers={"User-Agent": "AgentTrace-update"})  # noqa: S310 - https only, see _allowed
    return urllib.request.build_opener(_Redirects).open(request, timeout=20)


def _read(address: str, limit: int = 1024 * 1024) -> bytes:
    with _open(address) as reply:
        return reply.read(limit)


def _from_github() -> dict | None:
    """Read the newest release from its normal page. The API of GitHub allows only a few questions per hour and address."""
    try:
        with _open(LATEST) as reply:
            page = reply.geturl()
        tag = page.rpartition("/releases/tag/")[2]
        if "/releases/tag/" not in page:  # no release yet
            return None
        version = ".".join(map(str, number(tag)))
        file = f"AgentTrace-{version}-win64.zip"
        place = f"{RELEASES}/download/{tag}/{file}"
        digest = _read(f"{place}.sha256").decode("ascii", "replace").split()[:1]
    except urllib.error.HTTPError as error:
        if error.code == 404:  # no release yet, no package in it, or the project is private
            return None
        raise UpdateError(f"GitHub answered with error {error.code}") from error
    except OSError as error:
        raise UpdateError("GitHub cannot be reached. Is the internet connected?") from error
    return {"source": "GitHub", "version": version, "build_date": "", "file": file, "place": place, "sha256": "".join(digest).lower()}


# ---- a folder of this computer ----
def _build_info(package: Path) -> dict:
    with zipfile.ZipFile(package) as archive:
        return json.loads(archive.read("AgentTrace/_internal/build_info.json"))


def _from_folder(folder: str) -> dict | None:
    best = None
    try:
        packages = [p for p in Path(folder).iterdir() if PACKAGE.fullmatch(p.name)]
    except OSError as error:
        raise UpdateError("the update folder cannot be read") from error
    for package in packages:
        listed = package.with_name(package.name + ".sha256")
        try:  # a build that is being written at this moment has no hash file or a broken archive; it is found next time
            digest, info = listed.read_text(encoding="ascii").split()[0].lower(), _build_info(package)
        except (OSError, ValueError, KeyError, IndexError, zipfile.BadZipFile):
            continue
        found = {
            "source": "folder",
            "version": info["version"],
            "build_date": info["build_date"],
            "file": package.name,
            "place": str(package),
            "sha256": digest,
        }
        if best is None or _age(found) > _age(best):
            best = found
    return best


def _age(build: dict) -> tuple:
    return (*number(build["version"]), build["build_date"])


def check(folder: str = "", online: bool = True) -> dict | None:
    """Return the newest version that is newer than this one, or None. The folder is asked before GitHub."""
    own, local, problem = current(), None, None
    try:
        local = _from_folder(folder) if folder else None
    except UpdateError as error:  # GitHub is asked all the same
        problem = error
    if local and _age(local) > _age(own):
        return local
    remote = _from_github() if online else None
    if remote and number(remote["version"]) > number(own["version"]):
        return remote
    if problem:
        raise problem
    return None


# ---- get, check and unpack ----
def _copy(found: dict, target: Path) -> None:
    """Copy or download the package and compare its SHA-256."""
    digest, size = hashlib.sha256(), 0
    source = Path(found["place"]).open("rb") if found["source"] == "folder" else _open(found["place"])
    with source, target.open("wb") as out:
        while block := source.read(1024 * 1024):
            size += len(block)
            if size > MAX_BYTES:
                raise UpdateError("the update is larger than expected and was refused")
            digest.update(block)
            out.write(block)
    if not re.fullmatch(r"[0-9a-f]{64}", found["sha256"]) or digest.hexdigest() != found["sha256"]:
        raise UpdateError("the SHA-256 of the update is not the published one, so it was refused")


def _unpack(package: Path, folder: Path) -> Path:
    """Unpack the package. Every name must be inside its folder AgentTrace."""
    with zipfile.ZipFile(package) as archive:
        entries = archive.infolist()
        for entry in entries:
            parts = entry.filename.replace("\\", "/").split("/")
            if parts[0] != "AgentTrace" or ".." in parts or ":" in entry.filename or (len(parts) > 1 and parts[1].lower() in OWN):
                raise UpdateError("the update holds a file with a wrong place and was refused")
        if sum(e.file_size for e in entries) > MAX_UNPACKED:
            raise UpdateError("the update is larger than expected and was refused")
        archive.extractall(folder)  # noqa: S202  # nosec B202 - all names were checked above
    new = folder / "AgentTrace"
    if missing := [name for name in NEEDED if not (new / name).is_file()]:
        raise UpdateError(f"the update is not complete: {missing[0]} is missing")
    return new


def prepare(found: dict, program: Path) -> Path:
    """Unpack the checked update into <program>\\update and return the folder of the new version."""
    place = program / "update"
    try:
        shutil.rmtree(place, ignore_errors=True)  # only the rest of an earlier update
        place.mkdir()
        package = place / "package.zip"
        _copy(found, package)
        new = _unpack(package, place)
        package.unlink()
    except (OSError, zipfile.BadZipFile) as error:
        shutil.rmtree(place, ignore_errors=True)
        raise UpdateError(f"the update could not be prepared: {error}") from error
    except UpdateError:
        shutil.rmtree(place, ignore_errors=True)
        raise
    info = json.loads((new / "_internal" / "build_info.json").read_text(encoding="utf-8"))
    if _age(info) <= _age(current()):
        shutil.rmtree(place, ignore_errors=True)
        raise UpdateError("the update is not newer than this version")
    log.info("update %s of %s is ready", info["version"], info["build_date"])
    return new


# ---- replace the files after the window was closed ----
def start_finish(new: Path, program: Path, restart: bool) -> None:
    """Start the new version from the update folder. It replaces the files as soon as this program has ended."""
    command = [str(new / "AgentTrace.exe"), FINISH, str(program), "restart" if restart else "stay"]
    subprocess.Popen(command, cwd=str(program.parent), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))  # noqa: S603  # nosec B603 - own file, checked before


def _move(source: Path, target: Path, seconds: float) -> None:
    """Move a file or folder. The old program may need some seconds to end."""
    end = time.monotonic() + seconds
    while True:
        try:
            source.rename(target)
            return
        except PermissionError:
            if time.monotonic() > end:
                raise
            time.sleep(0.5)


def replace(new: Path, program: Path, seconds: float = 60) -> None:
    """Replace the files of the program. On an error the old files are put back."""
    if not (program / "AgentTrace.exe").is_file() or new.resolve().parent.parent != program.resolve():
        raise UpdateError("this is not a folder of AgentTrace")
    old, done, copied = program / "previous_version", [], []
    shutil.rmtree(old, ignore_errors=True)  # the version before the last update
    old.mkdir(exist_ok=True)
    names = sorted((p.name for p in new.iterdir()), key=lambda name: name != "AgentTrace.exe")  # first the file that shows that the program has ended
    try:
        for name in names:
            if (program / name).exists():
                _move(program / name, old / name, seconds)
                done.append(name)
        for name in names:
            copied.append(name)
            (shutil.copytree if (new / name).is_dir() else shutil.copy2)(new / name, program / name)
    except OSError as error:
        for name in copied:
            path = program / name
            shutil.rmtree(path, ignore_errors=True) if path.is_dir() else path.unlink(missing_ok=True)
        for name in done:
            _move(old / name, program / name, seconds)
        raise UpdateError(f"the update could not be installed, the old version is unchanged: {error}") from error


def finish(arguments: list[str]) -> int:
    """The start with FINISH: <program folder> <restart or stay>. Runs in the new program in the update folder."""
    program, new = Path(arguments[0]), Path(sys.executable).resolve().parent
    logging.basicConfig(filename=program / "update.log", filemode="w", level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    code = 0
    try:
        replace(new, program)
        log.info("updated to %s", __version__)
    except UpdateError as error:
        log.error("%s", error)
        code = 1
    if arguments[1:] == ["restart"]:
        subprocess.Popen([str(program / "AgentTrace.exe")], cwd=str(program.parent))  # noqa: S603  # nosec B603 - own file
    return code


def clean(program: Path) -> None:
    """Remove the unpacked files of the last update. The old version stays in previous_version."""
    shutil.rmtree(program / "update", ignore_errors=True)


def last_error(program: Path) -> str:
    """Return the error of the last update, or an empty text. The log is removed, so it is shown once."""
    file = program / "update.log"
    try:
        text = file.read_text(encoding="utf-8", errors="replace")
        file.unlink()
    except OSError:
        return ""
    match = re.search(r"ERROR (.+)", text)
    return match[1] if match else ""
