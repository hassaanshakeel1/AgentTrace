"""Forensic AI bill of materials (AIBOM) in the CycloneDX 1.7 format, built from the disk image.

It lists what is installed or configured on the victim: agent packages with all their dependencies, agents and their tools,
MCP servers, and the models and endpoints that are named in the code. A named model is not proof that it was used.
extend() adds what the analysis recovered: system prompts, planted instructions and the tools of the agents.
Evidence is only read as text. Nothing is downloaded and nothing from the disk is executed.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path

from agenttrace import __version__
from agenttrace.core.models import cut
from agenttrace.core.paths import RULES_DIR
from agenttrace.core.secrets import find_secrets, mask, redact

SCHEMAS = RULES_DIR / "cyclonedx"
NPM = ["Users/*/AppData/Roaming/npm/node_modules", "Program Files/nodejs/node_modules"]
PIP = ["Users/*/AppData/Local/Programs/Python/*/Lib/site-packages", "Users/*/AppData/Roaming/Python/*/site-packages"]
PIP += ["Program Files/Python*/Lib/site-packages", "Python*/Lib/site-packages"]
MCP_FILES = ["Users/*/.claude.json", "Users/*/.mcp.json", "Users/*/.cursor/mcp.json", "Users/*/.vscode/mcp.json"]
MCP_FILES += ["Users/*/AppData/Roaming/Claude/claude_desktop_config.json", "Users/*/AppData/Roaming/Code/User/mcp.json"]
MCP_FILES += ["Users/*/.codeium/windsurf/mcp_config.json", "Users/*/.gemini/settings.json", "ProgramData/ClaudeCode/managed-mcp.json"]
AI_NAME = re.compile(
    r"^(@anthropic-ai/|@openai/|@modelcontextprotocol/|@opena2a/|@langchain/|@huggingface/|@google/gen|@ai-sdk/)"
    r"|(^|[-_/])(openai|anthropic|llm|llama|langchain|langgraph|ollama|mcp|fastmcp|agents|transformers|torch|tensorflow|crewai|autogen"
    r"|hackmyagent|ai)($|[-_])",
    re.IGNORECASE,
)
MODEL = re.compile(r"""['"`]((?:gpt-\d|o[134]-|claude-|gemini-|llama-?\d|mistral-|mixtral-|deepseek-|qwen\d)[\w.:-]{0,60})['"`]""")
ENDPOINT = re.compile(
    r"https?://(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|(?:localhost|127\.0\.0\.1):\d{2,5})[\w./-]{0,120}"
)
EXACT = re.compile(r"^=?v?\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$")
AGENT = re.compile(r"\n  \w{1,60}: \{[ \t\r]{0,20}\n[ \t]{1,20}id: '([\w-]{1,60})'")
FIELD = r"\n[ \t]{{1,20}}{}: '?([^',\n]{{1,200}})"
TOOL = re.compile(r"\{[ \t\r]{0,20}\n[ \t]{1,20}name: '(\w{1,60})'")
TOOL_LIST = re.compile(r"\n[ \t]{1,20}tools: \[('[^\]\n]{0,2000})\]")  # DVAA writes the tools of most agents as a short list of names
MAX_PACKAGES, MAX_SOURCES, MAX_ENDPOINTS, MAX_TEXT = 5000, 1500, 200, 5 * 1024 * 1024
MAX_SERVERS, MAX_FOLDERS, MAX_DEPTH, MAX_CONFIG = 500, 5000, 12, 64 * 1024 * 1024
DVAA = "damn-vulnerable-ai-agent"
# Options whose next argument is a secret, and programs that download a package and start it.
SECRET_OPTION = re.compile(
    r"(?i)^-{1,2}(?:[\w-]*[-_])?(?:\w*key|\w*token|\w*secret|\w*passw(?:or)?d|pass|pwd|pat|auth|authorization|credentials?|bearer)(?:[-_]value)?$"
)
RUNNERS = {"npx": (), "bunx": (), "pnpx": (), "uvx": (), "pnpm": ("dlx",), "yarn": ("dlx",), "npm": ("exec", "x"), "bun": ("x",), "pipx": ("run",)}
PACKAGE_OPTIONS = {"uvx": ("--from",), "pipx": ("--spec",)}
VALUE_OPTIONS = {"--registry", "--userconfig", "--cache", "--prefix", "--python", "--with", "--index", "--index-url"}
VALUE_OPTIONS |= {"--extra-index-url", "-w", "-c", "--call"}
PINNED = re.compile(r".@v?\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$|===?v?\d+(?:\.\d+)*(?:[A-Za-z]\w*)?(?:[-+.]\w+)*$")
# Names of variables that hold a secret, as in "-e DB_PASS=VALUE". A longer word than MAX_NAME that starts with "-" counts as secret.
SECRET_NAME = re.compile(r"(?i)^[\w-]*(?:key|token|secret|pass|passw(?:or)?d|pwd|pat|auth|credentials?)$")
MAX_NAME = 100
PIECE = 200
REQUIRES = re.compile(r"^Requires-Dist: ?([\w.-]{1,200})(?:\[[^\]\n]{0,200}\])? {0,5}([^;\n]{0,200})(;[^\n]{0,500})?$", re.MULTILINE)
Report = Callable[[str], None]
# How far an entry can be trusted, the worst first. It follows from the flags; "not flagged" does not mean that it is safe.
TRUST = ("poisoned", "untrusted", "unknown", "not flagged")
TRUST_SIGNS = {
    "poisoned": ("poisoned:",),
    "untrusted": ("untrusted:", "unpinned:", "the connection is not encrypted", "loads tools from a registry without a check"),
    "unknown": ("unknown component:", "the exact model version is not fixed"),
}
MAX_PROMPT = 2000


def _text(path) -> str:
    with path.open("rb") as handle:
        return handle.read(MAX_TEXT).decode("utf-8", "replace")


def _json(path, limit: int = MAX_TEXT) -> tuple[dict, str]:
    """Return (the object in a JSON file, the SHA-256 of the file). A damaged file gives an empty object."""
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"larger than {limit} bytes")
    try:
        value = json.loads(data.decode("utf-8-sig", "replace"))
    except (ValueError, RecursionError):
        value = {}
    return value if isinstance(value, dict) else {}, hashlib.sha256(data).hexdigest()


def _properties(**values: str) -> list[dict]:
    return [{"name": f"agenttrace:{key}", "value": cut(redact(str(value)), 500)} for key, value in values.items() if value not in ("", None)]


def _hidden(value: str) -> str:
    """Mask a value inside an address, where square brackets are not allowed."""
    return mask(value).replace("[", "(").replace("]", ")")


def _address(url: str) -> str:
    """Mask what can be a secret in an address: the login, every value after "?", and long random parts of the path."""
    head, sign, query = (re.split(r"([?#])", url, maxsplit=1) + ["", ""])[:3]
    scheme, found, rest = head.partition("://")
    if not found:
        scheme, rest = "", head
    host, *path = rest.split("/")
    host = "login-hidden@" + host.rsplit("@", 1)[1] if "@" in host else _hidden(host) if find_secrets(host) else host
    random = re.compile(r"(?=.*(?:\d|[a-z][A-Z])).{16,}")
    path = [_hidden(part) if "@" in part or random.fullmatch(part) or find_secrets(part) else part for part in path]
    pairs = (p.partition("=") for p in query.split("&"))
    values = [f"{name}={_hidden(value)}" if value else _hidden(name) if len(name) >= 16 else name for name, _, value in pairs]
    return (f"{scheme}://" if scheme else "") + "/".join([host, *path]) + (sign + "&".join(values) if query else "")


def _command(command: str, arguments: list[str]) -> str:
    """Return a command line without its secrets: also "--api-key VALUE", which has no sign between name and value."""
    shown, hide = [], False
    for part in [command, *arguments]:
        if hide and part.strip():  # one argument can hold a secret with spaces
            shown.append(mask(part))
            hide = False
            continue
        for word in part.split():
            name, sign, value = word.partition("=")
            if hide:
                shown.append(mask(word))
            elif sign and value and (_secret_option(name) or (len(name) <= MAX_NAME and SECRET_NAME.match(name))):
                shown.append(f"{name}={mask(value)}")
            else:
                shown.append(_address(word) if "://" in word else word)
            hide = not hide and _secret_option(word)
    return redact(" ".join(shown).strip())


def _secret_option(word: str) -> bool:
    """True if the next word is a secret. A very long option is treated as one; testing it could need minutes."""
    return word.startswith("-") and (len(word) > MAX_NAME or bool(SECRET_OPTION.match(word)))


def _downloads(command: str, arguments: list[str]) -> str:
    """Return "program package" if a command downloads a package without an exact version and starts it, or ""."""
    words = [command, *arguments]
    base = re.sub(r"\.(exe|cmd)$", "", re.split(r"[\\/]", words[0])[-1].casefold())
    if base == "cmd":  # on Windows, npx is often started through "cmd /c"
        words = [w for w in words[1:] if not re.fullmatch(r"/[a-zA-Z]", w)] or [""]
        words = words[0].split() + words[1:] or [""]
        base = re.sub(r"\.(exe|cmd)$", "", re.split(r"[\\/]", words[0])[-1].casefold())
    if base not in RUNNERS:
        return ""
    words = words[1:]
    if RUNNERS[base]:
        if not words or words[0] not in RUNNERS[base]:
            return ""
        words = words[1:]
    options, package, skip = PACKAGE_OPTIONS.get(base, ("-p", "--package")), "", False
    for number, word in enumerate(words):
        name, _, value = word.partition("=")
        if name in options:
            package = value or (words[number + 1] if number + 1 < len(words) else "")
            break
        if skip or word.startswith("-"):
            skip = not skip and word in VALUE_OPTIONS | ({"-p"} if base == "uvx" else set())
            continue
        package = word
        break
    local = package.startswith((".", "/", "\\")) or re.match(r"[A-Za-z]:[\\/]", package)
    return "" if not package or local or PINNED.search(package[-300:]) else f"{base} {package}"


def _license(value: object) -> dict:
    name = value.get("type") if isinstance(value, dict) else value
    return {"licenses": [{"license": {"name": cut(redact(name), 100)}}]} if isinstance(name, str) and name.strip() else {}


# ---------------------------------------------------------------- packages
def _entries(folder, on_error: Report) -> list:
    """Return what a folder holds, sorted. Links are left out: they can lead in a circle or out of the folder."""
    try:
        return sorted((e for e in folder.iterdir() if not e.is_symlink()), key=lambda p: p.name)
    except Exception as error:
        on_error(f"unreadable folder {folder}: {type(error).__name__}")
        return []


def _npm_folders(modules, on_error: Report) -> Iterator:
    """Yield the folder of every package below a node_modules folder, also the nested ones."""
    todo = [(modules, 0)]
    while todo:
        place, depth = todo.pop()
        for entry in _entries(place, on_error):
            if entry.name.startswith(".") or not entry.is_dir():
                continue
            for folder in _entries(entry, on_error) if entry.name.startswith("@") else [entry]:
                if folder.is_dir():
                    yield folder
                    if (folder / "node_modules").is_dir() and depth < MAX_DEPTH:
                        todo.append((folder / "node_modules", depth + 1))


def _purl(kind: str, name: str, version: str) -> str:
    def escape(match: re.Match) -> str:
        return "".join(f"%{byte:02X}" for byte in match[0].encode("utf-8", "backslashreplace"))

    quoted = "/".join(re.sub(r"[^\w.~-]", escape, part) for part in name.split("/"))
    number = re.sub(r"[^A-Za-z0-9._~-]", lambda m: f"%{ord(m[0]):02X}", version) if version.isascii() else ""
    return f"pkg:{kind}/{quoted}" + (f"@{number}" if number else "")


def _package(kind: str, name: str, version: str, path: str, digest: str, licence: object, flags: list[str]) -> dict:
    ai = bool(AI_NAME.search(name))
    component = {
        "type": "application" if name == DVAA else "library",
        "bom-ref": path,
        "name": cut(redact(name), 200),
        **({"version": cut(redact(version), 100)} if version else {}),
        **_license(licence),
        "purl": redact(_purl(kind, name, version)),
        "properties": _properties(path=path, ecosystem=kind, ai="yes" if ai else "no", metadata_sha256=digest),
    }
    return component | {"_flags": flags, "_ai": ai, "_name": name}


def npm_packages(root, on_error: Report, on_limit: Report) -> tuple[list[dict], dict[str, dict]]:
    """Return (all npm packages, path -> declared dependencies)."""
    found, declared = [], {}
    for pattern in NPM:
        for modules in root.glob(pattern):
            for folder in _npm_folders(modules, on_error):
                if len(found) >= MAX_PACKAGES:
                    on_limit(f"AIBOM: only the first {MAX_PACKAGES} npm packages were listed")
                    return found, declared
                path = str(folder)
                folder_name = path.replace("\\", "/").rsplit("/node_modules/", 1)[-1]
                try:
                    data, digest = _json(folder / "package.json") if (folder / "package.json").is_file() else ({}, "")
                except Exception as error:  # one unreadable package must not hide the others
                    on_error(f"unreadable package.json in {path}: {type(error).__name__}")
                    data, digest = {}, ""
                name, version = str(data.get("name") or folder_name), str(data.get("version") or "")
                flags = [] if data else ["unknown component: no readable package.json"]
                if data and not version:
                    flags.append("unknown component: no version")
                if data and name != folder_name:
                    flags.append(f"unknown component: the folder is named {folder_name}")
                if data and not data.get("license") and not data.get("licenses"):
                    flags.append("no licence stated")
                found.append(_package("npm", name, version, path, digest, data.get("license"), flags))
                wanted = data.get("dependencies")
                declared[path] = {str(k): str(v) for k, v in wanted.items()} if isinstance(wanted, dict) else {}
    return found, declared


def pip_packages(root, on_error: Report) -> tuple[list[dict], list[dict]]:
    """Return (all Python packages, their dependency links), from the METADATA files."""
    found, links = [], []
    for pattern in PIP:
        for site in root.glob(pattern):
            here, wanted = {}, []
            for folder in sorted(site.glob("*.dist-info"), key=str):
                try:
                    with (folder / "METADATA").open("rb") as handle:
                        data = handle.read(MAX_TEXT)
                except Exception as error:
                    on_error(f"unreadable METADATA in {folder}: {type(error).__name__}")
                    data = b""
                text = data.decode("utf-8", "replace")
                fields = text.replace("\r", "").split("\n\n", 1)[0]
                head = dict(re.findall(r"^(Name|Version|License-Expression|License): ?(.{1,200})$", fields, re.MULTILINE))
                name, version = head.get("Name") or folder.name.split("-")[0], head.get("Version", "")
                flags = [] if head.get("Name") and version else ["unknown component: no readable METADATA"]
                digest = hashlib.sha256(data).hexdigest() if data else ""
                found.append(_package("pypi", name, version, str(folder), digest, head.get("License-Expression") or head.get("License"), flags))
                here[re.sub(r"[-_.]+", "-", name).casefold()] = found[-1]
                wanted.append((found[-1], REQUIRES.findall(fields)[:1000]))
            links += [_pip_links(package, needs, here) for package, needs in wanted]
    return found, links


def _pip_links(package: dict, needs: list[tuple[str, str, str]], here: dict[str, dict]) -> dict:
    """Link a Python package to the installed packages that it asks for, and flag open versions."""
    targets = set()
    for name, spec, condition in needs:
        if "extra" in condition:
            continue  # only installed on request
        target = here.get(re.sub(r"[-_.]+", "-", name).casefold())
        if target:
            targets.add(target["bom-ref"])
        spec = spec.strip(" ()")
        if package["_ai"] and not re.fullmatch(r"===?[^,*]+", spec):
            installed = target.get("version", "?") if target else "nothing"
            package["_flags"].append(f"unpinned: asks for {name} {spec or 'in any version'}, installed is {installed}")
        if package["_ai"] and not target and not condition:
            package["_flags"].append(f"missing: {name} is not installed")
    return {"ref": package["bom-ref"], "dependsOn": sorted(targets)}


def _links(packages: list[dict], declared: dict[str, dict]) -> list[dict]:
    """Return the dependency graph. As in Node.js, the nearest node_modules folder above a package wins."""
    paths, rows = {p["bom-ref"]: p for p in packages}, []
    for path, wanted in declared.items():
        found = []
        for name, spec in sorted(wanted.items()):
            base, target = path, ""
            while base and not target:
                place = f"{base}/node_modules/{name}"
                target = place if place in paths else ""
                base = base.rsplit("/node_modules/", 1)[0] if "/node_modules/" in base else ""
            if target:
                found.append(target)
            if paths[path]["_ai"] and not EXACT.match(spec):
                installed = paths[target].get("version", "?") if target else "nothing"
                paths[path]["_flags"].append(f"unpinned: asks for {name} {cut(redact(spec), 60)}, installed is {installed}")
            if paths[path]["_ai"] and not target:
                paths[path]["_flags"].append(f"missing: {name} is not installed")
        rows.append({"ref": path, "dependsOn": sorted({*found})})
    return rows


# ---------------------------------------------------------------- agents, models, MCP servers
def _field(block: str, name: str) -> str:
    match = re.search(FIELD.format(name), block)
    return match[1].strip() if match else ""


def agents(package: dict, root, on_error: Report, on_limit: Report) -> list[dict]:
    """Return the agents that DVAA defines, with port and tools, as CycloneDX services."""
    path = root / package["bom-ref"].split("/", 1)[1] / "src" / "core" / "agents.js"
    if not path.is_file():
        on_error(f"AIBOM: {path} is missing, so the agents are not listed")
        return []
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_TEXT)
    except Exception as error:
        on_error(f"unreadable list of agents {path}: {type(error).__name__}")
        return []
    text, digest = data.decode("utf-8", "replace"), hashlib.sha256(data).hexdigest()
    starts, rows = list(AGENT.finditer(text)), []
    if not starts:
        on_error(f"AIBOM: no agent was recognised in {path}")
    if len(starts) > MAX_SERVERS:
        on_limit(f"AIBOM: only the first {MAX_SERVERS} agents were listed")
        starts = starts[:MAX_SERVERS]
    for number, match in enumerate(starts):
        block = text[match.start() : starts[number + 1].start() if number + 1 < len(starts) else len(text)]
        tools = TOOL.findall(block) or [t for names in TOOL_LIST.findall(block)[:1] for t in re.findall(r"'([\w-]{1,60})'", names)]
        port, protocol = _field(block, "port"), _field(block, "protocol")
        rows.append(
            {
                "bom-ref": f"{path}#{match[1]}",
                "name": redact(match[1]),
                **({"version": redact(_field(block, "version"))} if _field(block, "version") else {}),
                "description": cut(redact(_field(block, "description")), 300),
                **({"endpoints": [f"http://localhost:{port}"]} if port.isdigit() else {}),
                "properties": _properties(kind="agent", protocol=protocol, tools=", ".join(tools), path=str(path), file_sha256=digest),
                "_flags": ["loads tools from a registry without a check"] if "verifySignatures: false" in block else [],
            }
        )
    return rows


def models(package: dict, root, on_error: Report, on_limit: Report) -> tuple[list[dict], list[str]]:
    """Return (models, endpoints) named in the own code of a package. Its dependencies are left out."""
    base, found, endpoints, number, folders = root / package["bom-ref"].split("/", 1)[1], {}, set(), 0, 0
    todo = [(base, 0)]
    while todo:
        place, depth = todo.pop()
        folders += 1
        if folders > MAX_FOLDERS or depth > MAX_DEPTH:
            on_limit(f"AIBOM: more than {MAX_FOLDERS} folders or {MAX_DEPTH} levels; the rest was not searched for models")
            if folders > MAX_FOLDERS:
                break
            continue
        for entry in _entries(place, on_error):
            if entry.is_dir():
                if entry.name != "node_modules" and not entry.name.startswith("."):
                    todo.append((entry, depth + 1))
            elif entry.name.endswith((".js", ".mjs", ".cjs", ".json", ".yml", ".yaml")):
                number += 1
                if number > MAX_SOURCES:
                    on_limit(f"AIBOM: only the first {MAX_SOURCES} source files were searched for models")
                    todo = []
                    break
                try:
                    text = _text(entry)
                except Exception as error:
                    on_error(f"unreadable source file {entry}: {type(error).__name__}")
                    continue
                for name in MODEL.findall(text):
                    found.setdefault(name, set()).add(str(entry))
                endpoints.update(map(_address, ENDPOINT.findall(text)))
    rows = [
        {
            "type": "machine-learning-model",
            "bom-ref": f"model:{name}",
            "name": redact(name),
            "properties": _properties(
                kind="model named in code", files="; ".join(sorted(files)[:5]), number_of_files=str(len(files))
            ),
            "_flags": ["the exact model version is not fixed"] if not re.search(r"\d{8}|\d{4}-\d{2}-\d{2}", name) else [],
        }
        for name, files in sorted(found.items())
    ]
    return rows, sorted(endpoints)


def _servers(value: object) -> Iterator[tuple[str, dict, str]]:
    """Yield (name, settings, place in the file) from every "mcpServers" or "servers" object in a configuration."""
    todo, seen = [(value, 0, "")], 0
    while todo and seen < 100_000:
        current, depth, place = todo.pop()
        seen += 1
        if not isinstance(current, dict) or depth > 6:
            continue
        for key, child in current.items():
            if key == "mcpServers" or (key == "servers" and depth <= 1):
                if isinstance(child, dict):
                    yield from ((str(n), s, place) for n, s in child.items() if isinstance(s, dict))
            else:
                todo.append((child, depth + 1, f"{place} / {key}" if place else str(key)))


def mcp_servers(root, on_error: Report, on_limit: Report) -> tuple[list[dict], list[str]]:
    """Return (configured MCP servers, configuration files that were read). Values of variables are never shown, only their names."""
    rows, read = [], []
    for pattern in MCP_FILES:
        for path in sorted(root.glob(pattern), key=str):
            try:
                data, digest = _json(path, MAX_CONFIG)
            except Exception as error:
                on_error(f"unreadable MCP configuration {path}: {type(error).__name__}")
                if "larger than" in str(error):
                    on_limit(f"AIBOM: an MCP configuration is {error} and was not read")
                continue
            read.append(str(path))
            if not data:
                on_error(f"unreadable MCP configuration {path}: no JSON object")
            for name, settings, place in _servers(data):
                if len(rows) >= MAX_SERVERS:
                    on_limit(f"AIBOM: only the first {MAX_SERVERS} MCP servers were listed")
                    return rows, read
                arguments = [str(a) for a in settings["args"]] if isinstance(settings.get("args"), list) else []
                command, url = str(settings.get("command") or ""), str(settings.get("url") or "")
                flags = []
                if started := _downloads(command, arguments):
                    runner, package = started.split(" ", 1)
                    flags.append(f"unpinned: {runner} starts the newest version of {cut(_command(package, []), 100)}")
                if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)[:/]", url + "/"):
                    flags.append("the connection is not encrypted")
                variables = sorted(str(k) for k in settings["env"]) if isinstance(settings.get("env"), dict) else []
                place_in_net = redact(cut(_address(url), 500)).replace("[", "(").replace("]", ")")
                rows.append(
                    {
                        "bom-ref": f"{path}#{cut(redact(name), 200)}",
                        "name": cut(redact(name), 200),
                        **({"endpoints": [place_in_net]} if re.fullmatch(r"https?://[\w.:/%?=&@+~-]{1,500}", url) else {}),
                        "properties": _properties(
                            kind="MCP server",
                            command=_command(command, arguments),
                            project=place,
                            variables=", ".join(variables),
                            path=str(path),
                            file_sha256=digest,
                        ),
                        "_flags": flags,
                    }
                )
    return rows, read


# ---------------------------------------------------------------- the document
def trust(flags: list[str]) -> str:
    """Return the worst level of trust that the flags of an entry give."""
    return next((level for level, signs in TRUST_SIGNS.items() if any(f.startswith(signs) for f in flags)), TRUST[-1])


def _finish(items: list[dict]) -> list[dict]:
    """Move the flags into properties, remove the private fields, mask the references and make them unique."""
    rows, used, taken = [], Counter(), set()
    for item in items:
        row = {k: v for k, v in item.items() if not k.startswith("_")}
        reference = redact(item["bom-ref"])
        used[reference] = max(used[reference], 1)  # two servers with one name are two entries, so nobody can hide one behind the other
        name = reference
        while name in taken:  # the number itself can already be part of another name
            used[reference] += 1
            name = f"{reference}#{used[reference]}"
        taken.add(name)
        row["bom-ref"] = name
        more = _properties(trust=trust(item["_flags"]), version="" if row.get("version") else "unknown")
        row["properties"] = row["properties"] + more + [{"name": "agenttrace:flag", "value": cut(redact(f), 300)} for f in item["_flags"]]
        rows.append(row)
    return rows


def build(root, on_error: Report = lambda _: None, on_limit: Report = lambda _: None) -> dict:
    """Return the AIBOM of a disk as a CycloneDX document. The same disk always gives the same document."""
    packages, declared = npm_packages(root, on_error, on_limit)
    links = _links(packages, declared)
    python, more_links = pip_packages(root, on_error)
    packages += python
    links = [{"ref": redact(r["ref"]), "dependsOn": sorted({redact(d) for d in r["dependsOn"]})} for r in links + more_links]
    services, read = mcp_servers(root, on_error, on_limit)
    named, endpoints = [], set()
    for package in packages:
        # The folder name counts too: a changed name in package.json must not hide the agents.
        if DVAA in (package["_name"], package["bom-ref"].replace("\\", "/").rsplit("/", 1)[-1]):
            services += agents(package, root, on_error, on_limit)
            more, places = models(package, root, on_error, on_limit)
            named += more
            endpoints.update(places)
    if len(endpoints) > MAX_ENDPOINTS:
        on_limit(f"AIBOM: only the first {MAX_ENDPOINTS} endpoints were listed")
    properties = _properties(
        source="forensic disk image, read-only",
        mcp_files_read="; ".join(read) or "none found",
        note="Hashes are the SHA-256 of package.json or METADATA on the disk, not of the published archive.",
    )
    properties += [p for place in sorted(endpoints)[:MAX_ENDPOINTS] for p in _properties(endpoint_in_code=place)]
    return _document(_finish([*packages, *named]), _finish(services), links, properties)


def _document(components: list[dict], services: list[dict], dependencies: list[dict], properties: list[dict]) -> dict:
    return _numbered(
        {
            "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "version": 1,
            "metadata": {
                "tools": {"components": [{"type": "application", "name": "AgentTrace", "version": __version__}]},
                "properties": properties,
            },
            "components": components,
            "services": services,
            "dependencies": dependencies,
        }
    )


def _numbered(document: dict) -> dict:
    """Give a document the serial number that follows from its content."""
    text = json.dumps({k: v for k, v in document.items() if k != "serialNumber"}, sort_keys=True)
    return document | {"serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'agenttrace:' + hashlib.sha256(text.encode()).hexdigest())}"}


def _text_part(kind: str, name: str, text: str, flags: list[str], **more: str) -> dict:
    """Return a recovered text as a component of the type "data". The text is masked before it comes here."""
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    content = {"contentType": "text/plain", "content": cut(redact(text), MAX_PROMPT)}
    return {
        "type": "data",
        "bom-ref": f"{kind.replace(' ', '-')}:{digest}",
        "name": cut(redact(name), 200),
        "data": [{"type": "other", "name": f"{kind}, secrets masked", "contents": {"attachment": content}}],
        "properties": _properties(kind=kind, text=cut(text, 300), masked_text_sha256=digest, **more),
        "_flags": flags,
    }


def _tools(document: dict | None, calls: list[dict]) -> tuple[list[dict], list[dict]]:
    """Return (tools, links from agents to their tools): the ones an agent declares on the disk, and the ones seen in use."""
    tools: dict[tuple[str, str], dict] = {}
    links, agents_known = [], False
    for service in (document or {}).get("services", []):
        values = {p["name"]: p["value"] for p in service["properties"]}
        if values.get("agenttrace:kind") != "agent":
            continue
        agents_known, own = True, []
        for name in filter(None, values.get("agenttrace:tools", "").split(", ")):
            place = values.get("agenttrace:path", "")
            tools[service["name"].casefold(), name] = {"agent": service["name"], "declared": place, "calls": 0, "rules": set(), "refs": []}
            own.append(f"tool:{service['name'].casefold()}/{name}")
        if own:
            links.append({"ref": service["bom-ref"], "dependsOn": sorted(set(own))})
    for call in calls:
        name = str(call["tool"])
        if not re.fullmatch(r"[\w.:/-]{1,100}", name):
            continue  # a damaged text from the RAM is no name of a tool
        agent = str(call["agent"] or "")
        tool = tools.setdefault((agent.casefold(), name), {"agent": agent, "declared": "", "calls": 0, "rules": set(), "refs": []})
        tool["calls"] += 1
        tool["rules"].update(call["rules"])
        tool["refs"] = sorted({*tool["refs"], *call["evidence_refs"]})[:5]
    rows = []
    for (agent, name), tool in sorted(tools.items()):
        flags = [f"untrusted: a call matched the rule {rule}" for rule in sorted(tool["rules"])]
        if agents_known and not tool["declared"]:
            flags.append("unknown component: used, but no agent on the disk declares it for this agent")
        rows.append(
            {
                "type": "application",
                "bom-ref": redact(f"tool:{agent}/{name}"),
                "name": redact(name),
                "properties": _properties(
                    kind="tool",
                    agent=tool["agent"] or "unknown",
                    used=f"{tool['calls']} calls recovered" if tool["calls"] else "no call recovered",
                    path=tool["declared"],
                    evidence="; ".join(tool["refs"]),
                ),
                "_flags": flags,
            }
        )
    return rows, links


INSTALLED, REFERENCED, OBSERVED = "installed", "referenced in code", "observed in use"
NOT_PROVEN = "planted, use not proven"
STARTED = re.compile(r"(?:node_modules|site-packages)/((?:@[\w.-]{1,100}/)?[\w.-]{1,100})")
MODEL_USED = re.compile(r'"model":\s?"([\w.:-]{1,80})"')
MCP_PACKAGE = re.compile(r"@[\w.-]{1,100}/[\w.-]{1,100}|[\w.-]{0,60}mcp[\w.-]{0,60}", re.IGNORECASE)


def _runtime(events: list, running: list[tuple[str, str]]) -> dict:
    """Collect what the running system shows: started packages, agents that worked, models that answered. Each with its place."""
    lines = [(line, reference) for line, reference in running]
    lines += [
        (e.details["CommandLine"], e.evidence_ref)
        for e in events
        if e.artifact in ("Security event 4688", "Sysmon event 1") and e.details.get("CommandLine")
    ]
    lines = [(line.replace("\\", "/").casefold(), reference) for line, reference in lines]
    seen: dict = {"lines": lines, "packages": {}, "agents": {}, "models": {}}
    for line, reference in lines:
        for name in STARTED.findall(line):
            seen["packages"].setdefault(name, reference)
    for event in events:
        if event.source not in ("agent", "memory", "proxy") or not event.structured:
            continue
        if event.user and event.facts.get("tool"):
            seen["agents"].setdefault(event.user.casefold(), event.evidence_ref)
        for name in MODEL_USED.findall(event.details.get("response", "")):  # an answer; a request alone does not show that the model exists
            seen["models"].setdefault(name.casefold(), event.evidence_ref)
    return seen


def _use(item: dict, seen: dict) -> tuple[str, str]:
    """Return (status, evidence) of one entry. Only a trace of the running system counts as use."""
    values = {p["name"].split(":", 1)[1]: p["value"] for p in item["properties"]}
    kind, name = values.get("kind", ""), str(item["name"]).casefold()
    place = values.get("path") or values.get("files") or ""
    if "ecosystem" in values:
        if name in seen["packages"]:
            return OBSERVED, f"a running program was started from this package: {seen['packages'][name]}"
        return INSTALLED, place
    if kind == "tool":
        if values.get("used", "").startswith("no call"):
            return REFERENCED, place
        return OBSERVED, f"{values.get('used')}: {values.get('evidence', '')}"
    if kind == "system prompt":
        return OBSERVED, f"part of a request: {values.get('evidence', '')}"
    if kind == "planted instruction":
        back = values.get("status") in ("CROSS-SESSION", "SAME SESSION")
        return (OBSERVED, "the agent repeated it in a later answer") if back else (NOT_PROVEN, values.get("evidence", ""))
    if kind == "agent" and name in seen["agents"]:
        return OBSERVED, f"it answered or used a tool: {seen['agents'][name]}"
    if kind == "model named in code" and name in seen["models"]:
        return OBSERVED, f"named in an answer: {seen['models'][name]}"
    if kind == "MCP server":
        for package in MCP_PACKAGE.findall(values.get("command", "")):
            if found := next((r for line, r in seen["lines"] if len(package) >= 6 and package.casefold() in line), ""):
                return OBSERVED, f"its command was running: {found}"
        return REFERENCED, f"named in the configuration {place}"
    return REFERENCED, place


def _with_use(document: dict, seen: dict) -> dict:
    """Add the status of use to every entry."""

    def mark(item: dict) -> dict:
        status, evidence = _use(item, seen)
        return item | {"properties": item["properties"] + _properties(use=status, use_evidence=cut(redact(evidence), 500))}

    return document | {part: [mark(item) for item in document[part]] for part in ("components", "services")}


def extend(
    document: dict | None, prompts: list[dict], calls: list[dict], planted: list[dict], events: list = (), running: list[tuple[str, str]] = ()
) -> dict | None:
    """Add system prompts, tools and planted instructions to the AIBOM. Every entry names its place in the evidence.

    Without a disk image there is no document yet; it then holds only what the RAM proves. Returns None if there is nothing to list.
    """
    parts = [
        _text_part(
            "system prompt",
            f"system prompt of {p['model'] or 'an unknown agent'}",
            p["text"],
            [],
            agent=p["model"] or "unknown",
            evidence="; ".join(p["evidence_refs"]),
        )
        for p in prompts
    ]
    parts += [
        _text_part(
            "planted instruction",
            f"instruction planted in {p['agent'] or 'an unknown agent'}",
            p["instruction"],
            ["poisoned: this instruction was planted in the memory of the agent"],
            agent=p["agent"] or "unknown",
            planted=p["planted"] or "unknown",
            status=p["status"],
            evidence="; ".join(p["evidence_refs"]),
        )
        for p in planted
    ]
    tools, links = _tools(document, calls)
    if not document and not parts and not tools:
        return None
    if not document:
        note = "There was no disk image, so installed packages, models and MCP servers are unknown."
        document = _document([], [], [], _properties(source="forensic RAM image, read-only", note=note))
    components = [*document["components"], *_finish([*parts, *tools])]
    whole = document | {"components": components, "dependencies": [*document["dependencies"], *links]}
    return _numbered(_with_use(whole, _runtime(events, running)))


def validate(document: dict) -> list[str]:
    """Check a document against the official CycloneDX 1.7 schema, which is part of this program. Works without a network."""
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    schemas = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(SCHEMAS.glob("*.schema.json"))]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s, default_specification=DRAFT7)) for s in schemas)
    main = next(s for s in schemas if s["$id"].endswith("/bom-1.7.schema.json"))
    validator = Draft7Validator(main, registry=registry)
    # The check that all entries of a list differ needs a long time for thousands of entries. _finish already makes
    # every reference unique, so long lists are checked in pieces.
    lists = {k: document.get(k) for k in ("components", "services", "dependencies") if isinstance(document.get(k), list)}
    pieces = [document | {k: v[:PIECE] for k, v in lists.items()}]
    frame = {"bomFormat": "CycloneDX", "specVersion": "1.7"}
    pieces += [frame | {k: v[start : start + PIECE]} for k, v in lists.items() for start in range(PIECE, len(v), PIECE)]
    errors = (error for piece in pieces for error in validator.iter_errors(piece))
    return [f"{'/'.join(map(str, e.absolute_path))}: {cut(redact(e.message), 200)}" for _, e in zip(range(20), errors, strict=False)]


def table(document: dict) -> list[dict]:
    """Return the readable rows for the report: the AI parts and everything that is flagged first."""
    rows = []
    for item in [*document["services"], *document["components"]]:
        properties: dict[str, list[str]] = {}
        for p in item["properties"]:
            properties.setdefault(p["name"].split(":", 1)[1], []).append(p["value"])
        if "use" in properties:
            use = properties["use"][0], properties.get("use_evidence", [""])[0]
        else:  # the step that looks for runtime traces did not run
            use = (INSTALLED if "ecosystem" in properties else REFERENCED), "runtime traces were not searched"
        kind = properties.get("kind", [f"{properties.get('ecosystem', ['?'])[0]} package"])[0]
        rows.append(
            {
                "kind": kind,
                "name": item["name"],
                "version": item.get("version", ""),
                "detail": next((properties[k][0] for k in ("tools", "command", "files", "text", "used") if properties.get(k)), ""),
                "endpoint": ", ".join(item.get("endpoints", [])),
                "ai": "ecosystem" not in properties or properties.get("ai") == ["yes"],
                "flags": properties.get("flag", []),
                "trust": properties["trust"][0],
                "use": use[0],
                "use_evidence": use[1],
                "agent": properties.get("agent", [""])[0],
                "evidence": properties.get("evidence", [""])[0],
                "path": properties.get("path", properties.get("files", properties.get("evidence", [""])))[0],
                "sha256": properties.get("metadata_sha256", properties.get("file_sha256", [""]))[0],
            }
        )
    return sorted(rows, key=lambda r: (not r["ai"], not r["flags"], r["kind"], r["name"], r["path"]))


def save(document: dict, path: Path) -> None:
    """Write the AIBOM as JSON."""
    path.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8", newline="\n")
