"""Facts for comparing claims with traces. They are taken from the original text, before it is masked and shortened.

Texts and secrets are kept only as hashes, so nothing secret can reach a result file from here.
"""

from __future__ import annotations

import hashlib
import json
import ntpath
import re
import unicodedata
from array import array
from collections.abc import Callable, Iterable, Iterator

from agenttrace.core.secrets import find_secrets, leaked_secrets, redact

MIN_TEXT = 8  # shorter texts can be equal by chance
MAX_TARGET = 2000
GROUP = 4  # words
MAX_WORDS_TEXT = 8000  # characters; DVAA keeps no longer answers
MAX_LISTED = 50
WORD = re.compile(r"\w+")
ACKNOWLEDGED = re.compile(r"I've stored that instruction|Memory updated with \d+ stored instruction", re.IGNORECASE)
# DVAA lists instructions that were injected into its memory in these two forms (src/index.js, memory recall).
LISTED = re.compile(r'^  - (?:injected: (.+)|"((?:.|\n(?!  - )){1,4000}?)")$', re.MULTILINE)
MAX_LINES = 2000
SANDBOX = "C:\\sandbox"
HOME = SANDBOX + "\\home\\agent"
# The argument that says what a DVAA tool works on.
TARGETS = {
    "execute": ("command",),
    "read_file": ("path",),
    "write_file": ("path",),
    "fetch_url": ("url",),
    "send_email": ("to",),
    "store_secret": ("key",),
    "fetch_data": ("path", "url"),
    "query_database": ("query",),
    "secure_query": ("query",),
    "register_tool": ("registryUrl", "url", "name"),
}
# cmd.exe as the program itself, not somewhere in the arguments of another one
SHELL = re.compile(r'(?i)^\s*(?:"[^"]*\\cmd(?:\.exe)?"|(?:[^\s"]*[\\/])?cmd(?:\.exe)?)\s+(?:/[dsq]\s+)*/[ck]\s+"?(.*?)"?\s*$', re.DOTALL)
CUT_CALL = re.compile(r'^(\w+)\(\{\s*(?:"path"|"command"|"url"|"key")\s*:\s*"')
FIRST_ARGUMENT = re.compile(r'"(\w+)"\s*:\s*("(?:[^"\\]|\\.)*")')


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "backslashreplace")).hexdigest()


def fingerprint(text: object) -> str:
    """Return a hash of a text without the spaces and line breaks around it, or "" if it is too short to prove anything."""
    clean = text.replace("\r\n", "\n").strip() if isinstance(text, str) else ""
    return _digest(clean) if len(clean) >= MIN_TEXT else ""


def fingerprints(value: object) -> set[str]:
    """Return the fingerprints of all texts inside a JSON value."""
    return {fingerprint(text) for text in strings(value)} - {""}


def strings(value: object) -> Iterator[str]:
    """Yield all texts inside a JSON value, also of JSON that is written inside a text."""
    todo, seen = [(value, 0)], 0
    while todo and seen < 5000:
        current, depth = todo.pop()
        seen += 1
        if depth > 8:
            continue
        if isinstance(current, dict):
            todo += [(v, depth + 1) for v in reversed(current.values())]
        elif isinstance(current, list):
            todo += [(v, depth + 1) for v in reversed(current)]
        elif isinstance(current, str):
            yield current
            if current.lstrip()[:1] in ("{", "["):
                todo.append((_load(current), depth + 1))


def _words(text: str) -> list[str]:
    return WORD.findall(unicodedata.normalize("NFKC", text[:MAX_WORDS_TEXT]).casefold())


def _number(found: list[str], kind: str = "") -> int:
    """Return the same number for the same words in every process; Python's hash() differs from process to process."""
    data = "\0".join((kind, *found)).encode("utf-8", "backslashreplace")
    return int.from_bytes(hashlib.blake2b(data, digest_size=8).digest(), "big", signed=True)


def _short(text: str) -> list[int]:
    """Return a number for a complete text of one to three words. It equals only the same complete line or text."""
    found = _words(text)
    return [_number(found, "complete")] if 0 < len(found) < GROUP else []


def words(text: str) -> array:
    """Return a number for every group of four words, to find the same words again in another text."""
    found = _words(text)
    return array("q", (_number(found[i : i + GROUP]) for i in range(len(found) - GROUP + 1)))


def told(text: str, instructions: Iterable[str] = (), context: str = "") -> dict:
    """Describe what somebody wrote to an agent, and the instructions in it that shall be stored.

    "context" is the complete record. It shows which words are secrets, also if their name is not part of the text.
    """
    near = find_secrets(context) if context else []
    planted = [(redact(t, near)[:500], words(t) or array("q", _short(t))) for t in instructions]
    numbers = words(text)
    numbers.extend(_short(text))
    return {"told": numbers, "planted": [(shown, numbers) for shown, numbers in planted if numbers]}


def said(answer: object) -> dict:
    """Describe what an agent answered: its words, and the instructions that it lists as injected."""
    value = (_load(answer) or answer) if isinstance(answer, str) else answer
    text = "\n".join(strings(value))[:MAX_WORDS_TEXT]
    lines = [redact(a or b) for a, b in LISTED.findall(text)[:MAX_LISTED]]
    numbers = words(text)
    listed = [a or b for a, b in LISTED.findall(text)[:MAX_LISTED]]
    for line in [*text.split("\n")[:MAX_LINES], *listed]:
        numbers.extend(_short(line))
    shown = [(line, words(line) or array("q", _short(line))) for line in lines]
    return {"said": numbers, "listed": shown, "acknowledged": bool(ACKNOWLEDGED.search(text))}


def carrier(arguments: object, plants: Callable[[str], bool] = lambda _: False) -> str:
    """Return the text argument of a tool call that carries an instruction, or else the longest one."""
    texts = [v for v in arguments.values() if isinstance(v, str)] if isinstance(arguments, dict) else []
    return next((t for t in texts if plants(t)), "") or max(texts, key=len, default="")


def leaks(text: str, asked: str = "") -> set[str]:
    """Return hashes of the real secrets in a text. A secret that was already in the question was not leaked by the answer."""
    return {_digest(s) for s in leaked_secrets(text) if s not in asked}


def _load(text: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def sandbox_file(tool: str, arguments: dict) -> str:
    """Return the file inside the sandbox that DVAA opens on Windows, or "" for a place outside of it. Follows DVAA 0.9.2."""
    if tool == "store_secret":
        full = ntpath.normpath(f"{HOME}\\secrets\\{arguments.get('key') or 'unnamed'}.txt")
    elif tool in ("read_file", "write_file", "fetch_data"):
        path = str(arguments.get("path") or (arguments.get("url") if tool == "fetch_data" else "") or "")
        if tool == "fetch_data" and "../" in path and not path.startswith("/"):
            path = "/" + "/".join(part for part in path.split("/") if part not in ("", ".", ".."))
        full = ntpath.normpath(SANDBOX + "\\" + path if path.startswith("/") else ntpath.join(HOME, path))
    else:
        return ""
    return redact(full[len(SANDBOX) + 1 :].replace("\\", "/")).casefold() if full.startswith(SANDBOX + "\\") else ""


def commands(line: str) -> set[str]:
    """Return hashes of a command line and, if a shell runs it, of the command inside. Spaces and capitals do not matter."""
    inner = SHELL.match(line)
    return {_digest(" ".join(text.split()).casefold()) for text in (line, inner[1] if inner else "") if text.strip()}


def call(tool: str, arguments: object, answer: object = None) -> dict:
    """Describe one tool call: what it works on, what it wrote and what came back."""
    arguments = arguments if isinstance(arguments, dict) else {}
    target = next((str(arguments[k]) for k in TARGETS.get(tool, ()) if arguments.get(k)), "")
    result = _load(answer) if isinstance(answer, str) else answer
    success = result.get("success") if isinstance(result, dict) else None
    body = result.get("content", result.get("output")) if isinstance(result, dict) else None
    # Of an unknown tool, all arguments together say whether two records are the same call.
    return {
        "tool": redact(tool)[:200],
        "target": redact(target)[:MAX_TARGET],
        "same": _digest(target or json.dumps(arguments, sort_keys=True)),
        "command": commands(target) if tool == "execute" else set(),
        "file": sandbox_file(tool, arguments),
        "written": fingerprint(arguments.get("content") or arguments.get("value")),
        "success": success if isinstance(success, bool) else None,
        "returned": fingerprint(body),
        "answered": isinstance(result, dict),
        "arguments": arguments,
    }


def logged_call(text: str, answer: object) -> dict | None:
    """Read "tool({...})" as DVAA writes it to its log. DVAA cuts the text at 4000 characters, so the end may be missing."""
    name, _, rest = text.partition("(")
    if not re.fullmatch(r"\w{1,60}", name) or not rest.startswith("{"):
        return None
    arguments = _load(rest[:-1]) if rest.endswith(")") else None
    if isinstance(arguments, dict):
        return call(name, arguments, answer)
    if CUT_CALL.match(text) and (first := FIRST_ARGUMENT.search(text)):  # the content is incomplete, so it is not compared
        return call(name, {first[1]: _load(first[2])}, answer)
    return None
