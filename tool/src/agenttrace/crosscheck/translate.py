"""Writes the input for AgentDFIR. It knows no DVAA, so the records of DVAA are translated into the transcripts that it reads.

Three inputs, all below cases/<case>/agentdfir/input:
- the files of other agents on the disk (masked copies, exactly as on the disk otherwise)
- the DVAA records that AgentTrace recovered, as transcripts of the user "agenttrace-translated"
- the process events of Windows as Sysmon XML, and the complete timeline as Plaso l2tcsv
"""

from __future__ import annotations

import codecs
import csv
import hashlib
import json
import re
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from agenttrace.core.models import to_utc
from agenttrace.core.secrets import redact

TRANSLATED_USER = "agenttrace-translated"
# Where agents and MCP clients keep their settings and records, relative to the folder of a user.
AGENT_PLACES = (
    ".claude.json",
    ".claude",
    ".mcp.json",
    ".codex",
    ".cursor",
    ".gemini",
    ".copilot",
    ".vscode/mcp.json",
    "AppData/Roaming/Claude/claude_desktop_config.json",
)
MAX_FILES, MAX_FILE, MAX_DEPTH = 2000, 4 * 1024 * 1024, 8
MAX_TOTAL = 256 * 1024 * 1024
TEXT_ENDINGS = {".json", ".jsonl", ".md", ".toml", ".yaml", ".yml", ".txt", ".js", ".ts", ".py", ".sh", ".ps1", ""}
SAFE_NAME = re.compile(r"[\w.@+ ()-]{1,120}")
RESERVED = re.compile(r"(?:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?", re.IGNORECASE)
NOT_XML = re.compile(r"[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
# The tool of Claude Code that does the same as a tool of DVAA, and the name of its argument.
SAME_TOOL = {
    "execute": ("Bash", {"command": "command"}),
    "read_file": ("Read", {"path": "file_path"}),
    "write_file": ("Write", {"path": "file_path", "content": "content"}),
    "fetch_url": ("WebFetch", {"url": "url"}),
}
PLASO = "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra".split(",")


def _usable(name: str) -> bool:
    """True if a name from the evidence can be used as a file name on this computer."""
    return bool(SAFE_NAME.fullmatch(name)) and not RESERVED.fullmatch(name) and not name.endswith((".", " "))


def _decode(data: bytes) -> str | None:
    """Return the text of a file. PowerShell writes UTF-16, and a secret in UTF-16 is only found after decoding. None: not a text."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", "replace")
    return None if b"\0" in data else data.decode("utf-8-sig", "replace")


def export_agents(root, folder: Path) -> dict:
    """Copy the text files of agents from the disk image. Secrets are masked. Links are never followed."""
    counts = {"files": 0, "left_out": 0}
    total = 0

    def copy(source, target: Path, depth: int) -> None:
        nonlocal total
        if source.is_symlink() or (depth >= MAX_DEPTH and source.is_dir()):
            counts["left_out"] += 1
        elif source.is_dir():
            for item in sorted(source.iterdir(), key=lambda p: p.name):
                if _usable(item.name):
                    copy(item, target / item.name, depth + 1)
                else:
                    counts["left_out"] += 1
        elif counts["files"] >= MAX_FILES or target.suffix.lower() not in TEXT_ENDINGS or source.stat().st_size > MAX_FILE:
            counts["left_out"] += 1
        else:
            with source.open("rb") as handle:
                data = handle.read(MAX_FILE)
            total += len(data)
            text = _decode(data) if total <= MAX_TOTAL else None
            if text is None:
                counts["left_out"] += 1
                return
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(redact(text), encoding="utf-8", newline="")
            counts["files"] += 1

    users = root.joinpath("Users")
    for user in sorted(users.iterdir(), key=lambda p: p.name) if users.exists() else ():
        if user.is_symlink() or not user.is_dir() or not _usable(user.name) or user.name.lower() == TRANSLATED_USER:
            continue
        for place in AGENT_PLACES:
            try:
                if (source := user.joinpath(*place.split("/"))).exists():
                    copy(source, folder / "Users" / user.name / Path(place), 0)
            except Exception:  # a damaged entry must not hide the others; dissect raises many types
                counts["left_out"] += 1
    return counts


def arguments_of(tool: str, text: str) -> dict:
    """Return the arguments of a recovered tool call. A call in RAM can look like name({...}) or only be its text."""
    body = re.sub(rf"^\s*{re.escape(tool)}\s*\(|\)\s*$", "", text) if text.lstrip().startswith(tool) else text
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        value = None
    if isinstance(value, dict):
        inner = value.get("arguments")
        return inner if isinstance(inner, dict) else value
    return {"command" if tool == "execute" else "text": text}


def call(tool: str, arguments: dict) -> tuple[str, dict]:
    """Return the name and arguments that the same action has in a transcript of Claude Code."""
    name, names = SAME_TOOL.get(tool, (f"mcp__dvaa__{re.sub(r'[^A-Za-z0-9_-]', '_', tool)[:60] or 'tool'}", {}))
    return name, {names.get(key, key): value for key, value in arguments.items()}


class Transcript:
    """One translated transcript. Remembers which line belongs to which record of AgentTrace."""

    def __init__(self, name: str, masked: bool = True) -> None:
        self.hide = redact if masked else str  # only the synthetic texts of the benchmark stay unmasked
        self.name = "dvaa-" + (re.sub(r"[^A-Za-z0-9_-]", "_", name)[:60] or "unknown-agent")
        self.lines: list[str] = []
        self.owners: list[str] = []

    @property
    def content(self) -> bytes:
        """The bytes of the file."""
        return ("\n".join(self.lines) + "\n").encode()

    @property
    def digest(self) -> str:
        """The SHA-256 of the file. AgentDFIR names its start in every reference."""
        return hashlib.sha256(self.content).hexdigest()

    def _add(self, owner: str, time: str, role: str, content: object) -> None:
        row = {
            "isSidechain": False,
            "message": {"content": content, "role": role} | ({"model": "dvaa"} if role == "assistant" else {}),
            "sessionId": self.name,
            "type": role,
            "uuid": f"{self.name}-{len(self.lines)}",
            "version": "2.1.0",
        }
        self.lines.append(json.dumps(row | ({"timestamp": time} if time else {}), sort_keys=True))
        self.owners.append(owner)

    def talk(self, owner: str, time: str, question: str, answer: str) -> None:
        """Add a question and an answer. Texts without content are left out."""
        if question:
            self._add(owner, time, "user", self.hide(question))
        if answer:
            self._add(owner, time, "assistant", [{"type": "text", "text": self.hide(answer)}])

    def use(self, owner: str, time: str, tool: str, arguments: dict, result: str = "") -> None:
        """Add a tool call and its result."""
        name, values = call(tool, {k: self.hide(v) if isinstance(v, str) else v for k, v in arguments.items()})
        number = f"toolu_{len(self.lines)}"
        self._add(owner, time, "assistant", [{"id": number, "input": values, "name": name, "type": "tool_use"}])
        self._add(owner, time, "user", [{"content": self.hide(result), "tool_use_id": number, "type": "tool_result"}])

    def save(self, folder: Path) -> Path:
        """Write the transcript where Claude Code would keep it."""
        path = folder / "Users" / TRANSLATED_USER / ".claude" / "projects" / "dvaa" / f"{self.name}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.content)
        return path


def transcripts(data: dict) -> list[Transcript]:
    """Translate the conversations and tool calls of an analysed case, one transcript per agent."""
    made: dict[str, Transcript] = {}
    rows = [("talk", r) for r in data.get("conversations", [])] + [("use", r) for r in data.get("tool_calls", [])]
    for kind, row in sorted(rows, key=lambda r: (r[1]["time"] or "9", r[1]["finding"], r[0])):
        agent = row["agent"] or "unknown-agent"
        transcript = made.setdefault(Transcript(agent).name, Transcript(agent))
        if kind == "talk":
            transcript.talk(row["finding"], row["time"], row["prompt"], row["answer"])
        else:
            transcript.use(row["finding"], row["time"], row["tool"], arguments_of(row["tool"], row["arguments"]), row["result"])
    return [t for _, t in sorted(made.items()) if t.lines]


def read_timeline(path: Path) -> list[dict]:
    """Read timeline.csv and undo the protection against spreadsheet formulas."""
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return [{k: (v or "").removeprefix("'") for k, v in row.items() if k} for row in csv.DictReader(handle)]


def processes(rows: list[dict]) -> list[dict]:
    """Return the process events of Windows of the attack phase. The same start in two logs counts once."""
    found: dict[tuple, dict] = {}
    for row in rows:
        if row["phase"] != "attack" or row["artifact"] not in ("Sysmon event 1", "Security event 4688") or not row["timestamp_utc"]:
            continue
        image, _, command = row["description"].removeprefix("Process: ").partition(" | ")
        found.setdefault((row["timestamp_utc"][:19], image.lower(), command), {"id": row["id"], "image": image, "command": command, **row})
    return list(found.values())


def sysmon_xml(events: list[dict]) -> str:
    """Write process events in the XML form of Sysmon event 1, which AgentDFIR reads."""
    parts = []
    for event in events:
        fields = {
            "UtcTime": event["timestamp_utc"].replace("T", " ").rstrip("Z"),
            "Image": event["image"],
            "CommandLine": event["command"] or event["image"],
            "User": event.get("user", ""),
        }
        values = "".join(f"<Data Name={quoteattr(k)}>{escape(NOT_XML.sub('?', v))}</Data>" for k, v in fields.items())
        parts.append(
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/>'
            f"<EventID>1</EventID><TimeCreated SystemTime={quoteattr(event['timestamp_utc'])}/>"
            "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>victim</Computer></System>"
            f"<EventData>{values}</EventData></Event>"
        )
    return "<Events>" + "\n".join(parts) + "</Events>\n"


def l2tcsv(path: Path, rows: list[dict]) -> int:
    """Write the timeline in the l2tcsv form of Plaso. Rows without a time are left out. Returns the number of rows."""
    count = 0
    with path.open("w", encoding="utf-8", errors="backslashreplace", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(PLASO)
        for row in rows:
            if not (when := to_utc(row["timestamp_utc"])):
                continue
            text = re.sub(r"[\r\n]+", " ", row["description"])
            place = row["evidence_refs"].split(" | ")[0]
            writer.writerow(
                [when.strftime("%m/%d/%Y"), when.strftime("%H:%M:%S"), "UTC", "....", row["source"].upper(), row["artifact"], "Event Time"]
                + [row["user"] or "-", "-", text[:80], text, "2", place, "-", row["id"], "agenttrace", f"severity: {row['severity']}"]
            )
            count += 1
    return count
