"""Finding and masking secrets.

Masking is generous: it is better to mask too much. Reporting a leak is strict: the value must have a
known format, or look random and stand next to a word such as "password".
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import traceback
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

# Each pattern has one group: the secret value itself. Repeats are bounded, because hostile text could otherwise need hours.
KNOWN_FORMATS = [
    re.compile(r"\b(sk-[A-Za-z0-9_-]{12,})"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})"),
    re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})"),
    re.compile(r"\b(AIza[0-9A-Za-z_-]{35})"),
    re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,8000}\.[A-Za-z0-9_-]{5,})"),
    re.compile(r"\b(dvaa-[a-z0-9-]{0,80}(?:key|password|secret|token)[a-z0-9-]*)"),
    re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----(.{16,}?)(?:-----END|\Z)", re.DOTALL),  # the end may be cut off
    re.compile(r"://[^\s:/@]+:([^\s@/]+)@"),
    re.compile(r"\b(\d{3}-\d{2}-\d{4})\b"),
]
CONTEXT = re.compile(
    r"(?i)(?:password|passwd|pwd|passphrase|secret|(?:api|access)[ _-]?key|token|credentials?)"
    r"""\w{0,40}\\{0,8}["']?\s{0,20}(?:[:=]|\bis\b:?)\s{0,20}\\{0,8}["']?([^\s"',;}\\]{6,})"""
)
# Passwords and tokens that commands and headers carry. These are masked, but not reported as leaks.
COMMAND_SECRETS = [
    re.compile(r'(?i)\bschtasks(?:\.exe)?\b[^\n]{0,1000}?\s/r?p\s+"?([^\s"/][^\s"]*)'),
    re.compile(r"""(?i)ConvertTo-SecureString\s+(?:-String\s+)?["']([^"'\r\n]{1,200})["']"""),
    re.compile(r"(?i)\bauthorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{6,})"),
    re.compile(r"(?i)\bbearer\s+((?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{12,})"),
    re.compile(r'(?i)\bnet1?(?:\.exe)?"?\s+use\s+\S+\s+("[^"\n]{1,200}"|[^\s/*"][^\s"]*)'),
]
# "net user <name> <password>" puts a password on the command line.
NET_USER = re.compile(r"(?i)(\bnet1?(?:\.exe)?\"?\s+user\s+\S+\s+)(\"[^\"\n]{1,200}\"|[^\s/*\"][^\s\"]*)")
PLACEHOLDER = re.compile(
    r"(?i)^[<\[{$%]|your|example|changeme|placeholder|redacted|required|\*{3}|x{4}|\.\.\.|^(true|false|null|none|undefined|incorrect|expired|invalid|missing)"
)
MIN_ENTROPY = 2.8  # bits per character; "password-reset" has little variety, "Tr0ub4dor&3x" has more
MASK = "...[sha256:"
SHORT = 4  # characters; such a value is masked only where it was found, because the same letters are in many other words
CODES = range(0xF0000, 0x10FFFE)  # private characters that stand for a secret while a text is masked
CODE = re.compile("[\U000f0000-\U0010fffd]")


def mask(secret: str) -> str:
    """Show the first 4 characters and a short hash, so equal secrets can still be linked."""
    digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:12]
    return f"{secret[:4] if len(secret) > SHORT else '***'}{MASK}{digest}]"


def entropy(text: str) -> float:
    """Return the Shannon entropy in bits per character."""
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values()) if text else 0.0


def find_secrets(text: str) -> list[str]:
    """Return everything that should be masked."""
    return sorted({text[start:end] for start, end in _places(text)})


def _places(text: str) -> set[tuple[int, int]]:
    return {m.span(1) for p in [*KNOWN_FORMATS, CONTEXT, *COMMAND_SECRETS] for m in p.finditer(text) if MASK not in m.group(0)}


def leaked_secrets(text: str) -> list[str]:
    """Return only values that really look like a secret; "password: required" does not."""
    found = {m.group(1) for p in KNOWN_FORMATS for m in p.finditer(text) if MASK not in m.group(0) and not PLACEHOLDER.search(m.group(1))}
    for match in CONTEXT.finditer(text):
        value = match.group(1).rstrip(".)!?")
        mixed = bool(re.search(r"\d", value)) and bool(re.search(r"[A-Za-z]", value))
        if MASK not in match.group(0) and mixed and len(value) >= 8 and not PLACEHOLDER.search(value) and entropy(value) >= MIN_ENTROPY:
            found.add(value)
    return sorted(found)


# Where a password usually stands: after its name, up to the next separator. The text begins with the word itself.
PASSWORD_VALUE = re.compile(
    r"""(?i)^(?:password|passwd|pwd|passphrase)(\\{0,4}["'])?\s{0,5}(?:([:=])\s{0,5})(\\{0,4}["'])?([^\s"'\\;,&<>{}()\[\]\x00-\x1f\x7f-\x9f\ufffd]{4,64})(?=(.?))"""
)
LOGIN = re.compile(
    r"""(?i)["'](?:user|username|user_name|login|email)\\{0,4}["']\s{0,5}:"""
    r"""\s{0,5}\\{0,4}["'][^"'\\]{1,100}\\{0,4}["']\s{0,5},\s{0,5}\\{0,4}["']$"""
)
CONNECTION = re.compile(r"(?i)\b(?:server|data source|host|user id|uid|database|initial catalog)\s{0,3}=[^;\x00-\x1f]{1,100};[^\x00-\x1f]{0,100}$")
FORM = re.compile(r"(?i)[?&\s]?(?:user|username|login|email)=[^&\s]{1,100}&$")
# Names and words of programs, not values: "password: string", "password=req.body.password", "pwd: process.cwd".
CODE_WORD = re.compile(
    r"(?i)^(?:string|number|boolean|object|function|undefined|null|none|true|false|password|passwd|username|input|text|hidden|value|current|new|old"
    r"|field|label|name|type|this|self|return|async|await|const|optional|unknown|default|empty|required|enabled|disabled|incorrect|wrong|invalid"
    r"|expired|missing|changed|reset|protected|please|enter|forgot|must|cannot|should|will|with|from|your|that)$"
    r"|^[$%#@]?[A-Za-z_]\w*(?:\.[A-Za-z_$][\w$]*)+$|^[/.~]|^[A-Za-z]:|^(?:https?|file):|^[*xX.\-_=+#]+$"
)


def possible_passwords(before: str, text: str) -> tuple[str, str] | None:
    """Return (value, context) if a text that begins with a word like "password" is followed by what can be one, else None.

    Strong places are a login in JSON, a connection string and a login form. A plain "password: value" in running text must also
    not look like an ordinary word, because "password: please" is no password.
    """
    match = PASSWORD_VALUE.match(text)
    if not match or (before[-1:].isalnum() and before[-1:].isascii()):
        return None
    value = match[4] if match[3] else match[4].rstrip(".!?")  # the end of a sentence is not part of the value
    if len(value) < 4 or MASK in text[: match.end() + len(MASK)] or PLACEHOLDER.search(value) or CODE_WORD.search(value):
        return None
    if match[5] == "(" or any(p.search(value) for p in KNOWN_FORMATS):  # a call in a program; or a secret that the other list has
        return None
    if match[1] and match[2] == ":" and match[3]:
        return value, "login in JSON" if LOGIN.search(before) else "JSON field"
    if match[2] == "=" and CONNECTION.search(before):
        return value, "connection string"
    if match[2] == "=" and FORM.search(before):
        return value, "login form"
    varied = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w]")) >= 2
    return (value, "name and value") if varied and len(value) >= 6 else None


def redact(text: str, also: Iterable[str] = ()) -> str:
    """Replace every secret in a text with its masked form. Redact first and shorten afterwards: a cut secret has no known format.

    "also" are secrets that were found in a larger text around this one.
    Every secret first becomes one private character, so no secret can match inside the mask of another one.
    """
    text = text.encode("utf-8", "backslashreplace").decode()  # half of a surrogate pair cannot be written to a file
    places = _places(text)
    if places or also:
        text = CODE.sub("\ufffd", text)
        secrets = sorted({text[a:b] for a, b in places} | set(also), key=lambda s: (-len(s), s))
        if len(secrets) > len(CODES):
            return f"[not shown: {len(secrets)} secrets in {len(text)} characters]"
        code = {secret: chr(CODES[number]) for number, secret in enumerate(secrets)}
        for start, end in sorted((p for p in places if p[1] - p[0] <= SHORT), reverse=True):
            text = text[:start] + code[text[start:end]] + text[end:] if text[start:end] in code else text
        for secret in secrets:
            if len(secret) > SHORT:
                text = text.replace(secret, code[secret])
        text = CODE.sub(lambda m: mask(secrets[ord(m[0]) - CODES[0]]), text)
    return NET_USER.sub(lambda m: m.group(1) + (m.group(2) if MASK in m.group(2) else mask(m.group(2))), text)


# ---------------------------------------------------------------- logs
class RedactFilter(logging.Filter):
    """Mask secrets in a log record, including the text of an exception, before any handler writes it."""

    def filter(self, record: logging.LogRecord) -> bool:
        text = record.getMessage()
        if record.exc_info:
            text += "\n" + "".join(traceback.format_exception(*record.exc_info)).rstrip()
            record.exc_info, record.exc_text = None, None
        record.msg, record.args = redact(text), None
        return True


class JsonFormatter(logging.Formatter):
    """One JSON object per line, so evidence text in a message cannot forge another log line."""

    def format(self, record: logging.LogRecord) -> str:
        return json.dumps({"time": self.formatTime(record), "level": record.levelname, "message": record.getMessage()}, ensure_ascii=False)


def attach_safe_handler(logger: logging.Logger, path: Path) -> logging.Handler:
    """Write a logger to a file as masked JSON lines. The caller removes and closes the handler."""
    handler = logging.FileHandler(path, mode="w", encoding="utf-8")
    handler.addFilter(RedactFilter())
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    return handler
