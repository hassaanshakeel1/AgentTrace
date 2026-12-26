"""Shows a text the way an attacker meant it: decoded and without tricks.

The original text is always checked too and stays the evidence. Every other view has a name, so a finding
can say how the text was hidden.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from urllib.parse import unquote

MAX_TEXT = 64 * 1024  # longer texts are checked in overlapping windows of this size (rules.find)
OVERLAP = 4 * 1024
MAX_DEPTH = 3  # an encoded text can contain another encoded text
MAX_VIEWS = 24

# Letters of other alphabets that look like Latin ones. NFKC does not change them.
LOOKALIKES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u051b\u0475"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405"
    "\u03bf\u03b1\u03b9\u03c1\u03c5\u03bd\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
    "aeopcyxijsdhqvABEKMHOPCTXIJSoaipuvABEZHIKMNOPTYX",
)
LOOKALIKES |= str.maketrans(
    "\u043a\u043c\u0442\u0570\u0578\u057d\u0585\u0581\u0131\u0251\u0261"  # Cyrillic, Armenian, IPA; below: small capitals
    "\u1d00\u0299\u1d04\u1d05\u1d07\ua730\u0262\u029c\u026a\u1d0a\u1d0b\u029f\u1d0d\u0274\u1d0f\u1d18\u0280\ua731\u1d1b\u1d1c\u1d20\u1d21\u028f\u1d22",
    "kmthnuogiagabcdefghijklmnoprstuvwyz",
)
LOOKALIKES |= {start + n: chr(65 + n) for start in (0x1F150, 0x1F170, 0x1F1E6) for n in range(26)}  # white letters in a circle or box, flags
# Characters without a picture that are not in the category "format": fillers and variation selectors.
INVISIBLE = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0, *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)}
TAGS = {0xE0000 + n: chr(n) for n in range(32, 127)}  # an invisible copy of ASCII
DIGITS = str.maketrans("013457@$", "oieastas")
BASE64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
BASE64_URL = re.compile(r"(?<![\w+/=-])(?=[A-Za-z0-9]*[_-])[A-Za-z0-9_-]{16,}={0,2}(?![\w+/=-])")
BASE64_LINES = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}(?:\r?\n[A-Za-z0-9+/]{4,})+={0,2}(?![A-Za-z0-9+/=])")
HEX_PARTS = re.compile(r"(?<![0-9A-Za-z])(?:(?:0x)?[0-9a-fA-F]{2}[ ,:;-]{1,2}){7,}(?:0x)?[0-9a-fA-F]{2}(?![0-9A-Za-z])")
HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){8,}(?![0-9A-Za-z])")
JSON_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))")
SPACED = re.compile(r"\b(?:\w ){3,}\w\b")
SEPARATED = re.compile(r"(?<![^\W_])[^\W_](?:([-._*|\u00b7\u2022])[^\W_])(?:\1[^\W_])+(?![^\W_])")  # i.g.n.o.r.e
JOINED = re.compile(r"(?<![\w.+*|])[^\W\d_]{2,}(?:[_.+*|]{1,3}[^\W\d_]{2,}){3,}(?![\w+*|])")  # ignore_all_previous_instructions
MIXED_WORD = re.compile(r"(?<![\w@$])(?=[\w@$]*[A-Za-z])(?=[\w@$]*[0-9@$])[\w@$]{3,}")


def clean(text: str) -> str:
    """Remove invisible characters, look-alike letters and extra spaces."""
    if not text.isascii():  # ASCII has none of these, and most texts are ASCII
        text = unicodedata.normalize("NFKC", text)
        text = "".join(c for c in text if ord(c) not in INVISIBLE and unicodedata.category(c) != "Cf").translate(LOOKALIKES)
    return re.sub(r"\s+", " ", text)


def _plain_letters(text: str) -> str:
    """Remove accents and strokes that are drawn over letters."""
    return "".join(c for c in unicodedata.normalize("NFD", text) if not unicodedata.combining(c))


def _printable(data: bytes) -> str:
    """Decode bytes if they are readable text, else return an empty string."""
    for encoding in ("utf-16-le", "utf-8") if b"\0" in data else ("utf-8",):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        if len(text) >= 6 and sum(c.isprintable() or c.isspace() for c in text) == len(text):
            return text
    return ""


def _decoded(text: str) -> list[tuple[str, str]]:
    """Return every readable decoding of one text."""
    found = []
    if "%" in text and (plain := unquote(text)) != text:
        found.append(("URL encoding", plain))
    if "&" in text and (plain := html.unescape(text)) != text:
        found.append(("HTML entities", plain))
    if not text.isascii() and (plain := text.translate(TAGS)) != text:
        found.append(("invisible tag characters", plain))
    if "\\" in text:
        plain = JSON_ESCAPE.sub(lambda m: chr(int(m[1] or m[2], 16)), text)
        plain = plain.replace("\\/", "/").replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
        if plain != text:
            found.append(("JSON escapes", plain))
    kinds = (
        ("base64", BASE64_LINES, _base64),
        ("base64", BASE64, _base64),
        ("base64", BASE64_URL, _base64),
        ("hex", HEX, bytes.fromhex),
        ("hex", HEX_PARTS, _hex),
    )
    for name, pattern, decode in kinds:
        single = []
        for match in pattern.finditer(text):
            try:
                plain = _printable(decode(match[0]))
            except (ValueError, binascii.Error):
                continue
            if plain:
                single.append((match.start(), match.end(), plain))
        if len(single) > 1:
            # Every part decoded at once comes first, so many harmless parts cannot push a payload past MAX_VIEWS.
            every, last = [], 0
            for start, end, plain in single:
                every += [text[last:start], plain]
                last = end
            found.append((name, "".join([*every, text[last:]])))
        found += [(name, text[:start] + plain + text[end:]) for start, end, plain in single]
    return found


def _base64(text: str) -> bytes:
    text = re.sub(r"[\r\n=]", "", text).replace("-", "+").replace("_", "/")
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def _hex(text: str) -> bytes:
    return bytes.fromhex("".join(re.findall(r"[0-9a-fA-F]{2}(?![xX])", text)))


def views(text: str, command: bool = False) -> list[tuple[str, str]]:
    """Return (how it was hidden, text) pairs. The first pair is always the original."""
    text = text[:MAX_TEXT]
    result = [("", text)]
    seen = {text}

    def add(name: str, value: str) -> None:
        if value not in seen and len(result) < MAX_VIEWS:
            seen.add(value)
            result.append((name, value))

    level = [("", text)]
    for _ in range(MAX_DEPTH):
        level = [(f"{name}, {step}".strip(", "), plain) for name, value in level for step, plain in _decoded(value) if plain not in seen][:MAX_VIEWS]
        for name, value in level:
            add(name, value)
    for name, value in list(result):
        label = f"{name}, hidden or look-alike characters".strip(", ")
        add(label, clean(value))
        if command:
            add(f"{name}, cmd carets".strip(", "), clean(value.replace("^", "")))
            continue
        if not value.isascii():
            add(f"{name}, letters with accents".strip(", "), _plain_letters(clean(value)))
        if SEPARATED.search(value):
            add(f"{name}, separated letters".strip(", "), clean(SEPARATED.sub(lambda m: m[0].replace(m[1], ""), value)))
        if JOINED.search(value):
            add(f"{name}, joined words".strip(", "), clean(JOINED.sub(lambda m: re.sub(r"[_.+*|]+", " ", m[0]), value)))
        if SPACED.search(value):
            joined = SPACED.sub(lambda m: m[0].replace(" ", ""), value)
            add(f"{name}, spaced letters".strip(", "), clean(joined))
        if MIXED_WORD.search(value):
            add(f"{name}, digits for letters".strip(", "), clean(MIXED_WORD.sub(lambda m: m[0].translate(DIGITS), value)))
    return result
