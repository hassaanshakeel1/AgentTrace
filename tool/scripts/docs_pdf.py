"""Prints Markdown documents as PDF: python docs_pdf.py <folder for the PDF files> <file.md> [<file.md> ...]

Uses markdown-it-py (already installed with typer), the bundled Mermaid for diagrams, and Microsoft Edge. Works offline.
"""

import datetime
import html
import re
import sys
import tempfile
from pathlib import Path

import make_threat_model as model
from markdown_it import MarkdownIt

from agenttrace import __version__

STYLE = """
h1 { page-break-before: auto; } h3 { font-size: 11pt; margin: 4mm 0 1mm; page-break-after: avoid; }
td:first-child { white-space: normal; } td, th { word-break: normal; overflow-wrap: anywhere; }
pre { background: #f1f5f9; border: 1px solid #cbd5e1; padding: 2.5mm; font: 8pt/1.4 Consolas, monospace; white-space: pre-wrap; page-break-inside: avoid; }
code { font: 0.92em Consolas, monospace; background: #f1f5f9; } pre code { background: none; }
.cover h1 { page-break-before: auto; }
"""


def page(source: Path, work: Path) -> str:
    text = source.read_text(encoding="utf-8")
    drawings = re.findall(r"```mermaid\n(.*?)```", text, re.DOTALL)
    drawn = model.draw({str(n): ("", d) for n, d in enumerate(drawings)}, work) if drawings else {}
    for n, drawing in enumerate(drawings):
        text = text.replace(f"```mermaid\n{drawing}```", f"DRAWING-{n}-HERE")
    title = re.search(r"^# (.+)$", text, re.MULTILINE)[1]
    body = MarkdownIt("commonmark", {"html": False}).enable("table").render(text.replace(f"# {title}\n", "", 1))
    for name, svg in drawn.items():
        body = body.replace(f"<p>DRAWING-{name}-HERE</p>", f"<figure>{svg}</figure>")
    day = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d")
    cover = f"<div class='cover'><h1>{html.escape(title)}</h1><p>Developed by Hassaan Shakeel</p><p>AgentTrace {__version__}, {day}</p><p>Digital Forensics</p></div>"
    return f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{html.escape(title)}</title><style>{model.CSS}{STYLE}</style><body>{cover}{body}</body></html>'


def main(target: str, *sources: str) -> int:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        work = Path(folder)
        for source in map(Path, sources):
            web, pdf = work / f"{source.stem}.html", Path(target).resolve() / f"{source.stem}.pdf"
            web.write_text(page(source, work), encoding="utf-8")
            model.edge(["--no-pdf-header-footer", f"--print-to-pdf={pdf}"], web)
            print(f"{pdf.name}: {pdf.stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
