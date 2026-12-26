"""Writes the threat model documents, the diagrams and the report from docs/threat_model/threat_model.toml.

python make_threat_model.py          everything (needs Microsoft Edge; in Word, press F9 to fill in the table of contents)
python make_threat_model.py --data   only rules/threats.json and the Markdown files

Content is described once as a list of blocks and written as Markdown, HTML/PDF and DOCX, so the formats cannot differ.
"""

import argparse
import hashlib
import html
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from cvss import CVSS4

from agenttrace.detectors.rules import RuleSet
from agenttrace.report.export import find_edge
from agenttrace.risk import aivss
from agenttrace.risk import model as risk_model

TOOL = Path(__file__).resolve().parents[1]
PROJECT = TOOL.parent
FOLDER = PROJECT / "docs" / "threat_model"
DATA = TOOL / "rules" / "threats.json"
MERMAID = TOOL / "assets" / "vendor" / "mermaid.min.js"
RULES = RuleSet()
ASI = {  # OWASP Top 10 for Agentic Applications 2026, names as printed in AIVSS 1.0, table 3 and section 4.1
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse & Exploitation",
    "ASI03": "Identity & Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}
STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege"]
HEAT_MAP = "AIVSS 1.0 lookup table with the threats, if the agent used a real language model (provisional)"
CVSS_MAP = "Risk map of the lab system: CVSS v4.0 score of every threat (provisional)"
COLOURS = {"None": "#e2e8f0", "Low": "#bae6fd", "Medium": "#fde68a", "High": "#fdba74", "Critical": "#fda4af"}


# ---------------------------------------------------------------- data
def rating(cvss_score: float, values: str) -> dict | None:
    """Rate a threat, or return None when no agent is on the path (AIVSS does not apply)."""
    if not values:
        return None
    vector = "AIVSS:1.0/" + "/".join(f"{m}:{v}" for m, v in zip(aivss.METRICS, values.split(), strict=True))
    r = aivss.rate(cvss_score, vector)
    return {
        "vector": vector,
        "effect_class": r.effect_class,
        "max_class": r.max_class,
        "score": r.score,
        "max_score": r.max_score,
        "triage": r.max_score if r.provisional else r.score,
        "provisional": r.provisional,
        "u_min": r.u_min,
        "u_max": r.u_max,
        "unknown": list(r.unknown),
        "boundary_score": r.boundary_score,
    }


def cvss(vector: str) -> dict:
    score = float(CVSS4(vector).scores()[0])
    return {"vector": vector, "score": score, "band": aivss.band(score)}


def build() -> dict:
    """Read the TOML file and add the calculated scores."""
    model = tomllib.loads((FOLDER / "threat_model.toml").read_text(encoding="utf-8"))
    threats = []
    for t in model.pop("threat"):
        score, residual = cvss(t["cvss"]), cvss(t["residual_cvss"])
        extra = {"cvss": score, "aivss": rating(score["score"], t["aivss"])}
        extra |= {"residual_cvss": residual, "residual_aivss": rating(residual["score"], t["residual_aivss"])}
        threats.append(t | extra)
    return model | {"aivss_version": "1.0", "threats": threats}


# ---------------------------------------------------------------- text helpers
def score_text(rating_: dict | None) -> str:
    if not rating_:
        return "not applicable"
    if rating_["provisional"]:
        return f"{rating_['score']:.1f} to {rating_['max_score']:.1f} (provisional)"
    return f"{rating_['score']:.1f}"


def class_text(r: dict | None) -> str:
    return "none" if not r else r["effect_class"] + (f" (up to {r['max_class']})" if r["provisional"] else "")


def u_text(r: dict | None) -> str:
    return "-" if not r else str(r["u_min"]) if r["u_min"] == r["u_max"] else f"{r['u_min']} to {r['u_max']}"


def ranked(m: dict) -> list[dict]:
    return sorted(m["threats"], key=risk_model.order)


def rated(m: dict) -> list[dict]:
    """Threats for which AIVSS would apply to an agent with a real model, in the order of AIVSS section 6.7."""
    return sorted((t for t in m["threats"] if t["aivss"]), key=risk_model.aivss_order)


def named(ids: list[str]) -> str:
    return "; ".join(f"{i} {RULES.names.get(i, '')}".strip() for i in ids) or "-"


def case_results() -> dict[str, str]:
    """Results of the lab scenarios in analysed real cases. The synthetic sample never counts."""
    found = {}
    for path in sorted((PROJECT / "cases").glob("*/findings.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if not data.get("synthetic") and data.get("evaluation"):
            found |= {row["id"]: f"{row['result']} (case {data['case']})" for row in data["evaluation"]["rows"]}
    return found


# ---------------------------------------------------------------- diagrams
def tree(s: dict) -> str:
    lines = [f'G["Goal: {s["goal"]}"]:::goal']
    for n, step in enumerate(s["steps"], 1):
        lines.append(f'S{n}["{n}. {step}"]:::step')
        lines.append(f"S{n} --> " + (f"S{n + 1}" if n < len(s["steps"]) else "G"))
    for number, (n, text) in enumerate(s["instead"], 1):  # another way to do step n
        lines.append(f'O{number}["or: {text}"]:::other')
        lines.append(f"S{n - 1} --> O{number}")
        lines.append(f"O{number} --> " + (f"S{n + 1}" if n < len(s["steps"]) else "G"))
    return "flowchart LR\n" + "\n".join(lines)


def diagrams(m: dict) -> dict[str, tuple[str, str]]:
    """Return name -> (caption, Mermaid text)."""
    level0 = """flowchart LR
K["Attacker on Kali"]:::person -->|"requests"| D(("DVAA agent platform")):::process
D -->|"answers"| K
D -->|"process, files, events"| W["Windows 10 victim"]:::process
W -->|"disk and RAM, copied"| F(("AgentTrace on the host")):::process
F -->|"report"| I["Investigator"]:::person"""
    level1 = """flowchart LR
K["Attacker on Kali"]:::person
subgraph B4["TB-4: Windows user"]
  subgraph B1["TB-1: DVAA ports"]
    L(("LegacyBot 7003")):::process
    T(("ToolBot 7010")):::process
    M(("MemoryBot 7007")):::process
    A(("A2A agents 7020, 7021")):::process
  end
  subgraph B2["TB-2: tools and data"]
    X["Tools: read_file, execute, send"]:::process
    S[("Sandbox files")]:::store
    Y[("Agent memory")]:::store
    R[("Attack log, RAM only")]:::store
  end
  O["Windows: accounts, tasks, registry"]:::process
  E[("Event logs")]:::store
end
K -->|"prompt"| L
K -->|"tool call"| T
K -->|"prompt"| M
K -->|"agent message, TB-3"| A
T --> X
X --> S
M --> Y
L --> R
T --> R
M --> R
A --> R
O --> E
K -->|"A5, administrator"| O"""
    links = ["flowchart LR"]
    for t in m["threats"]:
        if not t["scenarios"]:
            continue
        links.append(f'{t["id"]}["{t["id"]} {t["title"]}"]:::goal')
        for s in t["scenarios"]:
            links.append(f'{s}["{s}"]:::person --> {t["id"]}')
        links.append(f'{t["id"]} --> R{t["id"]}["{"<br/>".join(t["rules"])}"]:::process')
    result = {
        "dfd-level0": ("Data flow diagram, level 0", level0),
        "dfd-level1": ("Data flow diagram, level 1, with trust boundaries TB-1 to TB-4", level1),
    }
    for s in m["scenario"]:
        result[f"attack-{s['id'].lower()}"] = (f"Attack path {s['id']}: {s['title']}", tree(s))
    result["traceability"] = ("From scenario to threat to detection rule", "\n".join(links))
    return result


STYLES = """
classDef person fill:#e0e7ff,stroke:#4338ca,color:#111827
classDef process fill:#cffafe,stroke:#0e7490,color:#111827
classDef store fill:#fef3c7,stroke:#b45309,color:#111827
classDef step fill:#f1f5f9,stroke:#475569,color:#111827
classDef other fill:#ffffff,stroke:#475569,color:#111827,stroke-dasharray:5 4
classDef goal fill:#fee2e2,stroke:#be123c,color:#111827
"""


def edge(arguments: list[str], page: Path) -> str:
    """Run Edge without a window on a local file. Nothing is loaded from the internet."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        command = [str(find_edge()), "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions", "--hide-scrollbars"]
        command += [f"--user-data-dir={profile}", "--virtual-time-budget=15000", *arguments, page.as_uri()]
        return subprocess.run(command, capture_output=True, timeout=60, check=True).stdout.decode("utf-8", "replace")


def draw(figures: dict[str, tuple[str, str]], work: Path) -> dict[str, str]:
    """Let Mermaid draw all diagrams in one page and return them as SVG text."""
    sources = {name: text + STYLES for name, (_, text) in figures.items()}
    page = work / "draw.html"
    page.write_text(
        f"""<!doctype html><meta charset="utf-8"><script src="{MERMAID.as_uri()}"></script><body><script>
const sources = {json.dumps(sources)};
mermaid.initialize({{ startOnLoad: false, theme: "neutral", htmlLabels: false, flowchart: {{ htmlLabels: false, useMaxWidth: false }}, fontFamily: "Segoe UI, Arial" }});
(async () => {{ for (const [name, text] of Object.entries(sources)) {{
  const box = document.createElement("div"); box.id = "out-" + name; document.body.append(box);
  try {{ box.innerHTML = (await mermaid.render("m-" + name, text)).svg; }} catch (error) {{ box.textContent = "ERROR " + error; }}
}} document.title = "done"; }})();
</script></body>""",
        encoding="utf-8",
    )
    dom = edge(["--dump-dom"], page)
    result = {}
    for name in sources:
        found = re.search(rf'<div id="out-{name}">(<svg.*?</svg>)</div>', dom, re.S)
        if not found:
            problem = re.search(rf'<div id="out-{name}">(.*?)</div>', dom, re.S)
            raise RuntimeError(f"diagram {name} was not drawn: {problem[1][:300] if problem else 'no output'}")
        result[name] = found[1].replace("<br>", "<br/>")
    return result


def heat_map(m: dict) -> str:
    """Draw the lookup table of AIVSS 1.0 (table 12) with every threat in its cell."""
    columns = [("A0", "A0 or AX"), ("A1", "A1"), ("A2", "A2")]
    parts, width, height, left, top = [], 230, 92, 130, 60
    for x, (_, label) in enumerate(columns):
        parts.append(f'<text x="{left + x * width + width / 2}" y="40" text-anchor="middle" font-weight="600">{label}</text>')
    for y, band in enumerate(["Critical", "High", "Medium", "Low"]):
        parts.append(f'<text x="{left - 12}" y="{top + y * height + height / 2 + 5}" text-anchor="end" font-weight="600">{band}</text>')
        for x, (effect, _) in enumerate(columns):
            here = [t for t in m["threats"] if t["aivss"] and t["cvss"]["band"] == band and t["aivss"]["effect_class"].replace("X", "0") == effect]
            value = aivss.SCORES[band].get(effect)
            colour = COLOURS[aivss.band(value) if value else band]
            px, py = left + x * width, top + y * height
            parts.append(f'<rect x="{px}" y="{py}" width="{width - 4}" height="{height - 4}" rx="6" fill="{colour}"/>')
            parts.append(f'<text x="{px + 10}" y="{py + 20}" font-size="12" fill="#334155">{f"AIVSS {value}" if value else "AIVSS = CVSS"}</text>')
            ids = [t["id"] + ("*" if t["aivss"]["provisional"] else "") for t in here]
            for line in range(0, len(ids), 4):
                row = "  ".join(ids[line : line + 4])
                parts.append(f'<text x="{px + 10}" y="{py + 44 + line * 5}" font-weight="600">{row}</text>')
    total_w, total_h = left + 3 * width + 10, top + 4 * height + 34
    parts.append(f'<text x="{left}" y="{total_h - 10}" font-size="12" fill="#334155">* provisional: missing evidence can move the threat to the right. Not in the table: threats where no model selects the action.</text>')
    parts.append(f'<text x="{left - 12}" y="40" text-anchor="end" font-size="12" fill="#334155">CVSS band</text>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_w} {total_h}" width="{total_w}" height="{total_h}" '
        f'font-family="Segoe UI, Arial" font-size="15" fill="#0f172a">{"".join(parts)}</svg>'
    )


def cvss_map(m: dict) -> str:
    """Draw one bar per threat, highest risk first."""
    rows, scale, step = ranked(m), 42, 27
    left = 30 + 7 * max(len(t["id"] + t["title"]) for t in rows)  # the longest label fits
    parts = []
    for tick in range(0, 11, 2):
        x = left + tick * scale
        parts.append(f'<line x1="{x}" y1="28" x2="{x}" y2="{34 + step * len(rows)}" stroke="#e2e8f0"/><text x="{x}" y="20" text-anchor="middle" font-size="12" fill="#334155">{tick}</text>')
    for n, t in enumerate(rows):
        y, score = 36 + n * step, t["cvss"]
        parts.append(f'<text x="{left - 10}" y="{y + 14}" text-anchor="end">{t["id"]} {html.escape(t["title"])}</text>')
        parts.append(f'<rect x="{left}" y="{y}" width="{score["score"] * scale:.0f}" height="19" rx="4" fill="{COLOURS[score["band"]]}"/>')
        parts.append(f'<text x="{left + score["score"] * scale + 8:.0f}" y="{y + 14}">{score["score"]:.1f} {score["band"]}</text>')
    width, height = left + 10 * scale + 110, 44 + step * len(rows)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'font-family="Segoe UI, Arial" font-size="13" fill="#0f172a">{"".join(parts)}</svg>'
    )


def save_figures(m: dict, work: Path) -> dict[str, tuple[str, str]]:
    """Write every figure as SVG and PNG. Return name -> (caption, SVG)."""
    figures = diagrams(m)
    drawn = {name: (figures[name][0], svg) for name, svg in draw(figures, work).items()}
    drawn["cvss-map"] = (CVSS_MAP, cvss_map(m))
    drawn["heat-map"] = (HEAT_MAP, heat_map(m))
    target = FOLDER / "diagrams"
    target.mkdir(exist_ok=True)
    for name, (_, svg) in drawn.items():
        box = [float(v) for v in re.search(r'viewBox="([^"]+)"', svg)[1].split()]
        width, height = int(box[2]) + 24, int(box[3]) + 24
        (target / f"{name}.svg").write_text(svg, encoding="utf-8")
        page = work / f"{name}.html"
        page.write_text(f'<!doctype html><meta charset="utf-8"><body style="margin:12px;background:#fff">{svg}</body>', encoding="utf-8")
        scale = max(2, min(4, 1800 / width))
        edge([f"--window-size={width},{height}", f"--force-device-scale-factor={scale:.2f}", f"--screenshot={target / f'{name}.png'}"], page)
    return drawn


# ---------------------------------------------------------------- content: (kind, value...) blocks
def system_blocks(m: dict) -> list[tuple]:
    return [
        ("h1", "System and scope"),
        ("p", m["summary"][0]),
        ("h2", "Scope"),
        ("ul", m["scope"]),
        ("h2", "Assumptions"),
        ("ul", m["assumptions"]),
        ("h2", "Assets"),
        ("table", "Assets", ["Id", "Asset"], [[a["id"], a["name"]] for a in m["asset"]]),
    ]


def dfd_blocks(m: dict) -> list[tuple]:
    return [
        ("h1", "Data flows and trust boundaries"),
        ("fig", "dfd-level0"),
        ("fig", "dfd-level1"),
        ("table", "Trust boundaries", ["Id", "Boundary", "Why it matters"], [[b["id"], b["name"], b["text"]] for b in m["boundary"]]),
    ]


def scenario_blocks(m: dict) -> list[tuple]:
    blocks = [("h1", "Attack scenarios"), ("p", "The scenarios are the planned lab attacks. Each tree shows the steps that must succeed. A dashed box is another way to do the same step; it is not part of the planned attack.")]
    for s in m["scenario"]:
        blocks += [("h2", f"{s['id']}: {s['title']}"), ("p", f"Target: {s['target']}. Goal: {s['goal']}."), ("fig", f"attack-{s['id'].lower()}")]
    return blocks


def threat_blocks(m: dict) -> list[tuple]:
    blocks = [
        ("h1", "Threat register"),
        ("p", "Each threat is classified with STRIDE, the OWASP Top 10 for Agentic Applications 2026 (ASI), the OWASP Top 10 for LLM Applications 2025, MITRE ATLAS 2026.11, MITRE ATT&CK and the layers of CSA MAESTRO."),
        ("table", "Overview", ["Id", "Threat", "ASI", "Scenario", "Detectable"], [[t["id"], t["title"], t["asi"] or "-", ", ".join(t["scenarios"]) or "-", "yes" if t["rules"] else "no"] for t in m["threats"]]),
        ("table", "Threats per STRIDE category", ["Category", "Threats"], [[s, ", ".join(t["id"] for t in m["threats"] if s in t["stride"])] for s in STRIDE]),
    ]
    for t in m["threats"]:
        rows = [
            ["Description", t["text"]],
            ["Exploit path", t["path"]],
            ["STRIDE", ", ".join(t["stride"])],
            ["OWASP ASI", f"{t['asi']} {ASI[t['asi']]}" if t["asi"] else "none: this path does not use the agent"],
            ["OWASP LLM", named(t["llm"])],
            ["MITRE ATLAS", named(t["atlas"])],
            ["MITRE ATT&CK", named(t["attack"])],
            ["MAESTRO layer", t["maestro"]],
            ["Boundary, assets", ", ".join([t["boundary"], *t["assets"]])],
            ["Detection rules", ", ".join(t["rules"]) or "none"],
            ["Evidence", "; ".join(t["evidence"])],
            ["Mitigations", ", ".join(t["mitigations"])],
        ]
        blocks += [("h2", f"{t['id']}: {t['title']}"), ("table", f"Threat {t['id']}", ["Field", "Value"], rows)]
    return blocks


def risk_blocks(m: dict) -> list[tuple]:
    rows, reasons, residual, agent, metrics = [], [], [], [], []
    for t in ranked(m):
        score, after = t["cvss"], t["residual_cvss"]
        rows.append([t["id"], t["title"], f"{score['score']:.1f} {score['band']}", t["path"]])
        reasons.append([t["id"], score["vector"].removeprefix("CVSS:4.0/"), t["cvss_why"]])
        residual.append([t["id"], t["title"], f"{score['score']:.1f}", f"{after['score']:.1f}", ", ".join(t["mitigations"])])
    for t in rated(m):
        a = t["aivss"]
        agent.append([t["id"], t["title"], class_text(a), u_text(a), score_text(a), score_text(t["residual_aivss"])])
        values = [v.split(":")[1] for v in a["vector"].split("/")[1:]]
        metrics.append([t["id"], *(f"{v}: {reason}" for v, reason in zip(values, t["why"], strict=True))])
    edges = [
        [t["id"], f"{t['cvss']['score']:.1f}", f"{t['aivss']['score']:.1f}", f"{t['aivss']['boundary_score']:.1f}"]
        for t in rated(m)
        if t["aivss"]["boundary_score"] is not None
    ]
    blocks = [
        ("h1", "Risk rating"),
        ("p", f"{m['rating_status']}: {m['rating_note']}"),
        ("p", "Severity is not certainty. The score rates the threat. How sure a finding is appears separately, as its confidence in the case report."),
        ("h2", "The lab system: CVSS v4.0"),
        ("p", "The agent in the lab imitates its language model with fixed program logic. OWASP AIVSS 1.0 excludes such a variant (section 3.4) and asks for CVSS v4.0 alone. The scores use only the Base metrics (CVSS-B)."),
        ("table", "Risk ranking of the lab system (provisional)", ["Id", "Threat", "CVSS v4.0", "Exploit path"], rows),
        ("table", "CVSS vectors and reasons", ["Id", "CVSS v4.0 vector", "Reason"], reasons),
        ("h2", "Residual risk"),
        ("p", "The value after the mitigations is an estimate. It was not measured. T-06 does not change, because its path starts with administrator rights; there the measures help to notice the attack, not to stop it."),
        ("table", "CVSS before and after the mitigations (provisional)", ["Id", "Threat", "Before", "After", "Mitigations"], residual),
        ("h2", "The same agent with a real language model: OWASP AIVSS 1.0"),
        ("p", "This part is not a rating of the lab. It shows what the same weaknesses would mean if a real model selected the actions. AIVSS adds five agent metrics to CVSS: language control (LC), context persistence (CP), control propagation (AP), reward hacking (RH) and extension surface (ES). They give an Effect Class (A0, A1, A2, or AX when the evidence is missing), and a published table gives the score."),
        ("p", "X means that there is not enough evidence. The result is then a range and marked provisional. For triage the upper value counts. A provisional result must not be the only reason to accept a risk. U is a reporting label and changes no score."),
        ("fig", "heat-map"),
        ("table", "AIVSS values for an agent with a real model (provisional)", ["Id", "Threat", "Class", "U", "AIVSS", "AIVSS after mitigation"], agent),
        ("table", "Reasons for the AIVSS values", ["Id", *aivss.METRICS], metrics),
    ]
    if edges:
        blocks += [
            ("p", "Some CVSS scores are within 0.2 of the edge of a band. A small change would then move the lower AIVSS value to the one in the last column."),
            ("table", "Scores near the edge of a band", ["Id", "CVSS", "AIVSS, lower value", "Lower value across the edge"], edges),
        ]
    return blocks


def trace_blocks(m: dict) -> list[tuple]:
    results = case_results()
    rows = [
        [t["id"], ", ".join(t["scenarios"]) or "-", ", ".join(t["rules"]) or "none (see gaps)", "; ".join(t["evidence"]), "; ".join(results.get(s, f"{s}: not measured yet") for s in t["scenarios"]) or "-", ", ".join(t["mitigations"])]
        for t in m["threats"]
    ]
    return [
        ("h1", "Traceability"),
        ("p", "Every scenario and every detection rule belongs to at least one threat. A test checks this." + ("" if results else " There is no analysed real case yet, so no result is given.")),
        ("fig", "traceability"),
        ("table", "From threat to evidence, result and mitigation", ["Threat", "Scenario", "Rules", "Evidence", "Case result", "Mitigation"], rows),
    ]


def source_blocks(m: dict) -> list[tuple]:
    changes = [[c["rule"], c["before"], c["now"], c["reason"]] for c in m["atlas_change"]]
    return [
        ("h1", "Sources"),
        ("p", f"The sources were read on {m['date']} (UTC)."),
        ("table", "Sources", ["Source", "Version", "Taken from", "Use"], [[s["name"], s["version"], s["origin"], s["use"]] for s in m["source"]]),
        ("table", "SHA-256 of the files", ["Source", "SHA-256"], [[s["name"], s["sha256"]] for s in m["source"] if s["sha256"]]),
        ("h2", "Changed ATLAS ids"),
        ("p", "ATLAS 2026.11 no longer has two ids that the rules used before. The choice of the new ids is our reading of the official descriptions, because ATLAS publishes no mapping."),
        ("table", "Changed ids", ["Rule", "Before", "Now", "Reason"], changes),
    ]


def mitigation_blocks(m: dict) -> list[tuple]:
    rows = [[x["id"], x["title"], x["text"], ", ".join(t["id"] for t in m["threats"] if x["id"] in t["mitigations"])] for x in m["mitigation"]]
    return [("h1", "Mitigations"), ("table", "Mitigations", ["Id", "Measure", "What to do", "Threats"], rows)]


def gap_blocks(m: dict) -> list[tuple]:
    tactics = [[t["name"], f"{len(t['covered'])} of {t['total']}", ", ".join(c["id"] for c in t["covered"]) or "-"] for t in RULES.atlas_coverage()]
    planned = [t for t in m["threats"] if t["rules"] and not t["scenarios"]]
    return [
        ("h1", "Gaps"),
        ("h2", "Threats without a detection rule"),
        ("table", "Not detected", ["Id", "Threat", "Gap"], [[t["id"], t["title"], t["gap"]] for t in m["threats"] if not t["rules"]]),
        ("h2", "Threats with a rule, but without a lab scenario"),
        ("p", "These rules are tested only with texts and synthetic evidence: " + ", ".join(f"{t['id']} {t['title']}" for t in planned) + "."),
        ("h2", "ATLAS techniques for agents without a rule"),
        ("table", "Agent techniques that are not detected as such", ["Id", "Technique", "Why"], [[g["id"], RULES.names[g["id"]], g["text"]] for g in m["atlas_gap"]]),
        ("h2", "MITRE ATLAS coverage"),
        ("p", f"ATLAS {RULES.atlas['version']} has {len(RULES.atlas['techniques'])} techniques. Many of them happen outside the victim, for example during preparation, and leave no trace on it."),
        ("table", "ATLAS techniques with a rule, per tactic", ["Tactic", "Covered", "Techniques"], tactics),
    ]


def files(m: dict) -> dict[str, list[tuple]]:
    return {
        "SYSTEM_MODEL.md": system_blocks(m),
        "DFD.md": dfd_blocks(m) + scenario_blocks(m),
        "THREATS.md": threat_blocks(m),
        "RISK.md": risk_blocks(m),
        "TRACEABILITY.md": trace_blocks(m),
        "MITIGATIONS.md": mitigation_blocks(m),
        "GAPS.md": gap_blocks(m),
        "SOURCES.md": source_blocks(m),
    }


def report_blocks(m: dict) -> list[tuple]:
    top = ranked(m)[:5]
    missing = [t["id"] for t in m["threats"] if not t["rules"]]
    summary = [
        ("h1", "Executive summary"),
        *[("p", text) for text in m["summary"]],
        ("ul", [
            f"{len(m['threats'])} threats were found. AgentTrace has a detection rule for {len(m['threats']) - len(missing)} of them.",
            f"Not detected today: {', '.join(missing)}.",
            "The rating of the lab system is CVSS v4.0. OWASP AIVSS values are shown only for an imagined agent with a real language model.",
            "The most useful measures are authentication on all agent ports, checks outside the model, and no secrets within reach of the agent.",
        ]),
        ("p", f"{m['rating_status']}: {m['rating_note']}"),
        ("table", "The five highest risks (provisional)", ["Id", "Threat", "CVSS v4.0"], [[t["id"], t["title"], f"{t['cvss']['score']:.1f} {t['cvss']['band']}"] for t in top]),
        ("fig", "cvss-map"),
    ]
    rest = [b for blocks in files(m).values() for b in blocks if b != ("p", m["summary"][0])]
    return [*summary, *rest]


# ---------------------------------------------------------------- writers
def markdown(blocks: list[tuple], figures: dict[str, str]) -> str:
    out = ["<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->"]
    for kind, *value in blocks:
        if kind in ("h1", "h2"):
            out.append(("#" if kind == "h1" else "##") + f" {value[0]}")
        elif kind == "p":
            out.append(value[0])
        elif kind == "ul":
            out.append("\n".join(f"- {x}" for x in value[0]))
        elif kind == "fig":
            out.append(f"![{figures[value[0]]}](diagrams/{value[0]}.svg)\n\n*{figures[value[0]]}*")
        else:
            _, head, rows = value
            cells = [[str(c).replace("|", "\\|") for c in row] for row in rows]
            out.append("\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head), *("| " + " | ".join(r) + " |" for r in cells)]))
    return "\n\n".join(out) + "\n"


TIGHT = " class='tight'"
CSS = """
tbody tr:nth-child(-n+2) { break-after: avoid; } tbody tr:nth-last-child(-n+2) { break-before: avoid; }
@page { size: A4; margin: 18mm 16mm 18mm 16mm; @bottom-right { content: counter(page); font: 8pt "Segoe UI"; color: #334155; } }
@page :first { @bottom-right { content: ""; } }
.keep { page-break-inside: avoid; }
body { font: 10pt/1.5 "Segoe UI", Arial, sans-serif; color: #0f172a; margin: 0; }
.cover { height: 250mm; display: flex; flex-direction: column; justify-content: center; page-break-after: always; border-left: 6px solid #0e7490; padding-left: 14mm; }
.cover h1 { font-size: 28pt; line-height: 1.2; margin: 0 0 8mm; page-break-before: auto; border: 0; } .cover p { font-size: 12pt; margin: 1mm 0; color: #334155; }
h1 { font-size: 18pt; color: #0e7490; page-break-before: always; border-bottom: 1px solid #cbd5e1; padding-bottom: 2mm; }
h2 { font-size: 12.5pt; margin: 6mm 0 2mm; page-break-after: avoid; } .toc h1 { page-break-before: auto; }
.toc a { display: block; color: #0f172a; text-decoration: none; padding: 1mm 0; border-bottom: 1px dotted #cbd5e1; }
table { border-collapse: collapse; width: 100%; font-size: 8.5pt; margin: 1mm 0 5mm; } tr { page-break-inside: avoid; } thead { display: table-header-group; }
th { background: #0e7490; color: #fff; text-align: left; } th, td { border: 1px solid #cbd5e1; padding: 1.2mm 2mm; vertical-align: top; overflow-wrap: break-word; }
td:first-child, .tight { white-space: nowrap; } tbody tr:nth-child(even) { background: #f8fafc; }
figure { margin: 4mm 0; page-break-inside: avoid; text-align: center; } figure svg { max-width: 100%; max-height: 200mm; height: auto; }
.caption { font-size: 9pt; color: #334155; margin: 3mm 0 1mm; page-break-after: avoid; } figcaption { font-size: 9pt; color: #334155; margin-top: 2mm; }
"""


def web_page(m: dict, blocks: list[tuple], figures: dict[str, tuple[str, str]]) -> str:
    e, body, toc, counts = html.escape, [], [], {"h1": 0, "fig": 0, "table": 0}
    for kind, *value in blocks:
        if kind in counts:
            counts[kind] += 1
        if kind == "h1":
            title = f"{counts['h1']}. {value[0]}"
            toc.append(f'<a href="#s{counts["h1"]}">{e(title)}</a>')
            body.append(f'<h1 id="s{counts["h1"]}">{e(title)}</h1>')
        elif kind == "h2":
            body.append(f"<h2>{e(value[0])}</h2>")
        elif kind == "p":
            body.append(f"<p>{e(value[0])}</p>")
        elif kind == "ul":
            body.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in value[0]) + "</ul>")
        elif kind == "fig":
            caption, svg = figures[value[0]]
            body.append(f"<figure>{svg}<figcaption>Figure {counts['fig']}: {e(caption)}</figcaption></figure>")
        else:
            caption, head, rows = value
            body.append(f'<div class="caption">Table {counts["table"]}: {e(caption)}</div><table><thead><tr>' + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr></thead><tbody>")
            body += ["<tr>" + "".join(f"<td{TIGHT if len(str(c)) <= 12 else ''}>{e(str(c))}</td>" for c in row) + "</tr>" for row in rows]
            body.append("</tbody></table>")
    parts = re.split(r"(?=<h[12])", "".join(body))  # a part with a small table or a figure stays on one page
    text = "".join(f"<div class='keep'>{p}</div>" if p.startswith("<h2") and p.count("<tr>") < 16 else p for p in parts)
    cover = f"<div class='cover'><h1>{e(m['title'])}</h1><p>Prepared by {e(m['author'])}</p><p>{m['date']}, version {m['version']}</p><p>Digital Forensics</p></div>"
    return f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{e(m["title"])}</title><style>{CSS}</style><body>{cover}<div class="toc"><h1>Contents</h1>{"".join(toc)}</div>{text}</body></html>'


def word(m: dict, blocks: list[tuple], figures: dict[str, tuple[str, str]], target: Path) -> None:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor

    def field(paragraph, code: str, shown: str) -> None:
        for kind, text in (("begin", ""), ("", code), ("separate", ""), ("text", shown), ("end", "")):
            run = paragraph.add_run()
            if kind == "text":
                run.text = text
                continue
            item = OxmlElement("w:fldChar" if kind else "w:instrText")
            if kind:
                item.set(qn("w:fldCharType"), kind)
            else:
                item.set(qn("xml:space"), "preserve")
                item.text = text
            run._r.append(item)

    def shade(cell, colour: str) -> None:
        item = OxmlElement("w:shd")
        for key, text in (("val", "clear"), ("color", "auto"), ("fill", colour)):
            item.set(qn(f"w:{key}"), text)
        cell._tc.get_or_add_tcPr().append(item)

    document, counts = Document(), {"h1": 0, "fig": 0, "table": 0}
    section = document.sections[0]
    section.page_width, section.page_height = Cm(21), Cm(29.7)
    section.left_margin = section.right_margin = Cm(1.8)
    section.top_margin = section.bottom_margin = Cm(1.9)
    section.different_first_page_header_footer = True
    usable = section.page_width - section.left_margin - section.right_margin
    document.core_properties.author, document.core_properties.title = m["author"], m["title"]
    document.core_properties.comments = f"data sha256 {hashlib.sha256(DATA.read_bytes()).hexdigest()}"  # a test compares it
    document.styles["Normal"].font.name, document.styles["Normal"].font.size = "Segoe UI", Pt(10)
    for name, size in (("Heading 1", 18), ("Heading 2", 13)):
        style = document.styles[name]
        style.font.name, style.font.size, style.font.color.rgb = "Segoe UI", Pt(size), RGBColor(0x0E, 0x74, 0x90)
        style.element.rPr.rFonts.attrib.clear()
        for part in ("ascii", "hAnsi", "cs"):
            style.element.rPr.rFonts.set(qn(f"w:{part}"), "Segoe UI")
    footer = section.footer.paragraphs[0]
    footer.add_run(f"{m['title']} - {m['author']} - page ").font.size = Pt(8)
    field(footer, "PAGE", "1")
    for _ in range(9):
        document.add_paragraph()
    for text, size in ((m["title"], 28), (f"Prepared by {m['author']}", 14), (f"{m['date']}, version {m['version']}", 12), ("Digital Forensics", 12)):
        run = document.add_paragraph().add_run(text)
        run.font.size, run.bold = Pt(size), size == 28
    document.add_page_break()
    contents = document.add_paragraph().add_run("Contents")
    contents.bold, contents.font.size = True, Pt(18)
    field(document.add_paragraph(), 'TOC \\o "1-1" \\h \\z', "Right-click and choose Update Field to show the contents.")
    for previous, (kind, *value) in zip(["", *(b[0] for b in blocks)], blocks, strict=False):
        if kind in counts:
            counts[kind] += 1
        if kind == "h1":
            document.add_heading(f"{counts['h1']}. {value[0]}", 1).paragraph_format.page_break_before = True
        elif kind == "h2":
            document.add_heading(value[0], 2)
        elif kind == "p":
            document.add_paragraph(value[0]).paragraph_format.keep_with_next = len(value[0]) < 120
        elif kind == "ul":
            for text in value[0]:
                document.add_paragraph(text, style="List Bullet")
        elif kind == "fig":
            box = [float(v) for v in re.search(r'viewBox="([^"]+)"', figures[value[0]][1])[1].split()]
            width = min(usable, int(Cm(17) * box[2] / box[3]))  # never higher than about 17 cm
            document.add_picture(str(FOLDER / "diagrams" / f"{value[0]}.png"), width=width)
            document.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            document.paragraphs[-1].paragraph_format.keep_with_next = True
            caption = document.add_paragraph(f"Figure {counts['fig']}: {figures[value[0]][0]}", style="Caption")
            caption.alignment = WD_ALIGN_PARAGRAPH.CENTER
        else:
            title, head, rows = value
            document.add_paragraph(f"Table {counts['table']}: {title}", style="Caption").paragraph_format.keep_with_next = True
            # Word can leave a repeated header row alone at the end of a page, so a long table after another one gets a new page.
            document.paragraphs[-1].paragraph_format.page_break_before = previous == "table" and len(rows) >= 16
            table = document.add_table(rows=1, cols=len(head), style="Table Grid")
            longest = [max(len(str(r[c])) for r in [head, *rows]) for c in range(len(head))]
            weight = [min(max(n + 2, 9), 45) for n in longest]
            for row in [None, *rows]:
                cells = table.rows[0].cells if row is None else table.add_row().cells
                for c, text in enumerate(head if row is None else row):
                    cells[c].width = int(usable * weight[c] / sum(weight))
                    run = cells[c].paragraphs[0].add_run(re.sub(r"\b(T|M|AS|TB)-(\d)", "\\1\u2011\\2", str(text)))  # ids do not wrap
                    cells[c].paragraphs[0].paragraph_format.space_before = cells[c].paragraphs[0].paragraph_format.space_after = Pt(2)
                    run.font.size = Pt(8.5)
                    if row is None:
                        run.bold, run.font.color.rgb = True, RGBColor(255, 255, 255)
                        shade(cells[c], "0E7490")
            for row in table.rows:
                item = OxmlElement("w:cantSplit")
                row._tr.get_or_add_trPr().append(item)
            table.rows[0]._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))
            for row in table.rows[: -1 if len(rows) < 16 else 3]:  # small tables stay on one page, long ones keep their first rows together
                for cell in row.cells:
                    cell.paragraphs[0].paragraph_format.keep_with_next = True
            document.add_paragraph().paragraph_format.space_after = Pt(2)
    document.save(str(target))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", action="store_true", help="only the data file and the Markdown files")
    only_data = parser.parse_args().data
    model = build()
    DATA.write_text(json.dumps(model, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    captions = {name: caption for name, (caption, _) in diagrams(model).items()} | {"heat-map": HEAT_MAP, "cvss-map": CVSS_MAP}
    for name, blocks in files(model).items():
        (FOLDER / name).write_text(markdown(blocks, captions), encoding="utf-8", newline="\n")
    if only_data:
        return 0
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        work = Path(folder)
        figures = save_figures(model, work)
        blocks = report_blocks(model)
        page = work / "report.html"
        page.write_text(web_page(model, blocks, figures), encoding="utf-8")
        edge(["--no-pdf-header-footer", f"--print-to-pdf={FOLDER / 'Threat_Model_Report.pdf'}"], page)
        word(model, blocks, figures, FOLDER / "Threat_Model_Report.docx")
    print(f"{len(model['threats'])} threats, {len(figures)} figures, {len(files(model))} Markdown files, PDF and DOCX in {FOLDER}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
