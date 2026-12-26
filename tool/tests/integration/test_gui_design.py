"""The look of the GUI: contrast of every colour pair (WCAG AA), and the layout of every screen at two window sizes."""

import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from agenttrace import sample
from agenttrace.gui.app import WEB
from agenttrace.report.export import find_edge

THEME, LAYOUT = ((WEB / name).read_text(encoding="utf-8") for name in ("theme.css", "style.css"))
STYLE = THEME + LAYOUT
sys.path.insert(0, str(Path(__file__).parents[2] / "scripts"))


def variables(selector: str) -> dict[str, str]:
    return dict(re.findall(r"--([\w-]+):\s*([^;]+);", re.search(re.escape(selector) + r"\s*\{([^}]*)\}", STYLE)[1]))


def rgb(value: str) -> tuple[float, ...]:
    if value.startswith("#"):
        value = value[1:] if len(value) == 7 else "".join(c * 2 for c in value[1:])
        return (*(int(value[i : i + 2], 16) for i in (0, 2, 4)), 1.0)
    return tuple(float(x) for x in re.findall(r"[\d.]+", value))


def over(top: str, below: tuple[float, ...]) -> tuple[float, ...]:
    *colour, alpha = rgb(top)
    return (*(c * alpha + b * (1 - alpha) for c, b in zip(colour, below[:3], strict=True)), 1.0)


def contrast(one: tuple[float, ...], two: tuple[float, ...]) -> float:
    def light(colour):
        parts = [c / 255 / 12.92 if c / 255 <= 0.04045 else ((c / 255 + 0.055) / 1.055) ** 2.4 for c in colour[:3]]
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]

    high, low = sorted((light(one), light(two)), reverse=True)
    return (high + 0.05) / (low + 0.05)


THEMES = {
    "normal": [":root"],
    "teal": [":root", ":root[data-accent=teal]"],
    "violet": [":root", ":root[data-accent=violet]"],
    "amber": [":root", ":root[data-accent=amber]"],
    "high contrast": [":root", ":root.contrast"],
    "light": [":root", ":root[data-theme=light]"],
    "light teal": [":root", ":root[data-theme=light]", ":root[data-theme=light][data-accent=teal]"],
    "light violet": [":root", ":root[data-theme=light]", ":root[data-theme=light][data-accent=violet]"],
    "light amber": [":root", ":root[data-theme=light]", ":root[data-theme=light][data-accent=amber]"],
    "light high contrast": [":root", ":root[data-theme=light]", ":root.contrast", ":root.contrast[data-theme=light]"],
    "night": [":root", ":root[data-theme=night]"],
    "night high contrast": [":root", ":root[data-theme=night]", ":root.contrast", ":root.contrast[data-theme=night]"],
}


@pytest.mark.parametrize("theme", THEMES)
def test_every_text_colour_can_be_read(theme):
    v = {k: x for selector in THEMES[theme] for k, x in variables(selector).items()}
    backs = [rgb(v["back1"]), rgb(v["back2"])]
    light = [over("rgba({}, {}, {}, {})".format(*rgb(v[name])[:3], float(v["glow"].rstrip("%")) / 100), backs[1]) for name in ("accent", "second")]  # the coloured light of the page
    assert set(re.findall(r"var\(--(?:accent|second)\) ([^,]+), transparent\), transparent 70%", STYLE)) == {"var(--glow)"}
    # the drawings of scene.js: no colour in them is brighter than these, and all of them together have the opacity --scene
    assert re.search(r"\.depth \{[^}]*opacity: var\(--scene\)", STYLE)
    part = LAYOUT[LAYOUT.index(".depth {") : LAYOUT.index(".contrast #scene")]
    drawn = [v[name] for name in set(re.findall(r"(?:fill|stroke|stop-color): var\(--([\w-]+)\)", part))]
    assert len(drawn) >= 5
    light += [over("rgba({}, {}, {}, {})".format(*rgb(colour)[:3], v["scene"]), b) for colour in drawn for b in (*backs, *light)]
    backs += light if "contrast" not in theme else []
    panes = [over(v["pane"], b) for b in backs]  # sidebar, header and strips; text never stands on the scene itself, see bare() in gui_check.py
    cards = [over(v["glass"], b) for b in backs]
    cards += [over(v["sheen"], c) for c in cards] if "contrast" not in theme else []  # the shine of a card
    places = [*panes, *cards, *(over(v["well"], c) for c in cards), rgb(v["float"])]
    for name in ("text", "soft", "muted", "accent", "critical-text", "high-text", "medium-text", "low-text", "success-text"):
        assert min(contrast(rgb(v[name]), p) for p in places) >= 4.5, name
    raised = [over(v["glass2"], p) for p in (*cards, rgb(v["float"]))]  # buttons, tags and chosen rows
    for name in ("text", "soft"):
        assert min(contrast(rgb(v[name]), p) for p in raised) >= 4.5, name
    assert contrast(rgb(v["on-accent"]), rgb(v["accent"])) >= 4.5
    for name in ("cyan", "teal", "violet", "amber"):  # the buttons of the accent colours
        assert contrast(rgb(v["on-accent"]), rgb(v[f"swatch-{name}"])) >= 4.5, name
    for name in ("critical", "high", "medium", "low", "info", "success"):  # a mark in a chart can be told from its card
        assert min(contrast(rgb(v[name]), p) for p in cards) >= 3, name
    for name in ("critical", "high", "medium", "low", "info"):
        assert contrast(rgb(v["on-badge"]), rgb(v[name])) >= 4.5, name
        ink = rgb(v["soft" if name == "info" else f"{name}-text"])  # a severity badge: its text on 18 % of its colour
        tint = "rgba({}, {}, {}, .18)".format(*rgb(v[name])[:3])
        assert min(contrast(ink, over(tint, p)) for p in (*cards, *raised, rgb(v["float"]))) >= 4.5, name


def test_all_design_values_are_in_the_theme_file():
    """style.css and the scripts may only use the names of theme.css."""
    names = set(re.findall(r"--([\w-]+):", STYLE))
    assert set(re.findall(r"var\(--([\w-]+)", STYLE)) <= names
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b(?=[;, )])|rgba?\(|hsla?\(", LAYOUT)  # colours
    assert not [x for x in re.findall(r"font-size: ([^;]+);", LAYOUT) if not x.startswith("var(")]
    for value in re.findall(r"[ {](?:padding|margin|gap)(?:-\w+)?: ([^;]+);", LAYOUT):
        assert set(re.sub(r"calc\(-1 \* var\([^)]*\)\)|var\([^)]*\)", "", value).split()) <= {"0", "auto", "1px", "12vh"}, value
    for path in [WEB / "index.html", *WEB.glob("*.js")]:
        assert not re.search(r"[\"'](#[0-9a-fA-F]{6}|rgba?\()", path.read_text(encoding="utf-8")), path.name


def test_the_window_never_gets_larger_than_the_screen():
    """Maximized with its title bar; 1280 x 720 is the smallest size, except where the screen itself is smaller."""
    from agenttrace.gui import app

    assert app.fitting((1920, 1032), 1.0) == {"width": 1440, "height": 900, "min_size": (1280, 720)}
    assert app.fitting((1366, 720), 1.0)["min_size"] == (1280, 720)
    for work, scale in (((1920, 1008), 1.5), ((1366, 696), 1.5), ((1366, 708), 1.25)):
        wide, high = app.fitting(work, scale)["min_size"]
        assert wide * scale <= work[0]
        assert high * scale <= work[1]
    source = Path(app.__file__).read_text(encoding="utf-8")
    assert "maximized=True" in source
    assert "frameless" not in source


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_every_screen_fits_at_every_window_size(cases_dir, tmp_path):
    import gui_check

    from agenttrace.core import case as cases

    sample.run_sample()
    memory = tmp_path / "ram.vmem"
    memory.write_bytes(b"x")
    cases.create("agenttrace-input-of-lab-2", {"memory": memory}, "Hassaan Shakeel", 2).custody().before()  # a long name, not analyzed yet
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(gui_check.check, gui_check.SIZES))
    for result in results:
        assert result["found"] == []
        assert len({s.split("/")[0].split(" ")[0] for s in result["seen"]}) == 17


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_every_screen_works_without_a_case(cases_dir):
    """The first start: no case exists. No screen may be empty, show a broken value or raise an error."""
    import gui_check

    result = gui_check.check(gui_check.SIZES[0])
    assert result["found"] == []
    assert len(result["seen"]) >= 16


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_every_screen_fits_with_large_text_and_high_contrast(cases_dir):
    import gui_check

    from agenttrace.core import settings

    sample.run_sample()
    settings.save({"font_size": "L", "high_contrast": True, "reduce_effects": True, "accent": "amber"})
    assert gui_check.check(gui_check.SIZES[0])["found"] == []


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_the_dashboard_shows_the_key_figures_and_leads_to_the_screens(cases_dir):
    import gui_check

    sample.run_sample()
    steps = """
      const title = () => document.getElementById("title").textContent;
      await until(() => view().includes("Detection rate"));
      for (const text of ["Hassaan Shakeel", "Analyzed", " UTC", "71.4 %", "5 of 7", "Highest risk (AIVSS)", "Evidence integrity", "Verified", "Severity", "Confidence", "Top findings", "Timeline", "Attack chain", "baseline.json", "ground_truth.csv"]) if (!view().includes(text)) found.push("not on the dashboard: " + text);
      for (const [link, screen] of [["All risks", "Risk (AIVSS)"], ["All findings", "Findings"], ["Full timeline", "Timeline"], ["Full chain", "Attack Chain"]]) { agenttrace.show("dashboard"); press(link); if (title() !== screen) found.push(link + " leads to " + title()); }
      const parts = () => [...document.querySelectorAll("#view .pipe .part")], scene = () => document.querySelector("#view .pipe")?.textContent || "";
      agenttrace.show("dashboard"); await until(() => parts().length === 5);
      for (const text of ["disk.vmdk", "ram.vmem", "21 findings", "37 events read", "Hashes match", "files written"]) if (!scene().includes(text)) found.push("not in the evidence scene: " + text);
      for (const [name, screen] of [["Disk image", "Evidence"], ["RAM", "Memory"], ["21 findings", "Findings"], ["Report", "Reports"], ["Integrity", "Evidence"]]) { agenttrace.show("dashboard"); await until(() => parts().length === 5); parts().find((p) => p.getAttribute("aria-label").startsWith(name)).dispatchEvent(new MouseEvent("click", { bubbles: true })); if (title() !== screen) found.push(name + " leads to " + title()); }
      agenttrace.show("dashboard"); if (document.querySelectorAll("#view svg.iso").length !== 5) found.push("isometric drawings are missing");
      const top = document.getElementById("top").innerText; for (const text of ["AgentTrace", "Developed by Hassaan Shakeel", "Integrity verified", "Search"]) if (!top.includes(text)) found.push("not in the header: " + text);
      const groups = [...document.querySelectorAll("#links h2")].map((h) => h.textContent).join(); if (groups !== "Overview,Open Case,Investigate,Agent Forensics,Output") found.push("groups: " + groups);
      agenttrace.show("cases"); press("Open"); await until(() => title() === "Case Overview");
    """
    assert gui_check.check(gui_check.SIZES[0], 40, STEPS % steps)["found"] == []


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_the_dashboard_says_what_a_case_does_not_have(cases_dir, tmp_path):
    """A case with only a RAM file: no number is invented, the missing disk is an outline, and the way to get it is named."""
    import gui_check

    from agenttrace.core import case as cases
    from agenttrace.core import engine

    memory = tmp_path / "ram.vmem"
    sample.build_memory(memory)
    opened = cases.create("only-ram", {"memory": memory}, "Hassaan Shakeel", 2)
    opened.modules_off = ["volatility"]
    engine.analyse_case(opened)
    steps = """
      await until(() => view().includes("Not available") && document.querySelectorAll("#view .pipe .part").length === 5);
      const scene = document.querySelector("#view .pipe").textContent; if (!scene.includes("Not in this case") || !document.querySelector("#view .pipe .i-top.none")) found.push("the missing disk is not an outline");
      if (!view().includes("Add ground_truth.csv in a new case")) found.push("no advice for the ground truth");
      agenttrace.show("crosscheck", "truth"); if (!view().includes("create a new case and add ground_truth.csv")) found.push("no advice in the cross-check");
    """
    assert gui_check.check(gui_check.SIZES[1], 40, STEPS % steps)["found"] == []


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_a_case_with_changed_results_says_why_and_what_to_do(cases_dir):
    import gui_check

    case, _ = sample.run_sample()
    with (case.folder / "findings.json").open("ab") as handle:
        handle.write(b" ")
    steps = """
      await until(() => view().includes("Case sample could not be opened"));
      for (const text of ["was changed", "Do not use these results", "Try again"]) if (!view().includes(text)) found.push("not shown: " + text);
      if (!document.getElementById("seal").innerText.includes("not readable")) found.push("the header does not warn");
      press("Try again"); await until(() => view().includes("Case sample could not be opened"));
    """
    assert gui_check.check(gui_check.SIZES[0], 40, STEPS % steps)["found"] == []


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_the_program_starts_with_all_cases_and_opens_none(cases_dir, tmp_path):
    """The start page counts the cases. Results of one case appear only after the user opened it, and go away when it is closed."""
    import gui_check

    from agenttrace.core import case as cases

    memory = tmp_path / "ram.vmem"
    sample.build_memory(memory)
    waiting = cases.create("waiting", {"memory": memory}, "Hassaan Shakeel", 2)
    waiting.custody().before()
    cases.create("bare", {"memory": memory}, "Hassaan Shakeel", 2)
    sample.run_sample()
    steps = """
      const title = () => document.getElementById("title").textContent, state = () => agenttrace.state(), off = () => document.querySelectorAll("#links button.off").length, box = document.getElementById("case");
      if (title() !== "Dashboard" || state().case || state().findings) found.push("a case is open at the start: " + title() + " " + JSON.stringify(state()));
      if (off() !== 12) found.push(off() + " screens are marked as needing a case"); if (!document.getElementById("seal").innerText.includes("No case open")) found.push("the header names a case");
      for (const text of ["No case is open", "Recent cases", "Ready to analyze", "Not verified", "Needs your attention", "State of the cases", "Tool status", "synthetic"]) if (!view().includes(text)) found.push("not on the start page: " + text);
      const key = (name) => [...document.querySelectorAll("#view .kpi")].find((k) => k.getAttribute("aria-label").startsWith(name + ":")).querySelector("b").textContent;
      for (const [name, value] of [["Cases", "3"], ["Analyzed", "1"], ["Ready to analyze", "1"], ["Critical or high findings", "Not available"], ["Evidence integrity", "Verified"]]) if (key(name) !== value) found.push(name + " is " + key(name));
      await until(() => view().includes("Volatility 3")); if (view().includes("71.4 %")) found.push("results of a case are shown");
      agenttrace.show("findings"); if (!view().includes("Findings shows the results of one case")) found.push("no explanation without a case"); press("sample"); await until(() => state().findings === 21); if (title() !== "Findings") found.push("the wanted screen was left for " + title());
      if (off()) found.push("screens stay marked"); agenttrace.show("home"); if (!view().includes("Open case: sample")) found.push("the open case is not named"); press("Close case"); await until(() => !state().case && title() === "Dashboard" && off() === 12);
      agenttrace.show("cases"); press("Open"); await until(() => title() === "Case Overview" && state().case === "sample"); box.value = ""; box.dispatchEvent(new Event("change")); await until(() => !state().case && title() === "Dashboard");
      box.value = "sample"; box.dispatchEvent(new Event("change")); await until(() => title() === "Case Overview" && state().findings === 21);
      agenttrace.show("cases"); press("Set up"); await until(() => title() === "New Case"); if (document.getElementById("new-name").value !== "bare") found.push("the name of the unfinished case is lost");
      for (const error of state().errors) found.push("page: " + error);
    """
    assert gui_check.check(gui_check.SIZES[0], 60, STEPS % steps, "")["found"] == []


STEPS = """
const wait = (ms) => new Promise((done) => setTimeout(done, ms)), found = [], seen = [], view = () => document.getElementById("view").innerText;
const until = async (test, seconds = 15) => { for (const end = performance.now() + seconds * 1000; ; await wait(100)) { const late = performance.now() > end; if (test()) return; if (late) break; } throw new Error("not reached: " + test + " in " + view().slice(0, 300)); };
const press = (text) => { const one = [...document.querySelectorAll("#view button")].find((b) => b.textContent === text); if (!one) throw new Error("no button " + text + " in " + view().slice(0, 300)); one.click(); };
const type = (label, text) => { const box = document.querySelector(`#view input[aria-label="${label}"]`); box.value = text; box.dispatchEvent(new Event("input", { bubbles: true })); };
const beat = setInterval(() => fetch("/progress", { method: "POST", body: JSON.stringify({ found, seen }) }), 2000);
(async () => {
  try { await until(() => !document.getElementById("shell").hidden); %s } catch (error) { found.push(String(error)); }
  clearInterval(beat); await fetch("/result", { method: "POST", body: JSON.stringify({ found, seen }) });
})();
"""


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_page_shows_changed_evidence_after_verify_again(cases_dir):
    import gui_check

    case, _ = sample.run_sample()
    with case.evidence["memory"].open("ab") as handle:
        handle.write(b"x")
    steps = """
      agenttrace.show("evidence"); await until(() => view().includes("Unchanged")); press("Verify again");
      await until(() => view().includes("Integrity failed")); agenttrace.show("dashboard"); if (view().includes("Unchanged")) found.push("the dashboard still says Unchanged");
    """
    assert gui_check.check(gui_check.SIZES[0], 40, STEPS % steps)["found"] == []


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_page_offers_a_way_on_after_a_failed_analysis(cases_dir, tmp_path, monkeypatch):
    """The case stays registered, the reason is shown, and it can be analysed again, also after a new start."""
    import gui_check

    from agenttrace.core import settings
    from agenttrace.gui.api import Api

    good, calls = Api._analyse, []

    def analyse(self, opened, progress):
        calls.append(opened.name)
        if len(calls) == 1:
            raise ValueError("no disk support here")
        return good(self, opened, progress)

    monkeypatch.setattr(Api, "_analyse", analyse)
    settings.save({"modules_off": ["volatility"]})  # it needs a real RAM image and would only cost time
    memory = tmp_path / "ram.vmem"
    sample.build_memory(memory)
    steps = f"""
      agenttrace.show("newcase"); type("Case name", "c1"); type("RAM", {json.dumps(str(memory))}); press("Verify evidence");
      await until(() => view().includes("Case c1 is registered")); press("Analyze");
      await until(() => view().includes("The analysis failed: no disk support here")); press("Other case");
      await until(() => view().includes("Registered, not analyzed")); press("Continue"); await until(() => view().includes("Case c1 is registered"));
      press("Analyze"); await until(() => document.getElementById("title").textContent === "Case Overview", 60);  // a real analysis
    """
    assert gui_check.check(gui_check.SIZES[0], 100, STEPS % steps)["found"] == []
    assert calls == ["c1", "c1"]


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_page_adds_users_and_names_what_is_missing_in_a_folder(cases_dir, tmp_path):
    import gui_check

    from agenttrace.core import users

    folder = tmp_path / "input"
    folder.mkdir()
    (folder / "Win-s001.vmdk").write_bytes(b"KDMV")
    (folder / "Win-Snapshot1.vmsn").write_bytes(b"state")
    steps = f"""
      agenttrace.show("settings"); await until(() => view().includes("Hassaan Shakeel"));
      for (const name of ["Aisha Khan", "Bilal Ahmed", "Chen Li"]) {{ type("New user", name); press("Add user"); await until(() => view().includes(name)); }}
      type("New user", " aisha  KHAN"); press("Add user"); await until(() => document.getElementById("toast").innerText.includes("the user Aisha Khan already exists"));
      if (document.getElementById("toast").innerText.includes("case name")) found.push("the advice is about cases");
      agenttrace.show("newcase"); agenttrace.dropped({json.dumps(str(folder))});
      await until(() => view().includes("No .vmem found") || view().includes("descriptor Win.vmdk is missing"));
      for (const text of ["Missing disk descriptor 'Win.vmdk'", "Win-Snapshot1.vmsn is only the snapshot STATE file", "No baseline found", "No ground truth found"]) if (!view().includes(text)) found.push("not shown: " + text);
      press("Verify evidence"); await until(() => view().includes("Preflight") && view().includes("no case was made"));
      for (const text of ["MISSING", "copy it from the VM folder, next to the .vmx", "suspend the VM to generate one"]) if (!view().includes(text)) found.push("not in the checklist: " + text);
      press("Back"); await until(() => view().includes("Drop the input folder"));
    """
    assert gui_check.check(gui_check.SIZES[0], 40, STEPS % steps)["found"] == []
    assert not any(cases_dir.glob("*/case.json"))
    assert [r["name"] for r in users.list_users()] == ["Hassaan Shakeel", "Aisha Khan", "Bilal Ahmed", "Chen Li"]


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_every_appearance_setting_changes_the_page_and_is_stored(cases_dir):
    import gui_check

    from agenttrace.core import settings

    steps = """
      const style = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim(), scene = document.getElementById("scene");
      agenttrace.show("settings", "appearance"); await until(() => view().includes("Accent"));
      for (const [name, colour] of [["teal", "#2dd4bf"], ["amber", "#fbbf24"], ["cyan", "#22d3ee"], ["violet", "#c4b5fd"]]) { press(name); await until(() => style("--accent") === colour); }
      for (const [name, size] of [["S", "13px"], ["M", "14px"], ["L", "16px"]]) { press(name); await until(() => getComputedStyle(document.body).fontSize === size && document.querySelector("#view .choice [aria-pressed=true]")); await wait(300); }
      document.querySelectorAll("#view input[type=checkbox]")[0].click(); await until(() => document.documentElement.classList.contains("calm") && scene.hidden);
      document.querySelectorAll("#view input[type=checkbox]")[1].click(); await until(() => document.documentElement.classList.contains("contrast") && style("--back1") === "#0b121b");
    """
    assert gui_check.check(gui_check.SIZES[2], 40, STEPS % steps)["found"] == []  # a large window; a small one uses smaller steps
    stored = settings.load()
    assert (stored["accent"], stored["font_size"], stored["reduce_effects"], stored["high_contrast"]) == ("violet", "L", True, True)


@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_the_theme_buttons_change_the_page_and_are_stored(cases_dir):
    """Dark, light and night vision: one button each in the header, also in the settings and in the search."""
    import gui_check

    from agenttrace.core import settings

    assert settings.load()["theme"] == "dark"
    steps = """
      const root = document.documentElement, style = (name) => getComputedStyle(root).getPropertyValue(name).trim(), buttons = [...document.querySelectorAll("#theme button")];
      if (buttons.map((b) => b.getAttribute("aria-label")).join() !== "Dark theme,Light theme,Night vision") found.push("theme buttons: " + buttons.length);
      const now = async (theme, text) => { await until(() => root.dataset.theme === theme && style("--text") === text); if (document.querySelector("#theme [aria-pressed=true]").dataset.theme !== theme) found.push("the wrong button is marked for " + theme); };
      await now("dark", "#f0f5fd"); buttons[1].click(); await now("light", "#0e1a30"); if (getComputedStyle(root).colorScheme !== "light") found.push("the fields stay dark");
      buttons[2].click(); await now("night", "#d9ffe2"); if (style("--accent") !== "#5cf58d") found.push("night vision is not green");
      agenttrace.show("settings", "appearance"); await until(() => view().includes("Theme")); if (view().includes("Accent")) found.push("an accent can be chosen that night vision does not show");
      press("Dark"); await now("dark", "#f0f5fd"); await until(() => view().includes("Accent")); buttons[2].click(); await now("night", "#d9ffe2"); await until(() => !view().includes("Accent"));
      agenttrace.palette(); const query = document.getElementById("query"); query.value = "light theme"; query.dispatchEvent(new Event("input", { bubbles: true })); query.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })); await now("light", "#0e1a30");
    """
    assert gui_check.check(gui_check.SIZES[0], 40, STEPS % steps)["found"] == []
    assert settings.load()["theme"] == "light"
    with pytest.raises(ValueError, match="theme must be one of"):
        settings.save({"theme": "pink"})


ACTIONS = r"""
      const all = (q, root = document) => [...root.querySelectorAll(q)], title = () => document.getElementById("title").textContent, box = document.getElementById("drawer"), note = () => document.getElementById("toast").innerText;
      const click = (node, what) => { if (!node) throw new Error("not there: " + what); node.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true })); };
      const key = (text, more = {}, on = document) => on.dispatchEvent(new KeyboardEvent("keydown", { key: text, bubbles: true, cancelable: true, ...more }));
      const at = async (screen, what) => { try { await until(() => title() === screen); } catch { found.push(what + " leads to " + title()); } };
      const details = async (node, what, inside = "") => { click(node, what); await wait(30); if (!box.classList.contains("open") || !box.textContent.includes(inside)) found.push("no details for " + what + ": " + box.textContent.slice(0, 400)); seen.push(what); };
      const labelled = (text) => all("#view .pick").find((n) => (n.getAttribute("aria-label") || "").includes(text)), rows = () => all("#view tbody tr").length;
      const inside = (text) => all("button", box).find((b) => b.textContent.includes(text)), said = async (text) => { await until(() => note().includes(text)); document.getElementById("toast").replaceChildren(); };
      const set = (node, value, kind) => { node.value = value; node.dispatchEvent(new Event(kind, { bubbles: true })); }, pickOne = (name, value) => set(all(`#view select[aria-label="${name}"]`)[0], value, "change");
      const go = async (screen, tab, ready) => { seen.push(Math.round(performance.now() / 1000) + " s " + screen + " " + (tab || "")); agenttrace.show(screen, tab); await until(() => (ready ? view().includes(ready) : true) && !/^(Loading|Checking)$/m.test(view())); await wait(60); };

      // header
      const cases = document.getElementById("case"), now = (name, count) => until(() => agenttrace.state().case === name && agenttrace.state().findings === count);
      set(cases, "sample", "change"); await now("sample", 21); set(cases, "only-ram", "change"); await now("only-ram", 6);
      for (const name of ["sample", "only-ram", "sample", "only-ram", "sample"]) set(cases, name, "change");   // the last choice wins, with its own results
      await wait(1500); await now("sample", 21); if (cases.value !== "sample") found.push("the selector shows " + cases.value);
      click(document.getElementById("seal"), "integrity"); await at("Evidence", "the integrity status");
      const query = document.getElementById("query"), dialog = document.getElementById("palette");
      for (const [words, screen] of [["accuracy", "Cross-Check"], ["evil@example.test indicator", "Reports"], ["whoami finding", "Findings"], ["case only-ram", "Case Overview"]]) { key("k", { ctrlKey: true }); if (!dialog.open) found.push("Ctrl+K does nothing"); set(query, words, "input"); key("Enter", {}, query); await at(screen, "search " + words); }
      await now("only-ram", 6); set(cases, "sample", "change"); await now("sample", 21);
      click(document.getElementById("search"), "search"); key("ArrowDown", {}, query); if (document.querySelector("#results [aria-selected=true]").id !== "result-1") found.push("the arrow keys do nothing"); click(dialog, "outside of the search"); if (dialog.open) found.push("the search stays open");
      key("f", { ctrlKey: true }); await at("Findings", "Ctrl+F"); for (const [n, screen] of [["1", "Dashboard"], ["4", "Case Overview"], ["9", "Memory"]]) { key(n, { altKey: true }); await at(screen, "Alt+" + n); }

      // dashboard
      const home = async () => { await go("dashboard", "", "Top findings"); await until(() => all("#view svg.chart").length >= 5); };
      for (const [name, screen] of [["Detection rate", "Cross-Check"], ["Findings: 21", "Findings"], ["Attacks detected", "Cross-Check"], ["Highest risk", "Risk (AIVSS)"], ["Evidence integrity", "Evidence"], ["critical: 5", "Findings"], ["HIGH: 12", "Findings"]]) { await home(); click(labelled(name), name); await at(screen, name); if (name.startsWith("critical") && rows() !== 5) found.push("the severity does not filter"); if (name.startsWith("HIGH") && rows() !== 12) found.push("the confidence does not filter"); }
      await home(); await details(all(".b-find li.pick")[0], "a top finding", "Matched text"); await details(all(".b-risk g.pick")[0], "a top risk", "CVSS"); await details(all(".b-chain g.node")[0], "a step on the dashboard", "Links");
      key("Escape"); if (box.classList.contains("open")) found.push("Esc does not close the details");
      click(all(".b-time g.pick")[0], "a column of the timeline"); await at("Findings", "a column of the timeline"); if (!view().includes("All times")) found.push("the time span does not filter");
      await home(); const saves = all('#view button[aria-label="Save as PNG"]').length; if (saves !== 5) found.push(saves + " charts can be saved"); for (let i = 0; i < saves; i++) { click(all('#view button[aria-label="Save as PNG"]')[i], "save"); await said("Saved: "); }

      // cases and new case
      await go("cases"); press("Case"); if (!document.querySelector("#view th[aria-sort]")) found.push("the cases cannot be sorted"); press("New case"); await at("New Case", "New case");
      press("Choose folder"); await said("2 evidence files found"); const files = () => all("#view input.mono").map((i) => i.value).join(" "); if (!files().includes("baseline.json") || !files().includes("ram.vmem")) found.push("the folder was not read: " + files());
      for (const [i, name] of ["disk.vmdk", "ram.vmem", "baseline.json", "ground_truth.csv"].entries()) { click(all("#view button").filter((b) => b.textContent === "Browse")[i], "Browse"); await until(() => files().split(" ").length > i && files().includes(name)); }
      for (const name of ["Disk", "Ground truth"]) type(name, ""); type("Case name", "partly"); press("Verify evidence"); await until(() => view().includes("Preflight") && view().includes("Continue without the missing inputs"));
      press("Back"); await until(() => view().includes("Choose folder")); press("Verify evidence"); await until(() => view().includes("Preflight")); press("Continue without the missing inputs"); await until(() => view().includes("Case partly is registered")); press("Other case"); await until(() => view().includes("Registered, not analyzed"));

      // evidence
      await go("evidence", "files"); await details(all("#view tr.pick")[0], "an evidence file", "MD5"); press("Verify again"); await said("All 4 files are unchanged"); await go("evidence", "custody", "Newest hash"); await go("evidence", "modules", "Limitations");

      // findings
      const clear = async () => { pickOne("Severity", ""); pickOne("Confidence", ""); pickOne("Phase", "attack"); pickOne("Sort", "time"); set(all('#view input[type="search"]')[0], "", "input"); await wait(20); };
      await go("findings"); if (view().includes("All times")) press("All times"); await clear(); if (rows() !== 21) found.push("21 findings expected, " + rows());
      for (const [name, value] of [["Severity", "critical"], ["Confidence", "HIGH"], ["Phase", "setup"]]) { pickOne(name, value); await wait(20); if (rows() >= 21 && !view().includes("No match")) found.push(name + " does not filter"); await clear(); }
      pickOne("Sort", "severity"); if (!all("#view tbody tr")[0].innerText.includes("critical")) found.push("not sorted by severity"); await clear();
      set(all('#view input[type="search"]')[0], "nothing like this", "input"); press("Clear filter"); await wait(30); if (rows() !== 21) found.push("Clear filter does nothing");
      await until(() => all("#view svg.chart g.pick").length); click(all("#view svg.chart g.pick")[0], "a column"); await wait(30); press("All times"); await details(all("#view tr.pick")[0], "a finding", "Techniques"); click(inside("Show in timeline"), "Show in timeline"); await at("Timeline", "Show in timeline");
      const { more, table, line } = await import("./ui.js"); const long = more(Array.from({ length: 250 }, (_, i) => i), 100, (part) => table(["N"], part.map((n) => line(n)))); click(long.lastChild, "Show more"); if (long.querySelectorAll("tbody tr").length !== 200) found.push("Show more does not work");

      // attack chain, timeline
      for (const tab of ["path", "tree"]) { await go("chain", tab); await until(() => all("#view g.node").length > 14); await details(all("#view g.node")[2], "a step, " + tab, "First seen"); click(all(".body .row button", box).pop(), "a finding of the step"); if (!box.textContent.includes("Matched text")) found.push("a step does not lead to its findings"); }
      await go("timeline"); press("All"); await until(() => all("#view circle.dot").length); const events = rows(); press("Zoom in"); await wait(80); const near = rows(); if (near >= events) found.push("Zoom in does nothing"); for (const b of ["Later", "Earlier", "Zoom out"]) { press(b); await wait(60); } press("All"); await wait(60); if (rows() !== events) found.push("All does not show all events");
      await until(() => all("#view svg.chart").length); document.querySelector("#view svg.chart").dispatchEvent(new WheelEvent("wheel", { deltaY: -100, ctrlKey: true, bubbles: true, cancelable: true })); await wait(80); if (rows() > events) found.push("the wheel does not zoom"); press("All"); await until(() => all("#view circle.dot").length); await details(all("#view circle.dot")[0], "a point of the timeline", "Evidence"); await details(all("#view tr.pick")[0], "a row of the timeline", "Evidence");

      // the other results
      for (const [screen, tab, query, text] of [["memory", "process", "tr.pick", "Command line"], ["threats", "threats", "tr.pick", "CVSS vector"], ["threats", "atlas", "g.pick", "techniques"], ["risk", "", "tr.pick", "AIVSS vector"], ["agent", "calls", "tr.pick", "Arguments"], ["agent", "planted", "tr.pick", "does not prove that the agent obeyed"], ["accountability", "", "tr.pick", "Where the chain breaks"], ["aibom", "", "g.pick", "Path"], ["aibom", "", "tr.pick", "Path"], ["crosscheck", "truth", "tr.pick", "First trace after"]]) { await go(screen, tab); await until(() => all("#view " + query).length); await details(all("#view " + query)[0], `${screen} ${tab} ${query}`, text); }
      for (const [tab, text] of [["network", "ESTABLISHED"], ["secrets", "sha256"], ["prompts", "HelperBot"]]) await go("memory", tab, text); await go("threats", "frameworks", "T1053"); await go("agent", "talks", "Prompt"); await go("crosscheck", "accuracy", "Per detector");
      await go("risk"); await until(() => all("#view svg.chart").length === 2); await details(all("#view svg.chart")[0].querySelector("g.pick"), "a cell of the risk map", "AIVSS"); click(all(".body button", box)[0], "a threat of the cell"); if (!box.textContent.includes("CVSS vector")) found.push("a cell does not lead to its threats"); await details(all("#view svg.chart")[1].querySelector("g.pick"), "a risk bar", "CVSS");
      await go("accountability"); await until(() => labelled("DISPROVED")); click(labelled("DISPROVED"), "a status"); await until(() => view().includes("Actions: disproved")); if (rows() !== 1) found.push("the status does not filter"); press("Show all"); await until(() => rows() === 10);

      // reports
      await go("aibom"); press("Export AIBOM"); await said("aibom.cdx.json"); press("Open");
      await go("reports"); const cards = all("#view .g3 > section"); if (cards.length !== 7) found.push(cards.length + " report formats");
      for (const card of cards) { const [write, open] = card.querySelectorAll("button"); click(write, "Export"); await until(() => / bytes|Failed/.test(card.innerText)); if (card.innerText.includes("Failed")) found.push("not written: " + card.innerText); click(open, "Open"); await wait(60); if (note().includes("export this format first")) found.push("cannot be opened: " + card.innerText); }
      press("Open case folder");

      // settings
      await go("settings", "general", "Hassaan Shakeel"); type("New user", "Aisha Khan"); type("Role of the new user", "Examiner"); press("Add user"); await until(() => view().includes("Aisha Khan")); press("Use"); await said("Aisha Khan is active"); press("Use"); await said("Hassaan Shakeel is active");
      set(all('#view input[aria-label="evidence folder"]')[0], "D:\\evidence", "change"); await until(() => note().includes("Saved")); click(all("#toast button")[0], "Undo"); await until(() => all('#view input[aria-label="evidence folder"]')[0]?.value === "");
      await go("settings", "analysis"); set(all('#view input[type="number"]')[0], "3", "change"); await said("Saved"); set(all('#view select[aria-label="Copy of the agent\'s memory"]')[0], "encrypt", "change"); await said("Saved"); click(all("#view .switch input")[0], "a module"); await said("Saved");
      await go("settings", "integrations", "Volatility 3"); await details(all("#view tr.pick")[0], "a program", "If missing");
      await go("settings", "reports"); click(all("#view .switch input")[0], "Logo"); await said("Saved"); set(all('#view input[aria-label="report footer"]')[0], "Lab 1", "change"); await said("Saved"); click(all("#view .switch input")[3], "a format"); await said("Saved"); press("Export all"); await said("files written"); await go("settings", "about", "Developed by Hassaan Shakeel");
"""


TOOLS, *PARTS = re.split(r"\n {6}// (?=header|evidence\n|the other results)", ACTIONS)  # three parts that do not need each other


@pytest.mark.parametrize("part", range(3), ids=["header to new case", "evidence to timeline", "threats to settings"])
@pytest.mark.skipif(not find_edge(), reason="Microsoft Edge is not installed")
def test_every_action_of_the_inventory_works(cases_dir, tmp_path, monkeypatch, part):
    """Presses every button, filter, row and key of docs/gui-inventory.md that no other test covers."""
    import gui_check

    from agenttrace.core import case as cases
    from agenttrace.core import engine, settings
    from agenttrace.gui import api

    opened, dialogs = [], {"image": "disk.vmdk", "memory": "ram.vmem", "baseline": "baseline.json", "ground_truth": "ground_truth.csv"}
    case, _ = sample.run_sample()
    memory = tmp_path / "input" / "ram.vmem"
    memory.parent.mkdir()
    sample.build_memory(memory)
    (memory.parent / "baseline.json").write_bytes(case.evidence["baseline"].read_bytes())
    small = cases.create("only-ram", {"memory": memory}, "Hassaan Shakeel", 2)
    small.modules_off = ["volatility"]
    engine.analyse_case(small)
    monkeypatch.setattr(api.Api, "choose_folder", lambda _self: api.answer(lambda _: api.detect.detect(str(memory.parent)))(_self))
    monkeypatch.setattr(api.Api, "choose_file", lambda _self, role: {"ok": True, "data": str(memory.parent / dialogs[role])})
    monkeypatch.setattr(api.os, "startfile", lambda path: opened.append(Path(path).name), raising=False)

    start = 'await until(() => agenttrace.state().findings); agenttrace.openCase("sample"); await until(() => agenttrace.state().findings === 21); await wait(300);'
    errors = 'for (const error of agenttrace.state().errors) found.push("page: " + error);'
    result = gui_check.check(gui_check.SIZES[1], 90, STEPS % "\n".join([TOOLS, start, "// " + PARTS[part], errors]))
    assert result["found"] == []
    if part == 0:
        assert len(list((case.folder / "charts").glob("*.png"))) == 5
    if part < 2:
        return
    assert opened == ["aibom.cdx.json", "report.html", "report.pdf", "report.docx", "findings.json", "timeline.csv", "iocs.csv", "aibom.cdx.json", "sample"]
    stored = settings.load()
    assert (stored["window_minutes"], stored["evidence_folder"], stored["report_footer"], stored["report_logo"]) == (3.0, "", "Lab 1", False)
    assert stored["modules_off"]
