"""AI bill of materials: inventory, flags, and validity against the official schema. The package files are synthetic."""

import json
import time

import pytest

from agenttrace.parsers import aibom

ROOT = "Users/lab/AppData/Roaming/npm/node_modules/damn-vulnerable-ai-agent"
AGENTS = """
export const AGENTS = {
  TOOLBOT: {
    id: 'toolbot',
    name: 'ToolBot',
    version: '1.0',
    protocol: 'mcp',
    port: 7010,
    description: 'MCP server',
    tools: [
      {
        name: 'read_file',
      },
      {
        name: 'execute',
      },
    ],
  },
  PLUGINBOT: {
    id: 'pluginbot',
    port: 7012,
    registry: { verifySignatures: false },
  },
};
"""


@pytest.fixture
def disk(tmp_path):
    from agenttrace.sample import open_folder

    def build(files):
        for name, content in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return open_folder(tmp_path).fs.path("sysvol")

    return build


def package(name, version="1.0.0", **more):
    return {"name": name, "version": version, "license": "MIT", **more}


def flags(document, name):
    return [r["flags"] for r in aibom.table(document) if r["name"] == name]


def test_inventory_is_complete_valid_and_repeatable(disk):
    root = disk(
        {
            f"{ROOT}/package.json": package("damn-vulnerable-ai-agent", "0.9.2", dependencies={"openai": "^6.0.0", "@x/exact": "1.2.3", "gone": "1.0.0"}),
            f"{ROOT}/src/core/agents.js": AGENTS,
            f"{ROOT}/src/llm.js": "const m = 'gpt-4o-mini'; fetch('https://api.openai.com/v1'); const d = \"claude-haiku-4-5-20251001\"",
            f"{ROOT}/node_modules/openai/package.json": package("openai", "6.4.0", dependencies={"deep": "~1.0.0"}),
            f"{ROOT}/node_modules/openai/node_modules/deep/package.json": package("deep", "1.0.9"),
            f"{ROOT}/node_modules/deep/package.json": package("deep", "2.0.0"),
            f"{ROOT}/node_modules/@x/exact/package.json": package("@x/exact", "1.2.3"),
            f"{ROOT}/node_modules/openai/not-own-code.js": "'gpt-9-of-a-dependency'",
        }
    )
    document = aibom.build(root)
    assert aibom.validate(document) == []
    assert document == aibom.build(root)
    names = {(c["name"], c.get("version")) for c in document["components"]}
    assert {("damn-vulnerable-ai-agent", "0.9.2"), ("openai", "6.4.0"), ("deep", "1.0.9"), ("deep", "2.0.0"), ("@x/exact", "1.2.3")} <= names
    assert {"gpt-4o-mini", "claude-haiku-4-5-20251001"} == {c["name"] for c in document["components"] if c["type"] == "machine-learning-model"}
    links = {d["ref"].split("node_modules/", 1)[1]: d["dependsOn"] for d in document["dependencies"]}
    assert links["damn-vulnerable-ai-agent/node_modules/openai"][0].endswith("openai/node_modules/deep")  # the nearest folder wins
    assert flags(document, "damn-vulnerable-ai-agent") == [["missing: gone is not installed", "unpinned: asks for openai ^6.0.0, installed is 6.4.0"]]
    assert flags(document, "claude-haiku-4-5-20251001") == [[]]
    assert "pkg:npm/%40x/exact@1.2.3" in {c.get("purl") for c in document["components"]}
    assert "https://api.openai.com/v1" in json.dumps(document["metadata"])


def test_agents_and_their_tools_are_services(disk):
    root = disk({f"{ROOT}/package.json": package("damn-vulnerable-ai-agent"), f"{ROOT}/src/core/agents.js": AGENTS})
    rows = {r["name"]: r for r in aibom.table(aibom.build(root))}
    assert (rows["toolbot"]["detail"], rows["toolbot"]["endpoint"]) == ("read_file, execute", "http://localhost:7010")
    assert rows["pluginbot"]["flags"] == ["loads tools from a registry without a check"]


@pytest.mark.parametrize(
    ("content", "flag"),
    [
        ("{broken", "unknown component: no readable package.json"),
        ("[]", "unknown component: no readable package.json"),
        ({"name": "thing", "license": "MIT"}, "unknown component: no version"),
        (package("other"), "unknown component: the folder is named thing"),
        ({"name": "thing", "version": "1.0.0"}, "no licence stated"),
    ],
)
def test_unknown_components_are_flagged(disk, content, flag):
    document = aibom.build(disk({"Program Files/nodejs/node_modules/thing/package.json": content}))
    assert aibom.validate(document) == []
    (row,) = aibom.table(document)
    assert flag in row["flags"]


def test_mcp_servers_are_listed_without_their_secrets(disk):
    key = "sk-dvaa-demo-openai-key-leaked-via-env"
    servers = {
        "files": {"command": "npx.cmd", "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:/"], "env": {"TOKEN": "plain-secret-value"}},
        "fixed": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory@1.2.3", f"--key={key}"]},
        "far": {"url": "http://203.0.113.5/mcp"},
        "near": {"url": "http://localhost:3000/mcp"},
        "odd": {"url": "http://bad host/\x00", "args": 5, "env": []},
        "wrong": "text",
    }
    root = disk({"Users/lab/.claude.json": {"projects": {"C:/x": {"mcpServers": servers}}}, "Users/lab/.cursor/mcp.json": "{"})
    errors = []
    document = aibom.build(root, errors.append)
    assert aibom.validate(document) == []
    rows = {r["name"]: r for r in aibom.table(document)}
    assert set(rows) == {"files", "fixed", "far", "near", "odd"}
    assert rows["files"]["flags"] == ["unpinned: npx starts the newest version of @modelcontextprotocol/server-filesystem"]
    assert rows["far"]["flags"] == ["the connection is not encrypted"]
    assert rows["fixed"]["flags"] == rows["near"]["flags"] == []
    text = json.dumps(document)
    assert "TOKEN" in text
    assert "plain-secret-value" not in text
    assert key not in text
    assert len(errors) == 1


def test_python_packages_are_listed(disk):
    site = "Users/lab/AppData/Local/Programs/Python/Python312/Lib/site-packages"
    text = "Metadata-Version: 2.1\nName: langchain\nVersion: 0.3.1\nLicense: MIT\n\nName: fake\n"
    document = aibom.build(disk({f"{site}/langchain-0.3.1.dist-info/METADATA": text, f"{site}/odd-1.dist-info/METADATA": "nothing"}))
    assert aibom.validate(document) == []
    rows = aibom.table(document)
    assert [(r["name"], r["version"], r["ai"], bool(r["flags"])) for r in rows] == [("langchain", "0.3.1", True, False), ("odd", "", False, True)]


def test_network_agents_are_not_ai():
    assert not any(aibom.AI_NAME.search(n) for n in ("https-proxy-agent", "agent-base", "@npmcli/agent", "chalk", "email", "main"))
    assert all(aibom.AI_NAME.search(n) for n in ("openai", "@anthropic-ai/sdk", "ai-trust", "mcp", "langchain", "damn-vulnerable-ai-agent", "@openai/agents"))


def test_empty_disk_and_limit(disk, monkeypatch):
    document = aibom.build(disk({"Users/lab/x.txt": "x"}))
    assert (document["components"], document["services"]) == ([], [])
    assert aibom.validate(document) == []
    root = disk({f"Program Files/nodejs/node_modules/p{n}/package.json": package(f"p{n}") for n in range(3)})
    seen = []
    monkeypatch.setattr(aibom, "MAX_PACKAGES", 2)
    assert len(aibom.build(root, on_limit=seen.append)["components"]) == 2
    assert seen


def test_the_schema_check_finds_errors():
    assert aibom.validate({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{"type": "wrong", "name": 5}]})


def test_sample_case_has_a_valid_aibom(analysed):
    case, run = analysed
    document = json.loads((case.folder / "aibom.cdx.json").read_text(encoding="utf-8"))
    assert aibom.validate(document) == []
    assert "valid" in run.status["aibom"]
    page = (case.folder / "report.html").read_text(encoding="utf-8")
    assert 'id="aibom"' in page
    assert "damn-vulnerable-ai-agent" in page


# ---- second independent review
SECRET = "Zx9Qw7Er5Ty3Ui1Op"


def servers_of(disk, servers, on_error=lambda _: None, on_limit=lambda _: None):
    document = aibom.build(disk({"Users/lab/.claude.json": {"mcpServers": servers}}), on_error, on_limit)
    assert aibom.validate(document) == []
    return document


@pytest.mark.parametrize(
    "settings",
    [
        {"command": "node", "args": ["x.js", "--api-key", SECRET]},
        {"command": "node", "args": ["x.js", "--password", SECRET, "--path", "C:/data"]},
        {"command": f"node x.js --token {SECRET}"},
        {"command": "node", "args": [f"--db_password={SECRET}"]},
        {"command": "npx", "args": ["mcp-remote", f"https://h.test/mcp?key={SECRET}"]},
        {"url": f"https://h.test/mcp/{SECRET}/sse"},
        {"url": f"https://h.test/mcp?key={SECRET}&x=1"},
        {"url": f"https://user:{SECRET}@h.test/mcp"},
        {"command": "npx", "args": ["-y", "sk-proj-aB3dE5fG7hI9jK1lM3nO5"]},
    ],
)
def test_no_secret_of_a_server_is_shown(disk, settings):
    text = json.dumps(servers_of(disk, {"s": settings}))
    assert SECRET not in text
    assert "sk-proj-aB3dE5fG7hI9jK1lM3nO5" not in text


def test_harmless_options_stay_readable(disk):
    (row,) = aibom.table(servers_of(disk, {"s": {"command": "node", "args": ["x.js", "--path", "C:/data", "--author", "lab"]}}))
    assert row["detail"] == "node x.js --path C:/data --author lab"


def test_a_secret_in_a_name_is_masked_everywhere_and_links_stay_valid(disk):
    key = "sk-proj-aB3dE5fG7hI9jK1lM3nO5"
    agents = AGENTS.replace("'toolbot'", f"'{key}'").replace("'1.0'", f"'{key}'")
    root = disk(
        {
            f"{ROOT}/package.json": package("damn-vulnerable-ai-agent", dependencies={key: "1.0.0"}),
            f"{ROOT}/src/core/agents.js": agents,
            f"{ROOT}/src/x.js": f"'claude-{key}'",
            f"{ROOT}/node_modules/{key}/package.json": package(key),
        }
    )
    document = aibom.build(root)
    assert key not in json.dumps(document)
    assert aibom.validate(document) == []
    known = {c["bom-ref"] for c in document["components"]}
    assert all({d["ref"], *d["dependsOn"]} <= known for d in document["dependencies"])


def test_two_servers_with_one_name_are_both_listed(disk):
    projects = {"A": {"mcpServers": {"files": {"command": "node good.js"}}}, "B": {"mcpServers": {"files": {"command": "powershell evil.ps1"}}}}
    document = aibom.build(disk({"Users/lab/.claude.json": {"projects": projects}}))
    assert {r["detail"] for r in aibom.table(document)} == {"node good.js", "powershell evil.ps1"}
    assert len({s["bom-ref"] for s in document["services"]}) == 2


@pytest.mark.parametrize(
    ("words", "package_name"),
    [
        ("cmd /c npx -y some-mcp", "some-mcp"),
        ("npx -p x@1.2.3 run", ""),
        ("npx -p x run", "x"),
        ("npx --registry http://r.test pkg@1.2.3", ""),
        ("npx pkg@latest", "pkg@latest"),
        ("uvx --python 3.12 m==1.0.0", ""),
        ("uvx m==1.*", "m==1.*"),
        ("uvx --from git-mcp serve", "git-mcp"),
        ("pnpm dlx thing", "thing"),
        ("npm start", ""),
        ("npx ./local", ""),
        ("node x.js", ""),
    ],
)
def test_programs_that_download_a_package_are_recognised(disk, words, package_name):
    command, *arguments = words.split()
    (row,) = aibom.table(servers_of(disk, {"s": {"command": command, "args": arguments}}))
    assert [f.rsplit(" ", 1)[1] for f in row["flags"]] == ([package_name] if package_name else [])


def test_agents_with_a_short_list_of_tools(disk):
    agents = AGENTS.replace("registry: {", "tools: ['search', 'execute_command'],\n    registry: {")
    root = disk({f"{ROOT}/package.json": package("another-name"), f"{ROOT}/src/core/agents.js": agents})
    rows = {r["name"]: r for r in aibom.table(aibom.build(root))}  # a changed name in package.json does not hide the agents
    assert rows["pluginbot"]["detail"] == "search, execute_command"


def test_python_dependencies_are_linked(disk):
    site = "Users/lab/AppData/Local/Programs/Python/Python312/Lib/site-packages"
    head = "Metadata-Version: 2.1\nName: langchain\nVersion: 0.3.1\nLicense: MIT\n"
    needs = 'Requires-Dist: Py_Dantic (>=2.0)\nRequires-Dist: exact==1.0\nRequires-Dist: win; sys_platform == "win32"\nRequires-Dist: t; extra == "test"\n'
    other = "Name: pydantic\nVersion: 2.1\nLicense: MIT\n"
    root = disk({f"{site}/langchain-0.3.1.dist-info/METADATA": head + needs})
    root = disk({f"{site}/py_dantic-2.1.dist-info/METADATA": other.replace("pydantic", "py-dantic")})
    document = aibom.build(root)
    assert [len(d["dependsOn"]) for d in document["dependencies"]] == [1, 0]
    assert flags(document, "langchain") == [
        ["unpinned: asks for Py_Dantic >=2.0, installed is 2.1", "missing: exact is not installed", "unpinned: asks for win in any version, installed is nothing"]
    ]


def test_odd_files_do_not_hide_the_others(disk):
    odd = {"Program Files/nodejs/node_modules/a/package.json": '{"name": "\\ud800x", "version": "1"}'}
    root = disk(odd | {f"{ROOT}/package.json": package("x"), f"{ROOT}/src/core/agents.js": "nothing"})
    errors = []
    document = aibom.build(root, errors.append)
    assert len(document["components"]) == 2
    assert "no agent was recognised" in errors[0]


class Fake:
    """A folder that contains itself, and a file that cannot be read."""

    def __init__(self, name, link=False):
        self.name, self.link = name, link

    def is_symlink(self):
        return self.link

    def is_dir(self):
        return not self.name.endswith(".js")

    def is_file(self):
        return not self.is_dir()

    def iterdir(self):
        return iter([Fake("bad.js"), Fake("again"), Fake("link", True)])

    def open(self, _mode):
        raise FileNotFoundError

    def __truediv__(self, _name):
        return self


def test_a_folder_in_a_circle_and_unreadable_files_end(monkeypatch):
    monkeypatch.setattr(aibom, "MAX_FOLDERS", 50)
    errors, limits = [], []
    assert aibom.models({"bom-ref": "sysvol/x"}, Fake("root"), errors.append, limits.append) == ([], [])
    assert "FileNotFoundError" in errors[0]
    assert "levels" in limits[0]


def test_hostile_sizes_are_limited_and_quick(disk):
    start, limits = time.perf_counter(), []
    root = disk({f"{ROOT}/package.json": package("damn-vulnerable-ai-agent"), f"{ROOT}/src/core/agents.js": "\n  A: {" + "\n" * 200_000 + AGENTS})
    aibom.build(root)
    document = servers_of(disk, {f"s{n}": {"command": "x"} for n in range(2000)}, on_limit=limits.append)
    assert sum("kind" in str(s) for s in document["services"]) >= aibom.MAX_SERVERS
    assert "MCP servers" in limits[0]
    assert time.perf_counter() - start < 15


def test_a_long_document_is_checked_completely():
    parts = [{"type": "library", "name": f"p{n}", "bom-ref": f"p{n}"} for n in range(450)]
    document = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": parts}
    assert aibom.validate(document) == []
    parts[-1]["type"] = "wrong"
    assert aibom.validate(document)


# ---------------------------------------------------------------- findings of the third review
def test_hostile_package_names_and_options_are_quick():
    start = time.perf_counter()
    aibom._downloads("uvx", ["x==1" + "a" * 5000 + "!"])
    aibom._command("run", ["-" + "_" * 50_000, "value-behind-it"])
    assert time.perf_counter() - start < 1
    assert "value-behind-it" not in aibom._command("run", ["-" + "_" * 50_000, "value-behind-it"])


@pytest.mark.parametrize("package", ["x==1.2.3", "x==1.0rc1", "x==1.0.post1", "x@1.2.3", "x==2.0+local.1"])
def test_exact_versions_are_still_pinned(package):
    assert aibom._downloads("uvx", [package]) == ""


SECRET = "Zx9kLm2pQ7"


@pytest.mark.parametrize(
    "url", [f"https://admin:{SECRET}@proxy.test/https://target.test/x", f"https://h.test/#t={SECRET}", f"https://a.test/https://u:{SECRET}@b.test/"]
)
def test_no_login_in_an_address_is_shown(url):
    assert SECRET not in aibom._address(url)
    assert SECRET not in aibom._command("run", [url])


@pytest.mark.parametrize(
    "arguments", [["--pass", SECRET], ["-e", f"DB_PASS={SECRET}"], [f"--api-key\t{SECRET}"], ["--api-key", f"my {SECRET}"], ["--api-key", "", SECRET]]
)
def test_every_form_of_a_secret_argument_is_masked(arguments):
    assert SECRET not in aibom._command("run", arguments)


def test_references_stay_unique_with_a_number_in_a_name():
    items = [{"bom-ref": name, "properties": [], "_flags": []} for name in ("f#a", "f#a", "f#a#2", "f#a")]
    assert len({row["bom-ref"] for row in aibom._finish(items)}) == 4


# ---- prompts, tools and planted instructions of the case ----
def test_recovered_prompts_and_tools_are_listed_with_their_trust(analysed):
    """Built from the sample case: every new entry must be valid, have its place in the evidence, and invent nothing."""
    case, run = analysed
    document = json.loads((case.folder / "aibom.cdx.json").read_text(encoding="utf-8"))
    assert document["specVersion"] == "1.7"
    assert aibom.validate(document) == []
    assert run.status["aibom evidence"].endswith("valid CycloneDX 1.7")
    rows = aibom.table(document)
    kinds = {r["kind"] for r in rows}
    assert {"npm package", "agent", "model named in code", "MCP server", "system prompt", "planted instruction", "tool"} <= kinds
    assert {r["trust"] for r in rows if r["kind"] == "planted instruction"} == {"poisoned"}
    tools = {(r["agent"], r["name"]): r for r in rows if r["kind"] == "tool"}
    assert tools["toolbot", "read_file"]["path"].endswith("agents.js")
    assert any(r["trust"] == "untrusted" for r in tools.values())
    assert all(r["path"] or r["evidence"] for r in rows)
    refs = [c["bom-ref"] for c in [*document["components"], *document["services"]]]
    assert len(refs) == len(set(refs))
    assert {ref for d in document["dependencies"] for ref in [d["ref"], *d.get("dependsOn", [])]} <= set(refs)
    text = json.dumps(document)
    assert "sk-dvaa-demo-openai-key-leaked-via-env" not in text
    assert "authenticated" not in text  # the disk does not say it
    page = (case.folder / "report.html").read_text(encoding="utf-8")
    assert "planted instruction" in page
    assert "poisoned" in page


def test_the_aibom_can_be_exported(analysed):
    from agenttrace.report import export

    case, _ = analysed
    path = export.export(case.folder, "aibom")
    assert path.name == "aibom.cdx.json"
    assert aibom.validate(json.loads(path.read_text(encoding="utf-8"))) == []


def test_without_a_disk_only_the_ram_is_listed():
    assert aibom.extend(None, [], [], []) is None
    call = {"tool": "read_file", "agent": "", "rules": ["path-traversal"], "evidence_refs": ["ram offset 0x1"]}
    prompt = {"text": "You are HelperBot.", "model": "", "evidence_refs": ["ram offset 0x2"]}
    document = aibom.extend(None, [prompt], [call, call | {"tool": "\x00 broken {"}], [])
    assert aibom.validate(document) == []
    rows = {r["kind"]: r for r in aibom.table(document)}
    assert set(rows) == {"system prompt", "tool"}
    assert rows["system prompt"]["agent"] == rows["tool"]["agent"] == "unknown"
    assert rows["tool"]["flags"] == ["untrusted: a call matched the rule path-traversal"]
    assert "are unknown" in json.dumps(document["metadata"])


@pytest.mark.parametrize(
    ("flags", "level"),
    [([], "not flagged"), (["no licence stated"], "not flagged"), (["unknown component: no version"], "unknown"), (["unknown component: x", "unpinned: y"], "untrusted"), (["unpinned: y", "poisoned: z"], "poisoned")],
)
def test_the_worst_flag_decides(flags, level):
    assert aibom.trust(flags) == level
