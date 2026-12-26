"""The input of a case: VMware disk chains, RAM and state files, the input folder, new cases, and the users. All files are synthetic."""

import json

import pytest
from typer.testing import CliRunner

from agenttrace import cli, sample
from agenttrace.core import case as cases
from agenttrace.core import detect, engine, integrity, settings, users, vmware
from agenttrace.gui.api import Api

VMSD = """.encoding = "windows-1252"
snapshot.current = "2"
snapshot0.uid = "1"
snapshot0.filename = "Win 10-Snapshot1.vmsn"
snapshot0.disk0.fileName = "Win 10.vmdk"
snapshot1.uid = "2"
snapshot1.filename = "Win 10-Snapshot2.vmsn"
snapshot1.displayName = "after attack"
snapshot1.createTimeHigh = "418638"
snapshot1.createTimeLow = "-61733144"
snapshot1.disk0.fileName = "Win 10-000001.vmdk"
"""


def descriptor(folder, name, cid, parent_cid=vmware.NO_PARENT, parent="", parts=2):
    """Write a split disk: the text descriptor and its parts."""
    stem = name.removesuffix(".vmdk")
    names = [f"{stem}-s{n:03}.vmdk" for n in range(1, parts + 1)]
    lines = ["# Disk DescriptorFile", "version=1", f"CID={cid}", f"parentCID={parent_cid}", 'createType="twoGbMaxExtentSparse"']
    lines += [f'parentFileNameHint="{parent}"'] if parent else []
    lines += [f'RW 8323072 SPARSE "{n}"' for n in names]
    (folder / name).write_text("\r\n".join(lines) + "\r\n", encoding="utf-8", newline="")
    for n in names:
        (folder / n).write_bytes(b"KDMV" + bytes(100) + n.encode())
    return folder / name


@pytest.fixture
def vm(tmp_path):
    """An input folder as it is copied from VMware after a snapshot."""
    folder = tmp_path / "input"
    folder.mkdir()
    descriptor(folder, "Win 10.vmdk", "aaaa0001")
    descriptor(folder, "Win 10-000001.vmdk", "aaaa0002", "aaaa0001", "Win 10.vmdk")
    sample.build_memory(folder / "Win 10-Snapshot2.vmem")
    (folder / "Win 10-Snapshot2.vmsn").write_bytes(b"state")
    sample.build_baseline(folder / "baseline.json")
    sample.build_ground_truth(folder / "ground_truth.csv")
    return folder


def names(paths):
    return [p.name for p in paths]


# ---- disk chain ----
def test_the_chain_follows_parts_in_order_and_parents(vm):
    assert names(vmware.chain(vm / "Win 10-000001.vmdk")) == [
        "Win 10-000001.vmdk", "Win 10-000001-s001.vmdk", "Win 10-000001-s002.vmdk", "Win 10.vmdk", "Win 10-s001.vmdk", "Win 10-s002.vmdk",
    ]  # fmt: skip


@pytest.mark.parametrize("gone", ["Win 10-000001-s002.vmdk", "Win 10-s001.vmdk", "Win 10.vmdk"])
def test_a_missing_part_or_parent_is_named(vm, gone):
    (vm / gone).unlink()
    with pytest.raises(vmware.DiskChainError, match=f"Missing in .*{gone}"):
        vmware.chain(vm / "Win 10-000001.vmdk")


def test_wrong_parents_are_refused(vm):
    descriptor(vm, "Win 10.vmdk", "bbbb0009")
    with pytest.raises(vmware.DiskChainError, match="not the right parent.*bbbb0009.*aaaa0001"):
        vmware.chain(vm / "Win 10-000001.vmdk")
    descriptor(vm, "Win 10.vmdk", "aaaa0001", "aaaa0002", "Win 10-000001.vmdk")
    with pytest.raises(vmware.DiskChainError, match="already part of the chain"):
        vmware.chain(vm / "Win 10-000001.vmdk")


def test_a_parent_on_a_network_is_never_opened(vm):
    descriptor(vm, "x.vmdk", "1", "2", r"\\203.0.113.9\share\parent.vmdk")
    with pytest.raises(vmware.DiskChainError, match="parent.vmdk"):
        vmware.chain(vm / "x.vmdk")


def test_a_part_is_not_the_disk(vm):
    with pytest.raises(vmware.DiskChainError, match="only one part of a split disk: choose Win 10-000001.vmdk"):
        vmware.chain(vm / "Win 10-000001-s001.vmdk")
    (vm / "Win 10-000001.vmdk").unlink()
    with pytest.raises(vmware.DiskChainError, match="Missing disk descriptor 'Win 10-000001.vmdk' . copy it from the VM folder"):
        vmware.chain(vm / "Win 10-000001-s001.vmdk")


def test_a_disk_in_one_file_names_its_parent_inside(tmp_path):
    text = b'# Disk DescriptorFile\nCID=5\nparentCID=6\nparentFileNameHint="base.vmdk"\nRW 1 SPARSE "old name.vmdk"\n'
    header = b"KDMV" + bytes(24) + (1).to_bytes(8, "little") + (1).to_bytes(8, "little")
    (tmp_path / "one.vmdk").write_bytes(header.ljust(512, b"\0") + text.ljust(512, b"\0"))
    with pytest.raises(vmware.DiskChainError, match="base.vmdk"):
        vmware.chain(tmp_path / "one.vmdk")
    (tmp_path / "raw.vmdk").write_bytes(bytes(1000))
    assert vmware.chain(tmp_path / "raw.vmdk") == []


# ---- integrity ----
def test_only_the_files_of_the_snapshot_are_hashed(vm):
    """Regression: the running VM changes its newest disk, so the check of a finished snapshot always failed."""
    live = descriptor(vm, "Win 10-000002.vmdk", "aaaa0003", "aaaa0002", "Win 10-000001.vmdk")
    files = integrity.evidence_files(vm / "Win 10-000001.vmdk", vm / "Win 10-Snapshot2.vmem")
    assert len(files) == 8
    assert live not in files
    assert vm / "Win 10-Snapshot2.vmsn" in files


@pytest.mark.parametrize("header", ['"Hash","File"', '"File","SHA256"', '"Algorithm","Hash","Path"'])
def test_hashes_of_powershell_are_read(tmp_path, header):
    """Regression: "Hash","File" gave KeyError: 'file', and no case could be created."""
    values = {"Hash": "AB" * 32, "SHA256": "AB" * 32, "File": "a b.vmdk", "Path": r"E:\capture\a b.vmdk", "Algorithm": "SHA256"}
    row = ",".join(f'"{values[c]}"' for c in header.replace('"', "").split(","))
    (tmp_path / "hashes.csv").write_text(f"{header}\n{row}\n", encoding="utf-8-sig")
    assert integrity.read_recorded_hashes(tmp_path) == {"a b.vmdk": "ab" * 32}


def test_an_unknown_hash_list_is_named(tmp_path):
    (tmp_path / "hashes.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"hashes\.csv needs a column file"):
        integrity.read_recorded_hashes(tmp_path)


def test_a_case_of_an_older_version_can_still_be_checked(vm, cases_dir):
    case = cases.create("old", {"image": vm / "Win 10-000001.vmdk"})
    integrity.Custody(case.folder, integrity.folder_files(vm / "Win 10-000001.vmdk")).before()
    case.custody().before()


# ---- input folder ----
def test_the_input_folder_gives_one_of_each(vm):
    found = detect.load_folder(vm)
    assert {role: path.name for role, path in found.items()} == {
        "image": "Win 10-000001.vmdk", "memory": "Win 10-Snapshot2.vmem", "baseline": "baseline.json", "ground_truth": "ground_truth.csv",
    }  # fmt: skip


@pytest.mark.parametrize(
    ("gone", "message"),
    [
        ("*.vmem", "Win 10-Snapshot2.vmsn is only the snapshot STATE file, not RAM"),
        ("*.vmdk", "No .vmdk disk found"),
        ("baseline.json", "No baseline found"),
        ("ground_truth.csv", "No ground truth found"),
        ("Win 10-s002.vmdk", "Win 10-s002.vmdk"),
        ("Win 10*0001.vmdk", "Win 10-000001.vmdk"),
    ],
)
def test_a_missing_item_is_named(vm, gone, message):
    if gone.startswith("Win 10*"):  # only parts are left
        (vm / "Win 10.vmdk").unlink()
    for path in vm.glob(gone):
        path.unlink()
    with pytest.raises(ValueError, match="not complete") as caught:
        detect.load_folder(vm)
    assert message in str(caught.value)


def test_two_of_a_kind_are_never_guessed(vm):
    descriptor(vm, "other.vmdk", "cccc0001")
    (vm / "second.vmem").write_bytes(b"x")
    (vm / "clean state.json").write_bytes((vm / "baseline.json").read_bytes())
    (vm / "attacks.json").write_text('[{"attack_id": "A1"}]', encoding="utf-8")
    problems = detect.detect(str(vm))["problems"]
    assert problems["image"] == "2 disk descriptors found, keep one: other.vmdk, Win 10-000001.vmdk"
    assert problems["memory"].startswith("2 RAM files found, keep one")
    assert problems["baseline"] == "2 baseline files found, keep one: baseline.json, clean state.json"
    assert problems["ground_truth"].startswith("2 ground truth files found")


def test_disk_and_ram_of_a_vm_folder_come_from_the_same_snapshot(vm):
    descriptor(vm, "Win 10-000002.vmdk", "aaaa0003", "aaaa0002", "Win 10-000001.vmdk")
    (vm / "Win 10-Snapshot1.vmem").write_bytes(b"older")
    (vm / "Win 10.vmx").write_text('nvme0:0.fileName = "Win 10-000002.vmdk"\n', encoding="utf-8")
    (vm / "Win 10.vmsd").write_text(VMSD, encoding="utf-8")
    found = detect.load_folder(vm)
    assert (found["image"].name, found["memory"].name) == ("Win 10-000001.vmdk", "Win 10-Snapshot2.vmem")
    text = vmware.describe(found["memory"], found["image"])
    assert 'snapshot "after attack", taken 2026-12-23T15:45:5' in text
    assert "WARNING" not in text
    assert "WARNING: the disk of this snapshot is Win 10-000001.vmdk" in vmware.describe(found["memory"], vm / "Win 10-000002.vmdk")


def test_a_chosen_part_leads_to_its_descriptor_and_a_state_file_is_refused(vm):
    assert detect.detect(str(vm / "Win 10-000001-s002.vmdk"))["files"]["image"].endswith("Win 10-000001.vmdk")
    refused = detect.detect(str(vm / "Win 10-Snapshot2.vmsn"))["problems"]["memory"]
    assert "That's the snapshot STATE file, not RAM \u2014 select the .vmem (memory) file." in refused
    for place in (vm, vm / "Win 10-000001-s001.vmdk", vm / "Win 10-000001.vmdk"):
        assert detect.resolve("image", place) == vm / "Win 10-000001.vmdk"
    assert detect.resolve("memory", vm / "Win 10-Snapshot2.vmem").name == "Win 10-Snapshot2.vmem"
    (vm / "Win 10-000001-s002.vmdk").unlink()
    with pytest.raises(ValueError, match="Win 10-000001-s002.vmdk .part of Win 10-000001.vmdk.*Copy the missing files"):
        detect.resolve("image", vm / "Win 10-000001-s001.vmdk")


def test_ground_truth_can_be_json(vm, rules):
    from agenttrace.eval import ground_truth

    wanted = ground_truth.load_ground_truth(vm / "ground_truth.csv", rules)
    rows = ground_truth._rows(vm / "ground_truth.csv")
    rows[4]["technique"] = rows[4]["technique"].split(";")
    path = vm / "attacks of today.json"
    (vm / "ground_truth.csv").unlink()
    path.write_text(json.dumps({"attacks": rows}), encoding="utf-8")
    assert detect.load_folder(vm)["ground_truth"] == path
    assert ground_truth.load_ground_truth(path, rules) == wanted
    path.write_text('[{"attack_id": "A1"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="attack 1: no field start_time_utc"):
        ground_truth.load_ground_truth(path, rules)


# ---- preflight ----
def states(result):
    return {item["role"]: item["state"] for item in result["items"]}


def test_preflight_of_only_parts_and_a_state_file(tmp_path, cases_dir):
    """The folder of the real case: s001 to s006 and the .vmsn, nothing else."""
    for number in range(1, 7):
        (tmp_path / f"Windows 10-000001-s{number:03}.vmdk").write_bytes(b"KDMV")
    (tmp_path / "Windows 10-Snapshot2.vmsn").write_bytes(b"state")
    run = CliRunner().invoke(cli.app, ["preflight", str(tmp_path)])
    assert run.exit_code == 1, run.output
    for text in (
        "[MISSING] disk", "Missing disk descriptor 'Windows 10-000001.vmdk' \u2014 copy it from the VM folder, next to the .vmx",
        "[MISSING] RAM image", "No .vmem found \u2014 copy Windows 10-Snapshot2.vmem from the VM folder", "suspend the VM to generate one",
        "[MISSING] baseline", "[MISSING] ground truth", "NOT COMPLETE",
    ):  # fmt: skip
        assert text in run.output
    assert not cases_dir.exists() or not any(cases_dir.iterdir())


def test_preflight_of_a_complete_folder(vm):
    run = CliRunner().invoke(cli.app, ["preflight", str(vm)])
    assert run.exit_code == 0, run.output
    assert run.output.count("[PRESENT]") == 4
    assert "complete: 2 descriptors and 4 parts, with its parent Win 10.vmdk" in run.output


def test_preflight_names_a_wrong_choice_and_a_missing_parent(vm):
    result = detect.preflight("", {"image": str(vm / "Win 10-000001-s001.vmdk"), "memory": str(vm / "Win 10-Snapshot2.vmsn")})
    assert states(result) == {"image": "PRESENT", "memory": "WRONG", "baseline": "MISSING", "ground_truth": "MISSING"}
    assert (result["ready"], result["usable"]) == (False, False)
    assert result["files"]["image"].endswith("Win 10-000001.vmdk")
    (vm / "Win 10.vmdk").unlink()
    result = detect.preflight(str(vm))
    assert states(result)["image"] == "WRONG"
    assert "Win 10.vmdk (parent of Win 10-000001.vmdk)" in result["items"][0]["text"]
    fixed = detect.preflight(str(vm), {"image": None, "memory": f'"{vm / "Win 10-Snapshot2.vmem"}"'})
    assert states(fixed)["memory"] == "PRESENT"


@pytest.mark.parametrize(
    ("role", "name", "message"),
    [
        ("image", "Win 10-Snapshot2.vmem", "disk: Win 10-Snapshot2.vmem is a RAM image file. Select the .vmdk disk descriptor"),
        ("memory", "Win 10.vmdk", "RAM image: Win 10.vmdk is a disk file. Select the .vmem"),
        ("memory", "notes.txt", "RAM image: notes.txt is not a RAM file"),
        ("baseline", "ground_truth.csv", "baseline: ground_truth.csv is a ground truth file"),
        ("ground_truth", "baseline.json", "ground truth: baseline.json is a baseline file"),
    ],
)
def test_a_file_in_the_wrong_field_is_named(vm, cases_dir, role, name, message):
    (vm / "notes.txt").write_text("x", encoding="utf-8")
    assert message in Api().register_case("w", {role: str(vm / name)})["error"]
    assert detect.preflight("", {role: str(vm / name)})["usable"] is False
    assert not (cases_dir / "w").exists()


# ---- new case ----
def finish(api):
    import time

    for _ in range(600):
        if not (job := api.job()["data"])["running"]:
            return job
        time.sleep(0.05)
    raise TimeoutError(job)


def test_a_failed_creation_leaves_nothing_and_the_name_stays_free(vm, cases_dir):
    """Regression: case.json was written before the evidence was checked, and the next try got another name than the page showed."""
    api, good = Api(), {"image": str(vm / "Win 10-000001-s002.vmdk"), "memory": str(vm / "Win 10-Snapshot2.vmem")}  # a part leads to its disk
    lost = vm / "lost-s001.vmdk"
    lost.write_bytes(b"KDMV")
    for wrong, message in (
        ({"image": str(lost)}, "Missing disk descriptor 'lost.vmdk'"),
        ({"memory": str(vm / "Win 10-Snapshot2.vmsn")}, "not RAM \u2014 select the .vmem (memory) file. Here it is Win 10-Snapshot2.vmem"),
        ({"memory": str(vm / "none.vmem")}, "RAM image: file not found"),
    ):
        reply = api.register_case("test", good | wrong)
        assert not reply["ok"]
        assert message in reply["error"]
        assert not (cases_dir / "test").exists()
    (cases_dir / "test").mkdir(parents=True)  # left over from an older version
    (cases_dir / "test" / "case.json").write_text('{"name": "test"}', encoding="utf-8")
    assert api.register_case(" test ", good)["ok"]
    job = finish(api)
    assert (job["error"], job["case"], len(job["result"]["files"])) == ("", "test", 8)
    assert [c["name"] for c in cases.list_cases()] == ["test"]
    assert cases.load("test").evidence["image"].name == "Win 10-000001.vmdk"
    assert "already exists" in api.register_case("test", good)["error"]


def test_the_name_error_says_what_is_wrong():
    with pytest.raises(ValueError, match="it contains ' '"):
        cases.folder_of("my case")


def test_command_line_takes_the_input_folder(vm, cases_dir):
    (vm / "hashes.csv").write_text(f'"Hash","File"\n"{integrity.sha256(vm / "Win 10.vmdk").upper()}","Win 10.vmdk"\n', encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["case", "new", "--name", "c1", "--input", str(vm)])
    assert result.exit_code == 0, result.output
    assert "Win 10-s002.vmdk" in result.output
    assert "Win 10.vmdk sha256" in (cases_dir / "c1" / "custody.log").read_text(encoding="utf-8")
    (vm / "Win 10-Snapshot2.vmem").unlink()
    result = CliRunner().invoke(cli.app, ["case", "new", "--name", "c2", "--input", str(vm)])
    assert result.exit_code == 2
    assert "No .vmem found" in result.output
    assert not (cases_dir / "c2").exists()


def test_the_whole_analysis_runs_on_a_snapshot(vm, cases_dir):
    (vm / "Win 10.vmsd").write_text(VMSD, encoding="utf-8")
    sample.build_disk(vm / "disk")  # what dissect would show of the disk
    case = cases.create("snap", detect.load_folder(vm))
    active = sample._patches(vm)
    try:
        for item in active:
            item.start()
        run = engine.analyse_case(case)
    finally:
        for item in active:
            item.stop()
    assert [f"{n}: {s}" for n, s in run.status.items() if s.startswith("FAILED")] == []
    assert run.status["snapshot"].startswith('OK: snapshot "after attack"')
    assert run.evaluation["counts"]["detected"] >= 5
    assert "after attack" in (case.folder / "findings.json").read_text(encoding="utf-8")
    assert (case.folder / "report.html").stat().st_size > 10_000
    assert integrity.recheck(case.folder) == len(case.files)
    (vm / "Win 10-s001.vmdk").unlink()
    with pytest.raises(integrity.IntegrityError, match="missing: Win 10-s001.vmdk"):
        cases.load("snap").custody().before()


# ---- users ----
def test_three_users_are_added_and_listed(cases_dir):
    for name in ("Aisha Khan", "Bilal Ahmed", "Aisha Khan Jr"):
        assert Api().add_user(name, "Examiner")["ok"], name
    rows = Api().users()["data"]
    assert [r["name"] for r in rows] == ["Hassaan Shakeel", "Aisha Khan", "Bilal Ahmed", "Aisha Khan Jr"]
    assert [r["active"] for r in rows] == [True, False, False, False]
    assert rows[0]["role"] == users.NO_ROLE  # never invented


@pytest.mark.parametrize("same", ["Aisha Khan", "  aisha   KHAN ", "Aisha\u00a0Khan"])
def test_only_a_real_duplicate_is_refused(cases_dir, same):
    users.add("Aisha Khan")
    before = users._file().read_bytes()
    assert Api().add_user(same)["error"] == "the user Aisha Khan already exists"
    assert users._file().read_bytes() == before


def test_an_empty_name_and_a_damaged_list_are_clear_errors(cases_dir):
    assert "enter the name" in Api().add_user("  ")["error"]
    users._file().write_text("{broken", encoding="utf-8")
    assert "is damaged and was not changed" in Api().add_user("Somebody")["error"]
    assert users._file().read_text(encoding="utf-8") == "{broken"


def test_the_active_user_signs_cases_and_custody(vm, cases_dir):
    run = CliRunner().invoke
    assert run(cli.app, ["user", "add", "Aisha Khan", "--role", "Lead"]).exit_code == 0
    assert run(cli.app, ["user", "add", "aisha khan"]).exit_code == 2
    assert run(cli.app, ["user", "select", "nobody"]).exit_code == 2
    assert run(cli.app, ["user", "select", "AISHA khan"]).exit_code == 0
    assert "* Aisha Khan" in run(cli.app, ["user", "list"]).output
    assert settings.load()["investigator"] == "Aisha Khan"
    assert run(cli.app, ["case", "new", "--name", "u1", "--mem", str(vm / "Win 10-Snapshot2.vmem")]).exit_code == 0
    assert run(cli.app, ["verify", "--case", "u1"]).exit_code == 0
    log = (cases_dir / "u1" / "custody.log").read_text(encoding="utf-8")
    assert "REGISTER case=u1 investigator=Aisha Khan" in log
    assert "files unchanged user=Aisha Khan" in log
    assert cases.load("u1").investigator == "Aisha Khan"
