"""Checking a fixed gRPC tree with --fixed: the attack fields must reach the server.

With --fixed the checker encodes steps and decodes replies by the schema of the vulnerable variant, so a
mass-assignment field absent from the fixed tree's .proto is still sent, and an extra reply field is still seen.
"""
import json
import os
import re
import shutil

os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "0")

import pytest

import support
from apigen import planner, protoschema
from test_grpc_check import _GrpcApp, _lines, _new_grpc, _report_problems, _statuses

SEED_POOL = range(0, 31)
WORKERS = 4
MISSPELL = "_zq"
UNUSED_WAIT = "1"


def _pick_seeds():
    """Pick, from the seed pool and in order, the first seeds that together cover every needed case.

    Needed: mass-assignment mode "me" and mode "create", data-exposure target "me" (user hash field) and
    target "object". Only seeds that plant both classes are considered. The planner decides the cases, so the
    list is derived from it and not typed by hand.
    """
    needed = {("mass_assignment", "mode", "me"), ("mass_assignment", "mode", "create"),
              ("data_exposure", "target", "me"), ("data_exposure", "target", "object")}
    chosen = []
    for seed in SEED_POOL:
        planted = planner.build_plan(seed, False, "grpc")["planted"]
        if "mass_assignment" not in planted or "data_exposure" not in planted:
            continue
        cases = {("mass_assignment", "mode", planted["mass_assignment"]["mode"]),
                 ("data_exposure", "target", planted["data_exposure"]["target"])}
        if cases & needed:
            chosen.append(seed)
            needed -= cases
        if not needed:
            break
    return chosen, needed


SEEDS, _UNCOVERED = _pick_seeds()


def test_seed_list_covers_both_mass_assignment_modes_and_both_exposure_targets():
    """AC18: the seed list covers both mass-assignment modes and both data-exposure targets."""
    assert not _UNCOVERED, "seed pool does not cover %s" % sorted(_UNCOVERED)
    modes = set()
    targets = set()
    for seed in SEEDS:
        planted = planner.build_plan(seed, False, "grpc")["planted"]
        modes.add(planted["mass_assignment"]["mode"])
        targets.add(planted["data_exposure"]["target"])
    assert modes == {"me", "create"}, modes
    assert targets == {"me", "object"}, targets


def _gen_ok(seed, out, fixed):
    g = _new_grpc(seed, out, fixed=fixed)
    assert g.returncode == 0, f"gen seed={seed} fixed={fixed} rc={g.returncode}: {g.stderr[-300:]}"


def _vulnerable_app_case(args):
    seed, base = args
    errs = []
    fixed_tree = base / f"f{seed}"
    vuln_tree = base / f"v{seed}"
    data = base / f"d{seed}"
    data.mkdir()
    _gen_ok(seed, fixed_tree, True)
    _gen_ok(seed, vuln_tree, False)
    manifest = support.read_manifest(fixed_tree)
    classes = {b["class"] for b in manifest["bugs"]}
    if not {"mass_assignment", "data_exposure"} <= classes:
        return seed, [f"manifest classes {sorted(classes)} lack mass_assignment or data_exposure"]
    with _GrpcApp(vuln_tree / "app", data) as app:
        r = support.run_cli("check", fixed_tree, "--fixed", "--url", app.addr, "--wait", "5", timeout=240)
    if "Traceback" in r.stderr:
        errs.append(f"traceback: {r.stderr[-300:]}")
    if r.returncode != 1:
        errs.append(f"rc={r.returncode} want 1; out={r.stdout[-400:]} err={r.stderr[-300:]}")
    got = _statuses(r)
    for b in manifest["bugs"]:
        if b["class"] in ("mass_assignment", "data_exposure") and got.get(b["id"]) != "CONFIRMED":
            errs.append(f"{b['id']} {b['class']} is {got.get(b['id'])}, want CONFIRMED")
    return seed, errs


def test_fixed_tree_against_vulnerable_app_confirms_mass_assignment_and_data_exposure(tmp_path):
    """AC18: check FIXED_TREE --fixed --url VULNERABLE_APP: classes (b) and (c) CONFIRMED, exit 1."""
    results = support.run_parallel(_vulnerable_app_case, [(s, tmp_path) for s in SEEDS], workers=WORKERS)
    assert len(results) == len(SEEDS)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


def _fixed_app_case(args):
    seed, base = args
    fixed_tree = base / f"f{seed}"
    data = base / f"d{seed}"
    data.mkdir()
    _gen_ok(seed, fixed_tree, True)
    manifest = support.read_manifest(fixed_tree)
    with _GrpcApp(fixed_tree / "app", data) as app:
        r = support.run_cli("check", fixed_tree, "--fixed", "--url", app.addr, "--wait", "5", timeout=240)
    return seed, _report_problems(r, manifest, "NOT_CONFIRMED", 0, "OK", app.addr)


def test_fixed_tree_against_fixed_app_is_all_not_confirmed(tmp_path):
    """AC19: the same fixed tree against the fixed app: every line NOT_CONFIRMED, exit 0."""
    results = support.run_parallel(_fixed_app_case, [(s, tmp_path) for s in SEEDS], workers=WORKERS)
    assert len(results) == len(SEEDS)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


@pytest.fixture(scope="module")
def fixed_trees(tmp_path_factory):
    base = tmp_path_factory.mktemp("fixedtrees")
    cache = {}

    def get(seed):
        if seed not in cache:
            d = base / f"s{seed}"
            _gen_ok(seed, d, True)
            cache[seed] = d
        return cache[seed]

    return get


def _step_with_keys(manifest, cls):
    login = manifest["grpc"]["login_method"]
    for bug in manifest["bugs"]:
        if bug["class"] != cls:
            continue
        for step in bug["repro"]:
            if step["path"] != login and isinstance(step.get("json"), dict) and step["json"]:
                return bug, step
    return None, None


def _tree_with_step_keys(fixed_trees, cls):
    """First tree (chosen seeds first, then the pool) that has a step json key in a bug of the given class."""
    for seed in list(SEEDS) + [s for s in SEED_POOL if s not in SEEDS]:
        tree = fixed_trees(seed)
        bug, step = _step_with_keys(support.read_manifest(tree), cls)
        if step is not None:
            return tree
    raise AssertionError(f"no seed in the pool has a {cls} step with json keys")


@pytest.mark.parametrize("cls", ["bola", "mass_assignment"])
def test_misspelled_step_key_is_a_usage_error_with_fixed(fixed_trees, tmp_path, cls):
    """AC20: a step json key of a class (a) step (bola) or a class (b) step (mass_assignment) with a typo: exit 2.

    The steps chosen are the first ones of that class that carry at least one json key.
    """
    d = tmp_path / "copy"
    shutil.copytree(_tree_with_step_keys(fixed_trees, cls), d)
    m = support.read_manifest(d)
    _, step = _step_with_keys(m, cls)
    key = next(iter(step["json"]))
    bad = key + MISSPELL
    step["json"] = {(bad if k == key else k): v for k, v in step["json"].items()}
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    unused = f"127.0.0.1:{support.free_port()}"
    for extra in ([], ["--url", unused, "--wait", UNUSED_WAIT]):
        r = support.run_cli("check", d, "--fixed", *extra, timeout=120)
        text = r.stdout + r.stderr
        assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
        assert bad in text, f"{bad!r} not in output: {text[-400:]}"
        assert "Traceback" not in text, text[-400:]
        assert "RESULT" not in r.stdout, r.stdout


def test_tree_proto_with_another_field_number_is_a_usage_error_with_fixed(tmp_path):
    """AC21: a common field of the tree's .proto numbered differently from the built schema: exit 2, plain text."""
    seed = SEEDS[0]
    fixed_tree = tmp_path / "fixed"
    vuln_tree = tmp_path / "vuln"
    _gen_ok(seed, fixed_tree, True)
    _gen_ok(seed, vuln_tree, False)
    manifest = support.read_manifest(fixed_tree)
    proto_path = fixed_tree / manifest["grpc"]["proto_file"]
    fixed_text = proto_path.read_text(encoding="utf-8")
    built = protoschema.parse((vuln_tree / manifest["grpc"]["proto_file"]).read_text(encoding="utf-8"))
    built_fields = {m["name"]: {f["name"] for f in m["fields"]} for m in built["messages"]}
    target = None
    for m in protoschema.parse(fixed_text)["messages"]:
        for f in m["fields"]:
            if f["name"] in built_fields.get(m["name"], ()):
                target = (m["name"], f["name"], f["number"])
                break
        if target:
            break
    assert target, "no field common to both schemas"
    message, field, number = target

    def renumber(block):
        text, n = re.subn(r"(\b%s\s*=\s*)%d(\s*;)" % (re.escape(field), number), r"\g<1>%d\2" % 777, block.group(0))
        assert n == 1, (message, field, n)
        return text

    new_text, n = re.subn(r"message\s+%s\s*\{[^}]*\}" % re.escape(message), renumber, fixed_text)
    assert n == 1, n
    assert new_text != fixed_text
    proto_path.write_text(new_text, encoding="utf-8")
    unused = f"127.0.0.1:{support.free_port()}"
    for extra in ([], ["--url", unused, "--wait", UNUSED_WAIT]):
        r = support.run_cli("check", fixed_tree, "--fixed", *extra, timeout=120)
        assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
        assert r.stderr.strip(), "stderr empty"
        assert "Traceback" not in r.stdout + r.stderr, (r.stdout + r.stderr)[-400:]
        assert "RESULT" not in r.stdout, r.stdout


_PROTO = """syntax = "proto3";
package demo.pkg;
message User {
  int64 id = 1;
}
service Svc {
  rpc %s
}
"""


def test_parse_rejects_a_reference_with_a_foreign_package():
    """AC22: a reference with a foreign package raises ValueError."""
    text = _PROTO % "User(.other.pkg.User) returns (User);"
    with pytest.raises(ValueError):
        protoschema.parse(text)
    text = _PROTO % "User(User) returns (.other.pkg.User);"
    with pytest.raises(ValueError):
        protoschema.parse(text)


def test_parse_accepts_a_reference_with_the_package_of_the_file():
    """AC22: a reference with the package of the file is accepted."""
    text = _PROTO % "User(.demo.pkg.User) returns (.demo.pkg.User);"
    model = protoschema.parse(text)
    method = model["services"][0]["methods"][0]
    assert method["request"] == "User" and method["reply"] == "User", method
    bare = protoschema.parse(_PROTO % "User(User) returns (User);")
    assert bare["services"][0]["methods"][0]["request"] == "User"


def test_parse_of_a_generated_file_with_a_method_named_like_a_message_still_works(tmp_path):
    """AC22: seed 15 writes the me method as User beside message User: its qualified references stay accepted."""
    out = tmp_path / "t15"
    _gen_ok(15, out, False)
    m = support.read_manifest(out)
    text = (out / m["grpc"]["proto_file"]).read_text(encoding="utf-8")
    assert re.search(r"\(\.%s\.\w+\)" % re.escape(m["grpc"]["package"]), text), "no qualified reference in the file"
    model = protoschema.parse(text)
    assert model["package"] == m["grpc"]["package"]
    foreign = re.sub(r"\(\.%s\." % re.escape(m["grpc"]["package"]), "(.other.pkg.", text, count=1)
    assert foreign != text
    with pytest.raises(ValueError):
        protoschema.parse(foreign)
