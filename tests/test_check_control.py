"""check --fixed requires legitimate access (control steps) and checks the directory it is given."""
import json
import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path

os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "0")

import pytest

import support
from apigen import checker, cli, generate, planner
from test_graphql_check import ERRORS_BODY, STUB_SEED as GQL_STUB_SEED, _GqlStub
from test_grpc_check import STUB_SEED as GRPC_STUB_SEED, _GrpcApp, _GrpcStub as _PureGrpcStub
from test_mixed_check import STUB_SEED as MIXED_STUB_SEED, _HttpStub, _Idle, _GrpcStub as _MixedGrpcStub

PROTOS = ("rest", "graphql", "grpc", "mixed")
SIGN_IN = ("no_rate_limit", "rate_limit_per_request")
BUG_RE = re.compile(r"^(B\d+) (\S+) (\S+) (\S+) (CONFIRMED|NOT_CONFIRMED|NO_RESPONSE)$")
CONTROL_RE = re.compile(r"^control (\S+) (PASSED|FAILED|NO_RESPONSE)$")
DEFAULT_CONTROL = {"as": None, "method": "GET", "path": "/zz", "json": None, "repeat": 1,
                   "expect": {"status_in": [200]}}


# ---------------------------------------------------------------- helpers


def _lines(text):
    return [ln for ln in text.splitlines() if ln.strip()]


def _bug_lines(text):
    return [m.groups() for m in map(BUG_RE.match, _lines(text)) if m]


def _statuses(text):
    return {g[0]: g[4] for g in _bug_lines(text)}


def _controls(text):
    return [m.groups() for m in map(CONTROL_RE.match, _lines(text)) if m]


def _run(*argv, env=None):
    return support.run_cli(*argv, env=env, timeout=280)


def _make(root, proto, seed, fixed, db="sqlite"):
    out = Path(root) / ("%s-%s-%d-%s" % (proto, db, seed, "f" if fixed else "v"))
    generate.generate(seed, str(out), fixed, proto, db)
    return out


@pytest.fixture(scope="module")
def trees(tmp_path_factory):
    base = tmp_path_factory.mktemp("controltrees")
    cache = {}

    def get(proto, seed, fixed=False):
        key = (proto, seed, fixed)
        if key not in cache:
            cache[key] = _make(base, proto, seed, fixed)
        return cache[key]

    return get


def _edited(tree, tmp_path, edit, name="edited"):
    d = tmp_path / name
    shutil.copytree(tree, d)
    m = support.read_manifest(d)
    edit(m)
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    return d


def _usage(r, idle=(), marker=None):
    assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    assert "Traceback" not in r.stderr, r.stderr[-400:]
    err = r.stderr.strip().splitlines()
    assert len(err) == 1 and err[0].startswith("error: "), f"stderr: {r.stderr[-400:]!r}"
    assert "RESULT" not in r.stdout, r.stdout
    for item in idle:
        assert item.untouched(), "a request was sent before the refusal"
    if marker is not None:
        assert not marker.exists(), "an application was started before the refusal"


def _marker_env(tmp_path):
    marker = tmp_path / "started.marker"
    script = tmp_path / "fake-python"
    script.write_text("#!/bin/sh\necho started > '%s'\nexit 1\n" % marker)
    script.chmod(0o755)
    env = dict(os.environ)
    env["APIGEN_APP_PYTHON"] = str(script)
    return env, marker


def _url_args(m, idle):
    if m["protocol"] == "grpc":
        return ["--url", idle.addr]
    if m["protocol"] == "mixed" and m["mixed"]["data"] == "grpc":
        return ["--url", idle.url, "--grpc-url", idle.addr]
    return ["--url", idle.url]


@contextmanager
def _running(proto, tree, m):
    """The started fixed application of a tree; yields the --url arguments that reach it."""
    with tempfile.TemporaryDirectory() as data:
        app_dir = Path(tree) / "app"
        if proto == "grpc":
            with _GrpcApp(app_dir, data) as app:
                yield ["--url", app.addr]
        elif proto == "mixed":
            with support.open_mixed_app(app_dir, data, m["mixed"]["data"]) as app:
                args = ["--url", app.base]
                if getattr(app, "grpc_addr", None):
                    args += ["--grpc-url", app.grpc_addr]
                yield args
        else:
            with support.AppProc(app_dir, data) as app:
                yield ["--url", app.base]


def _assert_all_passed(r, m, tree_line="tree url"):
    assert r.returncode == 0, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    lines = _lines(r.stdout)
    n = len(m["bugs"])
    assert len(lines) == 2 * n + 3, lines
    assert lines[1] == tree_line, lines[:2]
    bugs = [BUG_RE.match(ln) for ln in lines[2 : 2 + n]]
    assert all(bugs), lines
    assert all(b.group(5) == "NOT_CONFIRMED" for b in bugs), lines
    assert lines[2 + n : 2 + 2 * n] == ["control %s PASSED" % b.group(1) for b in bugs], lines
    assert lines[-1].startswith("RESULT OK "), lines[-1]


# ---------------------------------------------------------------- control steps in the manifest


def _user(m, index):
    return m["users"][index]


def _operator(m):
    return next(u for u in m["users"] if u["role"] == m["names"]["admin_role"])


def _rest_step(m, bug):
    kind = m.get("protocol", "rest")
    return kind == "rest" or (kind == "mixed" and bug.get("protocol") == "rest")


def _problems(m, bug):
    c = bug.get("control")
    tag = "%s %s" % (bug["id"], bug["class"])
    if not isinstance(c, dict):
        return ["%s: no control object" % tag]
    out = ["%s: control lacks %s" % (tag, k) for k in ("as", "method", "path", "json", "repeat", "expect") if k not in c]
    if out:
        return out
    repro = bug["repro"]
    names = m["names"]
    u1, u2, u3 = _user(m, 1), _user(m, 2), _user(m, 3)
    if c in repro:
        out.append("%s: control equals a repro step" % tag)
    if not any(s["method"] == c["method"] and s["path"] == c["path"] for s in repro):
        out.append("%s: control does not use the route of the repro" % tag)
    if c["repeat"] != 1:
        out.append("%s: repeat is %r" % (tag, c["repeat"]))
    if not isinstance(c["expect"], dict) or not c["expect"]:
        out.append("%s: expect is empty" % tag)
        return out
    if "protocol" in bug and c.get("protocol") != bug["protocol"]:
        out.append("%s: protocol %r want %r" % (tag, c.get("protocol"), bug["protocol"]))
    cls = bug["class"]
    rexp = repro[0]["expect"]
    rest = _rest_step(m, bug)
    eq_values = list((c["expect"].get("json_eq") or {}).values())

    def who(user):
        want = None if user is None else user["username"]
        if c["as"] != want:
            out.append("%s: as %r want %r" % (tag, c["as"], want))

    if cls == "bola":
        who(u2)
        if eq_values != [u2["id"]]:
            out.append("%s: json_eq %r want the id of the owner" % (tag, c["expect"].get("json_eq")))
        if "json_eq" in rexp and set(c["expect"].get("json_eq") or {}) != set(rexp["json_eq"]):
            out.append("%s: the owner field differs from the repro" % tag)
    elif cls == "mass_assignment":
        who(u3)
        probe = list((rexp.get("json_eq") or {}).values())
        if len(probe) != 1:
            out.append("%s: cannot tell the mode from the repro" % tag)
        elif probe[0] == names["admin_role"]:
            if eq_values != ["Renamed"]:
                out.append("%s: json_eq %r want Renamed" % (tag, c["expect"].get("json_eq")))
            if rest and c["json"] != {"display_name": "Renamed"}:
                out.append("%s: json %r" % (tag, c["json"]))
            if not rest and "Renamed" not in json.dumps(c["json"]):
                out.append("%s: json does not carry the new name" % tag)
        else:
            if eq_values != [u3["id"]]:
                out.append("%s: json_eq %r want the id of the caller" % (tag, c["expect"].get("json_eq")))
            if rest:
                owner = next(iter(rexp["json_eq"]))
                want = {k: v for k, v in repro[0]["json"].items() if k != owner}
                if c["json"] != want:
                    out.append("%s: json %r want %r" % (tag, c["json"], want))
    elif cls == "data_exposure":
        who(u1)
        if c["expect"].get("json_has_keys") != ["id"]:
            out.append("%s: json_has_keys %r" % (tag, c["expect"].get("json_has_keys")))
    elif cls == "bfla":
        who(_operator(m))
        if rest and c["expect"].get("status_in") != rexp.get("status_in"):
            out.append("%s: status_in %r want %r" % (tag, c["expect"].get("status_in"), rexp.get("status_in")))
    elif cls in SIGN_IN:
        who(None)
        if "token" not in json.dumps(c["expect"]):
            out.append("%s: the token is not expected" % tag)
        if rest:
            want = {names["login_user_field"]: u1["username"], names["login_password_field"]: u1["password"]}
            if c["json"] != want:
                out.append("%s: json %r want %r" % (tag, c["json"], want))
        else:
            blob = json.dumps(c["json"])
            if u1["username"] not in blob or u1["password"] not in blob:
                out.append("%s: the sign-in of the first user is not sent" % tag)
    elif cls == "no_depth_limit":
        who(u1)
        if "id" not in json.dumps(c["expect"]):
            out.append("%s: id is not expected" % tag)
        query = (c["json"] or {}).get("query", "")
        if query.count("{") != 2 or len(query) >= len(repro[0]["json"]["query"]):
            out.append("%s: the query is nested: %r" % (tag, query))
    else:
        out.append("%s: class without a control rule" % tag)
    return out


@pytest.mark.parametrize("proto", PROTOS)
def test_every_bug_has_a_control_step_seeds_0_19_both_variants(proto, tmp_path):
    problems = []
    for seed in range(20):
        per_variant = {}
        for fixed in (False, True):
            d = _make(tmp_path, proto, seed, fixed)
            m = support.read_manifest(d)
            per_variant[fixed] = [b.get("control") for b in m["bugs"]]
            for bug in m["bugs"]:
                problems += ["seed %d fixed=%s: %s" % (seed, fixed, p) for p in _problems(m, bug)]
        if per_variant[False] != per_variant[True]:
            problems.append("seed %d: the control depends on the variant" % seed)
        if seed < 5:
            pg = support.read_manifest(_make(tmp_path, proto, seed, False, "postgres"))
            if [b.get("control") for b in pg["bugs"]] != per_variant[False]:
                problems.append("seed %d: the control depends on the engine" % seed)
    assert not problems, "\n".join(problems[:25])


# ---------------------------------------------------------------- one place builds the controls


@pytest.mark.parametrize("proto", PROTOS)
def test_controls_attach_builds_the_controls_of_the_plan_and_the_manifest_carries_them(proto):
    from apigen import controls, manifest

    for seed in range(4):
        plan = planner.build_plan(seed, False, proto)
        assert plan["bugs"] and all(isinstance(b.get("control"), dict) for b in plan["bugs"]), (proto, seed)
        before = [b["control"] for b in plan["bugs"]]
        for bug in plan["bugs"]:
            bug.pop("control")
        out = controls.attach(plan)
        target = out if isinstance(out, dict) else plan
        assert [b["control"] for b in target["bugs"]] == before, (proto, seed)
        fixed_plan = planner.build_plan(seed, True, proto)
        assert [b["control"] for b in fixed_plan["bugs"]] == before, (proto, seed)
        written = manifest.build_manifest(planner.build_plan(seed, False, proto))
        assert [b["control"] for b in written["bugs"]] == before, (proto, seed)


def test_no_renderer_module_refers_to_controls():
    from apigen import controls  # the module exists

    assert callable(controls.attach)
    found = [
        p.name
        for p in sorted((support.REPO / "apigen").glob("render*.py"))
        if re.search(r"\bcontrols?\b", p.read_text(encoding="utf-8"))
    ]
    assert not found, found


# ---------------------------------------------------------------- applications do not change


def test_app_trees_are_byte_identical_to_the_recorded_hashes(tmp_path):
    recorded = json.loads((Path(__file__).resolve().parent / "data" / "app_hashes.json").read_text(encoding="utf-8"))
    assert len(recorded) == 120
    wrong = []
    for key in sorted(recorded):
        proto, db, seed, variant = key.split(":")
        out = tmp_path / key.replace(":", "_")
        generate.generate(int(seed), str(out), variant == "fixed", proto, db)
        if support.tree_hash(out / "app") != recorded[key]:
            wrong.append(key)
    assert not wrong, wrong


# ---------------------------------------------------------------- the real fixed application


RUN_CASES = [("rest", 0), ("rest", 1), ("graphql", 0), ("graphql", 1), ("grpc", 0), ("grpc", 1), ("mixed", 0), ("mixed", 2)]


@pytest.mark.parametrize("proto,seed", RUN_CASES)
def test_fixed_check_on_the_real_fixed_application_passes_every_control(trees, proto, seed):
    tree = trees(proto, seed, True)
    m = support.read_manifest(tree)
    with _running(proto, tree, m) as url_args:
        r = _run("check", tree, "--fixed", *url_args, "--wait", "20")
    _assert_all_passed(r, m)


@pytest.mark.parametrize("proto", PROTOS)
def test_second_fixed_check_on_the_same_running_application_gives_the_same_output(trees, proto):
    tree = trees(proto, 1, True)
    m = support.read_manifest(tree)
    with _running(proto, tree, m) as url_args:
        first = _run("check", tree, "--fixed", *url_args, "--wait", "20")
        second = _run("check", tree, "--fixed", *url_args, "--wait", "20")
    _assert_all_passed(first, m)
    _assert_all_passed(second, m)
    assert first.stdout == second.stdout


# ---------------------------------------------------------------- refusing applications


def _refusable(m):
    me = next(r["path"] for r in m["routes"] if r["kind"] == "me_get")
    for bug in m["bugs"]:
        c = bug.get("control")
        if not isinstance(c, dict) or bug["class"] in SIGN_IN:
            continue
        path = c["path"].split("?")[0]
        if path == m["auth"]["login_path"] or (c["method"] == "GET" and path == me):
            continue
        return bug
    return None


MIDDLEWARE = '''

from fastapi.responses import JSONResponse as _Refusal


@app.middleware("http")
async def _refuse_the_route(request, call_next):
    if request.url.path == %r and (%r or request.method == %r):
        return _Refusal({"detail": "refused"}, status_code=%d)
    return await call_next(request)
'''


@pytest.mark.parametrize("status,any_method", [(404, False), (403, False), (404, True)])
def test_rest_app_refusing_the_control_route_fails_the_control(trees, tmp_path, status, any_method):
    tree = trees("rest", 0, True)
    m = support.read_manifest(tree)
    bug = _refusable(m)
    assert bug is not None, "the manifest has no control step to refuse"
    c = bug["control"]
    d = tmp_path / "refusing"
    shutil.copytree(tree, d)
    with open(d / "app" / "main.py", "a", encoding="utf-8") as fh:
        fh.write(MIDDLEWARE % (c["path"].split("?")[0], any_method, c["method"], status))
    r = _run("check", d, "--fixed", "--as-is", "--wait", "20")
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    lines = _lines(r.stdout)
    assert lines[-1].startswith("RESULT MISMATCH "), lines[-1]
    assert dict(_controls(r.stdout)).get(bug["id"]) == "FAILED", r.stdout


def _assert_refused(r, m, skip):
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert _lines(r.stdout)[-1].startswith("RESULT MISMATCH "), r.stdout
    ctrl = dict(_controls(r.stdout))
    assert set(ctrl) == {b["id"] for b in m["bugs"]}, r.stdout
    assert "FAILED" in ctrl.values(), r.stdout
    for bug in m["bugs"]:
        if not skip(bug):
            assert ctrl[bug["id"]] == "FAILED", (bug["id"], bug["class"], r.stdout)


def _ctl(bug, key):
    return (bug.get("control") or {}).get(key)


def test_graphql_stub_refusing_every_data_request_fails_the_controls(trees):
    d = trees("graphql", GQL_STUB_SEED, False)
    m = support.read_manifest(d)
    g = m["graphql"]

    def skip(bug):
        query = (_ctl(bug, "json") or {}).get("query")
        return bug["class"] in SIGN_IN or query in (g["login_query"], g["me_query"])

    with _GqlStub(m, (200, ERRORS_BODY)) as stub:
        r = _run("check", d, "--fixed", "--url", stub.base, "--wait", "2")
    _assert_refused(r, m, skip)


def test_grpc_stub_refusing_every_data_request_fails_the_controls(trees):
    d = trees("grpc", GRPC_STUB_SEED, False)
    m = support.read_manifest(d)
    g = m["grpc"]

    def skip(bug):
        return bug["class"] in SIGN_IN or _ctl(bug, "path") in (g["login_method"], g["me_method"])

    with _PureGrpcStub(m, step=("abort", "PERMISSION_DENIED")) as stub:
        r = _run("check", d, "--fixed", "--url", stub.addr, "--wait", "2")
    _assert_refused(r, m, skip)


def test_mixed_stubs_refusing_every_data_request_fail_the_controls(trees):
    d = trees("mixed", MIXED_STUB_SEED, False)
    m = support.read_manifest(d)
    assert m["mixed"]["data"] == "grpc"
    g = m["grpc"]

    def skip(bug):
        return bug["class"] in SIGN_IN or _ctl(bug, "path") in (g.get("login_method"), g["me_method"])

    with _HttpStub(m) as web, _MixedGrpcStub(m, ("abort", "PERMISSION_DENIED")) as stub:
        r = _run("check", d, "--fixed", "--url", web.base, "--grpc-url", stub.addr, "--wait", "2")
    _assert_refused(r, m, skip)


# ---------------------------------------------------------------- which tree is run


TREE_CASES = [("rest", 0), ("graphql", 0), ("grpc", 0), ("mixed", 0), ("mixed", 2)]


@pytest.mark.parametrize("proto,seed", TREE_CASES)
def test_fixed_as_is_on_a_vulnerable_tree_runs_the_directory_and_mismatches(trees, proto, seed):
    d = trees(proto, seed, False)
    m = support.read_manifest(d)
    r = _run("check", d, "--fixed", "--as-is")
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    lines = _lines(r.stdout)
    assert lines[1] == "tree directory %s" % d, lines[:2]
    got = _statuses(r.stdout)
    assert set(got) == {b["id"] for b in m["bugs"]}
    assert set(got.values()) == {"CONFIRMED"}, got
    assert lines[-1].startswith("RESULT MISMATCH "), lines[-1]


@pytest.mark.parametrize("proto,seed", TREE_CASES)
def test_fixed_as_is_on_a_fixed_tree_is_ok(trees, proto, seed):
    d = trees(proto, seed, True)
    m = support.read_manifest(d)
    r = _run("check", d, "--fixed", "--as-is")
    _assert_all_passed(r, m, tree_line="tree directory %s" % d)


@pytest.mark.parametrize("proto,seed", TREE_CASES)
def test_fixed_alone_on_a_vulnerable_tree_regenerates_the_fixed_tree(trees, proto, seed):
    d = trees(proto, seed, False)
    m = support.read_manifest(d)
    r = _run("check", d, "--fixed")
    _assert_all_passed(r, m, tree_line="tree regenerated seed=%d fixed" % m["seed"])


def test_tree_kind_table():
    for fixed in (False, True):
        for as_is in (False, True):
            for url in (None, "http://127.0.0.1:1"):
                want = "url" if url else ("directory" if as_is or not fixed else "regenerated")
                assert checker.tree_kind(fixed, as_is, url) == want, (fixed, as_is, url)


def test_the_fixed_tree_is_generated_in_one_place_of_the_checker():
    total = 0
    for name in ("checker.py", "checker_mixed.py"):
        total += (support.REPO / "apigen" / name).read_text(encoding="utf-8").count("generate.generate(")
    assert total == 1, total


def test_as_is_together_with_url_is_a_usage_error(trees):
    d = trees("rest", 0, False)
    r = _run("check", d, "--as-is", "--url", "http://127.0.0.1:1")
    _usage(r)
    assert "--as-is cannot be used together with --url" in r.stderr, r.stderr


def test_a_report_of_a_checked_url_says_tree_url(trees):
    d = trees("graphql", GQL_STUB_SEED, False)
    m = support.read_manifest(d)
    with _GqlStub(m, (200, ERRORS_BODY)) as stub:
        r = _run("check", d, "--url", stub.base, "--wait", "2")
    lines = _lines(r.stdout)
    assert lines[0] == "target " + stub.base, lines[:1]
    assert lines[1] == "tree url", lines[:2]


# ---------------------------------------------------------------- refused manifests


def _drop_last_control(m):
    m["bugs"][-1].pop("control", None)


@pytest.mark.parametrize("proto", PROTOS)
@pytest.mark.parametrize("mode", ["fixed", "as-is", "url"])
def test_manifest_without_a_control_is_refused_with_fixed_before_anything_starts(trees, tmp_path, proto, mode):
    d = _edited(trees(proto, 0, False), tmp_path, _drop_last_control)
    m = support.read_manifest(d)
    env, marker = _marker_env(tmp_path)
    idle = _Idle()
    try:
        argv = ["check", d, "--fixed", "--wait", "1", "--timeout", "1"]
        if mode == "as-is":
            argv.append("--as-is")
        if mode == "url":
            argv += _url_args(m, idle)
        r = _run(*argv, env=env)
        _usage(r, [idle], marker)
    finally:
        idle.close()
    want = "error: manifest.json has no control step for %s; generate the tree again with this version of apigen" % (
        m["bugs"][-1]["id"]
    )
    assert r.stderr.strip() == want, r.stderr


def test_manifest_without_controls_is_checked_as_before_without_fixed(trees, tmp_path):
    def strip(m):
        for bug in m["bugs"]:
            bug.pop("control", None)

    d = _edited(trees("rest", 0, False), tmp_path, strip)
    r = _run("check", d)
    assert r.returncode == 0, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert _lines(r.stdout)[-1].startswith("RESULT OK "), r.stdout
    assert set(_statuses(r.stdout).values()) == {"CONFIRMED"}


def _with_control(edit):
    def apply(m):
        bug = m["bugs"][0]
        control = bug.setdefault("control", json.loads(json.dumps(DEFAULT_CONTROL)))
        edit(bug, control)

    return apply


def _set_control(value):
    return lambda bug, control: bug.__setitem__("control", value)


MALFORMED = {
    "string": _set_control("x"),
    "list": _set_control([]),
    "no method": lambda bug, c: c.pop("method"),
    "no path": lambda bug, c: c.pop("path"),
    "no expect": lambda bug, c: c.pop("expect"),
    "empty expect": lambda bug, c: c.__setitem__("expect", {}),
    "expect not an object": lambda bug, c: c.__setitem__("expect", [1]),
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_control_is_refused_with_fixed(trees, tmp_path, name):
    d = _edited(trees("rest", 0, False), tmp_path, _with_control(MALFORMED[name]))
    m = support.read_manifest(d)
    idle = _Idle()
    try:
        r = _run("check", d, "--fixed", *_url_args(m, idle), "--wait", "1", "--timeout", "1")
        _usage(r, [idle])
    finally:
        idle.close()


def test_control_of_another_protocol_than_its_error_is_refused_in_a_mixed_manifest(trees, tmp_path):
    def swap(bug, control):
        control["protocol"] = "graphql" if bug["protocol"] == "rest" else "rest"

    d = _edited(trees("mixed", 0, False), tmp_path, _with_control(swap))
    m = support.read_manifest(d)
    idle = _Idle()
    try:
        r = _run("check", d, "--fixed", *_url_args(m, idle), "--wait", "1", "--timeout", "1")
        _usage(r, [idle])
    finally:
        idle.close()


MISSING_KEYS = {
    "bugs missing": lambda m: m.pop("bugs"),
    "repro missing": lambda m: m["bugs"][0].pop("repro"),
    "expect missing": lambda m: m["bugs"][0]["repro"][0].pop("expect"),
}

MUTATIONS = {
    "bugs empty list": lambda m: m.__setitem__("bugs", []),
    "bugs not a list": lambda m: m.__setitem__("bugs", {}),
    "repro empty": lambda m: m["bugs"][0].__setitem__("repro", []),
    "repro not a list": lambda m: m["bugs"][0].__setitem__("repro", {}),
    "expect empty object": lambda m: m["bugs"][0]["repro"][0].__setitem__("expect", {}),
    "expect not an object": lambda m: m["bugs"][0]["repro"][0].__setitem__("expect", []),
    "expect a string": lambda m: m["bugs"][0]["repro"][0].__setitem__("expect", "x"),
}


@pytest.mark.parametrize("mode", ["url", "directory"])
@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_empty_or_missing_bugs_repro_or_expect_is_refused_before_anything_happens(trees, tmp_path, name, mode):
    d = _edited(trees("rest", 0, False), tmp_path, MUTATIONS[name])
    env, marker = _marker_env(tmp_path)
    idle = _Idle()
    try:
        argv = ["check", d, "--wait", "1", "--timeout", "1"]
        if mode == "url":
            argv += ["--url", idle.url]
        r = _run(*argv, env=env)
        _usage(r, [idle], marker)
    finally:
        idle.close()


@pytest.mark.parametrize("mode", ["url", "directory"])
@pytest.mark.parametrize("name", sorted(MISSING_KEYS))
def test_missing_bugs_repro_or_expect_is_still_refused_before_anything_happens(trees, tmp_path, name, mode):
    d = _edited(trees("rest", 0, False), tmp_path, MISSING_KEYS[name])
    env, marker = _marker_env(tmp_path)
    idle = _Idle()
    try:
        argv = ["check", d, "--wait", "1", "--timeout", "1"]
        if mode == "url":
            argv += ["--url", idle.url]
        r = _run(*argv, env=env)
        _usage(r, [idle], marker)
    finally:
        idle.close()


@pytest.mark.parametrize("extra", [[], ["--fixed"]])
@pytest.mark.parametrize("proto", PROTOS)
def test_empty_bug_list_is_refused_for_every_protocol(trees, tmp_path, proto, extra):
    d = _edited(trees(proto, 0, False), tmp_path, lambda m: m.__setitem__("bugs", []))
    m = support.read_manifest(d)
    env, marker = _marker_env(tmp_path)
    idle = _Idle()
    try:
        r = _run("check", d, *extra, *_url_args(m, idle), "--wait", "1", "--timeout", "1", env=env)
        _usage(r, [idle], marker)
    finally:
        idle.close()


# ---------------------------------------------------------------- exit codes


@pytest.mark.parametrize("seed", [0, 1])
def test_fixed_grpc_tree_checked_without_fixed_ends_with_mismatch(trees, seed):
    d = trees("grpc", seed, True)
    r = _run("check", d)
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert "Traceback" not in r.stderr
    assert _lines(r.stdout)[-1].startswith("RESULT MISMATCH "), r.stdout


def test_fixed_mixed_tree_with_grpc_data_checked_without_fixed_ends_with_mismatch(trees):
    d = trees("mixed", 0, True)
    assert support.read_manifest(d)["mixed"]["data"] == "grpc"
    r = _run("check", d)
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert "Traceback" not in r.stderr
    assert _lines(r.stdout)[-1].startswith("RESULT MISMATCH "), r.stdout


def test_exception_inside_a_check_is_exit_2_with_one_line(monkeypatch, capsys, tmp_path):
    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(checker, "check", boom)
    rc = cli.main(["check", str(tmp_path)])
    err = capsys.readouterr().err
    assert rc == 2
    lines = err.strip().splitlines()
    assert len(lines) == 1, err
    assert lines[0].startswith("error: internal error: RuntimeError"), err
    assert "boom" in lines[0]


def test_exception_inside_new_is_exit_2_with_one_line(monkeypatch, capsys, tmp_path):
    def boom(*args, **kwargs):
        raise ValueError("broken")

    monkeypatch.setattr(generate, "generate", boom)
    rc = cli.main(["new", "--seed", "0", "--out", str(tmp_path / "out")])
    err = capsys.readouterr().err
    assert rc == 2
    lines = err.strip().splitlines()
    assert len(lines) == 1 and lines[0].startswith("error: internal error: ValueError"), err


def test_keyboard_interrupt_is_not_caught(monkeypatch, tmp_path):
    def stop(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr(checker, "check", stop)
    with pytest.raises(KeyboardInterrupt):
        cli.main(["check", str(tmp_path)])


def _snapshot(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(Path(root).rglob("*")) if p.is_file()}


def test_new_into_a_non_empty_directory_is_exit_2_and_leaves_it_untouched(tmp_path):
    out = tmp_path / "busy"
    out.mkdir()
    (out / "keep.txt").write_text("keep", encoding="utf-8")
    before = _snapshot(out)
    r = support.gen(0, out)
    assert r.returncode == 2, f"rc={r.returncode} err={r.stderr[-300:]}"
    assert len(r.stderr.strip().splitlines()) == 1 and r.stderr.startswith("error: "), r.stderr
    assert _snapshot(out) == before


def test_new_that_cannot_write_is_exit_2(tmp_path):
    blocker = tmp_path / "plain-file"
    blocker.write_text("x", encoding="utf-8")
    r = support.gen(0, blocker / "tree")
    assert r.returncode == 2, f"rc={r.returncode} err={r.stderr[-300:]}"
    assert len(r.stderr.strip().splitlines()) == 1 and r.stderr.startswith("error: "), r.stderr
    assert "Traceback" not in r.stderr


# ---------------------------------------------------------------- controls belong to the fixed check only


def test_report_without_fixed_has_no_control_line_and_one_tree_line(trees):
    d = trees("rest", 0, False)
    m = support.read_manifest(d)
    r = _run("check", d)
    assert r.returncode == 0, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    lines = _lines(r.stdout)
    assert not [ln for ln in lines if ln.startswith("control ")], lines
    assert lines[0].startswith("target "), lines[0]
    assert lines[1] == "tree directory %s" % d, lines[:2]
    assert len(lines) == len(m["bugs"]) + 3, lines
    assert set(_statuses(r.stdout).values()) == {"CONFIRMED"}
    assert lines[-1].startswith("RESULT OK "), lines[-1]


def test_corrupted_control_is_ignored_without_fixed_and_judged_with_fixed(trees, tmp_path):
    def corrupt(m):
        bug = m["bugs"][0]
        control = bug.setdefault("control", json.loads(json.dumps(DEFAULT_CONTROL)))
        control.update({"method": "GET", "path": "/no-such-route-zz", "json": None, "expect": {"status_in": [200]}})

    d = _edited(trees("rest", 0, False), tmp_path, corrupt)
    m = support.read_manifest(d)
    plain = _run("check", d)
    assert plain.returncode == 0, f"rc={plain.returncode} out={plain.stdout[-600:]} err={plain.stderr[-300:]}"
    assert not [ln for ln in _lines(plain.stdout) if ln.startswith("control ")], plain.stdout
    fixed = _run("check", d, "--fixed", "--as-is")
    assert fixed.returncode == 1, f"rc={fixed.returncode} out={fixed.stdout[-600:]} err={fixed.stderr[-300:]}"
    assert dict(_controls(fixed.stdout)).get(m["bugs"][0]["id"]) == "FAILED", fixed.stdout


def test_control_request_is_sent_only_with_fixed(trees, tmp_path):
    def mark(m):
        path = m["graphql"]["path"]
        for bug in m["bugs"]:
            control = bug.setdefault("control", json.loads(json.dumps(DEFAULT_CONTROL)))
            control.update({
                "method": "POST",
                "path": path,
                "json": {"query": "{ zzmarkerzz { id } }"},
                "expect": {"no_errors": True, "data_path": ["zzmarkerzz"]},
            })

    d = _edited(trees("graphql", GQL_STUB_SEED, False), tmp_path, mark)
    m = support.read_manifest(d)
    with _GqlStub(m, (200, ERRORS_BODY)) as plain_stub:
        _run("check", d, "--url", plain_stub.base, "--wait", "2")
    with _GqlStub(m, (200, ERRORS_BODY)) as fixed_stub:
        r = _run("check", d, "--fixed", "--url", fixed_stub.base, "--wait", "2")
    sent_plain = [json.dumps(body) for _, _, body in plain_stub.requests]
    sent_fixed = [json.dumps(body) for _, _, body in fixed_stub.requests]
    assert not any("zzmarkerzz" in s for s in sent_plain)
    assert any("zzmarkerzz" in s for s in sent_fixed), r.stdout
    assert [status for _, status in _controls(r.stdout)] == ["FAILED"] * len(m["bugs"]), r.stdout


# ---------------------------------------------------------------- documentation


def test_readme_names_the_option_the_control_step_the_fresh_tree_and_the_exit_codes():
    text = (support.REPO / "README.md").read_text(encoding="utf-8")
    assert "--as-is" in text
    assert re.search(r"\bcontrol\b", text, re.I)
    assert re.search(r"freshly generated|generated again|regenerat", text, re.I)
    exit_lines = [ln for ln in text.splitlines() if re.search(r"exit", ln, re.I)]
    for code in "0123":
        assert any("`%s`" % code in ln for ln in exit_lines), code


# ---------------------------------------------------------------- a control without a usable answer


ROUTE_MIDDLEWARE = '''

from fastapi.responses import Response as _Answer

_ANSWERS = %r


@app.middleware("http")
async def _answer_the_routes(request, call_next):
    hit = _ANSWERS.get(request.url.path)
    if hit is not None:
        return _Answer(content=hit[2], status_code=hit[0], media_type=hit[1])
    return await call_next(request)
'''


def _with_answers(tree, tmp_path, edit, answers):
    """A copy of a REST tree whose manifest is edited and whose application answers fixed routes."""
    d = _edited(tree, tmp_path, edit)
    with open(d / "app" / "main.py", "a", encoding="utf-8") as fh:
        fh.write(ROUTE_MIDDLEWARE % (answers,))
    return d


@pytest.mark.parametrize(
    "status,media,content",
    [(500, "application/json", '{"detail": "boom"}'), (200, "text/plain", "this is not json")],
)
def test_rest_control_without_a_usable_answer_is_no_response(trees, tmp_path, status, media, content):
    answers = {"/zz-control": (status, media, content)}
    picked = []

    def edit(m):
        bug = m["bugs"][0]
        c = bug.get("control")
        if isinstance(c, dict):
            c.update({"method": "GET", "path": "/zz-control", "json": None,
                      "expect": {"status_in": [200], "json_has_keys": ["id"]}})
            picked.append(bug["id"])

    d = _with_answers(trees("rest", 0, True), tmp_path, edit, answers)
    assert picked, "the manifest has no control step"
    r = _run("check", d, "--fixed", "--as-is", "--wait", "20")
    assert r.returncode == 3, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert dict(_controls(r.stdout)).get(picked[0]) == "NO_RESPONSE", r.stdout
    assert set(_statuses(r.stdout).values()) == {"NOT_CONFIRMED"}, r.stdout
    assert _lines(r.stdout)[-1].startswith("RESULT NO_RESPONSE "), r.stdout


@pytest.mark.parametrize("reply", [(500, b'{"detail": "boom"}'), (200, b"<html>not json</html>")])
def test_graphql_control_without_a_usable_answer_is_no_response(trees, tmp_path, reply):
    def mark(m):
        for bug in m["bugs"]:
            c = bug.get("control")
            if isinstance(c, dict):
                c.update({"method": "POST", "path": m["graphql"]["path"],
                          "json": {"query": "{ zzmarkerzz { id } }"},
                          "expect": {"no_errors": True, "data_path": ["zzmarkerzz"]}})

    d = _edited(trees("graphql", GQL_STUB_SEED, False), tmp_path, mark)
    m = support.read_manifest(d)
    assert all(isinstance(b.get("control"), dict) for b in m["bugs"]), "the manifest has no control step"

    def answer(body):
        return reply if "zzmarkerzz" in json.dumps(body) else (200, ERRORS_BODY)

    with _GqlStub(m, answer) as stub:
        r = _run("check", d, "--fixed", "--url", stub.base, "--wait", "2")
    assert r.returncode == 3, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert [s for _, s in _controls(r.stdout)] == ["NO_RESPONSE"] * len(m["bugs"]), r.stdout
    assert set(_statuses(r.stdout).values()) == {"NOT_CONFIRMED"}, r.stdout
    assert _lines(r.stdout)[-1].startswith("RESULT NO_RESPONSE "), r.stdout


def test_control_of_an_unknown_user_ends_with_no_response(trees, tmp_path):
    picked = []

    def edit(m):
        c = m["bugs"][0].get("control")
        if isinstance(c, dict):
            c["as"] = "nobody-zz"
            picked.append(m["bugs"][0]["id"])

    d = _edited(trees("rest", 0, True), tmp_path, edit)
    assert picked, "the manifest has no control step"
    r = _run("check", d, "--fixed", "--as-is", "--wait", "20")
    assert r.returncode == 3, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert "Traceback" not in r.stderr


# ---------------------------------------------------------------- a control judges the body


def _has_body_expectation(c):
    expect = c.get("expect") if isinstance(c, dict) else None
    return isinstance(expect, dict) and ("json_eq" in expect or "json_has_keys" in expect)


@pytest.mark.parametrize("seed", [0, 1])
def test_rest_control_route_answering_200_with_a_wrong_body_is_failed(trees, tmp_path, seed):
    answers = {}
    picked = []

    def edit(m):
        for bug in m["bugs"]:
            c = bug.get("control")
            if not _has_body_expectation(c):
                continue
            path = "/zz-control-" + bug["id"]
            exp = c["expect"]
            body = {k: "zz-wrong" for k in exp["json_eq"]} if "json_eq" in exp else {"zz": 1}
            answers[path] = (200, "application/json", json.dumps(body))
            c["path"] = path
            picked.append(bug["id"])

    d = _with_answers(trees("rest", seed, True), tmp_path, edit, answers)
    assert picked, "no control step expects a body"
    r = _run("check", d, "--fixed", "--as-is", "--wait", "20")
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert _lines(r.stdout)[-1].startswith("RESULT MISMATCH "), r.stdout
    got = dict(_controls(r.stdout))
    for ident in picked:
        assert got.get(ident) == "FAILED", (ident, r.stdout)


def test_graphql_control_answering_200_with_a_wrong_data_body_is_failed(trees, tmp_path):
    bodies = {}
    picked = []

    def edit(m):
        for i, bug in enumerate(m["bugs"]):
            c = bug.get("control")
            if not _has_body_expectation(c):
                continue
            exp = c["expect"]
            value = {k: "zz-wrong" for k in exp["json_eq"]} if "json_eq" in exp else {"zz": 1}
            for key in reversed(exp.get("data_path") or []):
                value = {key: value}
            marker = "zzmarker%d_" % i
            bodies[marker] = {"data": value}
            c["json"] = {"query": "{ %s { id } }" % marker}
            picked.append(bug["id"])

    d = _edited(trees("graphql", GQL_STUB_SEED, False), tmp_path, edit)
    assert picked, "no control step expects a body"
    m = support.read_manifest(d)

    def answer(body):
        text = json.dumps(body)
        for marker, reply in bodies.items():
            if marker in text:
                return 200, json.dumps(reply).encode("utf-8")
        return 200, ERRORS_BODY

    with _GqlStub(m, answer) as stub:
        r = _run("check", d, "--fixed", "--url", stub.base, "--wait", "2")
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert _lines(r.stdout)[-1].startswith("RESULT MISMATCH "), r.stdout
    got = dict(_controls(r.stdout))
    for ident in picked:
        assert got.get(ident) == "FAILED", (ident, r.stdout)


def test_control_edited_to_a_value_the_real_answer_does_not_have_is_failed(trees, tmp_path):
    edited = []

    def edit(m):
        for bug in m["bugs"]:
            c = bug.get("control")
            if isinstance(c, dict) and isinstance(c.get("expect"), dict) and c["expect"].get("json_eq"):
                c["expect"]["json_eq"] = {k: "zz-not-the-answer" for k in c["expect"]["json_eq"]}
                edited.append(bug["id"])
                return

    d = None
    for seed in range(6):
        d = _edited(trees("rest", seed, True), tmp_path, edit, name="edited%d" % seed)
        if edited:
            break
    assert edited, "no control step expects an exact value"
    r = _run("check", d, "--fixed", "--as-is", "--wait", "20")
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert dict(_controls(r.stdout)).get(edited[0]) == "FAILED", r.stdout
