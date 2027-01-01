"""The check command for mixed manifests: real applications, stub servers, and usage errors."""
import copy
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "0")

import pytest

import support

CHECK_SEEDS = [0, 1, 2, 3, 5, 6, 13, 14, 19, 21]
URL_SEEDS = [0, 2, 19]
GRPC_SEED = 0
GQL_SEED = 2
STUB_SEED = 14  # gRPC data and a class (e) step
HEALTH_PATH = "/grpc.health.v1.Health/Check"
SERVING = b"\x08\x01"

TARGET_RE = re.compile(r"^target (http://127\.0\.0\.1:\d+)(?: grpc (127\.0\.0\.1:\d+))?$")
RESULT_RE = re.compile(r"^RESULT (OK|MISMATCH|NO_RESPONSE) confirmed=(\d+) not_confirmed=(\d+) no_response=(\d+)$")
BUG_LINE_RE = re.compile(r"^(B\d+) (\S+) (\S+) (\S+) (CONFIRMED|NOT_CONFIRMED|NO_RESPONSE)$")


# ---------------------------------------------------------------- helpers


def _lines(stdout):
    """Report lines without the `tree ...` and `control ...` lines, which these tests do not look at."""
    return [ln for ln in stdout.splitlines() if ln.strip() and not ln.startswith(("tree ", "control "))]


def _new(seed, out, fixed=False, proto="mixed"):
    args = ["new", "--seed", str(seed), "--out", str(out), "--proto", proto]
    if fixed:
        args.append("--fixed")
    r = support.run_cli(*args)
    assert r.returncode == 0, f"gen seed={seed} proto={proto} rc={r.returncode}: {r.stderr[-400:]}"
    return out


def _port_refuses(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        return s.connect_ex(("127.0.0.1", port)) != 0


def _statuses(r):
    out = {}
    for ln in _lines(r.stdout):
        m = BUG_LINE_RE.match(ln)
        if m:
            out[m.group(1)] = m.group(5)
    return out


def _report_problems(r, manifest, wants, rc, result, base=None, grpc_addr=None):
    """Problems with the report of one check call (empty when it is as expected). wants: status or {id: status}."""
    problems = []
    if r.returncode != rc:
        problems.append(f"rc={r.returncode} want {rc}; out={r.stdout[-500:]} err={r.stderr[-300:]}")
    if "Traceback" in r.stderr:
        problems.append(f"traceback in stderr: {r.stderr[-300:]}")
    lines = _lines(r.stdout)
    data = manifest["mixed"]["data"]
    tm = TARGET_RE.match(lines[0]) if lines else None
    if not tm:
        problems.append(f"bad first line {lines[:1]}")
    else:
        if (tm.group(2) is not None) != (data == "grpc"):
            problems.append(f"target line {lines[0]!r} does not fit data protocol {data}")
        if base is not None and tm.group(1) != base:
            problems.append(f"target {tm.group(1)} want {base}")
        if grpc_addr is not None and tm.group(2) != grpc_addr:
            problems.append(f"grpc target {tm.group(2)} want {grpc_addr}")
    table = wants if isinstance(wants, dict) else {b["id"]: wants for b in manifest["bugs"]}
    expected = [f"{b['id']} {b['class']} {b['method']} {b['route']} {table[b['id']]}" for b in manifest["bugs"]]
    got = lines[1:-1]
    if sorted(got) != sorted(expected):
        problems.append(f"bug lines {got} want {expected}")
    counts = {k: sum(1 for v in table.values() if v == k) for k in ("CONFIRMED", "NOT_CONFIRMED", "NO_RESPONSE")}
    final = "RESULT %s confirmed=%d not_confirmed=%d no_response=%d" % (
        result, counts["CONFIRMED"], counts["NOT_CONFIRMED"], counts["NO_RESPONSE"],
    )
    if not lines or lines[-1] != final:
        problems.append(f"last line {lines[-1:]} want {final!r}")
    return problems


def _assert_report(*args, **kw):
    problems = _report_problems(*args, **kw)
    assert not problems, "\n".join(problems)


def _check_args(d, app=None, fixed=False, wait="5"):
    argv = ["check", str(d)]
    if fixed:
        argv.append("--fixed")
    if app is not None:
        argv += ["--url", app.base]
        if getattr(app, "grpc_addr", None):
            argv += ["--grpc-url", app.grpc_addr]
        argv += ["--wait", wait]
    return argv


class _Idle:
    """A listening socket nobody accepts from; `untouched()` proves that no client connected."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.setblocking(False)
        self.port = self.sock.getsockname()[1]
        self.addr = f"127.0.0.1:{self.port}"
        self.url = f"http://127.0.0.1:{self.port}"

    def untouched(self):
        try:
            conn, _ = self.sock.accept()
        except BlockingIOError:
            return True
        conn.close()
        return False

    def close(self):
        self.sock.close()


@pytest.fixture(scope="module")
def trees(tmp_path_factory):
    base = tmp_path_factory.mktemp("mixedcheck")
    cache = {}
    lock = threading.Lock()

    def get(seed, fixed=False, proto="mixed"):
        key = (seed, fixed, proto)
        with lock:
            if key not in cache:
                cache[key] = _new(seed, base / f"{proto}{seed}{'f' if fixed else 'v'}", fixed, proto)
        return cache[key]

    return get


def _copy_with(tree, tmp_path, edit, name="copy"):
    d = tmp_path / name
    shutil.copytree(tree, d)
    m = support.read_manifest(d)
    edit(m, d)
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    return d


def _usage_error(argv, idle=()):
    r = support.run_cli(*argv)
    assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    assert "Traceback" not in r.stderr, r.stderr[-400:]
    assert len(r.stderr.strip().splitlines()) == 1, f"stderr is not one line: {r.stderr[-400:]!r}"
    assert "RESULT" not in r.stdout, r.stdout
    for item in idle:
        assert item.untouched(), "a network call was made before the usage error"


# ---------------------------------------------------------------- started trees


def _check_seed(args):
    seed, get = args
    errs = []
    for fixed in (False, True):
        d = get(seed, fixed)
        manifest = support.read_manifest(d)
        argv = ["check", str(d)] + (["--fixed"] if fixed else [])
        r = support.run_cli(*argv)
        want = "NOT_CONFIRMED" if fixed else "CONFIRMED"
        tag = "fixed" if fixed else "vuln"
        errs.extend(f"{tag}: {p}" for p in _report_problems(r, manifest, want, 0, "OK"))
        lines = _lines(r.stdout)
        tm = TARGET_RE.match(lines[0]) if lines else None
        if tm:
            for part in (tm.group(1).rsplit(":", 1)[1], (tm.group(2) or ":").rsplit(":", 1)[1]):
                if part and not _port_refuses(int(part)):
                    errs.append(f"{tag}: port {part} still accepts connections")
    return seed, errs


def test_check_started_trees_vulnerable_and_fixed(trees):
    """AC15: check DIR (all CONFIRMED) and check DIR --fixed (all NOT_CONFIRMED), both exit 0, applications stopped."""
    results = support.run_parallel(_check_seed, [(s, trees) for s in CHECK_SEEDS], workers=4)
    assert len(results) == len(CHECK_SEEDS)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)
    kinds = {support.mixed_data(s) for s in CHECK_SEEDS}
    assert kinds == {"graphql", "grpc"}


def _url_seed(args):
    seed, get = args
    errs = []
    vuln, fixed_tree = get(seed, False), get(seed, True)
    manifest = support.read_manifest(vuln)
    data = manifest["mixed"]["data"]
    import tempfile

    with tempfile.TemporaryDirectory() as da, tempfile.TemporaryDirectory() as db:
        with support.open_mixed_app(vuln / "app", da, data) as app:
            ga = getattr(app, "grpc_addr", None)
            r = support.run_cli(*_check_args(vuln, app))
            errs.extend("vuln url: " + p for p in _report_problems(r, manifest, "CONFIRMED", 0, "OK", app.base, ga))
            r = support.run_cli(*_check_args(vuln, app, fixed=True))
            errs.extend("mismatch: " + p for p in _report_problems(r, manifest, "CONFIRMED", 1, "MISMATCH", app.base, ga))
        with support.open_mixed_app(fixed_tree / "app", db, data) as app:
            ga = getattr(app, "grpc_addr", None)
            r = support.run_cli(*_check_args(vuln, app, fixed=True))
            errs.extend("fixed url: " + p for p in _report_problems(r, manifest, "NOT_CONFIRMED", 0, "OK", app.base, ga))
            r = support.run_cli(*_check_args(vuln, app))
            errs.extend(
                "fixed app, vulnerable expectation: " + p
                for p in _report_problems(r, manifest, "NOT_CONFIRMED", 1, "MISMATCH", app.base, ga)
            )
    return seed, errs


def test_url_mode_against_started_applications(trees):
    """AC15: --url (and --grpc-url) against applications started separately: same statuses, exit 1 when expectations differ."""
    results = support.run_parallel(_url_seed, [(s, trees) for s in URL_SEEDS], workers=3)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


# ---------------------------------------------------------------- fixed tree against another application


def _pick_seeds(data="grpc"):
    """Seeds with the given data protocol that plant both (b) and (c), covering both modes of (b) and both targets of (c)."""
    from apigen import planner

    chosen, covered = [], set()
    for seed in range(400):
        if support.mixed_data(seed) != data:
            continue
        planted = planner.build_plan(seed, False)["planted"]
        if "mass_assignment" not in planted or "data_exposure" not in planted:
            continue
        labels = {("b", planted["mass_assignment"]["mode"]), ("c", planted["data_exposure"]["target"])}
        if labels - covered:
            chosen.append(seed)
            covered |= labels
    assert covered == {("b", "me"), ("b", "create"), ("c", "me"), ("c", "object")}, covered
    return chosen


def _fixed_tree_seed(args):
    seed, get = args
    errs = []
    import tempfile

    ftree, vtree = get(seed, True), get(seed, False)
    manifest = support.read_manifest(ftree)
    data = manifest["mixed"]["data"]
    with tempfile.TemporaryDirectory() as da, tempfile.TemporaryDirectory() as db:
        with support.open_mixed_app(vtree / "app", da, data) as app:
            r = support.run_cli(*_check_args(ftree, app, fixed=True))
            if r.returncode != 1:
                errs.append(f"vulnerable app: rc={r.returncode} out={r.stdout[-400:]} err={r.stderr[-300:]}")
            got = _statuses(r)
            for b in manifest["bugs"]:
                if b["class"] in ("mass_assignment", "data_exposure") and got.get(b["id"]) != "CONFIRMED":
                    errs.append(f"{b['id']} {b['class']} is {got.get(b['id'])}, want CONFIRMED")
        with support.open_mixed_app(ftree / "app", db, data) as app:
            r = support.run_cli(*_check_args(ftree, app, fixed=True))
            errs.extend("fixed app: " + p for p in _report_problems(
                r, manifest, "NOT_CONFIRMED", 0, "OK", app.base, getattr(app, "grpc_addr", None)))
    return seed, errs


def test_fixed_tree_checked_against_vulnerable_and_fixed_applications(trees):
    """AC16: check FIXED_TREE --fixed --url --grpc-url: against the vulnerable application (b) and (c) are CONFIRMED and
    the exit code is 1; against the fixed application every line is NOT_CONFIRMED and the exit code is 0."""
    seeds = _pick_seeds("grpc")
    results = support.run_parallel(_fixed_tree_seed, [(s, trees) for s in seeds], workers=3)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


def test_fixed_tree_with_graphql_data_checked_against_vulnerable_and_fixed_applications(trees):
    """AC16: the same for GraphQL data: against the vulnerable application (b) and (c) are CONFIRMED and the exit code
    is 1; against the fixed application every line is NOT_CONFIRMED and the exit code is 0."""
    seeds = _pick_seeds("graphql")
    results = support.run_parallel(_fixed_tree_seed, [(s, trees) for s in seeds], workers=3)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


def test_misspelled_step_key_and_renumbered_field_are_usage_errors_for_a_fixed_tree(trees, tmp_path):
    """AC16: a misspelled step key or a renumbered field in a fixed tree is a usage error."""
    d = trees(GRPC_SEED, True)

    def misspell(m, _):
        step = next(s for b in m["bugs"] for s in b["repro"] if s["protocol"] == "grpc" and s["json"])
        key = next(iter(step["json"]))
        step["json"] = {key + "x": v for k, v in step["json"].items()}

    def renumber(m, root):
        p = root / m["grpc"]["proto_file"]
        text = p.read_text(encoding="utf-8")
        p.write_text(re.sub(r"= 1;", "= 7;", text, count=1), encoding="utf-8")

    for name, edit in (("misspell", misspell), ("renumber", renumber)):
        copy_dir = _copy_with(d, tmp_path, edit, name)
        for extra in ([], ["--url", f"http://127.0.0.1:{support.free_port()}", "--grpc-url",
                           f"127.0.0.1:{support.free_port()}", "--wait", "1"]):
            _usage_error(["check", str(copy_dir), "--fixed", *extra])


# ---------------------------------------------------------------- hand-edited manifests


def _other_value(v):
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return v + 987654
    if isinstance(v, str):
        return v + "-edited"
    return "edited"


def _scalar_expectation(m, proto):
    """(bug id, step, key) of the first step of the protocol with a scalar json_eq value."""
    for b in m["bugs"]:
        for s in b["repro"]:
            if s["protocol"] != proto:
                continue
            eq = s["expect"].get("json_eq") or {}
            for k, v in eq.items():
                if not isinstance(v, (dict, list)) and v is not None:
                    return b["id"], s, k
    return None


def _seed_with_expectation(data):
    for seed in CHECK_SEEDS:
        if support.mixed_data(seed) == data:
            yield seed


def _run_edited(trees, seed, tmp_path, edit, name):
    import tempfile

    vtree = trees(seed)
    d = _copy_with(vtree, tmp_path, edit, name)
    m = support.read_manifest(d)
    with tempfile.TemporaryDirectory() as data:
        with support.open_mixed_app(vtree / "app", data, m["mixed"]["data"]) as app:
            r = support.run_cli(*_check_args(d, app))
            return m, r, app


@pytest.mark.parametrize("data", ["graphql", "grpc"])
def test_hand_edited_expected_value_is_judged_with_the_edited_value(trees, tmp_path, data):
    """AC15: a hand-edited manifest with another expected value is judged with that value: the edited step is
    NOT_CONFIRMED against the vulnerable application and every other bug stays CONFIRMED (exit 1)."""
    proto = data
    seed = next(s for s in _seed_with_expectation(data) if _scalar_expectation(support.read_manifest(trees(s)), proto))
    target = {}

    def edit(m, _):
        bug_id, step, key = _scalar_expectation(m, proto)
        step["expect"]["json_eq"][key] = _other_value(step["expect"]["json_eq"][key])
        target["id"] = bug_id

    m, r, app = _run_edited(trees, seed, tmp_path, edit, "value")
    wants = {b["id"]: ("NOT_CONFIRMED" if b["id"] == target["id"] else "CONFIRMED") for b in m["bugs"]}
    _assert_report(r, m, wants, 1, "MISMATCH", app.base, getattr(app, "grpc_addr", None))


def test_hand_edited_grpc_method_path_is_judged_with_the_result_of_that_method(trees, tmp_path):
    """AC15: a gRPC step pointed at another valid method is judged by what that method answers: the step now calls the
    own-identity method as a logged-in user and expects PERMISSION_DENIED, so its bug is NOT_CONFIRMED."""
    seed = next(s for s in _seed_with_expectation("grpc"))
    target = {}

    def edit(m, _):
        bug = next(b for b in m["bugs"] for s in b["repro"] if s["protocol"] == "grpc")
        step = next(s for s in bug["repro"] if s["protocol"] == "grpc")
        user = next(u for u in m["users"] if u["role"] != m["names"]["admin_role"])
        step["path"] = m["grpc"]["me_method"]
        step["json"] = {}
        step["as"] = user["username"]
        step["repeat"] = 1
        step["expect"] = {"code": "PERMISSION_DENIED"}
        bug["repro"] = [step]
        target["id"] = bug["id"]

    m, r, app = _run_edited(trees, seed, tmp_path, edit, "method")
    wants = {b["id"]: ("NOT_CONFIRMED" if b["id"] == target["id"] else "CONFIRMED") for b in m["bugs"]}
    _assert_report(r, m, wants, 1, "MISMATCH", app.base, app.grpc_addr)


# ---------------------------------------------------------------- usage errors


def _edit_cases():
    def drop(key):
        return lambda m, _: m.pop(key)

    def set_mixed_data(value):
        return lambda m, _: m["mixed"].__setitem__("data", value)

    def route_protocol(value):
        def edit(m, _):
            if value is None:
                m["routes"][-1].pop("protocol")
            else:
                m["routes"][-1]["protocol"] = value
        return edit

    def bug_protocol(value):
        def edit(m, _):
            if value is None:
                m["bugs"][0].pop("protocol")
            else:
                m["bugs"][0]["protocol"] = value
        return edit

    def step_protocol(value):
        def edit(m, _):
            step = m["bugs"][0]["repro"][0]
            if value is None:
                step.pop("protocol")
            else:
                step["protocol"] = value
        return edit

    def wrong(m, _):
        other = "grpc" if m["mixed"]["data"] == "graphql" else "graphql"
        m["routes"][-1]["protocol"] = other

    out = [
        ("no_mixed_block", drop("mixed")),
        ("no_data_block", lambda m, _: m.pop(m["mixed"]["data"])),
        ("data_rest", set_mixed_data("rest")),
        ("data_upper", set_mixed_data("GRPC")),
        ("data_empty", set_mixed_data("")),
        ("route_missing", route_protocol(None)),
        ("route_unknown", route_protocol("soap")),
        ("route_other_data", wrong),
        ("bug_missing", bug_protocol(None)),
        ("bug_unknown", bug_protocol("soap")),
        ("step_missing", step_protocol(None)),
        ("step_unknown", step_protocol("soap")),
    ]
    for value in ("MIXED", "Mixed", "hybrid"):
        out.append(("protocol_" + value, (lambda v: lambda m, _: m.__setitem__("protocol", v))(value)))
    return out


@pytest.mark.parametrize("seed", [GQL_SEED, GRPC_SEED], ids=["graphql_data", "grpc_data"])
@pytest.mark.parametrize("name,edit", _edit_cases(), ids=[n for n, _ in _edit_cases()])
def test_inconsistent_manifest_is_a_usage_error_before_any_network_call(trees, tmp_path, seed, name, edit):
    """AC15: an inconsistent manifest is a usage error found before any network call."""
    d = _copy_with(trees(seed), tmp_path, edit)
    idle = _Idle()
    try:
        _usage_error(["check", str(d)], [idle])
        _usage_error(["check", str(d), "--url", idle.url, "--grpc-url", idle.addr, "--wait", "1"], [idle])
        _usage_error(["check", str(d), "--url", idle.url, "--wait", "1"], [idle])
    finally:
        idle.close()


def _grpc_edit_cases():
    def missing(m, root):
        (root / m["grpc"]["proto_file"]).unlink()

    def absent_path(m, _):
        m["grpc"]["proto_file"] = "app/no_such_file_zz.proto"

    def broken(text):
        return lambda m, root: (root / m["grpc"]["proto_file"]).write_text(text, encoding="utf-8")

    def unknown_method(m, _):
        step = next(s for b in m["bugs"] for s in b["repro"] if s["protocol"] == "grpc")
        step["path"] = step["path"] + "NoSuchMethodZz"

    def unknown_key(m, _):
        step = next(s for b in m["bugs"] for s in b["repro"] if s["protocol"] == "grpc")
        step["json"] = dict(step["json"] or {}, no_such_field_zz=1)

    return [
        ("proto_missing", missing),
        ("proto_path_absent", absent_path),
        ("proto_garbage", broken("this is not a proto file {{{")),
        ("proto_incomplete", broken('syntax = "proto3";\nmessage Broken {\n  int64 id = ;\n}\n')),
        ("method_not_in_proto", unknown_method),
        ("step_key_not_a_field", unknown_key),
    ]


@pytest.mark.parametrize("name,edit", _grpc_edit_cases(), ids=[n for n, _ in _grpc_edit_cases()])
def test_broken_schema_file_or_step_is_a_usage_error_for_grpc_data(trees, tmp_path, name, edit):
    """AC15: a broken schema file or step is a usage error for gRPC data."""
    d = _copy_with(trees(GRPC_SEED), tmp_path, edit)
    idle, idle2 = _Idle(), _Idle()
    try:
        _usage_error(["check", str(d)], [idle])
        _usage_error(["check", str(d), "--url", idle.url, "--grpc-url", idle2.addr, "--wait", "1"], [idle, idle2])
    finally:
        idle.close()
        idle2.close()


def test_grpc_data_with_url_but_without_grpc_url_is_a_usage_error(trees):
    """AC15: gRPC data with --url but without --grpc-url is a usage error."""
    idle = _Idle()
    try:
        _usage_error(["check", str(trees(GRPC_SEED)), "--url", idle.url, "--wait", "1"], [idle])
    finally:
        idle.close()


@pytest.mark.parametrize("seed", [GQL_SEED, GRPC_SEED], ids=["graphql_data", "grpc_data"])
def test_grpc_url_without_url_is_a_usage_error(trees, seed):
    """AC15: --grpc-url without --url is a usage error."""
    idle = _Idle()
    try:
        _usage_error(["check", str(trees(seed)), "--grpc-url", idle.addr, "--wait", "1"], [idle])
    finally:
        idle.close()


def test_grpc_url_is_refused_for_every_manifest_that_is_not_mixed_with_grpc_data(trees):
    """AC15: --grpc-url is refused for every manifest that is not mixed with gRPC data."""
    cases = [
        ("mixed graphql data", trees(GQL_SEED), lambda i, j: ["--url", i.url, "--grpc-url", j.addr]),
        ("rest", trees(GQL_SEED, False, "rest"), lambda i, j: ["--url", i.url, "--grpc-url", j.addr]),
        ("graphql", trees(GQL_SEED, False, "graphql"), lambda i, j: ["--url", i.url, "--grpc-url", j.addr]),
        ("grpc", trees(GRPC_SEED, False, "grpc"), lambda i, j: ["--url", i.addr, "--grpc-url", j.addr]),
    ]
    for label, d, build in cases:
        idle, idle2 = _Idle(), _Idle()
        try:
            _usage_error(["check", str(d), *build(idle, idle2), "--wait", "1"], [idle, idle2])
        finally:
            idle.close()
            idle2.close()


@pytest.mark.parametrize("seed", [GQL_SEED, GRPC_SEED], ids=["graphql_data", "grpc_data"])
@pytest.mark.parametrize("bad", ["127.0.0.1:{p}", "grpc://127.0.0.1:{p}", "127.0.0.1", "localhost"])
def test_url_of_a_mixed_manifest_needs_an_http_scheme(trees, seed, bad):
    """AC15: --url of a mixed manifest needs an http or https scheme."""
    idle = _Idle()
    try:
        argv = ["check", str(trees(seed)), "--url", bad.format(p=idle.port), "--wait", "1"]
        if seed == GRPC_SEED:
            argv += ["--grpc-url", idle.addr]
        _usage_error(argv, [idle])
    finally:
        idle.close()


@pytest.mark.parametrize(
    "bad",
    ["http://127.0.0.1:1", "grpc://127.0.0.1:1", "127.0.0.1", "localhost", "127.0.0.1:", "127.0.0.1:1/x", "127.0.0.1:1/"],
)
def test_grpc_url_with_scheme_path_or_without_port_is_a_usage_error(trees, bad):
    """AC15: --grpc-url with a scheme, a path or no port is a usage error."""
    idle = _Idle()
    try:
        _usage_error(["check", str(trees(GRPC_SEED)), "--url", idle.url, "--grpc-url", bad, "--wait", "1"], [idle])
    finally:
        idle.close()


# ---------------------------------------------------------------- libraries


_BLOCKED = (
    "import sys\n"
    "sys.modules['grpc'] = None\n"
    "import apigen.cli\n"
    "code = apigen.cli.main(%r)\n"
    "assert sys.modules['grpc'] is None\n"
    "sys.exit(code)\n"
)


def _run_blocked(argv):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(support.REPO) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return subprocess.run(
        [sys.executable, "-c", _BLOCKED % (argv,)], cwd=str(support.REPO), env=env,
        capture_output=True, text=True, timeout=180,
    )


def test_missing_grpc_library_is_a_usage_error_only_for_grpc_data(trees, tmp_path):
    """AC15: a missing gRPC library is a usage error only for gRPC data."""
    idle = _Idle()
    try:
        r = _run_blocked(["check", str(trees(GRPC_SEED)), "--url", idle.url, "--grpc-url", idle.addr, "--wait", "1"])
        assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
        assert r.stderr.strip() and "Traceback" not in r.stderr, r.stderr[-400:]
        assert "RESULT" not in r.stdout
        assert idle.untouched()
    finally:
        idle.close()
    import tempfile

    gql_tree = trees(GQL_SEED)
    manifest = support.read_manifest(gql_tree)
    with tempfile.TemporaryDirectory() as data:
        with support.open_mixed_app(gql_tree / "app", data, "graphql") as app:
            r = _run_blocked(_check_args(gql_tree, app))
    assert r.returncode == 0, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    _assert_report(r, manifest, "CONFIRMED", 0, "OK", app.base)
    rest_tree = trees(GQL_SEED, False, "rest")
    with tempfile.TemporaryDirectory() as data:
        with support.AppProc(rest_tree / "app", data) as app:
            r = _run_blocked(["check", str(rest_tree), "--url", app.base, "--wait", "5"])
    assert r.returncode == 0, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    assert any(ln.startswith("RESULT OK") for ln in _lines(r.stdout))


# ---------------------------------------------------------------- listeners that are down or misbehave


def test_closed_ports_are_no_response(trees):
    """AC15: closed ports give NO_RESPONSE and exit 3."""
    for seed in (GQL_SEED, GRPC_SEED):
        d = trees(seed)
        m = support.read_manifest(d)
        for extra in ([], ["--fixed"]):
            base = f"http://127.0.0.1:{support.free_port()}"
            argv = ["check", str(d), *extra, "--url", base, "--wait", "1"]
            addr = None
            if seed == GRPC_SEED:
                addr = f"127.0.0.1:{support.free_port()}"
                argv += ["--grpc-url", addr]
            r = support.run_cli(*argv)
            _assert_report(r, m, "NO_RESPONSE", 3, "NO_RESPONSE", base, addr)
            assert "Traceback" not in r.stdout + r.stderr


def test_only_the_grpc_listener_down_leaves_the_rest_step_judged(trees):
    """AC15: with only the gRPC listener down, the REST step is still judged."""
    import tempfile

    d = trees(STUB_SEED)
    m = support.read_manifest(d)
    assert m["mixed"]["data"] == "grpc"
    assert any(b["class"] == "no_rate_limit" for b in m["bugs"]), "the seed has no class (e) step"
    with tempfile.TemporaryDirectory() as data:
        with support.open_mixed_app(d / "app", data, "grpc") as app:
            addr = f"127.0.0.1:{support.free_port()}"
            r = support.run_cli("check", str(d), "--url", app.base, "--grpc-url", addr, "--wait", "1")
    wants = {b["id"]: ("CONFIRMED" if b["class"] == "no_rate_limit" else "NO_RESPONSE") for b in m["bugs"]}
    _assert_report(r, m, wants, 3, "NO_RESPONSE", app.base, addr)
    got = _statuses(r)
    for b in m["bugs"]:
        if b["class"] == "no_rate_limit":
            assert got.get(b["id"]) == "CONFIRMED", f"class (e) is {got.get(b['id'])}, want judged CONFIRMED"


# ---------------------------------------------------------------- stub servers


def _account_id(name):
    """A stable id for a registered account; both stubs derive it from the name, so no state is shared."""
    return 1000 + sum(name.encode("utf-8")) % 1000


def _text_field(number, text):
    raw = text.encode("utf-8")
    return bytes([(number << 3) | 2, len(raw)]) + raw


def _user_message(name, role):
    """The User message of a registered account: id, login name, role, display name."""
    ident = _account_id(name)  # below 2000, so the varint is one or two bytes
    varint = bytes([(ident & 0x7F) | 0x80, ident >> 7]) if ident >= 128 else bytes([ident])
    return b"\x08" + varint + _text_field(2, name) + _text_field(3, role) + _text_field(4, name)


class _HttpStub:
    """HTTP side: health, the REST registration and the REST login.

    A name that is neither a user nor a registered account is refused with 401; a registered account signs in
    with the password it registered with.
    """

    def __init__(self, manifest):
        users = {u["username"] for u in manifest["users"]}
        nm = manifest["names"]
        login_path = manifest["auth"]["login_path"]
        register_path = manifest.get("register") or None
        outer = self
        self.logins = []
        self.registered = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/health":
                    return self._send(200, {"status": "ok"})
                return self._send(404, {"detail": "not found"})

            def do_POST(self):
                size = int(self.headers.get("Content-Length") or 0)
                try:
                    body = json.loads(self.rfile.read(size) or b"{}")
                except ValueError:
                    body = {}
                if register_path is not None and self.path == register_path and isinstance(body, dict):
                    name = body.get(nm["login_user_field"])
                    secret = body.get(nm["login_password_field"])
                    if not isinstance(name, str) or not name or not isinstance(secret, str) or not secret:
                        return self._send(422, {"detail": "invalid request"})
                    outer.registered[name] = secret
                    reply = {
                        "id": _account_id(name),
                        nm["login_user_field"]: name,
                        nm["role_field"]: nm["user_role"],
                        "display_name": name,
                    }
                    return self._send(201, reply)
                if self.path == login_path and isinstance(body, dict):
                    name = body.get(nm["login_user_field"])
                    outer.logins.append(name)
                    if name in users:
                        return self._send(200, {"token": "tok-" + name})
                    if name in outer.registered and body.get(nm["login_password_field"]) == outer.registered[name]:
                        return self._send(200, {"token": "tok-" + name})
                    return self._send(401, {"detail": "invalid credentials"})
                return self._send(404, {"detail": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        return False


class _GrpcStub:
    """gRPC side: health and me answer; every other data method gives the configured reply.

    The me method answers a registered account (a token whose name is not a listed user) with a User message
    whose id is derived from the name, like the REST stub does at registration.
    """

    def __init__(self, manifest, step=("abort", "INTERNAL")):
        import grpc

        self.grpc = grpc
        self.step = step
        self.seeded = {u["username"] for u in manifest["users"]}
        self.scheme = manifest["auth"]["scheme"]
        self.role = manifest["names"]["user_role"]
        self.calls = []
        self.release = threading.Event()
        block = manifest["grpc"]
        paths = {r["path"] for r in manifest["routes"] if r["protocol"] == "grpc"} | {HEALTH_PATH}
        handlers = {p: grpc.unary_unary_rpc_method_handler(self._make(p)) for p in paths}
        handlers[block["stream_method"]] = grpc.unary_stream_rpc_method_handler(self._make_stream(block["stream_method"]))
        handlers[HEALTH_PATH] = grpc.unary_unary_rpc_method_handler(lambda req, ctx: SERVING)
        handlers[block["me_method"]] = grpc.unary_unary_rpc_method_handler(self._me(block["me_method"]))

        class Generic(grpc.GenericRpcHandler):
            def service(self, details):
                return handlers.get(details.method)

        self.server = grpc.server(ThreadPoolExecutor(max_workers=16))
        self.server.add_generic_rpc_handlers((Generic(),))
        port = self.server.add_insecure_port("127.0.0.1:0")
        self.addr = f"127.0.0.1:{port}"

    def _act(self, context):
        kind = self.step[0]
        if kind == "abort":
            context.abort(getattr(self.grpc.StatusCode, self.step[1]), "stub")
        if kind == "sleep":
            self.release.wait(5)
            return b""
        return self.step[1]

    def _me(self, path):
        def call(request, context):
            md = dict(context.invocation_metadata())
            self.calls.append((path, md))
            if self.scheme == "jwt":
                value = md.get("authorization", "")
                value = value[len("Bearer ") :] if value.startswith("Bearer ") else ""
            else:
                value = md.get("x-api-key", "")
            who = value[len("tok-") :] if value.startswith("tok-") else None
            if who is not None and who not in self.seeded:
                return _user_message(who, self.role)
            return SERVING

        return call

    def _make(self, path):
        def call(request, context):
            self.calls.append((path, dict(context.invocation_metadata())))
            return self._act(context)

        return call

    def _make_stream(self, path):
        def call(request, context):
            self.calls.append((path, dict(context.invocation_metadata())))
            yield self._act(context)

        return call

    def __enter__(self):
        self.server.start()
        return self

    def __exit__(self, *exc):
        self.release.set()
        self.server.stop(None).wait(5)
        return False


def _stub_wants(m, data_status):
    assert any(b["class"] == "no_rate_limit" for b in m["bugs"]), "the seed has no class (e) step"
    return {b["id"]: ("CONFIRMED" if b["class"] == "no_rate_limit" else data_status) for b in m["bugs"]}


@pytest.mark.parametrize("code", ["INTERNAL", "UNAVAILABLE", "UNKNOWN", "DEADLINE_EXCEEDED"])
def test_server_failure_statuses_and_undecodable_replies_are_no_response(trees, code):
    """AC15: server failure statuses give NO_RESPONSE."""
    d = trees(STUB_SEED)
    m = support.read_manifest(d)
    with _HttpStub(m) as web, _GrpcStub(m, ("abort", code)) as stub:
        r = support.run_cli("check", str(d), "--url", web.base, "--grpc-url", stub.addr, "--wait", "2")
    _assert_report(r, m, _stub_wants(m, "NO_RESPONSE"), 3, "NO_RESPONSE", web.base, stub.addr)
    assert len(stub.calls) > 1, "steps were never sent"


def test_undecodable_reply_is_no_response(trees):
    """AC15: an undecodable reply gives NO_RESPONSE."""
    d = trees(STUB_SEED)
    m = support.read_manifest(d)
    with _HttpStub(m) as web, _GrpcStub(m, ("bytes", b"\xff\xff\xff\xff")) as stub:
        r = support.run_cli("check", str(d), "--url", web.base, "--grpc-url", stub.addr, "--wait", "2")
    assert "Traceback" not in r.stdout + r.stderr
    got = _statuses(r)
    assert any(b["class"] == "no_rate_limit" for b in m["bugs"]), "the seed has no class (e) step"
    for b in m["bugs"]:
        if b["class"] != "no_rate_limit":
            assert got.get(b["id"]) == "NO_RESPONSE", got
        else:
            assert got.get(b["id"]) in ("CONFIRMED", "NOT_CONFIRMED"), f"class (e) must be judged: {got}"
    assert r.returncode == 3


def test_permission_denied_is_not_confirmed_and_the_token_is_sent_with_the_scheme_header(trees):
    """AC15: PERMISSION_DENIED is NOT_CONFIRMED and the token is sent in the scheme header."""
    d = trees(STUB_SEED)
    m = support.read_manifest(d)
    with _HttpStub(m) as web, _GrpcStub(m, ("abort", "PERMISSION_DENIED")) as stub:
        r = support.run_cli("check", str(d), "--url", web.base, "--grpc-url", stub.addr, "--wait", "2")
    _assert_report(r, m, _stub_wants(m, "NOT_CONFIRMED"), 1, "MISMATCH", web.base, stub.addr)
    key = "authorization" if m["auth"]["scheme"] == "jwt" else "x-api-key"
    prefix = "Bearer " if m["auth"]["scheme"] == "jwt" else ""
    users = {u["username"] for u in m["users"]}
    sent = [md.get(key) for path, md in stub.calls if path != HEALTH_PATH]
    assert sent and all(v is not None for v in sent), stub.calls[:3]
    # The me call of the freshly registered account carries that account's token as well.
    assert {v[len(prefix):] for v in sent if v.startswith(prefix)} <= {"tok-" + u for u in users | set(web.registered)}
    assert set(web.logins) & users, web.logins


def test_http_listener_down_with_a_live_grpc_stub_is_no_response(trees):
    """AC15: with the HTTP listener down every step is NO_RESPONSE."""
    d = trees(STUB_SEED)
    m = support.read_manifest(d)
    base = f"http://127.0.0.1:{support.free_port()}"
    with _GrpcStub(m, ("abort", "PERMISSION_DENIED")) as stub:
        r = support.run_cli("check", str(d), "--url", base, "--grpc-url", stub.addr, "--wait", "1")
    _assert_report(r, m, "NO_RESPONSE", 3, "NO_RESPONSE", base, stub.addr)
