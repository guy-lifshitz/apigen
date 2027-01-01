"""Check command for gRPC manifests: AC14 and AC15 (seed coverage of the check set)."""
import copy
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "0")

import pytest

import support

CHECK_SEEDS = [0, 1, 5, 10, 12, 13, 15, 16, 17, 18]
URL_SEEDS = [0, 15, 17]
STUB_SEED = 13

HEALTH_PATH = "/grpc.health.v1.Health/Check"
SERVING = b"\x08\x01"

TARGET_RE = re.compile(r"^target (127\.0\.0\.1):(\d+)$")
RESULT_RE = re.compile(
    r"^RESULT (OK|MISMATCH|NO_RESPONSE) confirmed=(\d+) not_confirmed=(\d+) no_response=(\d+)$"
)
BUG_LINE_RE = re.compile(r"^(B\d+) (\S+) GRPC (\S+) (CONFIRMED|NOT_CONFIRMED|NO_RESPONSE)$")

COMMON_CLASSES = {"bola", "mass_assignment", "data_exposure", "bfla", "no_rate_limit"}


def _new_grpc(seed, out, fixed=False):
    args = ["new", "--seed", str(seed), "--out", str(out), "--proto", "grpc"]
    if fixed:
        args.append("--fixed")
    return support.run_cli(*args)


def _lines(stdout):
    """Report lines without the `tree ...` and `control ...` lines, which these tests do not look at."""
    return [ln for ln in stdout.splitlines() if ln.strip() and not ln.startswith(("tree ", "control "))]


def _control_lines(stdout):
    return [ln for ln in stdout.splitlines() if ln.startswith("control ")]


def _port_refuses(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        return s.connect_ex(("127.0.0.1", port)) != 0


def _report_problems(r, manifest, want, rc, result, target=None):
    """Return a list of problems with the report of one check call (empty when it is as expected)."""
    problems = []
    if r.returncode != rc:
        problems.append(f"rc={r.returncode} want {rc}; out={r.stdout[-500:]} err={r.stderr[-300:]}")
    if "Traceback" in r.stderr:
        problems.append(f"traceback in stderr: {r.stderr[-300:]}")
    lines = _lines(r.stdout)
    if not lines or not TARGET_RE.match(lines[0]):
        problems.append(f"bad first line {lines[:1]}")
    if target is not None and lines[:1] != [f"target {target}"]:
        problems.append(f"first line {lines[:1]} want target {target}")
    bugs = manifest["bugs"]
    wants = want if isinstance(want, dict) else {b["id"]: want for b in bugs}
    expected = []
    for b in bugs:
        if b["method"] != "GRPC":
            problems.append(f"manifest bug {b['id']} has method {b['method']}")
        expected.append(f"{b['id']} {b['class']} GRPC {b['route']} {wants[b['id']]}")
    got = lines[1:-1]
    if sorted(got) != sorted(expected):
        problems.append(f"bug lines {got} want {expected}")
    if any(not BUG_LINE_RE.match(ln) for ln in got):
        problems.append(f"malformed bug line in {got}")
    counts = {k: sum(1 for v in wants.values() if v == k) for k in ("CONFIRMED", "NOT_CONFIRMED", "NO_RESPONSE")}
    final = "RESULT %s confirmed=%d not_confirmed=%d no_response=%d" % (
        result,
        counts["CONFIRMED"],
        counts["NOT_CONFIRMED"],
        counts["NO_RESPONSE"],
    )
    if not lines or lines[-1] != final:
        problems.append(f"last line {lines[-1:]} want {final!r}")
    return problems


def _assert_report(r, manifest, want, rc, result, target=None):
    problems = _report_problems(r, manifest, want, rc, result, target)
    assert not problems, "\n".join(problems)


def _statuses(r):
    out = {}
    for ln in _lines(r.stdout):
        m = BUG_LINE_RE.match(ln)
        if m:
            out[m.group(1)] = m.group(4)
    return out


class _LazyTrees:
    """Mapping seed -> generated tree; a tree is built on first access, inside the test."""

    def __init__(self, base):
        self.base = base
        self.cache = {}

    def _build(self, seed):
        d = self.base / f"seed{seed}"
        r = _new_grpc(seed, d)
        assert r.returncode == 0, f"gen seed={seed} rc={r.returncode}: {r.stderr[-400:]}"
        return d

    def warm(self, seeds):
        todo = [s for s in seeds if s not in self.cache]
        for s, d in support.run_parallel(lambda s: (s, self._build(s)), todo, workers=4):
            self.cache[s] = d

    def __getitem__(self, seed):
        if seed not in self.cache:
            self.cache[seed] = self._build(seed)
        return self.cache[seed]


class _LazyManifests:
    def __init__(self, trees):
        self.trees = trees
        self.cache = {}

    def __getitem__(self, seed):
        if seed not in self.cache:
            m = support.read_manifest(self.trees[seed])
            assert m["protocol"] == "grpc", seed
            assert m["bugs"], seed
            self.cache[seed] = m
        return self.cache[seed]


@pytest.fixture(scope="module")
def trees(tmp_path_factory):
    return _LazyTrees(tmp_path_factory.mktemp("grpccheck"))


@pytest.fixture(scope="module")
def manifests(trees):
    return _LazyManifests(trees)


def _serving(addr, timeout=2):
    import grpc

    channel = grpc.insecure_channel(addr)
    try:
        return channel.unary_unary(HEALTH_PATH)(b"", timeout=timeout) == SERVING
    except grpc.RpcError:
        return False
    finally:
        channel.close()


class _GrpcApp:
    """A generated gRPC application started with its own launch command; stopped by its exact PID."""

    def __init__(self, app_dir, data_dir):
        self.app_dir = str(app_dir)
        self.data_dir = str(data_dir)
        self.proc = None
        self.addr = None
        self._err = None

    def _tail(self):
        try:
            self._err.flush()
            self._err.seek(0)
            return self._err.read().decode("utf-8", "replace")[-1500:]
        except Exception:
            return ""

    def start(self):
        for attempt in range(3):
            port = support.free_port()
            self.addr = f"127.0.0.1:{port}"
            env = dict(os.environ)
            env["APP_DATA_DIR"] = self.data_dir
            self._err = tempfile.TemporaryFile()
            self.proc = subprocess.Popen(
                [support.app_python(), "main.py", "--host", "127.0.0.1", "--port", str(port)],
                cwd=self.app_dir,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=self._err,
            )
            deadline = time.monotonic() + 30
            while True:
                if self.proc.poll() is not None:
                    break
                if _serving(self.addr):
                    return self
                if time.monotonic() > deadline:
                    tail = self._tail()
                    self.stop()
                    raise AssertionError(f"app not serving within 30s; stderr tail:\n{tail}")
                time.sleep(0.1)
            tail = self._tail()
            self.stop()
            if attempt == 2:
                raise AssertionError(f"app exited early; stderr tail:\n{tail}")
        raise AssertionError("unreachable")

    def stop(self):
        p = self.proc
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
        if self._err is not None:
            self._err.close()
            self._err = None

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.stop()
            raise

    def __exit__(self, *exc):
        self.stop()
        return False


def _check_seed(args):
    seed, d, manifest = args
    errs = []
    for fixed in (False, True):
        tag = "fixed" if fixed else "vuln"
        argv = ["check", d] + (["--fixed"] if fixed else [])
        r = support.run_cli(*argv)
        want = "NOT_CONFIRMED" if fixed else "CONFIRMED"
        errs.extend(f"{tag}: {p}" for p in _report_problems(r, manifest, want, 0, "OK"))
        lines = _lines(r.stdout)
        tm = TARGET_RE.match(lines[0]) if lines else None
        if tm and not _port_refuses(int(tm.group(2))):
            errs.append(f"{tag}: port {tm.group(2)} still accepts connections")
    return seed, errs


def test_check_seeds_vulnerable_and_fixed(trees, manifests):
    """check DIR (all CONFIRMED) and check DIR --fixed (all NOT_CONFIRMED), both exit 0, app stopped."""
    trees.warm(CHECK_SEEDS)
    items = [(s, trees[s], manifests[s]) for s in CHECK_SEEDS]
    results = support.run_parallel(_check_seed, items, workers=4)
    assert len(results) == len(CHECK_SEEDS)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


def _url_seed(args):
    seed, base_dir = args
    errs = []
    vuln = base_dir / f"v{seed}"
    fixed_tree = base_dir / f"f{seed}"
    for d, extra in ((vuln, False), (fixed_tree, True)):
        g = _new_grpc(seed, d, fixed=extra)
        if g.returncode != 0:
            return seed, [f"gen rc={g.returncode} {g.stderr[-300:]}"]
    manifest = support.read_manifest(vuln)
    data_a = base_dir / f"da{seed}"
    data_b = base_dir / f"db{seed}"
    data_a.mkdir()
    data_b.mkdir()
    with _GrpcApp(vuln / "app", data_a) as app:
        r = support.run_cli("check", vuln, "--url", app.addr)
        errs.extend("vuln url: " + p for p in _report_problems(r, manifest, "CONFIRMED", 0, "OK", app.addr))
        r = support.run_cli("check", vuln, "--fixed", "--url", app.addr)
        errs.extend("mismatch: " + p for p in _report_problems(r, manifest, "CONFIRMED", 1, "MISMATCH", app.addr))
    with _GrpcApp(fixed_tree / "app", data_b) as app:
        r = support.run_cli("check", vuln, "--fixed", "--url", app.addr)
        errs.extend("fixed url: " + p for p in _report_problems(r, manifest, "NOT_CONFIRMED", 0, "OK", app.addr))
        r = support.run_cli("check", vuln, "--url", app.addr)
        errs.extend(
            "fixed app, vulnerable expectation: "
            + p
            for p in _report_problems(r, manifest, "NOT_CONFIRMED", 1, "MISMATCH", app.addr)
        )
    return seed, errs


def test_url_mode_against_started_apps(tmp_path):
    """--url host:port against an app started separately: same statuses, mismatch exit 1 when expectations differ."""
    results = support.run_parallel(_url_seed, [(s, tmp_path) for s in URL_SEEDS], workers=3)
    assert len(results) == len(URL_SEEDS)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


def _fixed_tree_url_seed(args):
    seed, base_dir = args
    d = base_dir / f"ft{seed}"
    g = _new_grpc(seed, d, fixed=True)
    if g.returncode != 0:
        return seed, [f"gen rc={g.returncode} {g.stderr[-300:]}"]
    manifest = support.read_manifest(d)
    if not any(b["class"] == "mass_assignment" for b in manifest["bugs"]):
        return seed, None
    data = base_dir / f"dft{seed}"
    data.mkdir()
    errs = []
    with _GrpcApp(d / "app", data) as app:
        r = support.run_cli("check", d, "--fixed", "--url", app.addr)
    if r.returncode == 2:
        errs.append(f"usage error: {r.stderr[-300:]} {r.stdout[-300:]}")
    errs.extend(_report_problems(r, manifest, "NOT_CONFIRMED", 0, "OK", app.addr))
    statuses = _statuses(r)
    for b in manifest["bugs"]:
        if b["class"] == "mass_assignment" and statuses.get(b["id"]) != "NOT_CONFIRMED":
            errs.append(f"{b['id']} mass_assignment is {statuses.get(b['id'])}, want NOT_CONFIRMED")
    confirmed = [i for i, v in statuses.items() if v == "CONFIRMED"]
    if confirmed:
        errs.append(f"CONFIRMED steps against the fixed app: {confirmed}")
    return seed, errs


def test_check_fixed_tree_against_running_fixed_app_closes_mass_assignment(tmp_path):
    """check FIXED_TREE --fixed --url against the started fixed app: no usage error, class (b) NOT_CONFIRMED, exit 0."""
    results = support.run_parallel(_fixed_tree_url_seed, [(s, tmp_path) for s in CHECK_SEEDS], workers=4)
    assert len(results) == len(CHECK_SEEDS)
    ran = [(s, e) for s, e in results if e is not None]
    assert ran, "no CHECK_SEEDS manifest plants mass_assignment"
    failures = [(s, e) for s, e in ran if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:1",
        "grpc://127.0.0.1:1",
        "127.0.0.1",
        "localhost",
        "127.0.0.1:",
        "127.0.0.1:1/x",
        "127.0.0.1:1/",
    ],
)
def test_url_with_scheme_without_port_or_with_path_is_usage_error(trees, bad_url):
    d = trees[STUB_SEED]
    r = support.run_cli("check", d, "--url", bad_url, "--wait", "1")
    assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    assert r.stderr.strip(), "stderr empty"
    assert "Traceback" not in r.stderr, r.stderr[-400:]
    assert "RESULT" not in r.stdout, r.stdout


@pytest.mark.parametrize("proto", ["GRPC", "Grpc", "MIXED"])
def test_unknown_protocol_in_manifest_is_usage_error(trees, tmp_path, proto):
    d = tmp_path / "copy"
    shutil.copytree(trees[STUB_SEED], d)
    m = support.read_manifest(d)
    assert m["protocol"] == "grpc"
    m["protocol"] = proto
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    r = support.run_cli("check", d, "--wait", "2")
    assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    assert r.stderr.strip(), "stderr empty"
    assert "Traceback" not in r.stderr, r.stderr[-400:]
    assert "RESULT" not in r.stdout, r.stdout


def test_manifest_without_the_grpc_block_is_usage_error(trees, tmp_path):
    d = tmp_path / "copy"
    shutil.copytree(trees[STUB_SEED], d)
    m = support.read_manifest(d)
    assert m["protocol"] == "grpc"
    del m["grpc"]
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    for extra in ([], ["--url", f"127.0.0.1:{support.free_port()}", "--wait", "1"]):
        r = support.run_cli("check", d, *extra)
        assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
        assert r.stderr.strip(), "stderr empty"
        assert "Traceback" not in r.stderr, r.stderr[-400:]
        assert "RESULT" not in r.stdout, r.stdout


def test_missing_proto_file_is_usage_error(trees, tmp_path):
    d = tmp_path / "copy"
    shutil.copytree(trees[STUB_SEED], d)
    m = support.read_manifest(d)
    assert m["protocol"] == "grpc"
    proto = d / m["grpc"]["proto_file"]
    assert proto.is_file(), proto
    proto.unlink()
    for extra in ([], ["--url", f"127.0.0.1:{support.free_port()}", "--wait", "1"]):
        r = support.run_cli("check", d, *extra)
        assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
        assert r.stderr.strip(), "stderr empty"
        assert "Traceback" not in r.stderr, r.stderr[-400:]
        assert "RESULT" not in r.stdout, r.stdout


def _assert_usage_error_one_line(d):
    for extra in ([], ["--url", f"127.0.0.1:{support.free_port()}", "--wait", "1"]):
        r = support.run_cli("check", d, *extra)
        assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
        assert "Traceback" not in r.stderr, r.stderr[-400:]
        assert len(r.stderr.strip().splitlines()) == 1, f"stderr is not one line: {r.stderr[-400:]!r}"
        assert "RESULT" not in r.stdout, r.stdout


def test_manifest_proto_path_absent_from_the_tree_is_usage_error(trees, tmp_path):
    d = tmp_path / "copy"
    shutil.copytree(trees[STUB_SEED], d)
    m = support.read_manifest(d)
    m["grpc"]["proto_file"] = "app/no_such_file_zz.proto"
    assert not (d / m["grpc"]["proto_file"]).exists()
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    _assert_usage_error_one_line(d)


@pytest.mark.parametrize("text", ["this is not a proto file {{{", 'syntax = "proto3";\nmessage Broken {\n  int64 id = ;\n}\n'])
def test_malformed_proto_is_usage_error(trees, tmp_path, text):
    d = tmp_path / "copy"
    shutil.copytree(trees[STUB_SEED], d)
    m = support.read_manifest(d)
    (d / m["grpc"]["proto_file"]).write_text(text, encoding="utf-8")
    _assert_usage_error_one_line(d)


def test_step_json_key_that_is_not_a_request_field_is_usage_error(trees, tmp_path):
    d = tmp_path / "copy"
    shutil.copytree(trees[STUB_SEED], d)
    m = support.read_manifest(d)
    step = next(s for b in m["bugs"] for s in b["repro"] if s["path"] != m["grpc"]["login_method"])
    step["json"] = dict(step["json"] or {})
    step["json"]["no_such_field_zz"] = 1
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    _assert_usage_error_one_line(d)


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _read_varint(data, i):
    shift = 0
    val = 0
    while True:
        b = data[i]
        i += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return val, i


def _fields(data):
    """Field number -> raw value (bytes for length-delimited, int for varint) of a flat message."""
    out = {}
    i = 0
    while i < len(data):
        tag, i = _read_varint(data, i)
        num, wire = tag >> 3, tag & 7
        if wire == 2:
            n, i = _read_varint(data, i)
            out[num] = data[i : i + n]
            i += n
        elif wire == 0:
            out[num], i = _read_varint(data, i)
        else:
            raise ValueError(wire)
    return out


GARBAGE = b"\xff\xff\xff\xff"


def _account_id(name):
    """A stable id for a registered account, derived from its name so that no state is shared."""
    return 1000 + sum(name.encode("utf-8")) % 1000


def _text_field(number, text):
    raw = text.encode("utf-8")
    return _varint((number << 3) | 2) + _varint(len(raw)) + raw


def _user_message(name, role):
    """The User message of a registered account: id, login name, role, display name."""
    return b"\x08" + _varint(_account_id(name)) + _text_field(2, name) + _text_field(3, role) + _text_field(4, name)


class _GrpcStub:
    """A gRPC server answering from hand-built bytes: health, registration, login, me, and one reply for every other method.

    A reply is ("abort", "<STATUS NAME>"), ("bytes", data) or ("sleep",).
    When the manifest has a registration method, it accepts any name; a registered name then counts as a known user
    for login, and the me method answers it with a User message carrying the id given at registration.
    """

    def __init__(self, manifest, step=("abort", "INTERNAL"), me=None, login_fails=False, nobody=None):
        import grpc

        self.grpc = grpc
        self.manifest = manifest
        self.step = step
        self.me = me
        self.login_fails = login_fails
        self.nobody = nobody
        self.seeded = {u["username"] for u in manifest["users"]}
        self.known = set(self.seeded)
        self.calls = []
        self.release = threading.Event()
        gp = manifest["grpc"]
        paths = {r["path"] for r in manifest["routes"]} | {HEALTH_PATH}
        handlers = {}
        for p in paths:
            handlers[p] = grpc.unary_unary_rpc_method_handler(self._make(p))
        handlers[gp["stream_method"]] = grpc.unary_stream_rpc_method_handler(self._make_stream(gp["stream_method"]))
        handlers[HEALTH_PATH] = grpc.unary_unary_rpc_method_handler(self._health)
        handlers[gp["login_method"]] = grpc.unary_unary_rpc_method_handler(self._login)
        handlers[gp["me_method"]] = grpc.unary_unary_rpc_method_handler(self._me)
        if manifest.get("register"):
            handlers[manifest["register"]] = grpc.unary_unary_rpc_method_handler(self._register)
        outer = self

        class Generic(grpc.GenericRpcHandler):
            def service(self, details):
                outer.seen.append(details.method)
                return handlers.get(details.method)

        self.seen = []
        self.server = grpc.server(ThreadPoolExecutor(max_workers=32))
        self.server.add_generic_rpc_handlers((Generic(),))
        port = self.server.add_insecure_port("127.0.0.1:0")
        self.addr = f"127.0.0.1:{port}"

    def _act(self, action, context):
        if action[0] == "abort":
            context.abort(getattr(self.grpc.StatusCode, action[1]), "stub")
        if action[0] == "sleep":
            self.release.wait(5)
            return b""
        return action[1]

    def _record(self, path, request, context):
        md = {k: v for k, v in context.invocation_metadata()}
        self.calls.append((path, md, request))

    def _health(self, request, context):
        return SERVING

    def _login(self, request, context):
        path = self.manifest["grpc"]["login_method"]
        self._record(path, request, context)
        user = _fields(request).get(1, b"").decode("utf-8", "replace")
        if user in self.known:
            if self.login_fails:
                context.abort(self.grpc.StatusCode.UNAUTHENTICATED, "stub")
            token = b"tok-" + user.encode("utf-8")
            return b"\x0a" + _varint(len(token)) + token
        return self._act(self.nobody or self.step, context)

    def _register(self, request, context):
        self._record(self.manifest["register"], request, context)
        name = _fields(request).get(1, b"").decode("utf-8", "replace")
        if not name:
            context.abort(self.grpc.StatusCode.INVALID_ARGUMENT, "stub")
        self.known.add(name)
        return _user_message(name, self.manifest["names"]["user_role"])

    def _caller(self, md):
        """Name of the account whose token the call carries, or None."""
        if self.manifest["auth"]["scheme"] == "jwt":
            value = md.get("authorization", "")
            value = value[len("Bearer ") :] if value.startswith("Bearer ") else ""
        else:
            value = md.get("x-api-key", "")
        return value[len("tok-") :] if value.startswith("tok-") else None

    def _me(self, request, context):
        self._record(self.manifest["grpc"]["me_method"], request, context)
        if self.me is not None:
            return self._act(self.me, context)
        who = self._caller(dict(context.invocation_metadata()))
        if who in self.known and who not in self.seeded:
            return _user_message(who, self.manifest["names"]["user_role"])
        return SERVING

    def _make(self, path):
        def call(request, context):
            self._record(path, request, context)
            return self._act(self.step, context)

        return call

    def _make_stream(self, path):
        def call(request, context):
            self._record(path, request, context)
            yield self._act(self.step, context)

        return call

    def __enter__(self):
        self.server.start()
        return self

    def __exit__(self, *exc):
        self.release.set()
        self.server.stop(None).wait(5)
        return False


def _no_response_without_traceback(r, m, target=None):
    _assert_report(r, m, "NO_RESPONSE", 3, "NO_RESPONSE", target)
    assert "Traceback" not in r.stdout + r.stderr, (r.stdout + r.stderr)[-400:]


def test_stub_closed_port_is_no_response(trees, manifests):
    """Nothing listens: every bug NO_RESPONSE, RESULT NO_RESPONSE, exit 3 (plain and --fixed)."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    for extra in ([], ["--fixed"]):
        addr = f"127.0.0.1:{support.free_port()}"
        r = support.run_cli("check", d, *extra, "--url", addr, "--wait", "1")
        _no_response_without_traceback(r, m, addr)


@pytest.mark.parametrize("code", ["INTERNAL", "UNAVAILABLE", "UNKNOWN", "DEADLINE_EXCEEDED"])
def test_stub_login_ok_then_failing_status_is_no_response(trees, manifests, code):
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    for extra in ([], ["--fixed"]):
        with _GrpcStub(m, step=("abort", code)) as stub:
            r = support.run_cli("check", d, *extra, "--url", stub.addr, "--wait", "2")
        _no_response_without_traceback(r, m, stub.addr)
        stepped = {p for p, _, _ in stub.calls}
        first_paths = {b["repro"][0]["path"] for b in m["bugs"]}
        assert first_paths <= stepped, first_paths - stepped


def test_stub_permission_denied_steps_are_not_confirmed_and_reflection_is_never_asked(trees, manifests):
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    with _GrpcStub(m, step=("abort", "PERMISSION_DENIED")) as stub:
        r = support.run_cli("check", d, "--url", stub.addr, "--wait", "2")
        _assert_report(r, m, "NOT_CONFIRMED", 1, "MISMATCH", stub.addr)
    with _GrpcStub(m, step=("abort", "PERMISSION_DENIED")) as stub2:
        r = support.run_cli("check", d, "--fixed", "--url", stub2.addr, "--wait", "2")
        # The stub refuses the legitimate control requests as well, so the fixed check ends in a mismatch.
        _assert_report(r, m, "NOT_CONFIRMED", 1, "MISMATCH", stub2.addr)
        last = ("no_rate_limit", "rate_limit_per_request")
        ordered = [b for b in m["bugs"] if b["class"] not in last] + [b for b in m["bugs"] if b["class"] in last]
        want = [f"control {b['id']} {'PASSED' if b['class'] in last else 'FAILED'}" for b in ordered]
        assert _control_lines(r.stdout) == want, r.stdout
    for s in (stub, stub2):
        assert len(s.calls) > 2, "steps were never sent"
        assert not [p for p in s.seen if "reflection" in p.lower()], s.seen
        assert all(p in {r["path"] for r in m["routes"]} for p in s.seen), s.seen


def test_stub_undecodable_reply_is_no_response(trees, manifests):
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    with _GrpcStub(m, step=("bytes", GARBAGE), nobody=("bytes", GARBAGE)) as stub:
        r = support.run_cli("check", d, "--url", stub.addr, "--wait", "2")
    assert "Traceback" not in r.stdout + r.stderr, (r.stdout + r.stderr)[-400:]
    got = _statuses(r)
    assert set(got) == {b["id"] for b in m["bugs"]}, got
    for b in m["bugs"]:
        if b["class"] == "no_rate_limit":
            assert got[b["id"]] in ("NO_RESPONSE", "NOT_CONFIRMED"), got
        else:
            assert got[b["id"]] == "NO_RESPONSE", got
    assert len(stub.calls) > 2, "steps were never sent"


def test_stub_calls_that_exceed_the_timeout_are_no_response(trees, manifests):
    """A reply later than --timeout is NO_RESPONSE; the login class (fast answer) is judged normally."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    with _GrpcStub(m, step=("sleep",), nobody=("abort", "UNAUTHENTICATED")) as stub:
        r = support.run_cli("check", d, "--url", stub.addr, "--wait", "2", "--timeout", "1")
    assert "Traceback" not in r.stdout + r.stderr, (r.stdout + r.stderr)[-400:]
    got = _statuses(r)
    assert set(got) == {b["id"] for b in m["bugs"]}, got
    for b in m["bugs"]:
        want = "CONFIRMED" if b["class"] == "no_rate_limit" else "NO_RESPONSE"
        assert got[b["id"]] == want, got


def test_stub_login_refused_is_no_response(trees, manifests):
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    for extra in ([], ["--fixed"]):
        with _GrpcStub(m, step=("abort", "PERMISSION_DENIED"), login_fails=True) as stub:
            r = support.run_cli("check", d, *extra, "--url", stub.addr, "--wait", "2")
        _no_response_without_traceback(r, m, stub.addr)
        assert stub.calls, "the stub was never reached"


def test_stub_me_method_not_ok_is_no_response(trees, manifests):
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    for extra in ([], ["--fixed"]):
        with _GrpcStub(m, step=("abort", "PERMISSION_DENIED"), me=("abort", "UNAUTHENTICATED")) as stub:
            r = support.run_cli("check", d, *extra, "--url", stub.addr, "--wait", "2")
        _no_response_without_traceback(r, m, stub.addr)
        assert stub.calls, "the stub was never reached"


def _token(md, scheme):
    if scheme == "jwt":
        value = md.get("authorization", "")
        return value[len("Bearer ") :] if value.startswith("Bearer ") else None
    return md.get("x-api-key")


def test_stub_token_metadata_follows_the_manifest_scheme(trees, manifests):
    """Every call of a user carries that user's token in the metadata key of the manifest scheme."""
    by_scheme = {}
    for s in CHECK_SEEDS:
        by_scheme.setdefault(manifests[s]["auth"]["scheme"], s)
    assert len(by_scheme) == 2, by_scheme
    for scheme, seed in sorted(by_scheme.items()):
        m = manifests[seed]
        tree = trees[seed]
        with _GrpcStub(m, step=("abort", "PERMISSION_DENIED")) as stub:
            r = support.run_cli("check", tree, "--url", stub.addr, "--wait", "2")
        assert r.returncode == 1, (r.returncode, r.stdout[-300:], r.stderr[-300:])
        me_calls = [md for p, md, _ in stub.calls if p == m["grpc"]["me_method"]]
        assert me_calls
        for md in me_calls:
            assert _token(md, scheme) and _token(md, scheme).startswith("tok-"), md
        seen = {(p, _token(md, scheme)) for p, md, _ in stub.calls}
        for b in m["bugs"]:
            for step in b["repro"]:
                if step["as"] is not None:
                    assert (step["path"], "tok-" + step["as"]) in seen, (step["path"], step["as"])


def _edit_grpc(manifest, proto_text, new_pkg):
    m = copy.deepcopy(manifest)
    old_pkg = m["grpc"]["package"]
    mapping = {}
    for r in m["routes"]:
        if r["path"] == HEALTH_PATH:
            continue
        svc, meth = r["path"].rsplit("/", 1)
        svc = svc[1:]
        assert svc.startswith(old_pkg + "."), (svc, old_pkg)
        mapping[r["path"]] = "/%s.%s/Q%s" % (new_pkg, svc[len(old_pkg) + 1 :], meth)
    assert mapping

    def ren(p):
        return mapping.get(p, p)

    m["grpc"]["package"] = new_pkg
    for key in ("login_method", "me_method", "stream_method"):
        m["grpc"][key] = ren(m["grpc"][key])
    if m.get("register"):
        # The registration method is renamed with the others, so the manifest value follows it.
        m["register"] = ren(m["register"])
    m["auth"]["login_path"] = ren(m["auth"]["login_path"])
    for r in m["routes"]:
        r["path"] = ren(r["path"])
    for b in m["bugs"]:
        b["route"] = ren(b["route"])
        for step in b["repro"]:
            step["path"] = ren(step["path"])
    text, n = re.subn(r"(?m)^package [A-Za-z0-9_.]+;", "package %s;" % new_pkg, proto_text)
    assert n == 1, n
    text, n = re.subn(r"\brpc (\w+)\(", r"rpc Q\1(", text)
    assert n == len(mapping), (n, len(mapping))
    return m, text


def test_stub_edited_manifest_paths_come_from_the_manifest(trees, manifests, tmp_path):
    """Another package and other method names (manifest and .proto edited together): those exact values are sent."""
    orig = manifests[STUB_SEED]
    proto_text = (Path(trees[STUB_SEED]) / orig["grpc"]["proto_file"]).read_text(encoding="utf-8")
    m, new_proto = _edit_grpc(orig, proto_text, "zz.edited")
    d = tmp_path / "edited"
    (d / "app").mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    (d / m["grpc"]["proto_file"]).write_text(new_proto, encoding="utf-8")

    with _GrpcStub(m, step=("abort", "PERMISSION_DENIED")) as stub:
        r = support.run_cli("check", d, "--url", stub.addr, "--wait", "2")
    _assert_report(r, m, "NOT_CONFIRMED", 1, "MISMATCH", stub.addr)

    allowed = {rt["path"] for rt in m["routes"]}
    assert stub.seen
    assert set(stub.seen) <= allowed, set(stub.seen) - allowed
    sent = {p for p, _, _ in stub.calls}
    first_paths = {b["repro"][0]["path"] for b in m["bugs"]}
    assert first_paths <= sent, first_paths - sent
    assert all(p.startswith("/zz.edited.") for p in sent), sent
    creds = {u["username"]: u["password"] for u in m["users"]}
    nm = m["names"]
    logins = [req for p, _, req in stub.calls if p == m["grpc"]["login_method"]]
    assert logins
    known = 0
    for req in logins:
        f = _fields(req)
        assert set(f) == {1, 2}, f
        user = f[1].decode("utf-8")
        if user in creds:
            known += 1
            assert f[2].decode("utf-8") == creds[user], (user, f)
    assert known >= 1, "no login of a listed user"
    assert nm["login_user_field"] and nm["login_password_field"]


def test_check_seeds_cover_both_reflection_states(manifests):
    states = {manifests[s]["grpc"]["reflection"] for s in CHECK_SEEDS}
    assert states == {True, False}, states


def test_check_seeds_cover_both_schemes(manifests):
    schemes = {manifests[s]["auth"]["scheme"] for s in CHECK_SEEDS}
    assert len(schemes) == 2, schemes


def _kind_of_bug(m, cls):
    kinds = {r["path"]: r["kind"] for r in m["routes"]}
    return {kinds[b["route"]] for b in m["bugs"] if b["class"] == cls}


def test_check_seeds_cover_both_mass_assignment_modes(manifests):
    kinds = set()
    for s in CHECK_SEEDS:
        kinds |= _kind_of_bug(manifests[s], "mass_assignment")
    assert kinds == {"me_update", "create"}, kinds


def test_check_seeds_cover_both_data_exposure_targets(manifests):
    kinds = set()
    for s in CHECK_SEEDS:
        kinds |= _kind_of_bug(manifests[s], "data_exposure")
    assert kinds == {"me_get", "get"}, kinds


def test_check_seeds_cover_plans_with_and_without_delete_on_the_stream_resource(manifests):
    states = set()
    for s in CHECK_SEEDS:
        routes = manifests[s]["routes"]
        stream = [r for r in routes if r["kind"] == "stream"]
        assert len(stream) == 1, (s, stream)
        res = stream[0]["resource"]
        states.add(any(r["kind"] == "delete" and r["resource"] == res for r in routes))
    assert states == {True, False}, states


def test_check_seeds_plant_the_admin_class_on_the_recount_operation(manifests):
    hits = []
    for s in CHECK_SEEDS:
        m = manifests[s]
        admin = [r["path"] for r in m["routes"] if r["kind"] == "admin"]
        bfla = [b["route"] for b in m["bugs"] if b["class"] == "bfla"]
        assert len(bfla) <= 1, (s, bfla)
        if not bfla:
            continue
        assert bfla[0] in admin, (s, bfla, admin)
        if len(admin) == 3 and bfla[0] == admin[2]:
            hits.append(s)
    assert hits, "no seed plants the admin class on the recount operation"


def test_manifest_classes_are_the_common_ones_with_the_constant_method(manifests):
    for s in CHECK_SEEDS:
        m = manifests[s]
        assert {b["class"] for b in m["bugs"]} <= COMMON_CLASSES, s
        assert all(b["method"] == "GRPC" for b in m["bugs"]), s
        assert all(r["method"] == "GRPC" for r in m["routes"]), s


_BLOCK = (
    "import sys, runpy; sys.modules['grpc'] = None; "
    "sys.argv = ['apigen'] + sys.argv[1:]; runpy.run_module('apigen', run_name='__main__')"
)


def _run_blocked(*args):
    e = dict(os.environ)
    prev = e.get("PYTHONPATH")
    e["PYTHONPATH"] = str(support.REPO) + (os.pathsep + prev if prev else "")
    return subprocess.run(
        [sys.executable, "-c", _BLOCK, *[str(a) for a in args]],
        cwd=str(support.REPO),
        env=e,
        capture_output=True,
        text=True,
        timeout=300,
    )


def test_missing_grpc_library_is_usage_error_for_grpc_only(trees, tmp_path):
    """With grpcio unimportable: a grpc manifest exits 2 with a message; rest and graphql manifests still check."""
    d = trees[STUB_SEED]
    r = _run_blocked("check", d, "--url", f"127.0.0.1:{support.free_port()}", "--wait", "1")
    assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    assert r.stderr.strip(), "stderr empty"
    assert "Traceback" not in r.stderr, r.stderr[-400:]
    assert "RESULT" not in r.stdout, r.stdout

    for proto in ("rest", "graphql"):
        tree = tmp_path / proto
        g = support.run_cli("new", "--seed", "0", "--out", tree, "--proto", proto)
        assert g.returncode == 0, g.stderr[-300:]
        data = tmp_path / ("data-" + proto)
        data.mkdir()
        with support.AppProc(tree / "app", data) as app:
            r = _run_blocked("check", tree, "--url", app.base)
        assert r.returncode == 0, f"{proto} rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
        assert "Traceback" not in r.stderr, r.stderr[-400:]
        assert _lines(r.stdout)[-1].startswith("RESULT OK"), r.stdout[-300:]


def test_checker_does_not_import_grpc_at_import_time():
    code = (
        "import sys\n"
        "import apigen.cli, apigen.checker\n"
        "import apigen.protoschema\n"
        "bad = sorted(m for m in sys.modules if m.split('.')[0] in ('grpc', 'google'))\n"
        "assert not bad, bad\n"
    )
    e = dict(os.environ)
    prev = e.get("PYTHONPATH")
    e["PYTHONPATH"] = str(support.REPO) + (os.pathsep + prev if prev else "")
    r = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(support.REPO),
        env=e,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr[-500:]
