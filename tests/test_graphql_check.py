import copy
import json
import re
import shutil
import socket
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import support

CHECK_SEEDS = [0, 1, 5, 10, 12, 13, 15, 16, 17, 18]
URL_SEEDS = [0, 15, 17]
STUB_SEED = 13

TARGET_RE = re.compile(r"^target http://127\.0\.0\.1:(\d+)$")
RESULT_RE = re.compile(
    r"^RESULT (OK|MISMATCH|NO_RESPONSE) confirmed=(\d+) not_confirmed=(\d+) no_response=(\d+)$"
)
BUG_LINE_RE = re.compile(r"^(B\d+) (\S+) (\S+) (\S+) (CONFIRMED|NOT_CONFIRMED|NO_RESPONSE)$")

COMMON_CLASSES = {"bola", "mass_assignment", "data_exposure", "bfla", "no_rate_limit"}


def _new_graphql(seed, out, fixed=False):
    args = ["new", "--seed", str(seed), "--out", str(out), "--proto", "graphql"]
    if fixed:
        args.append("--fixed")
    return support.run_cli(*args)


def _gen_ok(seed, out, fixed=False):
    r = _new_graphql(seed, out, fixed=fixed)
    assert r.returncode == 0, f"gen seed={seed} failed rc={r.returncode}: {r.stderr[-500:]}"


def _lines(stdout):
    """Report lines without the `tree ...` and `control ...` lines, which these tests do not look at."""
    return [ln for ln in stdout.splitlines() if ln.strip() and not ln.startswith(("tree ", "control "))]


def _control_lines(stdout):
    return [ln for ln in stdout.splitlines() if ln.startswith("control ")]


def _port_refuses(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        return s.connect_ex(("127.0.0.1", port)) != 0


def _op(manifest, kind):
    ops = [r["operation"] for r in manifest["routes"] if r["kind"] == kind]
    assert len(ops) == 1, (kind, ops)
    return ops[0]


def _report_problems(r, manifest, want, rc, result):
    """Return a list of problems with the report of one check call (empty when it is as expected)."""
    problems = []
    if r.returncode != rc:
        problems.append(f"rc={r.returncode} want {rc}; out={r.stdout[-500:]} err={r.stderr[-300:]}")
    if "Traceback" in r.stderr:
        problems.append(f"traceback in stderr: {r.stderr[-300:]}")
    lines = _lines(r.stdout)
    if not lines or not TARGET_RE.match(lines[0]):
        problems.append(f"bad first line {lines[:1]}")
    bugs = manifest["bugs"]
    wants = want if isinstance(want, dict) else {b["id"]: want for b in bugs}
    expected = []
    for b in bugs:
        if b["method"] != "POST" or b["route"] != manifest["graphql"]["path"]:
            problems.append(f"manifest bug {b['id']} has method/route {b['method']} {b['route']}")
        expected.append(f"{b['id']} {b['class']} {b['method']} {b['route']} {wants[b['id']]}")
    got = [ln for ln in lines[1:-1]]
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


def _assert_report(r, manifest, want, rc, result):
    problems = _report_problems(r, manifest, want, rc, result)
    assert not problems, "\n".join(problems)


class _LazyTrees:
    """Mapping seed -> generated tree; a tree is built on first access, inside the test."""

    def __init__(self, base):
        self.base = base
        self.cache = {}

    def _build(self, seed):
        d = self.base / f"seed{seed}"
        r = _new_graphql(seed, d)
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
            assert m["protocol"] == "graphql", seed
            assert m["bugs"], seed
            self.cache[seed] = m
        return self.cache[seed]


@pytest.fixture(scope="module")
def trees(tmp_path_factory):
    return _LazyTrees(tmp_path_factory.mktemp("gqlcheck"))


@pytest.fixture(scope="module")
def manifests(trees):
    return _LazyManifests(trees)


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
        if tm and not _port_refuses(int(tm.group(1))):
            errs.append(f"{tag}: port {tm.group(1)} still accepts connections")
    return seed, errs


def test_ac18_check_seeds_vulnerable_and_fixed(trees, manifests):
    """AC18 check DIR (all CONFIRMED) and check DIR --fixed (all NOT_CONFIRMED), both exit 0, app stopped."""
    trees.warm(CHECK_SEEDS)
    items = [(s, trees[s], manifests[s]) for s in CHECK_SEEDS]
    assert items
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
        g = _new_graphql(seed, d, fixed=extra)
        if g.returncode != 0:
            return seed, [f"gen rc={g.returncode} {g.stderr[-300:]}"]
    manifest = support.read_manifest(vuln)
    data_a = base_dir / f"da{seed}"
    data_b = base_dir / f"db{seed}"
    data_a.mkdir()
    data_b.mkdir()
    with support.AppProc(vuln / "app", data_a) as app:
        r = support.run_cli("check", vuln, "--url", app.base)
        errs.extend("vuln url: " + p for p in _report_problems(r, manifest, "CONFIRMED", 0, "OK"))
        if _lines(r.stdout)[:1] != [f"target {app.base}"]:
            errs.append(f"vuln url: first line {_lines(r.stdout)[:1]}")
        r = support.run_cli("check", vuln, "--fixed", "--url", app.base)
        errs.extend("mismatch: " + p for p in _report_problems(r, manifest, "CONFIRMED", 1, "MISMATCH"))
    with support.AppProc(fixed_tree / "app", data_b) as app:
        r = support.run_cli("check", vuln, "--fixed", "--url", app.base)
        errs.extend("fixed url: " + p for p in _report_problems(r, manifest, "NOT_CONFIRMED", 0, "OK"))
        r = support.run_cli("check", vuln, "--url", app.base)
        errs.extend("fixed app, vuln expectation: " + p for p in _report_problems(r, manifest, "NOT_CONFIRMED", 1, "MISMATCH"))
    return seed, errs


def test_ac18_url_mode_against_started_apps(tmp_path):
    """AC18 --url against a started app: same statuses; vulnerable app with --fixed is a mismatch (exit 1)."""
    results = support.run_parallel(_url_seed, [(s, tmp_path) for s in URL_SEEDS], workers=3)
    assert len(results) == len(URL_SEEDS)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join(f"seed {s}: {e}" for s, e in failures)


@pytest.mark.parametrize("proto", ["GRPC", "MIXED", "", 7, "GraphQL", "GRAPHQL", "Rest", None])
def test_ac18_unknown_protocol_in_manifest_is_usage_error(trees, tmp_path, proto):
    """AC18 unknown protocol value in the manifest: exit 2, message on stderr, no traceback, no report."""
    d = tmp_path / "copy"
    shutil.copytree(trees[CHECK_SEEDS[0]], d)
    m = support.read_manifest(d)
    m["protocol"] = proto
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    r = support.run_cli("check", d, "--wait", "2")
    assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    assert r.stderr.strip(), "stderr empty"
    assert "Traceback" not in r.stderr, r.stderr[-400:]
    assert "RESULT" not in r.stdout, r.stdout


def _account_id(name):
    """A stable id for a registered account, derived from its name so that no state is shared."""
    return 1000 + sum(name.encode("utf-8")) % 1000


def _register_prefix(manifest):
    """Text every registration mutation starts with, or None when the manifest has no registration."""
    field = manifest.get("register")
    if not field:
        return None
    return "mutation($user: String!, $password: String!) { %s(" % field


class _GqlStub:
    def __init__(self, manifest, step_reply, login_reply=None, me_reply=None):
        """Each reply is (status, body bytes); step_reply may also be a callable taking the request body.

        When the manifest has a registration, the stub answers it like the application: success with a new id,
        and the me query of a registered account carries that id.
        """
        gq = manifest["graphql"]
        path = gq["path"]
        login_query = gq["login_query"]
        me_query = gq["me_query"]
        login_op = _op(manifest, "login")
        me_op = _op(manifest, "me_get")
        register_field = manifest.get("register") or None
        register_prefix = _register_prefix(manifest)
        header_name = "authorization" if manifest["auth"]["scheme"] == "jwt" else "x-api-key"
        users = {u["username"] for u in manifest["users"]}
        registered = set()
        self.requests = []
        stub = self

        def caller(headers):
            """Name of the account whose token the request carries, or None."""
            lowered = {k.lower(): v for k, v in headers.items()}
            value = lowered.get(header_name, "")
            if header_name == "authorization":
                value = value[len("Bearer ") :] if value.startswith("Bearer ") else ""
            return value[len("tok-") :] if value.startswith("tok-") else None

        class H(BaseHTTPRequestHandler):
            def _send(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path.split("?")[0] == "/health":
                    self._send(200, b'{"status":"ok"}')
                else:
                    self._send(404, b"{}")

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = None
                stub.requests.append((self.path, dict(self.headers.items()), body))
                if self.path.split("?")[0] != path or not isinstance(body, dict):
                    self._send(404, b"{}")
                    return
                query = body.get("query")
                if query == login_query:
                    if login_reply is not None:
                        self._send(*login_reply)
                        return
                    who = (body.get("variables") or {}).get("user")
                    reply = {"data": {login_op: {"token": "tok-%s" % who}}}
                    self._send(200, json.dumps(reply).encode())
                elif query == me_query:
                    if me_reply is not None:
                        self._send(*me_reply)
                        return
                    who = caller(self.headers)
                    ident = _account_id(who) if who in registered and who not in users else 1
                    self._send(200, json.dumps({"data": {me_op: {"id": ident}}}).encode())
                elif (
                    register_prefix is not None
                    and isinstance(query, str)
                    and query.startswith(register_prefix)
                ):
                    name = (body.get("variables") or {}).get("user")
                    if not isinstance(name, str) or not name:
                        self._send(200, ERRORS_BODY)
                        return
                    registered.add(name)
                    reply = {"data": {register_field: {"id": _account_id(name)}}}
                    self._send(200, json.dumps(reply).encode())
                else:
                    status, payload = step_reply(body) if callable(step_reply) else step_reply
                    self._send(status, payload)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        return False


ERRORS_BODY = b'{"errors":[{"message":"x"}]}'


def test_ac18_stub_closed_port_is_no_response(trees, manifests):
    """AC18 closed port: every bug NO_RESPONSE, RESULT NO_RESPONSE, exit 3 (plain and --fixed)."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    for extra in ([], ["--fixed"]):
        port = support.free_port()
        r = support.run_cli("check", d, *extra, "--url", f"http://127.0.0.1:{port}", "--wait", "1")
        _assert_report(r, m, "NO_RESPONSE", 3, "NO_RESPONSE")


def test_ac18_stub_login_ok_then_http_500_is_no_response(trees, manifests):
    """AC18 login and me answer, every step answers HTTP 500: all NO_RESPONSE, exit 3."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    for extra in ([], ["--fixed"]):
        with _GqlStub(m, (500, b'{"detail":"boom"}')) as stub:
            r = support.run_cli("check", d, *extra, "--url", stub.base, "--wait", "2")
        _assert_report(r, m, "NO_RESPONSE", 3, "NO_RESPONSE")
        assert len(stub.requests) > 2, "steps were never sent"


def test_ac18_stub_login_ok_then_errors_list_vulnerable_expectation(trees, manifests):
    """AC18 steps answer 200 with an errors list: all NOT_CONFIRMED, exit 1 when vulnerable is expected."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    with _GqlStub(m, (200, ERRORS_BODY)) as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_report(r, m, "NOT_CONFIRMED", 1, "MISMATCH")
    assert len(stub.requests) > 2, "steps were never sent"


def test_ac18_stub_login_ok_then_errors_list_fixed_expectation(trees, manifests):
    """AC18 steps answer 200 with an errors list and --fixed: all NOT_CONFIRMED, but the stub refuses the
    legitimate control requests too, so the result is MISMATCH (exit 1) with every control FAILED."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    with _GqlStub(m, (200, ERRORS_BODY)) as stub:
        r = support.run_cli("check", d, "--fixed", "--url", stub.base, "--wait", "2")
    _assert_report(r, m, "NOT_CONFIRMED", 1, "MISMATCH")
    last = ("no_rate_limit", "rate_limit_per_request")
    ordered = [b for b in m["bugs"] if b["class"] not in last] + [b for b in m["bugs"] if b["class"] in last]
    want = [f"control {b['id']} {'PASSED' if b['class'] == 'no_depth_limit' else 'FAILED'}" for b in ordered]
    assert _control_lines(r.stdout) == want, r.stdout


def test_ac18_stub_non_json_step_body_is_no_response(trees, manifests):
    """AC18 steps answer 200 with a body that is not JSON: all NO_RESPONSE, exit 3."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    with _GqlStub(m, (200, b"<html>not json</html>")) as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_report(r, m, "NO_RESPONSE", 3, "NO_RESPONSE")
    assert len(stub.requests) > 2, "steps were never sent"


BAD_LOGIN_BODY = (
    b'{"data": null, "errors": [{"message": "invalid credentials", '
    b'"extensions": {"code": "BAD_CREDENTIALS"}}]}'
)


def _assert_no_response_without_traceback(r, m):
    _assert_report(r, m, "NO_RESPONSE", 3, "NO_RESPONSE")
    assert "Traceback" not in r.stdout + r.stderr, (r.stdout + r.stderr)[-400:]


def test_ac18_stub_login_answered_with_errors_is_no_response(trees, manifests):
    """AC18 login answers 200 {"data": null, "errors": [...]}: all NO_RESPONSE, exit 3, no traceback."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    for extra in ([], ["--fixed"]):
        with _GqlStub(m, (200, ERRORS_BODY), login_reply=(200, BAD_LOGIN_BODY)) as stub:
            r = support.run_cli("check", d, *extra, "--url", stub.base, "--wait", "2")
        _assert_no_response_without_traceback(r, m)
        assert stub.requests, "the stub was never reached"


def test_ac18_stub_me_query_answered_with_errors_is_no_response(trees, manifests):
    """AC18 login is fine but the me query answers with errors: all NO_RESPONSE, exit 3, no traceback."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    for extra in ([], ["--fixed"]):
        with _GqlStub(m, (200, ERRORS_BODY), me_reply=(200, ERRORS_BODY)) as stub:
            r = support.run_cli("check", d, *extra, "--url", stub.base, "--wait", "2")
        _assert_no_response_without_traceback(r, m)
        assert stub.requests, "the stub was never reached"


@pytest.mark.parametrize("payload", [b"[]", b'"x"', b"null"])
def test_ac18_stub_step_body_that_is_not_an_object_is_no_response(trees, manifests, payload):
    """AC18 steps answer 200 with JSON that is not an object: all NO_RESPONSE, exit 3."""
    d = trees[STUB_SEED]
    m = manifests[STUB_SEED]
    with _GqlStub(m, (200, payload)) as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_no_response_without_traceback(r, m)
    assert len(stub.requests) > 2, "steps were never sent"


def test_ac18_stub_g_step_with_one_error_instead_of_the_stated_count_is_not_confirmed(trees, manifests):
    """AC18 (g) step answered with the right code but one error instead of the stated count: NOT_CONFIRMED."""
    seed = None
    for s in CHECK_SEEDS:
        if any(b["class"] == "rate_limit_per_request" for b in manifests[s]["bugs"]):
            seed = s
            break
    assert seed is not None, "no check seed plants the per-request limit class"
    d = trees[seed]
    m = manifests[seed]
    g = [b for b in m["bugs"] if b["class"] == "rate_limit_per_request"][0]
    step = g["repro"][0]
    count = step["expect"]["error_count"]
    assert count > 1, count
    one = {"message": "invalid credentials", "extensions": {"code": "BAD_CREDENTIALS"}}

    def reply_with(n):
        def reply(body):
            if body.get("query") == step["json"]["query"]:
                return 200, json.dumps({"data": None, "errors": [one] * n}).encode()
            return 200, ERRORS_BODY

        return reply

    others = {b["id"]: "NOT_CONFIRMED" for b in m["bugs"]}
    with _GqlStub(m, reply_with(count)) as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_report(r, m, dict(others, **{g["id"]: "CONFIRMED"}), 1, "MISMATCH")
    with _GqlStub(m, reply_with(1)) as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_report(r, m, others, 1, "MISMATCH")


def test_ac18_rest_manifest_without_protocol_key_is_judged_as_rest(tmp_path):
    """AC18 a REST manifest without the protocol key gives the same report as with "rest" (--url, started app)."""
    tree = tmp_path / "rest"
    r = support.run_cli("new", "--seed", "0", "--out", tree)
    assert r.returncode == 0, r.stderr[-300:]
    m = support.read_manifest(tree)
    assert m["protocol"] == "rest"
    bare = tmp_path / "bare"
    shutil.copytree(tree, bare)
    m2 = dict(m)
    del m2["protocol"]
    (bare / "manifest.json").write_text(json.dumps(m2), encoding="utf-8")

    reports = []
    for label, d in (("rest", tree), ("bare", bare)):
        data = tmp_path / ("data-" + label)
        data.mkdir()
        with support.AppProc(tree / "app", data) as app:
            r = support.run_cli("check", d, "--url", app.base)
        assert "Traceback" not in r.stderr, r.stderr[-300:]
        lines = _lines(r.stdout)
        assert lines and lines[0] == f"target {app.base}", lines[:1]
        reports.append((r.returncode, lines[1:]))
    assert reports[0][0] == 0, reports[0]
    assert reports[0][1] and reports[0][1][-1].startswith("RESULT OK"), reports[0]
    assert reports[0] == reports[1], reports


def _edit_manifest(manifest, new_path):
    m = copy.deepcopy(manifest)
    old_path = m["graphql"]["path"]
    ops = sorted({r["operation"] for r in m["routes"] if r.get("operation")}, key=len, reverse=True)
    assert ops
    mapping = {op: "q" + op for op in ops}

    def ren(text):
        for op in ops:
            text = re.sub(r"\b%s(?=\s*[({])" % re.escape(op), mapping[op], text)
        return text

    def path(value):
        return new_path if value == old_path else value

    m["graphql"]["path"] = new_path
    if m.get("register"):
        # The registration mutation is one of the renamed operations, so the manifest value follows it.
        m["register"] = mapping[m["register"]]
    m["graphql"]["login_query"] = ren(m["graphql"]["login_query"])
    m["graphql"]["me_query"] = ren(m["graphql"]["me_query"])
    m["auth"]["login_path"] = path(m["auth"]["login_path"])
    for r in m["routes"]:
        r["path"] = path(r["path"])
        if r.get("operation"):
            r["operation"] = mapping[r["operation"]]
    for b in m["bugs"]:
        b["route"] = path(b["route"])
        if b.get("operation") in mapping:
            b["operation"] = mapping[b["operation"]]
        for step in b["repro"]:
            step["path"] = path(step["path"])
            step["json"]["query"] = ren(step["json"]["query"])
            dp = step["expect"].get("data_path")
            if dp:
                step["expect"]["data_path"] = [mapping.get(k, k) for k in dp]
    return m


def test_ac18_stub_edited_manifest_path_and_names_come_from_the_manifest(manifests, tmp_path):
    """AC18 another graphql path and other operation names: the checker sends exactly those values."""
    orig = manifests[STUB_SEED]
    new_path = "/zz-edited-entry"
    assert new_path != orig["graphql"]["path"]
    m = _edit_manifest(orig, new_path)
    d = tmp_path / "edited"
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")

    with _GqlStub(m, (200, ERRORS_BODY)) as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_report(r, m, "NOT_CONFIRMED", 1, "MISMATCH")

    assert stub.requests
    posts = [(p, h, b) for p, h, b in stub.requests]
    assert all(p.split("?")[0] == new_path for p, _, _ in posts), [p for p, _, _ in posts]
    login_query = m["graphql"]["login_query"]
    me_query = m["graphql"]["me_query"]
    step_queries = {s["json"]["query"] for b in m["bugs"] for s in b["repro"]}
    first_queries = {b["repro"][0]["json"]["query"] for b in m["bugs"]}
    seen = [b["query"] for _, _, b in posts]
    register_prefix = _register_prefix(m)
    # The registration mutation of the fresh account is sent too; it must carry the edited field name.
    registers = {q for q in seen if register_prefix and q.startswith(register_prefix)}
    assert bool(registers) == bool(register_prefix), (registers, register_prefix)
    assert set(seen) <= step_queries | {login_query, me_query} | registers, set(seen) - step_queries
    assert first_queries <= set(seen), first_queries - set(seen)
    creds = {u["username"]: u["password"] for u in m["users"]}
    nm = m["names"]
    logins = [b for _, _, b in posts if b["query"] == login_query]
    assert logins
    # Accounts registered so far in the request log, with the password used for each.
    registered = {}
    for _, _, b in posts:
        if register_prefix and b["query"].startswith(register_prefix):
            registered[b["variables"]["user"]] = b["variables"]["password"]
        elif b["query"] == login_query:
            name = b["variables"]["user"]
            if name in creds:
                expected = creds[name]
            else:
                # A name unknown to the manifest is only valid for an account registered earlier.
                assert register_prefix, name
                assert name in registered, name
                expected = registered[name]
            assert b["variables"] == {"user": name, "password": expected}
    for b in logins:
        assert set(b["variables"]) == {"user", "password"}
        assert nm["login_user_field"] not in b["variables"]
    me_requests = [(h, b) for _, h, b in posts if b["query"] == me_query]
    assert me_requests
    scheme = m["auth"]["scheme"]
    for h, _ in me_requests:
        lowered = {k.lower(): v for k, v in h.items()}
        if scheme == "jwt":
            assert lowered.get("authorization", "").startswith("Bearer tok-"), lowered
        else:
            assert lowered.get("x-api-key", "").startswith("tok-"), lowered


def test_ac19_check_seeds_cover_both_introspection_states(manifests):
    """AC19 introspection on and off both appear."""
    states = {manifests[s]["graphql"]["introspection"] for s in CHECK_SEEDS}
    assert states == {True, False}, states


def _mass_assignment_mode(m):
    ops = {r["operation"]: r["kind"] for r in m["routes"] if r.get("operation")}
    modes = set()
    for b in m["bugs"]:
        if b["class"] == "mass_assignment":
            kind = ops[b["operation"]]
            assert kind in ("me_update", "create"), kind
            modes.add("me" if kind == "me_update" else "create")
    return modes


def _data_exposure_target(m):
    ops = {r["operation"]: r["kind"] for r in m["routes"] if r.get("operation")}
    targets = set()
    for b in m["bugs"]:
        if b["class"] == "data_exposure":
            kind = ops[b["operation"]]
            assert kind in ("me_get", "get"), kind
            targets.add("me" if kind == "me_get" else "object")
    return targets


def test_ac19_check_seeds_cover_both_mass_assignment_modes(manifests):
    """AC19 mass assignment through the me update and through create both appear."""
    modes = set()
    for s in CHECK_SEEDS:
        modes |= _mass_assignment_mode(manifests[s])
    assert modes == {"me", "create"}, modes


def test_ac19_check_seeds_cover_both_data_exposure_targets(manifests):
    """AC19 data exposure on the me user and on a resource object both appear."""
    targets = set()
    for s in CHECK_SEEDS:
        targets |= _data_exposure_target(manifests[s])
    assert targets == {"me", "object"}, targets


def _extras(m):
    classes = {b["class"] for b in m["bugs"]}
    return classes


def test_ac19_check_seeds_cover_the_extra_class_combinations(manifests):
    """AC19 (f) only, (g) only, (f)+(g) and (e)+(f) each appear among the seeds."""
    shapes = {}
    for s in CHECK_SEEDS:
        classes = _extras(manifests[s])
        assert classes <= COMMON_CLASSES | {"no_depth_limit", "rate_limit_per_request"}, classes
        f = "no_depth_limit" in classes
        g = "rate_limit_per_request" in classes
        e = "no_rate_limit" in classes
        assert f or g, f"seed {s} has no extra class"
        assert not (e and g), f"seed {s} has (e) and (g)"
        shapes.setdefault((e, f, g), []).append(s)
    assert (False, True, False) in shapes, shapes
    assert (False, False, True) in shapes, shapes
    assert (False, True, True) in shapes, shapes
    assert (True, True, False) in shapes, shapes
