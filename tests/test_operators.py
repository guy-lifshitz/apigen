"""Several operators and several regular users per application, drawn from the seed."""
import functools
import json
import re
import shutil
import tempfile
from pathlib import Path

import pytest

import pgsupport
import support
from pgsupport import pg_server  # noqa: F401  (fixture)

PROTOS = ["rest", "graphql", "grpc", "mixed"]
SEEDS = list(range(1, 21))
PG_SEEDS = [1, 2, 3]
# seed 20 draws the smallest population (3 operators, 3 regular users), seed 8 the largest (4 and 6)
MIN_SEED, MAX_SEED = 20, 8
BAD_LINE = re.compile(r"^B\d+ ")


@functools.lru_cache(maxsize=None)
def _plan(seed, proto, fixed=False):
    from apigen import planner

    return planner.build_plan(seed, fixed=fixed, proto=proto)


@functools.lru_cache(maxsize=None)
def _manifest(seed, proto, fixed=False):
    from apigen import manifest

    return manifest.build_manifest(_plan(seed, proto, fixed))


def _split(manifest):
    admin = manifest["names"]["admin_role"]
    ops = [u for u in manifest["users"] if u["role"] == admin]
    regular = [u for u in manifest["users"] if u["role"] != admin]
    return ops, regular


def _population(users, admin_role):
    ops = [u for u in users if u["role"] == admin_role]
    regular = [u for u in users if u["role"] != admin_role]
    assert 3 <= len(ops) <= 4 and 3 <= len(regular) <= 6, (len(ops), len(regular))


def _new(out, seed, proto, db="sqlite", fixed=False):
    args = ["new", "--seed", str(seed), "--out", str(out), "--proto", proto, "--db", db]
    if fixed:
        args.append("--fixed")
    res = support.run_cli(*args, timeout=120)
    assert res.returncode == 0, res.stderr[-400:]
    return Path(out)


def _lines(text):
    """Report lines without the `tree ...` and `control ...` lines, which these tests do not compare."""
    return [ln for ln in text.splitlines() if ln.strip() and not ln.startswith(("tree ", "control "))]


# ---------------------------------------------------------------- population


@pytest.mark.parametrize("proto", PROTOS)
def test_every_seed_has_three_or_four_operators_and_three_to_six_regular_users(proto):
    """Each seed gives 3..4 operators and 3..6 regular users."""
    for seed in SEEDS:
        ops, regular = _split(_manifest(seed, proto))
        assert 3 <= len(ops) <= 4, (seed, len(ops))
        assert 3 <= len(regular) <= 6, (seed, len(regular))


def test_both_bounds_of_both_counts_occur_among_the_seeds():
    """Both bounds of both counts occur."""
    ops_seen, reg_seen = set(), set()
    for seed in SEEDS:
        ops, regular = _split(_manifest(seed, "rest"))
        ops_seen.add(len(ops))
        reg_seen.add(len(regular))
    assert {3, 4} <= ops_seen
    assert {3, 6} <= reg_seen


@pytest.mark.parametrize("proto", PROTOS)
def test_smallest_population_is_three_operators_and_three_regular_users(proto):
    """Seed 20 gives exactly 3 operators and 3 regular users."""
    ops, regular = _split(_manifest(MIN_SEED, proto))
    assert (len(ops), len(regular)) == (3, 3)
    assert len(_manifest(MIN_SEED, proto)["users"]) == 6


@pytest.mark.parametrize("proto", PROTOS)
def test_largest_population_is_four_operators_and_six_regular_users(proto):
    """Seed 8 gives 4 operators and 6 regular users."""
    ops, regular = _split(_manifest(MAX_SEED, proto))
    assert (len(ops), len(regular)) == (4, 6)
    assert len(_manifest(MAX_SEED, proto)["users"]) == 10


@pytest.mark.parametrize("proto", PROTOS)
def test_ids_logins_passwords_and_display_names_are_unique(proto):
    """Ids, logins, passwords, display names and keys are unique."""
    for seed in SEEDS:
        plan = _plan(seed, proto)
        users = plan["users"]
        _population(users, plan["names"]["admin_role"])
        assert [u["id"] for u in users] == list(range(1, len(users) + 1)), seed
        for key in ("username", "password", "display_name", "api_key"):
            values = [u[key] for u in users]
            assert len(set(values)) == len(values), (seed, key)


@pytest.mark.parametrize("proto", PROTOS)
def test_manifest_flags_each_user_as_operator_or_not(proto):
    """The manifest flags each user."""
    for seed in SEEDS:
        m = _manifest(seed, proto)
        admin = m["names"]["admin_role"]
        for u in m["users"]:
            assert set(u) == {"id", "username", "password", "role", "operator"}, (seed, sorted(u))
            assert u["operator"] is (u["role"] == admin), (seed, u["username"])
        assert any(u["operator"] for u in m["users"]), seed


@pytest.mark.parametrize("seed", SEEDS)
def test_users_are_the_same_for_all_protocols_and_both_variants(seed):
    """One population per seed."""
    want = _manifest(seed, "rest")["users"]
    _population(want, _manifest(seed, "rest")["names"]["admin_role"])
    for proto in PROTOS:
        for fixed in (False, True):
            assert _manifest(seed, proto, fixed)["users"] == want, (proto, fixed)


@pytest.mark.parametrize("proto", PROTOS)
def test_every_user_owns_seed_objects_of_every_resource(proto):
    """Seed objects: one per operator, two per regular user."""
    for seed in SEEDS:
        m = _manifest(seed, proto)
        ops, regular = _split(m)
        keys = {o["resource"] for o in m["seed_objects"]}
        for key in keys:
            for u in m["users"]:
                owned = [o for o in m["seed_objects"] if o["resource"] == key and o["owner_id"] == u["id"]]
                assert len(owned) == (1 if u["operator"] else 2), (seed, key, u["username"])


# ---------------------------------------------------------------- named accounts of the errors


@pytest.mark.parametrize("proto", PROTOS)
def test_repro_steps_name_distinct_regular_accounts_that_exist(proto):
    """A planted error is shown by named regular accounts, never by an operator or by 'the first in the list'."""
    for seed in SEEDS:
        m = _manifest(seed, proto)
        by_name = {u["username"]: u for u in m["users"]}
        for bug in m["bugs"]:
            for step in bug["repro"]:
                who = step.get("as")
                if who is None:
                    continue
                assert who in by_name, (seed, bug["id"], who)
                assert by_name[who]["operator"] is False, (seed, bug["id"], who)


@pytest.mark.parametrize("proto", PROTOS)
def test_object_repros_target_an_object_owned_by_somebody_else(proto):
    """A new account must not turn 'another account's object' into 'its own object'."""
    for seed in SEEDS:
        m = _manifest(seed, proto)
        by_name = {u["username"]: u for u in m["users"]}
        _population(m["users"], m["names"]["admin_role"])
        owner_field = m["names"]["owner_field"]
        for bug in m["bugs"]:
            if bug["class"] not in ("bola", "mass_assignment"):
                continue
            for step in bug["repro"]:
                want = (step.get("expect") or {}).get("json_eq") or {}
                if owner_field in want:
                    assert want[owner_field] != by_name[step["as"]]["id"], (seed, bug["id"])
                    assert want[owner_field] in {u["id"] for u in m["users"]}, (seed, bug["id"])


# ---------------------------------------------------------------- determinism


@pytest.mark.parametrize("db", ["sqlite", "postgres"])
@pytest.mark.parametrize("proto", PROTOS)
def test_two_runs_of_a_seed_give_byte_identical_trees(tmp_path, proto, db):
    """Byte-identical trees on both engines."""
    for seed in (MIN_SEED, MAX_SEED, 1, 2, 3):
        for fixed in (False, True):
            a = _new(tmp_path / f"a{seed}{int(fixed)}", seed, proto, db, fixed)
            b = _new(tmp_path / f"b{seed}{int(fixed)}", seed, proto, db, fixed)
            files_a = sorted(p.relative_to(a).as_posix() for p in a.rglob("*") if p.is_file())
            files_b = sorted(p.relative_to(b).as_posix() for p in b.rglob("*") if p.is_file())
            assert files_a == files_b
            for rel in files_a:
                assert (a / rel).read_bytes() == (b / rel).read_bytes(), (seed, fixed, rel)
            shutil.rmtree(a)
            shutil.rmtree(b)


@pytest.mark.parametrize("proto", PROTOS)
def test_the_manifest_lists_the_same_users_on_both_engines(tmp_path, proto):
    """Same users on both engines."""
    for seed in (MIN_SEED, MAX_SEED):
        lite = support.read_manifest(_new(tmp_path / f"l{seed}", seed, proto, "sqlite"))
        pg = support.read_manifest(_new(tmp_path / f"p{seed}", seed, proto, "postgres"))
        _population(lite["users"], lite["names"]["admin_role"])
        assert lite["users"] == pg["users"]


@pytest.mark.parametrize("db", ["sqlite", "postgres"])
@pytest.mark.parametrize("proto", PROTOS)
def test_the_generated_application_seeds_every_listed_user(tmp_path, proto, db):
    """Every listed user is seeded."""
    for seed in (MIN_SEED, MAX_SEED):
        d = _new(tmp_path / f"t{seed}", seed, proto, db)
        text = "".join(p.read_text(encoding="utf-8", errors="ignore") for p in (d / "app").rglob("*") if p.is_file())
        users = support.read_manifest(d)["users"]
        assert len(users) >= 6
        for u in users:
            assert u["username"] in text, (seed, u["username"])


# ---------------------------------------------------------------- the checker and operators


def _check(d, fixed=False, extra=()):
    argv = ["check", str(d), "--wait", "30"] + (["--fixed"] if fixed else []) + list(extra)
    return support.run_cli(*argv, timeout=300)


def _verdicts(res):
    return [ln.rsplit(" ", 1)[-1] for ln in _lines(res.stdout) if BAD_LINE.match(ln)]


def _check_one(args):
    seed, proto, fixed, db_url = args
    root = tempfile.mkdtemp(prefix="apigen-op-")
    try:
        db = "postgres" if db_url else "sqlite"
        d = _new(Path(root) / "t", seed, proto, db, fixed)
        m = support.read_manifest(d)
        _population(m["users"], m["names"]["admin_role"])
        extra = ["--db-url", db_url] if db_url else []
        res = _check(d, fixed, extra)
        return seed, proto, fixed, res.returncode, _verdicts(res), _lines(res.stdout)[-1:], res.stderr[-200:]
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _expect_all(results):
    problems = []
    for seed, proto, fixed, rc, verdicts, last, err in results:
        want = "NOT_CONFIRMED" if fixed else "CONFIRMED"
        if rc != 0 or not verdicts or any(v != want for v in verdicts):
            problems.append((seed, proto, fixed, rc, verdicts, last, err))
    assert problems == []


@pytest.mark.parametrize("proto", PROTOS)
def test_check_confirms_every_error_and_the_fixed_tree_has_none_on_sqlite(proto):
    """Check on SQLite."""
    jobs = [(s, proto, fixed, None) for s in SEEDS for fixed in (False, True)]
    _expect_all(support.run_parallel(_check_one, jobs, workers=4))


@pytest.mark.parametrize("proto", PROTOS)
def test_check_confirms_every_error_and_the_fixed_tree_has_none_on_postgres(pg_server, proto):
    """Check on PostgreSQL."""
    def job(args):
        seed, fixed = args
        url, name = pg_server.fresh_db()
        try:
            return _check_one((seed, proto, fixed, url))
        finally:
            pg_server.drop_db(name)

    jobs = [(s, fixed) for s in PG_SEEDS for fixed in (False, True)]
    _expect_all(support.run_parallel(job, jobs, workers=2))


def _edited(tree, tmp_path, name, edit):
    copy = tmp_path / name
    shutil.copytree(tree, copy)
    data = json.loads((copy / "manifest.json").read_text(encoding="utf-8"))
    edit(data)
    (copy / "manifest.json").write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return copy


def _break(data, user_id):
    for u in data["users"]:
        if u["id"] == user_id:
            u["password"] = u["password"] + "-wrong"


def _named(manifest):
    return {step["as"] for bug in manifest["bugs"] for step in bug["repro"] if step.get("as")}


def _outcome(res):
    """Exit code, error text and report lines without the target line (its ports change from run to run)."""
    lines = _lines(res.stdout)
    return res.returncode, res.stderr.strip(), [ln for ln in lines if not ln.startswith("target ")]


@pytest.mark.parametrize("fixed", [False, True])
@pytest.mark.parametrize("proto", PROTOS)
def test_check_logs_in_every_operator_of_the_manifest(tmp_path, proto, fixed):
    """A wrong password of any one listed operator ends the check exactly like a wrong password of a named account."""
    d = _new(tmp_path / "t", MIN_SEED, proto, fixed=fixed)
    m = support.read_manifest(d)
    ops, _ = _split(m)
    assert len(ops) == 3
    ok = _check(d, fixed)
    assert ok.returncode == 0, ok.stderr[-300:]
    named = sorted(_named(m))
    ref_user = next(u for u in m["users"] if u["username"] == named[0])
    want = _outcome(_check(_edited(d, tmp_path, "ref", lambda x: _break(x, ref_user["id"])), fixed))
    assert want[0] != 0 and "Traceback" not in want[1]
    for victim in ops:
        copy = _edited(d, tmp_path, "c%d" % victim["id"], lambda x, v=victim: _break(x, v["id"]))
        got = _outcome(_check(copy, fixed))
        assert got == want, (victim["username"], got, want)
        assert not any(ln.startswith("RESULT OK") for ln in got[2]), victim["username"]


@pytest.mark.parametrize("proto", PROTOS)
def test_check_logs_in_the_flagged_operators_and_nobody_else(tmp_path, proto):
    """A regular user that no step names is not logged in; the flag, not the role, decides."""
    d = _new(tmp_path / "t", MAX_SEED, proto)
    m = support.read_manifest(d)
    ops, regular = _split(m)
    assert (len(ops), len(regular)) == (4, 6)
    named = _named(m)
    idle = [u for u in regular if u["username"] not in named]
    assert idle, "seed 8 must have regular users that no step names"

    def verdicts_ok(res):
        assert res.returncode == 0, (res.stdout[-300:], res.stderr[-300:])
        assert set(_verdicts(res)) == {"CONFIRMED"}

    # a wrong password of an unnamed regular user is never noticed
    verdicts_ok(_check(_edited(d, tmp_path, "idle", lambda x: _break(x, idle[0]["id"]))))

    # an operator whose flag is not the JSON value true is not logged in, whatever its role says
    for i, flag in enumerate((False, "true", "True", 1, None)):
        def edit(x, flag=flag):
            _break(x, ops[1]["id"])
            for u in x["users"]:
                if u["id"] == ops[1]["id"]:
                    u["operator"] = flag
        verdicts_ok(_check(_edited(d, tmp_path, "flag%d" % i, edit)))

    # a regular user that is flagged true is logged in
    def flag_regular(x):
        _break(x, idle[0]["id"])
        for u in x["users"]:
            if u["id"] == idle[0]["id"]:
                u["operator"] = True
    res = _check(_edited(d, tmp_path, "flagged", flag_regular))
    assert res.returncode != 0
    assert not any(ln.startswith("RESULT OK") for ln in _lines(res.stdout))


@pytest.mark.parametrize("proto", PROTOS)
def test_check_without_operator_flags_in_an_older_manifest_is_checked_as_before(tmp_path, proto):
    """A manifest without the flag logs in the named accounts only: a wrong operator password is not noticed."""
    d = _new(tmp_path / "t", MIN_SEED, proto)
    m = support.read_manifest(d)
    ops, _ = _split(m)

    def old(x):
        for u in x["users"]:
            u.pop("operator")
        _break(x, ops[0]["id"])

    res = _check(_edited(d, tmp_path, "old", old))
    assert res.returncode == 0, res.stderr[-300:]
    assert set(_verdicts(res)) == {"CONFIRMED"}


# ---------------------------------------------------------------- operator routes in live traffic


@pytest.mark.parametrize("seed", [MIN_SEED, MAX_SEED])
def test_every_operator_reaches_operator_routes_and_regular_users_do_not(tmp_path, seed):
    """On the fixed REST application each operator lists all users; a regular user is refused."""
    d = _new(tmp_path / "t", seed, "rest", fixed=True)
    m = support.read_manifest(d)
    ops, regular = _split(m)
    _population(m["users"], m["names"]["admin_role"])
    nm = m["names"]
    route = next(r for r in m["routes"] if r["kind"] == "admin" and r["path"].endswith("/" + nm["admin_users_leaf"]))
    with support.AppProc(d / "app", tmp_path / "data") as app:
        for u in ops:
            token = support.login(app.base, m, u["username"])
            status, body = support.http("GET", app.base + route["path"], headers=support.auth_headers(m, token))
            assert status == 200, (u["username"], status)
            items = body if isinstance(body, list) else next(v for v in body.values() if isinstance(v, list))
            assert len(items) == len(m["users"])
        for u in regular:
            token = support.login(app.base, m, u["username"])
            status, _ = support.http("GET", app.base + route["path"], headers=support.auth_headers(m, token))
            assert status == 403, (u["username"], status)


# ---------------------------------------------------------------- mixed applications, both data kinds

import http.client  # noqa: E402
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402
from urllib.parse import urlparse  # noqa: E402

# GraphQL data: 20 (smallest population), 8 (largest), 2; gRPC data: 1, 0, 5
MIXED_SEEDS = [(20, "graphql"), (8, "graphql"), (2, "graphql"), (1, "grpc"), (0, "grpc"), (5, "grpc")]
MIXED_IDS = ["gql%d" % s if k == "graphql" else "grpc%d" % s for s, k in MIXED_SEEDS]
PROOF_SEEDS = [(20, "graphql"), (8, "graphql"), (1, "grpc"), (0, "grpc")]
PROOF_IDS = ["gql20", "gql8", "grpc1", "grpc0"]


def _status_by_bug(res):
    return {ln.split()[0]: ln.rsplit(" ", 1)[-1] for ln in _lines(res.stdout) if BAD_LINE.match(ln)}


def _all_no_response(res, manifest):
    got = _status_by_bug(res)
    assert res.returncode == 3, (res.returncode, res.stdout[-400:], res.stderr[-300:])
    assert "Traceback" not in res.stderr
    assert set(got) == {b["id"] for b in manifest["bugs"]}, got
    assert set(got.values()) == {"NO_RESPONSE"}, got


def _bug_accounts(manifest):
    return {b["id"]: {s["as"] for s in b["repro"] if s.get("as")} for b in manifest["bugs"]}


def _flagged_unnamed(manifest):
    named = _named(manifest)
    unnamed = [u for u in manifest["users"] if u.get("operator") is True and u["username"] not in named]
    assert unnamed, "the seed has no flagged operator that no step names"
    return unnamed[0]


def _victim_split(manifest):
    """(named account, bug ids that name it, bug ids that do not): the first account that splits the bugs in two."""
    by_bug = _bug_accounts(manifest)
    for name in sorted(_named(manifest)):
        hit = {i for i, accounts in by_bug.items() if name in accounts}
        other = set(by_bug) - hit
        if hit and other:
            return next(u for u in manifest["users"] if u["username"] == name), hit, other
    raise AssertionError("no named account splits the bugs of this seed: %r" % by_bug)


@pytest.mark.parametrize("fixed", [False, True])
@pytest.mark.parametrize("seed,data", MIXED_SEEDS, ids=MIXED_IDS)
def test_mixed_failed_login_of_operator_or_named_account_ends_the_check_alike(tmp_path, seed, data, fixed):
    """Mixed, both data kinds: a wrong password of an unnamed operator, of a named account, and a named account
    that is not in `users` all end the check the same way: every error NO_RESPONSE, exit code 3."""
    assert support.mixed_data(seed) == data
    d = _new(tmp_path / "t", seed, "mixed", fixed=fixed)
    m = support.read_manifest(d)
    assert m["mixed"]["data"] == data
    ops, _ = _split(m)
    assert len(ops) >= 3
    op = _flagged_unnamed(m)
    named_user = next(u for u in m["users"] if u["username"] == sorted(_named(m))[0])

    def rename(x):
        for u in x["users"]:
            if u["username"] == named_user["username"]:
                u["username"] = u["username"] + "-gone"

    outcomes = {}
    for label, edit in (
        ("operator", lambda x: _break(x, op["id"])),
        ("named", lambda x: _break(x, named_user["id"])),
        ("absent", rename),
    ):
        res = _check(_edited(d, tmp_path, label, edit), fixed)
        _all_no_response(res, m)
        outcomes[label] = _outcome(res)
    assert outcomes["operator"] == outcomes["named"], outcomes
    assert outcomes["absent"] == outcomes["named"], outcomes


class _LoginProxy:
    """A local forwarding proxy in front of the HTTP port of an application. Everything is passed on verbatim, except
    the 200 reply of the login of one account: its token is replaced by a garbage string, or the body by `{}`."""

    def __init__(self, manifest, upstream_base, victim, mode):
        assert mode in ("garbage", "empty")
        login_path = manifest["auth"]["login_path"]
        user_field = manifest["names"]["login_user_field"]
        target = urlparse(upstream_base)
        self.rewritten = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _forward(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size) if size else None
                skip = {"host", "connection", "content-length", "accept-encoding", "transfer-encoding"}
                headers = {k: v for k, v in self.headers.items() if k.lower() not in skip}
                try:
                    conn = http.client.HTTPConnection(target.hostname, target.port, timeout=30)
                    try:
                        conn.request(self.command, self.path, body=body, headers=headers)
                        reply = conn.getresponse()
                        status, raw, items = reply.status, reply.read(), reply.getheaders()
                    finally:
                        conn.close()
                except Exception:
                    self.send_response(502)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.command == "POST" and self.path.split("?")[0] == login_path and status == 200:
                    try:
                        who = json.loads(body or b"{}").get(user_field)
                    except (ValueError, AttributeError):
                        who = None
                    if who == victim:
                        outer.rewritten.append(who)
                        if mode == "empty":
                            raw = b"{}"
                        else:
                            data = json.loads(raw.decode("utf-8"))
                            data["token"] = "garbage-token"
                            raw = json.dumps(data).encode("utf-8")
                self.send_response(status)
                drop = {"content-length", "transfer-encoding", "connection", "server", "date"}
                for k, v in items:
                    if k.lower() not in drop:
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        return False


def _check_through_proxy(d, tmp_path, m, victim, mode):
    data = m["mixed"]["data"]
    with support.open_mixed_app(d / "app", tmp_path / "data", data) as app:
        with _LoginProxy(m, app.base, victim, mode) as proxy:
            argv = ["check", str(d), "--url", proxy.base]
            if data == "grpc":
                argv += ["--grpc-url", app.grpc_addr]
            res = support.run_cli(*argv, "--wait", "30", timeout=240)
        rewritten = list(proxy.rewritten)
    assert rewritten, "the proxy never saw the login of %s" % victim
    return res


@pytest.mark.parametrize("seed,data", PROOF_SEEDS, ids=PROOF_IDS)
def test_mixed_refused_proof_of_a_named_account_only_fails_the_steps_of_that_account(tmp_path, seed, data):
    """Login succeeds but the proof request is refused for one named account: bugs whose steps use it are
    NO_RESPONSE, the others are judged (CONFIRMED); exit code 3."""
    assert support.mixed_data(seed) == data
    d = _new(tmp_path / "t", seed, "mixed")
    m = support.read_manifest(d)
    victim, hit, other = _victim_split(m)
    res = _check_through_proxy(d, tmp_path, m, victim["username"], "garbage")
    got = _status_by_bug(res)
    assert res.returncode == 3, (res.returncode, res.stdout[-500:], res.stderr[-300:])
    assert "Traceback" not in res.stderr
    assert set(got) == hit | other, got
    assert {i: got[i] for i in hit} == {i: "NO_RESPONSE" for i in hit}, got
    assert {i: got[i] for i in other} == {i: "CONFIRMED" for i in other}, got


@pytest.mark.parametrize("seed,data", PROOF_SEEDS, ids=PROOF_IDS)
def test_mixed_refused_proof_of_an_unnamed_operator_changes_nothing(tmp_path, seed, data):
    """A refused proof of a flagged operator that no step names changes nothing: every error CONFIRMED, exit 0."""
    assert support.mixed_data(seed) == data
    d = _new(tmp_path / "t", seed, "mixed")
    m = support.read_manifest(d)
    op = _flagged_unnamed(m)
    res = _check_through_proxy(d, tmp_path, m, op["username"], "garbage")
    got = _status_by_bug(res)
    assert res.returncode == 0, (res.returncode, res.stdout[-500:], res.stderr[-300:])
    assert set(got) == {b["id"] for b in m["bugs"]}, got
    assert set(got.values()) == {"CONFIRMED"}, got


@pytest.mark.parametrize("who", ["operator", "named"])
@pytest.mark.parametrize("seed,data", PROOF_SEEDS, ids=PROOF_IDS)
def test_mixed_login_reply_without_a_token_is_a_failed_login(tmp_path, seed, data, who):
    """A 200 login reply without a token is a failed login, of an unnamed operator or of a named account: every
    error NO_RESPONSE, exit code 3."""
    assert support.mixed_data(seed) == data
    d = _new(tmp_path / "t", seed, "mixed")
    m = support.read_manifest(d)
    if who == "operator":
        victim = _flagged_unnamed(m)["username"]
    else:
        victim = sorted(_named(m))[0]
    res = _check_through_proxy(d, tmp_path, m, victim, "empty")
    _all_no_response(res, m)
