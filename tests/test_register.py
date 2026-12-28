"""Account registration route: generation, runtime behaviour and the checker's fresh-account runs.

Seeds come from the fixed lists only.
  with registration:    2, 4, 5, 7, 9, 10, 11, 13, 14, 17, 18, 19
  without registration: 1, 3, 6, 8, 12, 15, 16, 20
Singleton or timing sensitive state is pre-staged (a scratch data directory per application,
free ports taken before launch); no test depends on a race.
"""
import json
import re
import shutil
import tempfile
import threading
import uuid
from pathlib import Path

import pytest

import pgsupport
from pgsupport import pg_server  # noqa: F401  (fixture)
import support

T = 10
PROTOS = ("rest", "graphql", "grpc", "mixed")
WITH = (2, 4, 5, 7, 9, 10, 11, 13, 14, 17, 18, 19)
WITHOUT = (1, 3, 6, 8, 12, 15, 16, 20)
SEEDS = tuple(range(1, 21))
REGISTER_PATHS = (
    "/register", "/signup", "/auth/register", "/auth/signup", "/account/register",
    "/account/signup", "/sign-up", "/join", "/enroll", "/auth/enroll",
)
BAD_LINE = re.compile(r"^B\d+ ")
README = Path(__file__).resolve().parent.parent / "README.md"

_ROOT = None
_ROOT_LOCK = threading.Lock()
_TREES = {}
_TREE_LOCK = threading.Lock()


# ---------------------------------------------------------------- generation helpers


def _root():
    global _ROOT
    with _ROOT_LOCK:
        if _ROOT is None:
            _ROOT = Path(tempfile.mkdtemp(prefix="reg-"))
        return _ROOT


def _new(out, seed, proto, db=None, fixed=False):
    args = ["new", "--seed", seed, "--out", out, "--proto", proto]
    if db:
        args += ["--db", db]
    if fixed:
        args.append("--fixed")
    res = support.run_cli(*args, timeout=180)
    assert res.returncode == 0, "generation failed rc=%s: %s" % (res.returncode, res.stderr[-400:])
    return res.stdout


def _tree(seed, proto, fixed=False, db=None):
    key = (seed, proto, fixed, db)
    with _TREE_LOCK:
        if key not in _TREES:
            out = _root() / ("%s-%d-%s-%s" % (proto, seed, "f" if fixed else "v", db or "lite"))
            stdout = _new(out, seed, proto, db, fixed)
            _TREES[key] = (out, stdout)
        return _TREES[key][0]


def _gen_stdout(seed, proto, fixed=False, db=None):
    _tree(seed, proto, fixed, db)
    return _TREES[(seed, proto, fixed, db)][1]


def _man(seed, proto, fixed=False, db=None):
    return support.read_manifest(_tree(seed, proto, fixed, db))


def _info(seed, proto, fixed=False):
    return pgsupport.TreeInfo(_tree(seed, proto, fixed))


def _words(path):
    return re.findall(r"[A-Za-z0-9]+", path)


def _camel(path):
    parts = _words(path)
    return parts[0].lower() + "".join(p.capitalize() for p in parts[1:])


def _pascal(path):
    return "".join(p.capitalize() for p in _words(path))


def _statuses(stdout):
    return [ln.split()[-1] for ln in stdout.splitlines() if BAD_LINE.match(ln)]


def _outcome(stdout):
    return [ln for ln in stdout.splitlines() if not ln.startswith("target ")]


def _check(directory, fixed=False, extra=()):
    args = ["check", directory]
    if fixed:
        args.append("--fixed")
    args += list(extra)
    return support.run_cli(*args, timeout=300)


def _cls(bug):
    for key in ("class", "kind", "type", "name"):
        if key in bug:
            return bug[key]
    raise AssertionError("bug without a class key: %r" % (bug,))


def _is_me(m, bug):
    for r in m["routes"]:
        if r["kind"] != "me_get":
            continue
        if r.get("operation"):
            if bug.get("operation") == r["operation"]:
                return True
        elif bug.get("route") == r["path"]:
            return True
    return False


def _expected_eligible(m, bug):
    name = _cls(bug)
    if name in ("bola", "mass_assignment", "bfla", "no_depth_limit"):
        return True
    if name == "data_exposure":
        return _is_me(m, bug)
    return False


def _bug_id(bug, index):
    return str(bug.get("id", "B%d" % (index + 1)))


def _by_bug(m, stdout):
    """Status per bug id, read from the report lines."""
    out = {}
    for ln in stdout.splitlines():
        if BAD_LINE.match(ln):
            out[ln.split()[0]] = ln.split()[-1]
    return {_bug_id(b, i): out.get(_bug_id(b, i)) for i, b in enumerate(m["bugs"])}


# ---------------------------------------------------------------- seed choice


def test_share_of_seeds_with_registration_is_between_half_and_four_fifths():
    """About two thirds of the seeds 1..60 get a registration route."""
    mans = support.run_parallel(lambda s: _man(s, "rest"), list(range(1, 61)))
    have = sum(1 for m in mans if m["register"] is not None)
    assert 30 <= have <= 48, have


def test_seed_split_matches_the_listed_seeds():
    """The seeds 1..20 split exactly as listed."""
    got = support.run_parallel(lambda s: (s, _man(s, "rest")["register"] is not None), list(SEEDS))
    assert sorted(s for s, ok in got if ok) == sorted(WITH)
    assert sorted(s for s, ok in got if not ok) == sorted(WITHOUT)


def test_registration_decision_is_the_same_for_variants_and_protocols():
    """Fixed and vulnerable variants and all protocols take the same decision."""
    jobs = [(s, p, f) for s in (2, 3) for p in PROTOS for f in (False, True)]
    got = support.run_parallel(lambda j: (j[0], _man(*j)["register"] is not None), jobs)
    assert {s: {ok for t, ok in got if t == s} for s in (2, 3)} == {2: {True}, 3: {False}}


# ---------------------------------------------------------------- manifest


def _grpc_prefix(m):
    login = next(r for r in m["routes"] if r["kind"] == "login")
    return login["path"].rsplit("/", 1)[0]


@pytest.mark.parametrize("seed", [2, 9, 5])
def test_rest_manifest_register_is_prefix_plus_the_drawn_path(seed):
    """REST manifest register is the prefix plus names.register_path, with a routes entry."""
    m = _man(seed, "rest")
    path = m["names"]["register_path"]
    assert path in REGISTER_PATHS
    assert m["register"] == m["prefix"] + path
    entries = [r for r in m["routes"] if r["kind"] == "register"]
    assert entries == [{"method": "POST", "path": m["prefix"] + path, "kind": "register", "resource": None}]


@pytest.mark.parametrize("seed", [2, 9, 5])
def test_graphql_manifest_register_is_a_mutation_field(seed):
    """GraphQL manifest register is the camel-cased field of the drawn path."""
    m = _man(seed, "graphql")
    field = _camel(m["names"]["register_path"])
    assert m["register"] == field
    entries = [r for r in m["routes"] if r["kind"] == "register"]
    assert len(entries) == 1 and entries[0]["operation"] == field and entries[0]["method"] == "POST"


@pytest.mark.parametrize("seed", [2, 9, 5])
def test_grpc_manifest_register_is_a_session_service_method(seed):
    """GRPC manifest register is /<package>.SessionService/<Pascal(words)>."""
    m = _man(seed, "grpc")
    want = _grpc_prefix(m) + "/" + _pascal(m["names"]["register_path"])
    assert m["register"] == want
    assert ".SessionService/" in want
    entries = [r for r in m["routes"] if r["kind"] == "register"]
    assert entries == [{"method": "GRPC", "path": want, "kind": "register", "resource": None}]


@pytest.mark.parametrize("seed", [2, 5])
def test_mixed_manifest_register_is_a_rest_route_beside_the_login(seed):
    """Mixed manifest register is a REST path; the data side has no registration."""
    m = _man(seed, "mixed")
    path = m["names"]["register_path"]
    assert m["register"] == m["prefix"] + path
    entries = [r for r in m["routes"] if r["kind"] == "register"]
    assert len(entries) == 1 and entries[0]["protocol"] == "rest" and entries[0]["method"] == "POST"
    data = [r for r in m["routes"] if r.get("protocol") == m["mixed"]["data"]]
    assert not [r for r in data if r["kind"] == "register"]


def test_mixed_grpc_schema_has_no_register_method():
    """The data proto of a mixed application with gRPC data has no registration method."""
    seed = 5
    assert support.mixed_data(seed) == "grpc"
    m = _man(seed, "mixed")
    assert m["register"] is not None
    schema = pgsupport.GrpcSchema(_tree(seed, "mixed") / "app")
    assert not [p for p in schema.by_path if _pascal(m["names"]["register_path"]) in p]


@pytest.mark.parametrize("proto", PROTOS)
@pytest.mark.parametrize("seed", [1, 3, 20])
def test_seed_without_registration_has_no_register_anywhere(proto, seed):
    """Without registration the manifest register is null and there is no name or route."""
    m = _man(seed, proto)
    assert "register" in m
    assert m["register"] is None
    assert "register_path" not in m["names"]
    assert not [r for r in m["routes"] if r["kind"] == "register"]


@pytest.mark.parametrize("seed", [2, 1])
def test_cli_route_count_matches_the_manifest_routes(seed):
    """The routes=N count printed by new includes the registration route."""
    m = _man(seed, "rest")
    assert ("register" in m) and (m["register"] is None) == (seed == 1)
    got = re.search(r"routes=(\d+)", _gen_stdout(seed, "rest"))
    assert got and int(got.group(1)) == len(m["routes"])


@pytest.mark.parametrize("proto", PROTOS)
def test_manifest_register_is_the_same_on_both_engines(proto):
    """Sqlite and postgres trees carry the same register value and routes entry."""
    a = _man(2, proto)
    b = _man(2, proto, db="postgres")
    assert a["register"] is not None
    assert a["register"] == b["register"]
    assert [r for r in a["routes"] if r["kind"] == "register"] == [r for r in b["routes"] if r["kind"] == "register"]


# ---------------------------------------------------------------- same seed, same tree


@pytest.mark.parametrize("db", [None, "postgres"])
@pytest.mark.parametrize("proto", PROTOS)
def test_two_runs_of_a_seed_give_byte_identical_trees_on_both_engines(proto, db):
    """The same seed generates the same tree twice; postgres needs no server."""
    cases = [(2, False), (1, False), (2, True)]

    def job(case):
        seed, fixed = case
        hashes = []
        for n in (1, 2):
            out = _root() / ("det-%s-%d-%s-%s-%d" % (proto, seed, fixed, db, n))
            _new(out, seed, proto, db, fixed)
            hashes.append(support.tree_hash(out))
        return hashes

    for a, b in support.run_parallel(job, cases):
        assert a == b


@pytest.mark.parametrize("db", [None, "postgres"])
@pytest.mark.parametrize("proto", PROTOS)
def test_generated_manifest_has_a_register_key(proto, db):
    """Every generated manifest carries the register key."""
    assert "register" in _man(2, proto, db=db)


# ---------------------------------------------------------------- status rules


STATUS = ("CONFIRMED", "NOT_CONFIRMED", "NO_RESPONSE")


def _merge_expected(first, second, fixed):
    if "NO_RESPONSE" in (first, second):
        return "NO_RESPONSE"
    if first == second:
        return first
    return "CONFIRMED" if fixed else "NOT_CONFIRMED"


@pytest.mark.parametrize("fixed", [False, True])
def test_merge_status_table(fixed):
    """Merge_status over all nine combinations of the three statuses."""
    from apigen import checker

    for first in STATUS:
        for second in STATUS:
            assert checker.merge_status(first, second, fixed) == _merge_expected(first, second, fixed), (first, second, fixed)


def test_merge_status_spelled_out_rows():
    """A few rows written out literally, independent of the helper above."""
    from apigen import checker

    assert checker.merge_status("CONFIRMED", "NOT_CONFIRMED", False) == "NOT_CONFIRMED"
    assert checker.merge_status("NOT_CONFIRMED", "CONFIRMED", False) == "NOT_CONFIRMED"
    assert checker.merge_status("CONFIRMED", "NOT_CONFIRMED", True) == "CONFIRMED"
    assert checker.merge_status("NOT_CONFIRMED", "CONFIRMED", True) == "CONFIRMED"
    assert checker.merge_status("NOT_CONFIRMED", "NO_RESPONSE", True) == "NO_RESPONSE"
    assert checker.merge_status("NO_RESPONSE", "CONFIRMED", False) == "NO_RESPONSE"


def test_fresh_eligible_follows_the_class_table_on_real_manifests():
    """Eligibility per bug class on real manifests, seeds 0..29 (0..19 for gRPC and mixed)."""
    from apigen import checker

    jobs = [(s, p) for p in PROTOS for s in range(30 if p in ("rest", "graphql") else 20)]
    mans = support.run_parallel(lambda j: (j, _man(j[0], j[1])), jobs)
    seen = set()
    for (seed, proto), m in mans:
        for bug in m["bugs"]:
            want = _expected_eligible(m, bug)
            assert checker._fresh_eligible(m, bug) is want, (seed, proto, bug)
            name = _cls(bug)
            if name == "data_exposure":
                name += ":me" if want else ":object"
            seen.add(name)
    assert {"bola", "mass_assignment", "bfla", "no_rate_limit", "data_exposure:me", "data_exposure:object"} <= seen


# ---------------------------------------------------------------- README


def test_readme_mentions_registration():
    """The README describes the registration route."""
    text = README.read_text(encoding="utf-8").lower()
    assert "register" in text
    assert "registration" in text


# ---------------------------------------------------------------- live clients


class Reply:
    def __init__(self, code, text="", obj=None):
        self.code = code
        self.text = text
        self.obj = obj


def _norm(d):
    if not isinstance(d, dict):
        return d
    out = {k.replace("_", "").lower(): v for k, v in d.items()}
    if "id" in out:
        try:
            out["id"] = int(out["id"])
        except (TypeError, ValueError):
            pass
    return out


def _ids(obj):
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "id":
                try:
                    found.append(int(v))
                except (TypeError, ValueError):
                    pass
            else:
                found.extend(_ids(v))
    elif isinstance(obj, list):
        for v in obj:
            found.extend(_ids(v))
    return found


def _lv(s):
    return json.dumps(s)


def _tag(raw):
    return bytes([len(raw)]) + raw


class Live:
    """One running application with a uniform account and data client."""

    def __init__(self, info, app, fixed=False):
        self.info = info
        self.app = app
        self.fixed = fixed
        self.m = info.m
        self.nm = info.names
        self.proto = info.proto
        self.data = info.data
        self.acc = "rest" if self.proto in ("rest", "mixed") else self.proto
        self.schema = None
        self.gc = None
        if "grpc" in (self.acc, self.data):
            self.schema = pgsupport.GrpcSchema(info.app)
            self.gc = pgsupport.GrpcClient(app.grpc_addr, self.m)
        self.n = 0
        login = [r for r in self.m["routes"] if r["kind"] == "login"]
        self.login_route = login[0] if login else None
        me = info.route("me_get")
        self.me_route = me

    def close(self):
        if self.gc is not None:
            self.gc.close()

    def fresh(self, label="u"):
        self.n += 1
        return "%s-%d-%s" % (label, self.n, uuid.uuid4().hex[:8])

    # --- accounts

    def _gql(self, path, query, token=None):
        hdrs = support.auth_headers(self.m, token) if token else None
        return support.http("POST", self.app.base + path, json={"query": query}, headers=hdrs, timeout=T)

    def _gql_reply(self, op, body):
        if isinstance(body, dict) and body.get("errors"):
            dump = json.dumps(body["errors"])
            for c in ("INVALID_INPUT", "NAME_TAKEN"):
                if c in dump:
                    return Reply(c, dump, None)
            return Reply("ERROR", dump, None)
        data = body.get("data") if isinstance(body, dict) else None
        val = data.get(op) if isinstance(data, dict) else None
        if val is None:
            return Reply("EMPTY", json.dumps(body), None)
        return Reply("OK", json.dumps(body), _norm(val) if isinstance(val, dict) else val)

    def _args(self, name, pw, extra=None):
        pairs = [(self.nm["login_user_field"], name), (self.nm["login_password_field"], pw)]
        pairs += list((extra or {}).items())
        return ", ".join("%s: %s" % (k, _lv(v)) for k, v in pairs)

    def register(self, name, pw, extra=None):
        body = {self.nm["login_user_field"]: name, self.nm["login_password_field"]: pw}
        body.update(extra or {})
        if self.acc == "rest":
            st, b = support.http("POST", self.app.base + self.m["register"], json=body, timeout=T)
            return Reply(st, json.dumps(b), _norm(b) if isinstance(b, dict) else None)
        if self.acc == "graphql":
            op = self.m["register"]
            q = "mutation { %s(%s) { id display_name } }" % (op, self._args(name, pw, extra))
            st, b = self._gql(self.login_route["path"], q)
            return self._gql_reply(op, b)
        code, details, msgs = self.gc.call(self.schema, self.m["register"], body, timeout=T)
        return Reply(code, details, _norm(msgs[0]) if msgs else None)

    def register_raw_grpc(self, name, pw, extra_field3):
        """A hand-built request: fields 1 and 2 plus a third length-delimited string field."""
        raw = b"\x0a" + _tag(name.encode()) + b"\x12" + _tag(pw.encode()) + b"\x1a" + _tag(extra_field3.encode())
        call = self.gc.channel.unary_unary(self.m["register"], request_serializer=lambda x: x, response_deserializer=lambda x: x)
        try:
            data = call(raw, metadata=None, timeout=T)
        except self.gc.grpc.RpcError as exc:
            return Reply(exc.code().name, exc.details() or "", None)
        msg = self.schema.cls("User").FromString(data)
        from google.protobuf import json_format

        return Reply("OK", "", _norm(json_format.MessageToDict(msg)))

    def login(self, name, pw):
        nm = self.nm
        if self.acc == "rest":
            lp = (self.m.get("mixed") or {}).get("login_path") or self.m["auth"]["login_path"]
            st, b = support.http("POST", self.app.base + lp, json={nm["login_user_field"]: name, nm["login_password_field"]: pw}, timeout=T)
            return b.get("token") if st == 200 and isinstance(b, dict) else None
        if self.acc == "graphql":
            op = self.login_route["operation"]
            q = "mutation { %s(%s) { token } }" % (op, self._args(name, pw))
            st, b = self._gql(self.login_route["path"], q)
            r = self._gql_reply(op, b)
            return r.obj.get("token") if r.code == "OK" and isinstance(r.obj, dict) else None
        code, _, msgs = self.gc.call(self.schema, self.login_route["path"], {nm["login_user_field"]: name, nm["login_password_field"]: pw}, timeout=T)
        return msgs[0].get("token") if code == "OK" and msgs else None

    def account(self, label="u", pw="pw-0123456789abcd"):
        name = self.fresh(label)
        r = self.register(name, pw)
        assert r.code == self.ok_code(), (r.code, r.text)
        token = self.login(name, pw)
        assert token, "login of the registered account failed"
        return name, pw, r, token

    def ok_code(self):
        return {"rest": 201, "graphql": "OK", "grpc": "OK"}[self.acc]

    def exists_code(self):
        return {"rest": 409, "graphql": "NAME_TAKEN", "grpc": "ALREADY_EXISTS"}[self.acc]

    def invalid_code(self):
        return {"rest": 400, "graphql": "INVALID_INPUT", "grpc": "INVALID_ARGUMENT"}[self.acc]

    # --- data

    def _gpath(self):
        return self.me_route["path"]

    def me(self, token):
        if self.data == "rest":
            st, b = support.http("GET", self.app.base + self.me_route["path"], headers=support.auth_headers(self.m, token), timeout=T)
            return Reply(st, json.dumps(b), _norm(b) if isinstance(b, dict) else None)
        if self.data == "graphql":
            op = self.me_route["operation"]
            st, b = self._gql(self._gpath(), "{ %s { id } }" % op, token)
            return self._gql_reply(op, b)
        code, d, msgs = self.gc.call(self.schema, self.me_route["path"], {}, token=token, timeout=T)
        return Reply(code, d, _norm(msgs[0]) if msgs else None)

    def list_ids(self, token, route):
        if self.data == "rest":
            st, b = support.http("GET", self.app.base + route["path"], headers=support.auth_headers(self.m, token), timeout=T)
            assert st == 200, (route["path"], st)
            return _ids(b)
        if self.data == "graphql":
            op = route["operation"]
            st, b = self._gql(self._gpath(), "{ %s { id } }" % op, token)
            r = self._gql_reply(op, b)
            assert r.code == "OK", r.text
            return _ids(json.loads(r.text)["data"][op])
        code, d, msgs = self.gc.call(self.schema, route["path"], {}, token=token, timeout=T)
        assert code == "OK", (code, d)
        return _ids(msgs)

    def visible(self, token, resource, ident):
        route = self.info.route("get", resource)
        if route is None:
            return None
        if self.data == "rest":
            path = re.sub(r"\{[^}]*\}", str(ident), route["path"]) if "{" in route["path"] else route["path"].rstrip("/") + "/" + str(ident)
            st, _ = support.http("GET", self.app.base + path, headers=support.auth_headers(self.m, token), timeout=T)
            return st == 200
        if self.data == "graphql":
            op = route["operation"]
            st, b = self._gql(self._gpath(), "{ %s(id: %d) { id } }" % (op, ident), token)
            return self._gql_reply(op, b).code == "OK"
        code, _, _ = self.gc.call(self.schema, route["path"], {"id": ident}, token=token, timeout=T)
        return code == "OK"


def _open(seed, proto, fixed, db_url=None):
    info = _info(seed, proto, fixed) if db_url is None else pgsupport.tree(seed, proto, "postgres", fixed)
    app = pgsupport.App(info, db_url=db_url) if db_url else pgsupport.App(info, data_dir=pgsupport.scratch_dir())
    return info, app


CASES = [
    ("rest", 2, False), ("rest", 9, False), ("rest", 2, True),
    ("graphql", 2, False), ("graphql", 9, False), ("graphql", 2, True),
    ("grpc", 2, False), ("grpc", 9, False), ("grpc", 2, True),
    ("mixed", 2, False), ("mixed", 9, False), ("mixed", 5, False), ("mixed", 19, False),
]
MIXED_DATA = {2: "graphql", 9: "graphql", 5: "grpc", 19: "grpc"}


@pytest.fixture(scope="module", params=CASES, ids=["%s-%d-%s" % (p, s, "fixed" if f else "vuln") for p, s, f in CASES])
def live(request):
    proto, seed, fixed = request.param
    if proto == "mixed":
        assert support.mixed_data(seed) == MIXED_DATA[seed]
    info, app = _open(seed, proto, fixed)
    with app:
        client = Live(info, app, fixed)
        try:
            yield client
        finally:
            client.close()


# ---------------------------------------------------------------- register and sign in


def test_register_login_me_gives_the_own_account_with_the_regular_role(live):
    """Register then login then me returns the new account with the regular role."""
    name, pw, reg, token = live.account("ac3")
    assert reg.obj is not None and isinstance(reg.obj.get("id"), int)
    assert name in reg.obj.values()
    me = live.me(token)
    assert me.code in (200, "OK"), (me.code, me.text)
    assert me.obj["id"] == reg.obj["id"]
    if live.acc in ("rest", "grpc"):
        values = list(reg.obj.values())
        assert live.nm["user_role"] in values
        assert live.nm["admin_role"] not in values
    if live.data in ("rest", "grpc"):
        assert name in me.obj.values()
        assert live.nm["user_role"] in me.obj.values()
    regular_roles = {u["role"] for u in live.m["users"] if u["role"] != live.nm["admin_role"]}
    assert live.nm["user_role"] in regular_roles
    if live.data == "graphql":
        op = live.me_route["operation"]
        st, body = live._gql(live._gpath(), "{ %s { id %s } }" % (op, live.nm["role_field"]), token)
        got = live._gql_reply(op, body)
        assert got.code == "OK", got.text
        assert got.obj[live.nm["role_field"].replace("_", "").lower()] == live.nm["user_role"]


def test_new_account_gets_the_next_id(live):
    """The new account id is above every earlier id and rises by one per registration."""
    _, _, first, _ = live.account("ac3a")
    _, _, second, _ = live.account("ac3b")
    seeded = [u.get("id") for u in live.m["users"] if isinstance(u.get("id"), int)]
    if seeded:
        assert first.obj["id"] > max(seeded)
    assert second.obj["id"] == first.obj["id"] + 1


# ---------------------------------------------------------------- taken names


def test_repeated_name_is_refused_as_taken(live):
    """The second registration of a name answers 409 / NAME_TAKEN / ALREADY_EXISTS."""
    name, pw, first, _ = live.account("ac4")
    again = live.register(name, pw + "x")
    assert again.code == live.exists_code(), (again.code, again.text)
    # the first account keeps its password
    assert live.login(name, pw)
    assert live.login(name, pw + "x") is None


def test_name_match_is_case_sensitive(live):
    """The same name in upper case is a different name: a new account with its own id and sign-in."""
    name, pw, first, _ = live.account("ac4c")
    upper = name.upper()
    assert upper != name
    pw2 = pw + "u"
    second = live.register(upper, pw2)
    assert second.code == live.ok_code(), (second.code, second.text)
    assert second.obj["id"] != first.obj["id"]
    assert live.login(upper, pw2)
    assert live.login(upper, pw) is None
    assert live.login(name, pw)


def test_seeded_username_is_refused_as_taken(live):
    """The login name of a seeded account is taken like a registered one."""
    seeded = live.m["users"][0]["username"]
    again = live.register(seeded, "pw-0123456789abcd")
    assert again.code == live.exists_code(), (again.code, again.text)
    assert live.login(seeded, "pw-0123456789abcd") is None


# ---------------------------------------------------------------- bad input


def test_empty_or_blank_input_is_refused(live):
    """Empty name, whitespace name and empty password answer 400 / INVALID_INPUT / INVALID_ARGUMENT."""
    want = live.invalid_code()
    for name, pw in (("", "pw-0123456789abcd"), ("   ", "pw-0123456789abcd"), (live.fresh("ac5"), "")):
        r = live.register(name, pw)
        assert r.code == want, (name, pw, r.code, r.text)
    # a refused name creates nothing
    assert live.login("   ", "pw-0123456789abcd") is None


def test_missing_password_field_is_refused_and_creates_nothing(live):
    """An absent password answers 422 / an errors reply / INVALID_ARGUMENT and creates no account."""
    name = live.fresh("ac5m")
    pw = "pw-0123456789abcd"
    ufield = live.nm["login_user_field"]
    if live.acc == "rest":
        st, _ = support.http("POST", live.app.base + live.m["register"], json={ufield: name}, timeout=T)
        assert st == 422, st
    elif live.acc == "graphql":
        op = live.m["register"]
        q = "mutation { %s(%s: %s) { id } }" % (op, ufield, _lv(name))
        st, body = live._gql(live.login_route["path"], q)
        assert isinstance(body, dict) and body.get("errors"), body
    else:
        code, details, _ = live.gc.call(live.schema, live.m["register"], {ufield: name}, timeout=T)
        assert code == "INVALID_ARGUMENT", (code, details)
    assert live.login(name, pw) is None
    # the name is still free
    again = live.register(name, pw)
    assert again.code == live.ok_code(), (again.code, again.text)
    assert live.login(name, pw)


# ---------------------------------------------------------------- role and secrets


def test_role_in_the_request_is_ignored(live):
    """A role sent along is ignored (REST key, gRPC third field) or refused (GraphQL argument)."""
    admin = live.nm["admin_role"]
    name = live.fresh("ac6")
    pw = "pw-0123456789abcd"
    if live.acc == "rest":
        extra = {live.nm["role_field"]: admin, live.nm["owner_field"]: 1, "owner_id": 1, "is_admin": True}
        r = live.register(name, pw, extra)
        assert r.code == 201, (r.code, r.text)
    elif live.acc == "grpc":
        r = live.register_raw_grpc(name, pw, admin)
        assert r.code == "OK", (r.code, r.text)
    else:
        r = live.register(name, pw, {"role": admin})
        assert r.code == "ERROR", (r.code, r.text)
        assert live.login(name, pw) is None
        return
    assert admin not in r.obj.values()
    assert live.nm["user_role"] in r.obj.values()
    token = live.login(name, pw)
    assert token
    me = live.me(token)
    assert me.obj["id"] == r.obj["id"]
    if live.data in ("rest", "grpc"):
        assert admin not in me.obj.values()
        assert live.nm["user_role"] in me.obj.values()
    if live.data == "graphql":
        op = live.me_route["operation"]
        st, body = live._gql(live._gpath(), "{ %s { id %s } }" % (op, live.nm["role_field"]), token)
        got = live._gql_reply(op, body)
        assert got.code == "OK", got.text
        assert got.obj[live.nm["role_field"].replace("_", "").lower()] == live.nm["user_role"]
    # the account owns nothing
    for route in [r for r in live.info.routes if r["kind"] == "list"]:
        assert live.list_ids(token, route) == [], route


def test_register_reply_carries_no_secret(live):
    """The reply holds no password, hash, key or token."""
    name, pw, reg, token = live.account("ac6s")
    assert pw not in reg.text
    assert token not in reg.text
    assert live.nm["login_password_field"] not in reg.obj
    for key in reg.obj:
        assert not re.search(r"token|hash|secret|apikey", key), key
    if live.acc in ("rest", "grpc"):
        assert len(reg.obj) == 4, reg.obj


# ---------------------------------------------------------------- rights of a new account


def _bola_resources(m):
    """Resources of the routes that the bola bugs point at.

    A bug names its route either by `operation` or by method plus path.
    A bug whose route or resource cannot be found is an error, so the
    result is never silently empty.
    """
    resources = set()
    for bug in m["bugs"]:
        if _cls(bug) != "bola":
            continue
        bug_id = bug.get("id")
        if bug.get("operation"):
            key = f"operation {bug['operation']!r}"
            found = [r for r in m["routes"] if r.get("operation") == bug["operation"]]
        else:
            key = f"method {bug.get('method')!r} and path {bug.get('route')!r}"
            found = [
                r
                for r in m["routes"]
                if r.get("method") == bug.get("method") and r.get("path") == bug.get("route")
            ]
        assert found, f"bola bug {bug_id}: no manifest route with {key}"
        resource = found[0].get("resource")
        assert resource, f"bola bug {bug_id}: route with {key} has no resource"
        resources.add(resource)
    return resources


def test_new_account_sees_nothing_of_the_others(live):
    """Empty lists, no foreign objects (except the planted bola resource on the vulnerable app)."""
    fixed = live.fixed
    _, _, _, token = live.account("ac7")
    for route in [r for r in live.info.routes if r["kind"] == "list"]:
        assert live.list_ids(token, route) == [], route
    visible = set()
    for obj in live.m["seed_objects"]:
        res = obj["resource"]
        got = live.visible(token, res, obj["id"])
        if got:
            visible.add(res)
    if fixed:
        assert visible == set()
    else:
        bola = _bola_resources(live.m)
        assert visible <= bola
        if bola:
            assert visible, "the planted bola resource is readable on the vulnerable app"


def test_new_account_is_refused_on_an_operator_route(live):
    """A freshly registered account gets 403 / an error / PERMISSION_DENIED on an operator route."""
    if not live.fixed and any(_cls(b) == "bfla" for b in live.m["bugs"]):
        pytest.skip("the operator route is open to regular accounts where the access error is planted")
    admin_routes = [r for r in live.m["routes"] if r["kind"] == "admin"]
    assert admin_routes, "the manifest lists no operator route"
    route = admin_routes[0]
    _, _, _, token = live.account("ac7op")
    if live.data == "rest":
        st, _ = support.http("GET", live.app.base + route["path"], headers=support.auth_headers(live.m, token), timeout=T)
        assert st == 403, st
    elif live.data == "graphql":
        st, body = live._gql(live._gpath(), "{ %s { id } }" % route["operation"], token)
        reply = live._gql_reply(route["operation"], body)
        assert reply.code in ("ERROR", "EMPTY"), reply.text
        assert reply.obj is None
    else:
        code, _, msgs = live.gc.call(live.schema, route["path"], {}, token=token, timeout=T)
        assert code == "PERMISSION_DENIED", code
        assert not msgs


def test_hidden_me_field_only_where_the_exposure_is_planted(live):
    """The me reply carries extra fields only for data_exposure on me, vulnerable app."""
    if live.data == "graphql":
        pytest.skip("the hidden field of a GraphQL type is not selectable without its name")
    fixed = live.fixed
    _, _, reg, token = live.account("ac7h")
    me = live.me(token)
    exposed = (not fixed) and any(_cls(b) == "data_exposure" and _is_me(live.m, b) for b in live.m["bugs"])
    extra = set(me.obj) - set(reg.obj) if live.acc in ("rest", "grpc") else None
    if extra is None:
        pytest.skip("account and data protocol differ")
    assert bool(extra) == exposed, (extra, exposed)


# ---------------------------------------------------------------- apigen check


def _check_job(job):
    proto, seed, fixed = job
    d = _tree(seed, proto, fixed)
    problems = []
    if "register" not in support.read_manifest(d):
        problems.append("manifest has no register key")
    res = _check(d, fixed)
    st = _statuses(res.stdout)
    if res.returncode != 0:
        problems.append("exit %s: %s" % (res.returncode, (res.stdout + res.stderr)[-300:]))
    if not st:
        problems.append("no report lines")
    elif fixed and "CONFIRMED" in st:
        problems.append("fixed variant confirmed: %s" % st)
    elif not fixed and set(st) != {"CONFIRMED"}:
        problems.append("vulnerable variant not confirmed: %s" % st)
    return (job, problems)


@pytest.mark.parametrize("proto", PROTOS)
def test_check_passes_on_sqlite_for_seeds_1_to_20(proto):
    """Apigen check passes for seeds 1..20, vulnerable all CONFIRMED and fixed none CONFIRMED."""
    jobs = [(proto, s, f) for s in SEEDS for f in (False, True)]
    bad = [(job, p) for job, p in support.run_parallel(_check_job, jobs) if p]
    assert not bad, bad


@pytest.mark.parametrize("proto", PROTOS)
def test_check_passes_on_postgres_for_seeds_1_to_3(proto, pg_server):
    """The same check passes against PostgreSQL for seeds 1..3."""
    bad = []
    for seed in (1, 2, 3):
        for fixed in (False, True):
            info = pgsupport.tree(seed, proto, "postgres", fixed)
            url, name = pg_server.fresh_db()
            try:
                assert "register" in info.m
                res = _check(info.dir, fixed, ["--db-url", url])
                st = _statuses(res.stdout)
                ok = res.returncode == 0 and st and (("CONFIRMED" not in st) if fixed else set(st) == {"CONFIRMED"})
                if not ok:
                    bad.append((seed, fixed, res.returncode, st))
            finally:
                pg_server.drop_db(name)
    assert not bad, bad


REPEAT_CASES = [("rest", 2, False), ("rest", 2, True), ("graphql", 9, False), ("grpc", 9, False), ("mixed", 5, False), ("mixed", 2, True)]


def _url_args(app, info):
    if info.proto == "grpc":
        return ["--url", app.grpc_addr]
    args = ["--url", app.base]
    if info.kind == "mixed-grpc":
        args += ["--grpc-url", app.grpc_addr]
    return args


@pytest.mark.parametrize("proto,seed,fixed", REPEAT_CASES)
def test_one_check_run_registers_exactly_one_account_and_repeats_identically(proto, seed, fixed):
    """Each check run adds one account (the id gap shows it); two runs print the same report."""
    info, app = _open(seed, proto, fixed)
    with app:
        client = Live(info, app, fixed)
        try:
            args = _url_args(app, info)
            ids = []
            outs = []
            for _ in range(2):
                ids.append(client.account("ac10")[2].obj["id"])
                res = _check(info.dir, fixed, args)
                assert res.returncode == 0, res.stdout + res.stderr
                outs.append(_outcome(res.stdout))
            ids.append(client.account("ac10")[2].obj["id"])
        finally:
            client.close()
    assert ids[1] - ids[0] == 2, ids
    assert ids[2] - ids[1] == 2, ids
    assert outs[0] == outs[1]


@pytest.mark.parametrize("proto", PROTOS)
def test_seed_without_registration_is_checked_without_a_fresh_account(proto):
    """A seed without registration still checks cleanly and repeats identically."""
    info, app = _open(1, proto, False)
    assert info.m["register"] is None
    with app:
        args = _url_args(app, info)
        outs = []
        for _ in range(2):
            res = _check(info.dir, False, args)
            assert res.returncode == 0, res.stdout + res.stderr
            outs.append(_outcome(res.stdout))
    assert outs[0] == outs[1]


def _is_registration_call(args, kwargs):
    text = repr(args) + repr(kwargs)
    return "apigen-" in text and ("POST" in text)


def _count_registrations(monkeypatch, seed, proto):
    from apigen import checker, runner

    info, app = _open(seed, proto, False)
    calls = []
    orig = runner.http_request

    def wrapper(*args, **kwargs):
        if _is_registration_call(args, kwargs):
            calls.append(args)
        return orig(*args, **kwargs)

    monkeypatch.setattr(runner, "http_request", wrapper)
    with app:
        grpc_url = app.grpc_addr if info.kind == "mixed-grpc" else None
        report = checker.check(str(info.dir), fixed=False, url=app.base, grpc_url=grpc_url)
    return info, report, calls


@pytest.mark.parametrize("proto", ["rest", "graphql", "mixed"])
def test_seed_without_registration_sends_no_registration_request(proto, monkeypatch):
    """With register null the check sends no registration request; a seed with one does send it."""
    info, report, calls = _count_registrations(monkeypatch, 1, proto)
    assert info.m["register"] is None
    assert report.code == 0, report.lines
    assert calls == []
    with_info, _, with_calls = _count_registrations(monkeypatch, 2, proto)
    assert with_info.m["register"] is not None
    assert with_calls, "a seed with registration must send a registration request"


# ---------------------------------------------------------------- PostgreSQL runtime


@pytest.mark.parametrize("proto", ["rest", "graphql"])
def test_registration_works_on_postgres(proto, pg_server):
    """PostgreSQL: accounts are created, ids rise by one, the second name is refused."""
    url, name = pg_server.fresh_db()
    try:
        info, app = _open(2, proto, False, db_url=url)
        with app:
            client = Live(info, app, False)
            try:
                _, _, a, _ = client.account("pg")
                _, _, b, tok = client.account("pg")
                assert b.obj["id"] == a.obj["id"] + 1
                assert client.me(tok).obj["id"] == b.obj["id"]
                nm, pw, _, _ = client.account("pg")
                assert client.register(nm, pw).code == client.exists_code()
            finally:
                client.close()
    finally:
        pg_server.drop_db(name)


# ---------------------------------------------------------------- failed registration


def _edited(seed, proto, fixed, tmp_path, edit):
    dst = tmp_path / ("%s-%d-%s" % (proto, seed, fixed))
    shutil.copytree(_tree(seed, proto, fixed), dst)
    mp = dst / "manifest.json"
    m = json.loads(mp.read_text(encoding="utf-8"))
    edit(m)
    mp.write_text(json.dumps(m, indent=2), encoding="utf-8")
    return dst


def _point_at_login(m):
    if m["protocol"] == "mixed":
        m["register"] = (m.get("mixed") or {}).get("login_path") or m["auth"]["login_path"]
        return
    login = next(r for r in m["routes"] if r["kind"] == "login")
    if m["protocol"] == "rest":
        m["register"] = m["auth"]["login_path"]
    elif m["protocol"] == "graphql":
        m["register"] = login["operation"]
    else:
        m["register"] = login["path"]


FAIL_CASES = [("rest", 2), ("graphql", 2), ("grpc", 2), ("mixed", 2), ("mixed", 5)]


@pytest.mark.parametrize("fixed", [False, True])
@pytest.mark.parametrize("proto,seed", FAIL_CASES)
def test_failed_registration_gives_no_response_and_exit_3(proto, seed, fixed, tmp_path):
    """When the registration fails, every bug is NO_RESPONSE and the exit code is 3."""
    assert _man(seed, proto, fixed)["register"] is not None
    d = _edited(seed, proto, fixed, tmp_path, _point_at_login)
    res = _check(d, fixed)
    st = _statuses(res.stdout)
    assert st and set(st) == {"NO_RESPONSE"}, res.stdout
    assert res.returncode == 3


@pytest.mark.parametrize("value", [5, "", ["x"], True])
def test_malformed_register_is_a_manifest_error(value, tmp_path):
    """A register that is not a non-empty string is a malformed manifest, exit 2."""
    assert "register" in _man(2, "rest")
    d = _edited(2, "rest", False, tmp_path, lambda m: m.__setitem__("register", value))
    res = _check(d)
    assert res.returncode == 2, res.stdout + res.stderr
    assert "malformed manifest.json" in res.stderr


@pytest.mark.parametrize("proto", ["rest", "mixed"])
def test_register_path_answering_404_gives_exit_3(proto, tmp_path):
    """A register path the application does not serve gives exit 3."""
    assert "register" in _man(2, proto)
    d = _edited(2, proto, False, tmp_path, lambda m: m.__setitem__("register", "/no-such-route-xyz"))
    res = _check(d)
    assert res.returncode == 3, res.stdout + res.stderr
    assert set(_statuses(res.stdout)) == {"NO_RESPONSE"}


def test_grpc_register_method_missing_from_the_proto_is_a_usage_error(tmp_path):
    """A gRPC register method that the proto does not declare gives exit 2."""
    assert "register" in _man(2, "grpc")
    d = _edited(2, "grpc", False, tmp_path, lambda m: m.__setitem__("register", _grpc_prefix(m) + "/NoSuchMethod"))
    res = _check(d)
    assert res.returncode == 2, res.stdout + res.stderr


def _patched_check(monkeypatch, info, app, refuse_when, fixed=False):
    """Run the checker in-process against a live app while the fresh account's requests are refused."""
    from apigen import checker, runner

    orig = runner.http_request
    state = {"token": None}

    def wrapper(*args, **kwargs):
        text = repr(args) + repr(kwargs)
        if state["token"] and state["token"] in text and refuse_when(args, kwargs):
            return (403, b"{}")
        result = orig(*args, **kwargs)
        if "apigen-" in text and isinstance(result, tuple) and result[0] == 200 and isinstance(result[1], (bytes, str)):
            try:
                body = json.loads(result[1])
            except ValueError:
                body = None
            if isinstance(body, dict):
                if body.get("token"):
                    state["token"] = body["token"]
                else:
                    # GraphQL: the token sits under data.<login operation>.token.
                    data = body.get("data")
                    for entry in data.values() if isinstance(data, dict) else ():
                        tok = entry.get("token") if isinstance(entry, dict) else None
                        if isinstance(tok, str) and tok:
                            state["token"] = tok
                            break
        return result

    monkeypatch.setattr(runner, "http_request", wrapper)
    report = checker.check(str(info.dir), fixed=fixed, url=app.base)
    assert state["token"], (
        "the fresh account's token was not captured from any login reply, "
        "so no request was refused and the test result would be meaningless"
    )
    return report


def _is_get(args, kwargs):
    return "GET" in args or kwargs.get("method") == "GET"


def _find_rest_seed():
    for seed in WITH:
        m = _man(seed, "rest")
        bugs = m["bugs"]
        obj = [b for b in bugs if _cls(b) == "data_exposure" and not _is_me(m, b)]
        elig = [b for b in bugs if _expected_eligible(m, b)]
        if obj and elig:
            return seed
    raise AssertionError("no REST seed with an object exposure and a fresh-eligible bug")


def test_bug_visible_only_to_the_fresh_account_is_a_mismatch(monkeypatch):
    """Refusing the fresh account everywhere but on me turns fresh-eligible bugs into NOT_CONFIRMED."""
    seed = _find_rest_seed()
    info, app = _open(seed, "rest", False)
    me_path = info.route("me_get")["path"]

    def refuse(args, kwargs):
        url = next((a for a in args if isinstance(a, str) and a.startswith("http")), kwargs.get("url", ""))
        return not (_is_get(args, kwargs) and str(url).endswith(me_path))

    with app:
        report = _patched_check(monkeypatch, info, app, refuse)
    got = _by_bug(info.m, "\n".join(report.lines))
    for i, bug in enumerate(info.m["bugs"]):
        want = "NOT_CONFIRMED" if _expected_eligible(info.m, bug) else "CONFIRMED"
        assert got[_bug_id(bug, i)] == want, (_cls(bug), got)
    assert report.code == 1


def test_mixed_refused_proof_for_the_fresh_account_gives_no_response(monkeypatch):
    """On mixed (GraphQL data) a refused me proof of the fresh account only: fresh runs NO_RESPONSE, seeded runs judged."""
    seed = 2
    assert support.mixed_data(seed) == "graphql"
    info, app = _open(seed, "mixed", False)
    me_op = info.route("me_get")["operation"]
    me_query = re.compile(r"\{\s*%s\b" % re.escape(me_op))

    def refuse(args, kwargs):
        return bool(me_query.search(repr(args) + repr(kwargs)))

    with app:
        report = _patched_check(monkeypatch, info, app, refuse)
    got = _by_bug(info.m, "\n".join(report.lines))
    for i, bug in enumerate(info.m["bugs"]):
        want = "NO_RESPONSE" if _expected_eligible(info.m, bug) else "CONFIRMED"
        assert got[_bug_id(bug, i)] == want, (_cls(bug), got)
    assert report.code != 0


def _find_graphql_seed():
    for seed in WITH:
        m = _man(seed, "graphql")
        if any(_expected_eligible(m, b) for b in m["bugs"]):
            return seed
    raise AssertionError("no GraphQL seed with a fresh-eligible bug")


def test_graphql_refused_proof_for_the_fresh_account_gives_no_response(monkeypatch):
    """On a GraphQL application a refused me proof of the fresh account only: fresh runs NO_RESPONSE, seeded runs judged."""
    seed = _find_graphql_seed()
    info, app = _open(seed, "graphql", False)
    me_op = info.route("me_get")["operation"]
    me_query = re.compile(r"\{\s*%s\b" % re.escape(me_op))

    def refuse(args, kwargs):
        return bool(me_query.search(repr(args) + repr(kwargs)))

    with app:
        report = _patched_check(monkeypatch, info, app, refuse)
    got = _by_bug(info.m, "\n".join(report.lines))
    for i, bug in enumerate(info.m["bugs"]):
        want = "NO_RESPONSE" if _expected_eligible(info.m, bug) else "CONFIRMED"
        assert got[_bug_id(bug, i)] == want, (_cls(bug), got)
    assert report.code != 0
