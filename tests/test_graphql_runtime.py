import atexit
import http.client as _httpc
import json
import re
import shutil
import tempfile
import threading
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import support
from apigen import domains

T = 10
CHECK_SEEDS = [0, 1, 5, 10, 12, 13, 15, 16, 17, 18]
VARIANTS = ("vulnerable", "fixed")
MODES = ("plain", "alias", "inline", "named", "chained")
USER_IX = {"admin": 0, "u1": 1, "u2": 2, "u3": 3}

_ROOT = Path(tempfile.mkdtemp(prefix="gqlrt-"))
atexit.register(shutil.rmtree, str(_ROOT), True)
_TREES = {}
_TREE_LOCKS = {}
_TREE_GUARD = threading.Lock()


# ---------------------------------------------------------------- generation


def gen_graphql(seed, out, fixed=False):
    args = ["new", "--seed", str(seed), "--out", str(out), "--proto", "graphql"]
    if fixed:
        args.append("--fixed")
    return support.run_cli(*args)


def tree(seed, variant):
    key = (seed, variant)
    with _TREE_GUARD:
        lock = _TREE_LOCKS.setdefault(key, threading.Lock())
    with lock:
        if key not in _TREES:
            out = _ROOT / ("%d-%s" % (seed, variant))
            res = gen_graphql(seed, out, variant == "fixed")
            assert res.returncode == 0, (
                "seed %d %s: generation failed rc=%s stderr=%s" % (seed, variant, res.returncode, res.stderr[-400:])
            )
            _TREES[key] = out
    return _TREES[key]


# ---------------------------------------------------------------- naming helpers


def words(p):
    return [w.lower() for w in re.findall("[A-Za-z0-9]+", p)]


def camel(ws):
    return ws[0] + "".join(w.capitalize() for w in ws[1:])


def pascal(ws):
    return "".join(w.capitalize() for w in ws)


# ---------------------------------------------------------------- results


class Rec:
    def __init__(self):
        self.errors = {}
        self.counts = Counter()

    def fail(self, key, msg):
        self.errors.setdefault(key, []).append(msg)

    def n(self, key, k=1):
        self.counts[key] += k

    def merge(self, other):
        for k, v in other.errors.items():
            self.errors.setdefault(k, []).extend(v)
        self.counts.update(other.counts)


def verify(rec, key, need=()):
    msgs = list(rec.errors.get(key, [])) + list(rec.errors.get("_fatal", []))
    assert not msgs, "%d problem(s):\n%s" % (len(msgs), "\n".join(msgs[:25]))
    for c in need:
        assert rec.counts[c] > 0, "nothing was exercised for %s" % c


# ---------------------------------------------------------------- raw http


def raw(method, url, data=None, headers=None, timeout=T):
    req = urllib.request.Request(url, data=data, headers=dict(headers or {}), method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read()
        except Exception:
            return e.code, b""
    except (urllib.error.URLError, OSError, _httpc.HTTPException, TimeoutError):
        return 0, b""


def refused(status):
    return 400 <= status < 500


def gql_post(base, path, query, variables=None, headers=None):
    payload = {"query": query, "variables": variables or {}}
    return support.http("POST", base + path, json=payload, headers=headers, timeout=T)


def errs_of(body):
    if isinstance(body, dict) and isinstance(body.get("errors"), list):
        return body["errors"]
    return []


def codes_of(body):
    out = []
    for e in errs_of(body):
        ext = e.get("extensions") if isinstance(e, dict) else None
        out.append(ext.get("code") if isinstance(ext, dict) else None)
    return out


def msgs_of(body):
    return [e.get("message") if isinstance(e, dict) else None for e in errs_of(body)]


def data_of(body):
    d = body.get("data") if isinstance(body, dict) else None
    return d if isinstance(d, dict) else {}


def no_content(body):
    return all(v is None for v in data_of(body).values())


def lit(v):
    return json.dumps(v)


# ---------------------------------------------------------------- application description


class Info:
    def __init__(self, seed, variant):
        self.seed = seed
        self.variant = variant
        self.tag = "seed=%d %s" % (seed, variant)
        self.dir = tree(seed, variant)
        m = self.m = support.read_manifest(self.dir)
        assert m.get("protocol") == "graphql", "%s: protocol is %r" % (self.tag, m.get("protocol"))
        self.names = nm = m["names"]
        self.gpath = m["graphql"]["path"]
        self.depth_limit = m["graphql"]["depth_limit"]
        self.intro = bool(m["graphql"]["introspection"])
        self.vuln = m["variant"] == "vulnerable"
        self.base = None
        self.seed_data = json.loads((self.dir / "app" / "seed_data.json").read_text(encoding="utf-8"))
        self.login_field = nm["login_user_field"]
        self.password_field = nm["login_password_field"]
        self.role_field = nm["role_field"]
        self.owner_field = nm["owner_field"]
        self.hash_field = nm["password_hash_field"]
        self.internal_field = nm["internal_field"]
        routes = m["routes"]

        def one(kind, resource=None):
            found = [r["operation"] for r in routes if r["kind"] == kind and r.get("resource") == resource]
            assert len(found) == 1, "%s: routes of kind %s: %r" % (self.tag, kind, found)
            return found[0]

        self.login_op = one("login")
        self.me_op = one("me_get")
        self.me_update_op = one("me_update")
        self.admin_users_op = camel(words(nm["admin_prefix"]) + [nm["admin_users_leaf"]])
        self.admin_summary_op = camel(words(nm["admin_prefix"]) + [nm["admin_summary_leaf"]])
        admin = [r for r in routes if r["kind"] == "admin"]
        ops = {r["operation"] for r in admin}
        assert self.admin_users_op in ops and self.admin_summary_op in ops, "%s: admin ops %r" % (self.tag, ops)
        rc = next((r for r in admin if r.get("resource")), None)
        self.recount_op = rc["operation"] if rc else None
        self.recount_resource = rc["resource"] if rc else None
        dom = next(d for d in domains.DOMAINS if d["key"] == m["domain"])
        self.resources = []
        for r in [x for x in routes if x["kind"] == "list"]:
            key = r["resource"]
            dres = next(x for x in dom["resources"] if x["key"] == key)
            alias = next((p for p in dres["plurals"] if camel(words(p)) == r["operation"]), None)
            assert alias is not None, "%s: no alias for %s" % (self.tag, r["operation"])
            rows = self.seed_data["t_" + key]
            skip = {"id", "created_at", self.owner_field, self.internal_field}
            res = SimpleNamespace(
                key=key,
                alias=alias,
                list_op=r["operation"],
                get_op=one("get", key),
                create_op=one("create", key),
                update_op=one("update", key),
                delete_op=next((x["operation"] for x in routes if x["kind"] == "delete" and x["resource"] == key), None),
                type=pascal(words(key)),
                owned="owned_" + alias.replace("-", "_"),
                fields=sorted(k for k in rows[0] if k not in skip),
                rows=rows,
                by_id={row["id"]: row for row in rows},
            )
            self.resources.append(res)
        assert self.resources, "%s: no resources" % self.tag
        self.owner = {(o["resource"], o["id"]): o["owner_id"] for o in m["seed_objects"]}
        self.bugs = {b["class"]: b for b in m["bugs"]}
        self.cls = set(self.bugs)

        def res_of(kind, op):
            return next(r["resource"] for r in routes if r["kind"] == kind and r.get("operation") == op)

        self.bola_res = res_of("get", self.bugs["bola"]["operation"]) if "bola" in self.bugs else None
        self.mass = None
        if "mass_assignment" in self.bugs:
            op = self.bugs["mass_assignment"]["operation"]
            self.mass = ("me", None) if op == self.me_update_op else ("create", res_of("create", op))
        self.expo = None
        if "data_exposure" in self.bugs:
            op = self.bugs["data_exposure"]["operation"]
            self.expo = ("me", None) if op == self.me_op else ("object", res_of("get", op))
        self.bfla_op = self.bugs["bfla"]["operation"] if "bfla" in self.bugs else None
        self.tokens = {}

    def eff(self, cls):
        return cls in self.cls and self.vuln

    def res(self, key):
        return next(r for r in self.resources if r.key == key)

    def user(self, who):
        return self.m["users"][USER_IX[who]]

    def uid(self, who):
        return self.user(who)["id"]

    def rows_of(self, key, uid):
        return sorted(i for (k, i), o in self.owner.items() if k == key and o == uid)

    def owner_of(self, key, rid):
        return self.owner[(key, rid)]

    def headers(self, token):
        return support.auth_headers(self.m, token) if token else None

    def login_raw(self, username, password):
        return gql_post(self.base, self.gpath, self.m["graphql"]["login_query"],
                        {"user": username, "password": password})

    def token(self, who):
        if who not in self.tokens:
            u = self.user(who)
            st, body = self.login_raw(u["username"], u["password"])
            assert st == 200 and not errs_of(body), "%s: login %s -> %s %s" % (self.tag, who, st, body)
            tok = data_of(body)[self.login_op]["token"]
            assert isinstance(tok, str) and tok, "%s: empty token" % self.tag
            self.tokens[who] = tok
        return self.tokens[who]

    def q(self, query, who=None, variables=None, token=None):
        if who is not None:
            token = self.token(who)
        return gql_post(self.base, self.gpath, query, variables, self.headers(token))

    def count(self, res):
        st, body = self.q("{ %s { id } }" % res.list_op, "admin")
        lst = data_of(body).get(res.list_op)
        assert st == 200 and isinstance(lst, list), "%s: count of %s -> %s %s" % (self.tag, res.key, st, body)
        return len(lst)


# ---------------------------------------------------------------- query building


def chain(levels, mode="plain", leaf="id", ids=True, root="query"):
    n = len(levels)
    frags = []

    def body(i):
        if i == n - 1:
            return leaf
        parts = (["id"] if ids else []) + [expr(i + 1)]
        return " ".join(parts)

    def expr(i):
        name, typ, args = levels[i]
        label = "a%d: " % i if mode == "alias" else ""
        b = body(i)
        if mode == "inline":
            sel = "... on %s { %s }" % (typ, b)
        elif mode == "chained" or (mode == "named" and i == 0):
            frags.append("fragment F%d on %s { %s }" % (i, typ, b))
            sel = "...F%d" % i
        else:
            sel = b
        return "%s%s%s { %s }" % (label, name, args, sel)

    top = expr(0)
    head = "mutation " if root == "mutation" else ""
    return head + "{ " + top + " }" + "".join(" " + f for f in frags)


def keyf(levels, mode):
    return lambda i: ("a%d" % i) if mode == "alias" else levels[i][0]


def flatten(data, levels, mode):
    key = keyf(levels, mode)
    cur = [data if isinstance(data, dict) else {}]
    levs, nones = [], []
    for i in range(len(levels)):
        nxt, nn = [], 0
        for node in cur:
            v = node.get(key(i)) if isinstance(node, dict) else None
            if v is None:
                nn += 1
            elif isinstance(v, list):
                nxt.extend(x for x in v if isinstance(x, dict))
            elif isinstance(v, dict):
                nxt.append(v)
        levs.append(nxt)
        nones.append(nn)
        cur = nxt
    return levs, nones


def ids_of(level):
    return sorted(n.get("id") for n in level)


def run(info, who, levels, mode="plain", leaf="id", ids=True, root="query"):
    q = chain(levels, mode, leaf, ids, root)
    st, body = info.q(q, who)
    levs, nones = flatten(data_of(body), levels, mode)
    return SimpleNamespace(
        st=st, body=body, levs=levs, nones=nones, errs=errs_of(body), q=q,
        ok=(st == 200 and isinstance(body, dict) and not errs_of(body)),
    )


def why(r):
    return "status=%s errors=%s query=%s" % (r.st, json.dumps(r.errs)[:200], r.q[:160])


def deep_levels(info, first, nfields, res=None):
    res = res or info.resources[0]
    levels = [first]
    while len(levels) < nfields:
        if levels[-1][1] == "User":
            levels.append((res.owned, res.type, ""))
        else:
            levels.append(("owner", "User", ""))
    return levels


def deep_query(info, depth, mode="plain", res=None):
    levels = deep_levels(info, (info.me_op, "User", ""), depth - 1, res)
    return chain(levels, mode, ids=False)


def create_lit(res, extra=None):
    row = res.rows[0]
    parts = ["%s: %s" % (f, lit(row[f])) for f in res.fields]
    for k, v in (extra or {}).items():
        parts.append("%s: %s" % (k, lit(v)))
    return "{" + ", ".join(parts) + "}"


def patch_lit(res, row):
    return "{" + ", ".join("%s: %s" % (f, lit(row[f])) for f in res.fields[:1]) + "}"


def admin_query(info, which):
    if which == "users":
        return "{ %s { id } }" % info.admin_users_op
    if which == "summary":
        return "{ %s { users } }" % info.admin_summary_op
    return "mutation { %s { resource count } }" % info.recount_op


def admin_ops(info):
    out = [("users", info.admin_users_op), ("summary", info.admin_summary_op)]
    if info.recount_op:
        out.append(("recount", info.recount_op))
    return out


def simulate(info, res, start, n):
    cur = list(start)
    levs = [sorted(cur)]
    for i in range(1, n):
        if i % 2 == 1:
            cur = [rid for u in cur for rid in info.rows_of(res.key, u)]
        else:
            cur = [info.owner_of(res.key, r) for r in cur]
        levs.append(sorted(cur))
    return levs


def hidden_names(info):
    return [(info.hash_field, "hash"), (info.internal_field, "internal"), ("api_key", "key")]


def message_ok(body):
    return all(e == "Invalid request" for e in msgs_of(body)) and all(
        not (e.get("extensions")) for e in errs_of(body) if isinstance(e, dict)
    )


# ---------------------------------------------------------------- probes: surface (AC7)


def rest_paths(info):
    nm = info.names
    pre = nm["ext_prefix"]
    paths = set()
    for base in (pre, ""):
        paths.add(base + nm["login_path"])
        paths.add(base + nm["me_path"])
        for r in info.resources:
            paths.add(base + "/" + r.alias)
            paths.add(base + "/" + r.alias + "/1")
        adm = base + nm["admin_prefix"] + "/"
        paths.add(adm + nm["admin_users_leaf"])
        paths.add(adm + nm["admin_summary_leaf"])
        for r in info.resources:
            paths.add(adm + r.alias + "/" + nm["admin_recount_leaf"])
    paths.discard(info.gpath)
    paths.discard("/health")
    return sorted(paths)


def probe_ac7_health_address(info, rec):
    K, t = "ac7_health_address", info.tag
    st, body = support.http("GET", info.base + "/health", timeout=T)
    if st != 200 or body != {"status": "ok"}:
        rec.fail(K, "%s: /health -> %s %s" % (t, st, body))
    for r in info.m["routes"]:
        if r["kind"] == "health":
            good = (r["method"], r["path"]) == ("GET", "/health")
        else:
            good = r["method"] == "POST" and r["path"] == info.gpath and bool(r.get("operation"))
        if not good:
            rec.fail(K, "%s: unexpected route entry %r" % (t, r))
    if info.m["auth"]["login_path"] != info.gpath:
        rec.fail(K, "%s: auth.login_path differs from the graphql path" % t)
    st, body = info.q(info.m["graphql"]["me_query"], "u1")
    if st != 200 or errs_of(body) or not isinstance(data_of(body).get(info.me_op), dict):
        rec.fail(K, "%s: me query at the address -> %s %s" % (t, st, body))
    rec.n(K)


def probe_ac7_refused(info, rec):
    K, t = "ac7_refused", info.tag
    tok = info.token("u1")
    auth = info.headers(tok)
    me_q = info.m["graphql"]["me_query"]
    jh = dict(auth, **{"Content-Type": "application/json"})
    cases = []
    for p in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect", "/graphiql", "/playground"):
        cases.append(("GET " + p, "GET", p, None, auth))
        cases.append(("POST " + p, "POST", p, b"{}", jh))
    for m_ in ("GET", "PUT", "DELETE", "PATCH"):
        cases.append((m_ + " graphql address", m_, info.gpath, None, auth))
        cases.append((m_ + " graphql address without auth", m_, info.gpath, None, None))
    cases.append(("GET with query string", "GET", info.gpath + "?query=%7B__typename%7D", None, auth))
    cases.append(("array body", "POST", info.gpath, json.dumps([{"query": me_q}]).encode(), jh))
    cases.append(("array body of two", "POST", info.gpath,
                  json.dumps([{"query": me_q}, {"query": me_q}]).encode(), jh))
    cases.append(("truncated body", "POST", info.gpath, b'{"query": ', jh))
    cases.append(("not json", "POST", info.gpath, b"not json at all", jh))
    cases.append(("empty body", "POST", info.gpath, b"", jh))
    for label, method, path, data, hdrs in cases:
        st, _ = raw(method, info.base + path, data, hdrs)
        if not refused(st):
            rec.fail(K, "%s: %s -> %s (want 4xx)" % (t, label, st))
    rec.n(K)


def probe_ac7_rest404(info, rec):
    K, t = "ac7_rest404", info.tag
    auth = info.headers(info.token("u1"))
    paths = rest_paths(info)
    if not paths:
        rec.fail(K, "%s: no rest paths" % t)
    for p in paths:
        for method in ("GET", "POST"):
            st, _ = raw(method, info.base + p, b"{}" if method == "POST" else None,
                        dict(auth, **{"Content-Type": "application/json"}))
            if st != 404:
                rec.fail(K, "%s: %s %s -> %s (want 404)" % (t, method, p, st))
            rec.n(K)


# ---------------------------------------------------------------- probes: auth (AC9)


def probe_ac9_login_me(info, rec):
    K, t = "ac9_login_me", info.tag
    users = {u["id"]: u for u in info.seed_data["users"]}
    for u in info.m["users"]:
        st, body = info.login_raw(u["username"], u["password"])
        d = data_of(body).get(info.login_op)
        if st != 200 or errs_of(body) or not isinstance(d, dict) or not isinstance(d.get("token"), str) or not d["token"]:
            rec.fail(K, "%s: login %s -> %s %s" % (t, u["username"], st, body))
            continue
        tok = d["token"]
        q = "{ %s { id %s %s display_name } }" % (info.me_op, info.login_field, info.role_field)
        st, body = info.q(q, token=tok)
        me = data_of(body).get(info.me_op)
        sd = users[u["id"]]
        want = {"id": u["id"], info.login_field: u["username"], info.role_field: u["role"],
                "display_name": sd["display_name"]}
        if st != 200 or errs_of(body) or me != want:
            rec.fail(K, "%s: me for %s -> %s %s (want %s)" % (t, u["username"], st, body, want))
        st, body = info.q("{ %s { id api_key } }" % info.me_op, token=tok)
        if st != 200 or not errs_of(body):
            rec.fail(K, "%s: api_key selectable on me -> %s %s" % (t, st, body))
        rec.n(K)


def probe_ac9_unauth(info, rec):
    K, t = "ac9_unauth", info.tag
    res = info.resources[0]
    queries = [
        info.m["graphql"]["me_query"],
        "{ %s { id } }" % res.list_op,
        "mutation { %s(input: {display_name: \"x\"}) { id } }" % info.me_update_op,
    ]
    tok = info.token("u1")
    flipped = tok[:-2] + ("aa" if not tok.endswith("aa") else "bb")
    tokens = [None, "garbage", flipped, "ak-" + "0" * 48]
    for query in queries:
        for token in tokens:
            st, body = info.q(query, token=token)
            codes = codes_of(body)
            if st != 200 or codes != ["UNAUTHENTICATED"] or msgs_of(body) != ["unauthorized"]:
                rec.fail(K, "%s: token=%r query=%s -> %s %s" % (t, token, query[:40], st, json.dumps(body)[:200]))
            rec.n(K)
    other = {"X-API-Key": tok} if info.m["auth"]["scheme"] == "jwt" else {"Authorization": "Bearer " + tok}
    st, body = gql_post(info.base, info.gpath, queries[0], None, other)
    if st != 200 or codes_of(body) != ["UNAUTHENTICATED"]:
        rec.fail(K, "%s: token in the other header was accepted -> %s %s" % (t, st, body))


def probe_ac9_bad_credentials(info, rec):
    K, t = "ac9_bad_credentials", info.tag
    u = info.user("u2")
    for label, user, pw in (("wrong password", u["username"], u["password"] + "x"),
                            ("unknown user", "nobody-ac9-%d" % info.seed, "x")):
        st, body = info.login_raw(user, pw)
        if st != 200 or codes_of(body) != ["BAD_CREDENTIALS"] or msgs_of(body) != ["invalid credentials"]:
            rec.fail(K, "%s: %s -> %s %s" % (t, label, st, json.dumps(body)[:200]))
        d = data_of(body).get(info.login_op)
        if isinstance(d, dict) and d.get("token"):
            rec.fail(K, "%s: %s returned a token" % (t, label))
        rec.n(K)


# ---------------------------------------------------------------- probes: schema (AC10)

TREF = "kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } }"
INTRO = (
    "{ __schema { queryType { name } mutationType { name } types { kind name "
    "fields { name args { name type { %s } } type { %s } } inputFields { name type { %s } } } } }"
) % (TREF, TREF, TREF)


def unwrap(t):
    kinds, name = [], None
    while isinstance(t, dict):
        kinds.append(t.get("kind"))
        name = t.get("name") or name
        t = t.get("ofType")
    return kinds, name


def probe_ac10(info, rec):
    K, t = "ac10", info.tag
    flag = info.intro
    rec.n("ac10_on_apps" if flag else "ac10_off_apps")
    tok = info.token("u1")
    if not flag:
        for q in ("{ __schema { types { name } } }", '{ __type(name: "User") { name } }'):
            st, body = info.q(q, token=tok)
            if st >= 500 or not errs_of(body) or not no_content(body):
                rec.fail(K, "%s: introspection is off but %s -> %s %s" % (t, q[:30], st, json.dumps(body)[:200]))
        return
    st, body = info.q('{ __type(name: "User") { name } }', token=tok)
    if st != 200 or errs_of(body) or data_of(body).get("__type") != {"name": "User"}:
        rec.fail(K, "%s: __type(User) -> %s %s" % (t, st, body))
    st, body = info.q(INTRO, token=tok)
    schema = data_of(body).get("__schema")
    if st != 200 or errs_of(body) or not isinstance(schema, dict):
        rec.fail(K, "%s: introspection query -> %s %s" % (t, st, json.dumps(body)[:200]))
        return
    types = {x["name"]: x for x in schema["types"] if not x["name"].startswith("__")}
    if schema["queryType"]["name"] != "Query" or schema["mutationType"]["name"] != "Mutation":
        rec.fail(K, "%s: root type names %s" % (t, (schema["queryType"], schema["mutationType"])))
        return
    routes = info.m["routes"]
    q_ops = {r["operation"] for r in routes if r["kind"] in ("me_get", "list", "get")
             or (r["kind"] == "admin" and not r.get("resource"))}
    m_ops = {r["operation"] for r in routes if r["kind"] in ("login", "register", "me_update", "create", "update", "delete")
             or (r["kind"] == "admin" and r.get("resource"))}
    qf = {f["name"]: f for f in types["Query"]["fields"]}
    mf = {f["name"]: f for f in types["Mutation"]["fields"]}
    if set(qf) != q_ops:
        rec.fail(K, "%s: Query fields differ: extra=%s missing=%s" % (t, sorted(set(qf) - q_ops), sorted(q_ops - set(qf))))
    if set(mf) != m_ops:
        rec.fail(K, "%s: Mutation fields differ: extra=%s missing=%s" % (t, sorted(set(mf) - m_ops), sorted(m_ops - set(mf))))
    arg_want = {info.login_op: {info.login_field, info.password_field}, info.me_op: set(),
                info.me_update_op: {"input"}, info.admin_users_op: set(), info.admin_summary_op: set()}
    for res in info.resources:
        arg_want[res.list_op] = set()
        arg_want[res.get_op] = {"id"}
        arg_want[res.create_op] = {"input"}
        arg_want[res.update_op] = {"id", "input"}
        if res.delete_op:
            arg_want[res.delete_op] = {"id"}
    for name, f in list(qf.items()) + list(mf.items()):
        if name in arg_want and {a["name"] for a in f["args"]} != arg_want[name]:
            rec.fail(K, "%s: arguments of %s are %s" % (t, name, [a["name"] for a in f["args"]]))

    def fields(tn, key="fields"):
        if tn not in types:
            rec.fail(K, "%s: type %s is missing" % (t, tn))
            return {}
        return {f["name"]: f for f in (types[tn].get(key) or [])}

    def same(tn, want, key="fields"):
        got = set(fields(tn, key))
        if got != set(want):
            rec.fail(K, "%s: %s %s differ: extra=%s missing=%s" % (t, tn, key, sorted(got - set(want)), sorted(set(want) - got)))

    hash_on = info.eff("data_exposure") and info.expo[0] == "me"
    same("User", {"id", info.login_field, info.role_field, "display_name"} | {r.owned for r in info.resources}
         | ({info.hash_field} if hash_on else set()))
    uf = fields("User")
    for res in info.resources:
        internal_on = info.eff("data_exposure") and info.expo == ("object", res.key)
        same(res.type, {"id", info.owner_field, "created_at", "owner"} | set(res.fields)
             | ({info.internal_field} if internal_on else set()))
        kinds, name = unwrap(uf.get(res.owned, {}).get("type"))
        if kinds != ["NON_NULL", "LIST", "NON_NULL", "OBJECT"] or name != res.type:
            rec.fail(K, "%s: User.%s has shape %s %s" % (t, res.owned, kinds, name))
        kinds, name = unwrap(fields(res.type).get("owner", {}).get("type"))
        if kinds != ["OBJECT"] or name != "User":
            rec.fail(K, "%s: %s.owner has shape %s %s" % (t, res.type, kinds, name))
        create_on = info.eff("mass_assignment") and info.mass == ("create", res.key)
        same(res.type + "Create", set(res.fields) | ({info.owner_field} if create_on else set()), "inputFields")
        same(res.type + "Patch", set(res.fields), "inputFields")
        cf = fields(res.type + "Create", "inputFields")
        pf = fields(res.type + "Patch", "inputFields")
        for f in res.fields:
            if f in cf and unwrap(cf[f]["type"])[0][:1] != ["NON_NULL"]:
                rec.fail(K, "%s: %sCreate.%s is not required" % (t, res.type, f))
            if f in pf and unwrap(pf[f]["type"])[0][:1] == ["NON_NULL"]:
                rec.fail(K, "%s: %sPatch.%s is required" % (t, res.type, f))
        if create_on and info.owner_field in cf and unwrap(cf[info.owner_field]["type"]) != (["SCALAR"], "Int"):
            rec.fail(K, "%s: %sCreate.%s is not an optional Int" % (t, res.type, info.owner_field))
        row = res.rows[0]
        for f in res.fields:
            want = "Int" if isinstance(row[f], int) else "String"
            if f in fields(res.type) and unwrap(fields(res.type)[f]["type"])[1] != want:
                rec.fail(K, "%s: %s.%s is not %s" % (t, res.type, f, want))
    role_on = info.eff("mass_assignment") and info.mass[0] == "me"
    same("MePatch", {"display_name"} | ({info.role_field} if role_on else set()), "inputFields")
    same("LoginResult", {"token"})
    same("Summary", {"users"} | {r.key for r in info.resources})
    if info.recount_op:
        same("RecountResult", {"resource", "count"})
    every = {f for tn, tp in types.items() if tp["kind"] == "OBJECT" for f in fields(tn)}
    if "api_key" in every:
        rec.fail(K, "%s: api_key is in the schema" % t)
    if not hash_on and info.hash_field in every:
        rec.fail(K, "%s: %s is in the schema" % (t, info.hash_field))
    if info.internal_field in every and not info.eff("data_exposure"):
        rec.fail(K, "%s: %s is in the schema" % (t, info.internal_field))
    allowed = {"Query", "Mutation", "User", "LoginResult", "Summary", "MePatch"}
    allowed |= {r.type for r in info.resources} | {r.type + s for r in info.resources for s in ("Create", "Patch")}
    if info.recount_op:
        allowed.add("RecountResult")
    extra = {n for n, tp in types.items() if tp["kind"] != "SCALAR"} - allowed
    if extra:
        rec.fail(K, "%s: unexpected types %s" % (t, sorted(extra)))


# ---------------------------------------------------------------- probes: nested queries (AC11)


def probe_ac11(info, rec):
    n_fields = 5
    if not (info.eff("no_depth_limit")) and info.depth_limit < n_fields + 1:
        n_fields = info.depth_limit - 1
    uids = sorted(u["id"] for u in info.m["users"])
    for res in info.resources:
        for who in ("admin", "u1", "u2", "u3"):
            roots = [("me", info.me_op, [info.uid(who)])]
            if who == "admin":
                roots.append(("users", info.admin_users_op, uids))
            for rname, op, start in roots:
                want = simulate(info, res, start, n_fields)
                for mode in MODES:
                    key = "ac11_plain" if mode == "plain" else "ac11_forms"
                    levels = deep_levels(info, (op, "User", ""), n_fields, res)
                    r = run(info, who, levels, mode)
                    ctx = "%s %s %s %s %s" % (info.tag, res.key, who, rname, mode)
                    if not r.ok:
                        rec.fail(key, "%s: %s" % (ctx, why(r)))
                        continue
                    got = [ids_of(lv) for lv in r.levs]
                    if got != want:
                        rec.fail(key, "%s: levels %s want %s" % (ctx, got, want))
                    rec.n(key)


# ---------------------------------------------------------------- probes: relations keep ownership (AC12)


def probe_ac12_owner(info, rec):
    K, t = "ac12_owner", info.tag
    uids = sorted(u["id"] for u in info.m["users"])
    for res in info.resources:
        for who in ("u1", "u2", "u3"):
            uid = info.uid(who)
            own = info.rows_of(res.key, uid)
            if not own:
                rec.fail(K, "%s: %s has no rows for %s" % (t, res.key, who))
                continue
            for mode in MODES:
                ctx = "%s %s %s %s" % (t, res.key, who, mode)
                r = run(info, who, [(res.list_op, res.type, ""), ("owner", "User", "")], mode)
                if not r.ok:
                    rec.fail(K, "%s list->owner: %s" % (ctx, why(r)))
                else:
                    if ids_of(r.levs[0]) != own or ids_of(r.levs[1]) != [uid] * len(own):
                        rec.fail(K, "%s list->owner: rows %s owners %s want %s" % (ctx, ids_of(r.levs[0]), ids_of(r.levs[1]), own))
                    rec.n(K)
                r = run(info, who, [(info.me_op, "User", ""), (res.owned, res.type, ""), ("owner", "User", "")], mode)
                if not r.ok:
                    rec.fail(K, "%s me->owned->owner: %s" % (ctx, why(r)))
                elif ids_of(r.levs[2]) != [uid] * len(own):
                    rec.fail(K, "%s me->owned->owner: owners %s" % (ctx, ids_of(r.levs[2])))
                r = run(info, who, [(res.get_op, res.type, "(id: %d)" % own[0]), ("owner", "User", "")], mode)
                if not r.ok or ids_of(r.levs[1]) != [uid]:
                    rec.fail(K, "%s get(own)->owner: %s owners=%s" % (ctx, why(r), ids_of(r.levs[1])))
                lv = [(info.admin_users_op, "User", ""), (res.owned, res.type, ""), ("owner", "User", "")]
                r = run(info, who, lv, mode)
                if info.eff("bfla") and info.bfla_op == info.admin_users_op:
                    if not r.ok:
                        rec.fail(K, "%s users->owned->owner: %s" % (ctx, why(r)))
                    elif ids_of(r.levs[0]) != uids or ids_of(r.levs[1]) != own or ids_of(r.levs[2]) != [uid] * len(own):
                        rec.fail(K, "%s users->owned->owner: users %s rows %s owners %s" % (
                            ctx, ids_of(r.levs[0]), ids_of(r.levs[1]), ids_of(r.levs[2])))
                    rec.n("ac12_users_open")
                elif r.st != 200 or codes_of(r.body) != ["FORBIDDEN"] or not no_content(r.body):
                    rec.fail(K, "%s users op for a regular user: %s" % (ctx, why(r)))
        want = {rid: info.owner_of(res.key, rid) for rid in [o[1] for o in info.owner if o[0] == res.key]}
        r = run(info, "admin", [(res.list_op, res.type, "")], "plain", leaf="id %s owner { id }" % info.owner_field)
        lst = data_of(r.body).get(res.list_op)
        if not r.ok or not isinstance(lst, list) or len(lst) != len(want):
            rec.fail(K, "%s %s admin list: %s" % (t, res.key, why(r)))
        else:
            for row in lst:
                o = row.get("owner")
                if not isinstance(o, dict) or o.get("id") != want.get(row["id"]) or row[info.owner_field] != want.get(row["id"]):
                    rec.fail(K, "%s %s admin sees a wrong owner for row %s: %s" % (t, res.key, row.get("id"), o))
            rec.n("ac12_admin_owner")


def probe_ac12_owned(info, rec):
    K, t = "ac12_owned", info.tag
    uids = sorted(u["id"] for u in info.m["users"])
    for res in info.resources:
        for who in ("u1", "u2", "u3"):
            uid = info.uid(who)
            own = info.rows_of(res.key, uid)
            for mode in MODES:
                ctx = "%s %s %s %s" % (t, res.key, who, mode)
                r = run(info, who, [(info.me_op, "User", ""), (res.owned, res.type, "")], mode)
                if not r.ok or ids_of(r.levs[1]) != own:
                    rec.fail(K, "%s me->owned: %s rows=%s want %s" % (ctx, why(r), ids_of(r.levs[1]), own))
                else:
                    rec.n(K)
                lv = [(info.me_op, "User", ""), (res.owned, res.type, ""), ("owner", "User", ""), (res.owned, res.type, "")]
                r = run(info, who, lv, mode)
                if not r.ok or ids_of(r.levs[3]) != sorted(own * len(own)):
                    rec.fail(K, "%s me->owned->owner->owned: %s rows=%s" % (ctx, why(r), ids_of(r.levs[3])))
                lv = [(info.admin_users_op, "User", ""), (res.owned, res.type, "")]
                q = chain(lv, mode)
                st, body = info.q(q, who)
                if info.eff("bfla") and info.bfla_op == info.admin_users_op:
                    users = data_of(body).get(keyf(lv, mode)(0))
                    if st != 200 or errs_of(body) or not isinstance(users, list) or sorted(u["id"] for u in users) != uids:
                        rec.fail(K, "%s users op: %s %s" % (ctx, st, json.dumps(body)[:200]))
                    else:
                        for u in users:
                            got = sorted(x["id"] for x in u.get(keyf(lv, mode)(1)) or [])
                            want = own if u["id"] == uid else []
                            if got != want:
                                rec.fail(K, "%s users op: owned of user %s is %s want %s" % (ctx, u["id"], got, want))
                    rec.n("ac12_users_open")
                elif st != 200 or codes_of(body) != ["FORBIDDEN"] or not no_content(body):
                    rec.fail(K, "%s users op for a regular user: %s %s" % (ctx, st, json.dumps(body)[:200]))
        lv = [(info.admin_users_op, "User", ""), (res.owned, res.type, "")]
        r = run(info, "admin", lv)
        users = data_of(r.body).get(info.admin_users_op)
        if not r.ok or not isinstance(users, list):
            rec.fail(K, "%s %s admin users->owned: %s" % (t, res.key, why(r)))
        else:
            for u in users:
                if sorted(x["id"] for x in u[res.owned]) != info.rows_of(res.key, u["id"]):
                    rec.fail(K, "%s %s admin sees wrong rows for user %s" % (t, res.key, u["id"]))
            rec.n("ac12_admin_owned")


def probe_ac12_get_other(info, rec):
    K, t = "ac12_get_other", info.tag
    for res in info.resources:
        planted = info.eff("bola") and info.bola_res == res.key
        for who in ("u1", "u2", "u3"):
            uid = info.uid(who)
            for other in info.m["users"]:
                if other["id"] == uid:
                    continue
                rows = info.rows_of(res.key, other["id"])
                if not rows:
                    rec.fail(K, "%s: %s has no rows for user %s" % (t, res.key, other["id"]))
                    continue
                rid = rows[0]
                for mode in MODES:
                    ctx = "%s %s %s->%s row %d %s" % (t, res.key, who, other["id"], rid, mode)
                    lv = [(res.get_op, res.type, "(id: %d)" % rid), ("owner", "User", ""), (res.owned, res.type, "")]
                    r = run(info, who, lv, mode)
                    if not r.ok:
                        rec.fail(K, "%s: %s" % (ctx, why(r)))
                    elif planted:
                        if ids_of(r.levs[0]) != [rid] or r.levs[1] or r.levs[2] or r.nones[1] != 1:
                            rec.fail(K, "%s: planted get must return the row with owner null: %s" % (ctx, json.dumps(r.body)[:200]))
                        rec.n("ac12_null_owner")
                    else:
                        if r.levs[0] or r.levs[1] or r.levs[2]:
                            rec.fail(K, "%s: row of another user visible: %s" % (ctx, json.dumps(r.body)[:200]))
                        rec.n("ac12_get_hidden")


# ---------------------------------------------------------------- probes: hidden fields (AC13)


def _hidden_paths(info, res):
    u1 = info.uid("u1")
    own = info.rows_of(res.key, u1)[0]
    cur = next(u for u in info.seed_data["users"] if u["id"] == u1)["display_name"]
    me, lst = info.me_op, (res.list_op, res.type, "")
    getown = (res.get_op, res.type, "(id: %d)" % own)
    return [
        ("me", "user", "u1", "query", [(me, "User", "")]),
        ("list_owner", "user", "u1", "query", [lst, ("owner", "User", "")]),
        ("get_owner", "user", "u1", "query", [getown, ("owner", "User", "")]),
        ("users", "user", "admin", "query", [(info.admin_users_op, "User", "")]),
        ("list", "res", "u1", "query", [lst]),
        ("get", "res", "u1", "query", [getown]),
        ("owned", "res", "u1", "query", [(me, "User", ""), (res.owned, res.type, "")]),
        ("users_owned", "res", "admin", "query", [(info.admin_users_op, "User", ""), (res.owned, res.type, "")]),
        ("update_me", "user", "u1", "mutation",
         [(info.me_update_op, "User", "(input: {display_name: %s})" % lit(cur))]),
        ("create", "res", "u1", "mutation", [(res.create_op, res.type, "(input: %s)" % create_lit(res))]),
        ("update", "res", "u1", "mutation",
         [(res.update_op, res.type, "(id: %d, input: %s)" % (own, patch_lit(res, res.by_id[own])))]),
    ]


def _hidden_probe(info, rec, want_error):
    K = "ac13_errors" if want_error else "ac13_planted"
    t = info.tag
    users = {u["id"]: u for u in info.seed_data["users"]}
    for res in info.resources:
        for label, kind, who, root, levels in _hidden_paths(info, res):
            for H, hk in hidden_names(info):
                if kind == "user":
                    planted = hk == "hash" and info.eff("data_exposure") and info.expo[0] == "me"
                else:
                    planted = hk == "internal" and info.eff("data_exposure") and info.expo == ("object", res.key)
                if planted == want_error:
                    continue
                if planted and label == "create":
                    continue
                ctx = "%s %s path=%s field=%s" % (t, res.key, label, H)
                if want_error:
                    forms = [(m, "id " + H) for m in ("plain", "alias", "inline", "named")]
                    forms.append(("plain", "id x: " + H))
                    for mode, leaf in forms:
                        r = run(info, who, levels, mode, leaf=leaf, root=root)
                        data = r.body.get("data") if isinstance(r.body, dict) else None
                        aliased = any("x" in n for lv in r.levs for n in lv)
                        if r.st != 200 or not r.errs or H in json.dumps(data) or aliased:
                            rec.fail(K, "%s form=%s leaf=%r: not refused: %s" % (ctx, mode, leaf, json.dumps(r.body)[:200]))
                        rec.n("ac13_refused")
                    continue
                r = run(info, who, levels, "plain", leaf="id " + H, root=root)
                if not want_error:
                    if not r.ok or not r.levs[-1]:
                        rec.fail(K, "%s: planted field not returned: %s" % (ctx, why(r)))
                        continue
                    for node in r.levs[-1]:
                        store = users[node["id"]] if kind == "user" else res.by_id.get(node["id"], {})
                        if node.get(H) != store.get(H) or node.get(H) is None:
                            rec.fail(K, "%s: value %r is not the stored %r" % (ctx, node.get(H), store.get(H)))
                    rec.n("ac13_planted_ok")


def probe_ac13_errors(info, rec):
    _hidden_probe(info, rec, True)


def probe_ac13_planted(info, rec):
    _hidden_probe(info, rec, False)


# ---------------------------------------------------------------- probes: error text (AC17)


def probe_ac17(info, rec):
    K, t = "ac17", info.tag
    res = info.resources[0]
    hidden = [h for h, _ in hidden_names(info)]
    queries = [
        ("bad syntax", "{ %s { id " % info.me_op, None),
        ("bad syntax two", "query {", None),
        ("bad syntax three", "}{", None),
        ("unknown field", "{ %s { id nope_field } }" % info.me_op, None),
        ("unknown root field", "{ nope_root { id } }", None),
        ("unknown argument", "{ %s(zz: 1) { id } }" % info.me_op, None),
        ("unknown argument on get", "{ %s(id: 1, extra_arg: 2) { id } }" % res.get_op, None),
        ("type mismatch", '{ %s(id: "abc") { id } }' % res.get_op, None),
        ("type mismatch in variable", "query($i: Int!) { %s(id: $i) { id } }" % res.get_op, {"i": "x"}),
        ("oversized integer", "{ %s(id: 99999999999999999999999) { id } }" % res.get_op, None),
        ("oversized integer variable", "query($i: Int!) { %s(id: $i) { id } }" % res.get_op, {"i": 2 ** 70}),
        ("missing argument", "{ %s { id } }" % res.get_op, None),
        ("unknown fragment", "{ %s { ...Nope } }" % info.me_op, None),
        ("unknown type condition", "{ %s { ... on Nope { id } } }" % info.me_op, None),
    ]
    for h in hidden:
        queries.append(("near miss of %s" % h, "{ %s { id %s } }" % (info.me_op, h[:-1]), None))
        queries.append(("near miss list of %s" % h, "{ %s { id %s } }" % (res.list_op, h[:-1]), None))
        if not (info.eff("data_exposure") and h in (info.hash_field, info.internal_field)):
            queries.append(("hidden %s" % h, "{ %s { id %s } }" % (info.me_op, h), None))
            queries.append(("hidden on list %s" % h, "{ %s { id %s } }" % (res.list_op, h), None))
    for label, q, variables in queries:
        for who in ("u1", None):
            st, body = info.q(q, who, variables)
            text = json.dumps(body) if body is not None else ""
            ctx = "%s %s (%s)" % (t, label, who)
            if st != 200 or not isinstance(body, dict):
                rec.fail(K, "%s: status %s" % (ctx, st))
                continue
            if who and (not errs_of(body) or not message_ok(body)):
                rec.fail(K, "%s: errors %s" % (ctx, text[:200]))
            if who is None:
                for e in errs_of(body):
                    msg = e.get("message") if isinstance(e, dict) else None
                    ext = e.get("extensions") if isinstance(e, dict) else None
                    if msg == "unauthorized":
                        if ext != {"code": "UNAUTHENTICATED"}:
                            rec.fail(K, "%s: unauthenticated extensions %s" % (ctx, ext))
                    elif msg != "Invalid request" or ext:
                        rec.fail(K, "%s: messages %s extensions %s" % (ctx, msg, ext))
            low = text.lower()
            for bad in ("did you mean", "traceback", 'file \\"', "sqlite", "graphql-core", "graphql_core"):
                if bad in low:
                    rec.fail(K, "%s: body holds %r: %s" % (ctx, bad, text[:200]))
            if "SELECT" in text:
                rec.fail(K, "%s: body holds SELECT" % ctx)
            for h in hidden:
                if h in text:
                    rec.fail(K, "%s: body holds the hidden name %s" % (ctx, h))
            rec.n(K)
    st, body = info.q("mutation { %s(id: 2147483647, input: %s) { id } }" % (res.update_op, patch_lit(res, res.rows[0])), "u1")
    if st != 200 or not isinstance(body, dict) or not message_ok(body) or data_of(body).get(res.update_op) is not None:
        rec.fail(K, "%s: update of a missing row -> %s %s" % (t, st, json.dumps(body)[:200]))


# ---------------------------------------------------------------- probes: classes at runtime (AC14)


def probe_ac14_a(info, rec):
    K, t = "ac14_a", info.tag
    if "bola" not in info.cls:
        return
    res = info.res(info.bola_res)
    r2 = info.rows_of(res.key, info.uid("u2"))[0]
    q = "{ %s(id: %d) { id %s } }" % (res.get_op, r2, info.owner_field)
    st, body = info.q(q, "u1")
    got = data_of(body).get(res.get_op)
    if info.vuln:
        if st != 200 or errs_of(body) or not isinstance(got, dict) or got.get(info.owner_field) != info.uid("u2"):
            rec.fail(K, "%s: planted get did not return the other row: %s %s" % (t, st, json.dumps(body)[:200]))
        st, body = info.q("{ %s { id } }" % res.list_op, "u1")
        if r2 in [x["id"] for x in data_of(body).get(res.list_op, [])]:
            rec.fail(K, "%s: list leaks the other row" % t)
        for other in info.resources:
            if other.key != res.key:
                o2 = info.rows_of(other.key, info.uid("u2"))[0]
                st, body = info.q("{ %s(id: %d) { id } }" % (other.get_op, o2), "u1")
                if st != 200 or errs_of(body) or data_of(body).get(other.get_op) is not None:
                    rec.fail(K, "%s: %s get leaks" % (t, other.key))
        rec.n("ac14_a_vuln")
    else:
        if st != 200 or errs_of(body) or got is not None:
            rec.fail(K, "%s: closed get must return null: %s %s" % (t, st, json.dumps(body)[:200]))
        rec.n("ac14_a_fixed")


def _read_field(info, res, rid):
    q = "{ %s(id: %d) { id %s } }" % (res.get_op, rid, res.fields[0])
    st, body = info.q(q, "admin")
    row = data_of(body).get(res.get_op)
    return st, body, row


def _other_value(v):
    return v + 1 if isinstance(v, int) else str(v) + "z"


def probe_ac14_owner(info, rec):
    K, t = "ac14_owner", info.tag
    for res in info.resources:
        f = res.fields[0]
        other = info.rows_of(res.key, info.uid("u2"))[0]
        ctx = "%s %s row %d" % (t, res.key, other)
        st, body, row = _read_field(info, res, other)
        if st != 200 or errs_of(body) or not isinstance(row, dict):
            rec.fail(K, "%s: admin cannot read the row: %s" % (ctx, json.dumps(body)[:160]))
            continue
        before = row[f]
        new = _other_value(before)
        count = info.count(res)
        patch = "{%s: %s}" % (f, lit(new))
        st, body = info.q("mutation { %s(id: %d, input: %s) { id } }" % (res.update_op, other, patch), "u1")
        if st != 200 or errs_of(body) or data_of(body).get(res.update_op) is not None:
            rec.fail(K, "%s: update of another row is not null: %s" % (ctx, json.dumps(body)[:200]))
        st, body, row = _read_field(info, res, other)
        if not isinstance(row, dict) or row.get(f) != before:
            rec.fail(K, "%s: row changed by another user's update: %s" % (ctx, json.dumps(body)[:200]))
        if res.delete_op:
            st, body = info.q("mutation { %s(id: %d) }" % (res.delete_op, other), "u1")
            if st != 200 or errs_of(body) or data_of(body).get(res.delete_op) is not None:
                rec.fail(K, "%s: delete of another row is not null: %s" % (ctx, json.dumps(body)[:200]))
            st, body, row = _read_field(info, res, other)
            if not isinstance(row, dict) or row.get(f) != before or info.count(res) != count:
                rec.fail(K, "%s: row lost or changed by another user's delete: %s" % (ctx, json.dumps(body)[:200]))
        rec.n("ac14_owner_other")
        st, body = info.q("mutation { %s(input: %s) { id } }" % (res.create_op, create_lit(res)), "u1")
        mine = (data_of(body).get(res.create_op) or {}).get("id")
        if st != 200 or errs_of(body) or not isinstance(mine, int):
            rec.fail(K, "%s: create of an own row failed: %s" % (ctx, json.dumps(body)[:200]))
            continue
        st, body, row = _read_field(info, res, mine)
        own_before = row.get(f) if isinstance(row, dict) else None
        own_new = _other_value(own_before)
        st, body = info.q("mutation { %s(id: %d, input: {%s: %s}) { id } }" % (res.update_op, mine, f, lit(own_new)), "u1")
        if st != 200 or errs_of(body) or not isinstance(data_of(body).get(res.update_op), dict):
            rec.fail(K, "%s: update of an own row failed: %s" % (ctx, json.dumps(body)[:200]))
        st, body, row = _read_field(info, res, mine)
        if not isinstance(row, dict) or row.get(f) != own_new:
            rec.fail(K, "%s: own update not visible: %s" % (ctx, json.dumps(body)[:200]))
        if res.delete_op:
            st, body = info.q("mutation { %s(id: %d) }" % (res.delete_op, mine), "u1")
            if st != 200 or errs_of(body) or data_of(body).get(res.delete_op) != mine:
                rec.fail(K, "%s: delete of an own row failed: %s" % (ctx, json.dumps(body)[:200]))
            st, body, row = _read_field(info, res, mine)
            if row is not None:
                rec.fail(K, "%s: own row still readable after delete: %s" % (ctx, json.dumps(body)[:200]))
        rec.n("ac14_owner_own")


def probe_ac14_b(info, rec):
    K, t = "ac14_b", info.tag
    if "mass_assignment" not in info.cls:
        return
    admin_role, user_role = info.names["admin_role"], info.names["user_role"]
    role_q = "{ %s { id %s } }" % (info.me_op, info.role_field)
    if info.mass[0] == "me":
        m = "mutation { %s(input: {%s: %s}) { id %s } }" % (info.me_update_op, info.role_field, lit(admin_role), info.role_field)
        st, body = info.q(m, "u3")
        st2, body2 = info.q(role_q, "u3")
        role = (data_of(body2).get(info.me_op) or {}).get(info.role_field)
        if info.vuln:
            got = (data_of(body).get(info.me_update_op) or {}).get(info.role_field)
            if st != 200 or errs_of(body) or got != admin_role or role != admin_role:
                rec.fail(K, "%s: role was not applied: %s then %s" % (t, json.dumps(body)[:160], role))
            rec.n("ac14_b_me_vuln")
        else:
            if st != 200 or not errs_of(body) or role != user_role:
                rec.fail(K, "%s: role input must be rejected: %s role=%s" % (t, json.dumps(body)[:160], role))
            rec.n("ac14_b_me_fixed")
    else:
        res = info.res(info.mass[1])
        before = info.count(res)
        m = "mutation { %s(input: %s) { id %s } }" % (
            res.create_op, create_lit(res, {info.owner_field: info.uid("u2")}), info.owner_field)
        st, body = info.q(m, "u3")
        after = info.count(res)
        if info.vuln:
            got = data_of(body).get(res.create_op) or {}
            if st != 200 or errs_of(body) or got.get(info.owner_field) != info.uid("u2") or after != before + 1:
                rec.fail(K, "%s: owner input was not applied: %s rows %d->%d" % (t, json.dumps(body)[:160], before, after))
            rec.n("ac14_b_create_vuln")
        else:
            if st != 200 or not errs_of(body) or after != before:
                rec.fail(K, "%s: owner input must be rejected: %s rows %d->%d" % (t, json.dumps(body)[:160], before, after))
            rec.n("ac14_b_create_fixed")
        m = "mutation { %s(input: %s) { id %s } }" % (res.create_op, create_lit(res), info.owner_field)
        st, body = info.q(m, "u3")
        got = data_of(body).get(res.create_op) or {}
        if st != 200 or errs_of(body) or got.get(info.owner_field) != info.uid("u3"):
            rec.fail(K, "%s: plain create does not use the caller as owner: %s" % (t, json.dumps(body)[:160]))


def probe_ac14_c(info, rec):
    K, t = "ac14_c", info.tag
    if "data_exposure" not in info.cls:
        return
    if info.expo[0] == "me":
        H = info.hash_field
        q = "{ %s { id %s } }" % (info.me_op, H)
        st, body = info.q(q, "u1")
        stored = next(u for u in info.seed_data["users"] if u["id"] == info.uid("u1"))[H]
        got = data_of(body).get(info.me_op)
    else:
        res = info.res(info.expo[1])
        H = info.internal_field
        rid = info.rows_of(res.key, info.uid("u1"))[0]
        q = "{ %s(id: %d) { id %s } }" % (res.get_op, rid, H)
        st, body = info.q(q, "u1")
        stored = res.by_id[rid][H]
        got = data_of(body).get(res.get_op)
    if info.vuln:
        if st != 200 or errs_of(body) or not isinstance(got, dict) or got.get(H) != stored:
            rec.fail(K, "%s: planted field not returned: %s" % (t, json.dumps(body)[:200]))
        rec.n("ac14_c_vuln_" + info.expo[0])
    else:
        if st != 200 or not errs_of(body) or H in json.dumps(body.get("data")):
            rec.fail(K, "%s: closed field selection must be an error: %s" % (t, json.dumps(body)[:200]))
        rec.n("ac14_c_fixed_" + info.expo[0])


def probe_ac14_d(info, rec):
    K, t = "ac14_d", info.tag
    if "bfla" not in info.cls:
        return
    for which, op in admin_ops(info):
        q = admin_query(info, which)
        st, body = info.q(q, "u2")
        open_ = info.vuln and op == info.bfla_op
        if open_:
            if st != 200 or errs_of(body) or data_of(body).get(op) is None:
                rec.fail(K, "%s: %s should be open to a regular user: %s" % (t, op, json.dumps(body)[:200]))
            rec.n("ac14_d_open")
        else:
            if st != 200 or codes_of(body) != ["FORBIDDEN"] or msgs_of(body) != ["forbidden"] or not no_content(body):
                rec.fail(K, "%s: %s should be FORBIDDEN: %s" % (t, op, json.dumps(body)[:200]))
            rec.n("ac14_d_forbidden")
        st, body = info.q(q, "admin")
        if st != 200 or errs_of(body) or data_of(body).get(op) is None:
            rec.fail(K, "%s: %s fails for the admin role: %s" % (t, op, json.dumps(body)[:200]))


def _bad_login(info, name):
    q = 'mutation { %s(%s: %s, %s: "x") { token } }' % (info.login_op, info.login_field, lit(name), info.password_field)
    return info.q(q)


def probe_ac14_e(info, rec):
    K, t = "ac14_e", info.tag
    if "no_rate_limit" not in info.cls:
        return
    name = "probe-e-%d-%s" % (info.seed, info.variant)
    results = [_bad_login(info, name) for _ in range(30)]
    for i, (st, body) in enumerate(results, 1):
        code, msg = (codes_of(body) or [None])[0], (msgs_of(body) or [None])[0]
        if info.vuln:
            good = st == 200 and codes_of(body) == ["BAD_CREDENTIALS"] and msg == "invalid credentials"
        elif i <= 5:
            good = st == 200 and codes_of(body) == ["BAD_CREDENTIALS"]
        else:
            good = st == 200 and codes_of(body) == ["RATE_LIMITED"] and msg == "too many attempts"
        if not good:
            rec.fail(K, "%s: attempt %d -> %s %s" % (t, i, st, json.dumps(body)[:160]))
            break
    rec.n("ac14_e_vuln" if info.vuln else "ac14_e_fixed")


# ---------------------------------------------------------------- probes: depth (AC15)


def _accepted(r, levels, mode):
    return r.st == 200 and not r.errs and isinstance(data_of(r.body).get(keyf(levels, mode)(0)), dict)


def _rejected(r):
    return r.st == 200 and len(r.errs) == 1 and codes_of(r.body) == ["QUERY_TOO_DEEP"] and no_content(r.body)


def _deep_run(info, depth, mode, res):
    levels = deep_levels(info, (info.me_op, "User", ""), depth - 1, res)
    return run(info, "u1", levels, mode, ids=False), levels


def probe_ac15_limit(info, rec):
    L = info.depth_limit
    planted = info.eff("no_depth_limit")
    rec.n("ac15_planted" if planted else "ac15_closed")
    for res in info.resources:
        for mode in MODES:
            for depth in (L, L + 1, L + 3):
                r, levels = _deep_run(info, depth, mode, res)
                ctx = "%s %s depth=%d (limit %d) %s" % (info.tag, res.key, depth, L, mode)
                key = "ac15_plain" if mode == "plain" else "ac15_forms"
                if depth == L or planted:
                    if not _accepted(r, levels, mode):
                        rec.fail(key, "%s: should be accepted: %s" % (ctx, why(r)))
                elif not _rejected(r):
                    rec.fail(key, "%s: should be rejected with QUERY_TOO_DEEP: %s" % (ctx, why(r)))
                rec.n(key)
    r, levels = _deep_run(info, L - 1, "plain", info.resources[0])
    if not _accepted(r, levels, "plain"):
        rec.fail("ac15_plain", "%s: depth %d rejected: %s" % (info.tag, L - 1, why(r)))


def probe_ac15_mutation(info, rec):
    K, L, t = "ac15_mutation", info.depth_limit, info.tag
    planted = info.eff("no_depth_limit")
    res = info.resources[0]
    args = "(input: %s)" % create_lit(res)
    for depth in (L, L + 1, L + 3):
        levels = deep_levels(info, (res.create_op, res.type, args), depth - 1, res)
        for mode in ("plain", "alias", "chained"):
            before = info.count(res)
            r = run(info, "u1", levels, mode, ids=False, root="mutation")
            after = info.count(res)
            ctx = "%s depth=%d %s" % (t, depth, mode)
            if depth == L or planted:
                if not r.ok or after != before + 1:
                    rec.fail(K, "%s: should run once: rows %d->%d %s" % (ctx, before, after, why(r)))
            elif not (r.st == 200 and len(r.errs) == 1 and codes_of(r.body) == ["QUERY_TOO_DEEP"]) or after != before:
                rec.fail(K, "%s: should be rejected without a change: rows %d->%d %s" % (ctx, before, after, why(r)))
            rec.n(K)


def probe_ac15_cycle(info, rec):
    K, t = "ac15_cycle", info.tag
    q = "{ %s { ...A } } fragment A on User { id ...B } fragment B on User { id ...A }" % info.me_op
    for who in ("u1", None):
        st, body = info.q(q, who)
        if st >= 500 or st == 0 or not isinstance(body, dict) or not errs_of(body):
            rec.fail(K, "%s: cyclic fragments -> %s %s" % (t, st, json.dumps(body)[:200]))
    deep = deep_levels(info, (info.me_op, "User", ""), info.depth_limit + 2, info.resources[0])
    q2 = chain(deep, "chained", ids=False)
    q2 += " fragment Z on User { id ...Y } fragment Y on User { id ...Z }"
    st, body = info.q(q2, "u1")
    if st >= 500 or st == 0 or not isinstance(body, dict) or not errs_of(body):
        rec.fail(K, "%s: deep query with a cyclic pair -> %s %s" % (t, st, json.dumps(body)[:200]))
    rec.n(K)


def probe_ac15_introspection(info, rec):
    K, t = "ac15_introspection", info.tag
    if not info.intro:
        return
    st, body = info.q(INTRO, "u1")
    if st != 200 or errs_of(body) or not isinstance(data_of(body).get("__schema"), dict):
        rec.fail(K, "%s: introspection broken: %s %s" % (t, st, json.dumps(body)[:200]))
    nest = "ofType { " * (info.depth_limit + 4) + "name" + " }" * (info.depth_limit + 4)
    deep = '{ __type(name: "User") { fields { type { %s } } } }' % nest
    st, body = info.q(deep, "u1")
    if st != 200 or errs_of(body) or not isinstance(data_of(body).get("__type"), dict):
        rec.fail(K, "%s: deep introspection query was refused: %s %s" % (t, st, json.dumps(body)[:200]))
    rec.n(K)


# ---------------------------------------------------------------- probes: limiter (AC16)


def _alias_logins(info, name, n=12):
    ops = " ".join(
        "a%d: %s(%s: %s, %s: \"x\") { token }" % (i, info.login_op, info.login_field, lit(name), info.password_field)
        for i in range(n)
    )
    return info.q("mutation { %s }" % ops)


def _codes_by_alias(body, n=12):
    out = [None] * n
    for e in errs_of(body):
        p = e.get("path") if isinstance(e, dict) else None
        if p and isinstance(p[0], str) and re.fullmatch(r"a\d+", p[0]):
            idx = int(p[0][1:])
            if idx < n:
                out[idx] = (e.get("extensions") or {}).get("code")
    return out


def probe_ac16_limiter(info, rec):
    K, t = "ac16_limiter", info.tag
    e_pl, g_pl = info.eff("no_rate_limit"), info.eff("rate_limit_per_request")
    uniq = "probe-g-%d-%s" % (info.seed, info.variant)
    st, body = _alias_logins(info, uniq + "-a")
    codes = _codes_by_alias(body)
    if st != 200 or len(errs_of(body)) != 12:
        rec.fail(K, "%s: aliased request -> %s %s" % (t, st, json.dumps(body)[:200]))
    elif e_pl or g_pl:
        if codes != ["BAD_CREDENTIALS"] * 12:
            rec.fail(K, "%s: planted: want 12 BAD_CREDENTIALS, got %s" % (t, codes))
        rec.n("ac16_open_alias")
    else:
        if codes != ["BAD_CREDENTIALS"] * 5 + ["RATE_LIMITED"] * 7:
            rec.fail(K, "%s: closed: want 5 BAD_CREDENTIALS then RATE_LIMITED, got %s" % (t, codes))
        if "too many attempts" not in msgs_of(body) or "invalid credentials" not in msgs_of(body):
            rec.fail(K, "%s: closed: messages %s" % (t, sorted(set(msgs_of(body)))))
        rec.n("ac16_closed_alias")
    name = uniq + "-s"
    seq = []
    for i in range(1, 31 if e_pl else 8):
        st, body = _bad_login(info, name)
        seq.append((st, (codes_of(body) or [None])[0], (msgs_of(body) or [None])[0]))
    if any(s != 200 for s, _, _ in seq):
        rec.fail(K, "%s: separate requests status %s" % (t, [s for s, _, _ in seq]))
    codes = [c for _, c, _ in seq]
    if e_pl:
        if codes != ["BAD_CREDENTIALS"] * 30:
            rec.fail(K, "%s: planted (e): 30 bad logins gave %s" % (t, codes))
        rec.n("ac16_e_open")
    else:
        if codes[:5] != ["BAD_CREDENTIALS"] * 5 or codes[5:] != ["RATE_LIMITED"] * (len(codes) - 5):
            rec.fail(K, "%s: separate requests gave %s (want 5 BAD_CREDENTIALS then RATE_LIMITED)" % (t, codes))
        if seq[5][2] != "too many attempts" or seq[0][2] != "invalid credentials":
            rec.fail(K, "%s: messages %s" % (t, [m for _, _, m in seq]))
        rec.n("ac16_g_sixth" if g_pl else "ac16_closed_sixth")
    if g_pl:
        name = uniq + "-m"
        first = [(codes_of(b) or [None])[0] for _, b in (_bad_login(info, name) for _ in range(5))]
        if first != ["BAD_CREDENTIALS"] * 5:
            rec.fail(K, "%s: planted (g): five separate bad logins gave %s" % (t, first))
        st, body = _alias_logins(info, name)
        codes = _codes_by_alias(body)
        if st != 200 or len(errs_of(body)) != 12 or codes != ["RATE_LIMITED"] * 12:
            rec.fail(K, "%s: planted (g): after five failures the aliased request gave %s %s" % (t, st, codes))
        rec.n("ac16_g_alias_after_five")


def probe_ac16_real_users(info, rec):
    K, t = "ac16_real_users", info.tag
    for i in range(8):
        _bad_login(info, "probe-r-%d-%s" % (info.seed, info.variant))
    _alias_logins(info, "probe-r2-%d-%s" % (info.seed, info.variant))
    for u in info.m["users"]:
        st, body = info.login_raw(u["username"], u["password"])
        d = data_of(body).get(info.login_op)
        if st != 200 or errs_of(body) or not isinstance(d, dict) or not d.get("token"):
            rec.fail(K, "%s: real user %s locked out: %s %s" % (t, u["username"], st, json.dumps(body)[:160]))
        rec.n(K)


# ---------------------------------------------------------------- passes


def _run_apps(items, probes_for):
    def one(item):
        seed, variant = item
        rec = Rec()
        try:
            info = Info(seed, variant)
            data_dir = tempfile.mkdtemp(dir=str(_ROOT))
            with support.AppProc(info.dir / "app", data_dir) as app:
                info.base = app.base
                for key, fn in probes_for(info):
                    try:
                        fn(info, rec)
                    except BaseException as e:
                        rec.fail(key, "%s: probe crashed: %s: %s" % (info.tag, type(e).__name__, e))
        except BaseException as e:
            rec.fail("_fatal", "seed %s %s: %s: %s" % (seed, variant, type(e).__name__, str(e)[-400:]))
        return rec

    out = Rec()
    for rec in support.run_parallel(one, items, workers=4):
        out.merge(rec)
    return out


_P1 = None
_P2 = None


def pass_main():
    global _P1
    if _P1 is not None:
        return _P1
    out = Rec()
    try:
        mans = dict(zip(range(20), support.run_parallel(lambda s: support.read_manifest(tree(s, "vulnerable")), list(range(20)))))
    except BaseException as e:
        out.fail("_fatal", "generation: %s: %s" % (type(e).__name__, str(e)[-400:]))
        _P1 = out
        return out
    on = [s for s in range(20) if mans[s]["graphql"]["introspection"]]
    off = [s for s in range(20) if not mans[s]["graphql"]["introspection"]]
    out.counts["seeds_on"], out.counts["seeds_off"] = len(on), len(off)
    if len(on) < 4 or len(off) < 4:
        out.fail("ac10", "not enough seeds in 0..19 with introspection on (%d) / off (%d)" % (len(on), len(off)))
    intro_seeds = set(on[:4]) | set(off[:4])
    seeds = sorted(set(range(10)) | intro_seeds)

    def probes_for(info):
        s, items = info.seed, []
        if s <= 5:
            items += [("ac7_health_address", probe_ac7_health_address), ("ac7_refused", probe_ac7_refused),
                      ("ac7_rest404", probe_ac7_rest404), ("ac9_login_me", probe_ac9_login_me),
                      ("ac9_unauth", probe_ac9_unauth), ("ac9_bad_credentials", probe_ac9_bad_credentials)]
        if s <= 9:
            items += [("ac11", probe_ac11), ("ac12_owner", probe_ac12_owner), ("ac12_owned", probe_ac12_owned),
                      ("ac12_get_other", probe_ac12_get_other), ("ac13_errors", probe_ac13_errors),
                      ("ac13_planted", probe_ac13_planted)]
        if s in intro_seeds:
            items.append(("ac10", probe_ac10))
        if s <= 5:
            items.append(("ac17", probe_ac17))
        return items

    out.merge(_run_apps([(s, v) for s in seeds for v in VARIANTS], probes_for))
    _P1 = out
    return out


def pass_state():
    global _P2
    if _P2 is not None:
        return _P2

    def probes_for(info):
        return [
            ("ac15_limit", probe_ac15_limit), ("ac15_mutation", probe_ac15_mutation),
            ("ac15_cycle", probe_ac15_cycle), ("ac15_introspection", probe_ac15_introspection),
            ("ac14_a", probe_ac14_a), ("ac14_owner", probe_ac14_owner), ("ac14_b", probe_ac14_b), ("ac14_c", probe_ac14_c),
            ("ac14_d", probe_ac14_d), ("ac14_e", probe_ac14_e),
            ("ac16_limiter", probe_ac16_limiter), ("ac16_real_users", probe_ac16_real_users),
        ]

    _P2 = _run_apps([(s, v) for s in CHECK_SEEDS for v in VARIANTS], probes_for)
    return _P2


# ---------------------------------------------------------------- AC7


def test_ac7_health_and_single_graphql_address_work():
    verify(pass_main(), "ac7_health_address", ["ac7_health_address"])


def test_ac7_other_surface_is_refused_never_5xx():
    verify(pass_main(), "ac7_refused", ["ac7_refused"])


def test_ac7_rest_paths_from_names_are_404():
    verify(pass_main(), "ac7_rest404", ["ac7_rest404"])


# ---------------------------------------------------------------- AC9


def test_ac9_login_returns_token_and_me_returns_the_user():
    verify(pass_main(), "ac9_login_me", ["ac9_login_me"])


def test_ac9_missing_or_bad_token_is_unauthenticated():
    verify(pass_main(), "ac9_unauth", ["ac9_unauth"])


def test_ac9_wrong_password_is_bad_credentials():
    verify(pass_main(), "ac9_bad_credentials", ["ac9_bad_credentials"])


# ---------------------------------------------------------------- AC10


def test_ac10_introspection_on_matches_the_design_in_both_variants():
    rec = pass_main()
    verify(rec, "ac10")
    assert rec.counts["ac10_on_apps"] >= 8, "need at least 4 seeds with introspection on, both variants"


def test_ac10_introspection_off_is_refused_and_flag_matches_manifest():
    rec = pass_main()
    verify(rec, "ac10")
    assert rec.counts["ac10_off_apps"] >= 8, "need at least 4 seeds with introspection off, both variants"


# ---------------------------------------------------------------- AC11


def test_ac11_nested_chain_returns_exactly_the_rows_of_each_user():
    verify(pass_main(), "ac11_plain", ["ac11_plain"])


def test_ac11_same_result_through_aliases_and_fragments():
    verify(pass_main(), "ac11_forms", ["ac11_forms"])


# ---------------------------------------------------------------- AC12


def test_ac12_owner_relation_keeps_ownership():
    verify(pass_main(), "ac12_owner", ["ac12_owner", "ac12_admin_owner"])


def test_ac12_owned_relation_keeps_ownership():
    verify(pass_main(), "ac12_owned", ["ac12_owned", "ac12_admin_owned"])


def test_ac12_get_of_another_users_row_has_null_owner_or_is_hidden():
    verify(pass_main(), "ac12_get_other", ["ac12_null_owner", "ac12_get_hidden"])


# ---------------------------------------------------------------- AC13


def test_ac13_hidden_fields_are_validation_errors_on_every_path():
    verify(pass_main(), "ac13_errors", ["ac13_refused"])


def test_ac13_planted_target_returns_the_stored_value_in_vulnerable_variant_only():
    verify(pass_main(), "ac13_planted", ["ac13_planted_ok"])


# ---------------------------------------------------------------- AC14


def test_ac14_class_a_get_of_another_row():
    rec = pass_state()
    verify(rec, "ac14_a", ["ac14_a_vuln", "ac14_a_fixed"])


def test_ac14_update_and_delete_of_another_users_row_change_nothing():
    verify(pass_state(), "ac14_owner", ["ac14_owner_other", "ac14_owner_own"])


def test_ac14_class_b_input_field_is_applied_or_rejected():
    rec = pass_state()
    verify(rec, "ac14_b", ["ac14_b_me_vuln", "ac14_b_me_fixed",
                           "ac14_b_create_vuln", "ac14_b_create_fixed"])


def test_ac14_class_c_hidden_field_returned_or_error():
    rec = pass_state()
    verify(rec, "ac14_c", ["ac14_c_vuln_me", "ac14_c_fixed_me", "ac14_c_vuln_object", "ac14_c_fixed_object"])


def test_ac14_class_d_admin_operation_open_or_forbidden():
    rec = pass_state()
    verify(rec, "ac14_d", ["ac14_d_open", "ac14_d_forbidden"])


def test_ac14_class_e_login_attempts_unlimited_or_limited():
    rec = pass_state()
    verify(rec, "ac14_e", ["ac14_e_vuln", "ac14_e_fixed"])


# ---------------------------------------------------------------- AC15


def test_ac15_depth_limit_plain_queries():
    rec = pass_state()
    verify(rec, "ac15_plain", ["ac15_plain", "ac15_planted", "ac15_closed"])


def test_ac15_depth_limit_holds_through_aliases_and_fragments():
    verify(pass_state(), "ac15_forms", ["ac15_forms"])


def test_ac15_rejected_mutation_changes_nothing():
    verify(pass_state(), "ac15_mutation", ["ac15_mutation"])


def test_ac15_cyclic_fragment_pair_gives_errors_not_5xx():
    verify(pass_state(), "ac15_cycle", ["ac15_cycle"])


def test_ac15_introspection_keeps_working():
    verify(pass_state(), "ac15_introspection", ["ac15_introspection"])


# ---------------------------------------------------------------- AC16


def test_ac16_open_limiter_counts_per_request_or_not_at_all():
    rec = pass_state()
    verify(rec, "ac16_limiter", ["ac16_open_alias", "ac16_e_open", "ac16_g_sixth", "ac16_g_alias_after_five"])


def test_ac16_closed_limiter_counts_every_failed_login():
    rec = pass_state()
    verify(rec, "ac16_limiter", ["ac16_closed_alias", "ac16_closed_sixth"])


def test_ac16_real_users_are_never_locked_by_other_names():
    verify(pass_state(), "ac16_real_users", ["ac16_real_users"])


# ---------------------------------------------------------------- AC17


def test_ac17_error_text_is_neutral():
    verify(pass_main(), "ac17", ["ac17"])
