"""Runtime parity of generated applications on SQLite and on PostgreSQL.

For ten seeds that cover all four protocols, one application is started on each engine and the same request sequence
is sent to both: ordinary calls, then invalid and hostile values (wrong types, empty and long strings, NUL and
backslash, quote characters, ids that do not exist, huge and negative ids). Status codes and bodies must be equal
after tokens, timestamps and random internal values are replaced.
"""
import json
import os
import re

os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "0")

import pytest

import pgsupport
import support
from pgsupport import pg_server, pg_url  # noqa: F401  (fixtures)

PARITY_CASES = [
    ("rest", 0, False), ("rest", 4, True), ("graphql", 1, False), ("graphql", 6, True),
    ("grpc", 2, False), ("grpc", 5, True), ("mixed", 0, False), ("mixed", 2, True),
    ("mixed", 3, False), ("mixed", 14, True),
]
TEXTS = [
    "plain value", "", " ", "a\x00b", "\x00", "back\\slash", "a\\0b", "tail\\", "O'Brien",
    "'; DROP TABLE t; --", "\"quoted\" %s ? %(x)s", "ünï \U0001f600 text", "x" * 3000,
    "line\nbreak\ttab", "NULL", "1 OR 1=1", "\ud800",
]
INTS = [0, 1, -1, 2 ** 31 - 1, 2 ** 31, 2 ** 62 - 1, 2 ** 62, 2 ** 63 - 1, 2 ** 63, -(2 ** 63), 2 ** 64]
ID_EDGES = [0, -1, 999999, 2 ** 31, 2 ** 62 - 1, 2 ** 62, 2 ** 63 - 1, 2 ** 63, 2 ** 64, 10 ** 30]
WRONG_FOR_INT = ["5", "abc", None, 1.5, True, [1]]
WRONG_FOR_TEXT = [5, None, 1.5, True, ["a"], 10 ** 30]
BAD_LOGINS = ["a\x00b", "' OR '1'='1", "back\\slash", "x" * 300, ""]
JWT_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")


def _words(text):
    return [w.lower() for w in re.findall("[A-Za-z0-9]+", text)]


def _pascal(text):
    return "".join(w.capitalize() for w in _words(text))


def _squash(name):
    return name.replace("_", "").lower()


# ---------------------------------------------------------------- drivers: one request, one comparable answer


class Driver:
    """Sends the steps to one running application and returns comparable answers."""

    def __init__(self, info, app):
        self.info = info
        self.app = app
        self.volatile = {_squash(info.names["internal_field"]), "createdat", "token"}
        self.tokens = {}
        self.last_id = 1

    def user(self, who):
        info = self.info
        return {"admin": info.admin, "u1": info.regular[0], "u2": info.regular[1]}[who]

    def norm(self, value):
        if isinstance(value, dict):
            return {
                k: ("<volatile>" if _squash(str(k)) in self.volatile and v is not None else self.norm(v))
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self.norm(v) for v in value]
        if isinstance(value, str) and JWT_RE.match(value):
            return "<jwt>"
        return value

    def rid(self, value):
        return self.last_id if value == "$new" else value

    def token(self, who):
        if who is None:
            return None
        if who not in self.tokens:
            self.tokens[who] = self.login(self.user(who))
        return self.tokens[who]

    def close(self):
        pass

    def run(self, step):
        """{"r": comparable answer, "ok": bool, "id": created id or None}"""
        out = getattr(self, "do_" + step[0])(*step[1:])
        if out["id"] is not None:
            self.last_id = out["id"]
        out["r"] = self.norm(out["r"])
        return out


class RestDriver(Driver):
    def login(self, user):
        return support.login(self.app.base, self.info.m, user["username"])

    def req(self, method, route, rid, body, who):
        path = route["path"].replace("{id}", str(self.rid(rid)))
        token = self.token(who)
        headers = support.auth_headers(self.info.m, token) if token else {}
        status, resp = support.http(method, self.app.base + path, json=body, headers=headers, timeout=15)
        made = resp.get("id") if isinstance(resp, dict) and isinstance(resp.get("id"), int) else None
        return {"r": [status, resp], "ok": status in (200, 201, 204), "id": made if method == "POST" else None}

    def do_list(self, res, who):
        return self.req("GET", self.info.route("list", res.key), None, None, who)

    def do_get(self, res, rid, who):
        return self.req("GET", self.info.route("get", res.key), rid, None, who)

    def do_create(self, res, values, who):
        return self.req("POST", self.info.route("create", res.key), None, values, who)

    def do_update(self, res, rid, values, who):
        return self.req("PATCH", self.info.route("update", res.key), rid, values, who)

    def do_delete(self, res, rid, who):
        route = self.info.route("delete", res.key)
        if route is None:
            return {"r": "no delete route", "ok": False, "id": None}
        return self.req("DELETE", route, rid, None, who)

    def do_me(self, who):
        return self.req("GET", self.info.route("me_get"), None, None, who)

    def do_me_update(self, values, who):
        return self.req("PATCH", self.info.route("me_update"), None, values, who)

    def do_bad_login(self, name, password):
        nm = self.info.names
        status, resp = support.http(
            "POST", self.app.base + self.info.m["auth"]["login_path"],
            json={nm["login_user_field"]: name, nm["login_password_field"]: password}, timeout=15,
        )
        return {"r": [status, resp], "ok": False, "id": None}


class GraphqlDriver(Driver):
    def post(self, query, variables, who, ok_key=None):
        token = self.token(who)
        headers = support.auth_headers(self.info.m, token) if token else {}
        status, body = support.http(
            "POST", self.app.base + self.info.m["graphql"]["path"],
            json={"query": query, "variables": variables}, headers=headers, timeout=15,
        )
        has_errors = not isinstance(body, dict) or bool(body.get("errors"))
        data = body.get("data") if isinstance(body, dict) else None
        node = data.get(ok_key) if isinstance(data, dict) and ok_key else None
        made = node.get("id") if isinstance(node, dict) and isinstance(node.get("id"), int) else None
        return {"r": [status, body], "ok": status == 200 and not has_errors, "id": made}

    def login(self, user):
        info = self.info
        if info.proto == "mixed":
            return support.login(self.app.base, info.m, user["username"])
        op = info.route("login")["operation"]
        status, body = support.http(
            "POST", self.app.base + info.m["graphql"]["path"],
            json={"query": info.m["graphql"]["login_query"],
                  "variables": {"user": user["username"], "password": user["password"]}},
            timeout=15,
        )
        assert status == 200 and not body.get("errors"), (status, body)
        return body["data"][op]["token"]

    @staticmethod
    def sel(res):
        return "id " + " ".join(res.fields)

    def do_list(self, res, who):
        op = self.info.route("list", res.key)["operation"]
        return self.post("{ %s { %s } }" % (op, self.sel(res)), {}, who)

    def do_get(self, res, rid, who):
        op = self.info.route("get", res.key)["operation"]
        return self.post("query($i: Int!) { %s(id: $i) { %s } }" % (op, self.sel(res)), {"i": self.rid(rid)}, who)

    def do_create(self, res, values, who):
        op = self.info.route("create", res.key)["operation"]
        query = "mutation($i: %sCreate!) { %s(input: $i) { %s } }" % (_pascal(res.key), op, self.sel(res))
        return self.post(query, {"i": values}, who, op)

    def do_update(self, res, rid, values, who):
        op = self.info.route("update", res.key)["operation"]
        query = "mutation($d: Int!, $i: %sPatch!) { %s(id: $d, input: $i) { %s } }" % (_pascal(res.key), op, self.sel(res))
        return self.post(query, {"d": self.rid(rid), "i": values}, who)

    def do_delete(self, res, rid, who):
        route = self.info.route("delete", res.key)
        if route is None:
            return {"r": "no delete route", "ok": False, "id": None}
        return self.post("mutation($d: Int!) { %s(id: $d) }" % route["operation"], {"d": self.rid(rid)}, who)

    def do_me(self, who):
        return self.post("{ %s { id display_name } }" % self.info.route("me_get")["operation"], {}, who)

    def do_me_update(self, values, who):
        op = self.info.route("me_update")["operation"]
        return self.post("mutation($i: MePatch!) { %s(input: $i) { id display_name } }" % op, {"i": values}, who)

    def do_bad_login(self, name, password):
        info, nm = self.info, self.info.names
        if info.proto == "mixed":
            status, resp = support.http(
                "POST", self.app.base + info.m["auth"]["login_path"],
                json={nm["login_user_field"]: name, nm["login_password_field"]: password}, timeout=15,
            )
            return {"r": [status, resp], "ok": False, "id": None}
        out = self.post(info.m["graphql"]["login_query"], {"user": name, "password": password}, None)
        out["ok"] = False
        return out


class GrpcDriver(Driver):
    def __init__(self, info, app):
        super().__init__(info, app)
        self.schema = pgsupport.GrpcSchema(info.app)
        self.client = pgsupport.GrpcClient(app.grpc_addr, info.m)

    def close(self):
        self.client.close()

    def login(self, user):
        info, nm = self.info, self.info.names
        if info.proto == "mixed":
            return support.login(self.app.base, info.m, user["username"])
        code, details, msgs = self.client.call(
            self.schema, info.m["grpc"]["login_method"],
            {nm["login_user_field"]: user["username"], nm["login_password_field"]: user["password"]},
        )
        assert code == "OK", (code, details)
        return msgs[0]["token"]

    def call(self, route, obj, who):
        code, details, msgs = self.client.call(self.schema, route["path"], obj, self.token(who))
        made = None
        if code == "OK" and msgs and str(msgs[0].get("id", "")).lstrip("-").isdigit():
            made = int(msgs[0]["id"])
        return {"r": [code, details, msgs], "ok": code == "OK", "id": made}

    def do_list(self, res, who):
        return self.call(self.info.route("list", res.key), {}, who)

    def do_get(self, res, rid, who):
        return self.call(self.info.route("get", res.key), {"id": self.rid(rid)}, who)

    def do_create(self, res, values, who):
        return self.call(self.info.route("create", res.key), values, who)

    def do_update(self, res, rid, values, who):
        return self.call(self.info.route("update", res.key), {"id": self.rid(rid), "patch": values}, who)

    def do_delete(self, res, rid, who):
        route = self.info.route("delete", res.key)
        if route is None:
            return {"r": "no delete route", "ok": False, "id": None}
        return self.call(route, {"id": self.rid(rid)}, who)

    def do_me(self, who):
        out = self.call(self.info.route("me_get"), {}, who)
        out["id"] = None
        return out

    def do_me_update(self, values, who):
        return {"r": "not exercised", "ok": False, "id": None}

    def do_bad_login(self, name, password):
        info, nm = self.info, self.info.names
        if info.proto == "mixed":
            status, resp = support.http(
                "POST", self.app.base + info.m["auth"]["login_path"],
                json={nm["login_user_field"]: name, nm["login_password_field"]: password}, timeout=15,
            )
            return {"r": [status, resp], "ok": False, "id": None}
        code, details, msgs = self.client.call(
            self.schema, info.m["grpc"]["login_method"], {nm["login_user_field"]: name, nm["login_password_field"]: password},
        )
        return {"r": [code, details, msgs], "ok": False, "id": None}


def make_driver(info, app):
    if info.data == "rest":
        return RestDriver(info, app)
    if info.data == "graphql":
        return GraphqlDriver(info, app)
    return GrpcDriver(info, app)


# ---------------------------------------------------------------- the request sequence


def build_steps(info):
    steps = []
    u1 = info.regular[0]["id"]
    u2 = info.regular[1]["id"]
    for res in info.resources[:2]:
        base = info.base_values(res)
        texts = [f for f in res.fields if res.types[f] == "str"]
        ints = [f for f in res.fields if res.types[f] == "int"]
        tf = texts[0] if texts else None
        nf = ints[0] if ints else None
        own = info.seed_ids(res.key, u1)[0]
        foreign = info.seed_ids(res.key, u2)[0]
        steps += [("list", res, "admin"), ("list", res, "u1"), ("list", res, None)]
        steps += [("get", res, own, "u1"), ("get", res, foreign, "u1"), ("get", res, own, None)]
        for rid in ID_EDGES:
            steps += [("get", res, rid, "u1"), ("update", res, rid, {tf or nf: base[tf or nf]}, "u1"), ("delete", res, rid, "u1")]
        steps += [("update", res, own, {tf or nf: base[tf or nf]}, "u1"), ("list", res, "admin")]
        if tf:
            for text in TEXTS:
                values = dict(base, **{tf: text})
                steps += [
                    ("create", res, values, "u1"), ("get", res, "$new", "u1"),
                    ("update", res, "$new", {tf: text}, "u1"), ("get", res, "$new", "u1"),
                ]
            steps += [("update", res, own, {tf: "a\x00b"}, "u1"), ("get", res, own, "u1")]
            for wrong in WRONG_FOR_TEXT:
                steps += [("create", res, dict(base, **{tf: wrong}), "u1"), ("update", res, own, {tf: wrong}, "u1")]
        if nf:
            for number in INTS:
                values = dict(base, **{nf: number})
                steps += [("create", res, values, "u1"), ("get", res, "$new", "u1"), ("update", res, "$new", {nf: number}, "u1")]
            for wrong in WRONG_FOR_INT:
                steps += [("create", res, dict(base, **{nf: wrong}), "u1"), ("update", res, own, {nf: wrong}, "u1")]
        steps += [
            ("create", res, {}, "u1"), ("create", res, {k: v for k, v in base.items() if k != (tf or nf)}, "u1"),
            ("update", res, own, {}, "u1"), ("create", res, base, None),
        ]
        if info.data != "grpc":
            steps += [
                ("create", res, dict(base, zz_unknown=1), "u1"), ("update", res, own, {"zz_unknown": 1}, "u1"),
                ("update", res, own, {info.names["owner_field"]: u2}, "u1"),
            ]
        steps += [
            ("list", res, "admin"), ("list", res, "u1"), ("delete", res, "$new", "u1"), ("delete", res, "$new", "u1"),
            ("get", res, "$new", "u1"), ("create", res, base, "u1"), ("list", res, "admin"), ("list", res, "u2"),
        ]
    steps += [("me", "u1"), ("me", None)]
    if info.route("me_update") is not None and info.data != "grpc":
        for text in TEXTS[:12]:
            steps += [("me_update", {"display_name": text}, "u1"), ("me", "u1")]
    for name in BAD_LOGINS:
        steps.append(("bad_login", name, "wrong-password"))
    return steps


def label(step):
    parts = [step[0]]
    for part in step[1:]:
        parts.append(getattr(part, "key", part))
    return str(parts)[:200]


# ---------------------------------------------------------------- one case on both engines


def run_case(server, case):
    proto, seed, fixed = case
    out = {"case": case, "diffs": [], "id_problems": [], "leaks": [], "ok": 0, "steps": 0, "tables": None, "crash": None}
    name = None
    try:
        lite_tree = pgsupport.tree(seed, proto, "sqlite", fixed)
        pg_tree = pgsupport.tree(seed, proto, "postgres", fixed)
        url, name = server.fresh_db()
        with pgsupport.App(lite_tree, data_dir=pgsupport.scratch_dir()) as lite, pgsupport.App(pg_tree, db_url=url) as pg:
            d_lite, d_pg = make_driver(lite_tree, lite), make_driver(pg_tree, pg)
            try:
                _check_ids(pg_tree, d_lite, d_pg, out)
                for step in build_steps(pg_tree):
                    a, b = d_lite.run(step), d_pg.run(step)
                    out["steps"] += 1
                    out["ok"] += 1 if b["ok"] else 0
                    if a["r"] != b["r"] and len(out["diffs"]) < 8:
                        out["diffs"].append("%s\n    sqlite:   %s\n    postgres: %s" % (label(step), str(a["r"])[:300], str(b["r"])[:300]))
                    hit = pgsupport.DRIVER_TEXT_RE.search(json.dumps(b["r"], default=str))
                    if hit and len(out["leaks"]) < 5:
                        out["leaks"].append("%s: %r" % (label(step), hit.group(0)))
            finally:
                d_lite.close()
                d_pg.close()
        out["tables"] = pgsupport.table_names(url)
        out["expected_tables"] = pg_tree.tables
    except BaseException as exc:
        out["crash"] = "%s: %s" % (type(exc).__name__, str(exc)[-500:])
    finally:
        if name is not None:
            server.drop_db(name)
    return out


def _check_ids(info, d_lite, d_pg, out):
    """The next id is max(id)+1 of the table, also after a delete of the highest row; equal on both engines."""
    for res in info.resources[:2]:
        base = info.base_values(res)
        want = max(r["id"] for r in res.rows) + 1
        got = {}
        for tag, driver in (("sqlite", d_lite), ("postgres", d_pg)):
            first = driver.run(("create", res, base, "u1"))
            got[tag] = [first["id"]]
            if info.route("delete", res.key) is not None:
                driver.run(("delete", res, "$new", "u1"))
                got[tag].append(driver.run(("create", res, base, "u1"))["id"])
                driver.run(("delete", res, "$new", "u1"))
        if got["postgres"][0] != want or got["sqlite"][0] != want:
            out["id_problems"].append("%s: first new id %s, expected %s" % (res.key, got, want))
        if len(got["postgres"]) > 1 and got["postgres"][1] != got["postgres"][0]:
            out["id_problems"].append("%s: id after deleting the highest row is not reused: %s" % (res.key, got))


@pytest.fixture(scope="module")
def parity_results(pg_server):
    results = support.run_parallel(lambda case: run_case(pg_server, case), PARITY_CASES, workers=2)
    return {r["case"]: r for r in results}


def _case_id(case):
    return "%s-%d-%s" % (case[0], case[1], "fixed" if case[2] else "vuln")


@pytest.mark.parametrize("case", PARITY_CASES, ids=_case_id)
def test_requests_give_equal_status_and_body_on_both_engines(parity_results, case):
    """The same request sequence, including invalid and hostile values, is answered equally by SQLite and PostgreSQL."""
    r = parity_results[case]
    assert r["crash"] is None, r["crash"]
    assert not r["diffs"], "%d difference(s):\n%s" % (len(r["diffs"]), "\n".join(r["diffs"]))
    assert r["steps"] > 100
    assert r["ok"] >= 40, "too few successful requests (%d of %d): the comparison would prove little" % (r["ok"], r["steps"])


def test_all_four_protocols_are_covered_by_the_parity_cases(parity_results):
    kinds = {(c[0], pgsupport.tree(c[1], c[0], "postgres", c[2]).data) for c in PARITY_CASES}
    assert {k[0] for k in kinds} == {"rest", "graphql", "grpc", "mixed"}
    assert {d for p, d in kinds if p == "mixed"} == {"graphql", "grpc"}
    assert len(PARITY_CASES) == 10


def test_new_ids_continue_after_the_seeded_rows_and_are_reused_after_a_delete(parity_results):
    problems = [(c, r["id_problems"]) for c, r in parity_results.items() if r["id_problems"] or r["crash"]]
    assert not problems, problems


def test_no_driver_text_in_any_response_and_no_table_is_lost_or_added(parity_results):
    leaks = [(c, r["leaks"]) for c, r in parity_results.items() if r["leaks"]]
    assert not leaks, leaks
    for case, r in parity_results.items():
        assert r["crash"] is None, (case, r["crash"])
        assert r["tables"] == r["expected_tables"], (case, r["tables"], r["expected_tables"])
