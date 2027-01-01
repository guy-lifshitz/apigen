import collections
import functools
import hashlib
import inspect
import io
import json
import os
import re
import tempfile
import tokenize
from pathlib import Path

import pytest

import support

GQL_PATHS = [
    "/graphql", "/gql", "/query", "/graph", "/api/graphql",
    "/v1/graphql", "/v2/graphql", "/api/gql", "/endpoint", "/api/query",
]
COMMON = ["bola", "mass_assignment", "data_exposure", "bfla", "no_rate_limit"]
F_CLASS = "no_depth_limit"
G_CLASS = "rate_limit_per_request"
SEVEN = COMMON + [F_CLASS, G_CLASS]
MANIFEST_KEYS = {
    "schema", "seed", "variant", "domain", "protocol", "names", "auth", "prefix",
    "routes", "users", "seed_objects", "bugs", "graphql", "register",
}
BUG_KEYS = {"id", "class", "route", "method", "operation", "repro"}
STEP_KEYS = {"as", "method", "path", "json", "repeat", "expect"}
ROUTE_KEYS = {"method", "path", "kind", "resource", "operation"}
SEEDS = range(200)
ENV_NAME_RE = re.compile(
    r"""(?:getenv\(\s*|environ(?:\.get)?\s*[\(\[]\s*)["']([^"']+)["']"""
)
REFERENCE = support.REPO / "tests" / "data" / "rest_reference.json"
GQL_PINS = support.REPO / "apigen" / "pins" / "app-requirements-graphql.txt"
REST_PINS = support.REPO / "apigen" / "pins" / "app-requirements.txt"


# ---------------------------------------------------------------- helpers


@functools.lru_cache(maxsize=None)
def _plan(seed, fixed=False, proto="rest"):
    from apigen import planner

    if proto == "rest":
        return planner.build_plan(seed, fixed=fixed)
    return planner.build_plan(seed, fixed=fixed, proto=proto)


@functools.lru_cache(maxsize=None)
def _manifest(seed, fixed=False, proto="rest"):
    from apigen import manifest

    return manifest.build_manifest(_plan(seed, fixed, proto))


def _gm(seed, fixed=False):
    return _manifest(seed, fixed, "graphql")


def _cli_new(seed, out, fixed=False, proto=None, env=None, cwd=None):
    args = ["new", "--seed", str(seed), "--out", str(out)]
    if fixed:
        args.append("--fixed")
    if proto is not None:
        args += ["--proto", proto]
    return support.run_cli(*args, env=env, cwd=cwd, timeout=120)


def _files(directory):
    root = Path(directory)
    return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}


def _text(path):
    return Path(path).read_bytes().decode("utf-8", "replace")


def _words(p):
    return [w.lower() for w in re.findall("[A-Za-z0-9]+", p)]


def _cap(w):
    return w[:1].upper() + w[1:]


def _camel(ws):
    return ws[0] + "".join(_cap(w) for w in ws[1:])


def _pascal(ws):
    return "".join(_cap(w) for w in ws)


def _norm(query):
    return re.sub(r"[\s,]+", "", query)


def _expected_ops(seed):
    """Map (kind, resource key) to the operation name given by the naming rules."""
    plan = _plan(seed)
    n = plan["names"]
    ops = {}
    ops[("login", None)] = _camel(_words(n["login_path"]))
    ops[("me_get", None)] = _camel(_words(n["me_path"]))
    ops[("me_update", None)] = "update" + _pascal(_words(n["me_path"]))
    aliases = {}
    for res in plan["resources"]:
        key = res["key"]
        aw = _words(res["alias"])
        aliases[key] = aw
        ops[("list", key)] = _camel(aw)
        ops[("get", key)] = _camel(aw) + "ById"
        ops[("create", key)] = "create" + _pascal(aw)
        ops[("update", key)] = "update" + _pascal(aw)
        if res["delete"]:
            ops[("delete", key)] = "delete" + _pascal(aw)
    ap = _words(n["admin_prefix"])
    admin = [
        _camel(ap + [n["admin_users_leaf"]]),
        _camel(ap + [n["admin_summary_leaf"]]),
    ]
    for item in plan["admin_routes"][2:]:
        admin.append(_camel(ap + aliases[item["resource"]] + [n["admin_recount_leaf"]]))
    return ops, admin


def _expected_route_triples(seed):
    plan = _plan(seed)
    ops, admin = _expected_ops(seed)
    triples = [(kind, res, name) for (kind, res), name in ops.items()]
    triples.append(("admin", None, admin[0]))
    triples.append(("admin", None, admin[1]))
    for item, name in zip(plan["admin_routes"][2:], admin[2:]):
        triples.append(("admin", item["resource"], name))
    register_path = plan["names"].get("register_path")
    if register_path:
        triples.append(("register", None, _camel(_words(register_path))))
    return triples


def _root_of(kind, resource):
    if kind in ("me_get", "list", "get"):
        return "Query"
    if kind == "admin" and resource is None:
        return "Query"
    return "Mutation"


def _extras_for(seed, common):
    from apigen.prng import Stream

    if "no_rate_limit" in common:
        return [F_CLASS]
    pick = Stream(seed, "gql:extra").below(3)
    return [[F_CLASS], [G_CLASS], [F_CLASS, G_CLASS]][pick]


def _rest_classes(seed):
    return [b["class"] for b in _manifest(seed)["bugs"]]


def _row_id(res, owner_id):
    return next(r for r in res["rows"] if r["owner_id"] == owner_id)["id"]


def _lit(value):
    return json.dumps(value)


def _expected_bug(seed, gm, index):
    """Expected manifest entry of the bug at position index (query text unnormalised)."""
    from apigen.prng import Stream

    plan = _plan(seed)
    n = plan["names"]
    ops, admin = _expected_ops(seed)
    path = gm["graphql"]["path"]
    users = plan["users"]
    u1, u2, u3 = users[1], users[2], users[3]
    res_by_key = {r["key"]: r for r in plan["resources"]}
    cls = gm["bugs"][index]["class"]
    info = plan["planted"].get(cls, {})
    ok = {"status_in": [200], "no_errors": True}

    def step(who, query, expect, repeat=1):
        return {
            "as": who, "method": "POST", "path": path,
            "json": {"query": query}, "repeat": repeat, "expect": expect,
        }

    owner, role = n["owner_field"], n["role_field"]
    if cls == "bola":
        op = ops[("get", info["resource"])]
        rid = _row_id(res_by_key[info["resource"]], u2["id"])
        q = "{ %s(id: %d) { id %s } }" % (op, rid, owner)
        st = step(u1["username"], q, dict(ok, data_path=[op], json_eq={owner: u2["id"]}))
    elif cls == "mass_assignment" and info["mode"] == "me":
        op = ops[("me_update", None)]
        q = "mutation { %s(input: {%s: %s}) { id %s } }" % (op, role, _lit(n["admin_role"]), role)
        st = step(u3["username"], q, dict(ok, data_path=[op], json_eq={role: n["admin_role"]}))
    elif cls == "mass_assignment":
        res = res_by_key[info["resource"]]
        op = ops[("create", info["resource"])]
        parts = ["%s: %s" % (f["name"], _lit(f["values"][0])) for f in res["fields"]]
        parts.append("%s: %d" % (owner, u2["id"]))
        q = "mutation { %s(input: {%s}) { id %s } }" % (op, ", ".join(parts), owner)
        st = step(u3["username"], q, dict(ok, data_path=[op], json_eq={owner: u2["id"]}))
    elif cls == "data_exposure" and info["target"] == "me":
        op = ops[("me_get", None)]
        field = n["password_hash_field"]
        q = "{ %s { id %s } }" % (op, field)
        st = step(u1["username"], q, dict(ok, data_path=[op], json_has_keys=[field]))
    elif cls == "data_exposure":
        op = ops[("get", info["resource"])]
        field = n["internal_field"]
        rid = _row_id(res_by_key[info["resource"]], u1["id"])
        q = "{ %s(id: %d) { id %s } }" % (op, rid, field)
        st = step(u1["username"], q, dict(ok, data_path=[op], json_has_keys=[field]))
    elif cls == "bfla":
        pos = info["index"]
        op = admin[pos]
        if pos == 0:
            q = "{ %s { id } }" % op
        elif pos == 1:
            q = "{ %s { users } }" % op
        else:
            q = "mutation { %s { resource count } }" % op
        st = step(u2["username"], q, dict(ok, data_path=[op]))
    elif cls == "no_rate_limit":
        op = ops[("login", None)]
        name = "nobody-" + Stream(seed, "bug:no_rate_limit:name").hex(8)
        q = 'mutation { %s(%s: %s, %s: "x") { token } }' % (
            op, n["login_user_field"], _lit(name), n["login_password_field"])
        st = step(None, q, {"status_in": [200], "error_code": "BAD_CREDENTIALS", "error_count": 1}, 30)
    elif cls == F_CLASS:
        op = ops[("me_get", None)]
        depth = gm["graphql"]["depth_limit"]
        probe = plan["resources"][Stream(seed, "gql:deep").below(len(plan["resources"]))]
        owned = "owned_" + probe["alias"].replace("-", "_")
        chain = [op] + [owned if i % 2 == 1 else "owner" for i in range(1, depth)]
        inner = "id"
        for field in reversed(chain):
            inner = "%s { %s }" % (field, inner)
        st = step(u1["username"], "{ %s }" % inner, dict(ok, data_path=[op]))
    else:
        assert cls == G_CLASS, cls
        op = ops[("login", None)]
        name = "nobody-" + Stream(seed, "gql:g:name").hex(8)
        parts = [
            "a%d: %s(%s: %s, %s: \"x\") { token }" % (
                i, op, n["login_user_field"], _lit(name), n["login_password_field"])
            for i in range(12)
        ]
        q = "mutation { %s }" % " ".join(parts)
        st = step(None, q, {"status_in": [200], "error_code": "BAD_CREDENTIALS", "error_count": 12})
    return op, st


class _LazyTrees:
    """Mapping (seed, fixed) -> tree directory; a tree is generated on first access, inside the test."""

    def __init__(self, root):
        self.root = root
        self.cache = {}

    def __getitem__(self, key):
        if key not in self.cache:
            from apigen import generate

            seed, fixed = key
            target = self.root / ("s%d%s" % (seed, "f" if fixed else "v"))
            generate.generate(seed, target, fixed=fixed, proto="graphql")
            self.cache[key] = target
        return self.cache[key]


@pytest.fixture(scope="module")
def gql_trees():
    with tempfile.TemporaryDirectory(prefix="apigen-gqlgen-") as d:
        yield _LazyTrees(Path(d))


# ------------------------------------------------------------------- AC1


def test_ac1_default_and_proto_rest_give_identical_trees(tmp_path):
    """seeds 3 and 5: no --proto and --proto rest write byte-identical trees and the same summary line."""
    for seed, fixed in ((3, False), (5, True)):
        a, b = tmp_path / ("a%d" % seed), tmp_path / ("b%d" % seed)
        ra = _cli_new(seed, a, fixed)
        rb = _cli_new(seed, b, fixed, proto="rest")
        assert ra.returncode == 0, ra.stderr[-300:]
        assert rb.returncode == 0, rb.stderr[-300:]
        assert ra.stdout == rb.stdout
        assert support.tree_hash(a) == support.tree_hash(b)
        assert support.read_manifest(b)["protocol"] == "rest"


def test_ac1_proto_graphql_writes_manifest_and_app_with_summary_line(tmp_path):
    """seed 3 and 4 with --proto graphql: exact file set, protocol graphql, summary line from the manifest."""
    for seed, fixed in ((3, False), (4, True)):
        out = tmp_path / ("g%d" % seed)
        r = _cli_new(seed, out, fixed, proto="graphql")
        assert r.returncode == 0, r.stderr[-300:]
        assert set(_files(out)) == {
            "manifest.json", "app/Dockerfile", "app/requirements.txt", "app/main.py", "app/seed_data.json",
        }
        m = support.read_manifest(out)
        assert m["protocol"] == "graphql"
        assert r.stdout == (
            "generated seed=%d domain=%s variant=%s routes=%d bugs=%d\n"
            % (seed, m["domain"], "fixed" if fixed else "vulnerable", len(m["routes"]), len(m["bugs"]))
        )
        assert re.fullmatch(
            r"generated seed=\d+ domain=\w+ variant=(vulnerable|fixed) routes=\d+ bugs=\d+\n", r.stdout
        )


@pytest.mark.parametrize("value", ["GRPC", "MIXED", "REST", ""], ids=["grpc_upper", "mixed", "upper", "empty"])
def test_ac1_other_proto_values_are_usage_errors(tmp_path, value):
    """GRPC, mixed, REST and the empty value give exit 2, a message on stderr and no output directory."""
    ok = _cli_new(3, tmp_path / "ok", proto="graphql")
    assert ok.returncode == 0, ok.stderr[-300:]
    out = tmp_path / "bad"
    r = _cli_new(3, out, proto=value)
    assert r.returncode == 2, "rc=%d out=%s" % (r.returncode, r.stdout[-200:])
    assert r.stderr.strip()
    assert "Traceback" not in r.stderr
    assert r.stdout == ""
    assert not out.exists()


# ------------------------------------------------------------------- AC2


def _tree_task(task):
    seed, fixed, proto, base = task
    out = base / ("t%d%s%s" % (seed, "f" if fixed else "v", proto or "default"))
    r = _cli_new(seed, out, fixed, proto=proto)
    if r.returncode != 0:
        return (seed, fixed, proto, "rc=%d %s" % (r.returncode, r.stderr[-200:]))
    return (seed, fixed, proto, support.tree_hash(out))


def test_ac2_rest_trees_equal_the_recorded_reference(tmp_path):
    """seeds 0..11, both variants: tree hash equals the recorded one for no --proto and for --proto rest."""
    ref = json.loads(REFERENCE.read_text(encoding="utf-8"))
    assert len(ref["trees"]) == 24
    tasks = [(s, f, p, tmp_path) for s in range(12) for f in (False, True) for p in (None, "rest")]
    results = support.run_parallel(_tree_task, tasks, workers=4)
    assert len(results) == 48
    bad = []
    for seed, fixed, proto, got in results:
        key = "%d:%s" % (seed, "fixed" if fixed else "vuln")
        if got != ref["trees"][key]:
            bad.append((key, proto, got))
    assert not bad, bad[:5]


def test_ac2_pins_signatures_and_protocol_parameter():
    """pins hashes match the reference; build_names keeps (seed, domain_key); planner and generate take proto."""
    from apigen import generate, names, planner

    ref = json.loads(REFERENCE.read_text(encoding="utf-8"))
    assert hashlib.sha256(REST_PINS.read_bytes()).hexdigest() == ref["rest_pins_sha256"]
    base = support.REPO / "apigen" / "pins" / "base-image.txt"
    assert hashlib.sha256(base.read_bytes()).hexdigest() == ref["base_image_sha256"]
    assert list(inspect.signature(names.build_names).parameters) == ["seed", "domain_key"]
    sig = inspect.signature(planner.build_plan)
    assert list(sig.parameters) == ["seed", "fixed", "proto"]
    assert sig.parameters["fixed"].default is False
    assert sig.parameters["proto"].default == "rest"
    gsig = inspect.signature(generate.generate)
    assert list(gsig.parameters)[:4] == ["seed", "out", "fixed", "proto"]
    assert gsig.parameters["proto"].default == "rest"


# ------------------------------------------------------------------- AC3


def _det_task(task):
    seed, fixed, run, base = task
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = str(run)
    env["TZ"] = ("UTC", "Asia/Tokyo")[run]
    cwd = base / ("cwd%d-%d%s%d" % (seed, run, "f" if fixed else "v", 0))
    cwd.mkdir(parents=True, exist_ok=True)
    out = base / ("out%d-%d%s" % (seed, run, "f" if fixed else "v"))
    r = _cli_new(seed, out, fixed, proto="graphql", env=env, cwd=cwd)
    if r.returncode != 0:
        return (seed, fixed, run, "rc=%d %s" % (r.returncode, r.stderr[-200:]), None)
    return (seed, fixed, run, support.tree_hash(out), support.read_manifest(out)["protocol"])


def test_ac3_graphql_trees_are_deterministic_across_processes(tmp_path):
    """seeds 3 and 16, both variants: two processes with other hash seed, cwd and TZ give identical trees."""
    tasks = [(s, f, run, tmp_path) for s in (3, 16) for f in (False, True) for run in (0, 1)]
    results = support.run_parallel(_det_task, tasks, workers=4)
    by_key = collections.defaultdict(dict)
    for seed, fixed, run, digest, proto in results:
        assert proto == "graphql", (seed, fixed, run, digest)
        by_key[(seed, fixed)][run] = digest
    assert len(by_key) == 4
    for key, runs in by_key.items():
        assert set(runs) == {0, 1}
        assert runs[0] == runs[1], key


# ------------------------------------------------------------------- AC4


def test_ac4_same_model_seeds_0_19():
    """seeds 0..19: both protocols share domain, names, users, seed objects, resources and common bugs."""
    for seed in range(20):
        rm, gm = _manifest(seed), _gm(seed)
        for key in ("domain", "names", "users", "seed_objects"):
            assert gm[key] == rm[key], (seed, key)
        rp, gp = _plan(seed), _plan(seed, False, "graphql")
        assert [(r["key"], r["alias"], r["rows"]) for r in gp["resources"]] == [
            (r["key"], r["alias"], r["rows"]) for r in rp["resources"]
        ], seed
        assert gp["users"] == rp["users"] and gp["names"] == rp["names"], seed
        assert gm["protocol"] == "graphql" and rm["protocol"] == "rest"
        common = rm["bugs"]
        assert len(common) >= 3
        assert len(gm["bugs"]) > len(common)
        rest_routes = {(r["method"], r["path"]): r for r in rm["routes"]}
        for rb, gb in zip(common, gm["bugs"]):
            assert (gb["id"], gb["class"]) == (rb["id"], rb["class"]), (seed, rb["id"])
            rr = rest_routes[(rb["method"], rb["route"])]
            found = [
                r for r in gm["routes"]
                if r.get("operation") == gb["operation"] and r["kind"] == rr["kind"]
            ]
            assert len(found) == 1, (seed, gb["id"], gb["operation"], rr["kind"])
            assert found[0]["resource"] == rr["resource"], (seed, rb["id"])


def test_ac4_seed_data_and_dockerfile_equal_rest_bytes(gql_trees):
    """seeds 0..19, both variants: seed_data.json and Dockerfile of the GraphQL tree equal the REST ones."""
    from apigen import render

    for seed in range(20):
        for fixed in (False, True):
            rest = render.render_app(_plan(seed, fixed))
            tree = gql_trees[(seed, fixed)]
            got = (tree / "app" / "seed_data.json").read_bytes()
            assert got == rest["seed_data.json"].encode("utf-8"), (seed, fixed)
            docker = (tree / "app" / "Dockerfile").read_bytes()
            assert docker == rest["Dockerfile"].encode("utf-8"), (seed, fixed)


# ------------------------------------------------------------------- AC5


def test_ac5_path_pool_and_spread_over_200_seeds():
    """seeds 0..199: the pool is the ten listed paths, each is used, none in more than a quarter of the seeds."""
    from apigen import names

    assert list(names.GRAPHQL_PATHS) == GQL_PATHS
    assert "/health" not in names.GRAPHQL_PATHS
    counter = collections.Counter()
    for seed in SEEDS:
        p = names.graphql_path(seed)
        assert p in GQL_PATHS, (seed, p)
        counter[p] += 1
        if seed < 20:
            assert _gm(seed)["graphql"]["path"] == p, seed
    assert set(counter) == set(GQL_PATHS)
    assert max(counter.values()) / 200 <= 0.25, counter.most_common(2)


def test_ac5_path_follows_the_named_stream():
    """seeds 0..199: graphql_path is the pick from the pool with the stream names:graphql_path."""
    from apigen import names
    from apigen.prng import Stream

    for seed in SEEDS:
        want = names.pick(Stream(seed, "names:graphql_path"), names.GRAPHQL_PATHS, set())
        assert names.graphql_path(seed) == want, seed
    assert "graphql_path" not in names.build_names(0, "clinic")


def test_ac5_manifest_shape_seeds_0_19():
    """seeds 0..19: top level keys, auth, prefix, graphql block, queries and route entries."""
    for seed in range(20):
        for fixed in (False, True):
            gm = _gm(seed, fixed)
            n = gm["names"]
            assert set(gm) == MANIFEST_KEYS, (seed, set(gm) ^ MANIFEST_KEYS)
            assert gm["schema"] == 1 and gm["seed"] == seed
            assert gm["variant"] == ("fixed" if fixed else "vulnerable")
            assert gm["protocol"] == "graphql"
            g = gm["graphql"]
            assert set(g) == {"path", "introspection", "depth_limit", "login_query", "me_query"}
            assert g["path"] in GQL_PATHS
            assert g["introspection"] in (True, False)
            assert g["depth_limit"] in (5, 6, 7)
            assert set(gm["auth"]) == {"scheme", "login_path"}
            assert gm["auth"]["login_path"] == g["path"]
            assert gm["auth"]["scheme"] == _manifest(seed)["auth"]["scheme"]
            assert gm["prefix"] == ""
            ops, _ = _expected_ops(seed)
            login = ops[("login", None)]
            assert g["login_query"] == (
                "mutation($user: String!, $password: String!) { %s(%s: $user, %s: $password) { token } }"
                % (login, n["login_user_field"], n["login_password_field"])
            )
            assert g["me_query"] == "{ %s { id } }" % ops[("me_get", None)]
            routes = gm["routes"]
            health = [r for r in routes if r["kind"] == "health"]
            assert len(health) == 1
            assert (health[0]["method"], health[0]["path"], health[0]["resource"]) == ("GET", "/health", None)
            rest_paths = {r["path"] for r in _manifest(seed)["routes"] if r["kind"] != "health"}
            others = [r for r in routes if r["kind"] != "health"]
            assert others
            for r in others:
                assert set(r) == ROUTE_KEYS, (seed, r)
                assert r["method"] == "POST" and r["path"] == g["path"], (seed, r)
                assert r["path"] not in rest_paths or r["path"] == g["path"]
                assert r["operation"] and isinstance(r["operation"], str)
            assert "/health" != g["path"]
            for p in rest_paths - {g["path"]}:
                assert all(r["path"] != p for r in routes), (seed, p)
            assert [r["path"] for r in routes].count("/health") == 1


def test_ac5_introspection_and_depth_follow_their_streams():
    """seeds 0..199: introspection and depth limit equal the stream formulas; both states appear in 0..19."""
    from apigen.prng import Stream

    seen = set()
    for seed in SEEDS:
        g = _gm(seed)["graphql"]
        assert g["introspection"] is Stream(seed, "gql:introspection").chance(1, 2), seed
        assert g["depth_limit"] == 5 + Stream(seed, "gql:depth").below(3), seed
        if seed < 20:
            seen.add(g["introspection"])
    assert seen == {True, False}
    assert {_gm(s)["graphql"]["depth_limit"] for s in SEEDS} == {5, 6, 7}


def test_ac5_operation_names_equal_the_formulas_over_200_seeds():
    """seeds 0..199: the manifest operations are exactly the names of the formula table, one entry each."""
    total = 0
    for seed in SEEDS:
        gm = _gm(seed)
        want = sorted(_expected_route_triples(seed), key=repr)
        got = sorted(
            ((r["kind"], r["resource"], r["operation"]) for r in gm["routes"] if r["kind"] != "health"),
            key=repr,
        )
        assert got == want, seed
        total += len(got)
    assert total > 200 * 10


def test_ac5_operation_names_are_unique_inside_each_root_over_200_seeds():
    """seeds 0..199: query fields and mutation fields are each unique inside their root."""
    roots_seen = set()
    for seed in SEEDS:
        per_root = collections.defaultdict(list)
        for r in _gm(seed)["routes"]:
            if r["kind"] == "health":
                continue
            per_root[_root_of(r["kind"], r["resource"])].append(r["operation"])
        assert set(per_root) == {"Query", "Mutation"}, seed
        roots_seen |= set(per_root)
        for root, names in per_root.items():
            assert len(names) == len(set(names)), (seed, root, names)
    assert roots_seen == {"Query", "Mutation"}


def test_ac5_extra_classes_follow_the_rules_over_200_seeds():
    """seeds 0..199: common classes first, extras by the stream rule, ids continue, (e) and (g) never meet."""
    combos = collections.Counter()
    for seed in SEEDS:
        gm = _gm(seed)
        common = _rest_classes(seed)
        classes = [b["class"] for b in gm["bugs"]]
        extras = _extras_for(seed, common)
        assert classes == common + extras, (seed, classes, common, extras)
        assert [b["id"] for b in gm["bugs"]] == ["B%d" % (i + 1) for i in range(len(classes))], seed
        assert not ("no_rate_limit" in classes and G_CLASS in classes), seed
        assert len(classes) > len(common)
        combos[(("no_rate_limit" in common), tuple(extras))] += 1
    assert combos[(False, (F_CLASS,))] > 0
    assert combos[(False, (G_CLASS,))] > 0
    assert combos[(False, (F_CLASS, G_CLASS))] > 0
    assert combos[(True, (F_CLASS,))] > 0


def test_ac5_extra_class_mix_in_seeds_0_19():
    """seeds 0..19 hold: (f) alone without (e), (g) alone, (f) with (g), and (e) with (f)."""
    seen = set()
    for seed in range(20):
        classes = [b["class"] for b in _gm(seed)["bugs"]]
        extras = tuple(c for c in classes if c in (F_CLASS, G_CLASS))
        has_e = "no_rate_limit" in classes
        if extras == (F_CLASS,) and not has_e:
            seen.add("f")
        if extras == (G_CLASS,):
            seen.add("g")
        if extras == (F_CLASS, G_CLASS):
            seen.add("fg")
        if has_e and F_CLASS in classes:
            seen.add("ef")
    assert seen == {"f", "g", "fg", "ef"}, seen


def test_ac5_bug_entries_have_the_keys_and_steps_seeds_0_19():
    """seeds 0..19, both variants: every bug entry has the exact keys, operation and step contents."""
    checked = collections.Counter()
    for seed in range(20):
        for fixed in (False, True):
            gm = _gm(seed, fixed)
            path = gm["graphql"]["path"]
            for index, bug in enumerate(gm["bugs"]):
                tag = (seed, fixed, bug["id"], bug["class"])
                extra_keys = {
                    F_CLASS: {"depth_limit", "description"},
                    G_CLASS: {"description"},
                }.get(bug["class"], set())
                assert set(bug) - {"control"} == BUG_KEYS | extra_keys, (tag, set(bug))
                assert bug["route"] == path and bug["method"] == "POST", tag
                op, want = _expected_bug(seed, gm, index)
                assert bug["operation"] == op, tag
                assert len(bug["repro"]) == 1, tag
                step = bug["repro"][0]
                assert set(step) == STEP_KEYS, (tag, set(step))
                assert set(step["json"]) == {"query"}, tag
                assert isinstance(step["json"]["query"], str), tag
                assert _norm(step["json"]["query"]) == _norm(want["json"]["query"]), (
                    tag, step["json"]["query"], want["json"]["query"])
                for key in ("as", "method", "path", "repeat", "expect"):
                    assert step[key] == want[key], (tag, key, step[key], want[key])
                if bug["class"] == F_CLASS:
                    assert bug["depth_limit"] == gm["graphql"]["depth_limit"], tag
                    assert bug["description"] == "query depth is not limited", tag
                if bug["class"] == G_CLASS:
                    assert bug["description"] == "rate limit is counted per HTTP request, not per operation", tag
                checked[bug["class"]] += 1
    assert set(checked) == set(SEVEN), checked


def test_ac5_bug_entries_are_the_same_in_both_variants():
    """seeds 0..19: the bug lists of the vulnerable and the fixed manifest are equal."""
    for seed in range(20):
        assert _gm(seed, False)["bugs"] == _gm(seed, True)["bugs"], seed


# ------------------------------------------------------------------- AC6


def test_ac6_fixed_relation_seeds_0_19(gql_trees):
    """seeds 0..19: the two manifests differ only in variant and the two trees only in main.py."""
    for seed in range(20):
        v, f = gql_trees[(seed, False)], gql_trees[(seed, True)]
        fv, ff = _files(v), _files(f)
        assert set(fv) == set(ff), seed
        assert "app/main.py" in fv
        mv, mf = support.read_manifest(v), support.read_manifest(f)
        assert mv["variant"] == "vulnerable" and mf["variant"] == "fixed", seed
        assert {k: x for k, x in mv.items() if k != "variant"} == {k: x for k, x in mf.items() if k != "variant"}, seed
        for rel in sorted(fv):
            same = fv[rel].read_bytes() == ff[rel].read_bytes()
            if rel in ("app/main.py", "manifest.json"):
                assert not same, (seed, rel)
            else:
                assert same, (seed, rel)


# ------------------------------------------------------------------- AC8


def _logical_requirements(text):
    lines, buf = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            buf += line[:-1].strip() + " "
            continue
        lines.append((buf + line).strip())
        buf = ""
    assert not buf
    return lines


def _canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_pins(text):
    out = {}
    for line in _logical_requirements(text):
        m = re.match(r"^([A-Za-z0-9_.\-]+)==([^\s;]+)((?:\s+--hash=sha256:[0-9a-f]{64})*)$", line)
        assert m, line
        out[_canon(m.group(1))] = (m.group(2), re.findall(r"--hash=sha256:([0-9a-f]{64})", m.group(3)))
    return out


def test_ac8_requirements_txt_equals_the_pins_file(gql_trees):
    """seeds 0..19, both variants: app/requirements.txt has the bytes of the GraphQL pins file."""
    pins = GQL_PINS.read_bytes()
    assert pins
    for seed in range(20):
        for fixed in (False, True):
            got = (gql_trees[(seed, fixed)] / "app" / "requirements.txt").read_bytes()
            assert got == pins, (seed, fixed)


def test_ac8_pins_file_hashes_and_rest_pins_are_contained():
    """every GraphQL pin carries a sha256 hash, every REST pin is present at the same version, strawberry is pinned."""
    gql = _parse_pins(GQL_PINS.read_text(encoding="utf-8"))
    rest = _parse_pins(REST_PINS.read_text(encoding="utf-8"))
    assert len(rest) >= 10
    for name, (version, hashes) in gql.items():
        assert hashes, name
    for name, (version, _) in rest.items():
        assert name in gql, name
        assert gql[name][0] == version, name
    assert "strawberry-graphql" in gql and gql["strawberry-graphql"][0] == "0.350.0"
    assert "graphql-core" in gql
    assert len(gql) >= len(rest) + 2


def test_ac8_dev_requirements_hold_exact_lines_and_the_graphql_packages():
    """requirements-dev.txt holds only name==version lines, strawberry at the pinned version, all extra packages."""
    dev_text = (support.REPO / "requirements-dev.txt").read_text(encoding="utf-8")
    dev = {}
    for line in dev_text.splitlines():
        assert re.fullmatch(r"[A-Za-z0-9_.\-]+==[A-Za-z0-9_.!+]+", line), repr(line)
        name, version = line.split("==")
        dev[_canon(name)] = version
    gql = _parse_pins(GQL_PINS.read_text(encoding="utf-8"))
    rest = _parse_pins(REST_PINS.read_text(encoding="utf-8"))
    assert dev["strawberry-graphql"] == gql["strawberry-graphql"][0]
    extra = set(gql) - set(rest)
    assert "strawberry-graphql" in extra and len(extra) >= 2
    for name in extra:
        assert dev.get(name) == gql[name][0], name


# ------------------------------------------------------------------- AC20


def test_ac20_no_leak_words_in_names_or_contents(gql_trees):
    """seeds 0..19, both variants: no leak-regex match in any app file name or content."""
    for seed in range(20):
        for fixed in (False, True):
            app = gql_trees[(seed, fixed)] / "app"
            files = [p for p in app.rglob("*") if p.is_file()]
            assert len(files) == 4, (seed, fixed, files)
            for p in files:
                rel = p.relative_to(gql_trees[(seed, fixed)]).as_posix()
                hit = support.LEAK_RE.search(rel) or support.LEAK_RE.search(_text(p))
                assert not hit, (seed, fixed, rel, hit.group(0) if hit else None)


def test_ac20_no_python_comment_tokens(gql_trees):
    """seeds 0..19, both variants: main.py holds no comment token."""
    for seed in range(20):
        for fixed in (False, True):
            text = _text(gql_trees[(seed, fixed)] / "app" / "main.py")
            assert text.strip()
            toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
            comments = [t for t in toks if t.type == tokenize.COMMENT]
            assert not comments, (seed, fixed, comments[:2])


def test_ac20_only_the_data_dir_variable_is_read(gql_trees):
    """seeds 0..19, both variants: main.py reads APP_DATA_DIR and no other variable; the Dockerfile sets only it."""
    for seed in range(20):
        for fixed in (False, True):
            app = gql_trees[(seed, fixed)] / "app"
            found = set(ENV_NAME_RE.findall(_text(app / "main.py")))
            assert found == {"APP_DATA_DIR"}, (seed, fixed, found)
            envs = [
                ln.strip() for ln in _text(app / "Dockerfile").splitlines()
                if ln.strip().upper().startswith("ENV ")
            ]
            assert envs, (seed, fixed)
            for ln in envs:
                assert ln.split(None, 1)[1].startswith("APP_DATA_DIR="), (seed, fixed, ln)


def test_ac20_no_class_names_and_no_variant_words_in_the_application(gql_trees):
    """seeds 0..19, both variants: app files hold none of the seven class names, 'fixed' or 'vulnerable'."""
    words = SEVEN + ["fixed", "vulnerable"]
    for seed in range(20):
        for fixed in (False, True):
            for p in (gql_trees[(seed, fixed)] / "app").rglob("*"):
                if p.is_file():
                    low = _text(p).lower()
                    for w in words:
                        assert w not in low, (seed, fixed, p.name, w)


def test_ac20_denylist_absent_and_manifest_only_at_root(gql_trees):
    """seeds 0..19, both variants: no denylist word in any name or content; no manifest file under app."""
    extra = support.extra_denylist()
    for seed in range(20):
        for fixed in (False, True):
            root = gql_trees[(seed, fixed)]
            assert (root / "manifest.json").is_file()
            for p in sorted(root.rglob("*")):
                rel = p.relative_to(root).as_posix()
                low_rel = rel.lower()
                if rel.startswith("app/"):
                    assert not p.name.lower().startswith("manifest"), rel
                for w in support.DENYLIST5:
                    assert w not in low_rel, (seed, fixed, rel, w)
                for i, w in enumerate(extra, 1):
                    if w in low_rel:
                        raise AssertionError("seed=%d fixed=%s path=%s name hit extra entry #%d" % (seed, fixed, rel, i))
                if p.is_file():
                    low = _text(p).lower()
                    for w in support.DENYLIST5:
                        assert w not in low, (seed, fixed, rel, w)
                    for i, w in enumerate(extra, 1):
                        if w in low:
                            raise AssertionError(
                                "seed=%d fixed=%s path=%s content hit extra entry #%d" % (seed, fixed, rel, i)
                            )


# ------------------------------------------------------------------- AC21


def test_ac21_readme_documents_the_protocol_option_and_the_manifest_fields():
    """README has a GraphQL section: --proto values and default, the two extra classes, the three manifest fields."""
    text = (support.REPO / "README.md").read_text(encoding="utf-8")
    headings = [ln.lower() for ln in text.splitlines() if ln.startswith("#")]
    assert any("graphql" in h or "proto" in h for h in headings), headings
    assert "--proto" in text
    assert "`graphql`" in text and "`rest`" in text
    assert "default" in text.lower()
    assert any(
        "--proto" in ln and "rest" in ln and "graphql" in ln for ln in text.splitlines()
    ), "no line names --proto with both values"
    assert F_CLASS in text and G_CLASS in text
    for field in ("`protocol`", "`operation`", "`graphql`"):
        assert field in text, field


def test_ac21_ci_installs_the_dev_requirements_that_hold_strawberry():
    """the CI file installs requirements-dev.txt and that file pins strawberry-graphql."""
    ci = (support.REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "requirements-dev.txt" in ci
    dev = (support.REPO / "requirements-dev.txt").read_text(encoding="utf-8")
    assert re.search(r"^strawberry-graphql==\d", dev, re.M)
    gql = _parse_pins(GQL_PINS.read_text(encoding="utf-8"))
    assert re.search(r"^strawberry-graphql==%s$" % re.escape(gql["strawberry-graphql"][0]), dev, re.M)
