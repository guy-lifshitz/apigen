import ast
import collections
import functools
import importlib
import inspect
import json
import keyword
import os
import re
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

import support

SEEDS = range(200)

ITEMS = [
    "ext_prefix",
    "admin_prefix",
    "login_path",
    "me_path",
    "admin_users_leaf",
    "admin_summary_leaf",
    "admin_recount_leaf",
    "internal_field",
    "password_hash_field",
    "role_field",
    "owner_field",
    "admin_role",
    "user_role",
    "login_user_field",
    "login_password_field",
]

POOL_SIZES = {
    "ext_prefix": 10,
    "admin_prefix": 6,
    "login_path": 10,
    "me_path": 10,
    "admin_users_leaf": 8,
    "admin_summary_leaf": 8,
    "admin_recount_leaf": 8,
    "password_hash_field": 10,
    "role_field": 10,
    "owner_field": 10,
    "admin_role": 8,
    "user_role": 8,
    "login_user_field": 8,
    "login_password_field": 8,
}

FULL_POOLS = {
    "ext_prefix": ["", "/api", "/v1", "/v2", "/api/v1", "/api/v2", "/rest", "/svc", "/backend", "/app"],
    "admin_prefix": ["/admin", "/manage", "/ops", "/staff", "/internal", ""],
    "login_path": [
        "/auth/login", "/login", "/session", "/signin", "/token",
        "/auth/token", "/account/login", "/users/login", "/auth/signin", "/sessions",
    ],
    "me_path": [
        "/auth/me", "/me", "/profile", "/account", "/whoami",
        "/users/me", "/self", "/auth/profile", "/account/me", "/user",
    ],
}

INTERNAL_POOLS = {
    "clinic": "chart_ref mrn triage_code intake_ref record_key ward_ref billing_ref insurer_ref case_ref visit_ref file_ref episode_ref",
    "logistics": "waybill_no route_ref consignment_ref tracking_ref dispatch_ref carrier_ref load_ref docket_ref cargo_ref freight_ref lane_ref tour_ref",
    "school": "student_ref roll_no registry_ref enrol_ref campus_ref term_ref cohort_ref admission_ref tutor_ref class_ref school_ref pupil_ref",
    "warehouse": "stock_ref bin_ref serial_ref batch_ref asset_tag shelf_ref sku_ref aisle_ref store_ref pallet_ref crate_ref depot_ref",
    "rentals": "tenancy_ref unit_ref landlord_ref lease_ref deed_ref parcel_ref estate_ref property_ref keybox_ref meter_ref council_ref lettings_ref",
    "accounting": "ledger_ref voucher_no journal_ref audit_ref cost_centre tax_ref booking_ref entry_ref posting_ref fiscal_ref receipt_ref trace_ref",
}
INTERNAL_POOLS = {k: v.split() for k, v in INTERNAL_POOLS.items()}

FIELD_ITEMS = [
    "internal_field",
    "password_hash_field",
    "role_field",
    "owner_field",
    "login_user_field",
    "login_password_field",
]

ROUTE_RE = re.compile(r'@app\.(get|post|patch|put|delete)\("([^"]*)"')
BUG_LINE_RE = re.compile(r"^(B\d+) (\S+) (\S+) (\S+) (\S+)$")
BAD_TOKENS = {
    "leaked", "unsafe", "vuln", "secret",
    "private", "hidden", "debug",
}


# ---------------------------------------------------------------- helpers

def _names_module():
    return importlib.import_module("apigen.names")


@functools.lru_cache(maxsize=None)
def _plan(seed, fixed=False):
    from apigen import planner

    return planner.build_plan(seed, fixed)


@functools.lru_cache(maxsize=None)
def _manifest(seed, fixed=False):
    from apigen import manifest

    return manifest.build_manifest(_plan(seed, fixed))


@functools.lru_cache(maxsize=None)
def _app(seed, fixed=False):
    from apigen import render

    return render.render_app(_plan(seed, fixed))


def _names_of(manifest):
    assert "names" in manifest, "manifest has no 'names' key"
    return manifest["names"]


def _template_re(path):
    parts = re.split(r"(\{[^/}]+\})", path)
    body = "".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts)
    return re.compile("^" + body + "$")


def _registered(main_text):
    return [(m.group(1).upper(), m.group(2)) for m in ROUTE_RE.finditer(main_text)]


def _is_registered(registered, method, path):
    for reg_method, template in registered:
        if reg_method == method and _template_re(template).match(path):
            return True
    return False


def _schema_of(main_text):
    tree = ast.parse(main_text)
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "SCHEMA" for t in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError("no SCHEMA assignment in main.py")


def _columns(schema):
    conn = sqlite3.connect(":memory:")
    try:
        for statement in schema:
            conn.execute(statement)
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        return {
            t: [c[1] for c in conn.execute('PRAGMA table_info("%s")' % t)] for t in tables
        }
    finally:
        conn.close()


@functools.lru_cache(maxsize=None)
def _basemodel_attrs():
    r = subprocess.run(
        [support.app_python(), "-c",
         "import json, pydantic; print(json.dumps(dir(pydantic.BaseModel)))"],
        capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 0, r.stderr[-300:]
    return frozenset(json.loads(r.stdout))


def _resource_field_names(plan):
    return {f["name"] for res in plan["resources"] for f in res["fields"]}


def _repro_keys(manifest):
    keys = set()
    for bug in manifest["bugs"]:
        for step in bug["repro"]:
            if isinstance(step.get("json"), dict):
                keys.update(step["json"])
            expect = step.get("expect") or {}
            if isinstance(expect.get("json_eq"), dict):
                keys.update(expect["json_eq"])
            if isinstance(expect.get("json_has_keys"), list):
                keys.update(expect["json_has_keys"])
    return keys


def _aliases(manifest):
    ext = manifest["names"]["ext_prefix"]
    out = set()
    for r in manifest["routes"]:
        if r["kind"] in ("list", "create", "get", "update", "delete"):
            rest = r["path"][len(ext):]
            out.add(rest.lstrip("/").split("/")[0])
    return out


def _bad_name(value):
    low = value.lower()
    tokens = re.findall(r"[a-z0-9]+", low)
    if any(t in BAD_TOKENS for t in tokens):
        return True
    if support.LEAK_RE.search(" ".join(tokens)):
        return True
    deny = list(support.DENYLIST5) + support.extra_denylist()
    return any(word in low for word in deny)


def _max_share(counter, total=200):
    value, count = counter.most_common(1)[0]
    return value, count / total


# ------------------------------------------------------------------- AC1

def test_ac1_each_name_stays_under_25_percent_over_200_seeds():
    """AC1 no drawn value occurs in more than 25 percent of seeds 0..199, pools have the listed sizes."""
    counters = {item: collections.Counter() for item in ITEMS}
    fields = collections.Counter()
    for seed in SEEDS:
        names = _names_of(_manifest(seed))
        for item in ITEMS:
            counters[item][names[item]] += 1
        for name in _resource_field_names(_plan(seed)):
            fields[name] += 1
    for item, counter in counters.items():
        value, share = _max_share(counter)
        assert share <= 0.25, f"{item}: {value!r} occurs in {share:.0%} of seeds"
    value, share = _max_share(fields)
    assert share <= 0.25, f"resource field {value!r} occurs in {share:.0%} of seeds"
    for item, size in POOL_SIZES.items():
        assert len(counters[item]) == size, f"{item}: {len(counters[item])} distinct values, pool size {size}"
    for item, pool in FULL_POOLS.items():
        assert set(counters[item]) == set(pool), f"{item}: observed values differ from the pool"


def test_ac1_internal_field_pools_per_domain():
    """AC1 internal_field comes from the per-domain pool and shows at least 8 distinct values per domain."""
    from apigen import names, planner

    assert sorted(planner.PREFIXES) == sorted(FULL_POOLS["ext_prefix"])
    seen = collections.defaultdict(set)
    for seed in SEEDS:
        m = _manifest(seed)
        value = _names_of(m)["internal_field"]
        domain = m["domain"]
        assert value in INTERNAL_POOLS[domain], f"seed {seed}: {value!r} not in the {domain} pool"
        seen[domain].add(value)
    assert set(seen) == set(INTERNAL_POOLS)
    for domain, values in seen.items():
        assert len(values) >= 8, f"{domain}: {len(values)} distinct internal fields"
    assert {d: sorted(v) for d, v in names.INTERNAL_POOLS.items()} == {
        d: sorted(v) for d, v in INTERNAL_POOLS.items()
    }
    for domain, pool in INTERNAL_POOLS.items():
        assert len(pool) == 12 and len(set(pool)) == 12, f"{domain}: pool is not 12 distinct values"


# ------------------------------------------------------------------ AC10

def test_ac10_pick_avoids_taken_values():
    """AC10 pick never returns a value in the avoid set, and repeats for a fresh stream."""
    from apigen import names, prng

    assert names.pick(prng.Stream(0, "t"), ["a", "b", "c"], {"a", "b"}) == "c"
    assert names.pick(prng.Stream(0, "t"), ["a", "b", "c"], {"a", "b"}) == "c"


def test_ac10_pick_raises_when_pool_is_exhausted():
    """AC10 an exhausted pool raises NamePoolExhausted (a ValueError) without looping forever."""
    from apigen import names, prng

    assert issubclass(names.NamePoolExhausted, ValueError)
    outcome = []

    def run():
        try:
            names.pick(prng.Stream(0, "t"), ["a", "b"], {"a", "b"})
            outcome.append(None)
        except BaseException as exc:
            outcome.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "pick did not return within 5 seconds"
    assert isinstance(outcome[0], names.NamePoolExhausted)


def test_ac10_pick_returns_the_only_remaining_value():
    """AC10 with all but one pool value avoided, the remaining one is returned for any seed."""
    from apigen import names, prng

    pool = ["p%d" % i for i in range(12)]
    for seed in range(8):
        for keep in (pool[0], pool[5], pool[11]):
            avoid = set(pool) - {keep}
            assert names.pick(prng.Stream(seed, "t"), pool, avoid) == keep


def test_ac10_pick_empty_pool_and_wider_avoid_raise():
    """AC10 an empty pool, or an avoid set that is a superset of the pool, raises NamePoolExhausted."""
    import pytest

    from apigen import names, prng

    with pytest.raises(names.NamePoolExhausted):
        names.pick(prng.Stream(0, "t"), [], set())
    with pytest.raises(names.NamePoolExhausted):
        names.pick(prng.Stream(0, "t"), ["a", "b"], {"a", "b", "c", "d"})


# ------------------------------------------------------------------- AC2

def _gen_hashseed(seed, out, hashseed, fixed):
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = str(hashseed)
    args = ["new", "--seed", str(seed), "--out", str(out)]
    if fixed:
        args.append("--fixed")
    r = support.run_cli(*args, env=env)
    assert r.returncode == 0, f"gen rc={r.returncode}: {r.stderr[-300:]}"


def test_ac2_identical_trees_across_processes_and_hash_seeds(tmp_path):
    """AC2 same seed, two processes with different hash seeds: byte-identical trees, both variants."""
    for fixed in (False, True):
        a = tmp_path / ("a-%s" % fixed)
        b = tmp_path / ("b-%s" % fixed)
        _gen_hashseed(11, a, 0, fixed)
        _gen_hashseed(11, b, 1, fixed)
        assert support.tree_hash(a) == support.tree_hash(b), f"trees differ (fixed={fixed})"
        ma, mb = support.read_manifest(a), support.read_manifest(b)
        assert "names" in ma and ma["names"] == mb["names"]


def test_ac2_build_names_is_a_pure_function_of_seed_and_domain():
    """AC2 build_names gives the same dict for the same input regardless of earlier calls."""
    mod = _names_module()
    first = mod.build_names(5, "school")
    for seed in (0, 1, 2, 3, 4, 6):
        mod.build_names(seed, "clinic")
    assert mod.build_names(5, "school") == first
    assert set(ITEMS) <= set(first)


# ------------------------------------------------------------------- AC3

def test_ac3_same_names_in_vulnerable_and_fixed_seeds_0_19():
    """AC3 names dict equal in both variants and equal to build_names output."""
    mod = _names_module()
    for seed in range(20):
        mv, mf = _manifest(seed, False), _manifest(seed, True)
        nv, nf = _names_of(mv), _names_of(mf)
        assert nv == nf, f"seed {seed}: names differ between variants"
        from apigen.prng import Stream

        drawn = dict(nv)
        path = drawn.pop("register_path", None)
        assert (path is not None) == Stream(seed, "register").chance(2, 3), f"seed {seed}: registration path"
        assert mod.build_names(seed, mv["domain"]) == drawn, f"seed {seed}: build_names differs from manifest"
        assert set(ITEMS) <= set(nv)


def test_ac3_fixed_and_vulnerable_apps_share_schema_data_and_routes_seeds_0_19():
    """AC3 both apps use the drawn field names, role values and paths; every route and repro path is registered."""
    for seed in range(20):
        names = _names_of(_manifest(seed))
        texts = {}
        for fixed in (False, True):
            files = _app(seed, fixed)
            main = files["main.py"]
            texts[fixed] = main
            for rel, text in files.items():
                assert "@@" not in text, f"seed {seed} fixed={fixed}: leftover placeholder in {rel}"
            columns = _columns(_schema_of(main))
            users_cols = columns["users"]
            for item in ("login_user_field", "role_field", "password_hash_field"):
                assert names[item] in users_cols, f"seed {seed} fixed={fixed}: {item} missing from users table"
            plan = _plan(seed, fixed)
            for res in plan["resources"]:
                cols = columns[res["table"]]
                assert names["owner_field"] in cols and names["internal_field"] in cols
            seed_data = json.loads(files["seed_data.json"])
            rows = seed_data["users"]
            roles = {r[names["role_field"]] for r in rows}
            assert roles == {names["admin_role"], names["user_role"]}, (seed, fixed, roles)
            assert rows[0][names["role_field"]] == names["admin_role"]
            assert any(
                (json.dumps(names[item]) in main) or (repr(names[item]) in main)
                for item in ("admin_role",)
            ), f"seed {seed} fixed={fixed}: admin role value not used by the app"
            registered = _registered(main)
            m = _manifest(seed, fixed)
            for r in m["routes"]:
                assert _is_registered(registered, r["method"], r["path"]), (
                    f"seed {seed} fixed={fixed}: route {r['method']} {r['path']} not registered"
                )
            for bug in m["bugs"]:
                assert _is_registered(registered, bug["method"], bug["route"]), (
                    f"seed {seed} fixed={fixed}: bug route {bug['route']} not registered"
                )
                for step in bug["repro"]:
                    assert _is_registered(registered, step["method"], step["path"]), (
                        f"seed {seed} fixed={fixed}: step {step['method']} {step['path']} not registered"
                    )
        assert _columns(_schema_of(texts[False])) == _columns(_schema_of(texts[True]))
        assert sorted(_registered(texts[False])) == sorted(_registered(texts[True]))


def test_ac3_no_placeholder_in_generated_manifest_text():
    """AC3 serialized manifest holds no placeholder and carries the names."""
    from apigen import manifest

    for seed in range(20):
        text = manifest.dumps(_manifest(seed))
        assert "@@" not in text
        assert '"names"' in text


def test_ac3_replacement_step_rejects_unknown_placeholder():
    """AC3 the replacement step raises ValueError naming the token for an unknown placeholder."""
    import pytest

    from apigen import render

    with pytest.raises(ValueError, match=r"@@zq_unknown@@|\bzq_unknown\b"):
        render.fill_names("value = @@zq_unknown@@\n", {})


# ------------------------------------------------------------------- AC4

def test_ac4_route_uniqueness_over_200_seeds():
    """AC4 unique (method, path) pairs, admin paths distinct and not shadowed by {id} routes, none equals /health."""
    admin_empty = ext_empty = 0
    for seed in SEEDS:
        m = _manifest(seed)
        names = _names_of(m)
        routes = m["routes"]
        pairs = [(r["method"], r["path"]) for r in routes]
        assert len(pairs) == len(set(pairs)), f"seed {seed}: repeated (method, path)"
        admin = [r for r in routes if r["kind"] == "admin"]
        others = [r for r in routes if r["kind"] != "admin"]
        assert len(admin) >= 2
        admin_paths = [r["path"] for r in admin]
        assert len(set(admin_paths)) == len(admin_paths), f"seed {seed}: admin paths repeat"
        clash = set(admin_paths) & {r["path"] for r in others}
        assert not clash, f"seed {seed}: admin path equals another route: {clash}"
        for a in admin:
            for r in others:
                if r["kind"] in ("get", "update", "delete") and r["method"] == a["method"]:
                    assert not _template_re(r["path"]).match(a["path"]), (
                        f"seed {seed}: {a['method']} {a['path']} matched by {r['path']}"
                    )
        fixed_routes = [r for r in others if r["kind"] in ("login", "me_get", "me_update")]
        for a in fixed_routes:
            for r in others:
                if r["kind"] in ("get", "update", "delete") and r["method"] == a["method"]:
                    assert not _template_re(r["path"]).match(a["path"]), (
                        f"seed {seed}: {a['kind']} {a['method']} {a['path']} matched by {r['path']}"
                    )
        ext, ap = names["ext_prefix"], names["admin_prefix"]
        by_kind = {r["kind"]: r["path"] for r in routes if r["kind"] != "admin"}
        assert by_kind["login"] == ext + names["login_path"]
        assert by_kind["me_get"] == ext + names["me_path"]
        assert m["auth"]["login_path"] == by_kind["login"]
        assert ext + ap + "/" + names["admin_users_leaf"] in admin_paths
        assert ext + ap + "/" + names["admin_summary_leaf"] in admin_paths
        for path in (by_kind["login"], by_kind["me_get"], *admin_paths):
            assert path != "/health", f"seed {seed}: route equals /health"
        if ap == "":
            admin_empty += 1
        if ext == "":
            ext_empty += 1
    assert admin_empty > 0, "no seed with an empty admin prefix in 0..199"
    assert ext_empty > 0, "no seed with an empty external prefix in 0..199"


# ------------------------------------------------------------------- AC5

def test_ac5_all_manifest_names_stay_under_25_percent_over_200_seeds():
    """AC5 every name (drawn values, repro keys, resource aliases; id excluded) is in at most 25 percent of seeds."""
    counter = collections.Counter()
    for seed in SEEDS:
        m = _manifest(seed)
        names = _names_of(m)
        found = {names[item] for item in ITEMS if names[item]}
        found |= _repro_keys(m)
        found |= _aliases(m)
        found.discard("id")
        for value in found:
            counter[value] += 1
    value, share = _max_share(counter)
    assert share <= 0.25, f"name {value!r} occurs in {share:.0%} of seeds"


# ------------------------------------------------------------------- AC6

def test_ac6_identifier_safety_over_200_seeds():
    """AC6 drawn fields are safe identifiers, SCHEMA runs on SQLite, main.py compiles, no leak words."""
    attrs = _basemodel_attrs()
    for seed in SEEDS:
        m = _manifest(seed)
        names = _names_of(m)
        plan = _plan(seed)
        drawn = [names[item] for item in FIELD_ITEMS]
        for name in drawn + sorted(_resource_field_names(plan)):
            assert name.isidentifier(), f"seed {seed}: {name!r} is not an identifier"
            assert not keyword.iskeyword(name), f"seed {seed}: {name!r} is a keyword"
            assert name not in attrs, f"seed {seed}: {name!r} is a BaseModel attribute"
        assert len(set(drawn)) == len(drawn), f"seed {seed}: drawn fields collide"
        reserved = {"id", "created_at", "display_name", "api_key", "token"} | _resource_field_names(plan)
        assert not (set(drawn) & reserved), f"seed {seed}: drawn field collides with fixed or resource name"
        for item in ITEMS:
            assert not _bad_name(names[item]), f"seed {seed}: {item}={names[item]!r} holds a forbidden word"
        main = _app(seed)["main.py"]
        compile(main, "main.py", "exec")
        columns = _columns(_schema_of(main))
        for item in ("login_user_field", "role_field", "password_hash_field"):
            assert names[item] in columns["users"]
        for res in plan["resources"]:
            cols = columns[res["table"]]
            assert names["owner_field"] in cols and names["internal_field"] in cols
            for f in res["fields"]:
                assert f["name"] in cols


# ------------------------------------------------------------------- AC7

def test_ac7_protocol_is_rest_and_build_names_takes_no_protocol(tmp_path):
    """AC7 manifest protocol is rest, build_names has no protocol parameter, --proto rest equals the default, --proto mixed is rejected."""
    mod = _names_module()
    params = list(inspect.signature(mod.build_names).parameters)
    assert params == ["seed", "domain_key"], params
    for seed in SEEDS:
        assert _manifest(seed).get("protocol") == "rest", f"seed {seed}: protocol"
    plain = support.run_cli("new", "--seed", "1", "--out", tmp_path / "plain")
    assert plain.returncode == 0, plain.stderr[-300:]
    r = support.run_cli("new", "--seed", "1", "--out", tmp_path / "x", "--proto", "rest")
    assert r.returncode == 0, f"rc={r.returncode} {r.stderr[-300:]}"
    assert support.tree_hash(tmp_path / "x") == support.tree_hash(tmp_path / "plain")
    r = support.run_cli("new", "--seed", "1", "--out", tmp_path / "y", "--proto", "MIXED")
    assert r.returncode == 2, f"rc={r.returncode}"
    assert r.stderr.strip()
    assert not (tmp_path / "y").exists()


# ------------------------------------------------------------------- AC8

def _check_seed(args):
    seed, base_dir = args
    d = base_dir / ("seed%d" % seed)
    errors = []
    g = support.gen(seed, d)
    if g.returncode != 0:
        return seed, ["gen rc=%d %s" % (g.returncode, g.stderr[-300:])]
    manifest = support.read_manifest(d)
    if "names" not in manifest or manifest.get("protocol") != "rest":
        errors.append("manifest lacks names or protocol")
    for fixed in (False, True):
        tag = "fixed" if fixed else "vuln"
        argv = ["check", d] + (["--fixed"] if fixed else [])
        r = support.run_cli(*argv)
        want = "NOT_CONFIRMED" if fixed else "CONFIRMED"
        if r.returncode != 0:
            errors.append("%s: rc=%d %s %s" % (tag, r.returncode, r.stdout[-300:], r.stderr[-200:]))
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        statuses = [ln.split()[-1] for ln in lines if BUG_LINE_RE.match(ln)]
        if len(statuses) != len(manifest["bugs"]) or any(s != want for s in statuses):
            errors.append("%s: statuses %s want %s" % (tag, statuses, want))
        if "MISMATCH" in r.stdout:
            errors.append("%s: mismatch reported" % tag)
    return seed, errors


def test_ac8_check_seeds_0_19_vulnerable_and_fixed(tmp_path):
    """AC8 apigen check on seeds 0..19: exit 0, all CONFIRMED, and with --fixed all NOT_CONFIRMED."""
    results = support.run_parallel(_check_seed, [(s, tmp_path) for s in range(20)], workers=4)
    failures = [(s, e) for s, e in results if e]
    assert not failures, "\n".join("seed %d: %s" % (s, e) for s, e in failures)
    assert len(results) == 20


def test_ac8_running_app_speaks_the_drawn_names(tmp_path):
    """AC8 a running application accepts the drawn login keys and serves the drawn profile path and role field."""
    for seed in range(4):
        d = tmp_path / ("s%d" % seed)
        r = support.gen(seed, d)
        assert r.returncode == 0, r.stderr[-300:]
        m = support.read_manifest(d)
        names = _names_of(m)
        admin = next(u for u in m["users"] if u["role"] == names["admin_role"])
        me_path = next(x["path"] for x in m["routes"] if x["kind"] == "me_get")
        data = tmp_path / ("data%d" % seed)
        data.mkdir()
        with support.AppProc(d / "app", data) as app:
            body = {
                names["login_user_field"]: admin["username"],
                names["login_password_field"]: admin["password"],
            }
            status, out = support.http("POST", app.base + m["auth"]["login_path"], json=body)
            assert status == 200 and isinstance(out, dict) and "token" in out, f"seed {seed}: login {status} {out}"
            headers = support.auth_headers(m, out["token"])
            status, me = support.http("GET", app.base + me_path, headers=headers)
            assert status == 200 and isinstance(me, dict), f"seed {seed}: me {status}"
            assert me.get(names["role_field"]) == names["admin_role"], f"seed {seed}: {me}"
            if (names["login_user_field"], names["login_password_field"]) != ("username", "password"):
                legacy = {"username": admin["username"], "password": admin["password"]}
                status, _ = support.http("POST", app.base + m["auth"]["login_path"], json=legacy)
                assert status != 200, f"seed {seed}: legacy login keys still accepted"
            if m["prefix"] + "/auth/me" != me_path:
                status, _ = support.http("GET", app.base + m["prefix"] + "/auth/me", headers=headers)
                assert status != 200, f"seed {seed}: legacy profile path still served"


# ------------------------------------------------------------------- AC9

class _NamedStub:
    def __init__(self, login_path, me_path, user_key, pass_key, usernames, me_body):
        self.seen = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                path = self.path.split("?")[0]
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = None
                outer.seen.append((self.command, path, body))
                if self.command == "GET" and path == "/health":
                    status, out = 200, {"status": "ok"}
                elif self.command == "POST" and path == login_path:
                    ok = (
                        isinstance(body, dict)
                        and set(body) == {user_key, pass_key}
                        and body.get(user_key) in usernames
                    )
                    status, out = (200, {"token": "stub-token-value"}) if ok else (500, {"detail": "boom"})
                elif self.command == "GET" and path == me_path:
                    status, out = 200, me_body
                else:
                    status, out = 500, {"detail": "boom"}
                data = json.dumps(out).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _serve

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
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


def _gen_manifest(tmp_path, seed=3):
    d = tmp_path / "t"
    r = support.gen(seed, d)
    assert r.returncode == 0, r.stderr[-300:]
    return d, support.read_manifest(d)


def _write_manifest(d, manifest):
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def _closed_url():
    return "http://127.0.0.1:%d" % support.free_port()


def _assert_usage_error(r):
    assert r.returncode == 2, f"rc={r.returncode} out={r.stdout[-300:]} err={r.stderr[-300:]}"
    assert r.stderr.strip(), "stderr empty"
    assert "Traceback" not in r.stderr, r.stderr[-500:]


def test_ac9_manifest_without_names_is_a_usage_error(tmp_path):
    """AC9 a manifest without names gives exit 2, a message and no traceback."""
    d, m = _gen_manifest(tmp_path)
    assert "names" in m, "generated manifest has no names"
    del m["names"]
    _write_manifest(d, m)
    r = support.run_cli("check", d, "--url", _closed_url(), "--wait", "1")
    _assert_usage_error(r)


def test_ac9_manifest_without_me_get_route_is_a_usage_error(tmp_path):
    """AC9 a manifest without the me_get route gives exit 2, a message and no traceback."""
    d, m = _gen_manifest(tmp_path)
    assert "names" in m, "generated manifest has no names"
    m["routes"] = [r for r in m["routes"] if r["kind"] != "me_get"]
    _write_manifest(d, m)
    r = support.run_cli("check", d, "--url", _closed_url(), "--wait", "1")
    _assert_usage_error(r)


def test_ac9_edited_names_are_used_by_the_checker(tmp_path):
    """AC9 a manifest with other login keys and profile path is judged with those names."""
    d, m = _gen_manifest(tmp_path)
    names = _names_of(m)
    names["login_user_field"] = "zq_user_key"
    names["login_password_field"] = "zq_pass_key"
    new_me = m["prefix"] + "/zq-profile"
    for route in m["routes"]:
        if route["kind"] == "me_get":
            route["path"] = new_me
    _write_manifest(d, m)
    usernames = {u["username"] for u in m["users"]}
    me_body = {"id": 1, names["role_field"]: names["user_role"]}
    with _NamedStub(m["auth"]["login_path"], new_me, "zq_user_key", "zq_pass_key", usernames, me_body) as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    assert r.returncode == 3, f"rc={r.returncode} out={r.stdout[-400:]} err={r.stderr[-300:]}"
    assert "Traceback" not in r.stderr
    logins = [b for (c, p, b) in stub.seen if c == "POST" and p == m["auth"]["login_path"]]
    assert any(isinstance(b, dict) and set(b) == {"zq_user_key", "zq_pass_key"} for b in logins), stub.seen[:5]
    assert any(c == "GET" and p == new_me for (c, p, _) in stub.seen), "profile path from the manifest not used"
    base = {"/health", m["auth"]["login_path"], new_me}
    assert any(p not in base for (_, p, _) in stub.seen), "check never reached the repro steps"
