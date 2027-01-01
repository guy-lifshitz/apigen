"""Generation checks for --proto mixed: one application, REST login plus either GraphQL or gRPC for the data."""
import ast
import collections
import functools
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import tokenize
from pathlib import Path

import pytest

import support

COMMON = ["bola", "mass_assignment", "data_exposure", "bfla", "no_rate_limit"]
DEPTH = "no_depth_limit"
PER_REQUEST = "rate_limit_per_request"
CHECK_SEEDS = [0, 1, 2, 3, 5, 6, 13, 14, 19, 21]
GRPC_DATA_SEEDS = {0, 1, 5, 14, 16, 19}
GQL_FILES = {"Dockerfile", "requirements.txt", "main.py", "seed_data.json"}
GRPC_FILES = GQL_FILES | {"protoschema.py", "service.proto"}
HEALTH_PATH = "/grpc.health.v1.Health/Check"
ENV_NAME_RE = re.compile(r"""(?:getenv\(\s*|environ(?:\.get)?\s*[\(\[]\s*)["']([^"']+)["']""")
DATA = support.REPO / "tests" / "data"
PINS_DIR = support.REPO / "apigen" / "pins"
MIXED_PINS = PINS_DIR / "app-requirements-mixed-grpc.txt"
MIXED_PINS_SHA = "85b7068de2dc9501daa35bca9d8b878134dec384bb75c07bee1b327df0141d03"


# ---------------------------------------------------------------- helpers


@functools.lru_cache(maxsize=None)
def _plan(seed, fixed=False, proto="rest"):
    from apigen import planner

    return planner.build_plan(seed, fixed, proto)


@functools.lru_cache(maxsize=None)
def _manifest(seed, fixed=False, proto="rest"):
    from apigen import manifest

    return manifest.build_manifest(_plan(seed, fixed, proto))


def _data(seed):
    return support.mixed_data(seed)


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


def _no_protocol(value):
    if isinstance(value, dict):
        return {k: _no_protocol(v) for k, v in value.items() if k != "protocol"}
    if isinstance(value, list):
        return [_no_protocol(v) for v in value]
    return value


def _tag(bug, protocol):
    out = dict(bug)
    out["protocol"] = protocol
    out["repro"] = [dict(s, protocol=protocol) for s in bug["repro"]]
    return out


class _LazyTrees:
    """Mapping (seed, fixed, proto) -> tree directory; a tree is generated on first access, inside the test."""

    def __init__(self, root):
        self.root = root
        self.cache = {}

    def __getitem__(self, key):
        if key not in self.cache:
            from apigen import generate

            seed, fixed, proto = key
            target = self.root / ("%s%d%s" % (proto, seed, "f" if fixed else "v"))
            generate.generate(seed, target, fixed=fixed, proto=proto)
            self.cache[key] = target
        return self.cache[key]


@pytest.fixture(scope="module")
def trees():
    with tempfile.TemporaryDirectory(prefix="apigen-mixedgen-") as d:
        yield _LazyTrees(Path(d))


def _parse_pins(path):
    out = {}
    current = None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)==([^\s\\]+)", line)
        if m:
            current = m.group(1).lower()
            out[current] = {"version": m.group(2), "hashes": set()}
        for h in re.findall(r"--hash=sha256:([0-9a-f]{64})", line):
            out[current]["hashes"].add(h)
    return out


# ------------------------------------------------------------ command line


@pytest.mark.parametrize("seed,fixed", [(2, False), (0, True), (3, False), (5, True)])
def test_proto_mixed_writes_manifest_and_app_files_with_summary_line(tmp_path, seed, fixed):
    """AC1: --proto mixed writes the manifest and the files of the data protocol; the summary line comes from the manifest."""
    out = tmp_path / "m"
    r = _cli_new(seed, out, fixed, proto="mixed")
    assert r.returncode == 0, r.stderr[-300:]
    m = support.read_manifest(out)
    assert m["protocol"] == "mixed"
    expected = GRPC_FILES if _data(seed) == "grpc" else GQL_FILES
    assert set(_files(out)) == {"manifest.json"} | {"app/" + f for f in expected}
    assert r.stdout == (
        "generated seed=%d domain=%s variant=%s routes=%d bugs=%d\n"
        % (seed, m["domain"], "fixed" if fixed else "vulnerable", len(m["routes"]), len(m["bugs"]))
    )


def test_both_kinds_of_data_protocol_are_generated(tmp_path):
    """AC1, AC4: seeds 0..5 give both a GraphQL and a gRPC mixed application."""
    kinds = set()
    for seed in range(6):
        out = tmp_path / ("s%d" % seed)
        r = _cli_new(seed, out, proto="mixed")
        assert r.returncode == 0, r.stderr[-300:]
        kinds.add("grpc" if (out / "app" / "service.proto").exists() else "graphql")
    assert kinds == {"graphql", "grpc"}


@pytest.mark.parametrize("value", ["MIXED", "Mixed", "", "hybrid"])
def test_other_proto_values_are_usage_errors_while_mixed_is_accepted(tmp_path, value):
    """AC1: other spellings give exit 2, a message on stderr and no output directory."""
    ok = _cli_new(3, tmp_path / "ok", proto="mixed")
    assert ok.returncode == 0, ok.stderr[-300:]
    out = tmp_path / "bad"
    r = _cli_new(3, out, proto=value)
    assert r.returncode == 2
    assert r.stderr.strip()
    assert "Traceback" not in r.stderr
    assert r.stdout == ""
    assert not out.exists()


def test_default_and_proto_rest_trees_are_identical_and_mixed_is_selectable(tmp_path):
    """AC1: no --proto and --proto rest write the same tree; --proto mixed writes another protocol."""
    for seed, fixed in ((3, False), (5, True)):
        a, b, c = tmp_path / ("a%d" % seed), tmp_path / ("b%d" % seed), tmp_path / ("c%d" % seed)
        ra = _cli_new(seed, a, fixed)
        rb = _cli_new(seed, b, fixed, proto="rest")
        rc = _cli_new(seed, c, fixed, proto="mixed")
        assert ra.returncode == 0 and rb.returncode == 0, (ra.stderr[-200:], rb.stderr[-200:])
        assert rc.returncode == 0, rc.stderr[-300:]
        assert ra.stdout == rb.stdout
        assert support.tree_hash(a) == support.tree_hash(b)
        assert support.read_manifest(c)["protocol"] == "mixed"
        assert support.tree_hash(c) != support.tree_hash(a)


_BLOCKED = (
    "import sys\n"
    "for _n in ('grpc', 'google', 'google.protobuf', 'strawberry'):\n"
    "    sys.modules[_n] = None\n"
    "import apigen.cli\n"
    "%s"
    "code = apigen.cli.main(%r)\n"
    "assert sys.modules['grpc'] is None and sys.modules['google.protobuf'] is None\n"
    "sys.exit(code)\n"
)


def test_new_works_for_all_protocols_when_grpc_protobuf_and_graphql_libraries_cannot_be_imported(tmp_path):
    """AC1: generation and the import of the package modules need none of the data libraries."""
    for proto, seed in (("rest", 4), ("graphql", 4), ("grpc", 4), ("mixed", 4), ("mixed", 0)):
        extra = ""
        if proto == "mixed":
            extra = "import apigen.mixed_plan, apigen.checker_mixed, apigen.protoschema\n"
        out = tmp_path / ("%s%d" % (proto, seed))
        args = ["new", "--seed", str(seed), "--out", str(out), "--proto", proto]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(support.REPO) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        r = subprocess.run(
            [sys.executable, "-c", _BLOCKED % (extra, args)],
            cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=120,
        )
        assert r.returncode == 0, (proto, seed, r.stderr[-400:])
        assert support.read_manifest(out)["protocol"] == proto


# ------------------------------------------------- earlier protocols frozen


def test_default_and_rest_output_match_reference(tmp_path):
    """AC2: control: seeds 0..11, both variants: rest, graphql and grpc trees still hash to the recorded values and the
    pins files and the base image file are unchanged."""
    from apigen import generate

    rest_ref = json.loads((DATA / "rest_reference.json").read_text(encoding="utf-8"))
    gql_ref = json.loads((DATA / "graphql_reference.json").read_text(encoding="utf-8"))
    grpc_ref = json.loads((DATA / "grpc_reference.json").read_text(encoding="utf-8"))
    bad = []
    for seed in range(12):
        for fixed in (False, True):
            key = "%d:%s" % (seed, "fixed" if fixed else "vuln")
            tag = "%d%s" % (seed, "f" if fixed else "v")
            generate.generate(seed, tmp_path / ("rest" + tag), fixed=fixed)
            generate.generate(seed, tmp_path / ("rest2" + tag), fixed=fixed, proto="rest")
            generate.generate(seed, tmp_path / ("gql" + tag), fixed=fixed, proto="graphql")
            generate.generate(seed, tmp_path / ("grpc" + tag), fixed=fixed, proto="grpc")
            for label, ref, name in (
                ("rest", rest_ref, "rest" + tag), ("rest-explicit", rest_ref, "rest2" + tag),
                ("graphql", gql_ref, "gql" + tag), ("grpc", grpc_ref, "grpc" + tag),
            ):
                if support.tree_hash(tmp_path / name) != ref["trees"][key]:
                    bad.append((label, key))
    assert not bad, bad[:5]
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    assert sha(PINS_DIR / "app-requirements.txt") == rest_ref["rest_pins_sha256"]
    assert sha(PINS_DIR / "app-requirements-graphql.txt") == gql_ref["graphql_pins_sha256"]
    assert sha(PINS_DIR / "app-requirements-grpc.txt") == grpc_ref["grpc_pins_sha256"]
    assert sha(PINS_DIR / "base-image.txt") == rest_ref["base_image_sha256"]


def test_earlier_protocol_trees_are_unchanged_after_a_mixed_tree_was_generated(tmp_path):
    """AC2: seeds 0..11, both variants: a mixed tree generated in the same process changes nothing for the others."""
    from apigen import generate

    rest_ref = json.loads((DATA / "rest_reference.json").read_text(encoding="utf-8"))
    gql_ref = json.loads((DATA / "graphql_reference.json").read_text(encoding="utf-8"))
    grpc_ref = json.loads((DATA / "grpc_reference.json").read_text(encoding="utf-8"))
    bad = []
    for seed in range(12):
        for fixed in (False, True):
            key = "%d:%s" % (seed, "fixed" if fixed else "vuln")
            tag = "%d%s" % (seed, "f" if fixed else "v")
            generate.generate(seed, tmp_path / ("mixed" + tag), fixed=fixed, proto="mixed")
            for label, ref, proto in (("rest", rest_ref, "rest"), ("graphql", gql_ref, "graphql"),
                                      ("grpc", grpc_ref, "grpc")):
                generate.generate(seed, tmp_path / (label + tag), fixed=fixed, proto=proto)
                if support.tree_hash(tmp_path / (label + tag)) != ref["trees"][key]:
                    bad.append((label, key))
    assert not bad, bad[:5]


# ------------------------------------------------------------- determinism


def _det_task(task):
    seed, fixed, run, base = task
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = str(run)
    env["TZ"] = ("UTC", "Asia/Tokyo")[run]
    cwd = base / ("cwd%d-%d%s" % (seed, run, "f" if fixed else "v"))
    cwd.mkdir(parents=True, exist_ok=True)
    out = base / ("out%d-%d%s" % (seed, run, "f" if fixed else "v"))
    r = _cli_new(seed, out, fixed, proto="mixed", env=env, cwd=cwd)
    if r.returncode != 0:
        return (seed, fixed, run, "rc=%d %s" % (r.returncode, r.stderr[-200:]), None)
    return (seed, fixed, run, support.tree_hash(out), support.read_manifest(out)["protocol"])


def test_mixed_trees_are_deterministic_across_processes(tmp_path):
    """AC3: seeds 2 and 16, both variants: two processes with other hash seed, cwd and TZ give identical trees."""
    tasks = [(s, f, run, tmp_path) for s in (2, 16) for f in (False, True) for run in (0, 1)]
    results = support.run_parallel(_det_task, tasks, workers=4)
    by_key = collections.defaultdict(dict)
    for seed, fixed, run, digest, proto in results:
        assert proto == "mixed", (seed, fixed, run, digest)
        by_key[(seed, fixed)][run] = digest
    assert len(by_key) == 4
    for key, runs in by_key.items():
        assert runs[0] == runs[1], key


# ----------------------------------------------------- choice of data protocol


def test_data_protocol_is_drawn_from_its_own_stream():
    """AC4: data_protocol is one of two values, follows the named stream, and covers every state on seeds 0..19."""
    from apigen import mixed_plan
    from apigen.prng import Stream

    got = {s: mixed_plan.data_protocol(s) for s in range(20)}
    assert set(got.values()) == {"graphql", "grpc"}
    for s, value in got.items():
        assert value == ("grpc" if Stream(s, "mixed:data").chance(1, 2) else "graphql"), s
    assert {s for s, v in got.items() if v == "grpc"} == GRPC_DATA_SEEDS
    gql_seeds = [s for s, v in got.items() if v == "graphql"]
    grpc_seeds = [s for s, v in got.items() if v == "grpc"]
    assert {_manifest(s, False, "graphql")["graphql"]["introspection"] for s in gql_seeds} == {True, False}
    assert {_manifest(s, False, "grpc")["grpc"]["reflection"] for s in grpc_seeds} == {True, False}
    for data, seeds in (("graphql", gql_seeds), ("grpc", grpc_seeds)):
        assert {_plan(s, False, "mixed")["auth"]["scheme"] for s in seeds} == {"jwt", "apikey"}, data
    for s in range(20):
        m = _manifest(s, False, "mixed")
        assert m["mixed"]["data"] == got[s]
        assert ("graphql" in m) == (got[s] == "graphql")
        assert ("grpc" in m) == (got[s] == "grpc")


# -------------------------------------------------------------- the plan


@pytest.mark.parametrize("seed", range(20))
def test_mixed_plan_drops_login_from_the_data_protocol_and_adds_rest_login(seed):
    """AC5: the plan names the REST login path, has no data login, and keeps the same planted details."""
    for fixed in (False, True):
        plan = _plan(seed, fixed, "mixed")
        data = _data(seed)
        full = plan["names"]["ext_prefix"] + plan["names"]["login_path"]
        assert plan["proto"] == "mixed"
        assert plan["mixed"] == {"data": data, "login_path": full}
        assert plan["auth"]["login_path"] == full
        assert plan["prefix"] == plan["names"]["ext_prefix"]
        assert ("graphql" in plan) == (data == "graphql")
        assert ("grpc" in plan) == (data == "grpc")
        base = _plan(seed, fixed, data)
        for key in ("seed", "variant", "domain", "names", "users", "resources", "admin_routes"):
            assert plan[key] == base[key], key
        register_path = plan["names"].get("register_path")
        registered = [r for r in plan["routes"] if r["kind"] == "register"]
        if register_path:
            want = {"method": "POST", "path": plan["prefix"] + register_path, "kind": "register",
                    "resource": None, "protocol": "rest"}
            assert registered == [want]
        else:
            assert registered == []
        if data == "graphql":
            g = plan["graphql"]
            assert "login_query" not in g
            assert "login" not in g["ops"]
            if register_path:
                words = [w.lower() for w in re.findall("[A-Za-z0-9]+", register_path)]
                field = words[0] + "".join(w[:1].upper() + w[1:] for w in words[1:])
                pending, flat = [g["ops"]], []
                while pending:
                    item = pending.pop()
                    if isinstance(item, dict):
                        pending.extend(item.values())
                    elif isinstance(item, list):
                        pending.extend(item)
                    else:
                        flat.append(item)
                assert field not in flat
            assert g["path"] == base["graphql"]["path"]
        else:
            msgs = {m["name"] for m in plan["grpc"]["messages"]}
            assert not ({"LoginRequest", "LoginReply"} & msgs)
            session = next(s for s in plan["grpc"]["services"] if s["name"] == "SessionService")
            base_session = next(s for s in base["grpc"]["services"] if s["name"] == "SessionService")
            assert [m["kind"] for m in session["methods"]] == ["me_get", "me_update"]
            assert [m for m in session["methods"]] == [
                m for m in base_session["methods"] if m["kind"] not in ("login", "register")
            ]


@pytest.mark.parametrize("seed", range(20))
def test_mixed_plan_classes_and_steps(seed):
    """AC5: common classes in order, the depth class only for GraphQL data, the login class as a REST step."""
    data = _data(seed)
    plan = _plan(seed, False, "mixed")
    base = _plan(seed, False, data)
    rest = _plan(seed, False, "rest")
    classes = [b["class"] for b in plan["bugs"]]
    common = [b["class"] for b in rest["bugs"]]
    assert classes[: len(common)] == common
    assert classes[len(common):] == ([DEPTH] if data == "graphql" else [])
    assert PER_REQUEST not in classes
    assert [b["id"] for b in plan["bugs"]] == ["B%d" % i for i in range(1, len(classes) + 1)]
    by_base = {b["class"]: b for b in base["bugs"]}
    for b in plan["bugs"]:
        if b["class"] == "no_rate_limit":
            route = plan["names"]["ext_prefix"] + plan["names"]["login_path"]
            step = _no_protocol(b["repro"][0])
            rest_step = _no_protocol(next(x for x in rest["bugs"] if x["class"] == "no_rate_limit")["repro"][0])
            assert b["route"] == route and b["method"] == "POST"
            assert step == rest_step
            assert step["path"] == route and step["repeat"] == 30 and step["expect"] == {"status_in": [401]}
            assert step["as"] is None
        elif b["class"] == DEPTH:
            if DEPTH in by_base:
                assert _no_protocol(dict(b, id="x")) == _no_protocol(dict(by_base[DEPTH], id="x"))
        else:
            assert _no_protocol(b) == _no_protocol(by_base[b["class"]]), b["class"]


# ------------------------------------------------------ same model everywhere


@pytest.mark.parametrize("seed", range(20))
def test_same_model_across_all_protocols(seed):
    """AC5: domain, names, users, seed objects and the seed data file are shared by rest, graphql, grpc and mixed."""
    from apigen import render, render_graphql, render_grpc

    data = _data(seed)
    ms = {p: _manifest(seed, False, p) for p in ("rest", "graphql", "grpc", "mixed")}
    for key in ("domain", "names", "users", "seed_objects", "seed"):
        for p in ("graphql", "grpc", "mixed"):
            assert ms[p][key] == ms["rest"][key], (p, key)
    mixed_plan_ = _plan(seed, False, "mixed")
    renderer = render_grpc if data == "grpc" else render_graphql
    seed_files = {
        "rest": render.render_app(_plan(seed, False, "rest"))["seed_data.json"],
        "mixed": renderer.render_app(mixed_plan_)["seed_data.json"],
    }
    assert seed_files["mixed"] == seed_files["rest"]
    mixed_bugs = {b["class"]: b for b in ms["mixed"]["bugs"]}
    for b in ms[data]["bugs"]:
        if b["class"] in COMMON and b["class"] != "no_rate_limit":
            assert _no_protocol(mixed_bugs[b["class"]]) == _no_protocol(b)
            assert mixed_bugs[b["class"]]["id"] == b["id"]
    for b in ms["rest"]["bugs"]:
        assert mixed_bugs[b["class"]]["id"] == b["id"]


# --------------------------------------------------------------- manifest


def _expected_manifest_parts(seed, fixed):
    data = _data(seed)
    rest = _manifest(seed, fixed, "rest")
    base = _manifest(seed, fixed, data)
    routes = [{"method": "GET", "path": "/health", "kind": "health", "resource": None, "protocol": "rest"}]
    login = next(r for r in rest["routes"] if r["kind"] == "login")
    routes.append(dict(login, protocol="rest"))
    if data == "grpc":
        routes.append({"method": "GRPC", "path": HEALTH_PATH, "kind": "health", "resource": None,
                       "protocol": "grpc"})
    for r in base["routes"]:
        if r["kind"] in ("login", "health", "register"):
            continue
        routes.append(dict(r, protocol=data))
    bugs = []
    n_common = len(rest["bugs"])
    for b in base["bugs"]:
        if b["class"] == PER_REQUEST:
            continue
        if b["class"] == "no_rate_limit":
            rb = next(x for x in rest["bugs"] if x["class"] == "no_rate_limit")
            bugs.append(_tag(rb, "rest"))
        elif b["class"] == DEPTH:
            continue
        else:
            bugs.append(_tag(b, data))
    if data == "graphql":
        # the depth class is always present for GraphQL data, whatever the single GraphQL plan of the seed has
        depth_in_base = next((b for b in base["bugs"] if b["class"] == DEPTH), None)
        if depth_in_base is not None:
            bugs.append(_tag(dict(depth_in_base, id="B%d" % (n_common + 1)), data))
        else:
            mixed_depth = [b for b in _manifest(seed, fixed, "mixed")["bugs"] if b["class"] == DEPTH]
            assert len(mixed_depth) == 1, "mixed manifest must carry exactly one %s bug" % DEPTH
            assert mixed_depth[0]["id"] == "B%d" % (n_common + 1)
            bugs.append(mixed_depth[0])
    return data, rest, base, routes, bugs


@pytest.mark.parametrize("seed", range(20))
def test_manifest_shape(seed):
    """AC6: keys, mixed block, data block, routes and bugs of the manifest, with protocol tags only where allowed."""
    for fixed in (False, True):
        data, rest, base, routes, bugs = _expected_manifest_parts(seed, fixed)
        m = _manifest(seed, fixed, "mixed")
        assert set(m) == {
            "schema", "seed", "variant", "domain", "protocol", "names", "auth", "prefix", "routes", "users",
            "seed_objects", "bugs", "mixed", data, "register",
        }
        assert m["protocol"] == "mixed"
        assert m["schema"] == 1
        assert m["prefix"] == rest["prefix"]
        assert m["auth"] == rest["auth"]
        assert m["mixed"] == {"data": data, "login_path": rest["auth"]["login_path"], "health_path": "/health"}
        if data == "graphql":
            want = {k: base["graphql"][k] for k in ("path", "introspection", "depth_limit", "me_query")}
        else:
            want = {k: base["grpc"][k] for k in ("package", "proto_file", "reflection", "me_method", "stream_method")}
        assert m[data] == want
        registered = [r for r in m["routes"] if r["kind"] == "register"]
        want_register = [dict(r, protocol="rest") for r in rest["routes"] if r["kind"] == "register"]
        assert registered == want_register
        assert len(registered) == (1 if rest["names"].get("register_path") else 0)
        assert [r for r in m["routes"] if r["kind"] != "register"] == routes
        assert [(b["id"], b["class"]) for b in m["bugs"]] == [(b["id"], b["class"]) for b in bugs]
        assert [{k: v for k, v in b.items() if k != "control"} for b in m["bugs"]] == [
            {k: v for k, v in b.items() if k != "control"} for b in bugs
        ]
        got_classes = [b["class"] for b in m["bugs"]]
        assert got_classes.count(DEPTH) == (1 if data == "graphql" else 0), got_classes
        assert PER_REQUEST not in got_classes
        loginless = json.dumps([m[data], m["routes"]])
        if data == "graphql":
            assert "login_query" not in loginless
        else:
            assert "login_method" not in loginless and "LoginRequest" not in loginless
        allowed = {()}
        allowed |= {("routes", i) for i in range(len(m["routes"]))}
        allowed |= {("bugs", i) for i in range(len(m["bugs"]))}
        allowed |= {("bugs", i, "repro", j) for i, b in enumerate(m["bugs"]) for j in range(len(b["repro"]))}
        found = set()

        def walk(node, path):
            if isinstance(node, dict):
                if "protocol" in node:
                    found.add(path)
                for k, v in node.items():
                    if k not in ("protocol", "control"):
                        walk(v, path + (k,))
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    walk(v, path + (i,))

        walk(m, ())
        assert found == allowed
        for r in m["routes"]:
            assert r["protocol"] in ("rest", data)
        if "no_rate_limit" in _plan(seed, fixed, "rest")["planted"]:
            e = next(b for b in m["bugs"] if b["class"] == "no_rate_limit")
            assert e["protocol"] == "rest" and "operation" not in e and e["route"] == m["mixed"]["login_path"]
        else:
            assert not [b for b in m["bugs"] if b["class"] == "no_rate_limit"]


def test_no_rate_limit_class_is_present_for_some_seeds_and_absent_for_others():
    """AC6 control: across seeds 0..19 the REST plan has the no_rate_limit class for some seeds and not for others."""
    flags = {"no_rate_limit" in _plan(s, False, "rest")["planted"] for s in range(20)}
    assert flags == {True, False}


@pytest.mark.parametrize("seed", range(20))
def test_vulnerable_and_fixed_manifests_differ_only_in_variant(seed):
    """AC7: the two manifests differ only in the variant, and the output is deterministic."""
    from apigen import manifest

    a = _manifest(seed, False, "mixed")
    b = _manifest(seed, True, "mixed")
    assert a["variant"] == "vulnerable" and b["variant"] == "fixed"
    assert dict(a, variant="x") == dict(b, variant="x")
    assert manifest.dumps(a) == manifest.dumps(manifest.build_manifest(_plan(seed, False, "mixed")))


# --------------------------------------------------------- fixed relation


def test_fixed_tree_differs_from_vulnerable_tree_only_in_the_main_file_and_changed_schema(trees):
    """AC7: seeds 0..19: the manifest differs only in variant; app files differ in main.py, and in the schema file
    exactly when the planted message shapes differ."""
    for seed in range(20):
        v, f = trees[(seed, False, "mixed")], trees[(seed, True, "mixed")]
        fv, ff = _files(v), _files(f)
        assert set(fv) == set(ff)
        changed = {rel for rel in fv if fv[rel].read_bytes() != ff[rel].read_bytes()}
        assert "app/main.py" in changed, seed
        assert "manifest.json" in changed
        allowed = {"app/main.py", "manifest.json"}
        if _data(seed) == "grpc":
            same = _plan(seed, False, "mixed")["grpc"]["messages"] == _plan(seed, True, "mixed")["grpc"]["messages"]
            if not same:
                allowed.add("app/service.proto")
            assert ("app/service.proto" in changed) == (not same), seed
        assert changed <= allowed, (seed, changed)
        mv, mf = support.read_manifest(v), support.read_manifest(f)
        assert dict(mv, variant="x") == dict(mf, variant="x")


# ---------------------------------------------------------------- schemas


def _strip_login(proto, login_name, register_name=None):
    text = re.sub(r"message Login(Request|Reply) \{[^}]*\}\n", "", proto)
    dropped = [login_name] + ([register_name] if register_name else [])
    lines = [
        ln for ln in text.splitlines()
        if not any(re.match(r"\s*rpc %s\(" % re.escape(name), ln) for name in dropped)
    ]
    return [ln for ln in lines if ln.strip()]


def _register_method_name(seed):
    """Pascal-case method name of the registration route of a seed, or None when it has none."""
    path = _plan(seed, False, "rest")["names"].get("register_path")
    if not path:
        return None
    return "".join(w[:1].upper() + w[1:] for w in re.findall("[a-z0-9]+", path.lower()))


@pytest.mark.parametrize("seed", sorted(GRPC_DATA_SEEDS))
def test_mixed_proto_is_the_grpc_proto_without_login(trees, seed):
    """AC8: the schema file of a mixed application is the gRPC one minus the login messages and rpc."""
    from apigen import protoschema

    for fixed in (False, True):
        mixed_proto = _text(trees[(seed, fixed, "mixed")] / "app" / "service.proto")
        grpc_proto = _text(trees[(seed, fixed, "grpc")] / "app" / "service.proto")
        login = _manifest(seed, fixed, "grpc")["grpc"]["login_method"].rsplit("/", 1)[1]
        assert "LoginRequest" not in mixed_proto and "LoginReply" not in mixed_proto
        assert "rpc %s(" % login not in mixed_proto
        register = _register_method_name(seed)
        if register:
            assert "rpc %s(" % register in grpc_proto
            assert "rpc %s(" % register not in mixed_proto
        assert [ln for ln in mixed_proto.splitlines() if ln.strip()] == _strip_login(grpc_proto, login, register)
        assert mixed_proto.endswith("\n") and "\n\n\n" not in mixed_proto
        model = protoschema.parse(mixed_proto)
        assert model
        mm = _manifest(seed, fixed, "mixed")["grpc"]
        assert "rpc %s(" % mm["me_method"].rsplit("/", 1)[1] in mixed_proto
        assert "service SessionService" in mixed_proto


def test_mixed_proto_compiles(trees, tmp_path):
    """AC8: seed 0 (gRPC data): the schema file compiles with the protocol compiler."""
    proto = trees[(0, False, "mixed")] / "app" / "service.proto"
    r = subprocess.run(
        [sys.executable, "-m", "grpc_tools.protoc", "-I", str(proto.parent),
         "--descriptor_set_out", str(tmp_path / "d.bin"), str(proto)],
        capture_output=True, text=True, timeout=120,
    )
    assert r.returncode == 0, r.stderr[-400:]


# ----------------------------------------------------------- dependencies


def test_mixed_requirements_and_docker_files(trees):
    """AC9: requirements, protoschema module and Dockerfile of both kinds of mixed application."""
    gql_seed = next(s for s in range(20) if _data(s) == "graphql")
    grpc_seed = next(s for s in range(20) if _data(s) == "grpc")
    gql_tree = trees[(gql_seed, False, "mixed")] / "app"
    grpc_tree = trees[(grpc_seed, False, "mixed")] / "app"
    ref_gql = trees[(gql_seed, False, "graphql")] / "app"
    ref_grpc = trees[(grpc_seed, False, "grpc")] / "app"
    assert (gql_tree / "requirements.txt").read_bytes() == (PINS_DIR / "app-requirements-graphql.txt").read_bytes()
    assert (gql_tree / "Dockerfile").read_bytes() == (ref_gql / "Dockerfile").read_bytes()
    assert (grpc_tree / "requirements.txt").read_bytes() == MIXED_PINS.read_bytes()
    assert hashlib.sha256(MIXED_PINS.read_bytes()).hexdigest() == MIXED_PINS_SHA
    assert (grpc_tree / "protoschema.py").read_bytes() == (support.REPO / "apigen" / "protoschema.py").read_bytes()
    rest_tree = trees[(grpc_seed, False, "rest")] / "app"
    assert (grpc_tree / "seed_data.json").read_bytes() == (rest_tree / "seed_data.json").read_bytes()

    got = _text(grpc_tree / "Dockerfile").splitlines()
    ref = _text(ref_grpc / "Dockerfile").splitlines()
    skip = ("EXPOSE", "CMD")
    assert [ln for ln in got if not ln.startswith(skip)] == [ln for ln in ref if not ln.startswith(skip)]
    assert [ln for ln in got if ln.startswith("EXPOSE")] == ["EXPOSE 8000 50051"]
    assert [ln for ln in got if ln.startswith("CMD")] == [
        'CMD ["python","main.py","--host","0.0.0.0","--port","8000","--grpc-port","50051"]'
    ]


def test_mixed_pins_are_the_union_of_the_rest_and_grpc_pins():
    """AC9: sorted union of package names; versions from the earlier files; hashes taken from the hashed files."""
    mixed = _parse_pins(MIXED_PINS)
    rest = _parse_pins(PINS_DIR / "app-requirements.txt")
    gql = _parse_pins(PINS_DIR / "app-requirements-graphql.txt")
    grpc = _parse_pins(PINS_DIR / "app-requirements-grpc.txt")
    assert list(mixed) == sorted(mixed)
    assert set(mixed) == set(rest) | set(grpc)
    for name, rec in mixed.items():
        assert rec["hashes"], name
        sources = [s[name] for s in (grpc, gql) if name in s]
        assert rec["version"] in {s["version"] for s in sources}, name
        assert rec["hashes"] <= set().union(*(s["hashes"] for s in sources)), name
        if name in rest:
            assert rec["version"] == rest[name]["version"], name
    dev = (support.REPO / "requirements-dev.txt").read_text(encoding="utf-8").lower().replace("_", "-")
    for name, rec in mixed.items():
        assert re.search(r"^%s==%s\b" % (re.escape(name), re.escape(rec["version"])), dev, re.M), name


# ---------------------------------------------------------------- leak scans


def test_no_leak_words_in_names_or_contents(trees):
    """AC14: seeds 0..19, both variants: the right file set and no leak-pattern match in any name or content."""
    for seed in range(20):
        want = GRPC_FILES if _data(seed) == "grpc" else GQL_FILES
        for fixed in (False, True):
            root = trees[(seed, fixed, "mixed")]
            files = [p for p in (root / "app").rglob("*") if p.is_file()]
            assert {p.name for p in files} == want, (seed, fixed)
            for p in files:
                rel = p.relative_to(root).as_posix()
                hit = support.LEAK_RE.search(rel) or support.LEAK_RE.search(_text(p))
                assert not hit, (seed, fixed, rel, hit.group(0) if hit else None)


def test_no_comment_tokens_and_only_the_data_dir_variable(trees):
    """AC14: seeds 0..19, both variants: no comments in Python files or the schema, and APP_DATA_DIR is the only variable."""
    for seed in range(20):
        for fixed in (False, True):
            app = trees[(seed, fixed, "mixed")] / "app"
            for p in sorted(app.glob("*.py")):
                text = _text(p)
                toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
                assert not [t for t in toks if t.type == tokenize.COMMENT], (seed, fixed, p.name)
            if (app / "service.proto").exists():
                proto = _text(app / "service.proto")
                assert "//" not in proto and "/*" not in proto and "#" not in proto
            assert set(ENV_NAME_RE.findall(_text(app / "main.py"))) == {"APP_DATA_DIR"}, (seed, fixed)
            envs = [ln.strip() for ln in _text(app / "Dockerfile").splitlines() if ln.strip().upper().startswith("ENV ")]
            assert envs
            for ln in envs:
                assert ln.split(None, 1)[1].startswith("APP_DATA_DIR="), (seed, fixed, ln)


def test_no_class_names_variant_words_or_build_tools_in_the_application(trees):
    """AC14: seeds 0..19, both variants: app files hold none of the class names and no build tool."""
    words = COMMON + [DEPTH, PER_REQUEST, "fixed", "vulnerable", "grpc_tools", "grpcio-tools"]
    for seed in range(20):
        for fixed in (False, True):
            root = trees[(seed, fixed, "mixed")]
            for p in (root / "app").rglob("*"):
                if p.is_file():
                    low = _text(p).lower()
                    for w in words:
                        assert w not in low, (seed, fixed, p.name, w)
            assert "grpc_tools" not in _text(root / "manifest.json").lower()


def test_denylist_absent_and_manifest_only_at_root(trees):
    """AC14: seeds 0..19, both variants: no denylist word in any name or content; no manifest file under app."""
    extra = support.extra_denylist()
    for seed in range(20):
        for fixed in (False, True):
            root = trees[(seed, fixed, "mixed")]
            assert (root / "manifest.json").is_file()
            for p in sorted(root.rglob("*")):
                rel = p.relative_to(root).as_posix()
                if rel.startswith("app/"):
                    assert not p.name.lower().startswith("manifest"), rel
                subjects = [("name", rel.lower())]
                if p.is_file():
                    subjects.append(("content", _text(p).lower()))
                for kind, low in subjects:
                    for w in support.DENYLIST5:
                        assert w not in low, (seed, fixed, rel, w)
                    for i, w in enumerate(extra, 1):
                        if w in low:
                            raise AssertionError("seed=%d fixed=%s path=%s %s hit extra entry #%d" % (seed, fixed, rel, kind, i))


# ---------------------------------------------------------- docs and CI files


def _section(text, word):
    lines = text.splitlines()
    start, level = None, 0
    for i, line in enumerate(lines):
        if line.startswith("#") and word in line.lower():
            start, level = i, len(line) - len(line.lstrip("#"))
            break
    assert start is not None, "no heading about " + word
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if lines[j].startswith("#") and (len(lines[j]) - len(lines[j].lstrip("#"))) <= level:
            end = j
            break
    return "\n".join(lines[start:end])


def test_readme_documents_mixed_and_ci_runs_the_docker_tests():
    """AC17: README names the four --proto values and has a mixed section; CI and the Docker tests are in place."""
    text = (support.REPO / "README.md").read_text(encoding="utf-8")
    lines = text.splitlines()
    assert any(
        "--proto" in ln and all(w in ln for w in ("rest", "graphql", "grpc", "mixed")) for ln in lines
    ), "no line names --proto with the four values"
    assert any(
        "apigen check" in ln and all(w in ln for w in ("rest", "graphql", "grpc", "mixed")) for ln in lines
    ) or re.search(r"check[^.\n]*rest[^.\n]*graphql[^.\n]*grpc[^.\n]*mixed", text), (
        "no sentence lists the protocols of check with mixed"
    )
    section = _section(text, "mixed")
    for topic in ("--grpc-port", "50051", "8000", "--grpc-url", DEPTH, PER_REQUEST, "NO_RESPONSE", "grpcio",
                  "/health", "protocol", "mixed"):
        assert topic in section, topic
    assert "token" in section.lower()

    ci = (support.REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "requirements-dev.txt" in ci
    assert "tests/test_docker.py" in ci
    assert "--ignore=tests/test_docker.py" in ci

    module = ast.parse((support.REPO / "tests" / "test_docker.py").read_text(encoding="utf-8"))
    funcs = {n.name: n for n in module.body if isinstance(n, ast.FunctionDef)}
    for wanted in (
        "test_mixed_graphql_docker_build_run_health_nonroot_and_no_leaks",
        "test_mixed_grpc_docker_build_run_health_nonroot_and_no_leaks",
    ):
        assert wanted in funcs
        calls = [c.func.id for c in ast.walk(funcs[wanted]) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)]
        assert "_run_docker_check" in calls


# --------------------------------------------------------------- control


def test_seed_list_covers():
    """AC12, AC15: control: the seeds used by the runtime and check tests cover every state the planted details can take."""
    data = {s: support.mixed_data(s) for s in CHECK_SEEDS}
    assert set(data.values()) == {"graphql", "grpc"}
    assert {_manifest(s, False, "grpc")["grpc"]["reflection"] for s in CHECK_SEEDS if data[s] == "grpc"} == {True, False}
    assert {
        _manifest(s, False, "graphql")["graphql"]["introspection"] for s in CHECK_SEEDS if data[s] == "graphql"
    } == {True, False}
    assert {_plan(s, False, "rest")["auth"]["scheme"] for s in CHECK_SEEDS} == {"jwt", "apikey"}
    planted = [_plan(s, False, "rest")["planted"] for s in CHECK_SEEDS]
    assert {p["mass_assignment"]["mode"] for p in planted if "mass_assignment" in p} == {"me", "create"}
    assert {p["data_exposure"]["target"] for p in planted if "data_exposure" in p} == {"me", "object"}
    assert any("no_rate_limit" in p for p in planted)
    assert any("bfla" in p for p in planted)
    resources = [r for s in CHECK_SEEDS for r in _plan(s, False, "rest")["resources"]]
    assert {bool(r["delete"]) for r in resources} == {True, False}
