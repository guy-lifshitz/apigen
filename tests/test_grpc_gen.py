"""Generation checks including AC15 (seed set coverage) and AC17 (docs, CI and docker test files). Other criteria covered here: AC1 CLI, AC2 frozen REST and GraphQL trees, AC3 determinism, AC4 same model, AC5 manifest and plan, AC6 fixed relation, AC7 the proto file is the source, AC8 dependencies, AC16 leaks."""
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
SEEDS = range(200)
CHECK_SEEDS = [0, 1, 5, 10, 12, 13, 15, 16, 17, 18]
APP_FILES = {
    "Dockerfile", "requirements.txt", "main.py", "protoschema.py", "service.proto", "seed_data.json",
}
MANIFEST_KEYS = {
    "schema", "seed", "variant", "domain", "protocol", "names", "auth", "prefix",
    "routes", "users", "seed_objects", "bugs", "grpc", "register",
}
GRPC_BLOCK_KEYS = {"package", "proto_file", "reflection", "login_method", "me_method", "stream_method"}
BUG_KEYS = {"id", "class", "route", "method", "repro"}
STEP_KEYS = {"as", "method", "path", "json", "repeat", "expect"}
ROUTE_KEYS = {"method", "path", "kind", "resource"}
HEALTH_PATH = "/grpc.health.v1.Health/Check"
ENV_NAME_RE = re.compile(
    r"""(?:getenv\(\s*|environ(?:\.get)?\s*[\(\[]\s*)["']([^"']+)["']"""
)
REFERENCE = support.REPO / "tests" / "data" / "rest_reference.json"
GQL_REFERENCE = support.REPO / "tests" / "data" / "graphql_reference.json"
PINS_DIR = support.REPO / "apigen" / "pins"
GRPC_PINS = PINS_DIR / "app-requirements-grpc.txt"
GQL_PINS = PINS_DIR / "app-requirements-graphql.txt"
REST_PINS = PINS_DIR / "app-requirements.txt"
GRPC_PACKAGE_NAMES = {
    "grpcio": "1.86.1",
    "grpcio-health-checking": "1.86.1",
    "grpcio-reflection": "1.86.1",
    "protobuf": "7.37.1",
    "typing-extensions": "4.16.0",
}
DEV_GRPC = {
    "grpcio": "1.86.1",
    "grpcio-health-checking": "1.86.1",
    "grpcio-reflection": "1.86.1",
    "grpcio-tools": "1.86.1",
    "protobuf": "7.37.1",
}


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
    return _manifest(seed, fixed, "grpc")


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


def _bytes(value):
    return value if isinstance(value, bytes) else value.encode("utf-8")


def _words(p):
    return [w.lower() for w in re.findall("[A-Za-z0-9]+", p)]


def _cap(w):
    return w[:1].upper() + w[1:]


def _pascal(ws):
    return "".join(_cap(w) for w in ws)


def _row_id(res, owner_id):
    return next(r for r in res["rows"] if r["owner_id"] == owner_id)["id"]


def _package(seed):
    from apigen import names
    from apigen.prng import Stream

    return names.pick(Stream(seed, "names:grpc_package"), names.GRPC_PACKAGES, set())


def _stream_index(seed):
    from apigen.prng import Stream

    return Stream(seed, "grpc:stream").below(len(_plan(seed)["resources"]))


def _reflection(seed):
    from apigen.prng import Stream

    return Stream(seed, "grpc:reflection").chance(1, 2)


def _scalar(kind):
    assert kind in ("int", "str"), kind
    return "int64" if kind == "int" else "string"


def _services(seed):
    """Expected services: (service, [(method, request, reply, streaming, kind, resource key)])."""
    plan = _plan(seed)
    n = plan["names"]
    stream_at = _stream_index(seed)
    login = _pascal(_words(n["login_path"]))
    me = _pascal(_words(n["me_path"]))
    out = [(
        "SessionService",
        [
            (login, "LoginRequest", "LoginReply", False, "login", None),
            (me, "Empty", "User", False, "me_get", None),
            ("Update" + me, "MePatch", "User", False, "me_update", None),
        ],
    )]
    alias_of = {}
    for index, res in enumerate(plan["resources"]):
        key = res["key"]
        a = _pascal(_words(res["alias"]))
        r = _pascal(_words(key))
        alias_of[key] = res["alias"]
        methods = [
            ("List" + a, "Empty", r + "List", False, "list", key),
            ("Get" + a, "IdRequest", r, False, "get", key),
            ("Create" + a, r + "Create", r, False, "create", key),
            ("Update" + a, r + "Update", r, False, "update", key),
        ]
        if res["delete"]:
            methods.append(("Delete" + a, "IdRequest", "DeleteReply", False, "delete", key))
        if index == stream_at:
            methods.append(("Stream" + a, "Empty", r, True, "stream", key))
        out.append((a + "Service", methods))
    ap = _words(n["admin_prefix"])
    admin = [
        (_pascal(ap + [n["admin_users_leaf"]]), "Empty", "UserList", False, "admin", None),
        (_pascal(ap + [n["admin_summary_leaf"]]), "Empty", "Summary", False, "admin", None),
    ]
    for item in plan["admin_routes"][2:]:
        name = _pascal(ap + _words(alias_of[item["resource"]]) + [n["admin_recount_leaf"]])
        admin.append((name, "Empty", "RecountReply", False, "admin", item["resource"]))
    out.append(("AdminService", admin))
    return out


def _register_name(seed):
    """Method name of the registration route, or None when the seed has no registration."""
    path = _plan(seed)["names"].get("register_path")
    return _pascal(_words(path)) if path else None


def _drop_register_method(services, seed):
    """The services without the registration method; it must be in SessionService exactly when the seed has one."""
    name = _register_name(seed)
    found = 0
    out = []
    for service, methods in services:
        kept = []
        for method in methods:
            if name is not None and service == "SessionService" and method == (name, "LoginRequest", "User", False):
                found += 1
            else:
                kept.append(method)
        out.append((service, kept))
    assert found == (0 if name is None else 1), (seed, name, found)
    return out


def _drop_register_route(routes, seed):
    """The routes without the registration entry; one entry of kind register exactly when the seed has one."""
    name = _register_name(seed)
    entries = [r for r in routes if r["kind"] == "register"]
    if name is None:
        assert entries == [], seed
    else:
        want = {
            "method": "GRPC", "path": "/%s.SessionService/%s" % (_package(seed), name),
            "kind": "register", "resource": None,
        }
        assert entries == [want], (seed, entries)
    return [r for r in routes if r["kind"] != "register"]


def _paths(seed):
    """Map (kind, resource) to the full method path, plus the admin paths in order."""
    pkg = _package(seed)
    table, admin = {}, []
    for service, methods in _services(seed):
        for name, _req, _rep, _st, kind, res in methods:
            path = "/%s.%s/%s" % (pkg, service, name)
            if kind == "admin":
                admin.append(path)
            else:
                table[(kind, res)] = path
    return table, admin


def _expected_routes(seed):
    pkg = _package(seed)
    routes = [{"method": "GRPC", "path": HEALTH_PATH, "kind": "health", "resource": None}]
    for service, methods in _services(seed):
        for name, _req, _rep, _st, kind, res in methods:
            routes.append({
                "method": "GRPC", "path": "/%s.%s/%s" % (pkg, service, name),
                "kind": kind, "resource": res,
            })
    return routes


def _expected_messages(seed, fixed):
    """Expected messages as a list of (name, [(field, number, type, label)])."""
    plan = _plan(seed)
    n = plan["names"]
    planted = {} if fixed else plan["planted"]
    me_hash = planted.get("data_exposure", {}).get("target") == "me"
    me_role = planted.get("mass_assignment", {}).get("mode") == "me"
    out = [
        ("Empty", []),
        ("IdRequest", [("id", 1, "int64", "")]),
        ("DeleteReply", [("id", 1, "int64", "")]),
        ("LoginRequest", [(n["login_user_field"], 1, "string", ""), (n["login_password_field"], 2, "string", "")]),
        ("LoginReply", [("token", 1, "string", "")]),
    ]
    user = [
        ("id", 1, "int64", ""),
        (n["login_user_field"], 2, "string", ""),
        (n["role_field"], 3, "string", ""),
        ("display_name", 4, "string", ""),
    ]
    if me_hash:
        user.append((n["password_hash_field"], 5, "string", ""))
    out.append(("User", user))
    patch = [("display_name", 1, "string", "optional")]
    if me_role:
        patch.append((n["role_field"], 2, "string", "optional"))
    out.append(("MePatch", patch))
    out.append(("UserList", [("items", 1, "User", "repeated")]))
    summary = [("users", 1, "int64", "")]
    for pos, res in enumerate(plan["resources"], 2):
        summary.append((res["key"], pos, "int64", ""))
    out.append(("Summary", summary))
    out.append(("RecountReply", [("resource", 1, "string", ""), ("count", 2, "int64", "")]))
    for res in plan["resources"]:
        key = res["key"]
        r = _pascal(_words(key))
        row = [
            ("id", 1, "int64", ""), (n["owner_field"], 2, "int64", ""), ("created_at", 3, "string", ""),
        ]
        for pos, f in enumerate(res["fields"], 4):
            row.append((f["name"], pos, _scalar(f["type"]), ""))
        if planted.get("data_exposure", {}).get("resource") == key:
            row.append((n["internal_field"], len(row) + 1, "string", ""))
        out.append((r, row))
        out.append((r + "List", [("items", 1, r, "repeated")]))
        create = [(f["name"], pos, _scalar(f["type"]), "") for pos, f in enumerate(res["fields"], 1)]
        if planted.get("mass_assignment", {}).get("resource") == key:
            create.append((n["owner_field"], len(create) + 1, "int64", "optional"))
        out.append((r + "Create", create))
        out.append((r + "Patch", [
            (f["name"], pos, _scalar(f["type"]), "optional") for pos, f in enumerate(res["fields"], 1)
        ]))
        out.append((r + "Update", [("id", 1, "int64", ""), ("patch", 2, r + "Patch", "")]))
    return out


def _read_proto(text):
    """Small reader of the generated subset, independent of the code under test."""
    assert text.endswith("\n") and not text.endswith("\n\n"), "final newline"
    lines = text.split("\n")[:-1]
    out = {"syntax": None, "package": None, "messages": [], "services": []}
    block = None
    for i, line in enumerate(lines):
        if not line.strip():
            assert block is None
            continue
        if block is None:
            if line == 'syntax = "proto3";':
                out["syntax"] = "proto3"
                continue
            m = re.fullmatch(r"package ([a-z0-9.]+);", line)
            if m:
                out["package"] = m.group(1)
                continue
            m = re.fullmatch(r"message (\w+) \{\}", line)
            if m:
                out["messages"].append((m.group(1), []))
            else:
                m = re.fullmatch(r"message (\w+) \{", line)
                if m:
                    out["messages"].append((m.group(1), []))
                    block = "message"
                    continue
                m = re.fullmatch(r"service (\w+) \{", line)
                assert m, "unexpected line %r" % line
                out["services"].append((m.group(1), []))
                raws = []
                block = "service"
                continue
        elif line == "}":
            if block == "service":
                names = {r[0] for r in out["services"][-1][1]}
                for rline, raw_req, req, raw_rep, rep in raws:
                    for raw, bare in ((raw_req, req), (raw_rep, rep)):
                        if bare in names:
                            assert raw == "." + out["package"] + "." + bare, "qualified prefix: %r" % rline
                        else:
                            assert raw == bare, "bare name expected: %r" % rline
            block = None
        elif block == "message":
            m = re.fullmatch(r"  (optional |repeated )?(\w+) (\w+) = (\d+);", line)
            assert m, "unexpected field line %r" % line
            out["messages"][-1][1].append(
                (m.group(3), int(m.group(4)), m.group(2), (m.group(1) or "").strip())
            )
        else:
            ref = r"(\.?(?:\w+\.)*\w+)"
            m = re.fullmatch(r"  rpc (\w+)\(" + ref + r"\) returns \((stream )?" + ref + r"\);", line)
            assert m, "unexpected rpc line %r" % line
            method, raw_req, raw_rep = m.group(1), m.group(2), m.group(4)
            req, rep = raw_req.split(".")[-1], raw_rep.split(".")[-1]
            raws.append((line, raw_req, req, raw_rep, rep))
            out["services"][-1][1].append((method, req, rep, bool(m.group(3))))
        if line == "}" or line.endswith("{}"):
            assert i == len(lines) - 1 or lines[i + 1] == "", "blank line after a block"
    assert block is None
    assert "\n\n\n" not in text
    return out


def _expected_proto_view(seed, fixed):
    return {
        "syntax": "proto3",
        "package": _package(seed),
        "messages": _expected_messages(seed, fixed),
        "services": [
            (service, [(m, req, rep, st) for m, req, rep, st, _k, _r in methods])
            for service, methods in _services(seed)
        ],
    }


def _expected_bugs(seed):
    plan = _plan(seed)
    n = plan["names"]
    users = plan["users"]
    u1, u2, u3 = users[1], users[2], users[3]
    res_by_key = {r["key"]: r for r in plan["resources"]}
    table, admin = _paths(seed)
    from apigen.prng import Stream

    out = []
    for bug in _manifest(seed)["bugs"]:
        cls = bug["class"]
        info = plan["planted"][cls]
        owner, role = n["owner_field"], n["role_field"]
        if cls == "bola":
            res = res_by_key[info["resource"]]
            path = table[("get", info["resource"])]
            step = (u1["username"], path, {"id": _row_id(res, u2["id"])}, 1,
                    {"code": "OK", "json_eq": {owner: u2["id"]}})
        elif cls == "mass_assignment" and info["mode"] == "me":
            path = table[("me_update", None)]
            step = (u3["username"], path, {role: n["admin_role"]}, 1,
                    {"code": "OK", "json_eq": {role: n["admin_role"]}})
        elif cls == "mass_assignment":
            res = res_by_key[info["resource"]]
            path = table[("create", info["resource"])]
            body = {f["name"]: f["values"][0] for f in res["fields"]}
            body[owner] = u2["id"]
            step = (u3["username"], path, body, 1, {"code": "OK", "json_eq": {owner: u2["id"]}})
        elif cls == "data_exposure" and info["target"] == "me":
            path = table[("me_get", None)]
            step = (u1["username"], path, {}, 1,
                    {"code": "OK", "json_has_keys": [n["password_hash_field"]]})
        elif cls == "data_exposure":
            res = res_by_key[info["resource"]]
            path = table[("get", info["resource"])]
            step = (u1["username"], path, {"id": _row_id(res, u1["id"])}, 1,
                    {"code": "OK", "json_has_keys": [n["internal_field"]]})
        elif cls == "bfla":
            path = admin[info["index"]]
            step = (u2["username"], path, {}, 1, {"code": "OK"})
        else:
            assert cls == "no_rate_limit"
            path = table[("login", None)]
            name = "nobody-" + Stream(seed, "bug:no_rate_limit:name").hex(8)
            step = (None, path, {n["login_user_field"]: name, n["login_password_field"]: "x"}, 30,
                    {"code": "UNAUTHENTICATED"})
        who, spath, payload, repeat, expect = step
        out.append({
            "id": bug["id"], "class": cls, "route": path, "method": "GRPC",
            "repro": [{
                "as": who, "method": "GRPC", "path": spath, "json": payload,
                "repeat": repeat, "expect": expect,
            }],
        })
    return out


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
            generate.generate(seed, target, fixed=fixed, proto="grpc")
            self.cache[key] = target
        return self.cache[key]


@pytest.fixture(scope="module")
def grpc_trees():
    with tempfile.TemporaryDirectory(prefix="apigen-grpcgen-") as d:
        yield _LazyTrees(Path(d))


# ------------------------------------------------------------ command line


def test_default_and_proto_rest_trees_are_identical_and_grpc_is_selectable(tmp_path):
    """seeds 3 and 5: no --proto and --proto rest write the same tree; --proto grpc writes another protocol."""
    for seed, fixed in ((3, False), (5, True)):
        a, b, c = tmp_path / ("a%d" % seed), tmp_path / ("b%d" % seed), tmp_path / ("c%d" % seed)
        ra = _cli_new(seed, a, fixed)
        rb = _cli_new(seed, b, fixed, proto="rest")
        rc = _cli_new(seed, c, fixed, proto="grpc")
        assert ra.returncode == 0, ra.stderr[-300:]
        assert rb.returncode == 0, rb.stderr[-300:]
        assert rc.returncode == 0, rc.stderr[-300:]
        assert ra.stdout == rb.stdout
        assert support.tree_hash(a) == support.tree_hash(b)
        assert support.read_manifest(b)["protocol"] == "rest"
        assert support.read_manifest(c)["protocol"] == "grpc"
        assert support.tree_hash(c) != support.tree_hash(a)


def test_proto_grpc_writes_manifest_and_six_app_files_with_summary_line(tmp_path):
    """seeds 3 and 4 with --proto grpc: exact file set, protocol grpc, summary line from the manifest."""
    for seed, fixed in ((3, False), (4, True)):
        out = tmp_path / ("g%d" % seed)
        r = _cli_new(seed, out, fixed, proto="grpc")
        assert r.returncode == 0, r.stderr[-300:]
        assert set(_files(out)) == {"manifest.json"} | {"app/" + f for f in APP_FILES}
        m = support.read_manifest(out)
        assert m["protocol"] == "grpc"
        assert r.stdout == (
            "generated seed=%d domain=%s variant=%s routes=%d bugs=%d\n"
            % (seed, m["domain"], "fixed" if fixed else "vulnerable", len(m["routes"]), len(m["bugs"]))
        )
        assert re.fullmatch(
            r"generated seed=\d+ domain=\w+ variant=(vulnerable|fixed) routes=\d+ bugs=\d+\n", r.stdout
        )


@pytest.mark.parametrize("value", ["GRPC", "MIXED", "REST", ""], ids=["grpc_upper", "mixed", "rest_upper", "empty"])
def test_other_proto_values_are_usage_errors_while_grpc_is_accepted(tmp_path, value):
    """GRPC, mixed, REST and the empty value give exit 2, a message on stderr and no output directory."""
    ok = _cli_new(3, tmp_path / "ok", proto="grpc")
    assert ok.returncode == 0, ok.stderr[-300:]
    out = tmp_path / "bad"
    r = _cli_new(3, out, proto=value)
    assert r.returncode == 2, "rc=%d out=%s" % (r.returncode, r.stdout[-200:])
    assert r.stderr.strip()
    assert "Traceback" not in r.stderr
    assert r.stdout == ""
    assert not out.exists()


_BLOCKED = (
    "import sys\n"
    "for _n in ('grpc', 'google', 'google.protobuf'):\n"
    "    sys.modules[_n] = None\n"
    "import apigen.cli\n"
    "%s"
    "code = apigen.cli.main(%r)\n"
    "assert sys.modules['grpc'] is None and sys.modules['google.protobuf'] is None\n"
    "sys.exit(code)\n"
)


def test_new_works_for_all_protocols_when_grpc_and_protobuf_cannot_be_imported(tmp_path):
    """apigen new and the import of the package modules need neither grpc nor protobuf."""
    for proto in ("rest", "graphql", "grpc"):
        extra = ""
        if proto == "grpc":
            extra = "import apigen.grpc_plan, apigen.protoschema, apigen.render_grpc\n"
        out = tmp_path / proto
        args = ["new", "--seed", "4", "--out", str(out), "--proto", proto]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(support.REPO) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        r = subprocess.run(
            [sys.executable, "-c", _BLOCKED % (extra, args)],
            cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=120,
        )
        assert r.returncode == 0, (proto, r.stderr[-400:])
        assert support.read_manifest(out)["protocol"] == proto


# ------------------------------------------------- earlier protocols frozen


def test_rest_and_graphql_trees_equal_references_after_grpc_generation(tmp_path):
    """seeds 0..11, both variants: after a grpc tree was generated in the same process, rest and graphql trees
    still hash to the recorded values; the pins files and the base image file are unchanged."""
    from apigen import generate

    rest_ref = json.loads(REFERENCE.read_text(encoding="utf-8"))
    gql_ref = json.loads(GQL_REFERENCE.read_text(encoding="utf-8"))
    assert len(rest_ref["trees"]) == 24 and len(gql_ref["trees"]) == 24
    bad = []
    for seed in range(12):
        for fixed in (False, True):
            key = "%d:%s" % (seed, "fixed" if fixed else "vuln")
            tag = "%d%s" % (seed, "f" if fixed else "v")
            generate.generate(seed, tmp_path / ("grpc" + tag), fixed=fixed, proto="grpc")
            generate.generate(seed, tmp_path / ("rest" + tag), fixed=fixed)
            generate.generate(seed, tmp_path / ("rest2" + tag), fixed=fixed, proto="rest")
            generate.generate(seed, tmp_path / ("gql" + tag), fixed=fixed, proto="graphql")
            if support.tree_hash(tmp_path / ("rest" + tag)) != rest_ref["trees"][key]:
                bad.append(("rest", key))
            if support.tree_hash(tmp_path / ("rest2" + tag)) != rest_ref["trees"][key]:
                bad.append(("rest-explicit", key))
            if support.tree_hash(tmp_path / ("gql" + tag)) != gql_ref["trees"][key]:
                bad.append(("graphql", key))
    assert not bad, bad[:5]
    assert hashlib.sha256(GQL_PINS.read_bytes()).hexdigest() == gql_ref["graphql_pins_sha256"]
    assert hashlib.sha256(REST_PINS.read_bytes()).hexdigest() == rest_ref["rest_pins_sha256"]
    base = PINS_DIR / "base-image.txt"
    assert hashlib.sha256(base.read_bytes()).hexdigest() == rest_ref["base_image_sha256"]


# ------------------------------------------------------------- determinism


def _det_task(task):
    seed, fixed, run, base = task
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = str(run)
    env["TZ"] = ("UTC", "Asia/Tokyo")[run]
    cwd = base / ("cwd%d-%d%s" % (seed, run, "f" if fixed else "v"))
    cwd.mkdir(parents=True, exist_ok=True)
    out = base / ("out%d-%d%s" % (seed, run, "f" if fixed else "v"))
    r = _cli_new(seed, out, fixed, proto="grpc", env=env, cwd=cwd)
    if r.returncode != 0:
        return (seed, fixed, run, "rc=%d %s" % (r.returncode, r.stderr[-200:]), None)
    return (seed, fixed, run, support.tree_hash(out), support.read_manifest(out)["protocol"])


def test_grpc_trees_are_deterministic_across_processes(tmp_path):
    """seeds 3 and 16, both variants: two processes with other hash seed, cwd and TZ give identical trees."""
    tasks = [(s, f, run, tmp_path) for s in (3, 16) for f in (False, True) for run in (0, 1)]
    results = support.run_parallel(_det_task, tasks, workers=4)
    by_key = collections.defaultdict(dict)
    for seed, fixed, run, digest, proto in results:
        assert proto == "grpc", (seed, fixed, run, digest)
        by_key[(seed, fixed)][run] = digest
    assert len(by_key) == 4
    for key, runs in by_key.items():
        assert set(runs) == {0, 1}
        assert runs[0] == runs[1], key


# --------------------------------------------------------------- same model


def test_same_model_across_the_three_protocols_seeds_0_19():
    """seeds 0..19: the three protocols share domain, names, users, seed objects, resources and the common bugs."""
    for seed in range(20):
        rm, qm, gm = _manifest(seed), _manifest(seed, False, "graphql"), _gm(seed)
        for key in ("domain", "names", "users", "seed_objects"):
            assert gm[key] == rm[key] == qm[key], (seed, key)
        rp, gp = _plan(seed), _plan(seed, False, "grpc")
        assert gp["proto"] == "grpc" and isinstance(gp["grpc"], dict), seed
        assert [(r["key"], r["alias"], r["rows"], r["delete"]) for r in gp["resources"]] == [
            (r["key"], r["alias"], r["rows"], r["delete"]) for r in rp["resources"]
        ], seed
        assert gp["users"] == rp["users"] and gp["names"] == rp["names"], seed
        assert gp["planted"] == rp["planted"], seed
        assert gm["protocol"] == "grpc" and rm["protocol"] == "rest"
        assert [(b["id"], b["class"]) for b in gm["bugs"]] == [(b["id"], b["class"]) for b in rm["bugs"]], seed
        assert {b["class"] for b in gm["bugs"]} <= set(COMMON), seed
        assert len(gm["bugs"]) >= 3
        rest_routes = {(r["method"], r["path"]): r for r in rm["routes"]}
        grpc_routes = {r["path"]: r for r in gm["routes"]}
        for rb, gb in zip(rm["bugs"], gm["bugs"]):
            rr = rest_routes[(rb["method"], rb["route"])]
            gr = grpc_routes[gb["route"]]
            assert (gr["kind"], gr["resource"]) == (rr["kind"], rr["resource"]), (seed, rb["id"])


def test_seed_data_bytes_equal_the_rest_bytes_and_protoschema_is_the_package_module():
    """seeds 0..19, both variants: app seed_data.json equals the REST bytes; app protoschema.py is the module file."""
    from apigen import render, render_grpc

    module = (support.REPO / "apigen" / "protoschema.py").read_bytes()
    for seed in range(20):
        for fixed in (False, True):
            rest = render.render_app(_plan(seed, fixed))
            grpc = render_grpc.render_app(_plan(seed, fixed, "grpc"))
            assert set(grpc) == APP_FILES, (seed, fixed, set(grpc))
            assert _bytes(grpc["seed_data.json"]) == _bytes(rest["seed_data.json"]), (seed, fixed)
            assert _bytes(grpc["protoschema.py"]) == module, (seed, fixed)


# ---------------------------------------------------------- manifest and plan


def test_package_pool_and_spread_over_200_seeds():
    """seeds 0..199: the pool has at least 8 two-part lowercase names, all used, none in more than a quarter."""
    from apigen import names

    pool = list(names.GRPC_PACKAGES)
    assert len(pool) >= 8 and len(set(pool)) == len(pool)
    for p in pool:
        assert re.fullmatch(r"[a-z][a-z0-9]*\.[a-z][a-z0-9]*", p), p
        assert not p.startswith(("grpc", "google")), p
        for bad in ("admin", "vuln", "secure"):
            assert bad not in p, p
    counter = collections.Counter()
    for seed in SEEDS:
        p = names.grpc_package(seed)
        assert p == _package(seed), seed
        assert p in pool
        counter[p] += 1
    assert set(counter) == set(pool), set(pool) - set(counter)
    assert max(counter.values()) / 200 <= 0.25, counter.most_common(2)
    assert "grpc_package" not in names.build_names(0, "clinic")


def test_reflection_and_streaming_resource_follow_their_streams():
    """seeds 0..199: reflection and the streaming resource come from their named streams; both states in 0..19."""
    seen = collections.Counter()
    for seed in SEEDS:
        m = _gm(seed)
        assert m["grpc"]["reflection"] is _reflection(seed), seed
        stream_key = _plan(seed)["resources"][_stream_index(seed)]["key"]
        streams = [r for r in m["routes"] if r["kind"] == "stream"]
        assert [r["resource"] for r in streams] == [stream_key], seed
        if seed < 20:
            seen[m["grpc"]["reflection"]] += 1
    assert seen[True] >= 6 and seen[False] >= 6, seen


def test_manifest_shape_seeds_0_19():
    """seeds 0..19, both variants: top level keys, auth, prefix, grpc block and route entries."""
    for seed in range(20):
        for fixed in (False, True):
            m = _gm(seed, fixed)
            tag = (seed, fixed)
            assert set(m) == MANIFEST_KEYS, (tag, set(m) ^ MANIFEST_KEYS)
            assert m["schema"] == 1 and m["seed"] == seed
            assert m["variant"] == ("fixed" if fixed else "vulnerable")
            assert m["protocol"] == "grpc"
            g = m["grpc"]
            table, _admin = _paths(seed)
            assert set(g) == GRPC_BLOCK_KEYS, tag
            assert g["package"] == _package(seed)
            assert g["proto_file"] == "app/service.proto"
            assert g["reflection"] in (True, False)
            assert g["login_method"] == table[("login", None)]
            assert g["me_method"] == table[("me_get", None)]
            stream_key = _plan(seed)["resources"][_stream_index(seed)]["key"]
            assert g["stream_method"] == table[("stream", stream_key)]
            assert set(m["auth"]) == {"scheme", "login_path"}
            assert m["auth"]["login_path"] == g["login_method"]
            assert m["auth"]["scheme"] == _manifest(seed)["auth"]["scheme"]
            assert m["prefix"] == ""
            assert m["users"] == _manifest(seed)["users"]
            for r in m["routes"]:
                assert set(r) == ROUTE_KEYS, (tag, r)
                assert r["method"] == "GRPC", (tag, r)
            assert m["routes"][0] == {"method": "GRPC", "path": HEALTH_PATH, "kind": "health", "resource": None}
            assert [r["kind"] for r in m["routes"]].count("health") == 1
            rest_paths = {r["path"] for r in _manifest(seed)["routes"]}
            assert not rest_paths & {r["path"] for r in m["routes"]}, tag
            by_kind = {k: [r for r in m["routes"] if r["kind"] == k] for k in ("login", "me_get", "stream")}
            assert [r["path"] for r in by_kind["login"]] == [g["login_method"]]
            assert [r["path"] for r in by_kind["me_get"]] == [g["me_method"]]
            assert [r["path"] for r in by_kind["stream"]] == [g["stream_method"]]


def test_routes_and_method_names_equal_the_naming_table_over_200_seeds():
    """seeds 0..199: the manifest routes equal the table (names, order, kinds, resources); names are unique."""
    total = 0
    for seed in SEEDS:
        want = _expected_routes(seed)
        assert _drop_register_route(_gm(seed)["routes"], seed) == want, seed
        total += len(want)
        services = _services(seed)
        assert len({s for s, _ in services}) == len(services), seed
        message_names = [name for name, _ in _expected_messages(seed, False)]
        assert len(message_names) == len(set(message_names)), seed
        for service, methods in services:
            names = [m[0] for m in methods]
            assert len(names) == len(set(names)), (seed, service)
        all_names = message_names + [s for s, _ in services] + [m[0] for _, ms in services for m in ms]
        for name in all_names:
            parts = re.findall(r"[A-Z][a-z0-9]*|[a-z0-9]+", name)
            assert not support.LEAK_RE.search(name), (seed, name)
            for part in parts:
                assert not support.LEAK_RE.search(part), (seed, name, part)
        streaming = [m for _, ms in services for m in ms if m[3]]
        assert len(streaming) == 1, seed
    assert total > 200 * 10


def test_bug_entries_have_the_keys_and_steps_seeds_0_19():
    """seeds 0..19, both variants: every bug entry has the exact keys, route and step contents."""
    seen = collections.Counter()
    for seed in range(20):
        want = _expected_bugs(seed)
        for fixed in (False, True):
            got = _gm(seed, fixed)["bugs"]
            assert len(got) == len(want), (seed, fixed)
            for g, w in zip(got, want):
                tag = (seed, fixed, w["id"], w["class"])
                assert set(g) - {"control"} == BUG_KEYS, (tag, set(g))
                assert len(g["repro"]) == 1, tag
                assert set(g["repro"][0]) == STEP_KEYS, tag
                g = {k: v for k, v in g.items() if k != "control"}
                assert g == w, (tag, g, w)
                seen[w["class"]] += 1
    assert set(seen) == set(COMMON), seen


def test_proto_text_equals_the_plan_in_both_variants_seeds_0_19(grpc_trees):
    """seeds 0..19, both variants: service.proto holds exactly the planned package, messages, fields and rpcs."""
    for seed in range(20):
        for fixed in (False, True):
            tag = (seed, fixed)
            text = _text(grpc_trees[tag] / "app" / "service.proto")
            got = _read_proto(text)
            want = _expected_proto_view(seed, fixed)
            assert got["syntax"] == "proto3" and got["package"] == want["package"], tag
            assert got["package"] == _gm(seed, fixed)["grpc"]["package"], tag
            assert sorted(got["messages"]) == sorted(want["messages"]), tag
            assert _drop_register_method(got["services"], seed) == want["services"], tag
            planted = {} if fixed else _plan(seed)["planted"]
            n = _plan(seed)["names"]
            wanted_last = []
            if planted.get("data_exposure", {}).get("target") == "me":
                wanted_last.append(("User", n["password_hash_field"]))
            if planted.get("mass_assignment", {}).get("mode") == "me":
                wanted_last.append(("MePatch", n["role_field"]))
            for cls, msg_suffix, field in (
                ("data_exposure", "", "internal_field"), ("mass_assignment", "Create", "owner_field"),
            ):
                info = planted.get(cls, {})
                if info.get("resource"):
                    wanted_last.append((_pascal(_words(info["resource"])) + msg_suffix, n[field]))
            fields = dict(got["messages"])
            for message, field in wanted_last:
                last = fields[message][-1]
                assert last[0] == field and last[1] == max(f[1] for f in fields[message]), (tag, message)


def test_fixed_relation_seeds_0_19(grpc_trees):
    """seeds 0..19: manifests differ only in variant; trees differ in main.py and, when planted, service.proto."""
    for seed in range(20):
        v, f = grpc_trees[(seed, False)], grpc_trees[(seed, True)]
        fv, ff = _files(v), _files(f)
        assert set(fv) == set(ff) == {"manifest.json"} | {"app/" + n for n in APP_FILES}, seed
        mv, mf = support.read_manifest(v), support.read_manifest(f)
        assert mv["variant"] == "vulnerable" and mf["variant"] == "fixed", seed
        assert {k: x for k, x in mv.items() if k != "variant"} == {k: x for k, x in mf.items() if k != "variant"}, seed
        plan = _plan(seed)
        n = plan["names"]
        removed_names = []
        planted = plan["planted"]
        if planted.get("data_exposure", {}).get("target") == "me":
            removed_names.append(n["password_hash_field"])
        if planted.get("data_exposure", {}).get("target") == "object":
            removed_names.append(n["internal_field"])
        if planted.get("mass_assignment", {}).get("mode") == "me":
            removed_names.append(n["role_field"])
        if planted.get("mass_assignment", {}).get("mode") == "create":
            removed_names.append(n["owner_field"])
        differing = {rel for rel in fv if fv[rel].read_bytes() != ff[rel].read_bytes()}
        expected = {"manifest.json", "app/main.py"} | ({"app/service.proto"} if removed_names else set())
        assert differing == expected, (seed, differing)
        lv = _text(fv["app/service.proto"]).split("\n")
        lf = _text(ff["app/service.proto"]).split("\n")
        removed, j = [], 0
        for line in lv:
            if j < len(lf) and line == lf[j]:
                j += 1
            else:
                removed.append(line)
        assert j == len(lf), (seed, "closed file is not the vulnerable one without lines")
        got_names = sorted(re.fullmatch(r"  (?:optional )?\w+ (\w+) = \d+;", ln).group(1) for ln in removed)
        assert got_names == sorted(removed_names), (seed, removed)


def test_check_seed_set_covers_the_required_cases():
    """the named check seeds hold both reflection states, both schemes, both modes and targets, and the
    delete and recount cases."""
    reflection, schemes, modes, targets, deletes = set(), set(), set(), set(), set()
    a_recount, d_recount = False, False
    for seed in CHECK_SEEDS:
        m = _gm(seed)
        plan = _plan(seed)
        planted = plan["planted"]
        reflection.add(m["grpc"]["reflection"])
        schemes.add(m["auth"]["scheme"])
        if "mass_assignment" in planted:
            modes.add(planted["mass_assignment"]["mode"])
        if "data_exposure" in planted:
            targets.add(planted["data_exposure"]["target"])
        deletes.add(plan["resources"][_stream_index(seed)]["delete"])
        has_recount = len(plan["admin_routes"]) == 3
        if "bola" in planted and has_recount:
            a_recount = True
        if "bfla" in planted and planted["bfla"]["index"] == 2:
            d_recount = True
    assert reflection == {True, False}
    assert schemes == {"jwt", "apikey"}
    assert modes == {"me", "create"}
    assert targets == {"me", "object"}
    assert deletes == {True, False}
    assert a_recount and d_recount


# ----------------------------------------------------- the proto is the truth


def _protoc_descriptor(text, directory):
    from google.protobuf import descriptor_pb2

    src = Path(directory) / "service.proto"
    src.write_text(text, encoding="utf-8")
    out = Path(directory) / "service.desc"
    r = subprocess.run(
        [sys.executable, "-m", "grpc_tools.protoc", "-I" + str(directory),
         "--descriptor_set_out=" + str(out), "service.proto"],
        capture_output=True, text=True, timeout=120,
    )
    assert r.returncode == 0, r.stderr[-500:]
    fds = descriptor_pb2.FileDescriptorSet.FromString(out.read_bytes())
    assert len(fds.file) == 1
    return fds.file[0]


def _clean(fd):
    from google.protobuf import descriptor_pb2

    out = descriptor_pb2.FileDescriptorProto()
    out.CopyFrom(fd)
    out.ClearField("source_code_info")
    for message in out.message_type:
        for field in message.field:
            field.ClearField("json_name")
    return out


def _g(obj, key):
    return obj[key] if isinstance(obj, dict) else getattr(obj, key)


def _short(type_name):
    return type_name.split(".")[-1]


def _model_view(model):
    msgs = [
        (
            _g(m, "name"),
            [
                (_g(f, "name"), _g(f, "number"), _short(_g(f, "type")), _g(f, "label") or "")
                for f in _g(m, "fields")
            ],
        )
        for m in _g(model, "messages")
    ]
    svcs = [
        (
            _g(s, "name"),
            [
                (_g(x, "name"), _short(_g(x, "request")), _short(_g(x, "reply")), bool(_g(x, "server_streaming")))
                for x in _g(s, "methods")
            ],
        )
        for s in _g(model, "services")
    ]
    return {"package": _g(model, "package"), "messages": msgs, "services": svcs}


def _descriptor_view(fd):
    from google.protobuf import descriptor_pb2

    kinds = {
        descriptor_pb2.FieldDescriptorProto.TYPE_INT64: "int64",
        descriptor_pb2.FieldDescriptorProto.TYPE_STRING: "string",
    }
    msgs = []
    for m in fd.message_type:
        fields = []
        for f in m.field:
            if f.type == descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE:
                kind = _short(f.type_name)
            else:
                kind = kinds[f.type]
            if f.proto3_optional:
                label = "optional"
            elif f.label == descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED:
                label = "repeated"
            else:
                label = ""
            fields.append((f.name, f.number, kind, label))
        msgs.append((m.name, fields))
    svcs = [
        (s.name, [(x.name, _short(x.input_type), _short(x.output_type), bool(x.server_streaming)) for x in s.method])
        for s in fd.service
    ]
    return {"package": fd.package, "messages": msgs, "services": svcs}


class _Compiled:
    def __init__(self, root):
        self.root = root
        self.cache = {}

    def get(self, seed, fixed):
        if (seed, fixed) not in self.cache:
            from apigen import render_grpc

            text = _bytes(render_grpc.render_app(_plan(seed, fixed, "grpc"))["service.proto"]).decode("utf-8")
            work = self.root / ("c%d%s" % (seed, "f" if fixed else "v"))
            work.mkdir()
            self.cache[(seed, fixed)] = (text, _protoc_descriptor(text, work))
        return self.cache[(seed, fixed)]


@pytest.fixture(scope="module")
def compiled():
    with tempfile.TemporaryDirectory(prefix="apigen-protoc-") as d:
        yield _Compiled(Path(d))


def test_parse_agrees_with_the_compiled_descriptor_seeds_0_9(compiled):
    """seeds 0..9, both variants: protoschema.parse matches protoc on package, messages, fields and rpcs."""
    from apigen import protoschema

    for seed in range(10):
        for fixed in (False, True):
            text, fd = compiled.get(seed, fixed)
            assert _model_view(protoschema.parse(text)) == _descriptor_view(fd), (seed, fixed)
            parsed = _model_view(protoschema.parse(text))
            want = _expected_proto_view(seed, fixed)
            assert parsed["package"] == want["package"], (seed, fixed)
            assert sorted(parsed["messages"]) == sorted(want["messages"]), (seed, fixed)
            assert _drop_register_method(parsed["services"], seed) == want["services"], (seed, fixed)


def test_file_descriptor_equals_the_protoc_descriptor_seeds_0_9(compiled):
    """seeds 0..9, both variants: file_descriptor(parse(text)) equals the descriptor protoc produces."""
    from apigen import protoschema

    for seed in range(10):
        for fixed in (False, True):
            text, fd = compiled.get(seed, fixed)
            mine = protoschema.file_descriptor(protoschema.parse(text))
            assert _clean(mine) == _clean(fd), (seed, fixed)


def _sample(msgs, name, mode):
    """A sample object of one message in one of four modes."""
    out = {}
    for fname, _num, kind, label in msgs[name]:
        if kind == "int64":
            value = {"full": -7, "defaults": 0, "big": 2 ** 63 - 1, "low": -2 ** 63}.get(mode)
        elif kind == "string":
            value = {"full": "héllo 世", "defaults": "", "big": "x" * 300, "low": "\U0001f600"}.get(mode)
        else:
            value = _sample(msgs, kind, mode) if mode != "empty" else None
        if mode == "empty" or value is None:
            continue
        if label == "repeated":
            value = [value, _sample(msgs, kind, "defaults") if kind in msgs else (3 if kind == "int64" else "")]
        out[fname] = value
    return out


def _from_message(msg):
    out = {}
    for f in msg.DESCRIPTOR.fields:
        value = getattr(msg, f.name)
        if f.is_repeated:
            out[f.name] = [_from_message(x) if f.message_type else x for x in value]
        elif f.message_type is not None:
            if msg.HasField(f.name):
                out[f.name] = _from_message(value)
        elif f.has_presence:
            if msg.HasField(f.name):
                out[f.name] = value
        else:
            out[f.name] = value
    return out


def _norm(msgs, name, obj):
    fields = {f[0]: f for f in msgs[name]}
    out = {}
    for key, value in obj.items():
        _n, _num, kind, label = fields[key]
        if value is None:
            continue
        if label == "repeated":
            items = [_norm(msgs, kind, x) if kind in msgs else x for x in value]
            if items:
                out[key] = items
        elif kind in msgs:
            sub = _norm(msgs, kind, value)
            if sub:
                out[key] = sub
        elif label == "optional" or value not in (0, ""):
            out[key] = value
    return out


def test_encode_and_decode_agree_with_the_compiled_classes_seeds_0_9(compiled):
    """seeds 0..9, both variants, every message: encode equals the compiled bytes, decode equals the compiled
    object; unknown fields are skipped; broken buffers raise ValueError."""
    from google.protobuf import descriptor_pool, json_format, message_factory

    from apigen import protoschema

    checked = 0
    for seed in range(10):
        for fixed in (False, True):
            text, fd = compiled.get(seed, fixed)
            model = protoschema.parse(text)
            msgs = dict(_descriptor_view(fd)["messages"])
            pool = descriptor_pool.DescriptorPool()
            pool.AddSerializedFile(fd.SerializeToString())
            for name in msgs:
                cls = message_factory.GetMessageClass(pool.FindMessageTypeByName(fd.package + "." + name))
                for mode in ("empty", "full", "defaults", "big", "low"):
                    obj = _sample(msgs, name, mode)
                    tag = (seed, fixed, name, mode)
                    want = cls()
                    json_format.ParseDict(obj, want)
                    data = want.SerializeToString(deterministic=True)
                    assert protoschema.encode(model, name, obj) == data, tag
                    back = protoschema.decode(model, name, data)
                    assert _norm(msgs, name, back) == _norm(msgs, name, _from_message(want)), tag
                    extra = b"\x98\x06\x01" + b"\x92\x06\x02ab"
                    assert protoschema.decode(model, name, data + extra) == back, tag
                    checked += 1
                for broken in (b"\x80", b"\x92\x06\x05ab"):
                    with pytest.raises(ValueError):
                        protoschema.decode(model, name, broken)
    assert checked > 10 * 2 * 20


def test_encode_default_omission_rule():
    """A non-optional scalar equal to its default is omitted; a present nested message is emitted even when it is
    empty (zero-length record); a present optional scalar is emitted even when it equals the default."""
    from apigen import protoschema

    text = (
        'syntax = "proto3";\n\n'
        "package demo.pkg;\n\n"
        "message Inner {}\n\n"
        "message Outer {\n"
        "  int64 count = 1;\n"
        "  string label = 2;\n"
        "  Inner inner = 3;\n"
        "  optional int64 opt_num = 4;\n"
        "  optional string opt_text = 5;\n"
        "}\n\n"
        "service Svc {\n"
        "  rpc Do(Outer) returns (Outer);\n"
        "}\n"
    )
    model = protoschema.parse(text)
    assert protoschema.encode(model, "Outer", {}) == b""
    assert protoschema.encode(model, "Outer", {"count": 0, "label": ""}) == b""
    assert protoschema.encode(model, "Outer", {"count": 0, "label": "", "inner": {}}) == b"\x1a\x00"
    assert protoschema.encode(model, "Outer", {"opt_num": 0}) == b"\x20\x00"
    assert protoschema.encode(model, "Outer", {"opt_text": ""}) == b"\x2a\x00"
    full = {"count": 5, "label": "", "inner": {}, "opt_num": 0, "opt_text": ""}
    assert protoschema.encode(model, "Outer", full) == b"\x08\x05\x1a\x00\x20\x00\x2a\x00"


def test_parse_accepts_a_fully_qualified_rpc_type_and_records_the_bare_name():
    """`rpc User(Empty) returns (.core.v1.User);` is parsed with request Empty and reply User."""
    from apigen import protoschema

    text = (
        'syntax = "proto3";\n\n'
        "package core.v1;\n\n"
        "message Empty {}\n\n"
        "message User {\n"
        "  int64 id = 1;\n"
        "}\n\n"
        "service SessionService {\n"
        "  rpc User(Empty) returns (.core.v1.User);\n"
        "}\n"
    )
    method = protoschema.parse(text)["services"][0]["methods"][0]
    assert (method["name"], method["request"], method["reply"]) == ("User", "Empty", "User")


def test_text_outside_the_subset_raises_value_error(compiled):
    """parse accepts the generated text and rejects a comment, an import, a oneof, an enum and other types."""
    from apigen import protoschema

    text, _fd = compiled.get(3, False)
    assert protoschema.parse(text)
    bad = {
        "line comment": text.replace('syntax = "proto3";', '// note\nsyntax = "proto3";', 1),
        "block comment": text + "/* note */\n",
        "import": text.replace("\npackage ", '\nimport "other.proto";\npackage ', 1),
        "oneof": text + "\nmessage Extra {\n  oneof pick {\n    int64 a = 1;\n  }\n}\n",
        "enum": text + "\nenum Kind {\n  ZERO = 0;\n}\n",
        "bool": text + "\nmessage Extra {\n  bool a = 1;\n}\n",
        "int32": text + "\nmessage Extra {\n  int32 a = 1;\n}\n",
        "option": text.replace("\npackage ", '\noption java_package = "x";\npackage ', 1),
        "map": text + "\nmessage Extra {\n  map<string, string> a = 1;\n}\n",
    }
    for label, broken in bad.items():
        assert broken != text, label
        with pytest.raises(ValueError):
            protoschema.parse(broken)


# ------------------------------------------------------------ dependencies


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


def test_requirements_equal_the_pins_file_and_hold_the_five_packages(grpc_trees):
    """app/requirements.txt has the bytes of the gRPC pins file; five exact requirements, each with hashes; the
    development requirements hold the same versions."""
    pins_bytes = GRPC_PINS.read_bytes()
    assert pins_bytes
    for seed in range(20):
        for fixed in (False, True):
            got = (grpc_trees[(seed, fixed)] / "app" / "requirements.txt").read_bytes()
            assert got == pins_bytes, (seed, fixed)
    pins = _parse_pins(pins_bytes.decode("utf-8"))
    assert {k: v[0] for k, v in pins.items()} == GRPC_PACKAGE_NAMES
    for name, (_version, hashes) in pins.items():
        assert hashes and len(set(hashes)) == len(hashes), name
    rest = _parse_pins(REST_PINS.read_text(encoding="utf-8"))
    assert pins["typing-extensions"][0] == rest["typing-extensions"][0]
    dev = {}
    for line in (support.REPO / "requirements-dev.txt").read_text(encoding="utf-8").splitlines():
        assert re.fullmatch(r"[A-Za-z0-9_.\-]+==[A-Za-z0-9_.!+]+", line), repr(line)
        name, version = line.split("==")
        dev[_canon(name)] = version
    for name, version in DEV_GRPC.items():
        assert dev.get(name) == version, name
        if name in pins:
            assert pins[name][0] == version, name


def test_dockerfile_equals_the_rest_one_except_the_command(grpc_trees):
    """seeds 0..19, both variants: same lines as REST except CMD; EXPOSE 8000 kept; no build tools in the text."""
    from apigen import render

    want_cmd = 'CMD ["python","main.py","--host","0.0.0.0","--port","8000"]'
    for seed in range(20):
        for fixed in (False, True):
            rest = _bytes(render.render_app(_plan(seed, fixed))["Dockerfile"]).decode("utf-8").splitlines()
            got_text = _text(grpc_trees[(seed, fixed)] / "app" / "Dockerfile")
            got = got_text.splitlines()
            assert [ln for ln in got if not ln.startswith("CMD")] == [ln for ln in rest if not ln.startswith("CMD")]
            assert [ln for ln in got if ln.startswith("CMD")] == [want_cmd], (seed, fixed)
            assert [ln for ln in rest if ln.startswith("CMD")] != [want_cmd]
            assert "EXPOSE 8000" in got
            low = got_text.lower()
            for word in ("grpc_tools", "grpcio-tools", "protoc", "gcc", "build-essential", "apt-get"):
                assert word not in low, (seed, fixed, word)


# ----------------------------------------------------------------- leak scans


def test_no_leak_words_in_names_or_contents(grpc_trees):
    """seeds 0..19, both variants: six app files; no leak-regex match in any app file name or content."""
    for seed in range(20):
        for fixed in (False, True):
            root = grpc_trees[(seed, fixed)]
            app = root / "app"
            files = [p for p in app.rglob("*") if p.is_file()]
            assert {p.name for p in files} == APP_FILES, (seed, fixed, files)
            for p in files:
                rel = p.relative_to(root).as_posix()
                hit = support.LEAK_RE.search(rel) or support.LEAK_RE.search(_text(p))
                assert not hit, (seed, fixed, rel, hit.group(0) if hit else None)


def test_no_comment_tokens_in_python_files_and_none_in_the_proto(grpc_trees):
    """seeds 0..19, both variants: no comment token in main.py or protoschema.py; no comment in service.proto."""
    for seed in range(20):
        for fixed in (False, True):
            app = grpc_trees[(seed, fixed)] / "app"
            for name in ("main.py", "protoschema.py"):
                text = _text(app / name)
                assert text.strip(), name
                toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
                comments = [t for t in toks if t.type == tokenize.COMMENT]
                assert not comments, (seed, fixed, name, comments[:2])
            proto = _text(app / "service.proto")
            assert proto.strip()
            assert "//" not in proto and "/*" not in proto and "#" not in proto, (seed, fixed)


def test_only_the_data_dir_variable_is_read(grpc_trees):
    """seeds 0..19, both variants: main.py reads APP_DATA_DIR and no other variable; the Dockerfile sets only it."""
    for seed in range(20):
        for fixed in (False, True):
            app = grpc_trees[(seed, fixed)] / "app"
            assert set(ENV_NAME_RE.findall(_text(app / "main.py"))) == {"APP_DATA_DIR"}, (seed, fixed)
            assert set(ENV_NAME_RE.findall(_text(app / "protoschema.py"))) == set(), (seed, fixed)
            envs = [
                ln.strip() for ln in _text(app / "Dockerfile").splitlines()
                if ln.strip().upper().startswith("ENV ")
            ]
            assert envs, (seed, fixed)
            for ln in envs:
                assert ln.split(None, 1)[1].startswith("APP_DATA_DIR="), (seed, fixed, ln)


def test_no_class_names_variant_words_or_build_tools_in_the_application(grpc_trees):
    """seeds 0..19, both variants: app files hold none of the class names, 'fixed', 'vulnerable', grpc_tools;
    the manifest and the proto hold no grpc_tools."""
    words = COMMON + ["fixed", "vulnerable", "grpc_tools", "grpcio-tools"]
    for seed in range(20):
        for fixed in (False, True):
            root = grpc_trees[(seed, fixed)]
            for p in (root / "app").rglob("*"):
                if p.is_file():
                    low = _text(p).lower()
                    for w in words:
                        assert w not in low, (seed, fixed, p.name, w)
            for p in (root / "manifest.json", root / "app" / "service.proto"):
                assert "grpc_tools" not in _text(p).lower(), (seed, fixed, p.name)


def test_denylist_absent_and_manifest_only_at_root(grpc_trees):
    """seeds 0..19, both variants: no denylist word in any name or content; no manifest file under app."""
    extra = support.extra_denylist()
    for seed in range(20):
        for fixed in (False, True):
            root = grpc_trees[(seed, fixed)]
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


def test_protoschema_module_has_no_comment_and_no_leak_word_and_imports_only_the_standard_library():
    """the shared reader module has no comment token, no leak-regex word, and no top level third-party import."""
    path = support.REPO / "apigen" / "protoschema.py"
    text = path.read_text(encoding="utf-8")
    assert text.strip()
    toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    assert not [t for t in toks if t.type == tokenize.COMMENT]
    assert not support.LEAK_RE.search(text)
    tree = ast.parse(text)
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in stdlib, alias.name
        elif isinstance(node, ast.ImportFrom):
            assert node.level > 0 or (node.module or "").split(".")[0] in stdlib, node.module


# ---------------------------------------------------------- docs and CI files


def _grpc_section(text):
    lines = text.splitlines()
    start, level = None, 0
    for i, line in enumerate(lines):
        if line.startswith("#") and "grpc" in line.lower():
            start, level = i, len(line) - len(line.lstrip("#"))
            break
    assert start is not None, "no heading about gRPC"
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if lines[j].startswith("#") and (len(lines[j]) - len(lines[j].lstrip("#"))) <= level:
            end = j
            break
    return "\n".join(lines[start:end])


def test_readme_documents_grpc_and_ci_runs_the_docker_tests():
    """README: the three --proto values and a gRPC section with the required topics; the CI file installs the
    development requirements and runs the Docker tests; the Docker test file has the third test."""
    text = (support.REPO / "README.md").read_text(encoding="utf-8")
    assert any(
        "--proto" in ln and "rest" in ln and "graphql" in ln and "grpc" in ln for ln in text.splitlines()
    ), "no line names --proto with the three values"
    section = _grpc_section(text)
    low = section.lower()
    assert "service.proto" in section
    assert re.search(r"no\s+http", low), "no statement about the HTTP route"
    assert "health" in low
    assert "reflection" in low
    assert "GRPC" in section
    assert "grpc" in section
    assert "--url" in section and "host:port" in section
    assert "grpcio" in low
    assert re.search(r"without reflection|reflection (is )?(off|disabled|not)|no reflection", low), (
        "no explanation of calling without reflection"
    )

    ci = (support.REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "requirements-dev.txt" in ci
    assert "tests/test_docker.py" in ci
    assert "--ignore=tests/test_docker.py" in ci

    source = (support.REPO / "tests" / "test_docker.py").read_text(encoding="utf-8")
    module = ast.parse(source)
    funcs = {n.name: n for n in module.body if isinstance(n, ast.FunctionDef)}
    assert "_run_docker_check" in funcs
    wanted = "test_grpc_docker_build_run_health_nonroot_and_no_leaks"
    assert wanted in funcs
    assert [n.name for n in module.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")][-3:].count(
        wanted
    ) == 1
    calls = [
        c.func.id for c in ast.walk(funcs[wanted]) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
    ]
    assert "_run_docker_check" in calls
