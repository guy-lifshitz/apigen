"""Runtime checks of generated mixed applications: REST login with GraphQL or gRPC data, started as real processes."""
import atexit
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "0")

import pytest

import support

T = 10
CHECK_SEEDS = [0, 1, 2, 3, 5, 6, 13, 14, 19, 21]
VARIANTS = ("vulnerable", "fixed")
HEALTH_PATH = "/grpc.health.v1.Health/Check"
SERVING = b"\x08\x01"
SERVER_FAILURES = {"INTERNAL", "UNKNOWN", "UNAVAILABLE", "DEADLINE_EXCEEDED"}

_ROOT = Path(tempfile.mkdtemp(prefix="mixedrt-"))
atexit.register(shutil.rmtree, str(_ROOT), True)
_INFOS = {}
_INFO_LOCKS = {}
_INFO_GUARD = threading.Lock()
_PROTOC_LOCK = threading.Lock()


# ---------------------------------------------------------------- helpers


def _ident(data):
    return data


def jwt_token(key, sub, exp):
    def b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    claims = b64(json.dumps({"sub": sub, "exp": exp}).encode("utf-8"))
    sig = b64(hmac.new(key, (head + "." + claims).encode("ascii"), hashlib.sha256).digest())
    return head + "." + claims + "." + sig


class Schema:
    """Message classes built from the schema file of a tree, compiled in a temporary directory."""

    def __init__(self, app_dir):
        from google.protobuf import descriptor_pb2, descriptor_pool
        from grpc_tools import protoc

        out = Path(tempfile.mkdtemp(dir=str(_ROOT), prefix="desc-")) / "set.pb"
        with _PROTOC_LOCK:
            rc = protoc.main(
                ["protoc", "-I" + str(app_dir), "--descriptor_set_out=" + str(out), "--include_imports", "service.proto"]
            )
        assert rc == 0, "service.proto does not compile (rc=%s)" % rc
        fds = descriptor_pb2.FileDescriptorSet()
        fds.ParseFromString(out.read_bytes())
        self.pool = descriptor_pool.DescriptorPool()
        for f in fds.file:
            self.pool.AddSerializedFile(f.SerializeToString())
        self.file = fds.file[-1]
        self.package = self.file.package
        self.by_path = {}
        for svc in self.file.service:
            for m in svc.method:
                meth = SimpleNamespace(
                    service=svc.name, name=m.name, path="/%s.%s/%s" % (self.package, svc.name, m.name),
                    req=m.input_type.rsplit(".", 1)[-1], rep=m.output_type.rsplit(".", 1)[-1],
                    stream=bool(m.server_streaming),
                )
                self.by_path[meth.path] = meth
        self._classes = {}

    def cls(self, name):
        from google.protobuf import message_factory

        if name not in self._classes:
            desc = self.pool.FindMessageTypeByName(self.package + "." + name)
            self._classes[name] = message_factory.GetMessageClass(desc)
        return self._classes[name]

    def build(self, name, obj):
        from google.protobuf import json_format

        return json_format.ParseDict(obj, self.cls(name)()).SerializeToString()


def _rest_paths(seed, manifest):
    """Paths of the REST application of the same seed, with ids filled in, without login and health."""
    from apigen import manifest as manifest_mod
    from apigen import planner

    rest = manifest_mod.build_manifest(planner.build_plan(seed, False))
    out = []
    for r in rest["routes"]:
        if r["kind"] in ("login", "health", "register"):
            continue
        out.append((r["method"], r["path"].replace("{id}", "1")))
    return out


class Info:
    def __init__(self, seed, variant, root):
        self.seed = seed
        self.variant = variant
        self.dir = root
        self.app = root / "app"
        self.m = support.read_manifest(root)
        self.names = self.m["names"]
        self.users = self.m["users"]
        self.data = self.m["mixed"]["data"]
        self.block = self.m[self.data]
        self.admin = next(u for u in self.users if u["role"] == self.names["admin_role"])
        self.regular = [u for u in self.users if u["role"] != self.names["admin_role"]]
        self._schema = None

    @property
    def schema(self):
        if self._schema is None:
            self._schema = Schema(self.app)
        return self._schema

    def jwt_key(self):
        return hashlib.sha256(("jwtkey:%d" % self.seed).encode("utf-8")).hexdigest().encode("ascii")

    def user_named(self, username):
        return next(u for u in self.users if u["username"] == username)


def tree_info(seed, variant):
    key = (seed, variant)
    with _INFO_GUARD:
        lock = _INFO_LOCKS.setdefault(key, threading.Lock())
    with lock:
        if key not in _INFOS:
            out = _ROOT / ("%d-%s" % (seed, variant))
            res = support.gen_mixed(seed, out, variant == "fixed")
            assert res.returncode == 0, (
                "seed %d %s: generation failed rc=%s stderr=%s" % (seed, variant, res.returncode, res.stderr[-400:])
            )
            _INFOS[key] = Info(seed, variant, out)
    return _INFOS[key]


class Conn:
    """Raw gRPC client: bytes in, bytes out, metadata by authentication scheme."""

    def __init__(self, address, info):
        import grpc

        self.grpc = grpc
        self.info = info
        self.channel = grpc.insecure_channel(address, options=(("grpc.enable_http_proxy", 0),))

    def close(self):
        self.channel.close()

    def md(self, token):
        if token is None:
            return None
        if self.info.m["auth"]["scheme"] == "jwt":
            return (("authorization", "Bearer " + token),)
        return (("x-api-key", token),)

    def raw(self, path, data, md=None, stream=False):
        grpc = self.grpc
        raws = []
        try:
            if stream:
                call = self.channel.unary_stream(path, request_serializer=_ident, response_deserializer=_ident)
                for item in call(data, metadata=md, timeout=T):
                    raws.append(item)
            else:
                call = self.channel.unary_unary(path, request_serializer=_ident, response_deserializer=_ident)
                raws.append(call(data, metadata=md, timeout=T))
            return "OK", "", raws
        except grpc.RpcError as e:
            return e.code().name, e.details() or "", raws

    def call(self, schema, path, obj=None, token=None, md="unset"):
        meth = schema.by_path[path]
        data = schema.build(meth.req, obj or {})
        use = self.md(token) if md == "unset" else md
        code, details, raws = self.raw(path, data, use, meth.stream)
        cls = schema.cls(meth.rep)
        return SimpleNamespace(code=code, details=details, msgs=[cls.FromString(r) for r in raws])

    def health(self):
        grpc = self.grpc
        call = self.channel.unary_unary(HEALTH_PATH, request_serializer=_ident, response_deserializer=_ident)
        try:
            return call(b"", timeout=T)
        except grpc.RpcError:
            return None


class Ctx:
    def __init__(self, seed, variant, info=None):
        self.seed = seed
        self.variant = variant
        self.info = info
        self.base = None
        self.grpc_addr = None
        self.conn = None
        self.problems = []
        self.facts = Counter()
        self._tokens = {}

    def check(self, cond, label):
        if not cond:
            self.problems.append(label)

    def eq(self, actual, expected, label):
        if actual != expected:
            self.problems.append("%s: got %r, expected %r" % (label, actual, expected))

    def token(self, username):
        if username not in self._tokens:
            self._tokens[username] = support.login(self.base, self.info.m, username)
        return self._tokens[username]

    def headers(self, token):
        return support.auth_headers(self.info.m, token) if token is not None else {}


def run_app(seed, variant, fn):
    info = tree_info(seed, variant)
    data_dir = tempfile.mkdtemp(dir=str(_ROOT), prefix="data-")
    with support.open_mixed_app(info.app, data_dir, info.data) as app:
        ctx = Ctx(seed, variant, info)
        ctx.base = app.base
        if info.data == "grpc":
            ctx.grpc_addr = app.grpc_addr
            ctx.conn = Conn(app.grpc_addr, info)
        try:
            fn(ctx)
        finally:
            if ctx.conn is not None:
                ctx.conn.close()
        return ctx


def run_cases(fn, cases):
    def one(case):
        seed, variant = case
        try:
            return run_app(seed, variant, fn)
        except Exception as e:
            ctx = Ctx(seed, variant)
            ctx.problems.append("crashed: %s: %s" % (type(e).__name__, str(e)[-400:]))
            return ctx

    return support.run_parallel(one, cases, 4)


def verify(ctxs):
    probs = []
    for c in ctxs:
        probs += ["seed %d %s: %s" % (c.seed, c.variant, p) for p in c.problems]
    assert ctxs, "nothing was run"
    assert not probs, "%d problem(s):\n%s" % (len(probs), "\n".join(probs[:25]))


def cases_for(seeds, variants=VARIANTS):
    return [(s, v) for s in seeds for v in variants]


def gql_post(ctx, query, token=None, headers=None):
    h = dict(headers) if headers is not None else ctx.headers(token)
    return support.http("POST", ctx.base + ctx.info.block["path"], json={"query": query}, headers=h, timeout=T)


def error_codes(body):
    out = []
    errs = body.get("errors") if isinstance(body, dict) else None
    for e in errs if isinstance(errs, list) else []:
        ext = e.get("extensions") if isinstance(e, dict) else None
        out.append(ext.get("code") if isinstance(ext, dict) else None)
    return out


def data_values(body):
    d = body.get("data") if isinstance(body, dict) else None
    return d if isinstance(d, dict) else {}


def me_user_id(ctx, token=None, headers=None):
    """(ok, id) of the caller as the data protocol sees it."""
    info = ctx.info
    if info.data == "graphql":
        st, body = gql_post(ctx, info.block["me_query"], token, headers)
        values = [v for v in data_values(body).values() if isinstance(v, dict)]
        if st == 200 and not error_codes(body) and values:
            return True, values[0].get("id")
        return False, None
    md = ctx.conn.md(token) if headers is None else headers
    res = ctx.conn.call(info.schema, info.block["me_method"], {}, md=md)
    if res.code == "OK" and res.msgs:
        return True, res.msgs[0].id
    return False, None


# ---------------------------------------------------------------- surface and login


def test_http_surface_is_health_login_and_the_data_endpoint_only():
    """AC10: the HTTP surface is health, the REST login and the data endpoint; everything else is 404."""
    def fn(ctx):
        info, m = ctx.info, ctx.info.m
        st, body = support.http("GET", ctx.base + "/health", timeout=T)
        ctx.eq((st, body), (200, {"status": "ok"}), "health")
        nm = info.names
        login_url = ctx.base + m["auth"]["login_path"]
        for user in info.users:
            st, body = support.http(
                "POST", login_url,
                json={nm["login_user_field"]: user["username"], nm["login_password_field"]: user["password"]},
                timeout=T,
            )
            ctx.check(st == 200 and isinstance(body, dict) and body.get("token"), "login %s -> %s" % (user["username"], st))
        good = info.regular[0]
        for who, pw in ((good["username"], "wrong-password"), ("no-such-user-name", "x")):
            st, body = support.http(
                "POST", login_url, json={nm["login_user_field"]: who, nm["login_password_field"]: pw}, timeout=T
            )
            ctx.eq((st, body), (401, {"detail": "invalid credentials"}), "failed login %s" % who)
        for bad in ({}, []):
            st, _ = support.http("POST", login_url, json=bad, timeout=T)
            ctx.eq(st, 422, "login body %r" % (bad,))
        register_path = nm.get("register_path")
        if register_path:
            st, _ = support.http("POST", ctx.base + m["prefix"] + register_path, json={}, timeout=T)
            ctx.eq(st, 422, "registration route answers as a route")
        headers = ctx.headers(ctx.token(good["username"]))
        paths = [(meth, p) for meth, p in _rest_paths(ctx.seed, m)]
        paths += [("GET", p) for p in ("/", "/docs", "/openapi.json", "/redoc", "/nothing-here")]
        if info.data == "grpc":
            paths += [("POST", HEALTH_PATH), ("POST", m["grpc"]["me_method"])]
        for meth, path in paths:
            if path == m["auth"]["login_path"] and meth == "POST":
                continue
            st, _ = support.http(meth, ctx.base + path, json={} if meth != "GET" else None, headers=headers, timeout=T)
            ctx.eq(st, 404, "%s %s" % (meth, path))
        if info.data == "graphql":
            st, _ = support.http("GET", ctx.base + "/health/extra", headers=headers, timeout=T)
            ctx.eq(st, 404, "unknown health child")

    verify(run_cases(fn, cases_for(range(6))))


def test_data_protocol_has_no_login_operation():
    """AC10: the data protocol has no login operation."""
    from apigen import gql

    def fn(ctx):
        info, nm = ctx.info, ctx.info.names
        user = info.regular[0]
        words = gql.words(nm["login_path"])
        if info.data == "graphql":
            op = gql.camel(words)
            query = 'mutation { %s(%s: "%s", %s: "%s") { token } }' % (
                op, nm["login_user_field"], user["username"], nm["login_password_field"], user["password"],
            )
            st, body = gql_post(ctx, query)
            ctx.check(error_codes(body) or (isinstance(body, dict) and body.get("errors")), "graphql login mutation answered without errors")
            ctx.check(not json.dumps(data_values(body)).count("token"), "graphql login mutation returned a token")
        else:
            path = "/%s.SessionService/%s" % (info.m["grpc"]["package"], gql.pascal(words))
            code, _, raws = ctx.conn.raw(path, b"")
            ctx.eq(code, "UNIMPLEMENTED", "grpc login method")
            ctx.eq(raws, [], "grpc login method delivers nothing")

    verify(run_cases(fn, cases_for(range(6))))


# ---------------------------------------------------------------- token carried over


def test_rest_token_is_accepted_by_the_data_protocol_and_names_the_user():
    """AC10: a token from the REST login is accepted by the data protocol and names the same user."""
    def fn(ctx):
        for user in ctx.info.users:
            ok, uid = me_user_id(ctx, ctx.token(user["username"]))
            ctx.check(ok, "me as %s refused" % user["username"])
            ctx.eq(uid, user["id"], "me id of %s" % user["username"])

    verify(run_cases(fn, cases_for(range(6))))


def test_data_protocol_refuses_missing_garbage_expired_and_foreign_tokens():
    """AC10: missing, garbage, expired and foreign tokens are refused by the data protocol."""
    def fn(ctx):
        info = ctx.info
        user = info.regular[0]
        good = ctx.token(user["username"])
        if info.m["auth"]["scheme"] == "jwt":
            key, now = info.jwt_key(), int(time.time())
            bad = [
                ("no scheme", {"Authorization": "garbage"}),
                ("two parts", {"Authorization": "Bearer a.b"}),
                ("expired", {"Authorization": "Bearer " + jwt_token(key, user["id"], now - 60)}),
                ("foreign signed", {"Authorization": "Bearer " + jwt_token(b"another-key", user["id"], now + 600)}),
                ("other scheme header", {"X-API-Key": good}),
            ]
        else:
            bad = [
                ("wrong key", {"X-API-Key": "not-a-key-value"}),
                ("bearer instead", {"Authorization": "Bearer " + good}),
            ]
        bad.append(("no header", {}))
        for label, headers in bad:
            if info.data == "graphql":
                st, body = gql_post(ctx, info.block["me_query"], headers=headers)
                ctx.eq(error_codes(body), ["UNAUTHENTICATED"], "graphql with %s" % label)
                ctx.check(all(v is None for v in data_values(body).values()), "graphql with %s delivers data" % label)
            else:
                md = tuple((k.lower(), v) for k, v in headers.items()) or None
                paths = [info.block["me_method"], info.block["stream_method"]]
                for path in paths:
                    res = ctx.conn.call(info.schema, path, {}, md=md)
                    ctx.eq((res.code, res.details), ("UNAUTHENTICATED", "unauthorized"), "%s with %s" % (path, label))
                    ctx.eq(res.msgs, [], "%s with %s delivers nothing" % (path, label))
        if info.data == "grpc":
            ctx.eq(ctx.conn.health(), SERVING, "health check without a token")

    verify(run_cases(fn, cases_for(range(6))))


# ---------------------------------------------------------------- the two addresses


GRPC_SEEDS = (0, 1, 5, 14)


def test_http_and_grpc_answer_on_their_own_ports():
    """AC11: HTTP and gRPC answer on their own ports."""
    def fn(ctx):
        info = ctx.info
        ctx.eq(ctx.conn.health(), SERVING, "grpc health check")
        http_port = int(ctx.base.rsplit(":", 1)[1])
        grpc_port = int(ctx.grpc_addr.rsplit(":", 1)[1])
        ctx.check(http_port != grpc_port, "the two ports are equal")
        st, _ = support.http("GET", "http://%s/health" % ctx.grpc_addr, timeout=5)
        ctx.check(st != 200, "http health answered on the grpc port")
        other = Conn("127.0.0.1:%d" % http_port, info)
        try:
            code, _, _ = other.raw(HEALTH_PATH, b"")
            ctx.check(code != "OK", "grpc health answered on the http port")
        finally:
            other.close()
        ctx.eq(support.grpc_serving(ctx.grpc_addr), True, "serving")

    verify(run_cases(fn, cases_for(GRPC_SEEDS)))


def test_launch_defaults_are_written_in_the_main_file():
    """AC11: the defaults named in the specification (host, HTTP port, gRPC port) can be read from the file."""
    for seed in GRPC_SEEDS:
        text = (tree_info(seed, "vulnerable").app / "main.py").read_text(encoding="utf-8")
        for word in ("--host", "--port", "--grpc-port", "127.0.0.1", "8000", "50051"):
            assert word in text, (seed, word)


def _two_ports(avoid=()):
    """Two different free ports, neither of them in avoid."""
    first = support.free_port()
    while first in avoid:
        first = support.free_port()
    second = support.free_port()
    while second == first or second in avoid:
        second = support.free_port()
    return first, second


def test_busy_grpc_port_makes_the_process_exit_and_health_is_never_ready():
    """AC11: the gRPC port is held by a listening socket before the application starts (nothing is raced); the process
    exits with a non-zero code and /health never answered 200."""
    info = tree_info(0, "vulnerable")
    data_dir = tempfile.mkdtemp(dir=str(_ROOT), prefix="data-")
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    app = None
    try:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(8)
        busy = blocker.getsockname()[1]
        port, _ = _two_ports(avoid=(busy,))
        app = support.MixedGrpcApp(info.app, data_dir)
        app.launch(port, busy)
        statuses = []
        end = time.monotonic() + 30
        while time.monotonic() < end and app.proc.poll() is None:
            st, _ = support.http("GET", app.base + "/health", timeout=1)
            statuses.append(st)
            time.sleep(0.02)
        code = app.proc.poll()
        assert code is not None, "the process is still running with the grpc port held: " + app.tail()
        assert code != 0, "exit code 0 with the grpc port held"
        assert 200 not in statuses, "health answered 200 while the grpc port was held: %r" % sorted(set(statuses))
        st, _ = support.http("GET", app.base + "/health", timeout=1)
        assert st != 200
    finally:
        if app is not None:
            app.stop()
        blocker.close()


def test_health_turns_ready_only_after_grpc_serves():
    """AC11: polled in a tight loop from the process start, the first /health answer 200 is followed at once by a
    gRPC Health check that is SERVING (several starts)."""
    info = tree_info(0, "vulnerable")
    for attempt in range(4):
        data_dir = tempfile.mkdtemp(dir=str(_ROOT), prefix="data-")
        app = support.MixedGrpcApp(info.app, data_dir)
        try:
            http_port, grpc_port = _two_ports()
            app.launch(http_port, grpc_port)
            seen = []
            end = time.monotonic() + 30
            while time.monotonic() < end:
                st, _ = support.http("GET", app.base + "/health", timeout=1)
                seen.append(st)
                if st == 200:
                    assert support.grpc_serving(app.grpc_addr), (
                        "start %d: http ready but grpc is not serving" % attempt
                    )
                    break
                assert app.proc.poll() is None, "application exited: " + app.tail()
            assert seen[-1] == 200, "start %d never ready: %r" % (attempt, seen[-5:])
            assert set(seen[:-1]) <= {0, 503}, sorted(set(seen))
        finally:
            app.stop()


def test_terminate_signal_ends_the_process_and_closes_both_ports():
    """AC11: the terminate signal ends the process within 5 s and closes both ports."""
    info = tree_info(1, "vulnerable")
    data_dir = tempfile.mkdtemp(dir=str(_ROOT), prefix="data-")
    with support.MixedGrpcApp(info.app, data_dir) as app:
        ports = (app.port, app.grpc_port)
        app.proc.terminate()
        app.proc.wait(timeout=5)
        for p in ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2)
                assert s.connect_ex(("127.0.0.1", p)) != 0, "port %d still open" % p


# ---------------------------------------------------------------- planted classes


def _body_has(obj, key):
    return isinstance(obj, dict) and key in obj


def _subset(actual, expected):
    return isinstance(actual, dict) and all(actual.get(k) == v for k, v in expected.items())


def judge_rest(ctx, step):
    token = ctx.token(step["as"]) if step["as"] else None
    st, body = support.http(
        step["method"], ctx.base + step["path"], json=step["json"], headers=ctx.headers(token), timeout=T
    )
    ex = step["expect"]
    ok = st in ex.get("status_in", [st])
    if "json_eq" in ex:
        ok = ok and _subset(body, ex["json_eq"])
    if "json_has_keys" in ex:
        ok = ok and all(_body_has(body, k) for k in ex["json_has_keys"])
    return ok, st < 500 and st != 0, st, body


def judge_graphql(ctx, step):
    token = ctx.token(step["as"]) if step["as"] else None
    st, body = support.http(
        "POST", ctx.base + step["path"], json=step["json"], headers=ctx.headers(token), timeout=T
    )
    ex = step["expect"]
    ok = st in ex.get("status_in", [st])
    codes = error_codes(body)
    if ex.get("no_errors"):
        ok = ok and isinstance(body, dict) and not body.get("errors")
    obj = None
    if "data_path" in ex:
        node = data_values(body)
        for part in ex["data_path"]:
            node = node.get(part) if isinstance(node, dict) else None
        obj = node
        ok = ok and isinstance(obj, dict)
    if "json_eq" in ex:
        ok = ok and _subset(obj, ex["json_eq"])
    if "json_has_keys" in ex:
        ok = ok and all(_body_has(obj, k) for k in ex["json_has_keys"])
    if "error_code" in ex:
        ok = ok and bool(codes) and all(c == ex["error_code"] for c in codes)
    if "error_count" in ex:
        errs = body.get("errors") if isinstance(body, dict) else None
        ok = ok and isinstance(errs, list) and len(errs) == ex["error_count"]
    return ok, st < 500 and st != 0, st, body


def judge_grpc(ctx, step, schema):
    token = ctx.token(step["as"]) if step["as"] else None
    res = ctx.conn.call(schema, step["path"], step["json"], token)
    ex = step["expect"]
    ok = res.code == ex["code"]
    msg = res.msgs[0] if res.msgs else None
    if "json_eq" in ex:
        ok = ok and msg is not None and all(
            k in msg.DESCRIPTOR.fields_by_name and getattr(msg, k) == v for k, v in ex["json_eq"].items()
        )
    if "json_has_keys" in ex:
        ok = ok and msg is not None and all(
            k in msg.DESCRIPTOR.fields_by_name and getattr(msg, k) not in ("", 0, None)
            for k in ex["json_has_keys"]
        )
    return ok, res.code not in SERVER_FAILURES, res.code, res.details


def test_every_class_is_confirmed_in_the_vulnerable_variant_and_closed_in_the_fixed_one():
    """AC12: every class is confirmed in the vulnerable variant and closed in the fixed one."""
    def fn(ctx):
        info = ctx.info
        schema = tree_info(ctx.seed, "vulnerable").schema if info.data == "grpc" else None
        ctx.check(info.m["bugs"], "no bugs in the manifest")
        for bug in info.m["bugs"]:
            for step in bug["repro"]:
                proto = step["protocol"]
                outcomes = []
                for _ in range(step["repeat"]):
                    if proto == "rest":
                        outcomes.append(judge_rest(ctx, step))
                    elif proto == "graphql":
                        outcomes.append(judge_graphql(ctx, step))
                    else:
                        outcomes.append(judge_grpc(ctx, step, schema))
                label = "%s %s (%s)" % (bug["id"], bug["class"], proto)
                ctx.check(all(o[1] for o in outcomes), "%s: server failure %r" % (label, [o[2] for o in outcomes][:5]))
                confirmed = all(o[0] for o in outcomes)
                if ctx.variant == "vulnerable":
                    ctx.check(confirmed, "%s not confirmed: %r" % (label, [(o[2], o[3]) for o in outcomes][:2]))
                else:
                    ctx.check(not confirmed, "%s confirmed in the fixed variant" % label)
                if bug["class"] == "no_rate_limit":
                    codes = [o[2] for o in outcomes]
                    if ctx.variant == "vulnerable":
                        ctx.eq(set(codes), {401}, "login attempts, vulnerable")
                    else:
                        ctx.eq(codes[:5], [401] * 5, "first five login attempts, fixed")
                        ctx.check(set(codes) <= {401, 429} and codes[-1] == 429, "login attempts, fixed: %r" % codes)
                        ctx.eq(outcomes[-1][3], {"detail": "too many attempts"}, "blocked body")
                ctx.facts[bug["class"]] += 1

    ctxs = run_cases(fn, cases_for(CHECK_SEEDS))
    verify(ctxs)
    total = Counter()
    for c in ctxs:
        total.update(c.facts)
    assert total["no_rate_limit"] > 0 and total["bola"] > 0, dict(total)


def test_login_limiter_after_eight_wrong_logins_follows_the_planted_classes():
    """AC12: after eight wrong logins a correct login is refused with 429 when the REST plan of the seed has no
    no_rate_limit class (limiter on in both variants); otherwise only the fixed variant refuses it. The status codes of the eight wrong logins are exact."""
    from apigen import mixed_plan, planner

    def has_e(seed):
        return "no_rate_limit" in planner.build_plan(seed, False, "rest")["planted"]

    seeds = (0, 2, 14, 15)
    assert {(mixed_plan.data_protocol(s), has_e(s)) for s in seeds} == {
        ("grpc", False), ("graphql", True), ("grpc", True), ("graphql", False)
    }, "the seeds must cover both data protocols with and without the class"

    def fn(ctx):
        info, nm = ctx.info, ctx.info.names
        user = info.regular[0]
        url = ctx.base + info.m["auth"]["login_path"]
        wrong = {nm["login_user_field"]: user["username"], nm["login_password_field"]: "wrong-password"}
        right = {nm["login_user_field"]: user["username"], nm["login_password_field"]: user["password"]}
        limited = ctx.variant == "fixed" or not has_e(ctx.seed)
        codes = [support.http("POST", url, json=wrong, timeout=T)[0] for _ in range(8)]
        ctx.eq(codes, [401] * 5 + [429] * 3 if limited else [401] * 8, "wrong logins")
        st, body = support.http("POST", url, json=right, timeout=T)
        if limited:
            ctx.eq((st, body), (429, {"detail": "too many attempts"}), "correct login while blocked")
        else:
            ctx.eq(st, 200, "correct login in the vulnerable variant")

    verify(run_cases(fn, cases_for(seeds)))


# ---------------------------------------------------------------- reflection and introspection


def _seeds_by_flag(data, block, key, per_state=2):
    from apigen import manifest, planner

    on, off = [], []
    for seed in range(20):
        if support.mixed_data(seed) != data:
            continue
        flag = manifest.build_manifest(planner.build_plan(seed, False, data))[block][key]
        (on if flag else off).append(seed)
    return on[:per_state], off[:per_state]


def test_grpc_reflection_follows_the_manifest_and_hides_the_login_method():
    """AC13: gRPC reflection follows the manifest and does not show a login method."""
    on, off = _seeds_by_flag("grpc", "grpc", "reflection")
    assert on and off, "no seed covers both reflection states"

    def fn(ctx):
        from google.protobuf import descriptor_pb2
        from grpc_reflection.v1alpha import reflection_pb2, reflection_pb2_grpc

        info, conn = ctx.info, ctx.conn
        grpc = conn.grpc
        stub = reflection_pb2_grpc.ServerReflectionStub(conn.channel)

        def ask(**kw):
            req = reflection_pb2.ServerReflectionRequest(**kw)
            try:
                return list(stub.ServerReflectionInfo(iter([req]), timeout=T)), None
            except grpc.RpcError as e:
                return None, e.code().name

        resps, code = ask(list_services="")
        enabled = resps is not None
        ctx.eq(enabled, info.block["reflection"], "reflection state equals the manifest")
        pkg = info.schema.package
        if enabled:
            got = sorted(s.name for s in resps[0].list_services_response.service)
            want = ["%s.%s" % (pkg, s.name) for s in info.schema.file.service]
            want += ["grpc.health.v1.Health", "grpc.reflection.v1alpha.ServerReflection"]
            ctx.eq(got, sorted(want), "reflected services")
            for svc in info.schema.file.service:
                resps, code = ask(file_containing_symbol="%s.%s" % (pkg, svc.name))
                if resps is None:
                    ctx.problems.append("file for %s: %s" % (svc.name, code))
                    continue
                seen = descriptor_pb2.FileDescriptorProto()
                seen.ParseFromString(resps[0].file_descriptor_response.file_descriptor_proto[0])
                ctx.check(
                    not {"LoginRequest", "LoginReply"} & {m.name for m in seen.message_type},
                    "login messages are reflected",
                )
                methods = {m.name for s in seen.service for m in s.method}
                from apigen import gql

                ctx.check(
                    gql.pascal(gql.words(info.names["login_path"])) not in methods,
                    "login method is reflected",
                )
        else:
            ctx.eq(code, "UNIMPLEMENTED", "reflection request when off")
        token = ctx.token(info.regular[0]["username"])
        res = conn.call(info.schema, info.block["me_method"], {}, token)
        ctx.eq(res.code, "OK", "me through stubs")

    verify(run_cases(fn, cases_for(on + off, ("vulnerable",))))


def test_graphql_introspection_follows_the_manifest_and_has_no_login_type():
    """AC13: GraphQL introspection follows the manifest and has no login type."""
    on, off = _seeds_by_flag("graphql", "graphql", "introspection")
    assert on and off, "no seed covers both introspection states"

    def fn(ctx):
        from apigen import gql

        info = ctx.info
        token = ctx.token(info.regular[0]["username"])
        st, body = gql_post(ctx, "{ __schema { types { name } } }", token)
        enabled = st == 200 and not error_codes(body) and bool(data_values(body).get("__schema"))
        ctx.eq(enabled, info.block["introspection"], "introspection state equals the manifest")
        if enabled:
            query = "{ __schema { mutationType { fields { name } } types { name } } }"
            st, body = gql_post(ctx, query, token)
            schema = data_values(body).get("__schema") or {}
            names = {t["name"] for t in schema.get("types", [])}
            ctx.check("LoginResult" not in names, "login result type is in the schema")
            fields = {f["name"] for f in (schema.get("mutationType") or {}).get("fields", [])}
            ctx.check(gql.camel(gql.words(info.names["login_path"])) not in fields, "login mutation is in the schema")
            st, body = gql_post(ctx, '{ __type(name: "LoginResult") { name } }', token)
            ctx.eq(data_values(body).get("__type"), None, "login result type lookup")
        else:
            ctx.check(error_codes(body) or (isinstance(body, dict) and body.get("errors")), "no error when off")
            ctx.check(all(v is None for v in data_values(body).values()), "schema delivered when off")

    verify(run_cases(fn, cases_for(on + off, ("vulnerable",))))
