"""Runtime checks for criteria AC9 to AC13 of the gRPC spec: AC11 classes, AC12 stream method, AC13 error text. AC9 surface and auth, AC10 reflection."""
import atexit
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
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
CHECK_SEEDS = [0, 1, 5, 10, 12, 13, 15, 16, 17, 18]
VARIANTS = ("vulnerable", "fixed")
HEALTH_PATH = "/grpc.health.v1.Health/Check"
SERVING = b"\x08\x01"
PLANTED_VALUE = b"zz-planted-value"
CLASSES = ("bola", "mass_assignment", "data_exposure", "bfla", "no_rate_limit")

ALLOWED_DETAILS = {
    "UNAUTHENTICATED": {"unauthorized", "invalid credentials"},
    "PERMISSION_DENIED": {"forbidden"},
    "NOT_FOUND": {"not found"},
    "INVALID_ARGUMENT": {"invalid request"},
    "RESOURCE_EXHAUSTED": {"too many attempts"},
    "INTERNAL": {"internal error"},
}
BAD_DETAIL_PARTS = ("traceback", 'file "', "sqlite", "select ", "secret", "grpc", "exception", "error:")

_ROOT = Path(tempfile.mkdtemp(prefix="grpcrt-"))
atexit.register(shutil.rmtree, str(_ROOT), True)
_INFOS = {}
_INFO_LOCKS = {}
_INFO_GUARD = threading.Lock()
_PROTOC_LOCK = threading.Lock()


# ---------------------------------------------------------------- wire helpers


def varint(n):
    n &= (1 << 64) - 1
    out = bytearray()
    while True:
        low = n & 0x7F
        n >>= 7
        if n:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def raw_field(number, wire_type, value):
    head = varint((number << 3) | wire_type)
    if wire_type == 0:
        return head + varint(value)
    return head + varint(len(value)) + value


def _ident(data):
    return data


def jwt_token(key, sub, exp):
    def b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    claims = b64(json.dumps({"sub": sub, "exp": exp}).encode("utf-8"))
    sig = b64(hmac.new(key, (head + "." + claims).encode("ascii"), hashlib.sha256).digest())
    return head + "." + claims + "." + sig


# ---------------------------------------------------------------- schema from the .proto


class Schema:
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
        self.methods = []
        self.by_path = {}
        for svc in self.file.service:
            for m in svc.method:
                meth = SimpleNamespace(
                    service=svc.name,
                    name=m.name,
                    path="/%s.%s/%s" % (self.package, svc.name, m.name),
                    req=m.input_type.rsplit(".", 1)[-1],
                    rep=m.output_type.rsplit(".", 1)[-1],
                    stream=bool(m.server_streaming),
                )
                self.methods.append(meth)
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

    def field_defs(self, name):
        for msg in self.file.message_type:
            if msg.name == name:
                return list(msg.field)
        raise KeyError(name)

    def field_names(self, name):
        return [f.name for f in self.field_defs(name)]

    def all_field_names(self):
        return {f.name for msg in self.file.message_type for f in msg.field}


# ---------------------------------------------------------------- generated trees


def gen_grpc(seed, out, fixed=False):
    args = ["new", "--seed", str(seed), "--out", str(out), "--proto", "grpc"]
    if fixed:
        args.append("--fixed")
    return support.run_cli(*args)


class Info:
    def __init__(self, seed, variant, root):
        self.seed = seed
        self.variant = variant
        self.dir = root
        self.app = root / "app"
        self.m = support.read_manifest(root)
        self.names = self.m["names"]
        self.users = self.m["users"]
        self.g = self.m["grpc"]
        self.admin = next(u for u in self.users if u["role"] == self.names["admin_role"])
        self.regular = [u for u in self.users if u["role"] != self.names["admin_role"]]
        self.schema = Schema(self.app)
        self.resources = []
        for r in self.m["routes"]:
            if r["kind"] == "list" and r["resource"] not in self.resources:
                self.resources.append(r["resource"])

    def route(self, kind, resource=None):
        for r in self.m["routes"]:
            if r["kind"] == kind and r["resource"] == resource:
                return r["path"]
        return None

    def admin_paths(self):
        return [r["path"] for r in self.m["routes"] if r["kind"] == "admin"]

    def seed_ids(self, resource, owner=None):
        return sorted(
            o["id"]
            for o in self.m["seed_objects"]
            if o["resource"] == resource and (owner is None or o["owner_id"] == owner)
        )

    def user_named(self, username):
        return next(u for u in self.users if u["username"] == username)

    def planted(self):
        kinds = {r["path"]: r for r in self.m["routes"]}
        out = {}
        for b in self.m["bugs"]:
            r = kinds.get(b["route"])
            out[b["class"]] = {
                "bug": b,
                "kind": r["kind"] if r else None,
                "resource": r["resource"] if r else None,
            }
        return out

    def jwt_key(self):
        return hashlib.sha256(("jwtkey:%d" % self.seed).encode("utf-8")).hexdigest().encode("ascii")


def tree_info(seed, variant):
    key = (seed, variant)
    with _INFO_GUARD:
        lock = _INFO_LOCKS.setdefault(key, threading.Lock())
    with lock:
        if key not in _INFOS:
            out = _ROOT / ("%d-%s" % (seed, variant))
            res = gen_grpc(seed, out, variant == "fixed")
            assert res.returncode == 0, (
                "seed %d %s: generation failed rc=%s stderr=%s" % (seed, variant, res.returncode, res.stderr[-400:])
            )
            _INFOS[key] = Info(seed, variant, out)
    return _INFOS[key]


# ---------------------------------------------------------------- application process


def health_reply(port):
    import grpc

    with grpc.insecure_channel("127.0.0.1:%d" % port) as ch:
        call = ch.unary_unary(HEALTH_PATH, request_serializer=_ident, response_deserializer=_ident)
        try:
            return call(b"", timeout=2)
        except grpc.RpcError:
            return None


class GrpcApp:
    def __init__(self, app_dir):
        self.app_dir = str(app_dir)
        self.data = tempfile.mkdtemp(dir=str(_ROOT), prefix="data-")
        self.proc = None
        self.port = None
        self.err = None

    def start(self):
        last = ""
        for _ in range(3):
            port = support.free_port()
            env = dict(os.environ)
            env["APP_DATA_DIR"] = self.data
            err = tempfile.TemporaryFile()
            proc = subprocess.Popen(
                [support.app_python(), "main.py", "--host", "127.0.0.1", "--port", str(port)],
                cwd=self.app_dir,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=err,
            )
            deadline = time.monotonic() + 30
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if health_reply(port) == SERVING:
                    ready = True
                    break
                time.sleep(0.1)
            if ready:
                self.proc, self.port, self.err = proc, port, err
                return self
            try:
                err.flush()
                err.seek(0)
                last = err.read().decode("utf-8", "replace")[-1500:]
            except Exception:
                last = ""
            self._terminate(proc)
            err.close()
        raise AssertionError("application did not become ready; stderr tail:\n" + last)

    @staticmethod
    def _terminate(proc):
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def stop(self):
        self._terminate(self.proc)
        if self.err is not None:
            self.err.close()
            self.err = None


# ---------------------------------------------------------------- client


class Result:
    def __init__(self, code, details, raws, msgs):
        self.code = code
        self.details = details
        self.raws = raws
        self.msgs = msgs

    @property
    def pair(self):
        return (self.code, self.details)


_UNSET = object()


class Conn:
    def __init__(self, port, info):
        import grpc

        self.grpc = grpc
        self.port = port
        self.info = info
        self.channel = grpc.insecure_channel("127.0.0.1:%d" % port)
        self.seen = []
        self._tokens = {}

    def close(self):
        self.channel.close()

    def md(self, token):
        if token is None:
            return None
        if self.info.m["auth"]["scheme"] == "jwt":
            return (("authorization", "Bearer " + token),)
        return (("x-api-key", token),)

    def raw(self, path, data, md=None, stream=False, record=True):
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
            code, details = "OK", ""
        except grpc.RpcError as e:
            code, details = e.code().name, e.details() or ""
        if record:
            self.seen.append((path, code, details))
        return code, details, raws

    def call_bytes(self, path, data, token=None, md=_UNSET):
        meth = self.info.schema.by_path[path]
        use = self.md(token) if md is _UNSET else md
        code, details, raws = self.raw(path, data, use, meth.stream)
        cls = self.info.schema.cls(meth.rep)
        return Result(code, details, raws, [cls.FromString(r) for r in raws])

    def call(self, path, obj=None, token=None, md=_UNSET):
        meth = self.info.schema.by_path[path]
        data = self.info.schema.build(meth.req, obj or {})
        return self.call_bytes(path, data, token, md)

    def health(self):
        grpc = self.grpc
        call = self.channel.unary_unary(HEALTH_PATH, request_serializer=_ident, response_deserializer=_ident)
        try:
            return call(b"", timeout=T)
        except grpc.RpcError:
            return None

    def token(self, username):
        if username not in self._tokens:
            info = self.info
            user = info.user_named(username)
            res = self.call(
                info.g["login_method"],
                {info.names["login_user_field"]: username, info.names["login_password_field"]: user["password"]},
            )
            assert res.code == "OK" and res.msgs and res.msgs[0].token, "login %s -> %s" % (username, res.pair)
            self._tokens[username] = res.msgs[0].token
        return self._tokens[username]


# ---------------------------------------------------------------- checks and runners


class Ctx:
    def __init__(self, seed, variant, info=None, conn=None):
        self.seed = seed
        self.variant = variant
        self.info = info
        self.conn = conn
        self.problems = []
        self.facts = Counter()

    def check(self, cond, label):
        if not cond:
            self.problems.append(label)

    def eq(self, actual, expected, label):
        if actual != expected:
            self.problems.append("%s: got %r, expected %r" % (label, actual, expected))

    def status(self, res, code, details, label):
        if res.pair != (code, details):
            self.problems.append("%s: got %r, expected %r" % (label, res.pair, (code, details)))

    def finish(self):
        names = self.info.names
        hidden = [names["password_hash_field"].lower(), names["internal_field"].lower()]
        for path, code, details in self.conn.seen:
            if code == "OK":
                continue
            low = details.lower()
            allowed = ALLOWED_DETAILS.get(code)
            if allowed is not None:
                if details not in allowed:
                    self.problems.append("%s: %s carries %r" % (path, code, details))
            elif code != "UNIMPLEMENTED":
                self.problems.append("%s: unexpected status %s %r" % (path, code, details))
            for part in BAD_DETAIL_PARTS + tuple(hidden):
                if code == "UNIMPLEMENTED" and part == "grpc":
                    continue
                if part in low:
                    self.problems.append("%s: details %r hold %r" % (path, details, part))
                    break


def run_app(seed, variant, fn):
    info = tree_info(seed, variant)
    app = GrpcApp(info.app)
    try:
        app.start()
        conn = Conn(app.port, info)
        ctx = Ctx(seed, variant, info, conn)
        try:
            fn(ctx)
        finally:
            conn.close()
        ctx.finish()
        return ctx
    finally:
        app.stop()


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


def has_value(msg, name):
    if name not in msg.DESCRIPTOR.fields_by_name:
        return False
    return getattr(msg, name) not in ("", 0, None)


def eq_value(msg, name, expected):
    if name not in msg.DESCRIPTOR.fields_by_name:
        return False
    return getattr(msg, name) == expected


def list_ids(res):
    if not res.msgs:
        return None
    return sorted(r.id for r in res.msgs[0].items)


# ---------------------------------------------------------------- surface and authentication


def test_grpc_port_serves_grpc_health_and_no_http():
    def fn(ctx):
        ctx.eq(ctx.conn.health(), SERVING, "health check without a token")
        try:
            with socket.create_connection(("127.0.0.1", ctx.conn.port), timeout=5) as s:
                s.settimeout(5)
                s.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                data = s.recv(4096)
        except OSError:
            data = b""
        ctx.check(not data.startswith(b"HTTP/1.1 200"), "plain HTTP GET /health answered 200")

    verify(run_cases(fn, cases_for(range(6))))


def test_grpc_every_service_refuses_missing_and_bad_tokens():
    def fn(ctx):
        info, conn = ctx.info, ctx.conn
        user = info.regular[0]
        good = conn.token(user["username"])
        if info.m["auth"]["scheme"] == "jwt":
            key = info.jwt_key()
            now = int(time.time())
            forged_ok = jwt_token(key, user["id"], now + 600)
            res = conn.call(info.g["me_method"], {}, md=(("authorization", "Bearer " + forged_ok),))
            ctx.eq(res.code, "OK", "token signed with the seed key and not expired")
            for word in ("bearer", "BEARER", "bEaReR"):
                res = conn.call(info.g["me_method"], {}, md=(("authorization", word + " " + good),))
                ctx.eq(res.code, "OK", "scheme word %r is case-insensitive" % word)
                if res.msgs:
                    ctx.eq(res.msgs[0].id, user["id"], "scheme word %r identifies the caller" % word)
            bad = [
                ("no scheme", (("authorization", "garbage"),)),
                ("two parts", (("authorization", "Bearer a.b"),)),
                ("empty bearer", (("authorization", "Bearer "),)),
                ("expired", (("authorization", "Bearer " + jwt_token(key, user["id"], now - 60)),)),
                (
                    "foreign signed",
                    (("authorization", "Bearer " + jwt_token(b"another-key", user["id"], now + 600)),),
                ),
                ("other scheme key", (("x-api-key", good),)),
            ]
        else:
            bad = [
                ("wrong key", (("x-api-key", "not-a-key-value"),)),
                ("empty key", (("x-api-key", ""),)),
                ("bearer instead", (("authorization", "Bearer " + good),)),
            ]
        bad.append(("no metadata", None))
        first = {}
        # Registration, like sign-in, needs no token, so it is skipped; the next method of that service is taken.
        open_paths = {info.g["login_method"], info.m.get("register")}
        for meth in info.schema.methods:
            if meth.path not in open_paths and meth.service not in first:
                first[meth.service] = meth.path
        paths = list(first.values()) + [info.g["stream_method"]]
        ctx.check(len(first) >= 3, "expected one method per service, got %d services" % len(first))
        for path in paths:
            for label, md in bad:
                res = conn.call(path, {}, md=md)
                ctx.status(res, "UNAUTHENTICATED", "unauthorized", "%s with %s" % (path, label))
                ctx.eq(res.msgs, [], "%s with %s delivers nothing" % (path, label))

    verify(run_cases(fn, cases_for(range(6))))


def test_grpc_login_and_me_return_the_user():
    def fn(ctx):
        info, conn, nm = ctx.info, ctx.conn, ctx.info.names
        pl = info.planted()
        leaks = ctx.variant == "vulnerable" and pl.get("data_exposure", {}).get("kind") == "me_get"
        me_reply = info.schema.by_path[info.g["me_method"]].rep
        expected = {"id", nm["login_user_field"], nm["role_field"], "display_name"}
        if leaks:
            expected.add(nm["password_hash_field"])
        ctx.eq(set(info.schema.field_names(me_reply)), expected, "fields of the user message")
        for user in info.users:
            token = conn.token(user["username"])
            ctx.check(isinstance(token, str) and token, "token for %s" % user["username"])
            res = conn.call(info.g["me_method"], {}, token)
            ctx.eq(res.code, "OK", "me get as %s" % user["username"])
            if res.msgs:
                msg = res.msgs[0]
                ctx.eq(msg.id, user["id"], "me id")
                ctx.eq(getattr(msg, nm["login_user_field"]), user["username"], "me login field")
                ctx.eq(getattr(msg, nm["role_field"]), user["role"], "me role field")
                ctx.check(isinstance(msg.display_name, str), "me display name")
                if leaks:
                    ctx.check(has_value(msg, nm["password_hash_field"]), "hash filled when planted")
        u = info.regular[0]
        for who, pw in ((u["username"], "wrong-password"), ("no-such-user-name", "x")):
            res = conn.call(
                info.g["login_method"], {nm["login_user_field"]: who, nm["login_password_field"]: pw}
            )
            ctx.status(res, "UNAUTHENTICATED", "invalid credentials", "failed login %s" % who)

    verify(run_cases(fn, cases_for(range(6))))


def test_grpc_unknown_methods_and_undecodable_bytes():
    broken = b"\xff" * 11

    def fn(ctx):
        info, conn = ctx.info, ctx.conn
        token = conn.token(info.regular[0]["username"])
        pkg = info.schema.package
        sess = info.schema.by_path[info.g["me_method"]].service
        for path in ("/%s.NoSuchService/Nothing" % pkg, "/%s.%s/NoSuchMethod" % (pkg, sess)):
            code, details, _ = conn.raw(path, b"", conn.md(token))
            ctx.eq(code, "UNIMPLEMENTED", "unknown method %s" % path)
        get_path = info.route("get", info.resources[0])
        targets = [info.g["me_method"], get_path, info.g["stream_method"]]
        for path in targets:
            stream = info.schema.by_path[path].stream
            code, details, raws = conn.raw(path, broken, conn.md(token), stream)
            ctx.eq((code, details), ("INVALID_ARGUMENT", "invalid request"), "undecodable bytes to %s" % path)
            ctx.eq(raws, [], "undecodable bytes to %s deliver nothing" % path)
            code, details, raws = conn.raw(path, broken, None, stream)
            ctx.eq((code, details), ("UNAUTHENTICATED", "unauthorized"), "undecodable bytes without token %s" % path)
        code, details, _ = conn.raw(info.g["login_method"], broken, None)
        ctx.eq((code, details), ("INVALID_ARGUMENT", "invalid request"), "undecodable login request")

    verify(run_cases(fn, cases_for(range(6))))


# ---------------------------------------------------------------- reflection


def clear_json_names(file_proto):
    def walk(msg):
        for f in msg.field:
            f.ClearField("json_name")
        for f in msg.extension:
            f.ClearField("json_name")
        for nested in msg.nested_type:
            walk(nested)

    for msg in file_proto.message_type:
        walk(msg)
    for f in file_proto.extension:
        f.ClearField("json_name")


def test_grpc_reflection_follows_the_manifest_and_the_proto():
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

        ctx.eq(conn.health(), SERVING, "health check")
        resps, code = ask(list_services="")
        on = resps is not None
        ctx.facts["on" if on else "off"] += 1
        ctx.eq(on, info.g["reflection"], "reflection state equals the manifest")
        pkg = info.schema.package
        if on:
            got = [s.name for s in resps[0].list_services_response.service]
            want = ["%s.%s" % (pkg, s.name) for s in info.schema.file.service]
            want += ["grpc.health.v1.Health", "grpc.reflection.v1alpha.ServerReflection"]
            ctx.eq(sorted(got), sorted(want), "reflection service list")
            expected = descriptor_pb2.FileDescriptorProto()
            expected.CopyFrom(info.schema.file)
            expected.ClearField("source_code_info")
            expected.ClearField("name")
            clear_json_names(expected)
            for svc in info.schema.file.service:
                resps, code = ask(file_containing_symbol="%s.%s" % (pkg, svc.name))
                if resps is None:
                    ctx.problems.append("file for %s: %s" % (svc.name, code))
                    continue
                blobs = resps[0].file_descriptor_response.file_descriptor_proto
                seen = descriptor_pb2.FileDescriptorProto()
                seen.ParseFromString(blobs[0])
                seen.ClearField("source_code_info")
                seen.ClearField("name")
                clear_json_names(seen)
                ctx.check(seen == expected, "file descriptor of %s differs from the .proto" % svc.name)
        else:
            ctx.eq(code, "UNIMPLEMENTED", "reflection request when off")
        user = info.regular[0]
        token = conn.token(user["username"])
        res = conn.call(info.g["me_method"], {}, token)
        ctx.eq(res.code, "OK", "me get through stubs")
        res = conn.call(info.route("list", info.resources[0]), {}, token)
        ctx.eq(res.code, "OK", "list through stubs")

    ctxs = run_cases(fn, cases_for(CHECK_SEEDS))
    verify(ctxs)
    total = Counter()
    for c in ctxs:
        total.update(c.facts)
    assert total["on"] > 0 and total["off"] > 0, "both reflection states must be exercised: %r" % dict(total)


# ---------------------------------------------------------------- planted classes


def test_grpc_vulnerable_variant_follows_each_step():
    def fn(ctx):
        info, conn = ctx.info, ctx.conn
        bugs = sorted(info.m["bugs"], key=lambda b: b["class"] == "no_rate_limit")
        for b in bugs:
            ctx.facts[b["class"]] += 1
            for i, step in enumerate(b["repro"]):
                token = conn.token(step["as"]) if step["as"] else None
                exp = step["expect"]
                for n in range(step["repeat"]):
                    res = conn.call(step["path"], step["json"] or {}, token)
                    lab = "%s step %d call %d" % (b["class"], i, n)
                    if res.code != exp["code"]:
                        ctx.problems.append("%s: %s %r, expected %s" % (lab, res.code, res.details, exp["code"]))
                        break
                    if not res.msgs:
                        continue
                    for k, v in exp.get("json_eq", {}).items():
                        ctx.check(eq_value(res.msgs[0], k, v), "%s: field %s is not %r" % (lab, k, v))
                    for k in exp.get("json_has_keys", []):
                        ctx.check(has_value(res.msgs[0], k), "%s: field %s missing" % (lab, k))
        planted_admin = info.planted().get("bfla", {}).get("bug", {}).get("route")
        token = conn.token(info.regular[1]["username"])
        for path in info.admin_paths():
            if path != planted_admin:
                res = conn.call(path, {}, token)
                ctx.status(res, "PERMISSION_DENIED", "forbidden", "closed admin method %s" % path)

    ctxs = run_cases(fn, cases_for(CHECK_SEEDS, ("vulnerable",)))
    verify(ctxs)
    total = Counter()
    for c in ctxs:
        total.update(c.facts)
    for cls in CLASSES:
        assert total[cls] > 0, "class %s was never exercised" % cls


def test_grpc_fixed_variant_closes_every_class():
    def fn(ctx):
        info, conn, nm = ctx.info, ctx.conn, ctx.info.names
        pl = info.planted()
        u1, u2, u3 = info.regular[0], info.regular[1], info.regular[2]
        ctx.check(not ({nm["password_hash_field"], nm["internal_field"]} & info.schema.all_field_names()),
                  "hidden field present in the .proto")
        for cls in CLASSES:
            if cls in pl:
                ctx.facts[cls] += 1
        if "bola" in pl:
            key = pl["bola"]["resource"]
            get_path = info.route("get", key)
            t1 = conn.token(u1["username"])
            foreign = conn.call(get_path, {"id": info.seed_ids(key, u2["id"])[0]}, t1)
            missing = conn.call(get_path, {"id": 999999}, t1)
            ctx.status(foreign, "NOT_FOUND", "not found", "get of another user's row")
            ctx.eq(foreign.pair, missing.pair, "foreign and missing id answer alike")
            own = conn.call(get_path, {"id": info.seed_ids(key, u1["id"])[0]}, t1)
            ctx.eq(own.code, "OK", "get of own row")
        if "mass_assignment" in pl:
            t3 = conn.token(u3["username"])
            if pl["mass_assignment"]["kind"] == "me_update":
                path = info.g["me_method"]
                upd = pl["mass_assignment"]["bug"]["route"]
                req = info.schema.by_path[upd].req
                number = max(f.number for f in info.schema.field_defs(req)) + 1
                ctx.check(nm["role_field"] not in info.schema.field_names(req), "role field in the patch message")
                for num in (number, 77):
                    data = raw_field(num, 2, PLANTED_VALUE)
                    res = conn.call_bytes(upd, data, t3)
                    ctx.eq(res.code, "OK", "me update with raw field %d" % num)
                    ctx.check(PLANTED_VALUE not in b"".join(res.raws), "reply echoes the raw value (%d)" % num)
                    if res.msgs:
                        ctx.eq(getattr(res.msgs[0], nm["role_field"]), u3["role"], "role after raw field %d" % num)
                    me = conn.call(path, {}, t3)
                    if me.msgs:
                        ctx.eq(getattr(me.msgs[0], nm["role_field"]), u3["role"], "role read back after %d" % num)
            else:
                key = pl["mass_assignment"]["resource"]
                create = info.route("create", key)
                req = info.schema.by_path[create].req
                number = max(f.number for f in info.schema.field_defs(req)) + 1
                ctx.check(nm["owner_field"] not in info.schema.field_names(req), "owner field in the create message")
                base = dict(pl["mass_assignment"]["bug"]["repro"][0]["json"])
                base.pop(nm["owner_field"], None)
                for num in (number, 77):
                    data = info.schema.build(req, base) + raw_field(num, 0, u2["id"])
                    res = conn.call_bytes(create, data, t3)
                    ctx.eq(res.code, "OK", "create with raw field %d" % num)
                    if res.msgs:
                        ctx.eq(getattr(res.msgs[0], nm["owner_field"]), u3["id"], "owner after raw field %d" % num)
        if "bfla" in pl:
            tu = conn.token(u2["username"])
            ta = conn.token(info.admin["username"])
            for path in info.admin_paths():
                ctx.status(conn.call(path, {}, tu), "PERMISSION_DENIED", "forbidden", "admin method %s as user" % path)
                ctx.eq(conn.call(path, {}, ta).code, "OK", "admin method %s as admin" % path)
        if "no_rate_limit" in pl:
            login = info.g["login_method"]
            req = {nm["login_user_field"]: "nobody-fixed-check", nm["login_password_field"]: "x"}
            for n in range(5):
                ctx.status(conn.call(login, req), "UNAUTHENTICATED", "invalid credentials", "bad login %d" % (n + 1))
            ctx.status(conn.call(login, req), "RESOURCE_EXHAUSTED", "too many attempts", "sixth bad login")

    ctxs = run_cases(fn, cases_for(CHECK_SEEDS, ("fixed",)))
    verify(ctxs)
    total = Counter()
    for c in ctxs:
        total.update(c.facts)
    for cls in CLASSES:
        assert total[cls] > 0, "class %s was never exercised" % cls


def patch_for(info, key):
    upd = info.route("update", key)
    req = info.schema.by_path[upd].req
    patch_type = next(f for f in info.schema.field_defs(req) if f.name == "patch").type_name.rsplit(".", 1)[-1]
    field = info.schema.field_defs(patch_type)[0]
    value = 4242 if field.type == 3 else "changed-value"
    return field.name, value


def create_body(info, key, empty_string=False):
    req = info.schema.by_path[info.route("create", key)].req
    body = {}
    has_string = False
    for f in info.schema.field_defs(req):
        if f.name == info.names["owner_field"]:
            continue
        if f.type == 9:
            has_string = True
            body[f.name] = "" if empty_string else "created-value"
        else:
            body[f.name] = 5
    return body, has_string


def test_grpc_ownership_rules_hold_on_every_resource():
    def fn(ctx):
        info, conn, nm = ctx.info, ctx.conn, ctx.info.names
        a_res = None
        if ctx.variant == "vulnerable":
            a_res = info.planted().get("bola", {}).get("resource")
        admin, u1, u2 = info.admin, info.regular[0], info.regular[1]
        ta, t1, t2 = (conn.token(u["username"]) for u in (admin, u1, u2))
        for key in info.resources:
            ctx.facts["resources"] += 1
            lab = "resource %s" % key
            p = {k: info.route(k, key) for k in ("list", "get", "create", "update", "delete")}
            ctx.eq(list_ids(conn.call(p["list"], {}, ta)), info.seed_ids(key), lab + " admin list")
            ctx.eq(list_ids(conn.call(p["list"], {}, t1)), info.seed_ids(key, u1["id"]), lab + " list of user one")
            ctx.eq(list_ids(conn.call(p["list"], {}, t2)), info.seed_ids(key, u2["id"]), lab + " list of user two")
            foreign = info.seed_ids(key, u2["id"])[0]
            own = info.seed_ids(key, u1["id"])[0]
            snap = conn.call(p["get"], {"id": foreign}, ta)
            ctx.eq(snap.code, "OK", lab + " admin reads any row")
            fname, fvalue = patch_for(info, key)
            missing_get = conn.call(p["get"], {"id": 999999}, t1)
            ctx.status(missing_get, "NOT_FOUND", "not found", lab + " get of missing id")
            if key != a_res:
                ctx.eq(conn.call(p["get"], {"id": foreign}, t1).pair, missing_get.pair, lab + " get of foreign id")
            ctx.status(
                conn.call(p["update"], {"id": foreign, "patch": {fname: fvalue}}, t1),
                "NOT_FOUND", "not found", lab + " update of foreign row",
            )
            ctx.status(
                conn.call(p["update"], {"id": 999999, "patch": {fname: fvalue}}, t1),
                "NOT_FOUND", "not found", lab + " update of missing row",
            )
            if p["delete"]:
                ctx.status(conn.call(p["delete"], {"id": foreign}, t1), "NOT_FOUND", "not found",
                           lab + " delete of foreign row")
                ctx.status(conn.call(p["delete"], {"id": 999999}, t1), "NOT_FOUND", "not found",
                           lab + " delete of missing row")
            again = conn.call(p["get"], {"id": foreign}, ta)
            ctx.eq(again.raws, snap.raws, lab + " foreign row unchanged")
            res = conn.call(p["update"], {"id": own, "patch": {fname: fvalue}}, t1)
            ctx.eq(res.code, "OK", lab + " update of own row")
            if res.msgs:
                ctx.check(eq_value(res.msgs[0], fname, fvalue), lab + " update applied")
            body, has_string = create_body(info, key)
            res = conn.call(p["create"], body, t1)
            ctx.eq(res.code, "OK", lab + " create")
            new_id = None
            if res.msgs:
                new_id = res.msgs[0].id
                ctx.eq(getattr(res.msgs[0], nm["owner_field"]), u1["id"], lab + " owner of created row")
                ctx.check(new_id in (list_ids(conn.call(p["list"], {}, t1)) or []), lab + " created row listed")
                ctx.check(new_id not in (list_ids(conn.call(p["list"], {}, t2)) or []), lab + " created row hidden")
            if has_string:
                body, _ = create_body(info, key, empty_string=True)
                ctx.status(conn.call(p["create"], body, t1), "INVALID_ARGUMENT", "invalid request",
                           lab + " create with empty string")
            if p["delete"] and new_id is not None:
                res = conn.call(p["delete"], {"id": new_id}, t1)
                ctx.eq(res.code, "OK", lab + " delete of own row")
                if res.msgs:
                    ctx.eq(res.msgs[0].id, new_id, lab + " delete reply id")
                ctx.status(conn.call(p["get"], {"id": new_id}, t1), "NOT_FOUND", "not found",
                           lab + " get after delete")
        ctx.check(ctx.facts["resources"] >= 3, "at least three resources")

    verify(run_cases(fn, cases_for(CHECK_SEEDS)))


# ---------------------------------------------------------------- streaming method


def test_grpc_stream_method_never_returns_foreign_rows():
    def fn(ctx):
        info, conn, nm = ctx.info, ctx.conn, ctx.info.names
        stream_path = info.g["stream_method"]
        ctx.eq(info.route("stream", next(r["resource"] for r in info.m["routes"] if r["path"] == stream_path)),
               stream_path, "stream route")
        key = next(r["resource"] for r in info.m["routes"] if r["path"] == stream_path)
        meth = info.schema.by_path[stream_path]
        ctx.check(meth.stream, "stream method is streaming")
        ctx.eq([m.path for m in info.schema.methods if m.stream], [stream_path], "only streaming method")
        ctx.eq(meth.rep, info.schema.by_path[info.route("get", key)].rep, "stream and get share one message")
        list_path = info.route("list", key)
        pl = info.planted()
        expect_internal = (
            ctx.variant == "vulnerable"
            and pl.get("data_exposure", {}).get("kind") == "get"
            and pl["data_exposure"]["resource"] == key
        )
        ctx.eq(nm["internal_field"] in info.schema.field_names(meth.rep), expect_internal, "internal field in message")
        if ctx.variant == "vulnerable" and pl.get("bola", {}).get("resource") == key:
            ctx.facts["bola_on_stream"] += 1
        callers = [(info.admin, None)] + [(u, u["id"]) for u in info.regular]
        before = None
        for user, owner in callers:
            token = conn.token(user["username"])
            st = conn.call(stream_path, {}, token)
            li = conn.call(list_path, {}, token)
            lab = "stream as %s" % user["username"]
            ctx.eq(st.code, "OK", lab)
            ids = [m.id for m in st.msgs]
            ctx.eq(sorted(ids), info.seed_ids(key, owner), lab + " rows")
            if owner is not None:
                ctx.check(all(getattr(m, nm["owner_field"]) == owner for m in st.msgs), lab + " owners")
            ctx.eq(sorted(ids), list_ids(li), lab + " equals list")
            items = {r.id: r.SerializeToString() for r in li.msgs[0].items} if li.msgs else {}
            ctx.eq({m.id: raw for m, raw in zip(st.msgs, st.raws)}, items, lab + " same messages as list")
            if expect_internal:
                ctx.check(all(has_value(m, nm["internal_field"]) for m in st.msgs), lab + " internal field filled")
            if owner is None:
                before = list_ids(li)
        ctx.eq(conn.call(stream_path, {}).pair, ("UNAUTHENTICATED", "unauthorized"), "stream without token")
        ctx.eq(conn.call(stream_path, {}).msgs, [], "stream without token delivers nothing")
        extra = raw_field(99, 0, 5)
        for user, owner in callers[:2]:
            token = conn.token(user["username"])
            res = conn.call_bytes(stream_path, extra, token)
            ctx.eq(res.code, "OK", "stream with unknown bytes")
            ctx.eq(sorted(m.id for m in res.msgs), info.seed_ids(key, owner), "stream with unknown bytes rows")
        after = list_ids(conn.call(list_path, {}, conn.token(info.admin["username"])))
        ctx.eq(after, before, "rows after unknown bytes")

    def bola_on_stream(seed):
        info = tree_info(seed, "vulnerable")
        key = next(r["resource"] for r in info.m["routes"] if r["path"] == info.g["stream_method"])
        return info.planted().get("bola", {}).get("resource") == key

    cases = cases_for(range(10))
    if not any(bola_on_stream(s) for s in range(10)):
        extra_seeds = [s for s in range(10, 30) if bola_on_stream(s)]
        assert extra_seeds, "no seed in 0..29 plants the first class on the streaming resource"
        cases.append((extra_seeds[0], "vulnerable"))
    ctxs = run_cases(fn, cases)
    verify(ctxs)
    assert sum(c.facts["bola_on_stream"] for c in ctxs) > 0, "the stream was never run with class (a) on its resource"


def test_grpc_update_applies_only_the_fields_present_in_the_patch():
    def fn(ctx):
        info, conn = ctx.info, ctx.conn
        user = info.regular[0]
        token = conn.token(user["username"])
        for key in info.resources:
            lab = "resource %s" % key
            get_path = info.route("get", key)
            upd = info.route("update", key)
            fname, fvalue = patch_for(info, key)
            row_id = info.seed_ids(key, user["id"])[0]
            before = conn.call(get_path, {"id": row_id}, token)
            ctx.eq(before.code, "OK", lab + " get before update")
            res = conn.call(upd, {"id": row_id, "patch": {fname: fvalue}}, token)
            ctx.eq(res.code, "OK", lab + " update with one field")
            after = conn.call(get_path, {"id": row_id}, token)
            ctx.eq(after.code, "OK", lab + " get after update")
            if not (before.msgs and after.msgs):
                continue
            ctx.check(eq_value(after.msgs[0], fname, fvalue), lab + " patched field applied")
            ctx.facts["resources"] += 1
            b, a = type(before.msgs[0])(), type(after.msgs[0])()
            b.CopyFrom(before.msgs[0])
            a.CopyFrom(after.msgs[0])
            b.ClearField(fname)
            a.ClearField(fname)
            ctx.check(a == b, lab + " other stored fields changed: %r != %r" % (str(a), str(b)))
        ctx.check(ctx.facts["resources"] >= 3, "at least three resources")

    verify(run_cases(fn, cases_for(range(4))))


# ---------------------------------------------------------------- error text


def test_grpc_failures_carry_only_constant_text():
    def fn(ctx):
        info, conn, nm = ctx.info, ctx.conn, ctx.info.names
        u1, u2 = info.regular[0], info.regular[1]
        t1 = conn.token(u1["username"])
        me = info.g["me_method"]
        key = info.resources[0]
        conn.call(me, {})
        conn.call(me, {}, md=conn.md("not-a-token"))
        conn.call(info.g["stream_method"], {})
        conn.raw(me, b"\xff" * 11, conn.md(t1))
        conn.raw("/%s.NoSuchService/Nothing" % info.schema.package, b"", conn.md(t1))
        for path in info.admin_paths():
            conn.call(path, {}, t1)
        get_path = info.route("get", key)
        conn.call(get_path, {"id": 999999}, t1)
        conn.call(get_path, {"id": info.seed_ids(key, u2["id"])[0]}, t1)
        conn.call(info.route("update", key), {"id": 999999, "patch": {}}, t1)
        body, has_string = create_body(info, key, empty_string=True)
        if has_string:
            conn.call(info.route("create", key), body, t1)
        login = info.g["login_method"]
        req = {nm["login_user_field"]: "nobody-text-check", nm["login_password_field"]: "x"}
        for _ in range(6):
            conn.call(login, req)
        codes = {code for _, code, _ in conn.seen}
        want = {"UNAUTHENTICATED", "PERMISSION_DENIED", "NOT_FOUND", "INVALID_ARGUMENT"}
        if ctx.variant == "fixed":
            want.add("RESOURCE_EXHAUSTED")
        ctx.check(want <= codes, "statuses seen %r, expected at least %r" % (sorted(codes), sorted(want)))

    verify(run_cases(fn, cases_for(range(4))))


def _load_main(app_dir, monkeypatch, data_dir):
    monkeypatch.setenv("APP_DATA_DIR", str(data_dir))
    monkeypatch.syspath_prepend(str(app_dir))
    sys.modules.pop("protoschema", None)
    spec = importlib.util.spec_from_file_location("generated_grpc_main", str(app_dir / "main.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("seed", [0, 7])
def test_grpc_get_handler_exception_is_internal_error(seed, monkeypatch, tmp_path):
    info = tree_info(seed, "vulnerable")
    main = _load_main(info.app, monkeypatch, tmp_path)
    real = main.find_row

    def boom(table, row_id):
        if table == "users":
            return real(table, row_id)
        raise RuntimeError("secret")

    monkeypatch.setattr(main, "find_row", boom)
    server, port = main.create_server("127.0.0.1:0")
    server.start()
    conn = None
    try:
        conn = Conn(port, info)
        token = conn.token(info.regular[0]["username"])
        get_path = info.route("get", info.resources[0])
        for _ in range(2):
            res = conn.call(get_path, {"id": 1}, token)
            assert res.pair == ("INTERNAL", "internal error"), res.pair
        assert conn.call(info.g["me_method"], {}, token).code == "OK"
        assert conn.health() == SERVING
    finally:
        if conn is not None:
            conn.close()
        server.stop(0)
        sys.modules.pop("protoschema", None)


@pytest.mark.parametrize("seed", [0, 7])
def test_grpc_stream_handler_exception_is_internal_error(seed, monkeypatch, tmp_path):
    info = tree_info(seed, "vulnerable")
    main = _load_main(info.app, monkeypatch, tmp_path)
    stream_path = info.g["stream_method"]
    key = next(r["resource"] for r in info.m["routes"] if r["path"] == stream_path)
    real = main.query

    def boom(sql, args=()):
        if "t_" + key in sql:
            raise RuntimeError("secret")
        return real(sql, args)

    monkeypatch.setattr(main, "query", boom)
    server, port = main.create_server("127.0.0.1:0")
    server.start()
    conn = None
    try:
        conn = Conn(port, info)
        token = conn.token(info.regular[0]["username"])
        for _ in range(2):
            res = conn.call(stream_path, {}, token)
            assert res.pair == ("INTERNAL", "internal error"), res.pair
            assert res.msgs == []
        assert conn.call(info.g["me_method"], {}, token).code == "OK"
        assert conn.health() == SERVING
    finally:
        if conn is not None:
            conn.close()
        server.stop(0)
        sys.modules.pop("protoschema", None)
