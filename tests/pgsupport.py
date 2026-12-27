"""Support for tests that run generated applications against a PostgreSQL server.

The server comes from one of three places, in this order:

1. the environment variable APIGEN_TEST_PG_URL (a service container; admin URL without a password, trust
   authentication). Every test gets its own database, created before and dropped after the test.
2. a temporary cluster created once per session from the server programs found on PATH, in the directory named by
   APIGEN_PG_BIN, or in the usual package directory on macOS. It listens on 127.0.0.1 only, on a free port, and is
   stopped and removed when the process ends.
3. nothing: the tests are skipped with a clear reason; when the environment variable CI is set, the missing
   server is a failure instead.

All SQL that the tests themselves run goes through a small child process started with the application
interpreter (APIGEN_APP_PYTHON), so the test interpreter does not need a database driver.
"""
import atexit
import getpass
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit, urlunsplit

import pytest

import support

SKIP_REASON = "no PostgreSQL available: set APIGEN_TEST_PG_URL or install the server binaries"
HOMEBREW_BIN = "/opt/homebrew/opt/postgresql@16/bin"
DB_WAIT_SECONDS = 30

_ROOT = Path(tempfile.mkdtemp(prefix="apigen-pgt-"))
atexit.register(shutil.rmtree, str(_ROOT), True)
_TREES = {}
_TREE_LOCK = threading.Lock()

_SQL_SCRIPT = """
import json, sys
import psycopg
req = json.load(sys.stdin)
out = []
with psycopg.connect(req["url"], autocommit=True, connect_timeout=10) as conn:
    for sql, params in req["statements"]:
        cur = conn.execute(sql, params or None)
        if cur.description is not None:
            out = [list(r) for r in cur.fetchall()]
print(json.dumps(out, default=str))
"""


# ---------------------------------------------------------------- running SQL


def pg_exec(url, sql, params=None, timeout=90):
    """Run one statement (or a list of (sql, params) pairs) on the database; rows of the last result."""
    statements = sql if isinstance(sql, list) else [(sql, params)]
    res = subprocess.run(
        [support.app_python(), "-c", _SQL_SCRIPT],
        input=json.dumps({"url": url, "statements": statements}),
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(_ROOT),
    )
    if res.returncode != 0:
        raise RuntimeError("sql helper failed rc=%s: %s" % (res.returncode, res.stderr[-600:]))
    return json.loads(res.stdout.strip().splitlines()[-1])


def ident(name):
    return '"' + name.replace('"', '""') + '"'


def count_rows(url, table, schema="apigen_app"):
    return pg_exec(url, "SELECT count(*) FROM %s.%s" % (ident(schema), ident(table)))[0][0]


def table_names(url, schema="apigen_app"):
    rows = pg_exec(url, "SELECT table_name FROM information_schema.tables WHERE table_schema = %s", [schema])
    return sorted(r[0] for r in rows)


# ---------------------------------------------------------------- url helpers


def with_db(url, name):
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/" + name, "", ""))


def with_password(url, password):
    parts = urlsplit(url)
    user = parts.username or os.environ.get("PGUSER") or getpass.getuser()
    host = parts.hostname or "127.0.0.1"
    port = ":%d" % parts.port if parts.port else ""
    return urlunsplit((parts.scheme, "%s:%s@%s%s" % (user, password, host, port), parts.path, "", ""))


def dead_url(password="pw-never-printed-0123"):
    """A URL with a password and a port on which nothing listens."""
    return "postgresql://%s:%s@127.0.0.1:%d/nodb" % ("apigen_user", password, support.free_port())


# ---------------------------------------------------------------- the server


def _find_bins():
    initdb, pg_ctl = shutil.which("initdb"), shutil.which("pg_ctl")
    if initdb and pg_ctl:
        return initdb, pg_ctl
    for directory in (os.environ.get("APIGEN_PG_BIN"), HOMEBREW_BIN):
        if directory and (Path(directory) / "initdb").is_file() and (Path(directory) / "pg_ctl").is_file():
            return str(Path(directory) / "initdb"), str(Path(directory) / "pg_ctl")
    return None


class Server:
    def __init__(self, admin_url, cluster_dir=None, pg_ctl=None):
        self.admin_url = admin_url
        self.cluster_dir = cluster_dir
        self.pg_ctl = pg_ctl
        self._down = False

    def fresh_db(self):
        name = "apigen_t_" + secrets.token_hex(6)
        pg_exec(self.admin_url, "CREATE DATABASE %s" % ident(name))
        return with_db(self.admin_url, name), name

    def create_named(self, name):
        pg_exec(self.admin_url, "CREATE DATABASE %s" % ident(name))
        return with_db(self.admin_url, name)

    def drop_db(self, name):
        try:
            pg_exec(self.admin_url, "DROP DATABASE IF EXISTS %s WITH (FORCE)" % ident(name))
        except Exception:
            pass

    def shutdown(self):
        if self._down or self.cluster_dir is None:
            return
        self._down = True
        data = Path(self.cluster_dir) / "data"
        try:
            subprocess.run(
                [self.pg_ctl, "-D", str(data), "-m", "fast", "-w", "-t", "30", "stop"],
                capture_output=True, text=True, timeout=60,
            )
        except Exception:
            pass
        shutil.rmtree(self.cluster_dir, True)


def _start_cluster(bins):
    initdb, pg_ctl = bins
    base = "/private/tmp" if Path("/private/tmp").is_dir() else None
    cluster = tempfile.mkdtemp(prefix="apigen-pg-", dir=base)
    env = dict(os.environ)
    if sys.platform == "darwin":
        env["LC_ALL"] = "en_US.UTF-8"
    data = Path(cluster) / "data"
    try:
        res = subprocess.run(
            [initdb, "-D", str(data), "-U", "postgres", "-A", "trust", "-E", "UTF8", "--no-sync"],
            capture_output=True, text=True, timeout=180, env=env,
        )
        if res.returncode != 0:
            raise RuntimeError("initdb failed: " + (res.stderr or res.stdout)[-600:])
        port = support.free_port()
        opts = "-c listen_addresses=127.0.0.1 -p %d -k %s -c fsync=off -c synchronous_commit=off" % (port, cluster)
        res = subprocess.run(
            [pg_ctl, "-D", str(data), "-o", opts, "-l", str(Path(cluster) / "server.log"), "-w", "-t", "60", "start"],
            capture_output=True, text=True, timeout=120, env=env,
        )
        if res.returncode != 0:
            raise RuntimeError("pg_ctl start failed: " + (res.stderr or res.stdout)[-600:])
    except BaseException:
        shutil.rmtree(cluster, True)
        raise
    srv = Server("postgresql://postgres@127.0.0.1:%d/postgres" % port, cluster, pg_ctl)
    atexit.register(srv.shutdown)
    return srv


_SERVER = None
_SERVER_LOCK = threading.Lock()


def get_server():
    """The session server, or a skip (a failure when CI is set) when none is available."""
    global _SERVER
    with _SERVER_LOCK:
        if _SERVER is None:
            url = os.environ.get("APIGEN_TEST_PG_URL")
            if url:
                _SERVER = Server(url)
            else:
                bins = _find_bins()
                if bins is not None:
                    _SERVER = _start_cluster(bins)
        server = _SERVER
    if server is None:
        if os.environ.get("CI"):
            pytest.fail(SKIP_REASON)
        pytest.skip(SKIP_REASON)
    return server


@pytest.fixture(scope="session")
def pg_server():
    return get_server()


@pytest.fixture
def pg_url(pg_server):
    """The URL of a fresh empty database, dropped after the test."""
    url, name = pg_server.fresh_db()
    try:
        yield url
    finally:
        pg_server.drop_db(name)


# ---------------------------------------------------------------- trees


def gen_tree(root, seed, proto="rest", db=None, fixed=False, extra=()):
    args = ["new", "--seed", str(seed), "--out", str(root), "--proto", proto]
    if db is not None:
        args += ["--db", db]
    if fixed:
        args.append("--fixed")
    args += list(extra)
    res = support.run_cli(*args, timeout=120)
    assert res.returncode == 0, "generation failed rc=%s: %s" % (res.returncode, res.stderr[-400:])
    return Path(root)


def tree(seed, proto="rest", db="postgres", fixed=False):
    """A generated tree, made once per process and shared; returns a TreeInfo."""
    key = (seed, proto, db, fixed)
    with _TREE_LOCK:
        if key not in _TREES:
            out = _ROOT / ("%s-%d-%s-%s" % (proto, seed, db, "f" if fixed else "v"))
            gen_tree(out, seed, proto, db, fixed)
            _TREES[key] = TreeInfo(out)
        return _TREES[key]


def scratch_dir(prefix="data-"):
    return tempfile.mkdtemp(dir=str(_ROOT), prefix=prefix)


class TreeInfo:
    def __init__(self, root):
        self.dir = Path(root)
        self.app = self.dir / "app"
        self.m = support.read_manifest(self.dir)
        self.names = self.m["names"]
        self.proto = self.m["protocol"]
        self.data = self.m["mixed"]["data"] if self.proto == "mixed" else self.proto
        if self.proto == "mixed":
            self.kind = "mixed-grpc" if self.data == "grpc" else "http"
        else:
            self.kind = "grpc" if self.proto == "grpc" else "http"
        self.seed_data = json.loads((self.app / "seed_data.json").read_text(encoding="utf-8"))
        self.routes = [r for r in self.m["routes"] if r.get("protocol", self.data) == self.data]
        self.users = self.m["users"]
        self.admin = support.admin_user(self.m)
        self.regular = support.regular_users(self.m)
        self.resources = []
        skip = {"id", "created_at", self.names["owner_field"], self.names["internal_field"]}
        for r in self.routes:
            if r["kind"] != "list":
                continue
            key = r["resource"]
            table = "t_" + key
            rows = self.seed_data[table]
            fields = [f for f in rows[0] if f not in skip]
            types = {f: ("int" if isinstance(rows[0][f], int) and not isinstance(rows[0][f], bool) else "str") for f in fields}
            self.resources.append(SimpleNamespace(key=key, table=table, rows=rows, fields=fields, types=types))

    @property
    def tables(self):
        return sorted(self.seed_data)

    def route(self, kind, resource=None):
        for r in self.routes:
            if r["kind"] == kind and r.get("resource") == resource:
                return r
        return None

    def seed_ids(self, resource, owner=None):
        return sorted(
            o["id"] for o in self.m["seed_objects"]
            if o["resource"] == resource and (owner is None or o["owner_id"] == owner)
        )

    def base_values(self, res):
        row = res.rows[0]
        return {f: row[f] for f in res.fields}


# ---------------------------------------------------------------- application processes


class AppExited(AssertionError):
    pass


class App:
    """One generated application as a child process, on SQLite (data_dir) or PostgreSQL (db_url)."""

    def __init__(self, tree_info, db_url=None, data_dir=None, env=None):
        self.tree = tree_info
        self.kind = tree_info.kind
        self.db_url = db_url
        self.data_dir = data_dir
        self.extra_env = dict(env or {})
        self.proc = None
        self.base = None
        self.grpc_addr = None
        self.started_at = None
        self._out = None
        self._err = None

    def launch(self, port=None, grpc_port=None):
        env = dict(os.environ)
        env.pop("APP_DATA_DIR", None)
        env.pop("APP_DATABASE_URL", None)
        if self.db_url is not None:
            env["APP_DATABASE_URL"] = self.db_url
        elif self.data_dir is not None:
            env["APP_DATA_DIR"] = str(self.data_dir)
        for key, value in self.extra_env.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        port = port or support.free_port()
        py = support.app_python()
        if self.kind == "http":
            cmd = [py, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(port)]
            self.base = "http://127.0.0.1:%d" % port
        elif self.kind == "grpc":
            cmd = [py, "main.py", "--host", "127.0.0.1", "--port", str(port)]
            self.grpc_addr = "127.0.0.1:%d" % port
        else:
            grpc_port = grpc_port or support.free_port()
            while grpc_port == port:
                grpc_port = support.free_port()
            cmd = [py, "main.py", "--host", "127.0.0.1", "--port", str(port), "--grpc-port", str(grpc_port)]
            self.base = "http://127.0.0.1:%d" % port
            self.grpc_addr = "127.0.0.1:%d" % grpc_port
        self._out = tempfile.TemporaryFile()
        self._err = tempfile.TemporaryFile()
        self.started_at = time.monotonic()
        self.proc = subprocess.Popen(
            cmd, cwd=str(self.tree.app), env=env, stdin=subprocess.DEVNULL, stdout=self._out, stderr=self._err,
        )
        return self.proc

    @staticmethod
    def _read(fh):
        try:
            fh.flush()
            fh.seek(0)
            return fh.read().decode("utf-8", "replace")
        except Exception:
            return ""

    def stdout_text(self):
        return self._read(self._out)

    def stderr_text(self):
        return self._read(self._err)

    def tail(self):
        return self.stderr_text()[-1500:]

    def probe(self):
        if self.kind == "grpc":
            return support.grpc_serving(self.grpc_addr)
        status, _ = support.http("GET", self.base + "/health", timeout=2)
        return status == 200

    def wait_ready(self, timeout=30):
        deadline = time.monotonic() + timeout
        while True:
            if self.proc.poll() is not None:
                raise AppExited("application exited rc=%s; stderr tail:\n%s" % (self.proc.returncode, self.tail()))
            if self.probe():
                return self
            if time.monotonic() > deadline:
                tail = self.tail()
                self.stop()
                raise AssertionError("application not ready within %ss; stderr tail:\n%s" % (timeout, tail))
            time.sleep(0.1)

    def wait_exit(self, timeout):
        """Return the exit code, or None when the process is still running after timeout seconds."""
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def start(self):
        for attempt in range(3):
            self.launch()
            try:
                return self.wait_ready()
            except AppExited:
                self.stop()
                if attempt == 2:
                    raise
        raise AssertionError("unreachable")

    def stop(self):
        p = self.proc
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for fh in (self._out, self._err):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        self._out = self._err = None

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.stop()
            raise

    def __exit__(self, *exc):
        self.stop()
        return False


def run_app_pair(tree_info, db_url):
    """(sqlite application, postgres application), both started; the caller stops them."""
    lite = App(tree_info, data_dir=scratch_dir())
    pg = App(tree_info, db_url=db_url)
    try:
        lite.start()
        pg.start()
    except BaseException:
        lite.stop()
        pg.stop()
        raise
    return lite, pg


# ---------------------------------------------------------------- gRPC messages from the schema file


class GrpcSchema:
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
                self.by_path["/%s.%s/%s" % (self.package, svc.name, m.name)] = SimpleNamespace(
                    req=m.input_type.rsplit(".", 1)[-1],
                    rep=m.output_type.rsplit(".", 1)[-1],
                    stream=bool(m.server_streaming),
                )
        self._classes = {}

    def cls(self, name):
        from google.protobuf import message_factory

        if name not in self._classes:
            self._classes[name] = message_factory.GetMessageClass(self.pool.FindMessageTypeByName(self.package + "." + name))
        return self._classes[name]

    def build(self, name, obj):
        from google.protobuf import json_format

        return json_format.ParseDict(obj, self.cls(name)()).SerializeToString()

    def field_defs(self, name):
        for msg in self.file.message_type:
            if msg.name == name:
                return list(msg.field)
        raise KeyError(name)


_PROTOC_LOCK = threading.Lock()


def _ident_bytes(data):
    return data


class GrpcClient:
    def __init__(self, address, manifest):
        import grpc

        self.grpc = grpc
        self.manifest = manifest
        self.channel = grpc.insecure_channel(address, options=(("grpc.enable_http_proxy", 0),))

    def close(self):
        self.channel.close()

    def metadata(self, token):
        if token is None:
            return None
        if self.manifest["auth"]["scheme"] == "jwt":
            return (("authorization", "Bearer " + token),)
        return (("x-api-key", token),)

    def call(self, schema, path, obj, token=None, timeout=10):
        """(code name, details, [message as dict]); a request that cannot be built is a client error."""
        from google.protobuf import json_format

        meth = schema.by_path[path]
        try:
            data = schema.build(meth.req, obj)
        except Exception as exc:
            return ("CLIENT_ERROR", type(exc).__name__, [])
        raws = []
        try:
            if meth.stream:
                call = self.channel.unary_stream(path, request_serializer=_ident_bytes, response_deserializer=_ident_bytes)
                raws.extend(call(data, metadata=self.metadata(token), timeout=timeout))
            else:
                call = self.channel.unary_unary(path, request_serializer=_ident_bytes, response_deserializer=_ident_bytes)
                raws.append(call(data, metadata=self.metadata(token), timeout=timeout))
            code, details = "OK", ""
        except self.grpc.RpcError as exc:
            code, details = exc.code().name, exc.details() or ""
        cls = schema.cls(meth.rep)
        return (code, details, [json_format.MessageToDict(cls.FromString(r)) for r in raws])


# ---------------------------------------------------------------- shared small helpers


DRIVER_TEXT_RE = re.compile(
    r"psycopg|postgres|sqlstate|traceback|relation \"|syntax error|apigen_app|dbname=|password authentication|"
    r"connection (?:refused|to server)|operationalerror|programmingerror|dataerror",
    re.I,
)


def lines_of(text):
    return [ln for ln in text.splitlines() if ln.strip()]
