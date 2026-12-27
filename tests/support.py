import hashlib
import http.client as _httpc
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

DENYLIST5 = ("crapi", "vampi", "workshop", "mechanic", "player")


def extra_denylist():
    raw = os.environ.get("APIGEN_DENYLIST")
    if not raw:
        return []
    return [ln.strip().lower() for ln in raw.splitlines() if ln.strip()]

LEAK_RE = re.compile(
    r"\b(vuln\w*|bug\w*|plant\w*|insecure|secure|unsafe|exploit\w*|flaw\w*|fixed|patched|variant"
    r"|manifest|ground.?truth|idor|bola|bfla|owasp|mass.?assign\w*|proof|repro\w*|todo|fixme)\b",
    re.I,
)


def app_python():
    env = os.environ.get("APIGEN_APP_PYTHON")
    if env:
        return env
    venv = REPO / ".venv" / "bin" / "python"
    if venv.exists():
        return str(venv)
    return sys.executable


def run_cli(*args, cwd=None, env=None, timeout=300):
    e = dict(os.environ if env is None else env)
    prev = e.get("PYTHONPATH")
    e["PYTHONPATH"] = str(REPO) + (os.pathsep + prev if prev else "")
    return subprocess.run(
        [sys.executable, "-m", "apigen", *[str(a) for a in args]],
        cwd=str(cwd) if cwd is not None else str(REPO),
        env=e,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def gen(seed, out, fixed=False):
    args = ["new", "--seed", str(seed), "--out", str(out)]
    if fixed:
        args.append("--fixed")
    return run_cli(*args)


def tree_hash(directory):
    root = Path(directory)
    h = hashlib.sha256()
    files = sorted(
        (p for p in root.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    for p in files:
        rel = p.relative_to(root).as_posix().encode("utf-8")
        h.update(len(rel).to_bytes(8, "big"))
        h.update(rel)
        data = p.read_bytes()
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)
    return h.hexdigest()


def read_manifest(directory):
    return json.loads((Path(directory) / "manifest.json").read_text(encoding="utf-8"))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http(method, url, json=None, headers=None, timeout=5):
    import json as _json

    hdrs = dict(headers or {})
    data = None
    if json is not None:
        data = _json.dumps(json).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        try:
            status, raw = e.code, e.read()
        except Exception:
            return (e.code, None)
    except (urllib.error.URLError, OSError, _httpc.HTTPException, TimeoutError):
        return (0, None)
    try:
        body = _json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        body = None
    return (status, body)


class _EarlyExit(Exception):
    pass


class AppProc:
    def __init__(self, app_dir, data_dir):
        self.app_dir = str(app_dir)
        self.data_dir = str(data_dir)
        self.proc = None
        self.base = None
        self.started_in = None
        self._err = None

    def start(self):
        attempts = 3
        for attempt in range(attempts):
            try:
                return self._start_once()
            except _EarlyExit as e:
                if self._err is not None:
                    self._err.close()
                    self._err = None
                if attempt == attempts - 1:
                    raise AssertionError(str(e)) from None
        raise AssertionError("unreachable")

    def _start_once(self):
        port = free_port()
        self.base = f"http://127.0.0.1:{port}"
        env = dict(os.environ)
        env["APP_DATA_DIR"] = self.data_dir
        self._err = tempfile.TemporaryFile()
        t0 = time.monotonic()
        self.proc = subprocess.Popen(
            [app_python(), "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=self.app_dir,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=self._err,
        )
        deadline = t0 + 30
        while True:
            if self.proc.poll() is not None:
                raise _EarlyExit(
                    f"app exited early rc={self.proc.returncode}; stderr tail:\n{self._tail()}"
                )
            status, _ = http("GET", self.base + "/health", timeout=2)
            if status == 200:
                self.started_in = time.monotonic() - t0
                return self
            if time.monotonic() > deadline:
                tail = self._tail()
                self.stop()
                raise AssertionError(f"app /health not 200 within 30s; stderr tail:\n{tail}")
            time.sleep(0.1)

    def _tail(self):
        try:
            self._err.flush()
            self._err.seek(0)
            return self._err.read().decode("utf-8", "replace")[-2000:]
        except Exception:
            return ""

    def stop(self):
        p = self.proc
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        if self._err is not None:
            try:
                self._err.close()
            except Exception:
                pass
            self._err = None

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.stop()
            raise

    def __exit__(self, *exc):
        self.stop()
        return False


def names(manifest):
    return manifest["names"]


def login(base, manifest, username):
    nm = names(manifest)
    user_rec = next(u for u in manifest["users"] if u["username"] == username)
    status, body = http(
        "POST",
        base + manifest["auth"]["login_path"],
        json={
            nm["login_user_field"]: username,
            nm["login_password_field"]: user_rec["password"],
        },
    )
    assert status == 200, f"login {username} -> {status} {body}"
    assert isinstance(body, dict) and "token" in body, f"login body {body}"
    return body["token"]


def auth_headers(manifest, token):
    if manifest["auth"]["scheme"] == "jwt":
        return {"Authorization": f"Bearer {token}"}
    return {"X-API-Key": token}


def user(manifest, index):
    return manifest["users"][index]


def admin_user(manifest):
    return next(u for u in manifest["users"] if u["role"] == names(manifest)["admin_role"])


def regular_users(manifest):
    return [u for u in manifest["users"] if u["role"] != names(manifest)["admin_role"]]


def run_parallel(fn, items, workers=4):
    workers = max(1, min(int(workers), 4))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(fn, items))


HEALTH_METHOD = "/grpc.health.v1.Health/Check"
SERVING_BYTES = b"\x08\x01"


def gen_mixed(seed, out, fixed=False):
    args = ["new", "--seed", str(seed), "--out", str(out), "--proto", "mixed"]
    if fixed:
        args.append("--fixed")
    return run_cli(*args)


def mixed_data(seed):
    """Data protocol of a mixed application, from the named random stream of the seed."""
    from apigen.prng import Stream

    return "grpc" if Stream(seed, "mixed:data").chance(1, 2) else "graphql"


def grpc_serving(address, timeout=2):
    import grpc

    channel = grpc.insecure_channel(address, options=(("grpc.enable_http_proxy", 0),))
    try:
        return channel.unary_unary(HEALTH_METHOD)(b"", timeout=timeout) == SERVING_BYTES
    except grpc.RpcError:
        return False
    finally:
        channel.close()


def open_mixed_app(app_dir, data_dir, data):
    """The started application of a mixed tree: one HTTP port, plus a gRPC port for gRPC data."""
    if data == "grpc":
        return MixedGrpcApp(app_dir, data_dir)
    return AppProc(app_dir, data_dir)


class MixedGrpcApp:
    """A generated mixed application with gRPC data, started with its own launch command and two ports."""

    def __init__(self, app_dir, data_dir, port=None, grpc_port=None):
        self.app_dir = str(app_dir)
        self.data_dir = str(data_dir)
        self.fixed_ports = (port, grpc_port)
        self.proc = None
        self.port = None
        self.grpc_port = None
        self.base = None
        self.grpc_addr = None
        self.started_in = None
        self._err = None

    def launch(self, port, grpc_port):
        env = dict(os.environ)
        env["APP_DATA_DIR"] = self.data_dir
        self._err = tempfile.TemporaryFile()
        self.port, self.grpc_port = port, grpc_port
        self.base = f"http://127.0.0.1:{port}"
        self.grpc_addr = f"127.0.0.1:{grpc_port}"
        self.proc = subprocess.Popen(
            [app_python(), "main.py", "--host", "127.0.0.1", "--port", str(port), "--grpc-port", str(grpc_port)],
            cwd=self.app_dir,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=self._err,
        )
        return self.proc

    def start(self):
        attempts = 3
        for attempt in range(attempts):
            try:
                return self._start_once()
            except _EarlyExit as e:
                if self._err is not None:
                    self._err.close()
                    self._err = None
                if attempt == attempts - 1:
                    raise AssertionError(str(e)) from None
        raise AssertionError("unreachable")

    def _start_once(self):
        port, grpc_port = self.fixed_ports
        if port is None:
            port = free_port()
        if grpc_port is None:
            grpc_port = free_port()
            while grpc_port == port:
                grpc_port = free_port()
        t0 = time.monotonic()
        self.launch(port, grpc_port)
        deadline = t0 + 30
        while True:
            if self.proc.poll() is not None:
                raise _EarlyExit(f"app exited early rc={self.proc.returncode}; stderr tail:\n{self.tail()}")
            status, _ = http("GET", self.base + "/health", timeout=2)
            if status == 200:
                self.started_in = time.monotonic() - t0
                return self
            if time.monotonic() > deadline:
                tail = self.tail()
                self.stop()
                raise AssertionError(f"app /health not 200 within 30s; stderr tail:\n{tail}")
            time.sleep(0.1)

    def tail(self):
        try:
            self._err.flush()
            self._err.seek(0)
            return self._err.read().decode("utf-8", "replace")[-2000:]
        except Exception:
            return ""

    def stop(self):
        p = self.proc
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        if self._err is not None:
            try:
                self._err.close()
            except Exception:
                pass
            self._err = None

    def __enter__(self):
        try:
            return self.start()
        except BaseException:
            self.stop()
            raise

    def __exit__(self, *exc):
        self.stop()
        return False
