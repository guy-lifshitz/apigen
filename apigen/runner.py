import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def app_python():
    env = os.environ.get("APIGEN_APP_PYTHON")
    if env:
        return env
    venv = REPO / ".venv" / "bin" / "python"
    if venv.exists():
        return str(venv)
    return sys.executable


def _app_env(data_dir, db_url):
    env = dict(os.environ)
    if db_url is None:
        env["APP_DATA_DIR"] = str(data_dir)
    else:
        env.pop("APP_DATA_DIR", None)
        env["APP_DATABASE_URL"] = db_url
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def start_app(app_dir, port, data_dir, db_url=None):
    env = _app_env(data_dir, db_url)
    return subprocess.Popen(
        [app_python(), "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(app_dir),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def start_grpc_app(app_dir, port, data_dir, db_url=None):
    env = _app_env(data_dir, db_url)
    return subprocess.Popen(
        [app_python(), "main.py", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(app_dir),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def start_mixed_grpc_app(app_dir, port, grpc_port, data_dir, db_url=None):
    env = _app_env(data_dir, db_url)
    return subprocess.Popen(
        [
            app_python(), "main.py", "--host", "127.0.0.1",
            "--port", str(port), "--grpc-port", str(grpc_port),
        ],
        cwd=str(app_dir),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def stop_app(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    else:
        proc.wait()


def http_request(method, url, payload=None, headers=None, timeout=5.0):
    hdrs = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, err.read()
        except Exception:
            return err.code, b""
    except Exception:
        return 0, b""


def wait_health(base, wait, proc=None):
    deadline = time.monotonic() + max(0.0, float(wait))
    while True:
        if proc is not None and proc.poll() is not None:
            return False
        status, _ = http_request("GET", base + "/health", None, None, 2.0)
        if status == 200:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)
