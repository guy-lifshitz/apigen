import json
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import support

BUG_LINE_RE = re.compile(r"^(B\d+) (\S+) (\S+) (\S+) (\S+)$")
TARGET_RE = re.compile(r"^target http://127\.0\.0\.1:(\d+)$")
RESULT_RE = re.compile(
    r"^RESULT (OK|MISMATCH|NO_RESPONSE) confirmed=(\d+) not_confirmed=(\d+) no_response=(\d+)$"
)


def _lines(stdout):
    return [ln for ln in stdout.splitlines() if ln.strip()]


def _bug_lines(stdout):
    return [ln for ln in _lines(stdout) if BUG_LINE_RE.match(ln)]


def _statuses(stdout):
    return [ln.split()[-1] for ln in _bug_lines(stdout)]


def _port_refuses(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        return s.connect_ex(("127.0.0.1", port)) != 0


def _gen_ok(seed, out, fixed=False):
    r = support.gen(seed, out, fixed=fixed)
    assert r.returncode == 0, f"gen seed={seed} failed rc={r.returncode}: {r.stderr[-500:]}"


class _Stub:
    def __init__(self, health_ok, other_status, other_body):
        class H(BaseHTTPRequestHandler):
            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                if health_ok and self.path.split("?")[0] == "/health":
                    status, body = 200, b'{"status":"ok"}'
                else:
                    status, body = other_status, other_body
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _serve

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        return False


class _PreconditionStub:
    def __init__(self, login_path, me_path, usernames, nm):
        user_key = nm["login_user_field"]
        me_body = json.dumps({"id": 1, nm["role_field"]: nm["user_role"]}).encode()

        class H(BaseHTTPRequestHandler):
            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                path = self.path.split("?")[0]
                if self.command == "GET" and path == "/health":
                    status, body = 200, b'{"status":"ok"}'
                elif self.command == "POST" and path == login_path:
                    try:
                        who = json.loads(raw).get(user_key)
                    except Exception:
                        who = None
                    if who in usernames:
                        status, body = 200, b'{"token":"stub-token-value"}'
                    else:
                        status, body = 500, b'{"detail":"boom"}'
                elif self.command == "GET" and path == me_path:
                    status, body = 200, me_body
                else:
                    status, body = 500, b'{"detail":"boom"}'
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _serve

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        return False


def _assert_all_no_response(r, n_bugs):
    assert r.returncode == 3, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    lines = _lines(r.stdout)
    assert lines and lines[0].startswith("target "), r.stdout
    sts = _statuses(r.stdout)
    assert len(sts) == n_bugs, r.stdout
    assert all(s == "NO_RESPONSE" for s in sts), r.stdout
    assert not any(ln.endswith("CONFIRMED") for ln in lines), r.stdout
    m = RESULT_RE.match(lines[-1])
    assert m and m.group(1) == "NO_RESPONSE", lines[-1]
    assert int(m.group(4)) == n_bugs, lines[-1]


def _check_seed(args):
    seed, base_dir = args
    d = base_dir / f"seed{seed}"
    out = {"seed": seed, "errors": []}
    g = support.gen(seed, d)
    if g.returncode != 0:
        out["errors"].append(f"gen rc={g.returncode} {g.stderr[-300:]}")
        return out
    manifest = support.read_manifest(d)
    n = len(manifest["bugs"])
    for fixed in (False, True):
        tag = "fixed" if fixed else "vuln"
        argv = ["check", d] + (["--fixed"] if fixed else [])
        r = support.run_cli(*argv)
        want = "NOT_CONFIRMED" if fixed else "CONFIRMED"
        errs = out["errors"]
        if r.returncode != 0:
            errs.append(f"{tag}: rc={r.returncode} {r.stdout[-400:]} {r.stderr[-300:]}")
        lines = _lines(r.stdout)
        if not lines or not (tm := TARGET_RE.match(lines[0])):
            errs.append(f"{tag}: bad first line {lines[:1]}")
            port = None
        else:
            port = int(tm.group(1))
        bl = _bug_lines(r.stdout)
        if len(bl) != n:
            errs.append(f"{tag}: {len(bl)} bug lines != {n}")
        if any(ln.split()[-1] != want for ln in bl):
            errs.append(f"{tag}: statuses {[ln.split()[-1] for ln in bl]} want {want}")
        if not lines or not (rm := RESULT_RE.match(lines[-1])) or rm.group(1) != "OK":
            errs.append(f"{tag}: bad RESULT line {lines[-1:]}")
        if port is not None and not _port_refuses(port):
            errs.append(f"{tag}: port {port} still accepts connections")
    return out


def test_ac13_check_seeds_0_19_vulnerable_and_fixed(tmp_path):
    """AC13 check DIR and check DIR --fixed on seeds 0..19: exit 0, statuses, RESULT OK, app stopped."""
    results = support.run_parallel(_check_seed, [(s, tmp_path) for s in range(20)], workers=4)
    failures = [r for r in results if r["errors"]]
    assert not failures, "\n".join(f"seed {r['seed']}: {r['errors']}" for r in failures)
    assert len(results) == 20


def test_ac14_closed_port_no_response_plain(tmp_path):
    """AC14 check --url on a closed port: exit 3, all NO_RESPONSE, RESULT NO_RESPONSE."""
    d = tmp_path / "t"
    _gen_ok(3, d)
    n = len(support.read_manifest(d)["bugs"])
    port = support.free_port()
    r = support.run_cli("check", d, "--url", f"http://127.0.0.1:{port}", "--wait", "1")
    _assert_all_no_response(r, n)


def test_ac14_closed_port_no_response_fixed(tmp_path):
    """AC14 check --fixed --url on a closed port with --wait 1: exit 3, all NO_RESPONSE."""
    d = tmp_path / "t"
    _gen_ok(3, d)
    n = len(support.read_manifest(d)["bugs"])
    port = support.free_port()
    r = support.run_cli("check", d, "--fixed", "--url", f"http://127.0.0.1:{port}", "--wait", "1")
    _assert_all_no_response(r, n)


def test_ac14_stub_health_ok_everything_else_500(tmp_path):
    """AC14 stub answering /health 200 and everything else 500: exit 3, not 0/1."""
    d = tmp_path / "t"
    _gen_ok(3, d)
    n = len(support.read_manifest(d)["bugs"])
    with _Stub(True, 500, b'{"detail":"boom"}') as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_all_no_response(r, n)


def test_ac14_stub_200_empty_json_no_login_token(tmp_path):
    """AC14 stub answering 200 {} to everything (no login token): precondition fails, exit 3."""
    d = tmp_path / "t"
    _gen_ok(3, d)
    n = len(support.read_manifest(d)["bugs"])
    with _Stub(False, 200, b"{}") as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_all_no_response(r, n)


def test_ac14_stub_passes_precondition_then_500_everywhere_else(tmp_path):
    """AC14 stub passing the precondition (health, login token, auth/me 200) then 500: all NO_RESPONSE, exit 3."""
    d = tmp_path / "t"
    _gen_ok(3, d)
    m = support.read_manifest(d)
    me_path = next(r["path"] for r in m["routes"] if r["kind"] == "me_get")
    usernames = {u["username"] for u in m["users"]}
    nm = support.names(m)
    with _PreconditionStub(m["auth"]["login_path"], me_path, usernames, nm) as stub:
        r = support.run_cli("check", d, "--url", stub.base, "--wait", "2")
    _assert_all_no_response(r, len(m["bugs"]))
    r2 = None
    with _PreconditionStub(m["auth"]["login_path"], me_path, usernames, nm) as stub:
        r2 = support.run_cli("check", d, "--fixed", "--url", stub.base, "--wait", "2")
    _assert_all_no_response(r2, len(m["bugs"]))


def _env_with_tmpdir(tmpdir):
    import os

    env = dict(os.environ)
    env["TMPDIR"] = str(tmpdir)
    return env


def test_ac21_early_dying_app_exits_3_and_leaves_tmpdir_empty(tmp_path):
    """AC21 app that exits at import: exit 3, every bug NO_RESPONSE, TMPDIR empty afterwards."""
    import shutil

    src = tmp_path / "src"
    _gen_ok(3, src)
    n = len(support.read_manifest(src)["bugs"])
    broken = tmp_path / "broken"
    shutil.copytree(src, broken)
    (broken / "app" / "main.py").write_text("import sys\nsys.exit(7)\n", encoding="utf-8")
    tdir = tmp_path / "tmp-owned"
    tdir.mkdir()
    r = support.run_cli("check", broken, "--wait", "5", env=_env_with_tmpdir(tdir))
    _assert_all_no_response(r, n)
    assert list(tdir.iterdir()) == [], [p.name for p in tdir.iterdir()]


_LIVE_ASGI = '''
async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
        return
    if scope["type"] != "http":
        return
    await receive()
    if scope["path"] == "/health":
        status, body = 200, b'{"status":"ok"}'
    else:
        status, body = 500, b'{"detail":"boom"}'
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
    })
    await send({"type": "http.response.body", "body": body})
'''


def test_ac21_live_self_started_app_stopped_on_no_response(tmp_path):
    """AC21 self-started app alive (health 200, all else 500): exit 3, NO_RESPONSE, app stopped, TMPDIR empty."""
    import shutil
    import time

    src = tmp_path / "src"
    _gen_ok(3, src)
    n = len(support.read_manifest(src)["bugs"])
    live = tmp_path / "live"
    shutil.copytree(src, live)
    (live / "app" / "main.py").write_text(_LIVE_ASGI, encoding="utf-8")
    tdir = tmp_path / "tmp-owned"
    tdir.mkdir()
    r = support.run_cli("check", live, "--wait", "5", env=_env_with_tmpdir(tdir))
    _assert_all_no_response(r, n)
    tm = TARGET_RE.match(_lines(r.stdout)[0])
    assert tm, r.stdout
    port = int(tm.group(1))
    refused = False
    deadline = time.time() + 2
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
        except OSError:
            refused = True
            break
        if time.time() > deadline:
            break
        time.sleep(0.1)
    assert refused, f"port {port} still accepts connections after check exited (orphan app)"
    assert list(tdir.iterdir()) == [], [p.name for p in tdir.iterdir()]


def test_ac21_early_death_start_attempts_at_most_3(tmp_path):
    """AC21 app dying at import: exit 3, all NO_RESPONSE, at most 3 start attempts in total (exactly 3)."""
    import shutil

    src = tmp_path / "src"
    _gen_ok(3, src)
    n = len(support.read_manifest(src)["bugs"])
    broken = tmp_path / "broken"
    shutil.copytree(src, broken)
    counter = tmp_path / "counter.txt"
    (broken / "app" / "main.py").write_text(
        "import sys\n"
        f"with open({str(counter)!r}, 'a') as f:\n"
        "    f.write('start\\n')\n"
        "sys.exit(7)\n",
        encoding="utf-8",
    )
    tdir = tmp_path / "tmp-owned"
    tdir.mkdir()
    r = support.run_cli("check", broken, "--wait", "5", env=_env_with_tmpdir(tdir))
    _assert_all_no_response(r, n)
    lines = counter.read_text(encoding="utf-8").splitlines() if counter.exists() else []
    assert len(lines) == 3, f"start attempts={len(lines)}"


def test_ac21_successful_fixed_check_leaves_tmpdir_empty(tmp_path):
    """AC21 after a successful check --fixed, TMPDIR is empty."""
    src = tmp_path / "src"
    _gen_ok(3, src)
    tdir = tmp_path / "tmp-owned"
    tdir.mkdir()
    r = support.run_cli("check", src, "--fixed", env=_env_with_tmpdir(tdir))
    assert r.returncode == 0, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    assert list(tdir.iterdir()) == [], [p.name for p in tdir.iterdir()]


def test_ac15_check_nonexistent_dir_is_usage_error(tmp_path):
    """AC15 nonexistent DIR: exit 2 with stderr."""
    r = support.run_cli("check", tmp_path / "does-not-exist")
    assert r.returncode == 2, f"rc={r.returncode} err={r.stderr[-300:]}"
    assert r.stderr.strip(), "stderr empty"


def test_ac15_check_dir_without_manifest_is_usage_error(tmp_path):
    """AC15 DIR without manifest.json: exit 2 with stderr."""
    d = tmp_path / "empty"
    d.mkdir()
    r = support.run_cli("check", d)
    assert r.returncode == 2, f"rc={r.returncode} err={r.stderr[-300:]}"
    assert r.stderr.strip(), "stderr empty"


def test_ac15_check_malformed_manifest_is_usage_error(tmp_path):
    """AC15 malformed manifest.json: exit 2 with stderr."""
    d = tmp_path / "bad"
    d.mkdir()
    (d / "manifest.json").write_text("{not json", encoding="utf-8")
    r = support.run_cli("check", d)
    assert r.returncode == 2, f"rc={r.returncode} err={r.stderr[-300:]}"
    assert r.stderr.strip(), "stderr empty"


def test_ac15_fixed_expectation_against_vulnerable_app_is_mismatch(tmp_path):
    """AC15 check --fixed --url against the running vulnerable app: exit 1, RESULT MISMATCH, CONFIRMED lines."""
    d = tmp_path / "t"
    _gen_ok(3, d)
    n = len(support.read_manifest(d)["bugs"])
    data = tmp_path / "data"
    data.mkdir()
    with support.AppProc(d / "app", data) as app:
        r = support.run_cli("check", d, "--fixed", "--url", app.base)
    assert r.returncode == 1, f"rc={r.returncode} out={r.stdout[-600:]} err={r.stderr[-300:]}"
    lines = _lines(r.stdout)
    assert lines and lines[0] == f"target {app.base}", lines[:1]
    sts = _statuses(r.stdout)
    assert len(sts) == n and all(s == "CONFIRMED" for s in sts), r.stdout
    m = RESULT_RE.match(lines[-1])
    assert m and m.group(1) == "MISMATCH", lines[-1]
    assert int(m.group(2)) == n
