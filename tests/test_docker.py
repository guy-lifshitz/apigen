import os
import subprocess
import tempfile
import time
from pathlib import Path

os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "0")

import pytest

import support


def _docker(*args, timeout=600):
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _host_port(name):
    res = _docker("port", name, "8000/tcp", timeout=30)
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.startswith("127.0.0.1:"):
            return int(line.rsplit(":", 1)[1])
    return None


def _run_docker_check(proto):
    """Docker build/run of seed 4: /health 200 within 30 s, non-root, no manifest*, no leak words in /app."""
    try:
        info = _docker("info", timeout=60)
        docker_ok = info.returncode == 0
        detail = (info.stderr or info.stdout)[-500:]
    except (OSError, subprocess.SubprocessError) as exc:
        docker_ok = False
        detail = repr(exc)
    if not docker_ok:
        pytest.fail(f"docker is unreachable (DOCKER_HOST={os.environ.get('DOCKER_HOST')!r}): {detail}")

    name = f"apigen-itest-{proto}-{os.getpid()}"
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "gen"
        if proto == "rest":
            res = support.gen(4, out)
        else:
            res = support.run_cli("new", "--seed", "4", "--out", out, "--proto", proto)
        assert res.returncode == 0, f"generation failed rc={res.returncode}: {res.stderr}"
        app_dir = out / "app"
        assert (app_dir / "Dockerfile").is_file(), "DIR/app/Dockerfile missing"

        try:
            build = _docker("build", "-t", name, str(app_dir))
            assert build.returncode == 0, f"docker build failed:\n{build.stdout[-1500:]}\n{build.stderr[-1500:]}"

            run = _docker("run", "-d", "--name", name, "-p", "127.0.0.1::8000", name, timeout=120)
            assert run.returncode == 0, f"docker run failed: {run.stderr}"
            t0 = time.monotonic()

            status = 0
            port = None
            if proto == "grpc":
                import grpc

                reply = None
                last_error = None
                while True:
                    if port is None:
                        port = _host_port(name)
                    if port is not None:
                        channel = grpc.insecure_channel(f"127.0.0.1:{port}")
                        try:
                            call = channel.unary_unary(
                                "/grpc.health.v1.Health/Check",
                                request_serializer=lambda b: b,
                                response_deserializer=lambda b: b,
                            )
                            reply = call(b"", timeout=2)
                            if reply == b"\x08\x01":
                                break
                        except grpc.RpcError as exc:
                            last_error = repr(exc)[:200]
                        finally:
                            channel.close()
                    if time.monotonic() - t0 > 30:
                        break
                    time.sleep(0.25)
                assert reply == b"\x08\x01", (
                    f"Health/Check not SERVING within 30 s (port={port}, reply={reply!r}, error={last_error})"
                )

                pip = _docker("run", "--rm", "--entrypoint", "python", name, "-m", "pip", "list", timeout=120)
                assert pip.returncode == 0, f"pip list failed: {pip.stderr}"
                assert "grpcio-tools" not in pip.stdout.lower(), f"grpcio-tools in image:\n{pip.stdout}"
                tools_dir = _docker(
                    "run", "--rm", "--entrypoint", "sh", name,
                    "-c", "find / -type d -name grpc_tools 2>/dev/null",
                    timeout=120,
                )
                assert tools_dir.stdout.strip() == "", f"grpc_tools directory in image: {tools_dir.stdout}"
            else:
                while True:
                    if port is None:
                        port = _host_port(name)
                    if port is not None:
                        status, _ = support.http("GET", f"http://127.0.0.1:{port}/health", timeout=2)
                        if status == 200:
                            break
                    if time.monotonic() - t0 > 30:
                        break
                    time.sleep(0.25)
                assert status == 200, f"/health not 200 within 30 s (port={port}, last status={status})"

            uid = _docker("exec", name, "id", "-u", timeout=60)
            assert uid.returncode == 0, f"docker exec id -u failed: {uid.stderr}"
            assert uid.stdout.strip() != "0", "container runs as root"

            names = _docker(
                "run", "--rm", "--entrypoint", "sh", name,
                "-c", "find /app -iname 'manifest*'",
                timeout=120,
            )
            assert names.returncode == 0, f"find in image failed: {names.stderr}"
            assert names.stdout.strip() == "", f"manifest* files in image: {names.stdout}"

            leaks = _docker(
                "run", "--rm", "--entrypoint", "sh", name,
                "-c", 'grep -rEil "$1" /app',
                "sh", support.LEAK_RE.pattern,
                timeout=120,
            )
            assert leaks.returncode == 1, (
                f"grep rc={leaks.returncode}, expected 1 (no matches); "
                f"stdout={leaks.stdout!r} stderr={leaks.stderr!r}"
            )
            assert leaks.stdout.strip() == "", f"leak words found in image /app: {leaks.stdout}"
        finally:
            _docker("rm", "-f", name, timeout=120)
            _docker("rmi", name, timeout=120)


def test_ac16_docker_build_run_health_nonroot_and_no_leaks():
    """AC16 docker build/run of seed 4 (rest)."""
    _run_docker_check("rest")


def test_ac21_graphql_docker_build_run_health_nonroot_and_no_leaks():
    """AC21 docker build/run of seed 4 (graphql)."""
    _run_docker_check("graphql")


def test_grpc_docker_build_run_health_nonroot_and_no_leaks():
    """Build and run seed 4 (grpc) in Docker: the Health check answers SERVING within 30 s, the user is not root,
    the image has no manifest files, no leak words in /app, and no grpcio-tools."""
    _run_docker_check("grpc")
