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


def _host_port(name, container_port=8000):
    res = _docker("port", name, f"{container_port}/tcp", timeout=30)
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.startswith("127.0.0.1:"):
            return int(line.rsplit(":", 1)[1])
    return None


def _run_docker_check(proto):
    """Docker build/run of one seed per protocol (seed 4; seed 0 for mixed with gRPC data): /health 200
    within 30 s, non-root, no manifest*, no leak words in /app."""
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
        seed = 0 if proto == "mixed-grpc" else 4
        if proto == "rest":
            res = support.gen(4, out)
        else:
            cli_proto = "mixed" if proto.startswith("mixed-") else proto
            res = support.run_cli("new", "--seed", str(seed), "--out", out, "--proto", cli_proto)
        assert res.returncode == 0, f"generation failed rc={res.returncode}: {res.stderr}"
        app_dir = out / "app"
        assert (app_dir / "Dockerfile").is_file(), "DIR/app/Dockerfile missing"

        try:
            build = _docker("build", "-t", name, str(app_dir))
            assert build.returncode == 0, f"docker build failed:\n{build.stdout[-1500:]}\n{build.stderr[-1500:]}"

            publish = ["-p", "127.0.0.1::8000"]
            if proto == "mixed-grpc":
                publish += ["-p", "127.0.0.1::50051"]
            run = _docker("run", "-d", "--name", name, *publish, name, timeout=120)
            assert run.returncode == 0, f"docker run failed: {run.stderr}"
            t0 = time.monotonic()

            status = 0
            port = None
            if proto in ("grpc", "mixed-grpc"):
                import grpc

                if proto == "mixed-grpc":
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
                    port = None

                reply = None
                last_error = None
                while True:
                    if port is None:
                        port = _host_port(name, 50051 if proto == "mixed-grpc" else 8000)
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


# ---------------------------------------------------------------- compose with the PostgreSQL engine


def _compose(name, compose_file, *args, timeout=900):
    return _docker("compose", "-p", name, "-f", str(compose_file), *args, timeout=timeout)


def _require_docker():
    try:
        info = _docker("info", timeout=60)
        ok = info.returncode == 0
        detail = (info.stderr or info.stdout)[-500:]
    except (OSError, subprocess.SubprocessError) as exc:
        ok = False
        detail = repr(exc)
    if not ok:
        pytest.fail(f"docker is unreachable (DOCKER_HOST={os.environ.get('DOCKER_HOST')!r}): {detail}")


def _compose_host_port(name, compose_file, service, container_port):
    res = _compose(name, compose_file, "port", service, str(container_port), timeout=60)
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.startswith("127.0.0.1:"):
            return int(line.rsplit(":", 1)[1])
    return None


def _compose_check(proto, seed, tag):
    """Bring up the application and its PostgreSQL service with compose, wait until it answers, check it from
    outside with `apigen check --url`, confirm that the database has no published port, and always remove the
    project, its volumes and the images it built."""
    _require_docker()
    name = f"apigen-pg-{tag}-{os.getpid()}"
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "gen"
        res = support.run_cli("new", "--seed", str(seed), "--out", out, "--proto", proto, "--db", "postgres")
        assert res.returncode == 0, f"generation failed rc={res.returncode}: {res.stderr}"
        compose_file = out / "app" / "compose.yaml"
        assert compose_file.is_file(), "app/compose.yaml missing"
        manifest = support.read_manifest(out)
        grpc_data = proto == "mixed" and manifest["mixed"]["data"] == "grpc"
        try:
            up = _compose(name, compose_file, "up", "-d", "--build")
            assert up.returncode == 0, f"compose up failed:\n{up.stdout[-1500:]}\n{up.stderr[-1500:]}"
            t0 = time.monotonic()
            port = None
            status = 0
            while True:
                if port is None:
                    port = _compose_host_port(name, compose_file, "app", 8000)
                if port is not None:
                    status, _ = support.http("GET", f"http://127.0.0.1:{port}/health", timeout=2)
                    if status == 200:
                        break
                state = _compose(name, compose_file, "ps", "app", "--format", "{{.State}}", timeout=60)
                assert "exited" not in state.stdout and "dead" not in state.stdout, (
                    "app container stopped:\n" + _compose(name, compose_file, "logs", "--no-color", "app", timeout=60).stdout[-1500:]
                )
                if time.monotonic() - t0 > 90:
                    break
                time.sleep(0.5)
            assert status == 200, f"/health not 200 within 90 s (port={port}, last status={status})"

            argv = ["check", str(out), "--url", f"http://127.0.0.1:{port}", "--wait", "10"]
            if grpc_data:
                grpc_port = _compose_host_port(name, compose_file, "app", 50051)
                assert grpc_port is not None, "gRPC port 50051 is not published on 127.0.0.1"
                argv += ["--grpc-url", f"127.0.0.1:{grpc_port}"]
            check = support.run_cli(*argv, timeout=300)
            assert check.returncode == 0, f"check rc={check.returncode}\n{check.stdout[-800:]}\n{check.stderr[-400:]}"
            lines = [ln for ln in check.stdout.splitlines() if ln.strip()]
            bug_lines = [ln for ln in lines if ln.startswith("B")]
            assert bug_lines and all(ln.endswith(" CONFIRMED") for ln in bug_lines), lines
            assert lines[-1].startswith("RESULT OK "), lines[-1]

            assert _compose_host_port(name, compose_file, "postgres", 5432) is None, "the database port is published"
            ports = _compose(name, compose_file, "ps", "postgres", "--format", "{{.Ports}}", timeout=60)
            assert "->" not in ports.stdout, f"the database publishes a port: {ports.stdout!r}"
            listing = _docker("ps", "--filter", f"label=com.docker.compose.project={name}", "--format", "{{.Ports}}", timeout=60)
            assert "0.0.0.0" not in listing.stdout and "[::]" not in listing.stdout, listing.stdout
            assert "5432->" not in listing.stdout, listing.stdout
        finally:
            _compose(name, compose_file, "down", "-v", "--rmi", "local", timeout=300)


def test_compose_postgres_rest_seed_comes_up_and_every_error_is_confirmed():
    """compose up for seed 4 (REST, PostgreSQL): the application answers on a loopback port, `apigen check --url`
    confirms every error, the database has no published port, and the project is removed afterwards."""
    _compose_check("rest", 4, "rest")


def test_compose_postgres_mixed_grpc_seed_comes_up_and_every_error_is_confirmed():
    """compose up for seed 0 (mixed with gRPC data, PostgreSQL): both ports are published on the loopback,
    `apigen check --url --grpc-url` confirms every error, and the project is removed afterwards."""
    _compose_check("mixed", 0, "mixedgrpc")


# ---------------------------------------------------------------- one image per protocol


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


def test_mixed_graphql_docker_build_run_health_nonroot_and_no_leaks():
    """AC17: build and run seed 4 (mixed application with GraphQL data) in Docker: /health answers 200 within 30 s,
    the user is not root, the image has no manifest files and no leak words in /app."""
    _run_docker_check("mixed-graphql")


def test_mixed_grpc_docker_build_run_health_nonroot_and_no_leaks():
    """AC17: build and run seed 0 (mixed application with gRPC data) in Docker with both ports published: /health
    answers 200 and the Health check on the gRPC port answers SERVING within 30 s, the user is not root, the
    image has no manifest files, no leak words in /app, and no grpc_tools."""
    _run_docker_check("mixed-grpc")
