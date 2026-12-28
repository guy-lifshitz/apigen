import json
import shutil
import tempfile
from pathlib import Path

from . import checker, generate, protoschema, runner
from .checker import CONFIRMED, NO_RESPONSE, UsageError


def _validate(manifest):
    try:
        block = manifest["mixed"]
        if not isinstance(block, dict):
            raise TypeError("mixed")
        data = block["data"]
        if not isinstance(data, str) or data not in ("graphql", "grpc"):
            raise UsageError("unsupported data protocol in manifest.json: %s" % checker._one_line(repr(data)))
        part = manifest[data]
        if not isinstance(part, dict):
            raise TypeError(data)
        keys = ("path", "me_query") if data == "graphql" else ("proto_file", "me_method")
        for key in keys:
            if not isinstance(part[key], str):
                raise TypeError("%s %s" % (data, key))
        allowed = ("rest", data)
        for route in manifest["routes"]:
            if route.get("protocol") not in allowed:
                raise UsageError("a route has a missing or unknown protocol in manifest.json")
        for bug in manifest["bugs"]:
            if bug.get("protocol") not in allowed:
                raise UsageError("an error entry has a missing or unknown protocol in manifest.json")
            for step in bug["repro"]:
                if step.get("protocol") not in allowed:
                    raise UsageError("a step has a missing or unknown protocol in manifest.json")
    except (KeyError, TypeError, AttributeError) as exc:
        raise UsageError("malformed manifest.json: %s" % checker._one_line(exc))
    return data


def _targets(data, url, grpc_url):
    if data != "grpc":
        if grpc_url is not None:
            raise UsageError("--grpc-url is only for a mixed manifest with gRPC data")
    elif grpc_url is not None and url is None:
        raise UsageError("--grpc-url needs --url")
    elif url is not None and grpc_url is None:
        raise UsageError("--grpc-url is needed with --url for gRPC data")
    if url is not None and not url.startswith(("http://", "https://")):
        raise UsageError("invalid url: %s" % checker._one_line(url))
    address = checker._grpc_address(grpc_url) if grpc_url is not None else None
    base = url.rstrip("/") if url is not None else None
    return base, address


def _prepare(directory, manifest, fixed):
    block = manifest["grpc"]
    path = Path(directory) / block["proto_file"]
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError(
            "cannot read the proto file %s: %s" % (checker._one_line(block["proto_file"]), checker._one_line(exc))
        )
    try:
        model = protoschema.parse(text)
    except ValueError as exc:
        raise UsageError(
            "malformed proto file %s: %s" % (checker._one_line(block["proto_file"]), checker._one_line(exc))
        )
    table = checker._grpc_table(model)
    if fixed:
        built = checker._grpc_built(manifest)
        checker._grpc_subset(model, built)
        model = built
    try:
        checker._grpc_method(table, block["me_method"])
        for bug in manifest["bugs"]:
            for step in bug["repro"]:
                if step["protocol"] == "grpc":
                    checker._grpc_method(table, step["path"])
        table = checker._grpc_table(model)
        me = checker._grpc_method(table, block["me_method"])
        me_payload = protoschema.encode(model, me["request"], {})
        steps = {}
        for bug in manifest["bugs"]:
            for step in bug["repro"]:
                if step["protocol"] != "grpc":
                    continue
                method = checker._grpc_method(table, step["path"])
                body = step.get("json")
                body = {} if body is None else body
                steps[id(step)] = (step, method, protoschema.encode(model, method["request"], body))
    except ValueError as exc:
        raise UsageError("request does not fit the proto file: %s" % checker._one_line(exc))
    except (KeyError, TypeError, AttributeError) as exc:
        raise UsageError("malformed manifest.json: %s" % checker._one_line(exc))
    return {"model": model, "me_payload": me_payload, "steps": steps}


def _proved(grpc, channel, base, manifest, prepared, token, timeout):
    scheme = manifest["auth"]["scheme"]
    if manifest["mixed"]["data"] == "graphql":
        block = manifest["graphql"]
        status, body = checker._gql_post(
            base, block["path"], block["me_query"], None, checker._headers(scheme, token), timeout
        )
        return (
            status == 200 and body is not None and not body.get("errors") and isinstance(body.get("data"), dict)
        )
    status, _ = checker._grpc_invoke(
        grpc, channel, manifest["grpc"]["me_method"], False, prepared["me_payload"],
        checker._grpc_metadata(scheme, token), timeout,
    )
    return status == "OK"


def _tokens(grpc, channel, base, manifest, prepared, timeout):
    creds = {u["username"]: u["password"] for u in manifest["users"]}
    names = manifest["names"]
    tokens = {}
    for who in checker._used_users(manifest):
        if who not in creds:
            return None
        status, raw = runner.http_request(
            "POST",
            base + manifest["auth"]["login_path"],
            {names["login_user_field"]: who, names["login_password_field"]: creds[who]},
            None,
            timeout,
        )
        if status != 200:
            return None
        try:
            token = json.loads(raw.decode("utf-8")).get("token")
        except (ValueError, AttributeError):
            return None
        if not isinstance(token, str) or not token:
            return None
        if _proved(grpc, channel, base, manifest, prepared, token, timeout):
            tokens[who] = token
    fresh = None
    if manifest.get("register") is not None:
        fresh, secret = checker._fresh_account()
        if not checker._rest_registered(base, manifest, fresh, secret, timeout):
            return None
        token = checker._rest_login(base, manifest, fresh, secret, timeout)
        if token is None:
            return None
        if _proved(grpc, channel, base, manifest, prepared, token, timeout):
            tokens[fresh] = token
    return tokens, fresh


def _run_steps(grpc, channel, base, manifest, prepared, tokens, timeout, fixed=False, fresh=None):
    scheme = manifest["auth"]["scheme"]

    def judge_one(bug, who):
        verdict = CONFIRMED
        for original in bug["repro"]:
            step = checker._fresh_step(original, who) if who is not None else original
            if step["protocol"] == "rest":
                verdict = checker._run_step(base, scheme, tokens, step, timeout)
            elif step["protocol"] == "graphql":
                verdict = checker._gql_run_step(base, scheme, tokens, step, timeout)
            else:
                _, method, payload = prepared["steps"][id(original)]
                verdict = checker._grpc_run_step(
                    grpc, channel, manifest, prepared, tokens, (step, method, payload), timeout
                )
            if verdict != CONFIRMED:
                break
        return verdict

    statuses = {}
    for bug in checker._ordered(manifest["bugs"]):
        statuses[bug["id"]] = judge_one(bug, None)
    if fresh is not None:
        checker._merge_fresh(manifest, fixed, statuses, lambda bug: judge_one(bug, fresh))
    return statuses


def _target(base, address):
    return base if address is None else "%s grpc %s" % (base, address)


def _judge(grpc, base, address, manifest, prepared, fixed, wait, timeout, proc=None):
    ready = runner.wait_health(base, wait, proc)
    if address is not None:
        ready = checker._grpc_ready(grpc, address, wait, proc) and ready
    if proc is not None and proc.poll() is not None:
        statuses = {b["id"]: NO_RESPONSE for b in manifest["bugs"]}
        return checker._report(_target(base, address), manifest, statuses, fixed), False
    channel = grpc.insecure_channel(address, options=checker.CHANNEL_OPTIONS) if address is not None else None
    try:
        ready_tokens = _tokens(grpc, channel, base, manifest, prepared, timeout)
        if ready_tokens is None:
            statuses = {b["id"]: NO_RESPONSE for b in manifest["bugs"]}
        else:
            tokens, fresh = ready_tokens
            statuses = _run_steps(grpc, channel, base, manifest, prepared, tokens, timeout, fixed, fresh)
    finally:
        if channel is not None:
            channel.close()
    return checker._report(_target(base, address), manifest, statuses, fixed), ready


def _run_local(grpc, directory, manifest, prepared, fixed, wait, timeout, temps, db_url=None):
    data = manifest["mixed"]["data"]
    if fixed:
        holder = tempfile.mkdtemp(prefix="apigen-tree-")
        temps.append(holder)
        try:
            generate.generate(
                manifest["seed"], Path(holder) / "tree", fixed=True, proto="mixed",
                db="sqlite" if db_url is None else "postgres",
            )
        except Exception as exc:
            raise UsageError("cannot generate the fixed tree: %s" % checker._one_line(exc))
        app_dir = Path(holder) / "tree" / "app"
    else:
        app_dir = Path(directory) / "app"
        if not app_dir.is_dir():
            raise UsageError("app directory not found in %s" % checker._one_line(directory))
    data_dir = tempfile.mkdtemp(prefix="apigen-data-")
    temps.append(data_dir)
    report = None
    for _attempt in range(checker.START_ATTEMPTS):
        port = runner.free_port()
        address = None
        if data == "grpc":
            grpc_port = runner.free_port()
            while grpc_port == port:
                grpc_port = runner.free_port()
            address = "127.0.0.1:%d" % grpc_port
            proc = runner.start_mixed_grpc_app(app_dir, port, grpc_port, data_dir, db_url)
        else:
            proc = runner.start_app(app_dir, port, data_dir, db_url)
        base = "http://127.0.0.1:%d" % port
        try:
            report, ready = _judge(grpc, base, address, manifest, prepared, fixed, wait, timeout, proc)
            died_early = not ready and proc.poll() is not None
        finally:
            runner.stop_app(proc)
        if not died_early:
            break
    return report


def check(directory, manifest, fixed, url, grpc_url, wait, timeout, db_url=None):
    data = _validate(manifest)
    base, address = _targets(data, url, grpc_url)
    prepared = None
    grpc = None
    if data == "grpc":
        prepared = _prepare(directory, manifest, fixed)
        grpc = checker._grpc_import()
    if base is not None:
        report, _ready = _judge(grpc, base, address, manifest, prepared, fixed, wait, timeout)
        return report
    temps = []
    try:
        return _run_local(grpc, directory, manifest, prepared, fixed, wait, timeout, temps, db_url)
    finally:
        for path in temps:
            shutil.rmtree(path, ignore_errors=True)
