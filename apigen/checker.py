import json
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path

from . import generate, pgurl, planner, protoschema, render_grpc, runner

CONFIRMED = "CONFIRMED"
NOT_CONFIRMED = "NOT_CONFIRMED"
NO_RESPONSE = "NO_RESPONSE"
PASSED = "PASSED"
FAILED = "FAILED"
CONTROL_STATUS = {CONFIRMED: PASSED, NOT_CONFIRMED: FAILED, NO_RESPONSE: NO_RESPONSE}
START_ATTEMPTS = 3
HEALTH_PATH = "/grpc.health.v1.Health/Check"
SERVING = b"\x08\x01"
ADDRESS_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):([0-9]{1,5})")
CHANNEL_OPTIONS = (
    ("grpc.enable_http_proxy", 0),
    ("grpc.initial_reconnect_backoff_ms", 100),
    ("grpc.min_reconnect_backoff_ms", 100),
    ("grpc.max_reconnect_backoff_ms", 500),
)
UNANSWERED = ("UNAVAILABLE", "DEADLINE_EXCEEDED", "INTERNAL", "UNKNOWN")


class UsageError(Exception):
    pass


class Report:
    def __init__(self, lines, result, code):
        self.lines = lines
        self.result = result
        self.code = code


def tree_engine(directory):
    return "postgres" if (Path(directory) / "app" / "compose.yaml").is_file() else "sqlite"


def _database_rule(directory, url, db_url):
    if url is not None:
        if db_url is not None:
            raise UsageError("--db-url cannot be used together with --url")
        return None
    engine = tree_engine(directory)
    if db_url is None:
        if engine == "postgres":
            raise UsageError("--db-url is required to check a PostgreSQL tree without --url")
        return None
    if engine != "postgres":
        raise UsageError("--db-url is only for a tree made for PostgreSQL")
    if not pgurl.address_ok(db_url):
        raise UsageError("--db-url is not a valid PostgreSQL address")
    return db_url


def _load_manifest(directory):
    root = Path(directory)
    if not root.is_dir():
        raise UsageError("not a directory: %s" % directory)
    path = root / "manifest.json"
    if not path.is_file():
        raise UsageError("manifest.json not found in %s" % directory)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UsageError("malformed manifest.json: %s" % exc)
    try:
        if not isinstance(data, dict):
            raise TypeError("not an object")
        if not isinstance(data["seed"], int) or isinstance(data["seed"], bool):
            raise TypeError("seed")
        if data["auth"]["scheme"] not in ("jwt", "apikey"):
            raise TypeError("auth scheme")
        if not isinstance(data["auth"]["login_path"], str) or not isinstance(data["prefix"], str):
            raise TypeError("paths")
        if not isinstance(data["names"], dict):
            raise TypeError("names")
        if data.get("register") is not None and (
            not isinstance(data["register"], str) or not data["register"]
        ):
            raise TypeError("register")
        for key in ("login_user_field", "login_password_field"):
            if not isinstance(data["names"][key], str) or not data["names"][key]:
                raise TypeError(key)
        if "protocol" in data and (
            not isinstance(data["protocol"], str)
            or data["protocol"] not in ("rest", "graphql", "grpc", "mixed")
        ):
            raise UsageError("unsupported protocol in manifest.json: %r" % (data["protocol"],))
        if data.get("protocol") == "grpc":
            block = data["grpc"]
            for key in ("proto_file", "login_method", "me_method"):
                if not isinstance(block[key], str):
                    raise TypeError("grpc " + key)
        if data.get("protocol") == "graphql":
            block = data["graphql"]
            for key in ("path", "login_query", "me_query"):
                if not isinstance(block[key], str):
                    raise TypeError("graphql " + key)
        if data.get("protocol") != "mixed" and not any(route["kind"] == "me_get" for route in data["routes"]):
            raise TypeError("no me_get route")
        creds = {}
        for user in data["users"]:
            creds[user["username"]] = user["password"]
        for route in data["routes"]:
            route["kind"], route["path"]
        if not isinstance(data["bugs"], list) or not data["bugs"]:
            raise TypeError("bugs must be a non-empty list")
        for bug in data["bugs"]:
            bug["id"], bug["class"], bug["method"], bug["route"]
            if not isinstance(bug["repro"], list) or not bug["repro"]:
                raise TypeError("repro of %s must be a non-empty list" % _one_line(bug["id"]))
            for step in bug["repro"]:
                step["method"], step["path"]
                _check_expect(step["expect"])
                step.get("as")
            if "control" in bug:
                _check_control(bug, data.get("protocol") == "mixed")
    except (KeyError, TypeError, AttributeError) as exc:
        raise UsageError("malformed manifest.json: %s" % _one_line(exc))
    return data


def _check_expect(expect):
    if not isinstance(expect, dict) or not expect:
        raise TypeError("expect must be a non-empty object")


def _check_control(bug, mixed):
    control = bug["control"]
    if not isinstance(control, dict):
        raise TypeError("control of %s is not an object" % _one_line(bug["id"]))
    control["method"], control["path"]
    _check_expect(control["expect"])
    if mixed and control.get("protocol") != bug.get("protocol"):
        raise TypeError("control of %s has another protocol than the error" % _one_line(bug["id"]))


def _require_controls(manifest, fixed):
    if not fixed:
        return
    for bug in manifest["bugs"]:
        if "control" not in bug:
            raise UsageError(
                "manifest.json has no control step for %s; generate the tree again with this version of apigen"
                % _one_line(bug["id"])
            )


LAST_CLASSES = ("no_rate_limit", "rate_limit_per_request")


def _ordered(bugs):
    return [b for b in bugs if b["class"] not in LAST_CLASSES] + [
        b for b in bugs if b["class"] in LAST_CLASSES
    ]


def merge_status(first, second, fixed):
    if NO_RESPONSE in (first, second):
        return NO_RESPONSE
    if first == second:
        return first
    return CONFIRMED if fixed else NOT_CONFIRMED


def _is_id(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _fresh_account():
    return "apigen-" + secrets.token_hex(6), secrets.token_hex(8)


def _fresh_eligible(manifest, bug):
    cls = bug["class"]
    if cls in ("bola", "mass_assignment", "bfla", "no_depth_limit"):
        return True
    if cls != "data_exposure":
        return False
    for route in manifest["routes"]:
        if route["kind"] != "me_get":
            continue
        if route.get("operation"):
            if bug.get("operation") == route["operation"]:
                return True
        elif bug.get("route") == route["path"]:
            return True
    return False


def _fresh_step(step, name):
    if step.get("as") is None:
        return step
    out = dict(step)
    out["as"] = name
    return out


def _fresh_bug(bug, name):
    out = dict(bug)
    out["repro"] = [_fresh_step(step, name) for step in bug["repro"]]
    return out


def _merge_fresh(manifest, fixed, statuses, judge):
    eligible = [b for b in _ordered(manifest["bugs"]) if _fresh_eligible(manifest, b)]
    ordered = [b for b in eligible if b["class"] != "mass_assignment"] + [
        b for b in eligible if b["class"] == "mass_assignment"
    ]
    for bug in ordered:
        statuses[bug["id"]] = merge_status(statuses[bug["id"]], judge(bug), fixed)


def _rest_registered(base, manifest, name, secret, timeout):
    names = manifest["names"]
    status, raw = runner.http_request(
        "POST",
        base + manifest["register"],
        {names["login_user_field"]: name, names["login_password_field"]: secret},
        None,
        timeout,
    )
    if status != 201:
        return False
    try:
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, AttributeError):
        return False
    return isinstance(body, dict) and _is_id(body.get("id"))


def _rest_login(base, manifest, name, secret, timeout):
    names = manifest["names"]
    status, raw = runner.http_request(
        "POST",
        base + manifest["auth"]["login_path"],
        {names["login_user_field"]: name, names["login_password_field"]: secret},
        None,
        timeout,
    )
    if status != 200:
        return None
    try:
        token = json.loads(raw.decode("utf-8")).get("token")
    except (ValueError, UnicodeDecodeError, AttributeError):
        return None
    if not isinstance(token, str) or not token:
        return None
    return token


def _gql_registered(base, manifest, name, secret, timeout):
    names = manifest["names"]
    field = manifest["register"]
    query = "mutation($user: String!, $password: String!) { %s(%s: $user, %s: $password) { id } }" % (
        field, names["login_user_field"], names["login_password_field"],
    )
    status, body = _gql_post(
        base, manifest["graphql"]["path"], query, {"user": name, "password": secret}, None, timeout
    )
    if status != 200 or body is None or body.get("errors"):
        return False
    data = body.get("data")
    entry = data.get(field) if isinstance(data, dict) else None
    return isinstance(entry, dict) and _is_id(entry.get("id"))


def _gql_login(base, manifest, name, secret, timeout):
    login_op = next((r.get("operation") for r in manifest["routes"] if r["kind"] == "login"), None)
    if not isinstance(login_op, str):
        return None
    block = manifest["graphql"]
    status, body = _gql_post(
        base, block["path"], block["login_query"], {"user": name, "password": secret}, None, timeout
    )
    if status != 200 or body is None or body.get("errors"):
        return None
    data = body.get("data")
    entry = data.get(login_op) if isinstance(data, dict) else None
    token = entry.get("token") if isinstance(entry, dict) else None
    if not isinstance(token, str) or not token:
        return None
    return token


def _is_graphql(manifest):
    return manifest.get("protocol") == "graphql"


def _gql_post(base, path, query, variables, headers, timeout):
    payload = {"query": query}
    if variables is not None:
        payload["variables"] = variables
    status, raw = runner.http_request("POST", base + path, payload, headers, timeout)
    if status == 0:
        return status, None
    try:
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return status, None
    return status, body if isinstance(body, dict) else None


def _gql_precheck(base, manifest, wait, timeout, proc=None, fixed=False):
    if not runner.wait_health(base, wait, proc):
        return None
    block = manifest["graphql"]
    login_op = next((r.get("operation") for r in manifest["routes"] if r["kind"] == "login"), None)
    if not isinstance(login_op, str):
        return None
    creds = {u["username"]: u["password"] for u in manifest["users"]}
    scheme = manifest["auth"]["scheme"]
    tokens = {}
    for name in _used_users(manifest, fixed):
        if name not in creds:
            return None
        status, body = _gql_post(
            base, block["path"], block["login_query"], {"user": name, "password": creds[name]}, None, timeout
        )
        if status != 200 or body is None or body.get("errors"):
            return None
        data = body.get("data")
        entry = data.get(login_op) if isinstance(data, dict) else None
        token = entry.get("token") if isinstance(entry, dict) else None
        if not isinstance(token, str) or not token:
            return None
        status, body = _gql_post(
            base, block["path"], block["me_query"], None, _headers(scheme, token), timeout
        )
        if status != 200 or body is None or body.get("errors") or not isinstance(body.get("data"), dict):
            return None
        tokens[name] = token
    fresh = None
    if manifest.get("register") is not None:
        fresh, secret = _fresh_account()
        if not _gql_registered(base, manifest, fresh, secret, timeout):
            return None
        token = _gql_login(base, manifest, fresh, secret, timeout)
        if token is None:
            return None
        status, body = _gql_post(
            base, block["path"], block["me_query"], None, _headers(scheme, token), timeout
        )
        if status == 200 and body is not None and not body.get("errors") and isinstance(body.get("data"), dict):
            tokens[fresh] = token
    return tokens, fresh


def _gql_judge_body(expect, body):
    errors = body.get("errors")
    errs = errors if isinstance(errors, list) else []
    if expect.get("no_errors") and errs:
        return NOT_CONFIRMED
    if "error_code" in expect:
        if not errs:
            return NOT_CONFIRMED
        for err in errs:
            ext = err.get("extensions") if isinstance(err, dict) else None
            if not isinstance(ext, dict) or ext.get("code") != expect["error_code"]:
                return NOT_CONFIRMED
    if "error_count" in expect and len(errs) != expect["error_count"]:
        return NOT_CONFIRMED
    if errs and "error_code" not in expect and "error_count" not in expect:
        return NOT_CONFIRMED
    if "data_path" in expect or "json_eq" in expect or "json_has_keys" in expect:
        value = body.get("data")
        for key in expect.get("data_path") or []:
            value = value.get(key) if isinstance(value, dict) else None
        if "data_path" in expect and value is None:
            return NOT_CONFIRMED
        if "json_has_keys" in expect:
            if not isinstance(value, dict) or any(k not in value for k in expect["json_has_keys"]):
                return NOT_CONFIRMED
        if "json_eq" in expect:
            if not isinstance(value, dict):
                return NOT_CONFIRMED
            for key, want in expect["json_eq"].items():
                if key not in value or value[key] != want:
                    return NOT_CONFIRMED
    return CONFIRMED


def _gql_run_step(base, scheme, tokens, step, timeout):
    who = step.get("as")
    if who is not None and who not in tokens:
        return NO_RESPONSE
    headers = _headers(scheme, tokens.get(who) if who is not None else None)
    expect = step.get("expect") or {}
    try:
        repeat = max(1, int(step.get("repeat", 1) or 1))
    except (TypeError, ValueError):
        repeat = 1
    payload = step.get("json")
    for _ in range(repeat):
        status, raw = runner.http_request(step["method"], base + step["path"], payload, headers, timeout)
        if status == 0 or status >= 500:
            return NO_RESPONSE
        try:
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return NO_RESPONSE
        if not isinstance(body, dict):
            return NO_RESPONSE
        if "status_in" in expect and status not in expect["status_in"]:
            return NOT_CONFIRMED
        verdict = _gql_judge_body(expect, body)
        if verdict != CONFIRMED:
            return verdict
    return CONFIRMED


def _headers(scheme, token):
    if token is None:
        return {}
    if scheme == "jwt":
        return {"Authorization": "Bearer " + token}
    return {"X-API-Key": token}


def _me_path(manifest):
    for route in manifest["routes"]:
        if route["kind"] == "me_get":
            return route["path"]
    raise UsageError("malformed manifest.json: no me_get route")


def _used_users(manifest, fixed=False):
    names = []
    for bug in _ordered(manifest["bugs"]):
        steps = list(bug["repro"])
        if fixed:
            steps.append(bug["control"])
        for step in steps:
            who = step.get("as")
            if who is not None and who not in names:
                names.append(who)
    for user in manifest["users"]:
        if user.get("operator") is True and user["username"] not in names:
            names.append(user["username"])
    return names


def _precheck(base, manifest, wait, timeout, proc=None, fixed=False):
    if not runner.wait_health(base, wait, proc):
        return None
    creds = {u["username"]: u["password"] for u in manifest["users"]}
    scheme = manifest["auth"]["scheme"]
    tokens = {}
    user_key = manifest["names"]["login_user_field"]
    pass_key = manifest["names"]["login_password_field"]
    for name in _used_users(manifest, fixed):
        if name not in creds:
            return None
        status, raw = runner.http_request(
            "POST",
            base + manifest["auth"]["login_path"],
            {user_key: name, pass_key: creds[name]},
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
        status, _ = runner.http_request(
            "GET", base + _me_path(manifest), None, _headers(scheme, token), timeout
        )
        if status != 200:
            return None
        tokens[name] = token
    fresh = None
    if manifest.get("register") is not None:
        fresh, secret = _fresh_account()
        if not _rest_registered(base, manifest, fresh, secret, timeout):
            return None
        token = _rest_login(base, manifest, fresh, secret, timeout)
        if token is None:
            return None
        status, _ = runner.http_request(
            "GET", base + _me_path(manifest), None, _headers(scheme, token), timeout
        )
        if status != 200:
            return None
        tokens[fresh] = token
    return tokens, fresh


def _run_step(base, scheme, tokens, step, timeout):
    who = step.get("as")
    if who is not None and who not in tokens:
        return NO_RESPONSE
    headers = _headers(scheme, tokens.get(who) if who is not None else None)
    expect = step.get("expect") or {}
    try:
        repeat = max(1, int(step.get("repeat", 1) or 1))
    except (TypeError, ValueError):
        repeat = 1
    for _ in range(repeat):
        status, raw = runner.http_request(
            step["method"], base + step["path"], step.get("json"), headers, timeout
        )
        if status == 0 or status >= 500:
            return NO_RESPONSE
        if "status_in" in expect and status not in expect["status_in"]:
            return NOT_CONFIRMED
        if "json_has_keys" in expect or "json_eq" in expect:
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                return NO_RESPONSE
            if "json_has_keys" in expect:
                if not isinstance(body, dict) or any(k not in body for k in expect["json_has_keys"]):
                    return NOT_CONFIRMED
            if "json_eq" in expect:
                if not isinstance(body, dict):
                    return NOT_CONFIRMED
                for key, value in expect["json_eq"].items():
                    if key not in body or body[key] != value:
                        return NOT_CONFIRMED
    return CONFIRMED


def _judge_bug(base, scheme, tokens, bug, timeout):
    for step in bug["repro"]:
        verdict = _run_step(base, scheme, tokens, step, timeout)
        if verdict != CONFIRMED:
            return verdict
    return CONFIRMED


def _run_controls(manifest, run):
    """The status of the control of every error, in the order of the report; `run` judges one step of a bug."""
    return {bug["id"]: CONTROL_STATUS[run(bug)] for bug in _ordered(manifest["bugs"])}


def _report(base, manifest, statuses, fixed, controls=None):
    bugs = _ordered(manifest["bugs"])
    if fixed and controls is None:
        controls = {bug["id"]: NO_RESPONSE for bug in bugs}
    lines = ["target " + base]
    counts = {CONFIRMED: 0, NOT_CONFIRMED: 0, NO_RESPONSE: 0}
    for bug in bugs:
        status = statuses[bug["id"]]
        counts[status] += 1
        lines.append("%s %s %s %s %s" % (bug["id"], bug["class"], bug["method"], bug["route"], status))
    if fixed:
        lines.extend("control %s %s" % (bug["id"], controls[bug["id"]]) for bug in bugs)
    if counts[NO_RESPONSE] or (fixed and NO_RESPONSE in controls.values()):
        result, code = "NO_RESPONSE", 3
    else:
        want = NOT_CONFIRMED if fixed else CONFIRMED
        satisfied = all(statuses[bug["id"]] == want for bug in bugs)
        if fixed:
            satisfied = satisfied and all(controls[bug["id"]] == PASSED for bug in bugs)
        if satisfied:
            result, code = "OK", 0
        else:
            result, code = "MISMATCH", 1
    lines.append(
        "RESULT %s confirmed=%d not_confirmed=%d no_response=%d"
        % (result, counts[CONFIRMED], counts[NOT_CONFIRMED], counts[NO_RESPONSE])
    )
    return Report(lines, result, code)


def _all_no_response(base, manifest, fixed):
    statuses = {b["id"]: NO_RESPONSE for b in manifest["bugs"]}
    return _report(base, manifest, statuses, fixed)


def _judge(base, manifest, fixed, wait, timeout, proc=None):
    graphql = _is_graphql(manifest)
    if graphql:
        prepared = _gql_precheck(base, manifest, wait, timeout, proc, fixed)
    else:
        prepared = _precheck(base, manifest, wait, timeout, proc, fixed)
    if prepared is None:
        return None
    tokens, fresh = prepared
    scheme = manifest["auth"]["scheme"]
    controls = None
    if fixed:
        run_step = _gql_run_step if graphql else _run_step
        controls = _run_controls(manifest, lambda bug: run_step(base, scheme, tokens, bug["control"], timeout))

    def judge_one(bug):
        if graphql:
            verdict = CONFIRMED
            for step in bug["repro"]:
                verdict = _gql_run_step(base, scheme, tokens, step, timeout)
                if verdict != CONFIRMED:
                    break
            return verdict
        return _judge_bug(base, scheme, tokens, bug, timeout)

    statuses = {}
    for bug in _ordered(manifest["bugs"]):
        statuses[bug["id"]] = judge_one(bug)
    if fresh is not None:
        _merge_fresh(manifest, fixed, statuses, lambda bug: judge_one(_fresh_bug(bug, fresh)))
    return _report(base, manifest, statuses, fixed, controls)


def tree_kind(fixed, as_is, url):
    """Which tree is run: "url" (nothing is started), "directory" or "regenerated" (the fixed tree made from the seed)."""
    if url:
        return "url"
    if as_is or not fixed:
        return "directory"
    return "regenerated"


def prepare_tree(kind, directory, manifest, db_url, temps):
    """The `app/` directory to start for a kind of tree; None for "url"."""
    if kind == "url":
        return None
    if kind == "directory":
        app_dir = Path(directory) / "app"
        if not app_dir.is_dir():
            raise UsageError("app directory not found in %s" % _one_line(directory))
        return app_dir
    holder = tempfile.mkdtemp(prefix="apigen-tree-")
    temps.append(holder)
    try:
        generate.generate(
            manifest["seed"], Path(holder) / "tree", fixed=True, proto=manifest.get("protocol", "rest"),
            db="sqlite" if db_url is None else "postgres",
        )
    except Exception as exc:
        raise UsageError("cannot generate the fixed tree: %s" % _one_line(exc))
    return Path(holder) / "tree" / "app"


def _tree_line(kind, directory, manifest):
    if kind == "url":
        return "tree url"
    if kind == "directory":
        return "tree directory %s" % directory
    return "tree regenerated seed=%d fixed" % manifest["seed"]


def _run_local(directory, manifest, kind, fixed, wait, timeout, temps, db_url=None):
    app_dir = prepare_tree(kind, directory, manifest, db_url, temps)
    data_dir = tempfile.mkdtemp(prefix="apigen-data-")
    temps.append(data_dir)
    base = None
    for attempt in range(START_ATTEMPTS):
        base = "http://127.0.0.1:%d" % runner.free_port()
        port = int(base.rsplit(":", 1)[1])
        proc = runner.start_app(app_dir, port, data_dir, db_url)
        try:
            report = _judge(base, manifest, fixed, wait, timeout, proc)
            died_early = report is None and proc.poll() is not None
        finally:
            runner.stop_app(proc)
        if report is not None:
            return report
        if not died_early:
            break
    return _all_no_response(base, manifest, fixed)


def _one_line(text):
    return " ".join(str(text).split())


def _grpc_address(url):
    found = ADDRESS_RE.fullmatch(url)
    if found is None or not 1 <= int(found.group(2)) <= 65535:
        raise UsageError("invalid address, expected host:port: %s" % _one_line(url))
    return url


def _grpc_table(model):
    table = {HEALTH_PATH: None}
    for service in model["services"]:
        for method in service["methods"]:
            table["/%s.%s/%s" % (model["package"], service["name"], method["name"])] = method
    return table


def _grpc_method(table, path):
    method = table.get(path) if isinstance(path, str) else None
    if method is None:
        raise UsageError("method not found in the proto file: %s" % _one_line(path))
    return method


def _grpc_built(manifest):
    seed = manifest.get("seed")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise UsageError("malformed manifest.json: the seed must be an integer")
    try:
        plan = planner.build_plan(seed, False, "mixed" if manifest.get("protocol") == "mixed" else "grpc")
        return protoschema.parse(render_grpc._proto(plan["grpc"]))
    except Exception as exc:
        raise UsageError("cannot build the application schema from the seed: %s" % _one_line(exc))


def _grpc_subset(tree, built):
    built_table = _grpc_table(built)
    for path, method in _grpc_table(tree).items():
        if method is None:
            continue
        other = built_table.get(path)
        if other is None:
            raise UsageError("the proto file has a method the application does not have: %s" % _one_line(path))
        for key in ("request", "reply", "server_streaming"):
            if method[key] != other[key]:
                raise UsageError("the proto file differs from the application in %s of method %s" % (key, _one_line(path)))
    built_index = {m["name"]: m for m in built["messages"]}
    for message in tree["messages"]:
        other = built_index.get(message["name"])
        if other is None:
            raise UsageError("the proto file has a message the application does not have: %s" % _one_line(message["name"]))
        fields = {f["name"]: f for f in other["fields"]}
        for field in message["fields"]:
            want = fields.get(field["name"])
            if want is None:
                raise UsageError(
                    "the proto file has a field the application does not have: %s.%s"
                    % (_one_line(message["name"]), _one_line(field["name"]))
                )
            for key in ("number", "type", "label"):
                if field[key] != want[key]:
                    raise UsageError(
                        "the proto file differs from the application in %s of field %s.%s"
                        % (key, _one_line(message["name"]), _one_line(field["name"]))
                    )


def _grpc_uses_built(kind, fixed):
    """The schema that encodes the requests: the one built from the seed, or the parsed file of the directory."""
    return kind == "regenerated" or (kind == "url" and fixed)


def _grpc_fallback(manifest, kind, fixed):
    """The full schema of the application, asked only for a request the running tree's schema cannot encode."""
    if _grpc_uses_built(kind, fixed):
        return None
    cache = []

    def full():
        if not cache:
            cache.append(_grpc_built(manifest))
        return cache[0]

    return full


def _grpc_encoded(model, fallback, method, step):
    """The payload of a step; None when only the full schema of the application can encode it."""
    body = step.get("json")
    body = {} if body is None else body
    try:
        return protoschema.encode(model, method["request"], body)
    except ValueError:
        if fallback is None:
            raise
    protoschema.encode(fallback(), method["request"], body)
    return None


def _grpc_prepare(directory, manifest, kind, fixed=False):
    block = manifest["grpc"]
    path = Path(directory) / block["proto_file"]
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError("cannot read the proto file %s: %s" % (_one_line(block["proto_file"]), _one_line(exc)))
    try:
        model = protoschema.parse(text)
    except ValueError as exc:
        raise UsageError("malformed proto file %s: %s" % (_one_line(block["proto_file"]), _one_line(exc)))
    table = _grpc_table(model)
    fallback = _grpc_fallback(manifest, kind, fixed)
    if _grpc_uses_built(kind, fixed):
        built = _grpc_built(manifest)
        _grpc_subset(model, built)
        model = built
    try:
        listed = [block["login_method"], block["me_method"]]
        if manifest.get("register") is not None:
            listed.append(manifest["register"])
        for name in listed:
            _grpc_method(table, name)
        for bug in manifest["bugs"]:
            for step in bug["repro"]:
                _grpc_method(table, step["path"])
            if fixed:
                _grpc_method(table, bug["control"]["path"])
        table = _grpc_table(model)
        login = _grpc_method(table, block["login_method"])
        me = _grpc_method(table, block["me_method"])
        creds = {u["username"]: u["password"] for u in manifest["users"]}
        names = manifest["names"]
        me_payload = protoschema.encode(model, me["request"], {})
        register = None
        if manifest.get("register") is not None:
            register = _grpc_method(table, manifest["register"])
            protoschema.encode(
                model,
                register["request"],
                {names["login_user_field"]: "apigen-trial", names["login_password_field"]: "trial"},
            )
        logins = {}
        for who in _used_users(manifest, fixed):
            if who in creds:
                logins[who] = protoschema.encode(
                    model,
                    login["request"],
                    {names["login_user_field"]: who, names["login_password_field"]: creds[who]},
                )
        steps = {}
        controls = {}
        for bug in manifest["bugs"]:
            items = []
            for step in bug["repro"]:
                method = _grpc_method(table, step["path"])
                items.append((step, method, _grpc_encoded(model, fallback, method, step)))
            steps[bug["id"]] = items
            if fixed:
                control = bug["control"]
                method = _grpc_method(table, control["path"])
                controls[bug["id"]] = (control, method, _grpc_encoded(model, fallback, method, control))
        prepared = {
            "model": model,
            "login": login,
            "register": register,
            "me_payload": me_payload,
            "logins": logins,
            "steps": steps,
            "controls": controls,
        }
    except ValueError as exc:
        raise UsageError("request does not fit the proto file: %s" % _one_line(exc))
    except (KeyError, TypeError, AttributeError) as exc:
        raise UsageError("malformed manifest.json: %s" % _one_line(exc))
    return prepared


def _grpc_import():
    try:
        import grpc
    except ImportError:
        raise UsageError("the grpc library is needed to check a gRPC application: install grpcio")
    return grpc


def _grpc_metadata(scheme, token):
    if token is None:
        return ()
    if scheme == "jwt":
        return (("authorization", "Bearer " + token),)
    return (("x-api-key", token),)


def _grpc_invoke(grpc, channel, path, streaming, payload, metadata, timeout):
    try:
        if streaming:
            replies = list(channel.unary_stream(path)(payload, timeout=timeout, metadata=metadata))
        else:
            replies = [channel.unary_unary(path)(payload, timeout=timeout, metadata=metadata)]
    except grpc.RpcError as err:
        try:
            code = err.code()
            return (code.name if code is not None else "UNKNOWN"), []
        except Exception:
            return "UNKNOWN", []
    except Exception:
        return "UNKNOWN", []
    return "OK", replies


def _grpc_serving(grpc, address):
    channel = grpc.insecure_channel(address, options=CHANNEL_OPTIONS)
    try:
        return channel.unary_unary(HEALTH_PATH)(b"", timeout=2.0) == SERVING
    except Exception:
        return False
    finally:
        channel.close()


def _grpc_ready(grpc, address, wait, proc=None):
    deadline = time.monotonic() + max(0.0, float(wait))
    while True:
        if proc is not None and proc.poll() is not None:
            return False
        if _grpc_serving(grpc, address):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


def _grpc_tokens(grpc, channel, address, manifest, prepared, timeout, fixed=False):
    scheme = manifest["auth"]["scheme"]
    model = prepared["model"]
    tokens = {}
    for who in _used_users(manifest, fixed):
        payload = prepared["logins"].get(who)
        if payload is None:
            return None
        status, replies = _grpc_invoke(
            grpc, channel, manifest["grpc"]["login_method"], False, payload, (), timeout
        )
        if status != "OK":
            return None
        try:
            token = protoschema.decode(model, prepared["login"]["reply"], replies[0]).get("token")
        except ValueError:
            return None
        if not isinstance(token, str) or not token:
            return None
        status, _ = _grpc_invoke(
            grpc, channel, manifest["grpc"]["me_method"], False, prepared["me_payload"],
            _grpc_metadata(scheme, token), timeout,
        )
        if status != "OK":
            return None
        tokens[who] = token
    fresh = None
    if prepared.get("register") is not None:
        fresh, secret = _fresh_account()
        names = manifest["names"]
        fields = {names["login_user_field"]: fresh, names["login_password_field"]: secret}
        try:
            register_payload = protoschema.encode(model, prepared["register"]["request"], fields)
            login_payload = protoschema.encode(model, prepared["login"]["request"], fields)
        except ValueError:
            return None
        status, replies = _grpc_invoke(
            grpc, channel, manifest["register"], False, register_payload, (), timeout
        )
        if status != "OK" or not replies:
            return None
        try:
            created = protoschema.decode(model, prepared["register"]["reply"], replies[0])
        except ValueError:
            return None
        if not _is_id(created.get("id")):
            return None
        status, replies = _grpc_invoke(
            grpc, channel, manifest["grpc"]["login_method"], False, login_payload, (), timeout
        )
        if status != "OK" or not replies:
            return None
        try:
            token = protoschema.decode(model, prepared["login"]["reply"], replies[0]).get("token")
        except ValueError:
            return None
        if not isinstance(token, str) or not token:
            return None
        status, _ = _grpc_invoke(
            grpc, channel, manifest["grpc"]["me_method"], False, prepared["me_payload"],
            _grpc_metadata(scheme, token), timeout,
        )
        if status != "OK":
            return None
        tokens[fresh] = token
    return tokens, fresh


def _grpc_unmet(expect, values):
    if "json_has_keys" not in expect and "json_eq" not in expect:
        return False
    if not values:
        return True
    for value in values:
        for key in expect.get("json_has_keys") or []:
            if key not in value:
                return True
        for key, want in (expect.get("json_eq") or {}).items():
            if key not in value or value[key] != want:
                return True
    return False


def _grpc_run_step(grpc, channel, manifest, prepared, tokens, item, timeout):
    step, method, payload = item
    who = step.get("as")
    if who is not None and who not in tokens:
        return NO_RESPONSE
    if payload is None:
        return NOT_CONFIRMED
    metadata = _grpc_metadata(manifest["auth"]["scheme"], tokens.get(who) if who is not None else None)
    expect = step.get("expect") or {}
    want = expect.get("code", "OK")
    try:
        repeat = max(1, int(step.get("repeat", 1) or 1))
    except (TypeError, ValueError):
        repeat = 1
    for _ in range(repeat):
        status, replies = _grpc_invoke(
            grpc, channel, step["path"], bool(method["server_streaming"]), payload, metadata, timeout
        )
        if status in UNANSWERED:
            return NO_RESPONSE
        if status != want:
            return NOT_CONFIRMED
        if status == "OK":
            try:
                values = [protoschema.decode(prepared["model"], method["reply"], raw) for raw in replies]
            except ValueError:
                return NO_RESPONSE
            if _grpc_unmet(expect, values):
                return NOT_CONFIRMED
    return CONFIRMED


def _grpc_judge(grpc, address, manifest, prepared, fixed, wait, timeout, proc=None):
    if not _grpc_ready(grpc, address, wait, proc):
        return None
    channel = grpc.insecure_channel(address, options=CHANNEL_OPTIONS)
    try:
        ready = _grpc_tokens(grpc, channel, address, manifest, prepared, timeout, fixed)
        if ready is None:
            return None
        tokens, fresh = ready
        controls = None
        if fixed:
            controls = _run_controls(
                manifest,
                lambda bug: _grpc_run_step(
                    grpc, channel, manifest, prepared, tokens, prepared["controls"][bug["id"]], timeout
                ),
            )

        def judge_one(bug, who):
            verdict = CONFIRMED
            for step, method, payload in prepared["steps"][bug["id"]]:
                item = (_fresh_step(step, who) if who is not None else step, method, payload)
                verdict = _grpc_run_step(grpc, channel, manifest, prepared, tokens, item, timeout)
                if verdict != CONFIRMED:
                    break
            return verdict

        statuses = {}
        for bug in _ordered(manifest["bugs"]):
            statuses[bug["id"]] = judge_one(bug, None)
        if fresh is not None:
            _merge_fresh(manifest, fixed, statuses, lambda bug: judge_one(bug, fresh))
        return _report(address, manifest, statuses, fixed, controls)
    finally:
        channel.close()


def _grpc_run_local(grpc, directory, manifest, prepared, kind, fixed, wait, timeout, temps, db_url=None):
    app_dir = prepare_tree(kind, directory, manifest, db_url, temps)
    data_dir = tempfile.mkdtemp(prefix="apigen-data-")
    temps.append(data_dir)
    address = None
    for attempt in range(START_ATTEMPTS):
        port = runner.free_port()
        address = "127.0.0.1:%d" % port
        proc = runner.start_grpc_app(app_dir, port, data_dir, db_url)
        try:
            report = _grpc_judge(grpc, address, manifest, prepared, fixed, wait, timeout, proc)
            died_early = report is None and proc.poll() is not None
        finally:
            runner.stop_app(proc)
        if report is not None:
            return report
        if not died_early:
            break
    return _all_no_response(address, manifest, fixed)


def _check_grpc(dir, manifest, kind, fixed, url, wait, timeout, db_url=None):
    address = _grpc_address(url) if url else None
    prepared = _grpc_prepare(dir, manifest, kind, fixed)
    grpc = _grpc_import()
    if address is not None:
        report = _grpc_judge(grpc, address, manifest, prepared, fixed, wait, timeout)
        return report if report is not None else _all_no_response(address, manifest, fixed)
    temps = []
    try:
        return _grpc_run_local(grpc, dir, manifest, prepared, kind, fixed, wait, timeout, temps, db_url)
    finally:
        for path in temps:
            shutil.rmtree(path, ignore_errors=True)


def check(dir, fixed=False, url=None, wait=30.0, timeout=5.0, grpc_url=None, db_url=None, as_is=False):
    if as_is and url:
        raise UsageError("--as-is cannot be used together with --url")
    manifest = _load_manifest(dir)
    _require_controls(manifest, fixed)
    db_url = _database_rule(dir, url, db_url)
    kind = tree_kind(fixed, as_is, url)
    report = _check(dir, manifest, kind, fixed, url, wait, timeout, grpc_url, db_url)
    report.lines.insert(1, _tree_line(kind, dir, manifest))
    return report


def _check(dir, manifest, kind, fixed, url, wait, timeout, grpc_url, db_url):
    if manifest.get("protocol") == "mixed":
        from . import checker_mixed

        return checker_mixed.check(dir, manifest, kind, fixed, url, grpc_url, wait, timeout, db_url)
    if grpc_url is not None:
        raise UsageError("--grpc-url is only for a mixed manifest with gRPC data")
    if manifest.get("protocol") == "grpc":
        return _check_grpc(dir, manifest, kind, fixed, url, wait, timeout, db_url)
    if url:
        if not url.startswith(("http://", "https://")):
            raise UsageError("invalid url: %s" % url)
        base = url.rstrip("/")
        report = _judge(base, manifest, fixed, wait, timeout)
        return report if report is not None else _all_no_response(base, manifest, fixed)
    temps = []
    try:
        return _run_local(dir, manifest, kind, fixed, wait, timeout, temps, db_url)
    finally:
        for path in temps:
            shutil.rmtree(path, ignore_errors=True)
