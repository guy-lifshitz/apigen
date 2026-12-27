import json
import shutil
import tempfile
from pathlib import Path

from . import generate, runner

CONFIRMED = "CONFIRMED"
NOT_CONFIRMED = "NOT_CONFIRMED"
NO_RESPONSE = "NO_RESPONSE"
START_ATTEMPTS = 3


class UsageError(Exception):
    pass


class Report:
    def __init__(self, lines, result, code):
        self.lines = lines
        self.result = result
        self.code = code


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
        for key in ("login_user_field", "login_password_field"):
            if not isinstance(data["names"][key], str) or not data["names"][key]:
                raise TypeError(key)
        if not any(route["kind"] == "me_get" for route in data["routes"]):
            raise TypeError("no me_get route")
        creds = {}
        for user in data["users"]:
            creds[user["username"]] = user["password"]
        for route in data["routes"]:
            route["kind"], route["path"]
        for bug in data["bugs"]:
            bug["id"], bug["class"], bug["method"], bug["route"]
            for step in bug["repro"]:
                step["method"], step["path"], step["expect"]
                step.get("as")
    except (KeyError, TypeError, AttributeError) as exc:
        raise UsageError("malformed manifest.json: %s" % exc)
    return data


def _ordered(bugs):
    return [b for b in bugs if b["class"] != "no_rate_limit"] + [
        b for b in bugs if b["class"] == "no_rate_limit"
    ]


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


def _used_users(manifest):
    names = []
    for bug in _ordered(manifest["bugs"]):
        for step in bug["repro"]:
            who = step.get("as")
            if who is not None and who not in names:
                names.append(who)
    return names


def _precheck(base, manifest, wait, timeout, proc=None):
    if not runner.wait_health(base, wait, proc):
        return None
    creds = {u["username"]: u["password"] for u in manifest["users"]}
    scheme = manifest["auth"]["scheme"]
    tokens = {}
    user_key = manifest["names"]["login_user_field"]
    pass_key = manifest["names"]["login_password_field"]
    for name in _used_users(manifest):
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
    return tokens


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


def _report(base, manifest, statuses, fixed):
    lines = ["target " + base]
    counts = {CONFIRMED: 0, NOT_CONFIRMED: 0, NO_RESPONSE: 0}
    for bug in _ordered(manifest["bugs"]):
        status = statuses[bug["id"]]
        counts[status] += 1
        lines.append("%s %s %s %s %s" % (bug["id"], bug["class"], bug["method"], bug["route"], status))
    if counts[NO_RESPONSE]:
        result, code = "NO_RESPONSE", 3
    else:
        want = NOT_CONFIRMED if fixed else CONFIRMED
        if all(statuses[b["id"]] == want for b in manifest["bugs"]):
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
    tokens = _precheck(base, manifest, wait, timeout, proc)
    if tokens is None:
        return None
    scheme = manifest["auth"]["scheme"]
    statuses = {}
    for bug in _ordered(manifest["bugs"]):
        statuses[bug["id"]] = _judge_bug(base, scheme, tokens, bug, timeout)
    return _report(base, manifest, statuses, fixed)


def _run_local(directory, manifest, fixed, wait, timeout, temps):
    if fixed:
        holder = tempfile.mkdtemp(prefix="apigen-tree-")
        temps.append(holder)
        try:
            generate.generate(manifest["seed"], Path(holder) / "tree", fixed=True)
        except Exception as exc:
            raise UsageError("cannot generate the fixed tree: %s" % exc)
        app_dir = Path(holder) / "tree" / "app"
    else:
        app_dir = Path(directory) / "app"
        if not app_dir.is_dir():
            raise UsageError("app directory not found in %s" % directory)
    data_dir = tempfile.mkdtemp(prefix="apigen-data-")
    temps.append(data_dir)
    base = None
    for attempt in range(START_ATTEMPTS):
        base = "http://127.0.0.1:%d" % runner.free_port()
        port = int(base.rsplit(":", 1)[1])
        proc = runner.start_app(app_dir, port, data_dir)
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


def check(dir, fixed=False, url=None, wait=30.0, timeout=5.0):
    manifest = _load_manifest(dir)
    if url:
        if not url.startswith(("http://", "https://")):
            raise UsageError("invalid url: %s" % url)
        base = url.rstrip("/")
        report = _judge(base, manifest, fixed, wait, timeout)
        return report if report is not None else _all_no_response(base, manifest, fixed)
    temps = []
    try:
        return _run_local(dir, manifest, fixed, wait, timeout, temps)
    finally:
        for path in temps:
            shutil.rmtree(path, ignore_errors=True)
