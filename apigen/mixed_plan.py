from . import grpc_plan, planner
from .prng import Stream


def data_protocol(seed):
    return "grpc" if Stream(seed, "mixed:data").chance(1, 2) else "graphql"


def _tag(bug, protocol):
    out = dict(bug)
    out["protocol"] = protocol
    out["repro"] = [dict(step, protocol=protocol) for step in bug["repro"]]
    return out


def _routes(login_path, data, base_routes, register_path=None):
    routes = [
        {"method": "GET", "path": "/health", "kind": "health", "resource": None, "protocol": "rest"},
        {"method": "POST", "path": login_path, "kind": "login", "resource": None, "protocol": "rest"},
    ]
    if register_path is not None:
        routes.append({
            "method": "POST", "path": register_path, "kind": "register", "resource": None, "protocol": "rest",
        })
    if data == "grpc":
        routes.append({
            "method": grpc_plan.METHOD,
            "path": grpc_plan.HEALTH_PATH,
            "kind": "health",
            "resource": None,
            "protocol": "grpc",
        })
    for route in base_routes:
        if route["kind"] in ("health", "login", "register"):
            continue
        routes.append(dict(route, protocol=data))
    return routes


def _bugs(seed, base, data):
    names = base["names"]
    rest = planner._bugs(
        seed, ["no_rate_limit"], {"no_rate_limit": {}}, names["ext_prefix"], names,
        base["users"], base["resources"], base["admin_routes"],
    )[0]
    out = []
    for bug in base["bugs"]:
        if bug["class"] == "no_rate_limit":
            out.append(_tag(dict(rest, id=bug["id"]), "rest"))
        else:
            out.append(_tag(bug, data))
    return out


def build(seed, fixed=False):
    data = data_protocol(seed)
    base = planner.build_data_plan(seed, fixed, data, True)
    names = base["names"]
    prefix = names["ext_prefix"]
    login_path = prefix + names["login_path"]
    plan = dict(base)
    plan["proto"] = "mixed"
    plan["prefix"] = prefix
    plan["auth"] = dict(base["auth"], login_path=login_path)
    register_path = prefix + names["register_path"] if "register_path" in names else None
    plan["register"] = register_path
    plan["routes"] = _routes(login_path, data, base["routes"], register_path)
    plan["bugs"] = _bugs(seed, base, data)
    plan["mixed"] = {"data": data, "login_path": login_path}
    return plan
