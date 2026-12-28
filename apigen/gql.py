import json
import re

from . import names as namepool
from .prng import Stream

NO_DEPTH_LIMIT = "no_depth_limit"
PER_REQUEST_LIMIT = "rate_limit_per_request"
DEPTH_DESCRIPTION = "query depth is not limited"
PER_REQUEST_DESCRIPTION = "rate limit is counted per HTTP request, not per operation"
BATCH_SIZE = 12


def words(path):
    return [w.lower() for w in re.findall("[A-Za-z0-9]+", path)]


def _cap(word):
    return word[:1].upper() + word[1:]


def camel(parts):
    return parts[0] + "".join(_cap(w) for w in parts[1:])


def pascal(parts):
    return "".join(_cap(w) for w in parts)


def type_name(key):
    return pascal(words(key))


def owned_field(alias):
    return "owned_" + alias.replace("-", "_")


def operation_names(drawn, resources, admin_routes):
    ops = {
        "login": camel(words(drawn["login_path"])),
        "me_get": camel(words(drawn["me_path"])),
        "me_update": "update" + pascal(words(drawn["me_path"])),
        "list": {},
        "get": {},
        "create": {},
        "update": {},
        "delete": {},
    }
    aliases = {}
    for res in resources:
        key = res["key"]
        parts = words(res["alias"])
        aliases[key] = parts
        ops["list"][key] = camel(parts)
        ops["get"][key] = camel(parts) + "ById"
        ops["create"][key] = "create" + pascal(parts)
        ops["update"][key] = "update" + pascal(parts)
        if res["delete"]:
            ops["delete"][key] = "delete" + pascal(parts)
    if "register_path" in drawn:
        ops["register"] = camel(words(drawn["register_path"]))
    prefix = words(drawn["admin_prefix"])
    admin = [
        camel(prefix + [drawn["admin_users_leaf"]]),
        camel(prefix + [drawn["admin_summary_leaf"]]),
    ]
    for item in admin_routes[2:]:
        admin.append(camel(prefix + aliases[item["resource"]] + [drawn["admin_recount_leaf"]]))
    ops["admin"] = admin
    return ops


def extra_classes(seed, common):
    if "no_rate_limit" in common:
        return [NO_DEPTH_LIMIT]
    pick = Stream(seed, "gql:extra").below(3)
    return [[NO_DEPTH_LIMIT], [PER_REQUEST_LIMIT], [NO_DEPTH_LIMIT, PER_REQUEST_LIMIT]][pick]


def _route(kind, resource, operation, path):
    return {"method": "POST", "path": path, "kind": kind, "resource": resource, "operation": operation}


def build_routes(path, ops, resources, admin_routes):
    routes = [{"method": "GET", "path": "/health", "kind": "health", "resource": None}]
    routes.append(_route("login", None, ops["login"], path))
    if "register" in ops:
        routes.append(_route("register", None, ops["register"], path))
    routes.append(_route("me_get", None, ops["me_get"], path))
    routes.append(_route("me_update", None, ops["me_update"], path))
    for res in resources:
        key = res["key"]
        routes.append(_route("list", key, ops["list"][key], path))
        routes.append(_route("create", key, ops["create"][key], path))
        routes.append(_route("get", key, ops["get"][key], path))
        routes.append(_route("update", key, ops["update"][key], path))
        if key in ops["delete"]:
            routes.append(_route("delete", key, ops["delete"][key], path))
    for item, name in zip(admin_routes, ops["admin"]):
        routes.append(_route("admin", item["resource"], name, path))
    return routes


def login_query(drawn, ops):
    return (
        "mutation($user: String!, $password: String!) { %s(%s: $user, %s: $password) { token } }"
        % (ops["login"], drawn["login_user_field"], drawn["login_password_field"])
    )


def me_query(ops):
    return "{ %s { id } }" % ops["me_get"]


def _step(who, query, expect, repeat=1):
    return {
        "as": who,
        "method": "POST",
        "path": None,
        "json": {"query": query},
        "repeat": repeat,
        "expect": expect,
    }


def _row_of(res, owner_id):
    return next(r for r in res["rows"] if r["owner_id"] == owner_id)


def _by_key(resources, key):
    return next(r for r in resources if r["key"] == key)


def _lit(value):
    return json.dumps(value)


def probe_resource(seed, resources):
    return resources[Stream(seed, "gql:deep").below(len(resources))]


def depth_query(op, probe, depth):
    chain = [op]
    for i in range(1, depth):
        chain.append(owned_field(probe["alias"]) if i % 2 == 1 else "owner")
    inner = "id"
    for field in reversed(chain):
        inner = "%s { %s }" % (field, inner)
    return "{ %s }" % inner


def batch_name(seed):
    return "nobody-" + Stream(seed, "gql:g:name").hex(8)


def build_bugs(seed, path, classes, planted, drawn, users, resources, admin_routes, ops, depth):
    u1, u2, u3 = users[1], users[2], users[3]
    owner, role = drawn["owner_field"], drawn["role_field"]
    user_field, pass_field = drawn["login_user_field"], drawn["login_password_field"]
    ok = {"status_in": [200], "no_errors": True}
    bugs = []
    for number, cls in enumerate(classes, 1):
        info = planted.get(cls, {})
        extra = {}
        if cls == "bola":
            res = _by_key(resources, info["resource"])
            op = ops["get"][res["key"]]
            rid = _row_of(res, u2["id"])["id"]
            step = _step(u1["username"], "{ %s(id: %d) { id %s } }" % (op, rid, owner),
                         dict(ok, data_path=[op], json_eq={owner: u2["id"]}))
        elif cls == "mass_assignment" and info["mode"] == "me":
            op = ops["me_update"]
            query = "mutation { %s(input: {%s: %s}) { id %s } }" % (op, role, _lit(drawn["admin_role"]), role)
            step = _step(u3["username"], query,
                         dict(ok, data_path=[op], json_eq={role: drawn["admin_role"]}))
        elif cls == "mass_assignment":
            res = _by_key(resources, info["resource"])
            op = ops["create"][res["key"]]
            parts = ["%s: %s" % (f["name"], _lit(f["values"][0])) for f in res["fields"]]
            parts.append("%s: %d" % (owner, u2["id"]))
            query = "mutation { %s(input: {%s}) { id %s } }" % (op, ", ".join(parts), owner)
            step = _step(u3["username"], query,
                         dict(ok, data_path=[op], json_eq={owner: u2["id"]}))
        elif cls == "data_exposure" and info["target"] == "me":
            op = ops["me_get"]
            field = drawn["password_hash_field"]
            step = _step(u1["username"], "{ %s { id %s } }" % (op, field),
                         dict(ok, data_path=[op], json_has_keys=[field]))
        elif cls == "data_exposure":
            res = _by_key(resources, info["resource"])
            op = ops["get"][res["key"]]
            field = drawn["internal_field"]
            rid = _row_of(res, u1["id"])["id"]
            step = _step(u1["username"], "{ %s(id: %d) { id %s } }" % (op, rid, field),
                         dict(ok, data_path=[op], json_has_keys=[field]))
        elif cls == "bfla":
            pos = info["index"]
            op = ops["admin"][pos]
            if pos == 0:
                query = "{ %s { id } }" % op
            elif pos == 1:
                query = "{ %s { users } }" % op
            else:
                query = "mutation { %s { resource count } }" % op
            step = _step(u2["username"], query, dict(ok, data_path=[op]))
        elif cls == "no_rate_limit":
            op = ops["login"]
            name = "nobody-" + Stream(seed, "bug:no_rate_limit:name").hex(8)
            query = 'mutation { %s(%s: %s, %s: "x") { token } }' % (op, user_field, _lit(name), pass_field)
            step = _step(None, query,
                         {"status_in": [200], "error_code": "BAD_CREDENTIALS", "error_count": 1}, 30)
        elif cls == NO_DEPTH_LIMIT:
            op = ops["me_get"]
            step = _step(u1["username"], depth_query(op, probe_resource(seed, resources), depth),
                         dict(ok, data_path=[op]))
            extra = {"depth_limit": depth, "description": DEPTH_DESCRIPTION}
        else:
            op = ops["login"]
            name = batch_name(seed)
            parts = [
                "a%d: %s(%s: %s, %s: \"x\") { token }" % (i, op, user_field, _lit(name), pass_field)
                for i in range(BATCH_SIZE)
            ]
            step = _step(None, "mutation { %s }" % " ".join(parts),
                         {"status_in": [200], "error_code": "BAD_CREDENTIALS", "error_count": BATCH_SIZE})
            extra = {"description": PER_REQUEST_DESCRIPTION}
        step["path"] = path
        bug = {
            "id": "B%d" % number,
            "class": cls,
            "route": path,
            "method": "POST",
            "operation": op,
            "repro": [step],
        }
        bug.update(extra)
        bugs.append(bug)
    return bugs


def build(seed, drawn, users, resources, admin_routes, common, planted, mixed=False):
    path = namepool.graphql_path(seed)
    introspection = Stream(seed, "gql:introspection").chance(1, 2)
    depth = 5 + Stream(seed, "gql:depth").below(3)
    ops = operation_names(drawn, resources, admin_routes)
    if mixed:
        classes = list(common) + [NO_DEPTH_LIMIT]
    else:
        classes = list(common) + extra_classes(seed, common)
    all_planted = dict(planted)
    for cls in classes[len(common):]:
        all_planted[cls] = {}
    bugs = build_bugs(seed, path, classes, all_planted, drawn, users, resources, admin_routes, ops, depth)
    result = {
        "path": path,
        "introspection": introspection,
        "depth_limit": depth,
        "ops": ops,
        "login_query": login_query(drawn, ops),
        "me_query": me_query(ops),
        "routes": build_routes(path, ops, resources, admin_routes),
        "planted": all_planted,
        "bugs": bugs,
        "register": ops.get("register"),
    }
    if mixed:
        del result["login_query"]
        result["register"] = None
        result["ops"] = {k: v for k, v in ops.items() if k not in ("login", "register")}
        result["routes"] = [r for r in result["routes"] if r["kind"] not in ("login", "register")]
    return result
