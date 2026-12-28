from . import gql, names as namepool
from .prng import Stream

HEALTH_PATH = "/grpc.health.v1.Health/Check"
METHOD = "GRPC"
PROTO_FILE = "app/service.proto"
LOGIN_MESSAGES = ("LoginRequest", "LoginReply")


def _scalar(kind):
    return "int64" if kind == "int" else "string"


def _numbered(entries):
    return [
        {"name": name, "number": number, "type": kind, "label": label}
        for number, (name, kind, label) in enumerate(entries, 1)
    ]


def _message(name, entries):
    return {"name": name, "fields": _numbered(entries)}


def build_messages(drawn, resources, active):
    role = drawn["role_field"]
    owner = drawn["owner_field"]
    expo = active.get("data_exposure", {})
    mass = active.get("mass_assignment", {})
    user = [
        ("id", "int64", ""),
        (drawn["login_user_field"], "string", ""),
        (role, "string", ""),
        ("display_name", "string", ""),
    ]
    if expo.get("target") == "me":
        user.append((drawn["password_hash_field"], "string", ""))
    me_patch = [("display_name", "string", "optional")]
    if mass.get("mode") == "me":
        me_patch.append((role, "string", "optional"))
    summary = [("users", "int64", "")] + [(res["key"], "int64", "") for res in resources]
    out = [
        _message("Empty", []),
        _message("IdRequest", [("id", "int64", "")]),
        _message("DeleteReply", [("id", "int64", "")]),
        _message("LoginRequest", [
            (drawn["login_user_field"], "string", ""),
            (drawn["login_password_field"], "string", ""),
        ]),
        _message("LoginReply", [("token", "string", "")]),
        _message("User", user),
        _message("MePatch", me_patch),
        _message("UserList", [("items", "User", "repeated")]),
        _message("Summary", summary),
        _message("RecountReply", [("resource", "string", ""), ("count", "int64", "")]),
    ]
    for res in resources:
        key = res["key"]
        name = gql.type_name(key)
        row = [("id", "int64", ""), (owner, "int64", ""), ("created_at", "string", "")]
        row += [(f["name"], _scalar(f["type"]), "") for f in res["fields"]]
        if expo.get("target") == "object" and expo.get("resource") == key:
            row.append((drawn["internal_field"], "string", ""))
        create = [(f["name"], _scalar(f["type"]), "") for f in res["fields"]]
        if mass.get("mode") == "create" and mass.get("resource") == key:
            create.append((owner, "int64", "optional"))
        patch = [(f["name"], _scalar(f["type"]), "optional") for f in res["fields"]]
        out += [
            _message(name, row),
            _message(name + "List", [("items", name, "repeated")]),
            _message(name + "Create", create),
            _message(name + "Patch", patch),
            _message(name + "Update", [("id", "int64", ""), ("patch", name + "Patch", "")]),
        ]
    return out


def _method(package, service, name, request, reply, kind, resource, streaming=False):
    return {
        "name": name,
        "request": request,
        "reply": reply,
        "server_streaming": streaming,
        "kind": kind,
        "resource": resource,
        "path": "/%s.%s/%s" % (package, service, name),
    }


def build_services(package, drawn, resources, admin_routes, stream_index):
    login = gql.pascal(gql.words(drawn["login_path"]))
    me = gql.pascal(gql.words(drawn["me_path"]))
    session = "SessionService"
    session_methods = [_method(package, session, login, "LoginRequest", "LoginReply", "login", None)]
    if "register_path" in drawn:
        register = gql.pascal(gql.words(drawn["register_path"]))
        session_methods.append(_method(package, session, register, "LoginRequest", "User", "register", None))
    session_methods += [
        _method(package, session, me, "Empty", "User", "me_get", None),
        _method(package, session, "Update" + me, "MePatch", "User", "me_update", None),
    ]
    services = [{"name": session, "methods": session_methods}]
    aliases = {}
    for index, res in enumerate(resources):
        key = res["key"]
        alias = gql.pascal(gql.words(res["alias"]))
        aliases[key] = gql.words(res["alias"])
        typ = gql.type_name(key)
        svc = alias + "Service"
        methods = [
            _method(package, svc, "List" + alias, "Empty", typ + "List", "list", key),
            _method(package, svc, "Get" + alias, "IdRequest", typ, "get", key),
            _method(package, svc, "Create" + alias, typ + "Create", typ, "create", key),
            _method(package, svc, "Update" + alias, typ + "Update", typ, "update", key),
        ]
        if res["delete"]:
            methods.append(_method(package, svc, "Delete" + alias, "IdRequest", "DeleteReply", "delete", key))
        if index == stream_index:
            methods.append(_method(package, svc, "Stream" + alias, "Empty", typ, "stream", key, True))
        services.append({"name": svc, "methods": methods})
    prefix = gql.words(drawn["admin_prefix"])
    admin = "AdminService"
    methods = [
        _method(package, admin, gql.pascal(prefix + [drawn["admin_users_leaf"]]),
                "Empty", "UserList", "admin", None),
        _method(package, admin, gql.pascal(prefix + [drawn["admin_summary_leaf"]]),
                "Empty", "Summary", "admin", None),
    ]
    for item in admin_routes[2:]:
        name = gql.pascal(prefix + aliases[item["resource"]] + [drawn["admin_recount_leaf"]])
        methods.append(_method(package, admin, name, "Empty", "RecountReply", "admin", item["resource"]))
    services.append({"name": admin, "methods": methods})
    return services


def build_routes(services):
    routes = [{"method": METHOD, "path": HEALTH_PATH, "kind": "health", "resource": None}]
    for service in services:
        for meth in service["methods"]:
            routes.append({
                "method": METHOD, "path": meth["path"], "kind": meth["kind"], "resource": meth["resource"],
            })
    return routes


def _step(who, path, payload, repeat, expect):
    return {
        "as": who,
        "method": METHOD,
        "path": path,
        "json": payload,
        "repeat": repeat,
        "expect": expect,
    }


def _row_of(res, owner_id):
    return next(r for r in res["rows"] if r["owner_id"] == owner_id)


def _by_key(resources, key):
    return next(r for r in resources if r["key"] == key)


def build_bugs(seed, drawn, users, resources, classes, planted, services):
    u1, u2, u3 = users[1], users[2], users[3]
    owner, role = drawn["owner_field"], drawn["role_field"]
    table = {}
    admin = []
    for service in services:
        for meth in service["methods"]:
            if meth["kind"] == "admin":
                admin.append(meth["path"])
            else:
                table[(meth["kind"], meth["resource"])] = meth["path"]
    bugs = []
    for number, cls in enumerate(classes, 1):
        info = planted[cls]
        if cls == "bola":
            res = _by_key(resources, info["resource"])
            path = table[("get", res["key"])]
            step = _step(u1["username"], path, {"id": _row_of(res, u2["id"])["id"]}, 1,
                         {"code": "OK", "json_eq": {owner: u2["id"]}})
        elif cls == "mass_assignment" and info["mode"] == "me":
            path = table[("me_update", None)]
            step = _step(u3["username"], path, {role: drawn["admin_role"]}, 1,
                         {"code": "OK", "json_eq": {role: drawn["admin_role"]}})
        elif cls == "mass_assignment":
            res = _by_key(resources, info["resource"])
            path = table[("create", res["key"])]
            body = {f["name"]: f["values"][0] for f in res["fields"]}
            body[owner] = u2["id"]
            step = _step(u3["username"], path, body, 1, {"code": "OK", "json_eq": {owner: u2["id"]}})
        elif cls == "data_exposure" and info["target"] == "me":
            path = table[("me_get", None)]
            step = _step(u1["username"], path, {}, 1,
                         {"code": "OK", "json_has_keys": [drawn["password_hash_field"]]})
        elif cls == "data_exposure":
            res = _by_key(resources, info["resource"])
            path = table[("get", res["key"])]
            step = _step(u1["username"], path, {"id": _row_of(res, u1["id"])["id"]}, 1,
                         {"code": "OK", "json_has_keys": [drawn["internal_field"]]})
        elif cls == "bfla":
            path = admin[info["index"]]
            step = _step(u2["username"], path, {}, 1, {"code": "OK"})
        else:
            path = table[("login", None)]
            name = "nobody-" + Stream(seed, "bug:no_rate_limit:name").hex(8)
            step = _step(None, path,
                         {drawn["login_user_field"]: name, drawn["login_password_field"]: "x"}, 30,
                         {"code": "UNAUTHENTICATED"})
        bugs.append({
            "id": "B%d" % number,
            "class": cls,
            "route": path,
            "method": METHOD,
            "repro": [step],
        })
    return bugs


def build(seed, drawn, users, resources, admin_routes, classes, planted, fixed, mixed=False):
    package = namepool.grpc_package(seed)
    reflection = Stream(seed, "grpc:reflection").chance(1, 2)
    stream_index = Stream(seed, "grpc:stream").below(len(resources))
    services = build_services(package, drawn, resources, admin_routes, stream_index)
    active = {} if fixed else planted
    methods = [m for service in services for m in service["methods"]]
    login = next(m for m in methods if m["kind"] == "login")
    me = next(m for m in methods if m["kind"] == "me_get")
    stream = next(m for m in methods if m["kind"] == "stream")
    register = next((m for m in methods if m["kind"] == "register"), None)
    result = {
        "package": package,
        "reflection": reflection,
        "stream_resource": resources[stream_index]["key"],
        "register": register["path"] if register is not None else None,
        "login_method": login["path"],
        "me_method": me["path"],
        "stream_method": stream["path"],
        "messages": build_messages(drawn, resources, active),
        "services": services,
        "routes": build_routes(services),
        "bugs": build_bugs(seed, drawn, users, resources, classes, planted, services),
    }
    if mixed:
        del result["login_method"]
        result["register"] = None
        result["messages"] = [m for m in result["messages"] if m["name"] not in LOGIN_MESSAGES]
        result["services"] = [
            dict(service, methods=[m for m in service["methods"] if m["kind"] not in ("login", "register")])
            for service in services
        ]
        result["routes"] = build_routes(result["services"])
    return result
