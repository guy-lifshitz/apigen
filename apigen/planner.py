import datetime
import hashlib

from . import controls, domains, gql, grpc_plan, names as namepool
from .prng import Stream

CLASSES = ["bola", "mass_assignment", "data_exposure", "bfla", "no_rate_limit"]
PREFIXES = list(namepool.EXT_PREFIXES)
NAMES = [
    "mara", "teo", "ines", "bruno", "lena", "oskar", "vera", "hugo",
    "nina", "felix", "rosa", "anton", "ida", "milo", "greta", "pavel",
]


def _hash_password(password, salt_hex):
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 10000)
    return "pbkdf2$%s$%s" % (salt_hex, digest.hex())


def user_counts(seed):
    operators = 3 + Stream(seed, "users:operators").below(2)
    regular = 3 + Stream(seed, "users:regular").below(4)
    return operators, regular


def _users(seed, drawn):
    operators, regular = user_counts(seed)
    s = Stream(seed, "users")
    names = s.sample(NAMES, operators + regular)
    # the first account is an operator, the next three are regular, then the other operators, then the other regular
    roles = (
        [drawn["admin_role"]]
        + [drawn["user_role"]] * 3
        + [drawn["admin_role"]] * (operators - 1)
        + [drawn["user_role"]] * (regular - 3)
    )
    users = []
    for index, name in enumerate(names):
        password = s.hex(12)
        salt = s.hex(16)
        users.append({
            "id": index + 1,
            "username": name + s.hex(3),
            "password": password,
            "role": roles[index],
            "display_name": name.capitalize(),
            "api_key": "ak-" + s.hex(24),
            "password_hash": _hash_password(password, salt),
        })
    return users


def _date(stream):
    day = datetime.date(2025, 1, 1) + datetime.timedelta(days=stream.below(365))
    return day.isoformat() + "T00:00:00Z"


def _resources(seed, domain, users, admin_role):
    s = Stream(seed, "resources")
    count = 3 + s.below(2)
    picked = s.sample(domain["resources"], count)
    out = []
    for index, res in enumerate(picked):
        key = res["key"]
        alias = Stream(seed, "alias:" + key).choice(res["plurals"])
        fields = []
        for pos, spec in enumerate(res["fields"]):
            name = Stream(seed, "field:%s:%d" % (key, pos)).choice(spec["names"])
            fields.append({"name": name, "type": spec["type"], "values": list(spec["values"])})
        rs = Stream(seed, "rows:" + key)
        rows = []
        for user in users:
            for _ in range(1 if user["role"] == admin_role else 2):
                row = {
                    "id": len(rows) + 1,
                    "owner_id": user["id"],
                    "internal_id": rs.hex(12),
                    "created_at": _date(rs),
                }
                for field in fields:
                    row[field["name"]] = rs.choice(field["values"])
                rows.append(row)
        out.append({
            "index": index,
            "key": key,
            "alias": alias,
            "table": "t_" + key,
            "fields": fields,
            "rows": rows,
            "delete": Stream(seed, "delete:" + key).chance(1, 2),
        })
    return out


def _route(method, path, kind, resource):
    return {"method": method, "path": path, "kind": kind, "resource": resource}


def _routes(prefix, drawn, resources, admin_routes):
    routes = [
        _route("GET", "/health", "health", None),
        _route("POST", prefix + drawn["login_path"], "login", None),
    ]
    if "register_path" in drawn:
        routes.append(_route("POST", prefix + drawn["register_path"], "register", None))
    routes += [
        _route("GET", prefix + drawn["me_path"], "me_get", None),
        _route("PATCH", prefix + drawn["me_path"], "me_update", None),
    ]
    for res in resources:
        base = prefix + "/" + res["alias"]
        key = res["key"]
        routes.append(_route("GET", base, "list", key))
        routes.append(_route("POST", base, "create", key))
        routes.append(_route("GET", base + "/{id}", "get", key))
        routes.append(_route("PATCH", base + "/{id}", "update", key))
        if res["delete"]:
            routes.append(_route("DELETE", base + "/{id}", "delete", key))
    for item in admin_routes:
        routes.append(_route(item["method"], item["path"], "admin", item["resource"]))
    return routes


def _admin_routes(seed, prefix, drawn, resources):
    base = prefix + drawn["admin_prefix"] + "/"
    items = [
        {"method": "GET", "path": base + drawn["admin_users_leaf"], "resource": None},
        {"method": "GET", "path": base + drawn["admin_summary_leaf"], "resource": None},
    ]
    s = Stream(seed, "recount")
    if s.chance(1, 2):
        res = resources[s.below(len(resources))]
        items.append({
            "method": "POST",
            "path": base + res["alias"] + "/" + drawn["admin_recount_leaf"],
            "resource": res["key"],
        })
    return items


def _step(who, method, path, payload, repeat, expect):
    return {
        "as": who,
        "method": method,
        "path": path,
        "json": payload,
        "repeat": repeat,
        "expect": expect,
    }


def _row_of(res, owner_id):
    return next(r for r in res["rows"] if r["owner_id"] == owner_id)


def _by_key(resources, key):
    return next(r for r in resources if r["key"] == key)


def _plant(seed, classes, resources, admin_routes):
    planted = {}
    for cls in classes:
        s = Stream(seed, "bug:" + cls)
        if cls == "bola":
            planted[cls] = {"resource": resources[s.below(len(resources))]["key"]}
        elif cls == "mass_assignment":
            if s.below(2) == 0:
                planted[cls] = {"mode": "me"}
            else:
                planted[cls] = {"mode": "create", "resource": resources[s.below(len(resources))]["key"]}
        elif cls == "data_exposure":
            pos = s.below(len(resources) + 1)
            if pos == len(resources):
                planted[cls] = {"target": "me"}
            else:
                planted[cls] = {"target": "object", "resource": resources[pos]["key"]}
        elif cls == "bfla":
            planted[cls] = {"index": s.below(len(admin_routes))}
        else:
            planted[cls] = {}
    return planted


def _bugs(seed, classes, planted, prefix, drawn, users, resources, admin_routes):
    u1, u2, u3 = users[1], users[2], users[3]
    bugs = []
    for number, cls in enumerate(classes, 1):
        info = planted[cls]
        if cls == "bola":
            res = _by_key(resources, info["resource"])
            route = prefix + "/" + res["alias"] + "/{id}"
            path = prefix + "/" + res["alias"] + "/" + str(_row_of(res, u2["id"])["id"])
            method = "GET"
            repro = [_step(u1["username"], "GET", path, None, 1,
                           {"status_in": [200], "json_eq": {drawn["owner_field"]: u2["id"]}})]
        elif cls == "mass_assignment":
            if info["mode"] == "me":
                route = prefix + drawn["me_path"]
                method = "PATCH"
                repro = [_step(u3["username"], "PATCH", route, {drawn["role_field"]: drawn["admin_role"]}, 1,
                               {"status_in": [200], "json_eq": {drawn["role_field"]: drawn["admin_role"]}})]
            else:
                res = _by_key(resources, info["resource"])
                route = prefix + "/" + res["alias"]
                method = "POST"
                body = {f["name"]: f["values"][0] for f in res["fields"]}
                body[drawn["owner_field"]] = u2["id"]
                repro = [_step(u3["username"], "POST", route, body, 1,
                               {"status_in": [200, 201], "json_eq": {drawn["owner_field"]: u2["id"]}})]
        elif cls == "data_exposure":
            if info["target"] == "me":
                route = prefix + drawn["me_path"]
                path = route
                exposed = drawn["password_hash_field"]
            else:
                res = _by_key(resources, info["resource"])
                route = prefix + "/" + res["alias"] + "/{id}"
                path = prefix + "/" + res["alias"] + "/" + str(_row_of(res, u1["id"])["id"])
                exposed = drawn["internal_field"]
            method = "GET"
            repro = [_step(u1["username"], "GET", path, None, 1,
                           {"status_in": [200], "json_has_keys": [exposed]})]
        elif cls == "bfla":
            item = admin_routes[info["index"]]
            route = item["path"]
            method = item["method"]
            repro = [_step(u2["username"], method, route, None, 1, {"status_in": [200, 201, 204]})]
        else:
            route = prefix + drawn["login_path"]
            method = "POST"
            name = "nobody-" + Stream(seed, "bug:no_rate_limit:name").hex(8)
            repro = [_step(None, "POST", route,
                           {drawn["login_user_field"]: name, drawn["login_password_field"]: "x"}, 30,
                           {"status_in": [401]})]
        bugs.append({
            "id": "B%d" % number,
            "class": cls,
            "route": route,
            "method": method,
            "repro": repro,
        })
    return bugs


def build_plan(seed, fixed=False, proto="rest"):
    if proto == "mixed":
        from . import mixed_plan

        return controls.attach(mixed_plan.build(int(seed), fixed))
    if proto not in ("rest", "graphql", "grpc"):
        raise ValueError("unknown protocol: %r" % (proto,))
    return controls.attach(build_data_plan(seed, fixed, proto))


def build_data_plan(seed, fixed, proto, mixed=False):
    seed = int(seed)
    domain = domains.DOMAINS[seed % 6]
    drawn = namepool.build_names(seed, domain["key"])
    if Stream(seed, "register").chance(2, 3):
        drawn = dict(drawn, register_path=namepool.register_path(seed, drawn, domain["key"]))
    prefix = drawn["ext_prefix"]
    scheme = "jwt" if (seed // 6) % 2 == 0 else "apikey"
    users = _users(seed, drawn)
    resources = _resources(seed, domain, users, drawn["admin_role"])
    admin_routes = _admin_routes(seed, prefix, drawn, resources)
    count = 3 + (seed // 5) % 3
    start = seed % 5
    classes = [CLASSES[(start + i) % 5] for i in range(count)]
    planted = _plant(seed, classes, resources, admin_routes)
    if proto == "grpc":
        extra = grpc_plan.build(seed, drawn, users, resources, admin_routes, classes, planted, fixed, mixed)
        block = {
            "package": extra["package"],
            "reflection": extra["reflection"],
            "stream_resource": extra["stream_resource"],
            "me_method": extra["me_method"],
            "stream_method": extra["stream_method"],
            "messages": extra["messages"],
            "services": extra["services"],
        }
        if not mixed:
            block["login_method"] = extra["login_method"]
        return {
            "seed": seed,
            "variant": "fixed" if fixed else "vulnerable",
            "proto": "grpc",
            "domain": domain["key"],
            "prefix": "",
            "names": drawn,
            "auth": {
                "scheme": scheme,
                "login_path": extra["login_method"] if not mixed else "",
                "jwt_key": hashlib.sha256(("jwtkey:%d" % seed).encode("utf-8")).hexdigest(),
            },
            "users": users,
            "resources": resources,
            "admin_routes": admin_routes,
            "routes": extra["routes"],
            "planted": planted,
            "bugs": extra["bugs"],
            "register": extra["register"],
            "grpc": block,
        }
    if proto == "graphql":
        extra = gql.build(seed, drawn, users, resources, admin_routes, classes, planted, mixed)
        block = {
            "path": extra["path"],
            "introspection": extra["introspection"],
            "depth_limit": extra["depth_limit"],
            "me_query": extra["me_query"],
            "ops": extra["ops"],
        }
        if not mixed:
            block["login_query"] = extra["login_query"]
        return {
            "seed": seed,
            "variant": "fixed" if fixed else "vulnerable",
            "proto": "graphql",
            "domain": domain["key"],
            "prefix": "",
            "names": drawn,
            "auth": {
                "scheme": scheme,
                "login_path": extra["path"],
                "jwt_key": hashlib.sha256(("jwtkey:%d" % seed).encode("utf-8")).hexdigest(),
            },
            "users": users,
            "resources": resources,
            "admin_routes": admin_routes,
            "routes": extra["routes"],
            "planted": extra["planted"],
            "bugs": extra["bugs"],
            "register": extra["register"],
            "graphql": block,
        }
    routes = _routes(prefix, drawn, resources, admin_routes)
    bugs = _bugs(seed, classes, planted, prefix, drawn, users, resources, admin_routes)
    return {
        "seed": seed,
        "variant": "fixed" if fixed else "vulnerable",
        "domain": domain["key"],
        "prefix": prefix,
        "names": drawn,
        "auth": {
            "scheme": scheme,
            "login_path": prefix + drawn["login_path"],
            "jwt_key": hashlib.sha256(("jwtkey:%d" % seed).encode("utf-8")).hexdigest(),
        },
        "users": users,
        "resources": resources,
        "admin_routes": admin_routes,
        "routes": routes,
        "planted": planted,
        "bugs": bugs,
        "register": prefix + drawn["register_path"] if "register_path" in drawn else None,
    }
