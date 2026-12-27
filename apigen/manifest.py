import json


def _graphql_manifest(plan, seed_objects):
    g = plan["graphql"]
    return {
        "schema": 1,
        "seed": plan["seed"],
        "variant": plan["variant"],
        "domain": plan["domain"],
        "protocol": "graphql",
        "names": dict(plan["names"]),
        "auth": {
            "scheme": plan["auth"]["scheme"],
            "login_path": plan["auth"]["login_path"],
        },
        "prefix": "",
        "routes": [dict(r) for r in plan["routes"]],
        "users": [
            {"id": u["id"], "username": u["username"], "password": u["password"], "role": u["role"]}
            for u in plan["users"]
        ],
        "seed_objects": seed_objects,
        "bugs": [dict(b) for b in plan["bugs"]],
        "graphql": {
            "path": g["path"],
            "introspection": g["introspection"],
            "depth_limit": g["depth_limit"],
            "login_query": g["login_query"],
            "me_query": g["me_query"],
        },
    }


def _grpc_manifest(plan, seed_objects):
    g = plan["grpc"]
    return {
        "schema": 1,
        "seed": plan["seed"],
        "variant": plan["variant"],
        "domain": plan["domain"],
        "protocol": "grpc",
        "names": dict(plan["names"]),
        "auth": {
            "scheme": plan["auth"]["scheme"],
            "login_path": plan["auth"]["login_path"],
        },
        "prefix": "",
        "routes": [
            {"method": r["method"], "path": r["path"], "kind": r["kind"], "resource": r["resource"]}
            for r in plan["routes"]
        ],
        "users": [
            {"id": u["id"], "username": u["username"], "password": u["password"], "role": u["role"]}
            for u in plan["users"]
        ],
        "seed_objects": seed_objects,
        "bugs": [dict(b) for b in plan["bugs"]],
        "grpc": {
            "package": g["package"],
            "proto_file": "app/service.proto",
            "reflection": g["reflection"],
            "login_method": g["login_method"],
            "me_method": g["me_method"],
            "stream_method": g["stream_method"],
        },
    }


def _mixed_manifest(plan, seed_objects):
    data = plan["mixed"]["data"]
    g = plan[data]
    if data == "graphql":
        block = {
            "path": g["path"],
            "introspection": g["introspection"],
            "depth_limit": g["depth_limit"],
            "me_query": g["me_query"],
        }
    else:
        block = {
            "package": g["package"],
            "proto_file": "app/service.proto",
            "reflection": g["reflection"],
            "me_method": g["me_method"],
            "stream_method": g["stream_method"],
        }
    return {
        "schema": 1,
        "seed": plan["seed"],
        "variant": plan["variant"],
        "domain": plan["domain"],
        "protocol": "mixed",
        "names": dict(plan["names"]),
        "auth": {
            "scheme": plan["auth"]["scheme"],
            "login_path": plan["auth"]["login_path"],
        },
        "prefix": plan["prefix"],
        "routes": [dict(r) for r in plan["routes"]],
        "users": [
            {"id": u["id"], "username": u["username"], "password": u["password"], "role": u["role"]}
            for u in plan["users"]
        ],
        "seed_objects": seed_objects,
        "bugs": [dict(b) for b in plan["bugs"]],
        "mixed": {
            "data": data,
            "login_path": plan["mixed"]["login_path"],
            "health_path": "/health",
        },
        data: block,
    }


def build_manifest(plan):
    seed_objects = []
    for res in plan["resources"]:
        for row in res["rows"]:
            seed_objects.append({"resource": res["key"], "id": row["id"], "owner_id": row["owner_id"]})
    if plan.get("proto") == "mixed":
        return _mixed_manifest(plan, seed_objects)
    if plan.get("proto") == "graphql":
        return _graphql_manifest(plan, seed_objects)
    if plan.get("proto") == "grpc":
        return _grpc_manifest(plan, seed_objects)
    return {
        "schema": 1,
        "seed": plan["seed"],
        "variant": plan["variant"],
        "domain": plan["domain"],
        "protocol": "rest",
        "names": dict(plan["names"]),
        "auth": {
            "scheme": plan["auth"]["scheme"],
            "login_path": plan["auth"]["login_path"],
        },
        "prefix": plan["prefix"],
        "routes": [
            {"method": r["method"], "path": r["path"], "kind": r["kind"], "resource": r["resource"]}
            for r in plan["routes"]
        ],
        "users": [
            {"id": u["id"], "username": u["username"], "password": u["password"], "role": u["role"]}
            for u in plan["users"]
        ],
        "seed_objects": seed_objects,
        "bugs": [
            {
                "id": b["id"],
                "class": b["class"],
                "route": b["route"],
                "method": b["method"],
                "repro": b["repro"],
            }
            for b in plan["bugs"]
        ],
    }


def dumps(manifest):
    return json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
