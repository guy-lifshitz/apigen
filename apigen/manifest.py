import json


def build_manifest(plan):
    seed_objects = []
    for res in plan["resources"]:
        for row in res["rows"]:
            seed_objects.append({"resource": res["key"], "id": row["id"], "owner_id": row["owner_id"]})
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
