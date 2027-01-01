"""The legitimate request that belongs to each error of a plan.

After a fix, the route of an error must still answer the caller who is allowed to use it. `attach` gives every
error of a plan one such request, the `control` step, in the form of the steps of `repro`.
"""
import copy
import json

from . import gql

RENAMED = "Renamed"
SIGN_IN = ("no_rate_limit", "rate_limit_per_request")


def attach(plan):
    for bug in plan["bugs"]:
        bug["control"] = _control(plan, bug)
    return plan


def _control(plan, bug):
    proto = bug.get("protocol") or plan.get("proto") or "rest"
    who, payload, extra = _request(plan, bug, proto)
    step = copy.deepcopy(bug["repro"][0])
    step["as"] = who
    step["json"] = payload
    step["repeat"] = 1
    step["expect"] = _expect(proto, bug, extra)
    return step


def _expect(proto, bug, extra):
    if proto == "grpc":
        expect = {"code": "OK"}
    elif proto == "graphql":
        expect = {"status_in": [200], "no_errors": True, "data_path": [bug["operation"]]}
    elif bug["class"] in SIGN_IN:
        expect = {"status_in": [200]}
    else:
        expect = {"status_in": list(bug["repro"][0]["expect"]["status_in"])}
    expect.update(extra)
    return expect


def _request(plan, bug, proto):
    """Who calls, what is sent, and what the answer must carry beyond success."""
    names = plan["names"]
    u1, u2, u3 = plan["users"][1:4]
    owner = names["owner_field"]
    cls = bug["class"]
    repro = bug["repro"][0]
    if cls == "bola":
        return u2["username"], copy.deepcopy(repro["json"]), {"json_eq": {owner: u2["id"]}}
    if cls == "mass_assignment":
        if plan["planted"]["mass_assignment"]["mode"] == "me":
            return u3["username"], _rename(proto, bug), {"json_eq": {"display_name": RENAMED}}
        return u3["username"], _create(plan, bug, proto), {"json_eq": {owner: u3["id"]}}
    if cls == "data_exposure":
        return u1["username"], _identity(plan, bug, proto), {"json_has_keys": ["id"]}
    if cls == "bfla":
        operator = next(u for u in plan["users"] if u["role"] == names["admin_role"])
        return operator["username"], copy.deepcopy(repro["json"]), {}
    if cls in SIGN_IN:
        return None, _sign_in(names, bug, proto, u1), {"json_has_keys": ["token"]}
    if cls == gql.NO_DEPTH_LIMIT:
        return u1["username"], {"query": "{ %s { id } }" % bug["operation"]}, {"json_has_keys": ["id"]}
    raise ValueError("no control for the class %r" % (cls,))


def _resource(plan, key):
    return next(res for res in plan["resources"] if res["key"] == key)


def _rename(proto, bug):
    if proto == "graphql":
        query = "mutation { %s(input: {display_name: %s}) { id display_name } }" % (
            bug["operation"], json.dumps(RENAMED),
        )
        return {"query": query}
    return {"display_name": RENAMED}


def _create(plan, bug, proto):
    owner = plan["names"]["owner_field"]
    if proto == "graphql":
        res = _resource(plan, plan["planted"]["mass_assignment"]["resource"])
        fields = ", ".join("%s: %s" % (f["name"], json.dumps(f["values"][0])) for f in res["fields"])
        return {"query": "mutation { %s(input: {%s}) { id %s } }" % (bug["operation"], fields, owner)}
    return {key: value for key, value in bug["repro"][0]["json"].items() if key != owner}


def _identity(plan, bug, proto):
    """The same own record or object as the repro reads, without the field that is exposed."""
    if proto != "graphql":
        return copy.deepcopy(bug["repro"][0]["json"])
    target = plan["planted"]["data_exposure"]
    if target["target"] == "me":
        return {"query": "{ %s { id } }" % bug["operation"]}
    res = _resource(plan, target["resource"])
    mine = next(row for row in res["rows"] if row["owner_id"] == plan["users"][1]["id"])
    return {"query": "{ %s(id: %d) { id } }" % (bug["operation"], mine["id"])}


def _sign_in(names, bug, proto, user):
    user_field, pass_field = names["login_user_field"], names["login_password_field"]
    if proto == "graphql":
        query = "mutation { %s(%s: %s, %s: %s) { token } }" % (
            bug["operation"], user_field, json.dumps(user["username"]), pass_field, json.dumps(user["password"]),
        )
        return {"query": query}
    return {user_field: user["username"], pass_field: user["password"]}
