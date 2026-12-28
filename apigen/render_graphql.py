from . import gql, render

HEAD = '''import base64
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Optional

import strawberry
from fastapi import FastAPI
from graphql import GraphQLError
from graphql.language import FieldNode, FragmentSpreadNode, InlineFragmentNode
from graphql.validation import ValidationRule
from strawberry.extensions import AddValidationRules, DisableIntrospection, MaskErrors
from strawberry.fastapi import GraphQLRouter
from strawberry.schema.config import StrawberryConfig
from strawberry.types import Info

SEED_PATH = Path(__file__).with_name("seed_data.json")
GRAPHQL_PATH = "%(path)s"
DEPTH_LIMIT = %(depth)d'''

LOOKUP_JWT = '''def lookup_user(request):
    uid = read_token(request.headers.get("authorization", ""))
    return find_row("users", uid) if uid is not None else None'''

LOOKUP_APIKEY = '''def lookup_user(request):
    key = request.headers.get("x-api-key", "")
    rows = query("SELECT * FROM users WHERE api_key = ?", (key,)) if key else []
    return rows[0] if rows else None'''

CALLER = '''def caller(info):
    context = info.context
    if "user" not in context:
        context["user"] = lookup_user(context["request"])
    if context["user"] is None:
        raise GraphQLError("unauthorized", extensions={"code": "UNAUTHENTICATED"})
    return context["user"]


def need_admin(info):
    user = caller(info)
    if user["@@role_field@@"] != "@@admin_role@@":
        raise GraphQLError("forbidden", extensions={"code": "FORBIDDEN"})
    return user


def should_mask(error):
    extensions = error.extensions or {}
    return not extensions.get("code")'''

LIMITER_FUNCS = '''def host_of(info):
    client = info.context["request"].client
    return client.host if client else ""


def attempts_blocked(slot):
    with FAILURES_LOCK:
        now = time.monotonic()
        recent = [t for t in FAILURES.get(slot, []) if now - t < 60]
        FAILURES[slot] = recent
        return len(recent) >= 5


def record_failure(info, slot):
%(once)s    with FAILURES_LOCK:
        FAILURES.setdefault(slot, []).append(time.monotonic())'''

ONCE_GUARD = '''    if info.context.get("counted"):
        return
    info.context["counted"] = True
'''

DEPTH_RULE = '''def measure(context, selection_set, done, active):
    deepest = 0
    for item in selection_set.selections:
        if isinstance(item, FieldNode):
            if item.name.value.startswith("__"):
                continue
            inner = measure(context, item.selection_set, done, active) if item.selection_set else 0
            deepest = max(deepest, 1 + inner)
        elif isinstance(item, InlineFragmentNode):
            deepest = max(deepest, measure(context, item.selection_set, done, active))
        elif isinstance(item, FragmentSpreadNode):
            name = item.name.value
            if name in done:
                deepest = max(deepest, done[name])
                continue
            fragment = context.get_fragment(name)
            if fragment is not None and name not in active:
                done[name] = measure(context, fragment.selection_set, done, active | {name})
                deepest = max(deepest, done[name])
    return deepest


class DepthRule(ValidationRule):
    def enter_operation_definition(self, node, *_args):
        if measure(self.context, node.selection_set, {}, frozenset()) > DEPTH_LIMIT:
            self.report_error(GraphQLError("query too deep", node, extensions={"code": "QUERY_TOO_DEEP"}))'''

LIFESPAN = '''@asynccontextmanager
async def lifespan(app):
    init_db()
    yield'''

SCHEMA_BLOCK = '''schema = strawberry.Schema(
    query=Query,
    mutation=Mutation,
    config=StrawberryConfig(auto_camel_case=False),
    extensions=[
%(extensions)s
    ],
)

router = GraphQLRouter(schema, path=GRAPHQL_PATH, graphql_ide=None, allow_queries_via_get=False)

app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(router)


@app.get("/health")
def health():
    return {"status": "ok"}'''


REGISTER_MUTATION = '''    @strawberry.mutation
    def %s(self, info: Info, @@login_user_field@@: str, @@login_password_field@@: str) -> Optional[User]:
        if not @@login_user_field@@.strip() or not @@login_password_field@@:
            raise GraphQLError("invalid input", extensions={"code": "INVALID_INPUT"})
        row = add_account(@@login_user_field@@, @@login_password_field@@, "@@user_role@@")
        if row is None:
            raise GraphQLError("name taken", extensions={"code": "NAME_TAKEN"})
        return make_user(row)'''


def _pytype(kind):
    return "int" if kind == "int" else "str"


def _jwt_funcs():
    return render.JWT_BLOCK.split("\n\n\ndef current_user")[0]


def _apikey_funcs():
    return render.APIKEY_BLOCK.split("\n\n\ndef current_user")[0]


def _user_type(resources, hash_on):
    lines = [
        "@strawberry.type",
        "class User:",
        "    id: int",
        "    @@login_user_field@@: str",
        "    @@role_field@@: str",
        "    display_name: str",
    ]
    if hash_on:
        lines.append("    @@password_hash_field@@: str")
    for res in resources:
        typ = gql.type_name(res["key"])
        lines += [
            "",
            "    @strawberry.field",
            '    def %s(self, info: Info) -> list["%s"]:' % (gql.owned_field(res["alias"]), typ),
            "        user = caller(info)",
            '        if user["@@role_field@@"] != "@@admin_role@@" and user["id"] != self.id:',
            "            return []",
            "        rows = query(",
            '            "SELECT * FROM %s WHERE @@owner_field@@ = ? ORDER BY id", (self.id,)' % res["table"],
            "        )",
            "        return [make_%s(row) for row in rows]" % typ,
        ]
    return "\n".join(lines)


def _make_user(hash_on):
    parts = [
        'id=row["id"]',
        '@@login_user_field@@=row["@@login_user_field@@"]',
        '@@role_field@@=row["@@role_field@@"]',
        'display_name=row["display_name"]',
    ]
    if hash_on:
        parts.append('@@password_hash_field@@=row["@@password_hash_field@@"]')
    return "def make_user(row):\n    return User(%s)" % ", ".join(parts)


def _resource_type(res, internal_on):
    typ = gql.type_name(res["key"])
    lines = [
        "@strawberry.type",
        "class %s:" % typ,
        "    id: int",
        "    @@owner_field@@: int",
        "    created_at: str",
    ]
    for f in res["fields"]:
        lines.append("    %s: %s" % (f["name"], _pytype(f["type"])))
    if internal_on:
        lines.append("    @@internal_field@@: str")
    lines += [
        "",
        "    @strawberry.field",
        '    def owner(self, info: Info) -> Optional["User"]:',
        "        user = caller(info)",
        '        if user["@@role_field@@"] != "@@admin_role@@" and user["id"] != self.@@owner_field@@:',
        "            return None",
        '        row = find_row("users", self.@@owner_field@@)',
        "        return make_user(row) if row is not None else None",
    ]
    return "\n".join(lines)


def _make_resource(res, internal_on):
    typ = gql.type_name(res["key"])
    parts = ['id=row["id"]', '@@owner_field@@=row["@@owner_field@@"]', 'created_at=row["created_at"]']
    for f in res["fields"]:
        parts.append('%s=row["%s"]' % (f["name"], f["name"]))
    if internal_on:
        parts.append('@@internal_field@@=row["@@internal_field@@"]')
    return "def make_%s(row):\n    return %s(%s)" % (typ, typ, ", ".join(parts))


def _inputs(res, owner_on):
    typ = gql.type_name(res["key"])
    create = ["@strawberry.input", "class %sCreate:" % typ]
    patch = ["@strawberry.input", "class %sPatch:" % typ]
    for f in res["fields"]:
        create.append("    %s: %s" % (f["name"], _pytype(f["type"])))
        patch.append("    %s: Optional[%s] = None" % (f["name"], _pytype(f["type"])))
    if owner_on:
        create.append("    @@owner_field@@: Optional[int] = None")
    return ["\n".join(create), "\n".join(patch)]


def _plain_types(resources, role_on, login_type=True):
    me = ["@strawberry.input", "class MePatch:", "    display_name: Optional[str] = None"]
    if role_on:
        me.append("    @@role_field@@: Optional[str] = None")
    summary = ["@strawberry.type", "class Summary:", "    users: int"]
    for res in resources:
        summary.append("    %s: int" % res["key"])
    blocks = [
        "\n".join(me),
        "\n".join(summary),
        "@strawberry.type\nclass RecountResult:\n    resource: str\n    count: int",
    ]
    if login_type:
        blocks.insert(0, "@strawberry.type\nclass LoginResult:\n    token: str")
    return blocks


def _query_methods(plan, gate, leak_get, resources):
    ops = plan["graphql"]["ops"]
    out = [
        "\n".join([
            "    @strawberry.field",
            "    def %s(self, info: Info) -> User:" % ops["me_get"],
            "        return make_user(caller(info))",
        ])
    ]
    for res in resources:
        key = res["key"]
        typ = gql.type_name(key)
        table = res["table"]
        out.append("\n".join([
            "    @strawberry.field",
            "    def %s(self, info: Info) -> list[%s]:" % (ops["list"][key], typ),
            "        user = caller(info)",
            '        if user["@@role_field@@"] == "@@admin_role@@":',
            '            rows = query("SELECT * FROM %s ORDER BY id")' % table,
            "        else:",
            '            rows = query("SELECT * FROM %s WHERE @@owner_field@@ = ? ORDER BY id", (user["id"],))' % table,
            "        return [make_%s(row) for row in rows]" % typ,
        ]))
        check = [
            "        if row is None:",
            "            return None",
        ]
        if key not in leak_get:
            check += [
                "        if not visible(row, user):",
                "            return None",
            ]
        out.append("\n".join([
            "    @strawberry.field",
            "    def %s(self, info: Info, id: int) -> Optional[%s]:" % (ops["get"][key], typ),
            "        user = caller(info)",
            '        row = find_row("%s", id)' % table,
        ] + check + [
            "        return make_%s(row)" % typ,
        ]))
    out.append("\n".join([
        "    @strawberry.field",
        "    def %s(self, info: Info) -> list[User]:" % ops["admin"][0],
        "        %s" % gate(0),
        '        return [make_user(row) for row in query("SELECT * FROM users ORDER BY id")]',
    ]))
    lines = ['        counts = {"users": query("SELECT COUNT(*) AS n FROM users")[0]["n"]}']
    for res in resources:
        lines.append(
            '        counts["%s"] = query("SELECT COUNT(*) AS n FROM %s")[0]["n"]' % (res["key"], res["table"])
        )
    out.append("\n".join([
        "    @strawberry.field",
        "    def %s(self, info: Info) -> Summary:" % ops["admin"][1],
        "        %s" % gate(1),
    ] + lines + [
        "        return Summary(**counts)",
    ]))
    return out


def _login_mutation(ops, limited):
    login = [
        "    @strawberry.mutation",
        "    def %s(self, info: Info, @@login_user_field@@: str, @@login_password_field@@: str)"
        " -> Optional[LoginResult]:" % ops["login"],
    ]
    if limited:
        login += [
            '        slot = (host_of(info), @@login_user_field@@)',
            "        if attempts_blocked(slot):",
            '            raise GraphQLError("too many attempts", extensions={"code": "RATE_LIMITED"})',
        ]
    login += [
        '        rows = query("SELECT * FROM users WHERE @@login_user_field@@ = ?", (@@login_user_field@@,))',
        '        if not rows or not check_password(@@login_password_field@@, rows[0]["@@password_hash_field@@"]):',
    ]
    if limited:
        login.append("            record_failure(info, slot)")
    login += [
        '            raise GraphQLError("invalid credentials", extensions={"code": "BAD_CREDENTIALS"})',
        "        return LoginResult(token=issue_token(rows[0]))",
    ]
    return "\n".join(login)


def _mutation_methods(plan, gate, limited, once, owner_on, role_on):
    ops = plan["graphql"]["ops"]
    resources = plan["resources"]
    admin = plan["admin_routes"]
    mixed = plan["proto"] == "mixed"
    me = [
        "    @strawberry.mutation",
        "    def %s(self, info: Info, input: MePatch) -> User:" % ops["me_update"],
        "        user = caller(info)",
        "        changes = {}",
        "        if input.display_name is not None:",
        '            changes["display_name"] = input.display_name',
    ]
    if role_on:
        me += [
            "        if input.@@role_field@@ is not None:",
            '            changes["@@role_field@@"] = input.@@role_field@@',
        ]
    me.append('        return make_user(update_row("users", user["id"], changes))')
    out = ["\n".join(me)] if mixed else [_login_mutation(ops, limited), "\n".join(me)]
    if "register" in ops and not mixed:
        out.insert(1, REGISTER_MUTATION % ops["register"])
    for res in resources:
        key = res["key"]
        typ = gql.type_name(key)
        table = res["table"]
        names = [f["name"] for f in res["fields"]]
        create = [
            "    @strawberry.mutation",
            "    def %s(self, info: Info, input: %sCreate) -> %s:" % (ops["create"][key], typ, typ),
            "        user = caller(info)",
            "        values = {%s}" % ", ".join('"%s": input.%s' % (n, n) for n in names),
            '        owner = user["id"]',
        ]
        if key in owner_on:
            create += [
                "        if input.@@owner_field@@ is not None:",
                "            owner = input.@@owner_field@@",
            ]
        create.append('        return make_%s(insert_row("%s", owner, values))' % (typ, table))
        out.append("\n".join(create))
        update = [
            "    @strawberry.mutation",
            "    def %s(self, info: Info, id: int, input: %sPatch) -> Optional[%s]:" % (ops["update"][key], typ, typ),
            "        user = caller(info)",
            '        row = find_row("%s", id)' % table,
            "        if not visible(row, user):",
            "            return None",
            "        changes = {}",
        ]
        for n in names:
            update += [
                "        if input.%s is not None:" % n,
                '            changes["%s"] = input.%s' % (n, n),
            ]
        update.append('        return make_%s(update_row("%s", id, changes))' % (typ, table))
        out.append("\n".join(update))
        if key in ops["delete"]:
            out.append("\n".join([
                "    @strawberry.mutation",
                "    def %s(self, info: Info, id: int) -> Optional[int]:" % ops["delete"][key],
                "        user = caller(info)",
                '        row = find_row("%s", id)' % table,
                "        if not visible(row, user):",
                "            return None",
                '        execute("DELETE FROM %s WHERE id = ?", (id,))' % table,
                "        return id",
            ]))
    if len(admin) > 2:
        res = next(r for r in resources if r["key"] == admin[2]["resource"])
        out.append("\n".join([
            "    @strawberry.mutation",
            "    def %s(self, info: Info) -> RecountResult:" % ops["admin"][2],
            "        %s" % gate(2),
            "        return RecountResult(",
            '            resource="%s", count=query("SELECT COUNT(*) AS n FROM %s")[0]["n"]' % (res["key"], res["table"]),
            "        )",
        ]))
    return out


def _main(plan):
    fixed = plan["variant"] == "fixed"
    planted = plan["planted"]
    g = plan["graphql"]
    resources = plan["resources"]

    def on(cls):
        return cls in planted and not fixed

    mass = planted.get("mass_assignment", {})
    expo = planted.get("data_exposure", {})
    bola = planted.get("bola", {})
    bfla = planted.get("bfla", {})

    limited = not on("no_rate_limit")
    once = on(gql.PER_REQUEST_LIMIT)
    depth_on = not on(gql.NO_DEPTH_LIMIT)
    hash_on = on("data_exposure") and expo.get("target") == "me"
    role_on = on("mass_assignment") and mass.get("mode") == "me"
    owner_on = set()
    if on("mass_assignment") and mass.get("mode") == "create":
        owner_on.add(mass["resource"])
    internal_on = set()
    if on("data_exposure") and expo.get("target") == "object":
        internal_on.add(expo["resource"])
    leak_get = set()
    if on("bola"):
        leak_get.add(bola["resource"])

    def gate(pos):
        if on("bfla") and bfla.get("index") == pos:
            return "caller(info)"
        return "need_admin(info)"

    mixed = plan["proto"] == "mixed"
    head = HEAD % {"path": g["path"], "depth": g["depth_limit"]}
    if mixed:
        head = head.replace(
            "from fastapi import FastAPI\n", "from fastapi import FastAPI, HTTPException, Request\n", 1
        ).replace("import strawberry\n", "import strawberry\nfrom pydantic import BaseModel\n", 1)
    blocks = [head, render._schema(plan)]
    jwt = plan["auth"]["scheme"] == "jwt"
    if jwt:
        blocks.append('JWT_KEY = b"%s"' % plan["auth"]["jwt_key"])
    blocks.append(render.DB_BLOCK)
    if plan["register"]:
        blocks.append(render.ACCOUNT_BLOCK)
    if limited:
        blocks.append(render.LIMITER_STATE)
    blocks.append(_jwt_funcs() if jwt else _apikey_funcs())
    blocks.append(LOOKUP_JWT if jwt else LOOKUP_APIKEY)
    blocks.append(CALLER)
    if limited and not mixed:
        blocks.append(LIMITER_FUNCS % {"once": ONCE_GUARD if once else ""})
    if depth_on:
        blocks.append(DEPTH_RULE)
    blocks.append(LIFESPAN)
    blocks.append(_user_type(resources, hash_on))
    for res in resources:
        blocks.append(_resource_type(res, res["key"] in internal_on))
    blocks.extend(_plain_types(resources, role_on, not mixed))
    for res in resources:
        blocks.extend(_inputs(res, res["key"] in owner_on))
    blocks.append(_make_user(hash_on))
    for res in resources:
        blocks.append(_make_resource(res, res["key"] in internal_on))
    blocks.append("@strawberry.type\nclass Query:\n\n" + "\n\n".join(_query_methods(plan, gate, leak_get, resources)))
    blocks.append(
        "@strawberry.type\nclass Mutation:\n\n"
        + "\n\n".join(_mutation_methods(plan, gate, limited, once, owner_on, role_on))
    )
    extensions = ['        MaskErrors(should_mask_error=should_mask, error_message="Invalid request"),']
    if not g["introspection"]:
        extensions.append("        DisableIntrospection(),")
    if depth_on:
        extensions.append("        AddValidationRules([DepthRule]),")
    blocks.append(SCHEMA_BLOCK % {"extensions": "\n".join(extensions)})
    if mixed:
        blocks.append(render.USER_MODELS.split("\n\n\n")[1])
        blocks.append(render.LOGIN_LIMITED if limited else render.LOGIN_OPEN)
        if plan["register"]:
            blocks.append(render.REGISTER_ROUTE)
    return render.fill_names("\n\n\n".join(blocks) + "\n", plan["names"])


def render_app(plan):
    return {
        "Dockerfile": render._dockerfile(),
        "requirements.txt": (render.PINS / "app-requirements-graphql.txt").read_bytes().decode("utf-8"),
        "main.py": _main(plan),
        "seed_data.json": render._seed(plan),
    }
