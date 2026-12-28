import json

from . import gql, render

HEAD = '''import argparse
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from urllib.parse import unquote

import grpc
from google.protobuf import descriptor_pool, message_factory
from google.protobuf.message import DecodeError
from grpc_health.v1 import health, health_pb2, health_pb2_grpc
%(reflection)s
import protoschema

SEED_PATH = Path(__file__).with_name("seed_data.json")
PROTO_PATH = Path(__file__).with_name("service.proto")'''

REFLECTION_IMPORT = "from grpc_reflection.v1alpha import reflection"

LOOKUP_JWT = '''def lookup_user(context):
    uid = read_token(metadata_value(context, "authorization"))
    return find_row("users", uid) if uid is not None else None'''

LOOKUP_APIKEY = '''def lookup_user(context):
    key = metadata_value(context, "x-api-key")
    rows = query("SELECT * FROM users WHERE api_key = ?", (key,)) if key else []
    return rows[0] if rows else None'''

LIMITER_FUNCS = '''def client_host(context):
    peer = unquote(context.peer())
    return peer.partition(":")[2].rpartition(":")[0].strip("[]")


def attempts_blocked(slot):
    with FAILURES_LOCK:
        now = time.monotonic()
        recent = [t for t in FAILURES.get(slot, []) if now - t < 60]
        FAILURES[slot] = recent
        return len(recent) >= 5


def record_failure(slot):
    with FAILURES_LOCK:
        FAILURES.setdefault(slot, []).append(time.monotonic())'''

CORE = '''class Refusal(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code
        self.text = text


def not_found():
    return Refusal(grpc.StatusCode.NOT_FOUND, "not found")


def bad_request():
    return Refusal(grpc.StatusCode.INVALID_ARGUMENT, "invalid request")


def metadata_value(context, key):
    for item in context.invocation_metadata():
        if item.key == key and isinstance(item.value, str):
            return item.value
    return ""


def authenticate(context):
    user = lookup_user(context)
    if user is None:
        raise Refusal(grpc.StatusCode.UNAUTHENTICATED, "unauthorized")
    return user


def need_admin(user):
    if user["@@role_field@@"] != "@@admin_role@@":
        raise Refusal(grpc.StatusCode.PERMISSION_DENIED, "forbidden")


def parse(cls, data):
    message = cls()
    try:
        message.ParseFromString(data)
    except DecodeError:
        raise bad_request()
    return message


def failure(err):
    if isinstance(err, Refusal):
        return err
    return Refusal(grpc.StatusCode.INTERNAL, "internal error")


def call_unary(handler, public, request_cls):
    def run(data, context):
        refusal = None
        try:
            user = None if public else authenticate(context)
            request = parse(request_cls, data)
            return handler(user, request, context).SerializeToString()
        except Exception as err:
            refusal = failure(err)
        context.abort(refusal.code, refusal.text)

    return run


def call_stream(handler, request_cls):
    def run(data, context):
        refusal = None
        out = []
        try:
            user = authenticate(context)
            request = parse(request_cls, data)
            out = [item.SerializeToString() for item in handler(user, request, context)]
        except Exception as err:
            refusal = failure(err)
        if refusal is not None:
            context.abort(refusal.code, refusal.text)
        for item in out:
            yield item

    return run


HIDDEN = ("@@password_hash_field@@",)


def to_message(cls, row, skip=()):
    message = cls()
    for field in cls.DESCRIPTOR.fields:
        if field.name in row and field.name not in skip:
            setattr(message, field.name, row[field.name])
    return message


def read_values(request, names):
    values = {}
    for name in names:
        value = getattr(request, name)
        if value == "":
            raise bad_request()
        values[name] = value
    return values


def read_changes(patch, names):
    changes = {}
    for name in names:
        if patch.HasField(name):
            changes[name] = getattr(patch, name)
    return changes


def rows_of(table, user):
    if user["@@role_field@@"] == "@@admin_role@@":
        return query("SELECT * FROM " + table + " ORDER BY id")
    return query("SELECT * FROM " + table + " WHERE @@owner_field@@ = ? ORDER BY id", (user["id"],))'''

SCHEMA_LOAD = '''def load_schema():
    model = protoschema.parse(PROTO_PATH.read_text(encoding="utf-8"))
    descriptor = protoschema.file_descriptor(model)
    pool = descriptor_pool.DescriptorPool()
    pool.AddSerializedFile(descriptor.SerializeToString())
    classes = {}
    for message in model["messages"]:
        found = pool.FindMessageTypeByName(model["package"] + "." + message["name"])
        classes[message["name"]] = message_factory.GetMessageClass(found)
    return model, pool, classes


MODEL, POOL, CLASSES = load_schema()'''

REGISTER = '''def register(server):
    for service in MODEL["services"]:
        table = {}
        for method in service["methods"]:
            handler, public = HANDLERS[service["name"] + "/" + method["name"]]
            request_cls = CLASSES[method["request"]]
            if method["server_streaming"]:
                table[method["name"]] = grpc.unary_stream_rpc_method_handler(call_stream(handler, request_cls))
            else:
                table[method["name"]] = grpc.unary_unary_rpc_method_handler(
                    call_unary(handler, public, request_cls)
                )
        name = MODEL["package"] + "." + service["name"]
        server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(name, table),))'''

SERVER = '''def create_server(address):
    init_db()
    server = grpc.server(ThreadPoolExecutor(max_workers=8))
    register(server)
    status = health.HealthServicer()
    health_pb2_grpc.add_HealthServicer_to_server(status, server)
    status.set("", health_pb2.HealthCheckResponse.SERVING)
%(reflection)s    port = server.add_insecure_port(address)
    return server, port


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    server, _port = create_server("%%s:%%d" %% (args.host, args.port))
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    main()'''

MIXED_IMPORTS = '''import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
'''

HTTP_APP = '''GRPC_STATE = {"address": ""}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)'''

HTTP_HEALTH = '''@app.get("/health")
def health_route():
    channel = grpc.insecure_channel(GRPC_STATE["address"], options=(("grpc.enable_http_proxy", 0),))
    try:
        reply = health_pb2_grpc.HealthStub(channel).Check(health_pb2.HealthCheckRequest(), timeout=1)
        serving = reply.status == health_pb2.HealthCheckResponse.SERVING
    except Exception:
        serving = False
    finally:
        channel.close()
    if not serving:
        return JSONResponse({"status": "unavailable"}, status_code=503)
    return {"status": "ok"}'''

SERVER_MIXED = '''def create_server(address):
    init_db()
    server = grpc.server(ThreadPoolExecutor(max_workers=8))
    register(server)
    status = health.HealthServicer()
    health_pb2_grpc.add_HealthServicer_to_server(status, server)
    status.set("", health_pb2.HealthCheckResponse.SERVING)
%(reflection)s    port = server.add_insecure_port(address)
    return server, port


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--grpc-port", type=int, default=50051)
    args = parser.parse_args()
    try:
        server, bound = create_server("%%s:%%d" %% (args.host, args.grpc_port))
    except Exception:
        raise SystemExit(1)
    if not bound:
        server.stop(0)
        raise SystemExit(1)
    target = args.host if args.host not in ("", "0.0.0.0") else "127.0.0.1"
    GRPC_STATE["address"] = "%%s:%%d" %% (target, bound)
    server.start()
    try:
        uvicorn.run(app, host=args.host, port=args.port)
    finally:
        server.stop(0)


if __name__ == "__main__":
    main()'''

REFLECTION_SETUP = '''    names = [MODEL["package"] + "." + service["name"] for service in MODEL["services"]]
    names += [health.SERVICE_NAME, reflection.SERVICE_NAME]
    reflection.enable_server_reflection(names, server, POOL)
'''

LOGIN = '''def handle_login(user, request, context):
    name = request.@@login_user_field@@
%(guard)s    rows = query("SELECT * FROM users WHERE @@login_user_field@@ = ?", (name,))
    if not rows or not check_password(request.@@login_password_field@@, rows[0]["@@password_hash_field@@"]):
%(fail)s        raise Refusal(grpc.StatusCode.UNAUTHENTICATED, "invalid credentials")
    return CLASSES["LoginReply"](token=issue_token(rows[0]))'''

REGISTER_HANDLER = '''def handle_register(user, request, context):
    name = request.@@login_user_field@@
    secret = request.@@login_password_field@@
    if not name.strip() or not secret:
        raise bad_request()
    row = add_account(name, secret, "@@user_role@@")
    if row is None:
        raise Refusal(grpc.StatusCode.ALREADY_EXISTS, "name taken")
    return to_message(CLASSES["User"], row, HIDDEN)'''

LOGIN_GUARD = '''    slot = (client_host(context), name)
    if attempts_blocked(slot):
        raise Refusal(grpc.StatusCode.RESOURCE_EXHAUSTED, "too many attempts")
'''

LOGIN_FAIL = "        record_failure(slot)\n"

ME_GET = '''def handle_me_get(user, request, context):
    return to_message(CLASSES["User"], user)'''

ME_UPDATE = '''def handle_me_update(user, request, context):
    changes = {}
    if request.HasField("display_name"):
        changes["display_name"] = request.display_name
%(role)s    return to_message(CLASSES["User"], update_row("users", user["id"], changes), HIDDEN)'''

ME_ROLE = '''    if request.HasField("@@role_field@@"):
        changes["@@role_field@@"] = request.@@role_field@@
'''

LIST_T = '''def handle_list_%(i)d(user, request, context):
    rows = rows_of("%(table)s", user)
    return CLASSES["%(typ)sList"](items=[to_message(CLASSES["%(typ)s"], row) for row in rows])'''

STREAM_T = '''def handle_stream_%(i)d(user, request, context):
    return [to_message(CLASSES["%(typ)s"], row) for row in rows_of("%(table)s", user)]'''

GET_T = '''def handle_get_%(i)d(user, request, context):
    row = find_row("%(table)s", request.id)
    if %(cond)s:
        raise not_found()
    return to_message(CLASSES["%(typ)s"], row)'''

CREATE_T = '''def handle_create_%(i)d(user, request, context):
    values = read_values(request, %(names)s)
    owner = user["id"]
%(owner)s    return to_message(CLASSES["%(typ)s"], insert_row("%(table)s", owner, values))'''

OWNER_SET = '''    if request.HasField("@@owner_field@@"):
        owner = request.@@owner_field@@
'''

UPDATE_T = '''def handle_update_%(i)d(user, request, context):
    row = find_row("%(table)s", request.id)
    if not visible(row, user):
        raise not_found()
    changes = read_changes(request.patch, %(names)s)
    return to_message(CLASSES["%(typ)s"], update_row("%(table)s", request.id, changes))'''

DELETE_T = '''def handle_delete_%(i)d(user, request, context):
    row = find_row("%(table)s", request.id)
    if not visible(row, user):
        raise not_found()
    execute("DELETE FROM %(table)s WHERE id = ?", (request.id,))
    return CLASSES["DeleteReply"](id=request.id)'''

ADMIN_USERS = '''def handle_admin_0(user, request, context):
%(gate)s    rows = query("SELECT * FROM users ORDER BY id")
    return CLASSES["UserList"](items=[to_message(CLASSES["User"], row, HIDDEN) for row in rows])'''

ADMIN_SUMMARY = '''def handle_admin_1(user, request, context):
%(gate)s    counts = {"users": query("SELECT COUNT(*) AS n FROM users")[0]["n"]}
%(lines)s
    return CLASSES["Summary"](**counts)'''

ADMIN_RECOUNT = '''def handle_admin_2(user, request, context):
%(gate)s    count = query("SELECT COUNT(*) AS n FROM %(table)s")[0]["n"]
    return CLASSES["RecountReply"](resource="%(key)s", count=count)'''


def _reference(g, message, method_names):
    if message in method_names:
        return ".%s.%s" % (g["package"], message)
    return message


def _proto(g):
    lines = ['syntax = "proto3";', "", "package %s;" % g["package"]]
    for message in g["messages"]:
        lines.append("")
        if not message["fields"]:
            lines.append("message %s {}" % message["name"])
            continue
        lines.append("message %s {" % message["name"])
        for f in message["fields"]:
            label = f["label"] + " " if f["label"] else ""
            lines.append("  %s%s %s = %d;" % (label, f["type"], f["name"], f["number"]))
        lines.append("}")
    for service in g["services"]:
        lines.append("")
        lines.append("service %s {" % service["name"])
        for m in service["methods"]:
            kind = "stream " if m["server_streaming"] else ""
            names = {x["name"] for x in service["methods"]}
            request = _reference(g, m["request"], names)
            reply = _reference(g, m["reply"], names)
            lines.append("  rpc %s(%s) returns (%s%s);" % (m["name"], request, kind, reply))
        lines.append("}")
    return "\n".join(lines) + "\n"


def _handler_table(g):
    entries = []
    admin = 0
    for service in g["services"]:
        for m in service["methods"]:
            kind = m["kind"]
            if kind == "admin":
                func = "handle_admin_%d" % admin
                admin += 1
            elif kind in ("login", "register", "me_get", "me_update"):
                func = "handle_" + kind
            else:
                func = "handle_%s_%d" % (kind, _index_of(g, m["resource"]))
            entries.append(
                '    "%s/%s": (%s, %s),' % (service["name"], m["name"], func, kind in ("login", "register"))
            )
    return "HANDLERS = {\n" + "\n".join(entries) + "\n}"


def _index_of(g, key):
    return g["indexes"][key]


def _names(res):
    return repr(tuple(f["name"] for f in res["fields"]))


def _resource_handlers(plan, on, leak_get, owner_on):
    g = plan["grpc"]
    out = []
    for res in plan["resources"]:
        key = res["key"]
        info = {"i": res["index"], "table": res["table"], "typ": gql.type_name(key), "names": _names(res)}
        out.append(LIST_T % info)
        if key == g["stream_resource"]:
            out.append(STREAM_T % info)
        cond = "row is None" if key in leak_get else "not visible(row, user)"
        out.append(GET_T % dict(info, cond=cond))
        out.append(CREATE_T % dict(info, owner=OWNER_SET if key in owner_on else ""))
        out.append(UPDATE_T % info)
        if res["delete"]:
            out.append(DELETE_T % info)
    return out


def _admin_handlers(plan, gate):
    out = [ADMIN_USERS % {"gate": gate(0)}]
    lines = "\n".join(
        '    counts["%s"] = query("SELECT COUNT(*) AS n FROM %s")[0]["n"]' % (r["key"], r["table"])
        for r in plan["resources"]
    )
    out.append(ADMIN_SUMMARY % {"gate": gate(1), "lines": lines})
    if len(plan["admin_routes"]) > 2:
        res = next(r for r in plan["resources"] if r["key"] == plan["admin_routes"][2]["resource"])
        out.append(ADMIN_RECOUNT % {"gate": gate(2), "table": res["table"], "key": res["key"]})
    return out


def _main(plan):
    fixed = plan["variant"] == "fixed"
    planted = plan["planted"]
    g = dict(plan["grpc"])
    g["indexes"] = {r["key"]: r["index"] for r in plan["resources"]}

    def on(cls):
        return cls in planted and not fixed

    mass = planted.get("mass_assignment", {})
    bola = planted.get("bola", {})
    bfla = planted.get("bfla", {})
    limited = not on("no_rate_limit")
    role_on = on("mass_assignment") and mass.get("mode") == "me"
    owner_on = set()
    if on("mass_assignment") and mass.get("mode") == "create":
        owner_on.add(mass["resource"])
    leak_get = set()
    if on("bola"):
        leak_get.add(bola["resource"])

    def gate(pos):
        if on("bfla") and bfla.get("index") == pos:
            return ""
        return "    need_admin(user)\n"

    jwt = plan["auth"]["scheme"] == "jwt"
    mixed = plan["proto"] == "mixed"
    head = HEAD % {"reflection": REFLECTION_IMPORT if g["reflection"] else ""}
    if mixed:
        head = head.replace("import grpc\n", "import grpc\n" + MIXED_IMPORTS, 1)
    blocks = [head, render._schema(plan)]
    if jwt:
        blocks.append('JWT_KEY = b"%s"' % plan["auth"]["jwt_key"])
    blocks.append(render.DB_BLOCK)
    if plan["register"]:
        blocks.append(render.ACCOUNT_BLOCK)
    if limited:
        blocks.append(render.LIMITER_STATE)
        if not mixed:
            blocks.append(LIMITER_FUNCS)
    blocks.append(render.JWT_BLOCK.split("\n\n\ndef current_user")[0] if jwt
                  else render.APIKEY_BLOCK.split("\n\n\ndef current_user")[0])
    blocks.append(LOOKUP_JWT if jwt else LOOKUP_APIKEY)
    blocks.append(CORE)
    if not mixed:
        blocks.append(LOGIN % {
            "guard": LOGIN_GUARD if limited else "",
            "fail": LOGIN_FAIL if limited else "",
        })
        if plan["register"]:
            blocks.append(REGISTER_HANDLER)
    blocks.append(ME_GET)
    blocks.append(ME_UPDATE % {"role": ME_ROLE if role_on else ""})
    blocks.extend(_resource_handlers(plan, on, leak_get, owner_on))
    blocks.extend(_admin_handlers(plan, gate))
    blocks.append(SCHEMA_LOAD)
    blocks.append(_handler_table(g))
    blocks.append(REGISTER)
    if mixed:
        blocks.append(HTTP_APP)
        blocks.append(render.USER_MODELS.split("\n\n\n")[1])
        blocks.append(HTTP_HEALTH)
        blocks.append(render.LOGIN_LIMITED if limited else render.LOGIN_OPEN)
        if plan["register"]:
            blocks.append(render.REGISTER_ROUTE)
        server = SERVER_MIXED
    else:
        server = SERVER
    blocks.append(server % {"reflection": REFLECTION_SETUP if g["reflection"] else ""})
    text = "\n\n\n".join(blocks) + "\n"
    text = text.replace("\n\n\n\n", "\n\n\n")
    return render.fill_names(text, plan["names"])


def _dockerfile():
    old = 'CMD ["python","-m","uvicorn","main:app","--host","0.0.0.0","--port","8000"]'
    new = 'CMD ["python","main.py","--host","0.0.0.0","--port","8000"]'
    text = render._dockerfile()
    if old not in text:
        raise ValueError("unexpected base Dockerfile")
    return text.replace(old, new)


def _mixed_dockerfile():
    expose = "EXPOSE 8000\n"
    old = 'CMD ["python","main.py","--host","0.0.0.0","--port","8000"]'
    new = 'CMD ["python","main.py","--host","0.0.0.0","--port","8000","--grpc-port","50051"]'
    text = _dockerfile()
    if expose not in text or old not in text:
        raise ValueError("unexpected base Dockerfile")
    return text.replace(expose, "EXPOSE 8000 50051\n").replace(old, new)


def render_app(plan):
    module = (render.PINS.parent / "protoschema.py").read_bytes().decode("utf-8")
    mixed = plan["proto"] == "mixed"
    return {
        "Dockerfile": _mixed_dockerfile() if mixed else _dockerfile(),
        "requirements.txt": (
            render.PINS / ("app-requirements-mixed-grpc.txt" if mixed else "app-requirements-grpc.txt")
        ).read_bytes().decode("utf-8"),
        "main.py": _main(plan),
        "protoschema.py": module,
        "service.proto": _proto(plan["grpc"]),
        "seed_data.json": render._seed(plan),
    }
