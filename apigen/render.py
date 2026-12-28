import json
import re
from pathlib import Path

TOKEN_RE = re.compile(r"@@([A-Za-z0-9_]+)@@")

PINS = Path(__file__).resolve().parent / "pins"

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

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

SEED_PATH = Path(__file__).with_name("seed_data.json")'''

DB_BLOCK = '''def db_path():
    return os.path.join(os.environ.get("APP_DATA_DIR", "./data"), "app.db")


def init_db():
    path = db_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
    with closing(sqlite3.connect(path)) as conn:
        for statement in SCHEMA:
            conn.execute(statement)
        for table, rows in seed.items():
            for row in rows:
                cols = list(row)
                marks = ", ".join("?" for _ in cols)
                conn.execute(
                    "INSERT INTO " + table + " (" + ", ".join(cols) + ") VALUES (" + marks + ")",
                    [row[c] for c in cols],
                )
        conn.commit()


def query(sql, args=()):
    with closing(sqlite3.connect(db_path())) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(sql, args).fetchall()]


def execute(sql, args=()):
    with closing(sqlite3.connect(db_path())) as conn:
        cur = conn.execute(sql, args)
        conn.commit()
        return cur.lastrowid


def find_row(table, row_id):
    if not -(2 ** 62) < row_id < 2 ** 62:
        return None
    rows = query("SELECT * FROM " + table + " WHERE id = ?", (row_id,))
    return rows[0] if rows else None


def visible(row, user):
    return row is not None and (user["@@role_field@@"] == "@@admin_role@@" or row["@@owner_field@@"] == user["id"])


def insert_row(table, owner_id, values):
    cols = ["@@owner_field@@", "@@internal_field@@", "created_at"] + list(values)
    args = [owner_id, uuid.uuid4().hex[:12], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())]
    args += list(values.values())
    marks = ", ".join("?" for _ in cols)
    new_id = execute(
        "INSERT INTO " + table + " (" + ", ".join(cols) + ") VALUES (" + marks + ")",
        args,
    )
    return find_row(table, new_id)


def update_row(table, row_id, changes):
    if changes:
        sets = ", ".join(col + " = ?" for col in changes)
        execute("UPDATE " + table + " SET " + sets + " WHERE id = ?", list(changes.values()) + [row_id])
    return find_row(table, row_id)


def check_password(password, stored):
    try:
        _, salt, digest = stored.split("$")
        probe = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 10000).hex()
    except ValueError:
        return False
    return hmac.compare_digest(probe, digest)'''

ACCOUNT_BLOCK = '''REGISTER_LOCK = threading.Lock()


def add_account(name, password, role):
    salt = uuid.uuid4().hex[:16]
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 10000).hex()
    stored = "pbkdf2$" + salt + "$" + digest
    with REGISTER_LOCK:
        if query("SELECT id FROM users WHERE @@login_user_field@@ = ?", (name,)):
            return None
        new_id = execute(
            "INSERT INTO users (@@login_user_field@@, @@role_field@@, @@password_hash_field@@, api_key, display_name)"
            " VALUES (?, ?, ?, ?, ?)",
            (name, role, stored, "ak-" + uuid.uuid4().hex[:24], name),
        )
    return find_row("users", new_id)'''

REGISTER_ROUTE = '''@app.post("@@ext_prefix@@@@register_path@@", status_code=201)
def register_account(body: LoginIn):
    name = body.@@login_user_field@@
    secret = body.@@login_password_field@@
    if not name.strip() or not secret:
        raise HTTPException(status_code=400, detail="invalid input")
    row = add_account(name, secret, "@@user_role@@")
    if row is None:
        raise HTTPException(status_code=409, detail="name taken")
    return {
        "id": row["id"],
        "@@login_user_field@@": row["@@login_user_field@@"],
        "@@role_field@@": row["@@role_field@@"],
        "display_name": row["display_name"],
    }'''

LIMITER_STATE = '''FAILURES = {}
FAILURES_LOCK = threading.Lock()'''

JWT_BLOCK = '''def b64e(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(signing_input):
    return b64e(hmac.new(JWT_KEY, signing_input.encode("ascii"), hashlib.sha256).digest())


def issue_token(user):
    head = b64e(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    claims = b64e(json.dumps({"sub": user["id"], "exp": int(time.time()) + 3600}).encode("utf-8"))
    return head + "." + claims + "." + sign(head + "." + claims)


def read_token(value):
    scheme, _, token = value.partition(" ")
    if scheme.lower() != "bearer":
        return None
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        head = json.loads(b64d(parts[0]))
        if head.get("alg") != "HS256":
            return None
        if not hmac.compare_digest(sign(parts[0] + "." + parts[1]), parts[2]):
            return None
        claims = json.loads(b64d(parts[1]))
        if claims["exp"] <= time.time():
            return None
        return int(claims["sub"])
    except Exception:
        return None


def current_user(request: Request):
    uid = read_token(request.headers.get("authorization", ""))
    row = find_row("users", uid) if uid is not None else None
    if row is None:
        raise HTTPException(status_code=401, detail="unauthorized")
    return row'''

APIKEY_BLOCK = '''def issue_token(user):
    return user["api_key"]


def current_user(request: Request):
    key = request.headers.get("x-api-key", "")
    rows = query("SELECT * FROM users WHERE api_key = ?", (key,)) if key else []
    if not rows:
        raise HTTPException(status_code=401, detail="unauthorized")
    return rows[0]'''

ADMIN_BLOCK = '''def require_admin(user: dict = Depends(current_user)):
    if user["@@role_field@@"] != "@@admin_role@@":
        raise HTTPException(status_code=403, detail="forbidden")
    return user'''

APP_BLOCK = '''@asynccontextmanager
async def lifespan(app):
    init_db()
    yield


app = FastAPI(lifespan=lifespan)'''

USER_MODELS = '''class UserOut(BaseModel):
    id: int
    @@login_user_field@@: str
    @@role_field@@: str
    display_name: str


class LoginIn(BaseModel):
    @@login_user_field@@: str
    @@login_password_field@@: str


class MePatch(BaseModel):
    display_name: str | None = None'''

HEALTH = '''@app.get("/health")
def health():
    return {"status": "ok"}'''

LOGIN_LIMITED = '''@app.post("@@ext_prefix@@@@login_path@@")
def login(body: LoginIn, request: Request):
    slot = (request.client.host if request.client else "", body.@@login_user_field@@)
    with FAILURES_LOCK:
        now = time.monotonic()
        recent = [t for t in FAILURES.get(slot, []) if now - t < 60]
        FAILURES[slot] = recent
        if len(recent) >= 5:
            raise HTTPException(status_code=429, detail="too many attempts")
    rows = query("SELECT * FROM users WHERE @@login_user_field@@ = ?", (body.@@login_user_field@@,))
    if not rows or not check_password(body.@@login_password_field@@, rows[0]["@@password_hash_field@@"]):
        with FAILURES_LOCK:
            FAILURES.setdefault(slot, []).append(time.monotonic())
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"token": issue_token(rows[0])}'''

LOGIN_OPEN = '''@app.post("@@ext_prefix@@@@login_path@@")
def login(body: LoginIn):
    rows = query("SELECT * FROM users WHERE @@login_user_field@@ = ?", (body.@@login_user_field@@,))
    if not rows or not check_password(body.@@login_password_field@@, rows[0]["@@password_hash_field@@"]):
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"token": issue_token(rows[0])}'''

ME_GET = '''@app.get("@@ext_prefix@@@@me_path@@", response_model=UserOut)
def me_get(user: dict = Depends(current_user)):
    return %(ret)s'''

ME_UPDATE = '''@app.patch("@@ext_prefix@@@@me_path@@", response_model=UserOut)
def me_update(body: MePatch, user: dict = Depends(current_user)):
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    return update_row("users", user["id"], changes)'''

ME_UPDATE_BLIND = '''USER_COLUMNS = ("display_name", "@@role_field@@")


@app.patch("@@ext_prefix@@@@me_path@@", response_model=UserOut)
def me_update(body: dict = Body(...), user: dict = Depends(current_user)):
    changes = {k: str(v) for k, v in body.items() if k in USER_COLUMNS}
    return update_row("users", user["id"], changes)'''

ADMIN_USERS = '''@app.get("@@ext_prefix@@@@admin_prefix@@/@@admin_users_leaf@@", response_model=list[UserOut])
def admin_users(user: dict = Depends(%(dep)s)):
    return query("SELECT * FROM users ORDER BY id")'''

ADMIN_SUMMARY = '''@app.get("@@ext_prefix@@@@admin_prefix@@/@@admin_summary_leaf@@")
def admin_summary(user: dict = Depends(%(dep)s)):
    counts = {"users": query("SELECT COUNT(*) AS n FROM users")[0]["n"]}
%(lines)s
    return counts'''

ADMIN_RECOUNT = '''@app.post("@@ext_prefix@@@@admin_prefix@@/%(alias)s/@@admin_recount_leaf@@")
def admin_recount(user: dict = Depends(%(dep)s)):
    return {"resource": "%(key)s", "count": query("SELECT COUNT(*) AS n FROM %(table)s")[0]["n"]}'''

LIST_T = '''@app.get("%(base)s", response_model=list[Out%(i)d])
def list_%(i)d(user: dict = Depends(current_user)):
    if user["@@role_field@@"] == "@@admin_role@@":
        return query("SELECT * FROM %(table)s ORDER BY id")
    return query("SELECT * FROM %(table)s WHERE @@owner_field@@ = ? ORDER BY id", (user["id"],))'''

CREATE_T = '''@app.post("%(base)s", response_model=Out%(i)d, status_code=201)
def create_%(i)d(body: In%(i)d, user: dict = Depends(current_user)):
    return insert_row("%(table)s", user["id"], body.model_dump())'''

CREATE_OWNED_T = '''@app.post("%(base)s", response_model=Out%(i)d, status_code=201)
def create_%(i)d(body: InOwned%(i)d, user: dict = Depends(current_user)):
    values = body.model_dump(exclude={"@@owner_field@@"})
    owner = body.@@owner_field@@ if body.@@owner_field@@ is not None else user["id"]
    return insert_row("%(table)s", owner, values)'''

GET_T = '''@app.get("%(base)s/{id}", response_model=Out%(i)d)
def get_%(i)d(id: int, user: dict = Depends(current_user)):
    row = find_row("%(table)s", id)
    if %(cond)s:
        raise HTTPException(status_code=404, detail="not found")
    return %(ret)s'''

UPDATE_T = '''@app.patch("%(base)s/{id}", response_model=Out%(i)d)
def update_%(i)d(id: int, body: Patch%(i)d, user: dict = Depends(current_user)):
    row = find_row("%(table)s", id)
    if not visible(row, user):
        raise HTTPException(status_code=404, detail="not found")
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    return update_row("%(table)s", id, changes)'''

DELETE_T = '''@app.delete("%(base)s/{id}")
def delete_%(i)d(id: int, user: dict = Depends(current_user)):
    row = find_row("%(table)s", id)
    if not visible(row, user):
        raise HTTPException(status_code=404, detail="not found")
    execute("DELETE FROM %(table)s WHERE id = ?", (id,))
    return {"deleted": id}'''


def _pytype(kind):
    return "int" if kind == "int" else "str"


def _sqltype(kind):
    return "INTEGER" if kind == "int" else "TEXT"


def _models(res, owned):
    i = res["index"]
    out = ["class Out%d(BaseModel):" % i, "    id: int", "    @@owner_field@@: int", "    created_at: str"]
    for f in res["fields"]:
        out.append("    %s: %s" % (f["name"], _pytype(f["type"])))
    inp = ["class In%d(BaseModel):" % i]
    patch = ["class Patch%d(BaseModel):" % i]
    for f in res["fields"]:
        inp.append("    %s: %s" % (f["name"], _pytype(f["type"])))
        patch.append("    %s: %s | None = None" % (f["name"], _pytype(f["type"])))
    blocks = ["\n".join(out), "\n".join(inp), "\n".join(patch)]
    if owned:
        blocks.append("class InOwned%d(In%d):\n    @@owner_field@@: int | None = None" % (i, i))
    return blocks


def _schema(plan):
    stmts = [
        "CREATE TABLE users (id INTEGER PRIMARY KEY, @@login_user_field@@ TEXT NOT NULL, "
        "@@role_field@@ TEXT NOT NULL, @@password_hash_field@@ TEXT NOT NULL, "
        "api_key TEXT NOT NULL, display_name TEXT NOT NULL)"
    ]
    for res in plan["resources"]:
        cols = ["id INTEGER PRIMARY KEY", "@@owner_field@@ INTEGER NOT NULL", "@@internal_field@@ TEXT NOT NULL",
                "created_at TEXT NOT NULL"]
        cols += ["%s %s" % (f["name"], _sqltype(f["type"])) for f in res["fields"]]
        stmts.append("CREATE TABLE %s (%s)" % (res["table"], ", ".join(cols)))
    return "SCHEMA = [\n" + "".join("    %s,\n" % json.dumps(s) for s in stmts) + "]"


def _main(plan):
    fixed = plan["variant"] == "fixed"
    planted = plan["planted"]

    def broken(cls):
        return cls in planted and not fixed

    limiter = ("no_rate_limit" not in planted) or fixed
    mass = planted.get("mass_assignment", {})
    expo = planted.get("data_exposure", {})
    bola = planted.get("bola", {})
    bfla = planted.get("bfla", {})

    blocks = [HEAD, _schema(plan)]
    if plan["auth"]["scheme"] == "jwt":
        blocks.append('JWT_KEY = b"%s"' % plan["auth"]["jwt_key"])
    blocks.append(DB_BLOCK)
    if plan["register"]:
        blocks.append(ACCOUNT_BLOCK)
    if limiter:
        blocks.append(LIMITER_STATE)
    blocks.append(JWT_BLOCK if plan["auth"]["scheme"] == "jwt" else APIKEY_BLOCK)
    blocks.append(ADMIN_BLOCK)
    blocks.append(APP_BLOCK)
    blocks.append(USER_MODELS)
    for res in plan["resources"]:
        owned = broken("mass_assignment") and mass.get("mode") == "create" and mass["resource"] == res["key"]
        blocks.extend(_models(res, owned))

    blocks.append(HEALTH)
    blocks.append(LOGIN_LIMITED if limiter else LOGIN_OPEN)
    if plan["register"]:
        blocks.append(REGISTER_ROUTE)
    leak_me = broken("data_exposure") and expo.get("target") == "me"
    blocks.append(ME_GET % {"ret": "JSONResponse(user)" if leak_me else "user"})
    if broken("mass_assignment") and mass.get("mode") == "me":
        blocks.append(ME_UPDATE_BLIND)
    else:
        blocks.append(ME_UPDATE)

    for res in plan["resources"]:
        i = res["index"]
        key = res["key"]
        info = {"base": "@@ext_prefix@@/" + res["alias"], "i": i, "table": res["table"]}
        blocks.append(LIST_T % info)
        if broken("mass_assignment") and mass.get("mode") == "create" and mass["resource"] == key:
            blocks.append(CREATE_OWNED_T % info)
        else:
            blocks.append(CREATE_T % info)
        no_owner_check = broken("bola") and bola["resource"] == key
        leak = broken("data_exposure") and expo.get("target") == "object" and expo["resource"] == key
        get_info = dict(info)
        get_info["cond"] = "row is None" if no_owner_check else "not visible(row, user)"
        get_info["ret"] = "JSONResponse(row)" if leak else "row"
        blocks.append(GET_T % get_info)
        blocks.append(UPDATE_T % info)
        if res["delete"]:
            blocks.append(DELETE_T % info)

    admin = plan["admin_routes"]

    def dep(pos):
        return "current_user" if broken("bfla") and bfla.get("index") == pos else "require_admin"

    blocks.append(ADMIN_USERS % {"dep": dep(0)})
    lines = "\n".join(
        '    counts["%s"] = query("SELECT COUNT(*) AS n FROM %s")[0]["n"]' % (r["key"], r["table"])
        for r in plan["resources"]
    )
    blocks.append(ADMIN_SUMMARY % {"dep": dep(1), "lines": lines})
    if len(admin) > 2:
        res = next(r for r in plan["resources"] if r["key"] == admin[2]["resource"])
        blocks.append(ADMIN_RECOUNT % {
            "alias": res["alias"], "dep": dep(2), "key": res["key"], "table": res["table"],
        })
    return fill_names("\n\n\n".join(blocks) + "\n", plan["names"])


def fill_names(text, names):
    def swap(match):
        token = match.group(1)
        if token not in names:
            raise ValueError("unknown placeholder @@%s@@" % token)
        return str(names[token])

    out = TOKEN_RE.sub(swap, text)
    if "@@" in out:
        raise ValueError("unresolved placeholder in generated text")
    return out


def _seed(plan):
    names = plan["names"]
    row_keys = {"owner_id": names["owner_field"], "internal_id": names["internal_field"]}
    data = {
        "users": [
            {
                "id": u["id"],
                names["login_user_field"]: u["username"],
                names["role_field"]: u["role"],
                names["password_hash_field"]: u["password_hash"],
                "api_key": u["api_key"],
                "display_name": u["display_name"],
            }
            for u in plan["users"]
        ]
    }
    for res in plan["resources"]:
        data[res["table"]] = [{row_keys.get(k, k): v for k, v in row.items()} for row in res["rows"]]
    return json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def _dockerfile():
    base = (PINS / "base-image.txt").read_bytes().decode("utf-8").strip()
    lines = [
        "FROM " + base,
        "WORKDIR /app",
        "COPY requirements.txt .",
        "RUN pip install --no-cache-dir -r requirements.txt",
        "COPY . .",
        "ENV APP_DATA_DIR=/tmp/appdata",
        "RUN useradd --system --no-create-home --uid 10001 appuser",
        "USER appuser",
        "EXPOSE 8000",
        'CMD ["python","-m","uvicorn","main:app","--host","0.0.0.0","--port","8000"]',
    ]
    return "\n".join(lines) + "\n"


def render_app(plan):
    return {
        "Dockerfile": _dockerfile(),
        "requirements.txt": (PINS / "app-requirements.txt").read_bytes().decode("utf-8"),
        "main.py": _main(plan),
        "seed_data.json": _seed(plan),
    }
