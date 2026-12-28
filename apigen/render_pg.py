import inspect
import json
import re

from . import pgurl, render
from .prng import Stream

IMPORTS = "import psycopg\nimport psycopg.conninfo\nimport psycopg.rows\nimport re\nimport sys\n"

PINS = {
    "rest": "app-requirements-postgres.txt",
    "graphql": "app-requirements-graphql-postgres.txt",
    "grpc": "app-requirements-grpc-postgres.txt",
    "mixed-grpc": "app-requirements-mixed-grpc-postgres.txt",
}

WORDS = (
    "ant ash bay bee box cap cat cob cow cup den dew dog elm eel fan fig fin fox gem hat hen hub ink "
    "ivy jam jar kit lab lid log map mat mug net nut oak owl pan pea pen pie pin rug sky sun tea toy "
    "urn van wax web yak zoo"
).split()

DB_USER = "app"
DB_NAME = "app"

LAYER_START = r'''DB_WAIT_SECONDS = 30
DB_NAME_RE = re.compile(
    "(?<![A-Za-z0-9_])(?:"
    + "|".join(re.escape(n) for n in sorted(IDENTS, key=len, reverse=True))
    + ")(?![A-Za-z0-9_])"
)'''

LAYER_HELPERS = r'''def pg_stop(message):
    sys.stderr.write("error: " + message + "\n")
    sys.stderr.flush()
    raise SystemExit(1) from None


def pg_quote(match):
    return '"' + match.group(0).replace('"', '""') + '"'


def pg_sql(sql):
    return DB_NAME_RE.sub(pg_quote, sql.replace("%", "%%")).replace("?", "%s")


def pg_enc(value):
    if isinstance(value, str):
        return value.replace("\\", "\\\\").replace("\x00", "\\0")
    return value


def pg_dec(value):
    if isinstance(value, str) and "\\" in value:
        return re.sub(r"\\([\\0])", lambda m: "\x00" if m.group(1) == "0" else "\\", value)
    return value


def pg_connect():
    return psycopg.connect(
        os.environ.get("APP_DATABASE_URL", ""),
        row_factory=psycopg.rows.dict_row,
        connect_timeout=5,
        options="-c search_path=apigen_app",
    )


def pg_load(seed):
    with pg_connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(7261850123)")
        conn.execute("CREATE SCHEMA IF NOT EXISTS apigen_app")
        for table in TABLES:
            conn.execute(pg_sql("DROP TABLE IF EXISTS " + table))
        for statement in SCHEMA:
            conn.execute(pg_sql(statement))
        for table, rows in seed.items():
            for row in rows:
                cols = list(row)
                marks = ", ".join("?" for _ in cols)
                conn.execute(
                    pg_sql("INSERT INTO " + table + " (" + ", ".join(cols) + ") VALUES (" + marks + ")"),
                    [pg_enc(row[c]) for c in cols],
                )'''

LAYER_INIT = r'''def init_db():
    url = os.environ.get("APP_DATABASE_URL", "")
    if not address_ok(url):
        pg_stop("APP_DATABASE_URL is not set or not valid")
    try:
        psycopg.conninfo.conninfo_to_dict(url)
    except Exception:
        pg_stop("APP_DATABASE_URL is not set or not valid")
    seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
    deadline = time.monotonic() + DB_WAIT_SECONDS
    while True:
        try:
            pg_load(seed)
            return
        except Exception:
            pass
        if time.monotonic() >= deadline:
            break
        time.sleep(0.5)
    pg_stop("database is not available")'''

LAYER_QUERY = r'''def query(sql, args=()):
    with pg_connect() as conn:
        found = conn.execute(pg_sql(sql), [pg_enc(a) for a in args]).fetchall()
    return [{k: pg_dec(v) for k, v in r.items()} for r in found]


def execute(sql, args=()):
    with pg_connect() as conn:
        cur = conn.execute(pg_sql(sql), [pg_enc(a) for a in args])
        return cur.rowcount'''

LAYER_INSERT = r'''def insert_row(table, owner_id, values):
    cols = ["@@owner_field@@", "@@internal_field@@", "created_at"] + list(values)
    args = [owner_id, uuid.uuid4().hex[:12], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())]
    args += list(values.values())
    marks = ", ".join("?" for _ in cols)
    with pg_connect() as conn:
        conn.execute(pg_sql("LOCK TABLE " + table + " IN EXCLUSIVE MODE"))
        cur = conn.execute(
            pg_sql(
                "INSERT INTO " + table + " (id, " + ", ".join(cols) + ") "
                "SELECT COALESCE(MAX(id), 0) + 1, " + marks + " FROM " + table + " RETURNING id"
            ),
            [pg_enc(a) for a in args],
        )
        new_id = cur.fetchone()["id"]
    return find_row(table, new_id)'''


ACCOUNT_BLOCK_PG = r'''REGISTER_LOCK = threading.Lock()


def add_account(name, password, role):
    salt = uuid.uuid4().hex[:16]
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 10000).hex()
    stored = "pbkdf2$" + salt + "$" + digest
    args = [name, role, stored, "ak-" + uuid.uuid4().hex[:24], name]
    with REGISTER_LOCK:
        with pg_connect() as conn:
            conn.execute(pg_sql("LOCK TABLE users IN EXCLUSIVE MODE"))
            taken = conn.execute(
                pg_sql("SELECT id FROM users WHERE @@login_user_field@@ = ?"), [pg_enc(name)]
            ).fetchall()
            if taken:
                return None
            cur = conn.execute(
                pg_sql(
                    "INSERT INTO users (id, @@login_user_field@@, @@role_field@@, @@password_hash_field@@, "
                    "api_key, display_name) "
                    "SELECT COALESCE(MAX(id), 0) + 1, ?, ?, ?, ?, ? FROM users RETURNING id"
                ),
                [pg_enc(a) for a in args],
            )
            new_id = cur.fetchone()["id"]
    return find_row("users", new_id)'''


def _pieces():
    out = {}
    for piece in render.DB_BLOCK.split("\n\n\n"):
        found = re.match(r"def (\w+)\(", piece)
        if found is None:
            raise ValueError("unexpected data layer text")
        out[found.group(1)] = piece
    return out


def layer_text():
    pieces = _pieces()
    need = ("find_row", "visible", "update_row", "check_password")
    if any(name not in pieces for name in need):
        raise ValueError("unexpected data layer text")
    blocks = [
        LAYER_START,
        inspect.getsource(pgurl.address_ok).rstrip("\n"),
        LAYER_HELPERS,
        LAYER_INIT,
        LAYER_QUERY,
        pieces["find_row"],
        pieces["visible"],
        LAYER_INSERT,
        pieces["update_row"],
        pieces["check_password"],
    ]
    return "\n\n\n".join(blocks)


def _sqltype(kind):
    return "BIGINT" if kind == "int" else "TEXT"


def _tables(plan):
    users = [
        ("id", "BIGINT PRIMARY KEY"),
        ("@@login_user_field@@", "TEXT NOT NULL"),
        ("@@role_field@@", "TEXT NOT NULL"),
        ("@@password_hash_field@@", "TEXT NOT NULL"),
        ("api_key", "TEXT NOT NULL"),
        ("display_name", "TEXT NOT NULL"),
    ]
    out = [("users", users)]
    for res in plan["resources"]:
        cols = [
            ("id", "BIGINT PRIMARY KEY"),
            ("@@owner_field@@", "BIGINT NOT NULL"),
            ("@@internal_field@@", "TEXT NOT NULL"),
            ("created_at", "TEXT NOT NULL"),
        ]
        cols += [(f["name"], _sqltype(f["type"])) for f in res["fields"]]
        out.append((res["table"], cols))
    return out


def _listing(name, items):
    return name + " = [\n" + "".join("    %s,\n" % json.dumps(item) for item in items) + "]"


def schema_text(plan):
    tables = _tables(plan)
    statements = [
        "CREATE TABLE %s (%s)" % (table, ", ".join("%s %s" % col for col in cols)) for table, cols in tables
    ]
    names = sorted({table for table, _ in tables} | {col for _, cols in tables for col, _ in cols})
    return "\n\n".join([
        _listing("TABLES", [table for table, _ in tables]),
        _listing("SCHEMA", statements),
        _listing("IDENTS", names),
    ])


def password(seed):
    stream = Stream(seed, "db:password")
    first = stream.choice(WORDS)
    second = stream.choice(WORDS)
    digits = "%02d" % stream.below(100)
    return "-".join([first, second, first, second, digits + digits])


def compose_text(plan, pin):
    image = (render.PINS / "postgres-image.txt").read_bytes().decode("utf-8").strip()
    secret = password(plan["seed"])
    ports = ['      - "127.0.0.1::8000"']
    if pin == "mixed-grpc":
        ports.append('      - "127.0.0.1::50051"')
    lines = [
        "services:",
        "  postgres:",
        "    image: " + image,
        "    environment:",
        "      POSTGRES_USER: " + DB_USER,
        "      POSTGRES_DB: " + DB_NAME,
        "      POSTGRES_PASSWORD: " + secret,
        "    tmpfs:",
        "      - /var/lib/postgresql/data",
        "    healthcheck:",
        '      test: ["CMD-SHELL", "pg_isready -U %s -d %s"]' % (DB_USER, DB_NAME),
        "      interval: 2s",
        "      timeout: 3s",
        "      retries: 30",
        "  app:",
        "    build: .",
        "    depends_on:",
        "      postgres:",
        "        condition: service_healthy",
        "    environment:",
        "      APP_DATABASE_URL: postgresql://%s:%s@postgres:5432/%s" % (DB_USER, secret, DB_NAME),
        "    ports:",
    ] + ports
    return "\n".join(lines) + "\n"


def _swap(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unexpected generated text")
    return text.replace(old, new)


def convert(rendered, plan, pin):
    names = plan["names"]
    fill = render.fill_names
    main = rendered["main.py"]
    main = _swap(main, "import sqlite3\n", IMPORTS)
    main = _swap(main, fill(render._schema(plan), names), fill(schema_text(plan), names))
    main = _swap(main, fill(render.DB_BLOCK, names), fill(layer_text(), names))
    if plan["register"]:
        main = _swap(main, fill(render.ACCOUNT_BLOCK, names), fill(ACCOUNT_BLOCK_PG, names))
    if "sqlite3" in main or "APP_DATA_DIR" in main:
        raise ValueError("unexpected generated text")
    out = dict(rendered)
    out["main.py"] = main
    out["Dockerfile"] = _swap(rendered["Dockerfile"], "ENV APP_DATA_DIR=/tmp/appdata\n", "")
    out["requirements.txt"] = (render.PINS / PINS[pin]).read_bytes().decode("utf-8")
    out["compose.yaml"] = compose_text(plan, pin)
    return out
