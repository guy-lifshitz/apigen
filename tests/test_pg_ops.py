"""Behavior of generated applications around the database: restart, foreign objects, concurrent starts, no database,
a database that comes up late, a bad address, and details of the data layer text.

Every state a test depends on is staged before the application starts (foreign tables, the closed port, the
database that is created later), so no test races against a timer.
"""
import json
import os
import secrets
import subprocess
import time

import pytest

import pgsupport
import support
from pgsupport import pg_server, pg_url  # noqa: F401  (fixtures)

NO_URL_LINE = "error: APP_DATABASE_URL is not set or not valid"
NO_DB_LINE = "error: database is not available"
PASSWORD = "pw-never-printed-0123"
KINDS = [("rest", 4), ("graphql", 6), ("grpc", 5), ("mixed", 0)]


def _combined(app):
    return app.stdout_text() + "\n" + app.stderr_text()


def _seed_counts(info):
    return {t: len(rows) for t, rows in info.seed_data.items()}


def _counts(url, info):
    return {t: pgsupport.count_rows(url, t) for t in info.seed_data}


def _make_row(app, info):
    res = info.resources[0]
    user = info.regular[0]
    token = support.login(app.base, info.m, user["username"])
    route = info.route("create", res.key)
    status, _ = support.http(
        "POST", app.base + route["path"], json=info.base_values(res),
        headers=support.auth_headers(info.m, token), timeout=15,
    )
    assert status in (200, 201), status


# ---------------------------------------------------------------- restart and foreign objects


def test_restart_returns_seeded_data_and_leaves_foreign_objects_alone(pg_url):
    info = pgsupport.tree(4, "rest", "postgres", False)
    table = info.resources[0].table
    q = pgsupport.ident
    pgsupport.pg_exec(pg_url, [
        ("CREATE TABLE public.%s (id BIGINT, note TEXT)" % q(table), None),
        ("INSERT INTO public.%s VALUES (1, 'mine')" % q(table), None),
        ("CREATE SCHEMA other_schema", None),
        ("CREATE TABLE other_schema.%s (id BIGINT, note TEXT)" % q(table), None),
        ("INSERT INTO other_schema.%s VALUES (2, 'theirs')" % q(table), None),
    ])
    for round_no in range(2):
        with pgsupport.App(info, db_url=pg_url) as app:
            assert _counts(pg_url, info) == _seed_counts(info)
            _make_row(app, info)
            assert pgsupport.count_rows(pg_url, table) == len(info.resources[0].rows) + 1
    # the second start removed the row of the first run
    with pgsupport.App(info, db_url=pg_url):
        assert _counts(pg_url, info) == _seed_counts(info)
    assert pgsupport.pg_exec(pg_url, "SELECT id, note FROM public.%s" % q(table)) == [[1, "mine"]]
    assert pgsupport.pg_exec(pg_url, "SELECT id, note FROM other_schema.%s" % q(table)) == [[2, "theirs"]]
    assert pgsupport.table_names(pg_url) == info.tables


def test_database_is_not_dropped_and_other_schemas_stay(pg_url):
    info = pgsupport.tree(3, "rest", "postgres", False)
    pgsupport.pg_exec(pg_url, "CREATE TABLE public.keep_me (x BIGINT)")
    with pgsupport.App(info, db_url=pg_url):
        pass
    assert pgsupport.pg_exec(pg_url, "SELECT count(*) FROM public.keep_me") == [[0]]


@pytest.mark.parametrize("proto,seed", [("rest", 4), ("grpc", 5), ("mixed", 0)])
def test_two_applications_started_together_on_one_database_both_come_up(pg_url, proto, seed):
    info = pgsupport.tree(seed, proto, "postgres", False)
    a, b = pgsupport.App(info, db_url=pg_url), pgsupport.App(info, db_url=pg_url)
    try:
        a.launch()
        b.launch()
        a.wait_ready(40)
        b.wait_ready(40)
        assert a.proc.poll() is None and b.proc.poll() is None
        assert _counts(pg_url, info) == _seed_counts(info)
        assert pgsupport.table_names(pg_url) == info.tables
    finally:
        a.stop()
        b.stop()


# ---------------------------------------------------------------- no database, bad address, late database


def test_no_database_gives_a_short_error_and_a_non_zero_exit_after_the_wait_limit():
    """Staged: the port in the URL was free when chosen and nothing listens on it."""
    url = pgsupport.dead_url(PASSWORD)
    port = url.rsplit(":", 1)[1].split("/")[0]
    apps = []
    for proto, seed in KINDS:
        apps.append(pgsupport.App(pgsupport.tree(seed, proto, "postgres", False), db_url=url))
    try:
        t0 = time.monotonic()
        for app in apps:
            app.launch()
        results = []
        for app in apps:
            rc = app.wait_exit(max(1, 45 - (time.monotonic() - t0)))
            results.append((rc, time.monotonic() - t0))
        for app, (rc, elapsed) in zip(apps, results):
            kind = app.tree.proto
            assert rc is not None, "%s: still running after 45 seconds" % kind
            assert rc != 0, kind
            assert elapsed >= pgsupport.DB_WAIT_SECONDS - 8, (kind, elapsed)
            text = _combined(app)
            assert NO_DB_LINE in text, (kind, text[-400:])
            for secret in (PASSWORD, "postgresql://", "apigen_user", port):
                assert secret not in text, (kind, secret)
            if app.tree.kind != "http":
                assert pgsupport.DRIVER_TEXT_RE.search(text) is None, (kind, text[-400:])
                assert len(pgsupport.lines_of(text)) == 1, (kind, text[-400:])
    finally:
        for app in apps:
            app.stop()


BAD_ADDRESSES = {
    "missing": {},
    "empty": {"APP_DATABASE_URL": ""},
    "invalid": {"APP_DATABASE_URL": "not a database url " + PASSWORD},
    "upper_scheme": {"APP_DATABASE_URL": "POSTGRESQL://u:%s@127.0.0.1:5432/db" % PASSWORD},
    "no_host": {"APP_DATABASE_URL": "postgresql://u:%s@/db" % PASSWORD},
    "no_db": {"APP_DATABASE_URL": "postgresql://u:%s@127.0.0.1:5432" % PASSWORD},
    "bad_port": {"APP_DATABASE_URL": "postgresql://u:%s@127.0.0.1:notaport/db" % PASSWORD},
    "whitespace": {"APP_DATABASE_URL": "postgresql://u:%s@127.0.0.1:5432/d b" % PASSWORD},
}


@pytest.mark.parametrize("how", sorted(BAD_ADDRESSES) + ["only_data_dir"])
@pytest.mark.parametrize("proto,seed", KINDS)
def test_missing_empty_or_invalid_address_is_one_short_line_and_a_quick_exit(proto, seed, how):
    info = pgsupport.tree(seed, proto, "postgres", False)
    env = dict(BAD_ADDRESSES.get(how) or {})
    if how == "only_data_dir":
        env = {"APP_DATA_DIR": pgsupport.scratch_dir()}
    app = pgsupport.App(info, env=env)
    try:
        app.launch()
        rc = app.wait_exit(25)
        assert rc is not None and rc != 0, rc
        text = _combined(app)
        assert NO_URL_LINE in text, text[-400:]
        assert PASSWORD not in text
        if info.kind != "http":
            assert len(pgsupport.lines_of(text)) == 1, text
    finally:
        app.stop()


@pytest.mark.parametrize("proto,seed", [("rest", 4), ("grpc", 5)])
def test_only_app_database_url_is_the_address_source(pg_url, proto, seed):
    """Staged: a live, empty database is offered through other variables; the application must not use it."""
    info = pgsupport.tree(seed, proto, "postgres", False)
    env = {"DATABASE_URL": pg_url, "POSTGRES_URL": pg_url, "PGHOST": "127.0.0.1", "PGDATABASE": pg_url.rsplit("/", 1)[1]}
    app = pgsupport.App(info, env=env)
    try:
        app.launch()
        rc = app.wait_exit(25)
        assert rc is not None and rc != 0, rc
        assert NO_URL_LINE in _combined(app), _combined(app)[-400:]
    finally:
        app.stop()
    assert pgsupport.table_names(pg_url) == []


def test_short_scheme_postgres_is_accepted_by_the_application(pg_url):
    info = pgsupport.tree(4, "rest", "postgres", False)
    short = "postgres://" + pg_url.split("://", 1)[1]
    with pgsupport.App(info, db_url=short):
        assert _counts(pg_url, info) == _seed_counts(info)


@pytest.mark.parametrize("proto,seed", [("rest", 4), ("grpc", 5), ("mixed", 0)])
def test_database_that_comes_up_late_is_waited_for_and_filled_before_ready(pg_server, proto, seed):
    """Staged: the database name does not exist when the application starts; it is created after a fixed look."""
    info = pgsupport.tree(seed, proto, "postgres", False)
    name = "apigen_late_" + secrets.token_hex(5)
    url = pgsupport.with_db(pg_server.admin_url, name)
    app = pgsupport.App(info, db_url=url)
    try:
        app.launch()
        end = time.monotonic() + 3
        while time.monotonic() < end:
            assert app.proc.poll() is None, "exited before the database exists:\n" + app.tail()
            assert not app.probe(), "ready without a database"
            time.sleep(0.3)
        pg_server.create_named(name)
        app.wait_ready(40)
        assert _counts(url, info) == _seed_counts(info)
    finally:
        app.stop()
        pg_server.drop_db(name)


# ---------------------------------------------------------------- the data layer text, observed through the driver

_LAYER_SCRIPT = r'''
import json, sys
import psycopg

req = json.load(sys.stdin)
log = []


class Rec(psycopg.Cursor):
    def execute(self, query, params=None, **kw):
        text = query if isinstance(query, str) else str(query)
        log.append([text, None if params is None else json.loads(json.dumps(params, default=str))])
        return super().execute(query, params, **kw)


orig = psycopg.connect


def connect(*a, **kw):
    kw["cursor_factory"] = Rec
    return orig(*a, **kw)


psycopg.connect = connect
import main

res = {}
main.init_db()
res["init"] = list(log)
table, owner, tf, base, hostile = req["table"], req["owner"], req["tf"], req["base"], req["hostile"]
log.clear()
row = main.insert_row(table, owner, dict(base, **{tf: hostile}))
res["insert_log"] = list(log)
res["inserted"] = row[tf]
log.clear()
res["found"] = main.find_row(table, row["id"])[tf]
res["find_log"] = list(log)
log.clear()
sel = "SELECT * FROM " + table + " WHERE " + tf + " = ?"
res["query_ids"] = [r["id"] for r in main.query(sel, (hostile,))]
res["query_log"] = list(log)
vals = ["a\x00b", "a\\0b", "a\\\\0b", "a\\"]
rows = [main.insert_row(table, owner, dict(base, **{tf: v})) for v in vals]
res["distinct"] = [[r["id"], r[tf]] for r in rows]
res["eq"] = [[r["id"] for r in main.query(sel, (v,))] for v in vals]
res["vals"] = vals
print(json.dumps(res))
'''

HOSTILE = "x'; DROP TABLE y; -- \\ \x00 \"q\" %s ? end"


def _encode(text):
    return text.replace("\\", "\\\\").replace("\x00", "\\0")


def _flat(params):
    out = []
    for p in params or []:
        out.append(p)
    return out


def _layer(url, info):
    res = info.resources[0]
    tf = next(f for f in res.fields if res.types[f] == "str")
    req = {"table": res.table, "owner": info.regular[0]["id"], "tf": tf, "base": info.base_values(res), "hostile": HOSTILE}
    env = dict(os.environ, APP_DATABASE_URL=url, PYTHONDONTWRITEBYTECODE="1")
    env.pop("APP_DATA_DIR", None)
    run = subprocess.run(
        [support.app_python(), "-c", _LAYER_SCRIPT], input=json.dumps(req), capture_output=True, text=True,
        cwd=str(info.app), env=env, timeout=120,
    )
    assert run.returncode == 0, run.stderr[-800:]
    return json.loads(run.stdout.strip().splitlines()[-1]), res, tf


@pytest.fixture(scope="module", params=[("rest", 4), ("graphql", 6)], ids=str)
def layer(request, pg_server):
    proto, seed = request.param
    info = pgsupport.tree(seed, proto, "postgres", False)
    url, name = pg_server.fresh_db()
    try:
        yield _layer(url, info) + (info,)
    finally:
        pg_server.drop_db(name)


def test_layer_quotes_every_name_and_uses_percent_s_placeholders(layer):
    out, res, tf, info = layer
    sqls = [s for s, _ in out["init"] + out["insert_log"] + out["find_log"] + out["query_log"]]
    assert sqls
    joined = "\n".join(sqls)
    for table in info.tables:
        assert '"%s"' % table in joined, table
    assert '"%s"' % tf in "\n".join(s for s, _ in out["query_log"])
    for s in sqls:
        assert "?" not in s, s
    assert any("%s" in s for s in sqls)


def test_layer_sends_values_only_as_parameters(layer):
    out, res, tf, info = layer
    for s, _ in out["insert_log"] + out["find_log"] + out["query_log"]:
        assert "DROP TABLE y" not in s and HOSTILE not in s, s
    params = [p for _, ps in out["insert_log"] + out["query_log"] for p in _flat(ps)]
    assert _encode(HOSTILE) in params
    assert HOSTILE not in params, "a NUL character must not be sent to the database"
    assert not any(isinstance(p, str) and "\x00" in p for p in params)


def test_layer_nul_and_backslash_round_trip_and_stay_distinct(layer):
    out, res, tf, info = layer
    assert out["inserted"] == HOSTILE
    assert out["found"] == HOSTILE
    assert len(out["query_ids"]) == 1
    assert [v for _, v in out["distinct"]] == out["vals"]
    ids = [i for i, _ in out["distinct"]]
    assert len(set(ids)) == len(ids)
    assert out["eq"] == [[i] for i in ids]


def test_layer_takes_a_lock_before_choosing_a_new_id(layer):
    out, res, tf, info = layer
    sqls = " ".join(s for s, _ in out["insert_log"]).upper()
    assert "LOCK TABLE" in sqls and "EXCLUSIVE" in sqls
    assert "MAX(" in sqls.replace(" ", "")
    assert "RETURNING" in sqls


# ---------------------------------------------------------------- reserved words, embedded quotes, concurrency

_NAMES_SCRIPT = r'''
import json, sys
import psycopg

req = json.load(sys.stdin)
log = []


class Rec(psycopg.Cursor):
    def execute(self, query, params=None, **kw):
        log.append(query if isinstance(query, str) else str(query))
        return super().execute(query, params, **kw)


orig = psycopg.connect


def connect(*a, **kw):
    kw["cursor_factory"] = Rec
    return orig(*a, **kw)


psycopg.connect = connect
import main

main.init_db()
table, tf, owner_col, internal_col = req["table"], req["tf"], req["owner_col"], req["internal_col"]
res = {}
row = main.insert_row(table, req["owner"], dict(req["base"], **{tf: "first"}))
res["inserted_keys"] = sorted(row)
res["owner_value"] = row[owner_col]
found = main.find_row(table, row["id"])
res["found_id"] = found["id"]
upd = main.update_row(table, row["id"], {tf: "second"})
res["updated"] = upd[tf]
by_owner = main.query("SELECT * FROM " + table + " WHERE " + owner_col + " = ? ORDER BY id", (req["owner"],))
res["by_owner"] = [r["id"] for r in by_owner]
res["count"] = len(main.query("SELECT * FROM " + table))
res["sql"] = "\n".join(log)
print(json.dumps(res))
'''

_CONC_SCRIPT = r'''
import json, sys
from concurrent.futures import ThreadPoolExecutor
import main

req = json.load(sys.stdin)
main.init_db()


def work(i):
    ids = []
    for j in range(req["m"]):
        row = main.insert_row(req["table"], req["owner"], dict(req["base"]))
        ids.append(row["id"])
    return ids


with ThreadPoolExecutor(max_workers=req["n"]) as pool:
    parts = list(pool.map(work, range(req["n"])))
ids = [i for p in parts for i in p]
print(json.dumps({"ids": ids, "total": len(main.query("SELECT * FROM " + req["table"]))}))
'''


def _run_script(script, req, url, cwd, timeout=180):
    env = dict(os.environ, APP_DATABASE_URL=url, PYTHONDONTWRITEBYTECODE="1")
    env.pop("APP_DATA_DIR", None)
    run = subprocess.run(
        [support.app_python(), "-c", script], input=json.dumps(req), capture_output=True, text=True,
        cwd=str(cwd), env=env, timeout=timeout,
    )
    assert run.returncode == 0, run.stderr[-800:]
    return json.loads(run.stdout.strip().splitlines()[-1])


def test_layer_quotes_reserved_words_and_embedded_quotes(pg_url, tmp_path):
    """A copy of a generated application whose table is named `order`, whose owner column is `user` and whose
    internal column is `a"b` still creates, finds, updates and lists rows on a real server."""
    import re
    import shutil

    info = pgsupport.tree(4, "rest", "postgres", False)
    res = info.resources[0]
    owner_col, internal_col = info.names["owner_field"], info.names["internal_field"]
    tf = next(f for f in res.fields if res.types[f] == "str")
    app = tmp_path / "app"
    shutil.copytree(info.app, app)
    main_text = (app / "main.py").read_text(encoding="utf-8")
    seed_text = (app / "seed_data.json").read_text(encoding="utf-8")
    for old, new_py, new_json in (
        (res.table, "order", "order"),
        (owner_col, "user", "user"),
        (internal_col, 'a\\"b', 'a\\"b'),
    ):
        main_text = re.sub(r"\b%s\b" % re.escape(old), new_py.replace("\\", "\\\\"), main_text)
        seed_text = re.sub(r'"%s"' % re.escape(old), '"%s"' % new_json.replace("\\", "\\\\"), seed_text)
    (app / "main.py").write_text(main_text, encoding="utf-8")
    (app / "seed_data.json").write_text(seed_text, encoding="utf-8")
    out = _run_script(
        _NAMES_SCRIPT,
        {"table": "order", "tf": tf, "owner_col": "user", "internal_col": 'a"b', "owner": info.regular[0]["id"],
         "base": info.base_values(res)},
        pg_url, app,
    )
    assert 'a"b' in out["inserted_keys"] and "user" in out["inserted_keys"]
    assert out["owner_value"] == info.regular[0]["id"]
    assert out["updated"] == "second"
    assert out["found_id"] in out["by_owner"]
    assert out["count"] == len(res.rows) + 1
    assert '"order"' in out["sql"] and '"user"' in out["sql"] and '"a""b"' in out["sql"]
    assert pgsupport.table_names(pg_url).count("order") == 1


def test_concurrent_inserts_get_distinct_ids_and_no_row_is_lost(pg_url):
    info = pgsupport.tree(4, "rest", "postgres", False)
    res = info.resources[0]
    n, m = 6, 8
    out = _run_script(
        _CONC_SCRIPT,
        {"table": res.table, "owner": info.regular[0]["id"], "base": info.base_values(res), "n": n, "m": m},
        pg_url, info.app,
    )
    assert len(out["ids"]) == n * m
    assert len(set(out["ids"])) == n * m, "duplicate ids"
    assert out["total"] == len(res.rows) + n * m
    assert pgsupport.count_rows(pg_url, res.table) == len(res.rows) + n * m


# ---------------------------------------------------------------- database lost while the application runs


@pytest.mark.parametrize("proto,seed", KINDS)
def test_dropped_database_gives_a_generic_error_without_driver_text(pg_server, proto, seed):
    import test_pg_runtime as rt

    info = pgsupport.tree(seed, proto, "postgres", False)
    url, name = pg_server.fresh_db()
    try:
        with pgsupport.App(info, db_url=url) as app:
            driver = rt.make_driver(info, app)
            try:
                driver.token("u1")
                pg_server.drop_db(name)
                assert name not in [r[0] for r in pgsupport.pg_exec(pg_server.admin_url, "SELECT datname FROM pg_database")]
                out = driver.run(("list", info.resources[0], "u1"))
            finally:
                driver.close()
            assert out["ok"] is False, out
            body = json.dumps(out["r"], default=str)
            assert pgsupport.DRIVER_TEXT_RE.search(body) is None, body[:400]
            r = out["r"]
            if info.data == "rest":
                assert r[0] == 500, r
            elif info.data == "graphql":
                assert isinstance(r[1], dict) and r[1].get("errors"), r
            else:
                assert r[0] == "INTERNAL", r
            assert app.proc.poll() is None
    finally:
        pg_server.drop_db(name)
