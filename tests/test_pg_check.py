"""`apigen check` on trees for both engines: the report is the same, and the new option is validated."""
import re

import pytest

import pgsupport
import support
from pgsupport import pg_server, pg_url  # noqa: F401  (fixtures)

CASES = [("rest", 0), ("rest", 4), ("graphql", 1), ("graphql", 6), ("grpc", 2), ("grpc", 5),
         ("mixed", 0), ("mixed", 2), ("mixed", 3), ("mixed", 14)]
TARGET_RE = re.compile(r"^target http://127\.0\.0\.1:\d+(?: grpc 127\.0\.0\.1:\d+)?$")
GRPC_ONLY_TARGET_RE = re.compile(r"^target 127\.0\.0\.1:\d+$")
RESULT_RE = re.compile(r"^RESULT (OK|MISMATCH|NO_RESPONSE) confirmed=\d+ not_confirmed=\d+ no_response=\d+$")
PASSWORD = "pw-secret-check-4711"


def _lines(text):
    """Report lines without the `tree ...` and `control ...` lines, which these tests do not compare."""
    return [ln for ln in text.splitlines() if ln.strip() and not ln.startswith(("tree ", "control "))]


def _report(res):
    """The report without the target line (its ports differ from run to run)."""
    lines = [ln for ln in _lines(res.stdout) if not ln.startswith("tree ")]
    assert lines, (res.returncode, res.stderr[-300:])
    assert TARGET_RE.match(lines[0]) or GRPC_ONLY_TARGET_RE.match(lines[0]) or lines[0].startswith("target "), lines[0]
    assert RESULT_RE.match(lines[-1]), lines[-1]
    return res.returncode, lines[1:]


def _check(d, fixed=False, db_url=None, extra=(), timeout=300):
    argv = ["check", str(d)]
    if fixed:
        argv.append("--fixed")
    if db_url is not None:
        argv += ["--db-url", db_url]
    argv += list(extra)
    return support.run_cli(*argv, timeout=timeout)


def _usage_error(res, secrets=()):
    assert res.returncode == 2, (res.returncode, res.stdout[-300:], res.stderr[-300:])
    assert "Traceback" not in res.stderr
    assert len(res.stderr.strip().splitlines()) == 1, res.stderr
    assert "RESULT" not in res.stdout
    for secret in secrets:
        for part in (secret, secret[:4], secret[-4:]):
            assert part not in res.stdout + res.stderr, part


@pytest.mark.parametrize("fixed", [False, True])
@pytest.mark.parametrize("proto,seed", CASES, ids=lambda v: str(v))
def test_check_report_is_the_same_on_both_engines(pg_server, proto, seed, fixed):
    """Started by the checker on an empty database, a postgres tree gives the report of the sqlite tree."""
    lite = pgsupport.tree(seed, proto, "sqlite", fixed)
    pg = pgsupport.tree(seed, proto, "postgres", fixed)
    want = _report(_check(lite.dir, fixed))
    url, name = pg_server.fresh_db()
    try:
        res = _check(pg.dir, fixed, db_url=url)
        got = _report(res)
        # the supplied database was really used (also for the regenerated fixed tree)
        assert pgsupport.table_names(url) == pg.tables
    finally:
        pg_server.drop_db(name)
    assert got == want, (got, want)
    assert got[0] == 0, got[0]
    assert got[1][-1].startswith("RESULT OK "), got[1][-1]
    shown = "\n".join(ln for ln in res.stdout.splitlines() if not ln.startswith("tree "))
    assert pgsupport.DRIVER_TEXT_RE.search(shown + res.stderr) is None


def test_fixed_report_has_no_confirmed_bug_and_vulnerable_report_confirms_all(pg_server):
    for fixed in (False, True):
        pg = pgsupport.tree(4, "rest", "postgres", fixed)
        url, name = pg_server.fresh_db()
        try:
            rc, lines = _report(_check(pg.dir, fixed, db_url=url))
            assert pgsupport.table_names(url) == pg.tables
        finally:
            pg_server.drop_db(name)
        bugs = [ln for ln in lines[:-1] if re.match(r"^B\d+ ", ln)]
        assert bugs
        marker = "NOT_CONFIRMED" if fixed else "CONFIRMED"
        assert all(ln.endswith(" " + marker) for ln in bugs), bugs
        assert rc == 0


@pytest.mark.parametrize("proto,seed", [("rest", 4), ("graphql", 6), ("grpc", 5), ("mixed", 0), ("mixed", 2)], ids=str)
def test_url_mode_does_not_depend_on_the_engine(pg_server, proto, seed):
    """With --url the same running application is judged equally whichever engine the tree was made for."""
    lite = pgsupport.tree(seed, proto, "sqlite", False)
    pg = pgsupport.tree(seed, proto, "postgres", False)
    url, name = pg_server.fresh_db()
    reports = []
    try:
        with pgsupport.App(pg, db_url=url) as app:
            for d in (lite.dir, pg.dir):
                argv = ["check", str(d), "--wait", "5"]
                if app.base:
                    argv += ["--url", app.base]
                if proto == "grpc":
                    argv += ["--url", app.grpc_addr]
                elif app.grpc_addr:
                    argv += ["--grpc-url", app.grpc_addr]
                reports.append(support.run_cli(*argv, timeout=300))
    finally:
        pg_server.drop_db(name)
    assert reports[0].returncode == reports[1].returncode, [r.stderr[-300:] for r in reports]
    assert _lines(reports[0].stdout)[1:] == _lines(reports[1].stdout)[1:]


def test_postgres_tree_without_db_url_is_a_usage_error():
    pg = pgsupport.tree(3, "rest", "postgres", False)
    _usage_error(_check(pg.dir))


BAD_URLS = [
    "", "mysql://u:%s@127.0.0.1/db" % PASSWORD, "http://u:%s@127.0.0.1/x" % PASSWORD,
    "postgresql://u:%s@" % PASSWORD, "not a url %s" % PASSWORD, "postgresql:///",
    "POSTGRESQL://u:%s@127.0.0.1/db" % PASSWORD,        # upper-case scheme
    "postgresql://u:%s@127.0.0.1" % PASSWORD,           # no database name
    "postgresql://u:%s@/db" % PASSWORD,                 # no host
    "postgresql://u:%s@127.0.0.1:notaport/db" % PASSWORD,
    "postgresql://u:%s@127.0.0.1:99999/db" % PASSWORD,
    "postgresql://u:%s@[::1/db" % PASSWORD,
    "postgresql://u:%s@127.0.0.1/d b" % PASSWORD,       # whitespace
]


@pytest.mark.parametrize("bad", BAD_URLS)
def test_invalid_db_url_is_a_usage_error_and_never_printed(bad):
    pg = pgsupport.tree(3, "rest", "postgres", False)
    _usage_error(_check(pg.dir, db_url=bad), [PASSWORD] if PASSWORD in bad else [])


def test_postgres_scheme_spelling_is_accepted(pg_server):
    """The short scheme `postgres://` is a valid address for check, with the same report."""
    pg = pgsupport.tree(4, "rest", "postgres", False)
    want = _report(_check(pgsupport.tree(4, "rest", "sqlite", False).dir))
    url, name = pg_server.fresh_db()
    try:
        short = "postgres://" + url.split("://", 1)[1]
        got = _report(_check(pg.dir, db_url=short))
        assert pgsupport.table_names(url) == pg.tables
    finally:
        pg_server.drop_db(name)
    assert got == want


def test_db_url_on_a_sqlite_tree_is_a_usage_error():
    lite = pgsupport.tree(3, "rest", "sqlite", False)
    url = "postgresql://u:%s@127.0.0.1:5432/db" % PASSWORD
    _usage_error(_check(lite.dir, db_url=url), [PASSWORD])


def test_db_url_together_with_url_is_a_usage_error():
    pg = pgsupport.tree(3, "rest", "postgres", False)
    url = "postgresql://u:%s@127.0.0.1:5432/db" % PASSWORD
    res = _check(pg.dir, db_url=url, extra=["--url", "http://127.0.0.1:9"])
    _usage_error(res, [PASSWORD])


def test_check_python_function_takes_db_url_and_tree_engine_reads_the_compose_file():
    import inspect

    from apigen import checker

    assert "db_url" in inspect.signature(checker.check).parameters
    assert checker.tree_engine(pgsupport.tree(3, "rest", "postgres", False).dir) == "postgres"
    assert checker.tree_engine(pgsupport.tree(3, "rest", "sqlite", False).dir) == "sqlite"
