"""Command line of `apigen new` for the --db option, and the choice of engine per seed."""
import inspect
import re

import pytest

import support

PROTOS = ("rest", "graphql", "grpc", "mixed")
LINE_RE = re.compile(r"^generated seed=(\d+) domain=(\S+) variant=(vulnerable|fixed) routes=(\d+) bugs=(\d+)\n$")
POSTGRES_SEEDS = {0, 3, 4, 5, 6, 8, 11, 12, 14, 16, 18}


def _new(out, seed=3, proto="rest", db=None, fixed=False):
    args = ["new", "--seed", str(seed), "--out", str(out), "--proto", proto]
    if db is not None:
        args += ["--db", db]
    if fixed:
        args.append("--fixed")
    return support.run_cli(*args, timeout=120)


def _summary(manifest):
    return "generated seed=%d domain=%s variant=%s routes=%d bugs=%d\n" % (
        manifest["seed"], manifest["domain"], manifest["variant"], len(manifest["routes"]), len(manifest["bugs"]),
    )


def _has_compose(out):
    return (out / "app" / "compose.yaml").is_file()


def test_default_db_is_sqlite_and_output_line_unchanged(tmp_path):
    """Without --db every protocol gives a tree without a compose file and the same output line as before."""
    for proto in PROTOS:
        for fixed in (False, True):
            out = tmp_path / ("%s%s" % (proto, "f" if fixed else "v"))
            res = _new(out, 3, proto, None, fixed)
            assert res.returncode == 0, res.stderr[-300:]
            assert LINE_RE.match(res.stdout), res.stdout
            assert res.stdout == _summary(support.read_manifest(out)), res.stdout
            assert not _has_compose(out), proto
            files = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
            assert "app/compose.yaml" not in files


@pytest.mark.parametrize("proto", PROTOS)
def test_db_sqlite_gives_the_default_tree(tmp_path, proto):
    """--db sqlite is byte-for-byte the tree made without the option, for every protocol."""
    plain, lite = tmp_path / "plain", tmp_path / "lite"
    a, b = _new(plain, 4, proto), _new(lite, 4, proto, "sqlite")
    assert a.returncode == 0 and b.returncode == 0, (a.stderr[-200:], b.stderr[-200:])
    assert b.stdout == a.stdout
    assert support.tree_hash(plain) == support.tree_hash(lite)
    assert not _has_compose(lite)


@pytest.mark.parametrize("proto", PROTOS)
@pytest.mark.parametrize("fixed", [False, True])
def test_db_postgres_adds_the_compose_file_and_keeps_the_output_line(tmp_path, proto, fixed):
    """--db postgres works with every protocol and both variants; the output line is the same as for sqlite."""
    lite, pg = tmp_path / "lite", tmp_path / "pg"
    a, b = _new(lite, 3, proto, "sqlite", fixed), _new(pg, 3, proto, "postgres", fixed)
    assert b.returncode == 0, b.stderr[-300:]
    assert a.returncode == 0, a.stderr[-300:]
    assert b.stdout == a.stdout and LINE_RE.match(b.stdout), (a.stdout, b.stdout)
    assert _has_compose(pg) and not _has_compose(lite)


@pytest.mark.parametrize("bad", ["", "SQLITE", "Postgres", "mysql", "postgresql", " sqlite", "sqlite ", "sql", "seed1"])
def test_bad_db_value_is_one_line_exit_2_and_nothing_written(tmp_path, bad):
    """Any other value is rejected with one line on stderr and exit code 2; nothing is written."""
    for proto in PROTOS:
        out = tmp_path / ("o-" + proto)
        res = _new(out, 3, proto, bad)
        assert res.returncode == 2, (proto, repr(bad), res.returncode, res.stderr[-300:])
        assert len(res.stderr.strip().splitlines()) == 1, (proto, repr(bad), res.stderr)
        assert res.stdout == ""
        assert "Traceback" not in res.stderr
        assert not out.exists() or not any(out.iterdir()), (proto, repr(bad))


def test_db_seed_follows_engine_for_seed_for_every_seed_0_to_19(tmp_path):
    """--db seed gives the engine of apigen.dbchoice.engine_for_seed, and a compose file exactly for postgres."""
    from apigen import dbchoice

    seen = {}
    for seed in range(20):
        out = tmp_path / ("s%d" % seed)
        res = _new(out, seed, "rest", "seed")
        assert res.returncode == 0, (seed, res.stderr[-300:])
        engine = dbchoice.engine_for_seed(seed)
        assert engine in ("sqlite", "postgres")
        assert _has_compose(out) == (engine == "postgres"), (seed, engine)
        seen[seed] = engine
    assert set(seen.values()) == {"sqlite", "postgres"}
    assert {s for s, e in seen.items() if e == "postgres"} == POSTGRES_SEEDS


def test_engine_for_seed_uses_its_own_stream_and_ignores_the_variant():
    """The engine comes from the stream labelled db:engine and has no variant argument."""
    from apigen import dbchoice
    from apigen.prng import Stream

    assert list(inspect.signature(dbchoice.engine_for_seed).parameters) == ["seed"]
    for seed in range(40):
        want = "postgres" if Stream(seed, "db:engine").chance(1, 2) else "sqlite"
        assert dbchoice.engine_for_seed(seed) == want, seed


def test_db_seed_gives_the_same_engine_for_both_variants_and_all_protocols(tmp_path):
    """Vulnerable and fixed trees of one seed share the engine, for every protocol."""
    from apigen import dbchoice

    for seed in (0, 1, 3, 4, 7, 11):
        for proto in PROTOS:
            engines = set()
            for fixed in (False, True):
                out = tmp_path / ("%s%d%s" % (proto, seed, "f" if fixed else "v"))
                res = _new(out, seed, proto, "seed", fixed)
                assert res.returncode == 0, (proto, seed, res.stderr[-300:])
                engines.add("postgres" if _has_compose(out) else "sqlite")
            assert engines == {dbchoice.engine_for_seed(seed)}, (proto, seed, engines)


def test_generate_function_takes_db_and_rejects_other_values(tmp_path):
    """generate(..., db=...) returns the same dict as before for every engine and raises ValueError for other values."""
    from apigen import generate

    base = generate.generate(3, tmp_path / "default")
    for db in ("sqlite", "postgres", "seed"):
        info = generate.generate(3, tmp_path / ("db-" + db), db=db)
        assert info == base, (db, info, base)
    for bad in ("", "SQLITE", "mysql", None, 1):
        out = tmp_path / ("bad-%r" % (bad,)).replace("'", "")
        with pytest.raises(ValueError):
            generate.generate(3, out, db=bad)
        assert not out.exists() or not any(out.iterdir())
