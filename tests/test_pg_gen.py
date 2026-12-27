"""Generation checks for the PostgreSQL variant: unchanged SQLite output, manifest, tree content, pins, compose file."""
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import support

DATA = support.REPO / "tests" / "data"
PINS = support.REPO / "apigen" / "pins"
PROTOS = ("rest", "graphql", "grpc", "mixed")
CASES = [
    ("rest", 0), ("rest", 3), ("graphql", 1), ("graphql", 4), ("grpc", 2), ("grpc", 5),
    ("mixed", 0), ("mixed", 2), ("mixed", 3), ("mixed", 14),
]
POSTGRES_IMAGE = "postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084"
DRIVER = {"psycopg": "3.3.11", "psycopg-binary": "3.3.11"}
OLD_PINS = {
    "rest": "app-requirements.txt",
    "graphql": "app-requirements-graphql.txt",
    "grpc": "app-requirements-grpc.txt",
    "mixed-grpc": "app-requirements-mixed-grpc.txt",
}
NEW_PINS = {
    "rest": "app-requirements-postgres.txt",
    "graphql": "app-requirements-graphql-postgres.txt",
    "grpc": "app-requirements-grpc-postgres.txt",
    "mixed-grpc": "app-requirements-mixed-grpc-postgres.txt",
}
REQUIREMENTS_DEV_BASE = """annotated-doc==0.0.7
annotated-types==0.8.0
anyio==4.16.0
click==8.5.1
cross-web==0.9.0
fastapi==0.168.5
graphql-core==3.3.2
grpcio==1.86.1
grpcio-health-checking==1.86.1
grpcio-reflection==1.86.1
grpcio-tools==1.86.1
h11==0.16.0
idna==3.22
iniconfig==2.3.1
opentelemetry-api==1.46.2
packaging==26.4
pluggy==1.7.0
protobuf==7.37.1
pydantic==2.14.4
pydantic-core==2.50.5
pygments==2.21.1
pytest==9.0.3
python-dateutil==4.0.0
starlette==1.11.2
strawberry-graphql==0.350.0
typing-extensions==4.16.0
typing-inspection==0.4.5
tzdata==2026.6
uvicorn==0.58.0""".splitlines()
CLASS_WORDS = re.compile(
    r"\b(bola|bfla|mass_assignment|data_exposure|no_rate_limit|no_depth_limit|rate_limit_per_request)\b", re.I
)
LAYER_FUNCTIONS = {"db_path", "init_db", "query", "execute", "find_row", "insert_row", "update_row"}


def _read_json(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def _gen(root, seed, proto="rest", db=None, fixed=False):
    from apigen import generate

    out = Path(root) / ("%s%d%s%s" % (proto, seed, "f" if fixed else "v", db or "x"))
    if db is None:
        generate.generate(seed, out, fixed=fixed, proto=proto)
    else:
        generate.generate(seed, out, fixed=fixed, proto=proto, db=db)
    return out


def _files(directory):
    root = Path(directory)
    return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}


def _text(path):
    return Path(path).read_bytes().decode("utf-8", "replace")


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _pin_key(proto, seed):
    if proto == "mixed":
        return "mixed-grpc" if support.mixed_data(seed) == "grpc" else "graphql"
    return proto


def _parse_pins(path):
    out, current = {}, None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\]+)", line)
        if m:
            current = m.group(1).lower()
            out[current] = {"version": m.group(2), "hashes": []}
        for h in re.findall(r"--hash=sha256:([0-9a-f]{64})", line):
            out[current]["hashes"].append(h)
    return out


# ---------------------------------------------------------------- unchanged output


def _reference_mismatches(tmp_path, db):
    refs = {
        "rest": _read_json("rest_reference.json"),
        "graphql": _read_json("graphql_reference.json"),
        "grpc": _read_json("grpc_reference.json"),
        "mixed": _read_json("mixed_reference.json"),
    }
    for proto, ref in refs.items():
        assert len(ref["trees"]) == 24, proto
    bad = []
    for seed in range(12):
        for fixed in (False, True):
            key = "%d:%s" % (seed, "fixed" if fixed else "vuln")
            for proto in PROTOS:
                out = _gen(tmp_path, seed, proto, db, fixed)
                if support.tree_hash(out) != refs[proto]["trees"][key]:
                    bad.append((proto, key))
                shutil.rmtree(out)
    return bad


def test_sqlite_output_matches_all_four_references(tmp_path):
    """Without --db, seeds 0..11 and both variants give trees equal to the recorded hashes of all four protocols."""
    assert _reference_mismatches(tmp_path, None) == []


def test_db_sqlite_output_matches_all_four_references(tmp_path):
    """With db='sqlite' the same trees are produced for all four protocols."""
    assert _reference_mismatches(tmp_path, "sqlite") == []


def test_existing_pins_and_base_image_unchanged():
    """The existing pins files, the base image file and the old lines of requirements-dev.txt keep their content."""
    rest, gql, grpc, mixed = (
        _read_json("rest_reference.json"), _read_json("graphql_reference.json"),
        _read_json("grpc_reference.json"), _read_json("mixed_reference.json"),
    )
    assert _sha(PINS / "app-requirements.txt") == rest["rest_pins_sha256"]
    assert _sha(PINS / "app-requirements-graphql.txt") == gql["graphql_pins_sha256"]
    assert _sha(PINS / "app-requirements-grpc.txt") == grpc["grpc_pins_sha256"]
    assert _sha(PINS / "app-requirements-mixed-grpc.txt") == mixed["mixed_grpc_pins_sha256"]
    assert _sha(PINS / "base-image.txt") == rest["base_image_sha256"]
    lines = (support.REPO / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
    assert [ln for ln in lines if ln in REQUIREMENTS_DEV_BASE] == REQUIREMENTS_DEV_BASE


@pytest.mark.parametrize("proto", PROTOS)
def test_two_generations_are_byte_identical_for_both_engines(tmp_path, proto):
    """The same arguments give identical trees, in another process with another hash seed and time zone."""
    for db in ("sqlite", "postgres"):
        first = _gen(tmp_path, 5, proto, db)
        other = tmp_path / ("again-%s" % db)
        env = dict(os.environ, PYTHONHASHSEED="7", TZ="Asia/Tokyo")
        res = support.run_cli("new", "--seed", "5", "--out", other, "--proto", proto, "--db", db, env=env)
        assert res.returncode == 0, res.stderr[-300:]
        assert support.tree_hash(first) == support.tree_hash(other), (proto, db)


# ---------------------------------------------------------------- manifest and engine marker


def test_manifest_is_identical_for_both_engines_and_has_no_database_words(tmp_path):
    """manifest.json and seed_data.json are the same bytes for both engines; the postgres tree adds only compose.yaml."""
    for proto, seed in CASES:
        for fixed in (False, True):
            lite = _gen(tmp_path, seed, proto, "sqlite", fixed)
            pg = _gen(tmp_path, seed, proto, "postgres", fixed)
            tag = (proto, seed, fixed)
            assert (lite / "manifest.json").read_bytes() == (pg / "manifest.json").read_bytes(), tag
            assert (lite / "app" / "seed_data.json").read_bytes() == (pg / "app" / "seed_data.json").read_bytes(), tag
            assert set(_files(pg)) == set(_files(lite)) | {"app/compose.yaml"}, tag
            text = _text(pg / "manifest.json").lower()
            for word in ("postgres", "psycopg", "compose", "app_database_url", "apigen_app", "sqlite"):
                assert word not in text, (tag, word)


def test_tree_engine_reads_only_the_compose_file(tmp_path):
    """tree_engine tells the engine from the presence of app/compose.yaml and nothing else."""
    from apigen.checker import tree_engine

    for proto, seed in CASES[::3]:
        lite = _gen(tmp_path, seed, proto, "sqlite")
        pg = _gen(tmp_path, seed, proto, "postgres")
        assert tree_engine(lite) == "sqlite" and tree_engine(str(pg)) == "postgres", (proto, seed)
        (lite / "app" / "compose.yaml").write_text("", encoding="utf-8")
        assert tree_engine(lite) == "postgres"
        (pg / "app" / "compose.yaml").unlink()
        assert tree_engine(pg) == "sqlite"


# ---------------------------------------------------------------- tree content


def test_postgres_tree_content_and_difference_from_the_sqlite_tree(tmp_path):
    """The address comes from APP_DATABASE_URL only; no SQLite module, no data directory variable."""
    for proto, seed in CASES:
        lite = _gen(tmp_path, seed, proto, "sqlite")
        pg = _gen(tmp_path, seed, proto, "postgres")
        tag = (proto, seed)
        files = _files(pg)
        for rel, path in files.items():
            body = _text(path)
            assert "APP_DATA_DIR" not in body, (tag, rel)
            if rel.startswith("app/") and rel != "app/compose.yaml":
                assert "APP_DATABASE_URL" not in body or rel == "app/main.py", (tag, rel)
        main = _text(pg / "app" / "main.py")
        assert "APP_DATABASE_URL" in main, tag
        assert not re.search(r"^\s*(import|from)\s+sqlite3\b", main, re.M), tag
        assert re.search(r"^\s*(import|from)\s+psycopg\b", main, re.M), tag
        assert not re.search(r"^\s*ENV\b", _text(pg / "app" / "Dockerfile"), re.M), tag
        assert main != _text(lite / "app" / "main.py"), tag
        pg_lines = {ln.strip() for ln in main.splitlines()}
        for ln in _text(lite / "app" / "main.py").splitlines():
            m = re.match(r"^\s*(?:async\s+)?def\s+(\w+)", ln)
            if m and m.group(1) not in LAYER_FUNCTIONS:
                assert ln.strip() in pg_lines, (tag, ln)
        key = _pin_key(proto, seed)
        assert (pg / "app" / "requirements.txt").read_bytes() == (PINS / NEW_PINS[key]).read_bytes(), tag


@pytest.mark.parametrize("key", sorted(NEW_PINS))
def test_new_pins_files_are_exact_with_hashes_and_the_driver(key):
    """Every line is name==version with hashes; the old set plus the two driver packages, nothing else changed."""
    new_path = PINS / NEW_PINS[key]
    assert new_path.is_file(), NEW_PINS[key]
    lines = new_path.read_text(encoding="utf-8").splitlines()
    head = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9._+!-]* \\$")
    hash_line = re.compile(r"^    --hash=sha256:[0-9a-f]{64}( \\)?$")
    for ln in lines:
        assert head.match(ln) or hash_line.match(ln), repr(ln)
    new, old = _parse_pins(new_path), _parse_pins(PINS / OLD_PINS[key])
    assert set(new) == set(old) | set(DRIVER), (key, sorted(set(new) ^ (set(old) | set(DRIVER))))
    for name, entry in new.items():
        assert entry["hashes"] and len(set(entry["hashes"])) == len(entry["hashes"]), (key, name)
        if name in old:
            assert entry["version"] == old[name]["version"], (key, name)
        if old.get(name, {}).get("hashes"):
            assert entry["hashes"] == old[name]["hashes"], (key, name)
    for name, version in DRIVER.items():
        assert new[name]["version"] == version, (key, name)
    assert lines[-1].endswith("--hash=sha256:" + new[next(reversed(new))]["hashes"][-1])


def test_requirements_dev_gets_the_driver_lines():
    lines = (support.REPO / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
    assert "psycopg==3.3.11" in lines and "psycopg-binary==3.3.11" in lines


def test_postgres_image_pin_is_one_digest_line_next_to_the_base_image():
    path = PINS / "postgres-image.txt"
    assert path.is_file()
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert lines == [POSTGRES_IMAGE]
    assert (PINS / "base-image.txt").is_file()


def test_no_manifest_class_or_leak_words_in_any_postgres_app_file(tmp_path):
    """No word of the manifest classes or of the leak list, and no unfinished-work marker, in any file under app/."""
    extra = support.extra_denylist()
    for proto, seed in CASES:
        for fixed in (False, True):
            pg = _gen(tmp_path, seed, proto, "postgres", fixed)
            for rel, path in _files(pg / "app").items():
                body = _text(path)
                assert not support.LEAK_RE.search(body), (proto, seed, rel, support.LEAK_RE.search(body).group(0))
                assert not CLASS_WORDS.search(body), (proto, seed, rel)
                assert "TODO" not in body
                for word in support.DENYLIST5 + tuple(extra):
                    assert word not in body.lower(), (proto, seed, rel, word)


# ---------------------------------------------------------------- compose file and password


def _compose(root):
    return _text(Path(root) / "app" / "compose.yaml")


def _services(text):
    lines = text.splitlines()
    out, cur, indent, inside = {}, None, None, False
    for ln in lines:
        if re.match(r"^services:\s*$", ln):
            inside = True
            continue
        if not inside:
            continue
        if ln.strip() and not ln.startswith(" "):
            break
        if not ln.strip():
            continue
        if indent is None:
            indent = len(ln) - len(ln.lstrip())
        m = re.match(r"^(\s*)([A-Za-z0-9_-]+):\s*$", ln)
        if m and len(m.group(1)) == indent:
            cur = m.group(2)
            out[cur] = []
        elif cur is not None:
            out[cur].append(ln)
    return {k: "\n".join(v) for k, v in out.items()}


def _password(text):
    m = re.search(r"://[^:@/\s]+:([^@\s]+)@postgres", text)
    assert m, "no database URL with a password for host postgres"
    return m.group(1)


def _ports(block):
    lines, out, inside, indent = block.splitlines(), [], False, None
    for ln in lines:
        if re.match(r"^\s+ports:\s*$", ln):
            inside, indent = True, len(ln) - len(ln.lstrip())
            continue
        if inside:
            if ln.strip() and (len(ln) - len(ln.lstrip())) <= indent:
                break
            m = re.match(r"^\s*-\s*[\"']?([^\"'\s]+)[\"']?\s*$", ln)
            if m:
                out.append(m.group(1))
    return out


def test_compose_file_structure(tmp_path):
    """Services, health check, ordering, no ports on the database, loopback-only application ports, memory-backed data."""
    pin = (PINS / "postgres-image.txt").read_text(encoding="utf-8").strip()
    for proto, seed in CASES:
        pg = _gen(tmp_path, seed, proto, "postgres")
        text = _compose(pg)
        tag = (proto, seed)
        services = _services(text)
        assert set(services) == {"postgres", "app"}, (tag, sorted(services))
        db, app = services["postgres"], services["app"]
        assert re.search(r"^\s+image:\s*[\"']?%s[\"']?\s*$" % re.escape(pin), db, re.M), tag
        assert re.search(r"^\s+healthcheck:", db, re.M) and "pg_isready" in db, tag
        assert not re.search(r"^\s+(ports|expose):", db, re.M), tag
        assert "tmpfs" in db, tag
        assert re.search(r"^\s+build:\s*\.\s*$", app, re.M), tag
        assert re.search(r"^\s+depends_on:", app, re.M), tag
        assert re.search(r"^\s+postgres:\s*$", app, re.M) and re.search(r"condition:\s*service_healthy", app), tag
        assert re.search(r"APP_DATABASE_URL\W+\s*[\"']?postgres(?:ql)?://[^\s@\"']+@postgres:5432/\S+", app), tag
        want = {"127.0.0.1::8000"}
        if _pin_key(proto, seed) == "mixed-grpc":
            want.add("127.0.0.1::50051")
        assert set(_ports(app)) == want and len(_ports(app)) == len(want), (tag, _ports(app))
        assert "0.0.0.0" not in text, tag
        assert not re.search(r"(^|[\s\"'-])5432:\d", text), tag
        assert "APP_DATA_DIR" not in text


def test_password_is_derived_from_the_seed_and_stays_in_the_compose_file(tmp_path):
    """Same text for both variants and every generation; characters, length; found in compose.yaml only."""
    seen = {}
    for seed in range(10):
        proto = PROTOS[seed % 4]
        texts = []
        for fixed in (False, True):
            texts.append(_password(_compose(_gen(tmp_path, seed, proto, "postgres", fixed))))
        again = tmp_path / ("again%d" % seed)
        res = support.run_cli("new", "--seed", str(seed), "--out", again, "--proto", proto, "--db", "postgres")
        assert res.returncode == 0, res.stderr[-300:]
        texts.append(_password(_compose(again)))
        assert len(set(texts)) == 1, (seed, texts)
        pw = texts[0]
        assert re.fullmatch(r"[a-z0-9-]{16,40}", pw), (seed, pw)
        seen[seed] = pw
        for rel, path in _files(again).items():
            if rel != "app/compose.yaml":
                assert pw not in _text(path), (seed, rel)
        assert pw in _text(again / "app" / "compose.yaml")
        assert len(re.findall(r"POSTGRES_PASSWORD", _text(again / "app" / "compose.yaml"))) <= 1
    assert len(set(seen.values())) == len(seen), seen


def test_password_has_no_leak_or_denylist_word_for_500_seeds(tmp_path):
    """Seeds 0..499: allowed characters and length, no leak word, no denylist word, same text on a repeat."""
    extra = tuple(support.extra_denylist())
    words = tuple(support.DENYLIST5) + extra
    for seed in range(500):
        first = _gen(tmp_path, seed, "rest", "postgres")
        pw = _password(_compose(first))
        shutil.rmtree(first)
        assert re.fullmatch(r"[a-z0-9-]{16,40}", pw), (seed, pw)
        found = support.LEAK_RE.search(pw)
        assert not found, (seed, found.group(0))
        for word in words:
            assert word not in pw.lower(), (seed, word)
        second = _gen(tmp_path, seed, "rest", "postgres")
        again = _password(_compose(second))
        shutil.rmtree(second)
        assert again == pw, seed


def _scan(exe, tree, report):
    """The findings of the secret scanner over a tree as (file, rule, line); a scanner error is a failure."""
    res = subprocess.run(
        [exe, "dir", str(tree), "--no-banner", "--redact", "--exit-code", "0",
         "--report-format", "json", "--report-path", str(report)],
        cwd=str(report.parent), capture_output=True, text=True, timeout=120,
    )
    assert res.returncode == 0, (res.stdout[-400:], res.stderr[-400:])
    root = Path(tree).resolve()
    return sorted(
        (Path(f["File"]).resolve().relative_to(root).as_posix(), f["RuleID"], f["StartLine"])
        for f in json.loads(report.read_text(encoding="utf-8"))
    )


def test_compose_tree_passes_the_secret_scanner_with_default_rules(tmp_path):
    """The PostgreSQL variant gives the secret scanner nothing new: the only findings in a generated tree are the
    made-up user keys of app/seed_data.json, the same ones as in the SQLite tree. No exception file anywhere in
    the repository. A key copied into compose.yaml is found, so the scan does read that file."""
    exe = shutil.which("gitleaks")
    if exe is None:
        if os.environ.get("CI"):
            pytest.fail("gitleaks is not installed but CI is set: the secret scanner check must run in CI")
        pytest.skip("gitleaks is not installed (set up the scanner to run this check)")
    for rel in (".gitleaks.toml", ".gitleaksignore", ".gitleaks.baseline"):
        assert not (support.REPO / rel).exists(), rel
    stray = [p for p in support.REPO.rglob(".gitleaks*") if ".git" not in p.relative_to(support.REPO).parts[:1]]
    assert stray == [], stray
    report = tmp_path / "report.json"
    planted = 0
    for proto, seed in CASES[::2]:
        lite = _gen(tmp_path, seed, proto, "sqlite")
        pg = _gen(tmp_path, seed, proto, "postgres")
        found = _scan(exe, pg, report)
        assert {f[0] for f in found} <= {"app/seed_data.json"}, (proto, seed, found)
        assert found == _scan(exe, lite, report), (proto, seed)
        if found:
            line = (pg / "app" / "seed_data.json").read_text(encoding="utf-8").splitlines()[found[0][2] - 1]
            compose = pg / "app" / "compose.yaml"
            compose.write_text(compose.read_text(encoding="utf-8") + "# " + line.strip() + "\n", encoding="utf-8")
            assert "app/compose.yaml" in {f[0] for f in _scan(exe, pg, report)}, (proto, seed)
            planted += 1
    assert planted, "no tree had a finding to copy into compose.yaml"
