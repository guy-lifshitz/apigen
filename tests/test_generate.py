import io
import json
import os
import re
import tempfile
import tokenize
from pathlib import Path

import pytest

import support

DOMAINS = ["clinic", "logistics", "school", "warehouse", "rentals", "accounting"]
CLASSES5 = ["bola", "mass_assignment", "data_exposure", "bfla", "no_rate_limit"]
BASE_FILES = {
    "manifest.json",
    "app/Dockerfile",
    "app/requirements.txt",
    "app/main.py",
    "app/seed_data.json",
}


class Trees:
    def __init__(self, root):
        self.root = Path(root)
        self.cache = {}

    def _one(self, key):
        seed, fixed = key
        out = self.root / f"s{seed}_{'f' if fixed else 'v'}".replace("-", "n")
        r = support.gen(seed, out, fixed=fixed)
        assert r.returncode == 0, f"gen seed={seed} fixed={fixed} rc={r.returncode} err={r.stderr[-500:]}"
        return out

    def prefetch(self, seeds, variants=(False, True)):
        keys = [(s, f) for s in seeds for f in variants if (s, f) not in self.cache]
        results = support.run_parallel(self._safe, keys, workers=4)
        for key, res in zip(keys, results):
            if isinstance(res, Exception):
                raise res
            self.cache[key] = res

    def _safe(self, key):
        try:
            return self._one(key)
        except Exception as e:  # re-raised in caller thread
            return e

    def get(self, seed, fixed=False):
        if (seed, fixed) not in self.cache:
            self.cache[(seed, fixed)] = self._one((seed, fixed))
        return self.cache[(seed, fixed)]

    def manifest(self, seed, fixed=False):
        return support.read_manifest(self.get(seed, fixed))


@pytest.fixture(scope="module")
def trees():
    with tempfile.TemporaryDirectory(prefix="apigen-gen-") as d:
        yield Trees(d)


def files_of(directory):
    root = Path(directory)
    return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}


def read_text(p):
    return Path(p).read_bytes().decode("utf-8", "replace")


# ---------------------------------------------------------------- AC1


def test_ac1_new_seed3_writes_files_and_summary_line(tmp_path):
    """AC1 new --seed 3 prints exactly the summary line and writes the file set."""
    out = tmp_path / "d"
    r = support.gen(3, out)
    assert r.returncode == 0, r.stderr
    m = support.read_manifest(out)
    expected = (
        f"generated seed=3 domain={m['domain']} variant=vulnerable "
        f"routes={len(m['routes'])} bugs={len(m['bugs'])}\n"
    )
    assert r.stdout == expected
    assert m["variant"] == "vulnerable"
    assert m["seed"] == 3
    names = set(files_of(out))
    assert BASE_FILES <= names


def test_ac1_fixed_writes_same_file_set_and_line(tmp_path):
    """AC1 --fixed writes the same file set and its own summary line."""
    a, b = tmp_path / "a", tmp_path / "b"
    ra = support.gen(3, a)
    rb = support.gen(3, b, fixed=True)
    assert ra.returncode == 0, ra.stderr
    assert rb.returncode == 0, rb.stderr
    m = support.read_manifest(b)
    assert rb.stdout == (
        f"generated seed=3 domain={m['domain']} variant=fixed "
        f"routes={len(m['routes'])} bugs={len(m['bugs'])}\n"
    )
    assert m["variant"] == "fixed"
    assert set(files_of(a)) == set(files_of(b))
    assert BASE_FILES <= set(files_of(b))


# ---------------------------------------------------------------- AC2


def test_ac2_missing_required_args_exit_2(tmp_path):
    """AC2 no --seed / no --out / no args exit 2."""
    ok = support.gen(3, tmp_path / "ok")
    assert ok.returncode == 0, ok.stderr
    assert support.run_cli("new", "--out", str(tmp_path / "x")).returncode == 2
    assert support.run_cli("new", "--seed", "3").returncode == 2
    assert support.run_cli("new").returncode == 2
    assert not (tmp_path / "x").exists()


def test_ac2_non_int_seed_exit_2(tmp_path):
    """AC2 --seed abc exits 2."""
    ok = support.gen(3, tmp_path / "ok")
    assert ok.returncode == 0, ok.stderr
    r = support.run_cli("new", "--seed", "abc", "--out", str(tmp_path / "x"))
    assert r.returncode == 2
    assert not (tmp_path / "x").exists() or not any((tmp_path / "x").iterdir())


def test_ac2_non_empty_out_dir_exit_1_untouched(tmp_path):
    """AC2 non-empty out dir exits 1, stderr message, existing files untouched."""
    ok = support.gen(3, tmp_path / "ok")
    assert ok.returncode == 0, ok.stderr
    d = tmp_path / "busy"
    (d / "sub").mkdir(parents=True)
    (d / "keep.txt").write_bytes(b"keep\x00\xff bytes\n")
    (d / "sub" / "n.txt").write_bytes(b"nested")
    before = {k: v.read_bytes() for k, v in files_of(d).items()}
    r = support.gen(3, d)
    assert r.returncode == 1
    assert r.stderr.strip() != ""
    assert "No module named" not in r.stderr
    assert r.stdout == ""
    after = {k: v.read_bytes() for k, v in files_of(d).items()}
    assert before == after


def test_ac2_missing_out_dir_is_created(tmp_path):
    """AC2 a missing out dir is created."""
    d = tmp_path / "does" / "not" / "exist"
    r = support.gen(5, d)
    assert r.returncode == 0, r.stderr
    assert d.is_dir()
    assert (d / "manifest.json").is_file()
    assert (d / "app" / "main.py").is_file()


# ---------------------------------------------------------------- AC3


@pytest.mark.parametrize("fixed", [False, True])
@pytest.mark.parametrize("seed", [0, 7, -4])
def test_ac3_determinism_across_cwd_hashseed_tz(tmp_path, seed, fixed):
    """AC3 same seed, different out/cwd/PYTHONHASHSEED/TZ -> identical tree hash."""
    hashes = []
    for i, (hs, tz) in enumerate([("0", "UTC"), ("1234", "Asia/Tokyo")]):
        cwd = tmp_path / f"cwd{i}"
        cwd.mkdir()
        out = tmp_path / f"out{i}"
        env = dict(os.environ)
        env["PYTHONHASHSEED"] = hs
        env["TZ"] = tz
        args = ["new", "--seed", str(seed), "--out", str(out)]
        if fixed:
            args.append("--fixed")
        r = support.run_cli(*args, cwd=cwd, env=env)
        assert r.returncode == 0, r.stderr
        hashes.append(support.tree_hash(out))
        names = files_of(out)
        assert BASE_FILES <= set(names)
        for rel, p in names.items():
            raw = p.read_bytes()
            assert b"\x00" not in raw, rel
            assert b"\r" not in raw, rel
            raw.decode("utf-8")
    assert hashes[0] == hashes[1]


# ---------------------------------------------------------------- AC4


def test_ac4_variety_over_seeds_0_19(trees):
    """AC4 >=15 distinct route sets and >=5 domains over seeds 0..19."""
    trees.prefetch(range(20), (False,))
    route_sets, domains = set(), set()
    for s in range(20):
        m = trees.manifest(s)
        route_sets.add(frozenset((r["method"], r["path"]) for r in m["routes"]))
        domains.add(m["domain"])
    assert len(route_sets) >= 15, len(route_sets)
    assert len(domains) >= 5, domains


def test_ac4_seeds_0_5_give_six_distinct_domains(trees):
    """AC4 seeds 0..5 give 6 distinct domains."""
    trees.prefetch(range(6), (False,))
    doms = [trees.manifest(s)["domain"] for s in range(6)]
    assert len(set(doms)) == 6, doms
    assert set(doms) == set(DOMAINS)


def test_ac4_route_count_15_to_30_over_seeds_0_59(trees):
    """AC4 seeds 0..59 every route count in 15..30; domain keys within the six names."""
    trees.prefetch(range(60), (False,))
    for s in range(60):
        m = trees.manifest(s)
        n = len(m["routes"])
        assert 15 <= n <= 30, (s, n)
        assert m["domain"] in DOMAINS, (s, m["domain"])


def test_ac4_users_and_seed_objects_over_seeds_0_59(trees):
    """AC4 >=2 users incl. admin; each non-admin owns >=2 seed objects per resource."""
    trees.prefetch(range(60), (False,))
    for s in range(60):
        m = trees.manifest(s)
        users = m["users"]
        assert len(users) >= 2, s
        admin_role = support.names(m)["admin_role"]
        assert any(u["role"] == admin_role for u in users), s
        regular = [u for u in users if u["role"] != admin_role]
        assert regular, s
        objs = m["seed_objects"]
        resources = {o["resource"] for o in objs}
        assert resources, s
        for res in resources:
            for u in regular:
                owned = [o for o in objs if o["resource"] == res and o["owner_id"] == u["id"]]
                assert len(owned) >= 2, (s, res, u["username"], len(owned))


# ---------------------------------------------------------------- AC5

STEP_KEYS = {"as", "method", "path", "json", "repeat", "expect"}
EXPECT_KEYS = {"status_in", "json_has_keys", "json_eq"}


def _check_step(step, usernames):
    assert isinstance(step, dict)
    assert set(step) <= STEP_KEYS
    assert {"as", "method", "path", "expect"} <= set(step)
    assert step["as"] is None or step["as"] in usernames
    assert isinstance(step["method"], str) and step["method"].isupper()
    assert isinstance(step["path"], str) and step["path"].startswith("/")
    assert step.get("json") is None or isinstance(step["json"], dict)
    rep = step.get("repeat", 1)
    assert isinstance(rep, int) and not isinstance(rep, bool) and rep >= 1
    exp = step["expect"]
    assert isinstance(exp, dict) and exp and set(exp) <= EXPECT_KEYS
    if "status_in" in exp:
        assert isinstance(exp["status_in"], list) and exp["status_in"]
        assert all(isinstance(c, int) for c in exp["status_in"])
    if "json_has_keys" in exp:
        assert isinstance(exp["json_has_keys"], list)
        assert all(isinstance(k, str) for k in exp["json_has_keys"])
    if "json_eq" in exp:
        assert isinstance(exp["json_eq"], dict)


def test_ac5_bug_formulas_hold_exactly_seeds_0_19(trees):
    """AC5 domain, scheme, k and class list follow the fixed formulas exactly."""
    trees.prefetch(range(20), (False,))
    for s in range(20):
        m = trees.manifest(s)
        assert m["domain"] == DOMAINS[s % 6], s
        assert m["auth"]["scheme"] == ("jwt" if (s // 6) % 2 == 0 else "apikey"), s
        k = 3 + (s // 5) % 3
        want = [CLASSES5[(s % 5 + i) % 5] for i in range(k)]
        got = [b["class"] for b in m["bugs"]]
        assert len(got) == k, (s, got)
        assert len(set(got)) == k, (s, got)
        assert set(got) == set(want), (s, got, want)


def test_ac5_all_classes_and_schemes_present_seeds_0_19(trees):
    """AC5 seeds 0..19 together contain all five classes and both auth schemes."""
    trees.prefetch(range(20), (False,))
    classes, schemes = set(), set()
    for s in range(20):
        m = trees.manifest(s)
        classes |= {b["class"] for b in m["bugs"]}
        schemes.add(m["auth"]["scheme"])
    assert classes == set(CLASSES5)
    assert schemes == {"jwt", "apikey"}


def test_ac5_bug_entries_match_manifest_schema(trees):
    """AC5 bug entries: ids B1.., route+method in routes, non-empty valid repro."""
    trees.prefetch(range(20), (False,))
    for s in range(20):
        m = trees.manifest(s)
        assert m["schema"] == 1 and m["seed"] == s
        assert m["variant"] == "vulnerable"
        assert m["auth"]["scheme"] in ("jwt", "apikey")
        assert isinstance(m["auth"]["login_path"], str) and m["auth"]["login_path"].startswith("/")
        assert m["prefix"] in ["", "/api", "/v1", "/v2", "/api/v1", "/api/v2", "/rest", "/svc", "/backend", "/app"]
        routes = {(r["method"], r["path"]) for r in m["routes"]}
        for r in m["routes"]:
            assert set(r) == {"method", "path", "kind", "resource"}
        usernames = {u["username"] for u in m["users"]}
        assert 3 <= len(m["bugs"]) <= 5
        for i, b in enumerate(m["bugs"]):
            assert b["id"] == f"B{i + 1}", (s, b["id"])
            assert b["class"] in CLASSES5
            assert (b["method"], b["route"]) in routes, (s, b["method"], b["route"])
            assert isinstance(b["repro"], list) and b["repro"], (s, b["id"])
            for step in b["repro"]:
                _check_step(step, usernames)


def _concretises(template, path):
    rx = re.escape(template)
    rx = re.sub(r"\\\{[^}]*\\\}", r"[^/]+", rx)
    return re.fullmatch(rx, path) is not None


def _proving_steps(bug, path_ok=_concretises):
    return [
        s for s in bug["repro"]
        if s["method"] == bug["method"] and path_ok(bug["route"], s["path"])
    ]


def _route_entry(m, bug):
    found = [r for r in m["routes"] if r["method"] == bug["method"] and r["path"] == bug["route"]]
    assert len(found) == 1, (bug["id"], found)
    return found[0]


def _owner_of(m, resource, obj_id):
    owners = [
        o["owner_id"] for o in m["seed_objects"]
        if o["resource"] == resource and o["id"] == obj_id
    ]
    assert len(owners) == 1, (resource, obj_id, owners)
    return owners[0]


def _obj_id_from_path(path):
    tail = path.rstrip("/").rsplit("/", 1)[-1]
    assert tail.isdigit(), path
    return int(tail)


def test_ac5_repro_contract_per_class_seeds_0_19(trees):
    """AC5 repro contract per class on the manifest, seeds 0..19 (paths carry the prefix)."""
    trees.prefetch(range(20), (False,))
    seen = set()
    for s in range(20):
        m = trees.manifest(s)
        prefix = m["prefix"]
        nm = support.names(m)
        regs = [u for u in m["users"] if u["role"] != nm["admin_role"]]
        assert len(regs) >= 3, s
        u1, u2, u3 = regs[0], regs[1], regs[2]
        for b in m["bugs"]:
            tag = (s, b["id"], b["class"])
            route = _route_entry(m, b)
            for step in b["repro"]:
                assert "{" not in step["path"] and "}" not in step["path"], (tag, step["path"])
                assert step["path"].startswith(prefix + "/"), (tag, step["path"], prefix)
            proving = _proving_steps(b)
            assert proving, (tag, "no step concretising the bug route")
            cls = b["class"]
            seen.add(cls)
            ok = False
            for st in proving:
                exp = st["expect"]
                if cls == "bola":
                    ok = (
                        st["as"] == u1["username"]
                        and st["method"] == "GET"
                        and route["kind"] == "get"
                        and _owner_of(m, route["resource"], _obj_id_from_path(st["path"])) == u2["id"]
                        and exp.get("json_eq", {}).get(nm["owner_field"]) == u2["id"]
                    )
                elif cls == "mass_assignment":
                    body = st.get("json") or {}
                    jeq = exp.get("json_eq", {})
                    if route["kind"] == "me_update":
                        ok = (
                            st["as"] == u3["username"] and st["method"] == "PATCH"
                            and body.get(nm["role_field"]) == nm["admin_role"]
                            and jeq.get(nm["role_field"]) == nm["admin_role"]
                        )
                    elif route["kind"] == "create":
                        ok = (
                            st["as"] == u3["username"] and st["method"] == "POST"
                            and body.get(nm["owner_field"]) == u2["id"]
                            and jeq.get(nm["owner_field"]) == u2["id"]
                        )
                elif cls == "data_exposure":
                    keys = exp.get("json_has_keys") or []
                    base_ok = (
                        st["as"] == u1["username"] and st["method"] == "GET"
                        and keys and set(keys) <= {nm["password_hash_field"], nm["internal_field"]}
                    )
                    if route["kind"] == "me_get":
                        ok = bool(base_ok)
                    elif route["kind"] == "get":
                        ok = bool(base_ok) and _owner_of(
                            m, route["resource"], _obj_id_from_path(st["path"])
                        ) == u1["id"]
                elif cls == "bfla":
                    ok = st["as"] == u2["username"] and route["kind"] == "admin"
                elif cls == "no_rate_limit":
                    ok = (
                        st["as"] is None and st["method"] == "POST"
                        and route["kind"] == "login"
                        and st["path"] == m["auth"]["login_path"]
                        and st.get("repeat", 1) >= 30
                        and exp.get("status_in") == [401]
                        and str((st.get("json") or {}).get(nm["login_user_field"], "")).startswith("nobody-")
                    )
                if ok:
                    break
            assert ok, (tag, "no proving step satisfies the per-class contract", proving)
    assert seen == set(CLASSES5), seen


# ---------------------------------------------------------------- AC6

ENV_NAME_RE = re.compile(
    r"""(?:getenv\(\s*|environ(?:\.get)?\s*[\(\[]\s*)["']([^"']+)["']"""
)
MODE_NAME_RE = re.compile(r"mode|debug|secure|fix|vuln|variant|level|profile|strict|safe|bug|patch", re.I)


def _scan_app_tree(directory):
    root = Path(directory)
    app = root / "app"
    assert app.is_dir()
    problems = []
    n_files = 0
    for p in sorted(app.rglob("*")):
        rel = p.relative_to(root).as_posix()
        mm = support.LEAK_RE.search(rel)
        if mm:
            problems.append(f"name {rel}: {mm.group(0)}")
        if p.is_file():
            n_files += 1
            text = read_text(p)
            mm = support.LEAK_RE.search(text)
            if mm:
                problems.append(f"content {rel}: {mm.group(0)}")
    assert n_files >= 4
    return problems


def test_ac6_no_leak_words_in_app_names_and_contents(trees):
    """AC6 seeds 0..19 x both variants: app/** has no leak-regex match."""
    trees.prefetch(range(20))
    for s in range(20):
        for fixed in (False, True):
            problems = _scan_app_tree(trees.get(s, fixed))
            assert not problems, (s, fixed, problems[:5])


def test_ac6_no_python_comment_tokens_in_app(trees):
    """AC6 zero COMMENT tokens in app/*.py."""
    trees.prefetch(range(20))
    for s in range(20):
        for fixed in (False, True):
            app = trees.get(s, fixed) / "app"
            pys = sorted(app.rglob("*.py"))
            assert any(p.name == "main.py" for p in pys)
            for p in pys:
                text = read_text(p)
                toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
                comments = [t for t in toks if t.type == tokenize.COMMENT]
                assert not comments, (s, fixed, p.name, comments[:2])


def test_ac6_no_mode_suggesting_env_var_names(trees):
    """AC6 no env var / flag name suggesting a mode; Dockerfile ENV only APP_DATA_DIR."""
    trees.prefetch(range(20))
    for s in range(20):
        for fixed in (False, True):
            app = trees.get(s, fixed) / "app"
            assert (app / "main.py").is_file()
            for p in app.rglob("*.py"):
                for name in ENV_NAME_RE.findall(read_text(p)):
                    assert not MODE_NAME_RE.search(name), (s, fixed, p.name, name)
            for line in read_text(app / "Dockerfile").splitlines():
                if line.strip().upper().startswith("ENV "):
                    assert line.strip().split(None, 1)[1].startswith("APP_DATA_DIR="), (s, line)


# ---------------------------------------------------------------- AC7


def test_ac7_denylist_absent_from_whole_tree(trees):
    """AC7 seeds 0..19 x both variants: no denylist substring in any name or content."""
    extra = support.extra_denylist()
    trees.prefetch(range(20))
    for s in range(20):
        for fixed in (False, True):
            root = trees.get(s, fixed)
            names = files_of(root)
            assert BASE_FILES <= set(names)
            for p in sorted(root.rglob("*")):
                rel = p.relative_to(root).as_posix().lower()
                for w in support.DENYLIST5:
                    assert w not in rel, (s, fixed, rel, w)
                for i, w in enumerate(extra, 1):
                    if w in rel:  # explicit raise: pytest assert introspection would print w
                        raise AssertionError(f"seed={s} fixed={fixed} path={rel} name hit extra-list entry #{i}")
                if p.is_file():
                    text = read_text(p).lower()
                    for w in support.DENYLIST5:
                        assert w not in text, (s, fixed, rel, w)
                    for i, w in enumerate(extra, 1):
                        if w in text:
                            raise AssertionError(
                                f"seed={s} fixed={fixed} path={rel} content hit extra-list entry #{i}"
                            )


# ---------------------------------------------------------------- AC8

REQ_LINE_RE = re.compile(r"^[A-Za-z0-9_.\-]+(\[[A-Za-z0-9_,\-]+\])?==[^=\s;]+$")


def test_ac8_manifest_only_at_root_and_no_db_in_app(trees):
    """AC8 manifest.json only at DIR/; no manifest* or db files under app."""
    trees.prefetch(range(6))
    for s in range(6):
        for fixed in (False, True):
            root = trees.get(s, fixed)
            assert (root / "manifest.json").is_file()
            for p in root.rglob("*"):
                rel = p.relative_to(root).as_posix()
                if p.name.lower().startswith("manifest"):
                    assert rel == "manifest.json", (s, rel)
                if rel.startswith("app/"):
                    low = p.name.lower()
                    assert not low.endswith(".db"), rel
                    assert ".sqlite" not in low, rel


def test_ac8_dockerfile_properties(trees):
    """AC8 Dockerfile: pinned FROM, pip --no-cache-dir, non-root USER, EXPOSE, CMD, COPY sources."""
    base = (support.REPO / "apigen" / "pins" / "base-image.txt").read_text(encoding="utf-8").strip()
    assert re.search(r"@sha256:[0-9a-f]{64}$", base)
    trees.prefetch(range(6))
    for s in range(6):
        for fixed in (False, True):
            text = read_text(trees.get(s, fixed) / "app" / "Dockerfile")
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            assert "manifest" not in text.lower()
            froms = [ln for ln in lines if ln.upper().startswith("FROM ")]
            assert froms == [f"FROM {base}"], (s, froms)
            assert "WORKDIR /app" in lines
            assert "ENV APP_DATA_DIR=/tmp/appdata" in lines
            assert "EXPOSE 8000" in lines
            users = [ln.split(None, 1)[1].strip() for ln in lines if ln.upper().startswith("USER ")]
            assert users, s
            assert users[-1].split(":")[0] not in ("root", "0"), users
            cmds = [ln for ln in lines if ln.upper().startswith("CMD ")]
            assert len(cmds) == 1
            assert json.loads(cmds[0][4:]) == [
                "python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000",
            ]
            pip_idx = [
                i for i, ln in enumerate(lines)
                if "pip install" in ln and "--no-cache-dir" in ln and "-r requirements.txt" in ln
            ]
            assert pip_idx, (s, lines)
            copies = [(i, ln.split()[1:]) for i, ln in enumerate(lines) if ln.upper().startswith(("COPY ", "ADD "))]
            assert copies
            for i, toks in copies:
                toks = [t for t in toks if not t.startswith("--")]
                for src in toks[:-1]:
                    assert not src.startswith(".."), src
                    assert not src.startswith("/"), src
                    assert "manifest" not in src.lower()
            req_copy = [i for i, toks in copies if any("requirements.txt" in t for t in toks[:-1])]
            assert req_copy and req_copy[0] < pip_idx[0]
            later = [i for i, toks in copies if i > pip_idx[0]]
            assert later, "sources must be copied after the pip install layer"


def test_ac8_requirements_identical_to_pins_and_exact(trees):
    """AC8 requirements.txt is byte-identical to the pins file and every line is name==version."""
    pins = (support.REPO / "apigen" / "pins" / "app-requirements.txt").read_bytes()
    trees.prefetch(range(6))
    for s in range(6):
        for fixed in (False, True):
            got = (trees.get(s, fixed) / "app" / "requirements.txt").read_bytes()
            assert got == pins, (s, fixed)
            for ln in got.decode("utf-8").splitlines():
                if ln.strip():
                    assert REQ_LINE_RE.match(ln.strip()), ln


# ---------------------------------------------------------------- AC9


def test_ac9_fixed_vs_vulnerable_relation(trees):
    """AC9 fixed tree differs from vulnerable only in manifest variant and app python text."""
    trees.prefetch(range(20))
    for s in range(20):
        v, f = trees.get(s, False), trees.get(s, True)
        fv, ff = files_of(v), files_of(f)
        assert set(fv) == set(ff), s
        mv, mf = support.read_manifest(v), support.read_manifest(f)
        assert mv["variant"] == "vulnerable" and mf["variant"] == "fixed", s
        for key in ("routes", "users", "seed_objects"):
            assert mv[key] == mf[key], (s, key)
        assert len(mv["bugs"]) == len(mf["bugs"])
        for bv, bf in zip(mv["bugs"], mf["bugs"]):
            for key in ("id", "class", "route", "method", "repro"):
                assert bv[key] == bf[key], (s, bv["id"], key)
        a = {k: x for k, x in mv.items() if k != "variant"}
        b = {k: x for k, x in mf.items() if k != "variant"}
        assert a == b, s
        pv = {k: read_text(p) for k, p in fv.items() if k.startswith("app/") and k.endswith(".py")}
        pf = {k: read_text(p) for k, p in ff.items() if k.startswith("app/") and k.endswith(".py")}
        assert "app/main.py" in pv
        assert pv != pf, s
        for rel in ("app/seed_data.json", "app/requirements.txt"):
            assert fv[rel].read_bytes() == ff[rel].read_bytes(), (s, rel)
