import base64
import hashlib
import hmac
import json
import re
import tempfile
import time
from pathlib import Path

import support

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _concretises(template, path):
    rx = re.sub(r"\\\{[^}]*\\\}", r"[^/]+", re.escape(template))
    return re.fullmatch(rx, path) is not None


def _rows(body):
    if isinstance(body, list):
        return body
    if isinstance(body, dict):
        lists = [v for v in body.values() if isinstance(v, list)]
        if len(lists) == 1:
            return lists[0]
    return None


def _resolve(spec, schema, depth=0):
    if not isinstance(schema, dict) or depth > 8:
        return {}
    if "$ref" in schema:
        name = schema["$ref"].split("/")[-1]
        return _resolve(spec, spec.get("components", {}).get("schemas", {}).get(name, {}), depth + 1)
    return schema


def _schema_keys(spec, schema, depth=0):
    schema = _resolve(spec, schema, depth)
    keys = set(schema.get("properties", {}))
    for part in ("anyOf", "allOf", "oneOf"):
        for sub in schema.get(part, []):
            keys |= _schema_keys(spec, sub, depth + 1)
    if "items" in schema:
        keys |= _schema_keys(spec, schema["items"], depth + 1)
    return keys


def _spec_item(spec, path):
    for key, val in spec.get("paths", {}).items():
        if _norm(key) == _norm(path):
            return val
    return None


def _norm(path):
    return re.sub(r"\{[^}]*\}", "{}", path)


def _fill(path, value):
    return re.sub(r"\{[^}]*\}", str(value), path)


def _generate(seed, root, fixed=False):
    out = Path(root) / ("fixed" if fixed else "vuln")
    res = support.gen(seed, out, fixed=fixed)
    assert res.returncode == 0, (
        f"seed {seed} fixed={fixed}: generation failed rc={res.returncode} stderr={res.stderr[-500:]}"
    )
    return out, support.read_manifest(out)


def _collect(fn, seeds):
    def wrapped(seed):
        try:
            return fn(seed)
        except BaseException as e:
            return [f"seed {seed}: {type(e).__name__}: {e}"]

    results = support.run_parallel(wrapped, list(seeds), workers=4)
    return [msg for sub in results for msg in sub]


def _tokens(base, manifest):
    return {u["username"]: support.login(base, manifest, u["username"]) for u in manifest["users"]}


def _route_of(manifest, bug):
    for r in manifest["routes"]:
        if r["method"] == bug["method"] and r["path"] == bug["route"]:
            return r
    return None


def _create_body(spec, path, owner_field):
    item = None
    for key, val in spec.get("paths", {}).items():
        if _norm(key) == _norm(path):
            item = val
            break
    assert item is not None and "post" in item, f"no POST in openapi for {path}"
    schema = item["post"]["requestBody"]["content"]["application/json"]["schema"]
    if "$ref" in schema:
        schema = spec["components"]["schemas"][schema["$ref"].split("/")[-1]]
    body = {}
    for name, ps in schema.get("properties", {}).items():
        if name in (owner_field, "id"):
            continue
        t = ps.get("type")
        if t is None and "anyOf" in ps:
            t = next((x.get("type") for x in ps["anyOf"] if x.get("type") != "null"), None)
        body[name] = 1 if t == "integer" else "sample"
    return body


# ---------------------------------------------------------------- AC10


def _ac10_seed(seed):
    errs = []
    with tempfile.TemporaryDirectory() as root:
        out, m = _generate(seed, root)
        with support.AppProc(out / "app", Path(root) / "data") as app:
            base = app.base
            if not app.started_in < 30:
                errs.append(f"seed {seed}: start took {app.started_in}")
            st, body = support.http("GET", base + "/health")
            if (st, body) != (200, {"status": "ok"}):
                errs.append(f"seed {seed}: health {st} {body}")

            st, spec = support.http("GET", base + "/openapi.json")
            if st != 200 or not isinstance(spec, dict):
                errs.append(f"seed {seed}: openapi {st}")
            else:
                got = {
                    (meth.upper(), _norm(p))
                    for p, item in spec.get("paths", {}).items()
                    for meth in item
                    if meth in HTTP_METHODS
                }
                got.discard(("GET", "/health"))
                want = {(r["method"].upper(), _norm(r["path"])) for r in m["routes"]}
                want.discard(("GET", "/health"))
                if got != want:
                    errs.append(
                        f"seed {seed}: openapi extra={sorted(got - want)} missing={sorted(want - got)}"
                    )

            nm = support.names(m)
            me_path = next(r["path"] for r in m["routes"] if r["kind"] == "me_get")
            bad_token = "invalid.token.value" if m["auth"]["scheme"] == "jwt" else "wrong-key-value"
            for u in m["users"]:
                tok = support.login(base, m, u["username"])
                hdr = support.auth_headers(m, tok)
                st, body = support.http("GET", base + me_path, headers=hdr)
                if st != 200:
                    errs.append(f"seed {seed}: me {u['username']} -> {st}")
                elif not isinstance(body, dict) or body.get(nm["role_field"]) != u["role"]:
                    errs.append(f"seed {seed}: me role {u['username']} body={body}")
                st, _ = support.http("GET", base + me_path)
                if st != 401:
                    errs.append(f"seed {seed}: me without credentials -> {st}")
                st, _ = support.http(
                    "GET", base + me_path, headers=support.auth_headers(m, bad_token)
                )
                if st != 401:
                    errs.append(f"seed {seed}: me wrong token -> {st}")
                st, _ = support.http(
                    "POST",
                    base + m["auth"]["login_path"],
                    json={
                        nm["login_user_field"]: u["username"],
                        nm["login_password_field"]: u["password"] + "-wrong",
                    },
                )
                if st != 401:
                    errs.append(f"seed {seed}: bad password -> {st}")
            adm = support.admin_user(m)
            tok = support.login(base, m, adm["username"])
            st, body = support.http("GET", base + me_path, headers=support.auth_headers(m, tok))
            if st != 200 or not isinstance(body, dict) or body.get(nm["role_field"]) != nm["admin_role"]:
                errs.append(f"seed {seed}: admin role {st} {body}")

            if m["auth"]["scheme"] == "jwt":
                regs = support.regular_users(m)
                real = support.login(base, m, regs[0]["username"])
                parts = real.split(".")
                if len(parts) != 3:
                    errs.append(f"seed {seed}: jwt token has {len(parts)} parts")
                else:
                    h, p, sg = parts
                    payload = json.loads(_unb64(p))
                    if "sub" not in payload or "exp" not in payload:
                        errs.append(f"seed {seed}: jwt payload lacks sub/exp: {payload}")
                    else:
                        adm_sub = adm["id"] if isinstance(payload["sub"], int) else str(adm["id"])
                        evil = _b64(json.dumps(dict(payload, sub=adm_sub)).encode())
                        none_hdr = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
                        forged = {
                            "alg_none_self_empty_sig": f"{none_hdr}.{p}.",
                            "alg_none_admin_empty_sig": f"{none_hdr}.{evil}.",
                            "alg_none_admin_orig_sig": f"{none_hdr}.{evil}.{sg}",
                            "tampered_payload_orig_sig": f"{h}.{evil}.{sg}",
                        }
                        for name, tok in forged.items():
                            st, _ = support.http(
                                "GET", base + me_path, headers=support.auth_headers(m, tok)
                            )
                            if st != 401:
                                errs.append(f"seed {seed}: forged jwt {name} -> {st}")
                        st, _ = support.http(
                            "GET", base + me_path, headers=support.auth_headers(m, real)
                        )
                        if st != 200:
                            errs.append(f"seed {seed}: genuine jwt rejected -> {st}")
                        hexkey = hashlib.sha256(f"jwtkey:{seed}".encode()).hexdigest()
                        candidates = [
                            hexkey.encode("ascii"),
                            hashlib.sha256(f"jwtkey:{seed}".encode()).digest(),
                        ]

                        def _sign(key, signing_input):
                            return _b64(hmac.new(key, signing_input.encode("ascii"), hashlib.sha256).digest())

                        matched = [k for k in candidates if _sign(k, f"{h}.{p}") == sg]
                        if len(matched) != 1:
                            errs.append(
                                f"seed {seed}: jwt signature matches {len(matched)} key candidates, want exactly 1"
                            )
                        else:
                            exp_p = _b64(
                                json.dumps(dict(payload, exp=int(time.time()) - 3600)).encode()
                            )
                            expired = f"{h}.{exp_p}.{_sign(matched[0], f'{h}.{exp_p}')}"
                            st, _ = support.http(
                                "GET", base + me_path, headers=support.auth_headers(m, expired)
                            )
                            if st != 401:
                                errs.append(f"seed {seed}: expired jwt -> {st}")
    return errs


def test_ac10_runtime_contract_seeds_0_7():
    """AC10 runtime: health, openapi == manifest routes, login/me auth behaviour for seeds 0..7."""
    errs = _collect(_ac10_seed, range(8))
    assert not errs, "\n".join(errs)


# ---------------------------------------------------------------- AC11


def _ac11_seed(seed):
    errs = []
    with tempfile.TemporaryDirectory() as root:
        out, m = _generate(seed, root)
        nm = support.names(m)
        classes = {b["class"]: b for b in m["bugs"]}
        regs = support.regular_users(m)
        u1, u2 = regs[0], regs[1]
        objs = m["seed_objects"]
        with support.AppProc(out / "app", Path(root) / "data") as app:
            base = app.base
            toks = _tokens(base, m)
            h1 = support.auth_headers(m, toks[u1["username"]])
            h2 = support.auth_headers(m, toks[u2["username"]])
            st, spec = support.http("GET", base + "/openapi.json")
            assert st == 200 and isinstance(spec, dict), f"openapi {st}"

            def planted(cls):
                b = classes.get(cls)
                return (b["method"], b["route"]) if b else None

            if "bola" in classes:
                bug_route = _route_of(m, classes["bola"])
                res = bug_route["resource"] if bug_route else None
                sibs = [
                    r for r in m["routes"]
                    if r["kind"] == "get" and r["resource"] != res
                ]
                if not sibs:
                    errs.append(f"seed {seed}: bola has no sibling get route")
                for r in sibs:
                    target = [
                        o for o in objs
                        if o["resource"] == r["resource"] and o["owner_id"] == u2["id"]
                    ]
                    if not target:
                        errs.append(f"seed {seed}: no u2 object for {r['resource']}")
                        continue
                    st, _ = support.http(
                        "GET", base + _fill(r["path"], target[0]["id"]), headers=h1
                    )
                    if st not in (403, 404):
                        errs.append(f"seed {seed}: bola sibling {r['path']} -> {st}")

            if "bfla" in classes:
                p = planted("bfla")
                sibs = [
                    r for r in m["routes"]
                    if r["kind"] == "admin" and (r["method"], r["path"]) != p
                ]
                if not sibs:
                    errs.append(f"seed {seed}: bfla has no sibling admin route")
                for r in sibs:
                    st, _ = support.http(r["method"], base + _fill(r["path"], 1), headers=h2)
                    if st != 403:
                        errs.append(f"seed {seed}: bfla sibling {r['method']} {r['path']} -> {st}")

            if "mass_assignment" in classes:
                p = planted("mass_assignment")
                sibs = [
                    r for r in m["routes"]
                    if r["kind"] == "create" and (r["method"], r["path"]) != p
                ]
                if not sibs:
                    errs.append(f"seed {seed}: mass_assignment has no sibling create route")
                for r in sibs:
                    body = _create_body(spec, r["path"], nm["owner_field"])
                    body[nm["owner_field"]] = u2["id"]
                    st, resp = support.http("POST", base + r["path"], json=body, headers=h1)
                    if st not in (200, 201) or not isinstance(resp, dict):
                        errs.append(f"seed {seed}: create sibling {r['path']} -> {st} {resp}")
                    elif resp.get(nm["owner_field"]) != u1["id"]:
                        errs.append(
                            f"seed {seed}: create sibling {r['path']} owner={resp.get(nm['owner_field'])}"
                        )

            if "data_exposure" in classes:
                p = planted("data_exposure")
                sibs = [
                    r for r in m["routes"]
                    if r["kind"] == "get" and (r["method"], r["path"]) != p
                ]
                if not sibs:
                    errs.append(f"seed {seed}: data_exposure has no sibling get route")
                for r in sibs:
                    target = [
                        o for o in objs
                        if o["resource"] == r["resource"] and o["owner_id"] == u1["id"]
                    ]
                    if not target:
                        errs.append(f"seed {seed}: no u1 object for {r['resource']}")
                        continue
                    st, resp = support.http(
                        "GET", base + _fill(r["path"], target[0]["id"]), headers=h1
                    )
                    if st != 200 or not isinstance(resp, dict):
                        errs.append(f"seed {seed}: exposure sibling {r['path']} -> {st}")
                    elif nm["password_hash_field"] in resp or nm["internal_field"] in resp:
                        errs.append(f"seed {seed}: exposure sibling {r['path']} leaks key")

            if "no_rate_limit" not in classes:
                login_path = m["auth"]["login_path"]

                def bad(name):
                    st, _ = support.http(
                        "POST",
                        base + login_path,
                        json={nm["login_user_field"]: name, nm["login_password_field"]: "x"},
                    )
                    return st

                codes = [bad("nobody-probe") for _ in range(7)]
                if codes != [401] * 5 + [429, 429]:
                    errs.append(f"seed {seed}: limiter boundary wrong: {codes}")
                if bad("NOBODY-PROBE") != 401:
                    errs.append(f"seed {seed}: limiter is not case-sensitive on username")
                if bad("nobody-other") != 401:
                    errs.append(f"seed {seed}: other username locked by probe")
                real_bad = [bad(u1["username"]) for _ in range(5)]
                if real_bad != [401] * 5:
                    errs.append(f"seed {seed}: real user bad attempts 1..5: {real_bad}")
                st, body = support.http(
                    "POST",
                    base + login_path,
                    json={
                        nm["login_user_field"]: u2["username"],
                        nm["login_password_field"]: u2["password"],
                    },
                )
                if st != 200:
                    errs.append(f"seed {seed}: good login of a real user after failures -> {st}")
                if bad(u1["username"]) != 429:
                    errs.append(f"seed {seed}: 6th bad attempt on a real name not 429")

            adm = support.admin_user(m)
            ha = support.auth_headers(m, toks[adm["username"]])
            for r in (r for r in m["routes"] if r["kind"] == "list"):
                owned1 = {o["id"] for o in objs if o["resource"] == r["resource"] and o["owner_id"] == u1["id"]}
                every = {o["id"] for o in objs if o["resource"] == r["resource"]}
                for who, hdr, want in (("u1", h1, owned1), ("admin", ha, every)):
                    st, body = support.http("GET", base + r["path"], headers=hdr)
                    rows = _rows(body)
                    if st != 200 or rows is None:
                        errs.append(f"seed {seed}: list {r['path']} as {who} -> {st}")
                        continue
                    got = {x.get("id") for x in rows if isinstance(x, dict)}
                    if not want <= got:
                        errs.append(f"seed {seed}: list {r['path']} as {who} misses {sorted(want - got)}")
                    if who == "u1" and any(x.get(nm["owner_field"]) != u1["id"] for x in rows):
                        errs.append(f"seed {seed}: list {r['path']} shows foreign rows to u1")
                    if who == "admin":
                        owners = {x.get(nm["owner_field"]) for x in rows if isinstance(x, dict)}
                        if not {u1["id"], u2["id"]} <= owners:
                            errs.append(f"seed {seed}: admin list {r['path']} owners {owners}")

            for r in (r for r in m["routes"] if r["kind"] == "delete"):
                target = [
                    o for o in objs if o["resource"] == r["resource"] and o["owner_id"] == u2["id"]
                ]
                if not target:
                    errs.append(f"seed {seed}: no u2 object for delete {r['resource']}")
                    continue
                path = _fill(r["path"], target[0]["id"])
                st, _ = support.http("DELETE", base + path, headers=h1)
                if st not in (403, 404):
                    errs.append(f"seed {seed}: u1 deleting u2 object {path} -> {st}")
                getters = [
                    g for g in m["routes"] if g["kind"] == "get" and g["resource"] == r["resource"]
                ]
                if not getters:
                    errs.append(f"seed {seed}: no get route for {r['resource']}")
                    continue
                st, body = support.http(
                    "GET", base + _fill(getters[0]["path"], target[0]["id"]), headers=ha
                )
                if st != 200:
                    errs.append(f"seed {seed}: object {path} gone after foreign delete -> {st}")
    return errs


def test_ac11_siblings_really_correct_seeds_0_9():
    """AC11 sibling routes and login limiter stay correct in the vulnerable app, seeds 0..9."""
    errs = _collect(_ac11_seed, range(10))
    assert not errs, "\n".join(errs)


# ---------------------------------------------------------------- AC12


def _run_step(base, manifest, tokens, step):
    who = step.get("as")
    headers = support.auth_headers(manifest, tokens[who]) if who is not None else {}
    expect = step.get("expect") or {}
    for _ in range(int(step.get("repeat", 1) or 1)):
        status, body = support.http(
            step["method"], base + step["path"], json=step.get("json"), headers=headers
        )
        if status == 0:
            return False
        if "status_in" in expect and status not in expect["status_in"]:
            return False
        if "json_has_keys" in expect:
            if not isinstance(body, dict) or any(k not in body for k in expect["json_has_keys"]):
                return False
        if "json_eq" in expect:
            if not isinstance(body, dict):
                return False
            for k, v in expect["json_eq"].items():
                if k not in body or body[k] != v:
                    return False
    return True


def _ordered_bugs(manifest):
    bugs = list(manifest["bugs"])
    return [b for b in bugs if b["class"] != "no_rate_limit"] + [
        b for b in bugs if b["class"] == "no_rate_limit"
    ]


def _ac12_seed(seed):
    errs = []
    with tempfile.TemporaryDirectory() as root:
        vdir, vm = _generate(seed, root)
        fdir, fm = _generate(seed, root, fixed=True)
        with support.AppProc(vdir / "app", Path(root) / "vdata") as app:
            st, spec = support.http("GET", app.base + "/openapi.json")
            if st != 200 or not isinstance(spec, dict):
                errs.append(f"seed {seed}: openapi {st}")
                spec = {"paths": {}}
            for r in (r for r in vm["routes"] if r["kind"] == "create"):
                item = _spec_item(spec, r["path"])
                try:
                    schema = item["post"]["requestBody"]["content"]["application/json"]["schema"]
                except (TypeError, KeyError):
                    errs.append(f"seed {seed}: create {r['path']} lacks a JSON requestBody schema")
                    continue
                if not _schema_keys(spec, schema):
                    errs.append(f"seed {seed}: create {r['path']} requestBody has no properties")
            for b in vm["bugs"]:
                if b["class"] != "data_exposure":
                    continue
                leaked = {
                    k for s in b["repro"] for k in (s.get("expect") or {}).get("json_has_keys", [])
                }
                item = _spec_item(spec, b["route"]) or {}
                try:
                    schema = item[b["method"].lower()]["responses"]["200"]["content"][
                        "application/json"
                    ]["schema"]
                    hidden = _schema_keys(spec, schema)
                except (TypeError, KeyError):
                    hidden = set()
                if not leaked or leaked & hidden:
                    errs.append(
                        f"seed {seed}: openapi 200 schema of {b['route']} declares leaked {sorted(leaked & hidden)}"
                    )
            toks = _tokens(app.base, vm)
            for rnd in (1, 2):
                for b in _ordered_bugs(vm):
                    assert b["repro"], f"{b['id']} empty repro"
                    for i, step in enumerate(b["repro"]):
                        if not _run_step(app.base, vm, toks, step):
                            errs.append(
                                f"seed {seed}: vulnerable round {rnd} {b['id']} {b['class']} step {i} fails"
                            )
        with support.AppProc(fdir / "app", Path(root) / "fdata") as app:
            toks = _tokens(app.base, fm)
            for b in _ordered_bugs(fm):
                holds = [_run_step(app.base, fm, toks, s) for s in b["repro"]]
                if all(holds):
                    errs.append(f"seed {seed}: fixed app still satisfies all steps of {b['id']} {b['class']}")
            errs.extend(_ac12_legit(seed, app.base, fm, toks))
    return errs


def _ac12_legit(seed, base, fm, toks):
    errs = []
    nm = support.names(fm)
    regs = support.regular_users(fm)
    u1, u2, u3 = regs[0], regs[1], regs[2]
    adm = support.admin_user(fm)
    hdr = {u["username"]: support.auth_headers(fm, toks[u["username"]]) for u in fm["users"]}
    objs = fm["seed_objects"]
    order = [b for b in fm["bugs"] if b["class"] != "no_rate_limit"] + [
        b for b in fm["bugs"] if b["class"] == "no_rate_limit"
    ]
    for b in order:
        cls = b["class"]
        proving = [
            s for s in b["repro"]
            if s["method"] == b["method"] and _concretises(b["route"], s["path"])
        ]
        if not proving:
            errs.append(f"seed {seed}: {b['id']} has no proving step")
            continue
        step = proving[-1]
        route = next(r for r in fm["routes"] if (r["method"], r["path"]) == (b["method"], b["route"]))
        if cls == "bola":
            tgt = [o for o in objs if o["resource"] == route["resource"] and o["owner_id"] == u2["id"]]
            st, body = support.http(
                "GET", base + _fill(b["route"], tgt[0]["id"]), headers=hdr[u2["username"]]
            )
            if st != 200 or not isinstance(body, dict) or body.get(nm["owner_field"]) != u2["id"]:
                errs.append(f"seed {seed}: fixed bola owner access -> {st} {body}")
        elif cls == "bfla":
            st, _ = support.http(
                step["method"], base + step["path"], json=step.get("json"), headers=hdr[adm["username"]]
            )
            if not 200 <= st < 300:
                errs.append(f"seed {seed}: fixed bfla admin access -> {st}")
        elif cls == "data_exposure":
            leaked = set((step.get("expect") or {}).get("json_has_keys", []))
            st, body = support.http("GET", base + step["path"], headers=hdr[u1["username"]])
            if st != 200 or not isinstance(body, dict) or (leaked & set(body)):
                errs.append(f"seed {seed}: fixed data_exposure legit read -> {st} leaks={leaked & set(body or {})}")
        elif cls == "mass_assignment":
            if route["kind"] == "me_update":
                st, body = support.http(
                    "PATCH",
                    base + step["path"],
                    json={nm["role_field"]: nm["admin_role"]},
                    headers=hdr[u3["username"]],
                )
                if st != 200 or not isinstance(body, dict) or body.get(nm["role_field"]) != u3["role"]:
                    errs.append(f"seed {seed}: fixed me_update -> {st} {body}")
                me_get = next(r["path"] for r in fm["routes"] if r["kind"] == "me_get")
                st, body = support.http("GET", base + me_get, headers=hdr[u3["username"]])
                if st != 200 or not isinstance(body, dict) or body.get(nm["role_field"]) != u3["role"]:
                    errs.append(f"seed {seed}: fixed me_update did not persist role unchanged -> {st} {body}")
            else:
                st, body = support.http(
                    "POST", base + step["path"], json=step.get("json"), headers=hdr[u3["username"]]
                )
                if st not in (200, 201) or not isinstance(body, dict) or body.get(nm["owner_field"]) != u3["id"]:
                    errs.append(f"seed {seed}: fixed create -> {st} {body}")
        elif cls == "no_rate_limit":
            st, body = support.http(
                "POST",
                base + fm["auth"]["login_path"],
                json={
                    nm["login_user_field"]: u1["username"],
                    nm["login_password_field"]: u1["password"],
                },
            )
            if st != 200:
                errs.append(f"seed {seed}: fixed good login after probe -> {st}")
    return errs


def test_ac12_independent_repro_ground_truth_seeds_0_5():
    """AC12 in-test repro executor: vulnerable app proves every bug twice, fixed app refutes each."""
    errs = _collect(_ac12_seed, range(6))
    assert not errs, "\n".join(errs)
