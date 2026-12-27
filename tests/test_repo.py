import json
import re

import support

WORKFLOWS = support.REPO / ".github" / "workflows"
CI = WORKFLOWS / "ci.yml"
CHECKOUT_SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
SETUP_PYTHON_SHA = "a26af69be951a213d495a4c3e4e4022e16d87065"
NAME_VER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9._+!-]*$")


def _ci_text():
    assert CI.is_file(), "ci.yml missing"
    return CI.read_text(encoding="utf-8")


def _top_block(text, key):
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(rf"^{re.escape(key)}:", line):
            block = []
            for nxt in lines[i + 1:]:
                if nxt.strip() and not nxt.startswith((" ", "\t", "#")):
                    break
                block.append(nxt)
            return block
    return None


def _jobs(text):
    block = _top_block(text, "jobs")
    assert block is not None, "no top-level jobs:"
    jobs = {}
    current = None
    for line in block:
        m = re.match(r"^  ([A-Za-z_][\w-]*):\s*$", line)
        if m:
            current = m.group(1)
            jobs[current] = []
        elif current is not None:
            jobs[current].append(line)
    return {k: "\n".join(v) for k, v in jobs.items()}


def test_ac17_single_workflow_file():
    """AC17 exactly one file in .github/workflows and it is ci.yml."""
    files = sorted(p.name for p in WORKFLOWS.iterdir()) if WORKFLOWS.is_dir() else []
    assert files == ["ci.yml"], files


def _steps(body):
    parts = re.split(r"^\s+- (?=name:|uses:|run:|id:|if:|with:)", body, flags=re.M)
    return parts[1:]


def test_ac17_three_jobs():
    """AC17 exactly 3 jobs: test, docker, secrets-scan."""
    jobs = _jobs(_ci_text())
    assert sorted(jobs) == ["docker", "secrets-scan", "test"], sorted(jobs)


def test_ac17_every_job_runs_on_portable_expression_and_has_timeout():
    """AC17 every job runs-on the fromJSON(vars.CI_RUNNER) expression and has timeout-minutes."""
    jobs = _jobs(_ci_text())
    assert jobs, "no jobs"
    expected = "${{ fromJSON(vars.CI_RUNNER || '\"ubuntu-latest\"') }}"
    for name, body in jobs.items():
        m = re.search(r"^\s+runs-on:\s*(.+?)\s*$", body, re.M)
        assert m, name
        val = m.group(1)
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'" and val[1:-1].startswith("${{"):
            val = val[1:-1]
        assert val == expected, (name, val)
        assert re.search(r"^\s+timeout-minutes:\s*\d+\s*$", body, re.M), name


def test_ac17_triggers_push_main_and_pull_request_only():
    """AC17 on: push branches [main] and pull_request only, no schedule/dispatch/pull_request_target."""
    text = _ci_text()
    block = _top_block(text, "on")
    assert block is not None, "no top-level on:"
    keys = {m.group(1) for line in block if (m := re.match(r"^  ([A-Za-z_]\w*):", line))}
    assert keys == {"push", "pull_request"}, keys
    assert re.search(r"branches:\s*\[\s*main\s*\]", "\n".join(block)), "push branches [main] missing"
    assert not re.search(r"\b(schedule|workflow_dispatch|pull_request_target)\b", text)


def test_ac17_permissions_contents_read():
    """AC17 top-level permissions: contents: read."""
    block = _top_block(_ci_text(), "permissions")
    assert block is not None, "no top-level permissions:"
    assert any(re.match(r"^\s+contents:\s*read\s*$", line) for line in block), block


def test_ac17_no_machine_specific_strings():
    """AC17 no brew, /opt/homebrew, /Users/, macos anywhere in ci.yml."""
    text = _ci_text().lower()
    for bad in ("brew", "/opt/homebrew", "/users/", "/home/", "macos"):
        assert bad not in text, bad


def test_ac17_every_uses_pinned_to_full_sha():
    """AC17 every uses: is pinned to @<40 hex>; checkout and setup-python use the named shas."""
    text = _ci_text()
    refs = re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", text, re.M)
    assert refs, "no uses: lines"
    for ref in refs:
        assert re.fullmatch(r"[^@\s]+@[0-9a-f]{40}", ref), ref
    checkout = [r for r in refs if r.startswith("actions/checkout@")]
    setup = [r for r in refs if r.startswith("actions/setup-python@")]
    assert checkout and setup, refs
    for r in checkout:
        assert r == f"actions/checkout@{CHECKOUT_SHA}", r
    for r in setup:
        assert r == f"actions/setup-python@{SETUP_PYTHON_SHA}", r


def test_ac17_job_commands():
    """AC17 test job runs pytest ignoring test_docker, docker job runs only test_docker."""
    jobs = _jobs(_ci_text())
    assert "pip install -r requirements-dev.txt" in jobs.get("test", "")
    assert re.search(r"pytest\b.*--ignore=tests/test_docker\.py", jobs.get("test", ""))
    assert "pip install -r requirements-dev.txt" in jobs.get("docker", "")
    assert "pytest tests/test_docker.py" in jobs.get("docker", "")


def test_ac17_secrets_scan_job():
    """AC17 secrets-scan: full history, denylist secret, gitleaks install+scan, fork-aware denylist steps."""
    body = _jobs(_ci_text()).get("secrets-scan", "")
    assert body, "no secrets-scan job"
    assert re.search(r"fetch-depth:\s*0\b", body)
    assert "APIGEN_DENYLIST: ${{ secrets.APIGEN_DENYLIST }}" in body
    assert "install_gitleaks.py" in body
    steps = _steps(body)
    leaks = [s for s in steps if re.search(r"gitleaks git\b", s)]
    assert leaks, "no gitleaks git step"
    assert any("--redact" in s for s in leaks)
    deny = [s for s in steps if "denylist_scan.py" in s]
    req = [s for s in deny if "--require" in s]
    nonreq = [s for s in deny if "--require" not in s]
    assert req and nonreq, "need denylist_scan.py steps with and without --require"
    for s in req + nonreq:
        assert re.search(r"^\s*(?:- )?if:", s, re.M), s
        assert "head.repo" in s, s
    req_if = re.search(r"if:\s*(.+)", req[0]).group(1)
    nonreq_if = re.search(r"if:\s*(.+)", nonreq[0]).group(1)
    assert req_if != nonreq_if
    assert "!=" in nonreq_if or "!=" in req_if


def test_ac18_pins_files_are_exact():
    """AC18 control: pins files are exact name==version lines and a digest-pinned base image."""
    reqs = (support.REPO / "apigen" / "pins" / "app-requirements.txt").read_text(encoding="utf-8")
    lines = [ln for ln in reqs.splitlines() if ln.strip()]
    assert lines, "empty app-requirements"
    for ln in lines:
        assert NAME_VER.match(ln), ln
    base = (support.REPO / "apigen" / "pins" / "base-image.txt").read_text(encoding="utf-8")
    base_lines = [ln for ln in base.splitlines() if ln.strip()]
    assert len(base_lines) == 1, base_lines
    assert re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", base_lines[0]), base_lines[0]


def test_ac18_requirements_dev_is_exact():
    """AC18 control: requirements-dev.txt is exact pins and contains pytest, fastapi, uvicorn."""
    text = (support.REPO / "requirements-dev.txt").read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    assert lines, "empty requirements-dev"
    for ln in lines:
        assert NAME_VER.match(ln), ln
    names = {ln.split("==")[0].lower() for ln in lines}
    assert {"pytest", "fastapi", "uvicorn"} <= names, names


def test_ac18_gitleaks_pins_are_exact():
    """AC18 control: ci/gitleaks-pins.json has version and four assets with file and 64-hex sha256."""
    data = json.loads((support.REPO / "ci" / "gitleaks-pins.json").read_text(encoding="utf-8"))
    assert data.get("version"), data
    assets = data.get("assets")
    assert isinstance(assets, dict), assets
    assert set(assets) == {"darwin_arm64", "darwin_x64", "linux_arm64", "linux_x64"}, set(assets)
    for key, entry in assets.items():
        assert entry.get("file"), key
        assert re.fullmatch(r"[0-9a-f]{64}", entry.get("sha256", "")), key
