"""AC19 / AC20: CI helper scripts (denylist scan, gitleaks installer)."""
import hashlib
import json
import os
import re
import subprocess
import sys

import pytest

from tests.support import REPO

SCAN = REPO / "scripts" / "denylist_scan.py"
INSTALL = REPO / "scripts" / "install_gitleaks.py"
WORDS = ["zorblax", "quindle"]
LIST = "\nzorblax\n\n  \nquindle\n\n"
LINE_RE = re.compile(r"^[0-9a-f]{12} \S+ \d+ R[123]$")


def _git_env():
    env = dict(os.environ)
    env.pop("APIGEN_DENYLIST", None)
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_SYSTEM=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="tester",
        GIT_AUTHOR_EMAIL="tester@example.invalid",
        GIT_COMMITTER_NAME="tester",
        GIT_COMMITTER_EMAIL="tester@example.invalid",
    )
    return env


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=str(cwd), env=_git_env(), check=True,
                   capture_output=True, text=True)


def _commit(cwd, msg="work"):
    _git(cwd, "add", "-A")
    _git(cwd, "commit", "-q", "--no-gpg-sign", "-m", msg)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    _git(r, "init", "-q")
    _git(r, "config", "user.name", "tester")
    _git(r, "config", "user.email", "tester@example.invalid")
    (r / "a.txt").write_text("hello world\n")
    _commit(r, "initial")
    return r


def _scan(cwd, denylist=None, require=False):
    env = _git_env()
    if denylist is not None:
        env["APIGEN_DENYLIST"] = denylist
    cmd = [sys.executable, str(SCAN)] + (["--require"] if require else [])
    return subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)


def _assert_findings(p):
    assert p.returncode == 1, (p.returncode, p.stdout, p.stderr)
    lines = p.stdout.splitlines()
    assert lines, "no findings printed"
    for ln in lines:
        assert LINE_RE.match(ln), f"stdout holds a non-finding line: {ln!r}"
    low = (p.stdout + p.stderr).lower()
    for w in WORDS:
        assert w not in low


def test_ac19_clean_repo_exit_0(repo):
    """AC19: a clean repo exits 0 with no findings."""
    p = _scan(repo, LIST, require=True)
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert not [ln for ln in p.stdout.splitlines() if LINE_RE.match(ln)]


def test_ac19_word_in_content(repo):
    """AC19: a denylist word in file content is found (R1)."""
    (repo / "b.txt").write_text("line one\nthe zorblax here\n")
    _commit(repo)
    p = _scan(repo, LIST)
    _assert_findings(p)
    assert any(ln.endswith(" R1") for ln in p.stdout.splitlines())


def test_ac19_word_in_file_name(repo):
    """AC19: a denylist word in a file name is found (R2)."""
    (repo / "quindle_notes.txt").write_text("innocent\n")
    _commit(repo)
    p = _scan(repo, LIST)
    _assert_findings(p)
    assert any(ln.endswith(" R2") for ln in p.stdout.splitlines())


def test_ac19_path_column_is_dash_when_path_holds_the_word(repo):
    """AC19: the path column is '-' whenever the file name contains a denylist word."""
    (repo / "zorblax_notes.txt").write_text("innocent\n")
    (repo / "quindle_both.txt").write_text("the quindle appears inside as well\n")
    _commit(repo)
    p = _scan(repo, LIST)
    _assert_findings(p)
    rows = [ln.split() for ln in p.stdout.splitlines()]
    assert all(r[1] == "-" for r in rows), rows
    assert any(r[3] == "R2" and r[2] == "0" for r in rows), rows
    assert any(r[3] == "R1" for r in rows), rows


def test_ac19_path_column_is_real_path_when_only_content_matches(repo):
    """AC19: when only the content holds the word, the path column is the real path."""
    (repo / "plain.txt").write_text("line one\nthe zorblax here\n")
    _commit(repo)
    p = _scan(repo, LIST)
    _assert_findings(p)
    rows = [ln.split() for ln in p.stdout.splitlines()]
    assert [r for r in rows if r[1] == "plain.txt" and r[3] == "R1" and r[2] == "2"], rows


def test_ac19_word_in_commit_message(repo):
    """AC19: a denylist word in a commit message is found (R3)."""
    (repo / "c.txt").write_text("innocent\n")
    _commit(repo, "mention of quindle in message")
    p = _scan(repo, LIST)
    _assert_findings(p)
    assert any(ln.endswith(" R3") for ln in p.stdout.splitlines())


def test_ac19_word_in_old_commit_deleted_later(repo):
    """AC19: history is scanned; content deleted in a later commit is still found."""
    (repo / "d.txt").write_text("secret zorblax\n")
    _commit(repo)
    (repo / "d.txt").unlink()
    _commit(repo, "remove file")
    p = _scan(repo, LIST)
    _assert_findings(p)


def test_ac19_case_insensitive_content(repo):
    """AC19: matching is case-insensitive."""
    (repo / "e.txt").write_text("shout ZORBLAX loudly\n")
    _commit(repo)
    _assert_findings(_scan(repo, LIST))


def test_ac19_word_only_on_other_branch(repo):
    """AC19: every ref is scanned, not just the checked-out branch."""
    _git(repo, "checkout", "-q", "-b", "side")
    (repo / "f.txt").write_text("zorblax\n")
    _commit(repo)
    _git(repo, "checkout", "-q", "-")
    assert not (repo / "f.txt").exists()
    _assert_findings(_scan(repo, LIST))


@pytest.mark.parametrize("value", [None, "", "\n\n  \n"])
def test_ac19_require_without_usable_list_exit_2(repo, value):
    """AC19: --require with unset/empty/blank-only list exits 2."""
    assert (REPO / "scripts" / "denylist_scan.py").is_file()
    p = _scan(repo, value, require=True)
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "denylist" in p.stderr.lower(), p.stderr
    assert "can't open file" not in p.stderr.lower(), p.stderr


def test_ac19_unset_without_require_not_executed(repo):
    """AC19: no list and no --require prints 'not executed', exit 0."""
    p = _scan(repo, None)
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert "not executed" in p.stdout
    assert [ln for ln in p.stdout.splitlines() if ln.strip()] == ["denylist: not executed"], p.stdout


# ---------------------------------------------------------------- AC20

def _asset(os_name, arch):
    return subprocess.run(
        [sys.executable, str(INSTALL), "--print-asset", "--os", os_name, "--arch", arch],
        capture_output=True, text=True)


@pytest.mark.parametrize("os_name,arch,expected", [
    ("Darwin", "arm64", "gitleaks_8.30.1_darwin_arm64.tar.gz"),
    ("Linux", "x86_64", "gitleaks_8.30.1_linux_x64.tar.gz"),
    ("Linux", "aarch64", "gitleaks_8.30.1_linux_arm64.tar.gz"),
    ("Darwin", "amd64", "gitleaks_8.30.1_darwin_x64.tar.gz"),
])
def test_ac20_print_asset(os_name, arch, expected):
    """AC20: --print-asset maps OS/arch to the pinned asset name."""
    p = _asset(os_name, arch)
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert p.stdout.strip() == expected


def test_ac20_print_asset_unsupported_exit_2():
    """AC20: unsupported OS exits 2."""
    assert (REPO / "scripts" / "install_gitleaks.py").is_file()
    for args in (("Windows", "x86_64"), ("Linux", "riscv64")):
        p = _asset(*args)
        assert p.returncode == 2, (args, p.returncode, p.stdout, p.stderr)
        assert p.stderr.strip(), "stderr empty"
        assert "unsupported" in p.stderr.lower(), p.stderr
        assert "can't open file" not in p.stderr.lower(), p.stderr


def _pins(tmp_path, sha):
    path = tmp_path / "pins.json"
    assets = {k: {"file": f"gitleaks_8.30.1_{k}.tar.gz", "sha256": "0" * 64}
              for k in ("darwin_arm64", "darwin_x64", "linux_arm64", "linux_x64")}
    assets["linux_x64"]["sha256"] = sha
    path.write_text(json.dumps({"version": "8.30.1", "assets": assets}))
    return path


def _check(pins, f):
    return subprocess.run(
        [sys.executable, str(INSTALL), "--pins", str(pins), "--check", str(f),
         "--os", "Linux", "--arch", "x86_64"],
        capture_output=True, text=True)


def test_ac20_check_wrong_hash_exit_1(tmp_path):
    """AC20: --check with a file whose sha256 differs from the pin exits 1."""
    f = tmp_path / "blob.bin"
    f.write_bytes(b"some local bytes")
    pins = _pins(tmp_path, "a" * 64)
    p = _check(pins, f)
    assert p.returncode == 1, (p.returncode, p.stdout, p.stderr)


def test_ac20_check_matching_hash_exit_0(tmp_path):
    """AC20: --check with a file matching the pinned sha256 exits 0."""
    f = tmp_path / "blob.bin"
    f.write_bytes(b"some local bytes")
    pins = _pins(tmp_path, hashlib.sha256(b"some local bytes").hexdigest())
    p = _check(pins, f)
    assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
