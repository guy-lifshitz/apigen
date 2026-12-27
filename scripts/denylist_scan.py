#!/usr/bin/env python3
import argparse
import os
import re
import subprocess
import sys

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class GitFailure(Exception):
    pass


def load_words(raw):
    return [ln.strip().lower() for ln in (raw or "").splitlines() if ln.strip()]


def hit(text, words):
    low = text.lower()
    return any(w in low for w in words)


def git(repo, *args):
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=repo,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise GitFailure("git %s failed" % args[0])
    return proc.stdout.decode("utf-8", "replace")


def _clean(name):
    name = name.split("\t")[0]
    if name == "/dev/null":
        return None
    if len(name) >= 2 and name[0] == '"' and name[-1] == '"':
        name = name[1:-1]
    return name[2:]


def _shown(path, words):
    if path is None or hit(path, words):
        return "-"
    return "".join("?" if c.isspace() else c for c in path)


def scan_patch(patch, words):
    found = []
    old_path = None
    path = None
    old_left = new_left = old_no = new_no = 0
    for line in patch.split("\n"):
        if old_left > 0 or new_left > 0:
            tag = line[:1]
            if tag == "+":
                new_left -= 1
                if hit(line[1:], words):
                    found.append((_shown(path, words), new_no, "R1"))
                new_no += 1
            elif tag == "-":
                old_left -= 1
                if hit(line[1:], words):
                    found.append((_shown(path, words), old_no, "R1"))
                old_no += 1
            elif tag == " ":
                old_left -= 1
                new_left -= 1
                old_no += 1
                new_no += 1
            continue
        if line.startswith("--- "):
            old_path = _clean(line[4:])
        elif line.startswith("+++ "):
            new_path = _clean(line[4:])
            path = new_path if new_path is not None else old_path
        elif line.startswith("@@ "):
            m = HUNK.match(line)
            if m:
                old_no = int(m.group(1))
                old_left = int(m.group(2)) if m.group(2) is not None else 1
                new_no = int(m.group(3))
                new_left = int(m.group(4)) if m.group(4) is not None else 1
    return found


def scan_commit(repo, commit, parents, words):
    found = []
    base = [parents[0], commit] if parents else ["--root", commit]
    names = git(repo, "diff-tree", "-r", "-z", "--name-only", "--no-renames", "--no-commit-id", *base)
    for name in names.split("\0"):
        if name and hit(name, words):
            found.append(("-", 0, "R2"))
    patch = git(
        repo, "diff-tree", "-p", "-U0", "--no-renames", "--no-color", "--no-ext-diff",
        "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "--no-commit-id", *base,
    )
    found.extend(scan_patch(patch, words))
    message = git(repo, "log", "-1", "--format=%B", commit)
    for number, line in enumerate(message.split("\n"), 1):
        if hit(line, words):
            found.append(("-", number, "R3"))
    return found


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--require", action="store_true")
    ap.add_argument("--repo", default=".")
    args = ap.parse_args(argv)
    words = load_words(os.environ.get("APIGEN_DENYLIST"))
    if not words:
        if args.require:
            sys.stderr.write("denylist: --require given but the denylist is unset or empty\n")
            return 2
        sys.stdout.write("denylist: not executed\n")
        return 0
    try:
        listing = git(args.repo, "rev-list", "--all", "--parents")
        findings = 0
        out = []
        for entry in listing.split("\n"):
            parts = entry.split()
            if not parts:
                continue
            commit, parents = parts[0], parts[1:]
            seen = set()
            for path, line, rule in scan_commit(args.repo, commit, parents, words):
                row = "%s %s %d %s" % (commit[:12], path, line, rule)
                if row not in seen:
                    seen.add(row)
                    out.append(row)
                    findings += 1
    except GitFailure:
        sys.stderr.write("denylist: reading the git history failed\n")
        return 2
    if out:
        sys.stdout.write("\n".join(out) + "\n")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
