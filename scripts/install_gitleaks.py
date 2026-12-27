#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import platform
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

DEFAULT_PINS = Path(__file__).resolve().parent.parent / "ci" / "gitleaks-pins.json"
OS_MAP = {"darwin": "darwin", "linux": "linux"}
ARCH_MAP = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}


class Unsupported(Exception):
    pass


def asset_key(os_name, arch):
    os_part = OS_MAP.get(str(os_name).lower())
    arch_part = ARCH_MAP.get(str(arch).lower())
    if os_part is None or arch_part is None:
        raise Unsupported("unsupported platform: %s/%s" % (os_name, arch))
    return "%s_%s" % (os_part, arch_part)


def load_pins(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def asset_entry(pins, os_name, arch):
    key = asset_key(os_name, arch)
    try:
        return pins["assets"][key]
    except KeyError:
        raise Unsupported("unsupported platform: no pinned asset for %s" % key)


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def install(pins, entry, dest):
    base = pins.get("base_url", "")
    if base and not base.endswith("/"):
        base += "/"
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest / entry["file"]
    with urllib.request.urlopen(base + entry["file"], timeout=120) as resp:
        with open(archive, "wb") as handle:
            shutil.copyfileobj(resp, handle)
    if sha256_of(archive) != entry["sha256"]:
        archive.unlink()
        sys.stderr.write("sha256 mismatch for the downloaded archive\n")
        return 1
    with tarfile.open(archive) as tar:
        member = next(
            (m for m in tar.getmembers() if m.isfile() and os.path.basename(m.name) == "gitleaks"),
            None,
        )
        if member is None:
            sys.stderr.write("archive holds no gitleaks binary\n")
            return 1
        source = tar.extractfile(member)
        target = dest / "gitleaks"
        with open(target, "wb") as handle:
            shutil.copyfileobj(source, handle)
    os.chmod(target, 0o755)
    sys.stdout.write(str(target) + "\n")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--pins", default=str(DEFAULT_PINS))
    ap.add_argument("--os", dest="os_name", default=platform.system())
    ap.add_argument("--arch", default=platform.machine())
    ap.add_argument("--print-asset", action="store_true")
    ap.add_argument("--check")
    ap.add_argument("--dest")
    args = ap.parse_args(argv)
    try:
        pins = load_pins(args.pins)
        entry = asset_entry(pins, args.os_name, args.arch)
    except Unsupported as exc:
        sys.stderr.write("%s\n" % exc)
        return 2
    except (OSError, ValueError) as exc:
        sys.stderr.write("cannot read pins file: %s\n" % exc)
        return 2
    if args.print_asset:
        sys.stdout.write(entry["file"] + "\n")
        return 0
    if args.check is not None:
        try:
            actual = sha256_of(args.check)
        except OSError as exc:
            sys.stderr.write("cannot read file: %s\n" % exc)
            return 1
        if actual == entry["sha256"]:
            return 0
        sys.stderr.write("sha256 differs from the pinned value\n")
        return 1
    if not args.dest:
        sys.stderr.write("--dest is required unless --print-asset or --check is given\n")
        return 2
    return install(pins, entry, Path(args.dest))


if __name__ == "__main__":
    sys.exit(main())
