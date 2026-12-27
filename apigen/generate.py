from pathlib import Path

from . import manifest, planner, render


class OutDirNotEmpty(Exception):
    pass


def generate(seed, out, fixed=False):
    target = Path(out)
    if target.exists():
        if not target.is_dir():
            raise OutDirNotEmpty("output path exists and is not a directory: %s" % target)
        if any(target.iterdir()):
            raise OutDirNotEmpty("output directory is not empty: %s" % target)
    plan = planner.build_plan(seed, fixed)
    files = {"manifest.json": manifest.dumps(manifest.build_manifest(plan))}
    for rel, text in render.render_app(plan).items():
        files["app/" + rel] = text
    target.mkdir(parents=True, exist_ok=True)
    for rel in sorted(files):
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(files[rel].encode("utf-8"))
    return {
        "seed": plan["seed"],
        "domain": plan["domain"],
        "variant": plan["variant"],
        "routes": len(plan["routes"]),
        "bugs": len(plan["bugs"]),
    }
