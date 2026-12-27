from pathlib import Path

from . import manifest, planner, render, render_graphql, render_grpc


class OutDirNotEmpty(Exception):
    pass


def generate(seed, out, fixed=False, proto="rest"):
    if proto not in ("rest", "graphql", "grpc", "mixed"):
        raise ValueError("unknown protocol: %r" % (proto,))
    target = Path(out)
    if target.exists():
        if not target.is_dir():
            raise OutDirNotEmpty("output path exists and is not a directory: %s" % target)
        if any(target.iterdir()):
            raise OutDirNotEmpty("output directory is not empty: %s" % target)
    plan = planner.build_plan(seed, fixed, proto)
    files = {"manifest.json": manifest.dumps(manifest.build_manifest(plan))}
    if plan.get("proto") == "graphql" or plan.get("mixed", {}).get("data") == "graphql":
        rendered = render_graphql.render_app(plan)
    elif plan.get("proto") == "grpc" or plan.get("mixed", {}).get("data") == "grpc":
        rendered = render_grpc.render_app(plan)
    else:
        rendered = render.render_app(plan)
    for rel, text in rendered.items():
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
