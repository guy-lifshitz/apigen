import argparse
import sys

from . import checker, generate


def _parser():
    parser = argparse.ArgumentParser(prog="apigen")
    sub = parser.add_subparsers(dest="command", required=True)

    new = sub.add_parser("new", help="generate a test application tree")
    new.add_argument("--seed", type=int, required=True)
    new.add_argument("--out", required=True)
    new.add_argument("--fixed", action="store_true")
    new.add_argument("--proto", default="rest", help="rest (default), graphql, grpc or mixed")
    new.add_argument("--db", default="sqlite", help="sqlite (default), postgres or seed")

    chk = sub.add_parser("check", help="judge the listed errors against a running application")
    chk.add_argument("dir")
    chk.add_argument("--fixed", action="store_true")
    chk.add_argument("--as-is", action="store_true", dest="as_is")
    chk.add_argument("--url")
    chk.add_argument("--grpc-url")
    chk.add_argument("--db-url")
    chk.add_argument("--wait", type=float, default=30.0)
    chk.add_argument("--timeout", type=float, default=5.0)
    return parser


def _cmd_new(args):
    if args.proto not in ("rest", "graphql", "grpc", "mixed"):
        sys.stderr.write("error: unknown protocol %r, expected rest, graphql, grpc or mixed\n" % args.proto)
        return 2
    if args.db not in ("sqlite", "postgres", "seed"):
        sys.stderr.write("error: unknown database engine %r, expected sqlite, postgres or seed\n" % args.db)
        return 2
    try:
        info = generate.generate(args.seed, args.out, args.fixed, args.proto, args.db)
    except generate.OutDirNotEmpty as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    except OSError as exc:
        sys.stderr.write("error: cannot write output: %s\n" % exc)
        return 2
    sys.stdout.write(
        "generated seed=%d domain=%s variant=%s routes=%d bugs=%d\n"
        % (info["seed"], info["domain"], info["variant"], info["routes"], info["bugs"])
    )
    return 0


def _cmd_check(args):
    try:
        report = checker.check(
            args.dir, fixed=args.fixed, url=args.url, wait=args.wait, timeout=args.timeout,
            grpc_url=args.grpc_url, db_url=args.db_url, as_is=args.as_is,
        )
    except checker.UsageError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    sys.stdout.write("\n".join(report.lines) + "\n")
    return report.code


def main(argv=None):
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    try:
        if args.command == "new":
            return _cmd_new(args)
        return _cmd_check(args)
    except Exception as exc:
        sys.stderr.write("error: internal error: %s: %s\n" % (type(exc).__name__, " ".join(str(exc).split())))
        return 2
