# apigen

Deterministic generator of test REST applications. Each generated application contains a known set of planted errors, listed in a manifest that serves as ground truth.

The generated applications are deliberately vulnerable. Run them only on an isolated local network.

## Usage

Requires Python 3.14. The generator itself uses only the standard library; generated applications need the packages pinned in `apigen/pins/app-requirements.txt` (also covered by `requirements-dev.txt`).

Generate an application tree from a seed (the same seed always yields byte-identical output):

    python -m apigen new --seed 3 --out ./out/app3
    python -m apigen new --seed 3 --out ./out/app3-fixed --fixed

The output directory holds `manifest.json` (ground truth, not part of any docker build context) and `app/` (Dockerfile, requirements, FastAPI sources, seed data). `--fixed` produces the same application with every listed error corrected.

Names of routes, fields and role values (external prefix, login and profile paths, admin prefix and leaves, user table columns, owner field, extra response field, role values, login body keys) are drawn from the seed and the domain by `apigen/names.py`. The same names are used by the vulnerable and the `--fixed` application and are recorded in the `names` key of `manifest.json` (`protocol` is `rest`); `apigen check` reads them from there.

Judge the listed errors against a running application:

    python -m apigen check ./out/app3
    python -m apigen check ./out/app3 --fixed
    python -m apigen check ./out/app3 --url http://127.0.0.1:8000 --wait 10

Without `--url` the application is started on a free local port and stopped again. Each error is reported as `CONFIRMED`, `NOT_CONFIRMED` or `NO_RESPONSE`. Exit codes: `0` expectation met, `1` mismatch, `3` no response, `2` usage error.

## GraphQL applications (`--proto`)

`python -m apigen new --seed 3 --out ./out/g3 --proto graphql` generates a GraphQL application instead of a REST one. The `--proto` option takes `rest`, `graphql` or `grpc`; the default is `rest`, which gives the same tree as before. Any other value is a usage error (exit `2`).

A GraphQL application uses the same domain, names, users, seed data and common errors as the REST application of the same seed. It serves one POST address (the path is drawn from the seed) plus `GET /health`, and needs the packages pinned in `apigen/pins/app-requirements-graphql.txt`. Introspection is switched on or off by seed, and a query depth limit between 5 and 7 applies.

Two extra error classes exist for GraphQL: `no_depth_limit` (query depth is not limited) and `rate_limit_per_request` (the login rate limit is counted per HTTP request, not per operation). `no_depth_limit` is always present when `no_rate_limit` is; otherwise the seed decides between `no_depth_limit`, `rate_limit_per_request` or both.

In `manifest.json` the `protocol` field is `graphql`. Every route entry and every error entry carries an `operation` (the GraphQL field name), and the `graphql` field holds `path`, `introspection`, `depth_limit`, `login_query` and `me_query`. `apigen check` reads `protocol` (absent means `rest`; any other value than `rest`, `graphql` or `grpc` is a usage error), logs in with `login_query`, and sends each step as a GraphQL request; a response with errors instead of data is `NOT_CONFIRMED`.

## gRPC applications (`--proto grpc`)

`python -m apigen new --seed 3 --out ./out/r3 --proto grpc` generates a gRPC application. It uses the same domain, names, users, seed data and common errors as the REST application of the same seed, and needs the packages pinned in `apigen/pins/app-requirements-grpc.txt`. The `app/` directory holds `service.proto`, `protoschema.py`, `main.py`, `seed_data.json`, a Dockerfile and the requirements file. The `.proto` file is the only description of the service: the server reads it at start and builds its message classes from it.

The server has no HTTP route and no `/health` path. Start it with `python main.py --host 127.0.0.1 --port 8000` inside `app/` (the generated Dockerfile does the same). The standard Health service answers `Check` with `SERVING` once the data is loaded, without a token. Reflection is switched on or off by seed; the manifest records the choice in `grpc.reflection`.

In `manifest.json` the `protocol` field is `grpc`. The `method` field of every route, error and step is the constant `GRPC`, and every `path` is a full method path such as `/<package>.<Service>/<Method>`. The `grpc` field holds `package`, `proto_file`, `reflection`, `login_method`, `me_method` and `stream_method`. A step carries the request message as a JSON object in `json` and expects a status name in `expect.code`, plus optional `json_eq` and `json_has_keys` on the decoded reply. The token goes into the call metadata: `authorization: Bearer <token>` or `x-api-key: <token>`, as the manifest says.

`apigen check` reads `service.proto` from the directory given on the command line; it never asks the application for its schema. It needs the `grpcio` package (only for gRPC manifests; a missing package is a usage error). Without `--url` the application is started on a free local port. To check an application that is already running, pass its address as `host:port`, for example `python -m apigen check ./out/r3 --url 127.0.0.1:8000`; a scheme, a path or a missing port is a usage error.

To call a method by hand without reflection (it is off for some seeds), use `service.proto` from the tree: compile it with any protobuf tool, or send the encoded request bytes to the full method path with a generic client.

Run the tests with `python -m pytest tests --ignore=tests/test_docker.py`; the docker test needs a reachable docker daemon.
