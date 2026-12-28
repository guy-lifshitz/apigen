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

Every application has 3 or 4 operators and 3 to 6 regular users, drawn from the seed; the population is the same for all four protocols and for both variants. Each entry of `users` in `manifest.json` carries an `operator` flag, true for the accounts that have the operator role. `apigen check` logs in the accounts named in the steps of the errors and every user whose `operator` flag is the JSON value `true`; a regular user that no step names is not logged in. If one of these logins fails (the account is not listed, the reply is not `200`, or it carries no token), every error is `NO_RESPONSE` (exit `3`). A manifest without the flag is checked as before: only the named accounts are logged in.

Judge the listed errors against a running application:

    python -m apigen check ./out/app3
    python -m apigen check ./out/app3 --fixed
    python -m apigen check ./out/app3 --url http://127.0.0.1:8000 --wait 10

Without `--url` the application is started on a free local port and stopped again. Each error is reported as `CONFIRMED`, `NOT_CONFIRMED` or `NO_RESPONSE`. Exit codes: `0` expectation met, `1` mismatch, `3` no response, `2` usage error.

## GraphQL applications (`--proto`)

`python -m apigen new --seed 3 --out ./out/g3 --proto graphql` generates a GraphQL application instead of a REST one. The `--proto` option takes `rest`, `graphql`, `grpc` or `mixed`; the default is `rest`, which gives the same tree as before. Any other value is a usage error (exit `2`).

A GraphQL application uses the same domain, names, users, seed data and common errors as the REST application of the same seed. It serves one POST address (the path is drawn from the seed) plus `GET /health`, and needs the packages pinned in `apigen/pins/app-requirements-graphql.txt`. Introspection is switched on or off by seed, and a query depth limit between 5 and 7 applies.

Two extra error classes exist for GraphQL: `no_depth_limit` (query depth is not limited) and `rate_limit_per_request` (the login rate limit is counted per HTTP request, not per operation). `no_depth_limit` is always present when `no_rate_limit` is; otherwise the seed decides between `no_depth_limit`, `rate_limit_per_request` or both.

In `manifest.json` the `protocol` field is `graphql`. Every route entry and every error entry carries an `operation` (the GraphQL field name), and the `graphql` field holds `path`, `introspection`, `depth_limit`, `login_query` and `me_query`. `apigen check` reads `protocol` (absent means `rest`; any other value than `rest`, `graphql`, `grpc` or `mixed` is a usage error), logs in with `login_query`, and sends each step as a GraphQL request; a response with errors instead of data is `NOT_CONFIRMED`.

## gRPC applications (`--proto grpc`)

`python -m apigen new --seed 3 --out ./out/r3 --proto grpc` generates a gRPC application. It uses the same domain, names, users, seed data and common errors as the REST application of the same seed, and needs the packages pinned in `apigen/pins/app-requirements-grpc.txt`. The `app/` directory holds `service.proto`, `protoschema.py`, `main.py`, `seed_data.json`, a Dockerfile and the requirements file. The `.proto` file is the only description of the service: the server reads it at start and builds its message classes from it.

The server has no HTTP route and no `/health` path. Start it with `python main.py --host 127.0.0.1 --port 8000` inside `app/` (the generated Dockerfile does the same). The standard Health service answers `Check` with `SERVING` once the data is loaded, without a token. Reflection is switched on or off by seed; the manifest records the choice in `grpc.reflection`.

In `manifest.json` the `protocol` field is `grpc`. The `method` field of every route, error and step is the constant `GRPC`, and every `path` is a full method path such as `/<package>.<Service>/<Method>`. The `grpc` field holds `package`, `proto_file`, `reflection`, `login_method`, `me_method` and `stream_method`. A step carries the request message as a JSON object in `json` and expects a status name in `expect.code`, plus optional `json_eq` and `json_has_keys` on the decoded reply. The token goes into the call metadata: `authorization: Bearer <token>` or `x-api-key: <token>`, as the manifest says.

`apigen check` reads `service.proto` from the directory given on the command line; it never asks the application for its schema. It needs the `grpcio` package (only for gRPC manifests; a missing package is a usage error). Without `--url` the application is started on a free local port. To check an application that is already running, pass its address as `host:port`, for example `python -m apigen check ./out/r3 --url 127.0.0.1:8000`; a scheme, a path or a missing port is a usage error.

To call a method by hand without reflection (it is off for some seeds), use `service.proto` from the tree: compile it with any protobuf tool, or send the encoded request bytes to the full method path with a generic client.

## Mixed applications (`--proto mixed`)

`python -m apigen new --seed 3 --out ./out/m3 --proto mixed` generates an application that splits its interface in two. Sign-in and `/health` are REST: `POST` on the login path and `GET /health`. All other data goes over the data protocol, which the seed picks: GraphQL or gRPC. The data schema has no login operation or method. The token returned by the REST sign-in is carried over to the data protocol, in the same header or metadata as in the plain GraphQL and gRPC applications. Everything else (domain, names, users, seed data, common errors) matches the other applications of the same seed.

With GraphQL data the application is one HTTP process: the REST routes and the GraphQL path share the port. With gRPC data the application has two addresses: HTTP on `--port` (default `8000`) and gRPC on `--grpc-port` (default `50051`). The generated image exposes both, and `python main.py --host 127.0.0.1 --port 8000 --grpc-port 50051` starts it. `/health` answers `200` only when the gRPC Health service on the gRPC port is `SERVING`, otherwise `503`. If the gRPC port is busy, the process exits with a non-zero code. gRPC data needs the packages pinned in `apigen/pins/app-requirements-mixed-grpc.txt` (`grpcio` among them); GraphQL data uses `apigen/pins/app-requirements-graphql.txt`.

Error classes: the common ones, plus `no_rate_limit` as a REST error on the sign-in route. With GraphQL data `no_depth_limit` is always present; `rate_limit_per_request` does not exist in this mode, because the sign-in is not a GraphQL operation.

In `manifest.json` the `protocol` field is `mixed`. The `mixed` block holds `data` (`graphql` or `grpc`), `login_path` and `health_path`; the data block (`graphql` or `grpc`) is present without the login keys. Every route, error and step carries its own `protocol`: `rest` or the data protocol.

`apigen check` reads `protocol` and judges rest, graphql, grpc and mixed manifests. For a mixed manifest it signs in over REST for each user, proves the token with the `me` call of the data protocol, then sends every step over its own `protocol`. Without `--url` the application is started locally. With `--url` and GraphQL data only `--url` is used. With gRPC data both `--url` (HTTP base, `http://` or `https://`) and `--grpc-url` (`host:port`) are required; giving one without the other, or `--grpc-url` for any other manifest, is a usage error (exit `2`). The `grpcio` package is needed for gRPC data only. If one listener does not answer, the steps that depend on it are `NO_RESPONSE`, while the other listener is still judged.

## Database engine (`--db`)

`python -m apigen new --seed 3 --out ./out/p3 --db postgres` generates the same application on PostgreSQL instead of SQLite. The option takes `sqlite`, `postgres` or `seed`; the default is `sqlite`, which gives the same tree as before. With `seed` the engine is drawn from the seed (the vulnerable and the `--fixed` tree of one seed share it). Any other value is a usage error (exit `2`, nothing is written). It works with every `--proto` value, and `manifest.json` is the same for both engines.

A PostgreSQL tree has the same files plus `app/compose.yaml`; the packages are pinned in the matching `apigen/pins/app-requirements-*-postgres.txt` file. The application reads its address only from the environment variable `APP_DATABASE_URL` (`postgresql://user:password@host:port/database`; the short scheme `postgres://` is accepted too). If the variable is missing or not valid the process prints one short line and exits. The application waits up to 30 seconds for the database, then prints one short line and exits with a non-zero code. On every start it creates its tables in the schema `apigen_app` and loads the seed data again; no other table or schema is touched and the database is never dropped.

To run the application together with its database, inside `app/` of the generated tree:

    docker compose -p apigen-p3 up -d --build
    docker compose -p apigen-p3 port app 8000
    docker compose -p apigen-p3 down -v --rmi local

The database has no published port; the application is published on `127.0.0.1` only, on a port chosen by Docker (a second one for the gRPC port of a mixed application with gRPC data). The password in `compose.yaml` is for local tests only and is derived from the seed.

Judge a PostgreSQL tree without `--url` with `apigen check`, giving an empty database that you provide (nothing is started for you except the application):

    python -m apigen check ./out/p3 --db-url postgresql://user:password@127.0.0.1:5432/emptydb

`--db-url` is required for a PostgreSQL tree without `--url`, and a usage error (exit `2`) for a SQLite tree, together with `--url`, or when the address is not valid. With `--url` the engine does not matter. With `--fixed` the fixed tree is generated for PostgreSQL and run on that database.

Known differences between the engines, and how the generated application answers them:

- NUL characters: PostgreSQL text cannot hold them, so the application stores NUL as `\0` and reads it back; the answers are the same as with SQLite.
- Backslash: because of that encoding a backslash is stored doubled and decoded when read; text with a backslash round-trips unchanged and stays distinct from NUL.
- Integers: values beyond 64 bit are refused by both engines with the generic error; ids above 2^62 are looked up as not found on both.
- New ids: the next id is the highest id plus one, as in SQLite, so an id freed by deleting the highest row is used again.
- Database unreachable while the application runs: the call fails with the same generic error a SQLite error gives, without any driver text. This cannot be equal by nature, because SQLite has no server.

## Tests

Run the tests with `python -m pytest tests --ignore=tests/test_docker.py`; the docker test needs a reachable docker daemon. The tests that need a PostgreSQL server use `APIGEN_TEST_PG_URL` (an admin address without password) or the server programs found on `PATH`, and are skipped when there is neither.
