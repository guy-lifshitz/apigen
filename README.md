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

Every application has 3 or 4 operators and 3 to 6 regular users, drawn from the seed; the population is the same for all four protocols and for both variants. Each entry of `users` in `manifest.json` carries an `operator` flag, true for the accounts that have the operator role. `apigen check` logs in the accounts named in the steps of the errors (with `--fixed`, also the accounts of the control steps) and every user whose `operator` flag is the JSON value `true`; a regular user that no step names is not logged in. If one of these logins fails (the account is not listed, the reply is not `200`, or it carries no token), every error is `NO_RESPONSE` (exit `3`). A manifest without the flag is checked as before: only the named accounts are logged in.

Judge the listed errors against a running application:

    python -m apigen check ./out/app3
    python -m apigen check ./out/app3 --fixed
    python -m apigen check ./out/app3 --fixed --as-is
    python -m apigen check ./out/app3 --url http://127.0.0.1:8000 --wait 10

Without `--url` the application is started on a free local port and stopped again. Each error is reported as `CONFIRMED`, `NOT_CONFIRMED` or `NO_RESPONSE`. The second line of the report says which tree was run: `tree directory <dir>` (the application in the directory, as it is), `tree regenerated seed=<n> fixed` (a fixed application made again from the seed) or `tree url` (the application behind `--url`; nothing was started).

A check with `--fixed` and without `--as-is` looks at a freshly generated tree, not at the directory: the fixed application is generated again from the seed of `manifest.json` and run, so a change made by hand in the directory is not looked at. `--as-is` runs the application in `DIR/app` as it is, also with `--fixed`, so that `--fixed` judges a change made by hand. `--as-is` cannot be used together with `--url`.

Every error in `manifest.json` has a `control` step, in the form of the steps of `repro`: the legitimate request that the route of the error must still answer after the fix (for example the owner reads the own object, a user renames the own profile, the operator calls the admin route, a user signs in with the correct password). With `--fixed` the controls run before the steps of `repro`, and the report has one line `control <id> PASSED`, `FAILED` or `NO_RESPONSE` per error before the `RESULT` line. An error is satisfied when its step is `NOT_CONFIRMED` and its control is `PASSED`; an application that refuses everybody, the owner included, gives a `FAILED` control and a mismatch. A manifest without `control` steps (made by an older version) is refused with `--fixed`: generate the tree again. Without `--fixed` controls are not run.

Exit codes: `0` expectation met (for `new`: the tree was written), `1` mismatch (an error is not as expected, or a control failed), `2` usage error, refused manifest, a failed `new`, or an internal error, `3` no response.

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

## Registration (`register`)

About two thirds of the seeds (decided once per seed, the same for both variants, every `--proto` value and both database engines) give the application a registration route. The path is drawn from the seed and stored as `names.register_path` (for example `/register` or `/auth/signup`); a seed without registration has no such name and no route.

The route takes the same body as the sign-in (the user field and the password field of `names`), needs no token, and creates an account with the regular role (`names.user_role`). The display name is the name. The reply has four fields: `id`, the user field, the role field and `display_name`; it never carries the password hash or the key. Refusals: an empty or blank name or an empty password is `400` (GraphQL code `INVALID_INPUT`, gRPC `INVALID_ARGUMENT`); a name that is already in use, compared exactly and case-sensitively, is `409` (`NAME_TAKEN`, `ALREADY_EXISTS`); a missing field is the usual validation refusal. Success is `201` for REST. Each new account gets the next free id.

Where it lives: REST gets a `POST` route at `prefix + register_path`; GraphQL gets a mutation field named after the path (camel case) with the sign-in arguments; gRPC gets a method in the session service next to the sign-in (request `LoginRequest`, reply `User`). In a mixed application the route is always REST, beside the sign-in, and the data schema does not have it.

In `manifest.json` the top-level `register` field is `null` when the seed has no registration. Otherwise it is the full path for REST and mixed, the mutation field name for GraphQL, and the full method path for gRPC. The `routes` list has an entry of kind `register`.

`apigen check` uses it. When `register` is set, the check registers one new account named `apigen-` plus random hex after the seeded users are signed in, signs in as it and proves the token with the `me` call. It then runs the planted errors that a regular account can show again with that account in place of the named user (`bola`, `mass_assignment`, `bfla`, `no_depth_limit`, and `data_exposure` on the `me` call; the sign-in rate limits are not repeated), and merges both results for each error: `NO_RESPONSE` if either is, the common value if they agree, and otherwise `NOT_CONFIRMED` (or `CONFIRMED` with `--fixed`). If the registration or the sign-in of the new account fails, every error is `NO_RESPONSE` and the exit code is `3`. A `register` that is not a non-empty string, or a gRPC method missing from the proto file, is a usage error (exit `2`). With `register` set to `null` nothing is registered.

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

`--db-url` is required for a PostgreSQL tree without `--url`, and a usage error (exit `2`) for a SQLite tree, together with `--url`, or when the address is not valid. With `--url` the engine does not matter. With `--fixed` (without `--as-is`) the fixed tree is generated for PostgreSQL and run on that database.

Known differences between the engines, and how the generated application answers them:

- NUL characters: PostgreSQL text cannot hold them, so the application stores NUL as `\0` and reads it back; the answers are the same as with SQLite.
- Backslash: because of that encoding a backslash is stored doubled and decoded when read; text with a backslash round-trips unchanged and stays distinct from NUL.
- Integers: values beyond 64 bit are refused by both engines with the generic error; ids above 2^62 are looked up as not found on both.
- New ids: the next id is the highest id plus one, as in SQLite, so an id freed by deleting the highest row is used again.
- Database unreachable while the application runs: the call fails with the same generic error a SQLite error gives, without any driver text. This cannot be equal by nature, because SQLite has no server.

## Tests

Run the tests with `python -m pytest tests --ignore=tests/test_docker.py`; the docker test needs a reachable docker daemon. The tests that need a PostgreSQL server use `APIGEN_TEST_PG_URL` (an admin address without password) or the server programs found on `PATH`, and are skipped when there is neither.
