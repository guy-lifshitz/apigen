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

`python -m apigen new --seed 3 --out ./out/g3 --proto graphql` generates a GraphQL application instead of a REST one. The option takes `rest` or `graphql`; the default is `rest`, which gives the same tree as before. Any other value is a usage error (exit `2`).

A GraphQL application uses the same domain, names, users, seed data and common errors as the REST application of the same seed. It serves one POST address (the path is drawn from the seed) plus `GET /health`, and needs the packages pinned in `apigen/pins/app-requirements-graphql.txt`. Introspection is switched on or off by seed, and a query depth limit between 5 and 7 applies.

Two extra error classes exist for GraphQL: `no_depth_limit` (query depth is not limited) and `rate_limit_per_request` (the login rate limit is counted per HTTP request, not per operation). `no_depth_limit` is always present when `no_rate_limit` is; otherwise the seed decides between `no_depth_limit`, `rate_limit_per_request` or both.

In `manifest.json` the `protocol` field is `graphql`. Every route entry and every error entry carries an `operation` (the GraphQL field name), and the `graphql` field holds `path`, `introspection`, `depth_limit`, `login_query` and `me_query`. `apigen check` reads `protocol` (absent means `rest`; any other value than `rest` or `graphql` is a usage error), logs in with `login_query`, and sends each step as a GraphQL request; a response with errors instead of data is `NOT_CONFIRMED`.

Run the tests with `python -m pytest tests --ignore=tests/test_docker.py`; the docker test needs a reachable docker daemon.
