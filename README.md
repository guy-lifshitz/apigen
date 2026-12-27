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

Run the tests with `python -m pytest tests --ignore=tests/test_docker.py`; the docker test needs a reachable docker daemon.
