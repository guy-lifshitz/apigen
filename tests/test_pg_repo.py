"""Repository files for the PostgreSQL engine: the CI service container and the README."""
import re

import support
import test_repo

README = support.REPO / "README.md"
IMAGE_FILE = support.REPO / "apigen" / "pins" / "postgres-image.txt"

DOCKER_JOB = """
    runs-on: ${{ fromJSON(vars.CI_RUNNER || '"ubuntu-latest"') }}
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.14"
      - name: Install dependencies
        run: |
          python -m venv .venv
          .venv/bin/python -m pip install -r requirements-dev.txt
      - name: Run docker test
        run: .venv/bin/python -m pytest tests/test_docker.py
"""

SCAN_JOB = """
    runs-on: ${{ fromJSON(vars.CI_RUNNER || '"ubuntu-latest"') }}
    timeout-minutes: 15
    env:
      APIGEN_DENYLIST: ${{ secrets.APIGEN_DENYLIST }}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          fetch-depth: 0
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.14"
      - name: Install scanner
        run: |
          python scripts/install_gitleaks.py --dest "$RUNNER_TEMP/scanner"
          echo "$RUNNER_TEMP/scanner" >> "$GITHUB_PATH"
      - name: Scan history for credentials
        run: gitleaks git --redact --no-banner
      - name: Denylist scan (required)
        if: github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository
        run: python scripts/denylist_scan.py --require
      - name: Denylist scan (fork pull request)
        if: github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository
        run: python scripts/denylist_scan.py
"""


def _test_job():
    jobs = test_repo._jobs(test_repo._ci_text())
    assert "test" in jobs
    return jobs["test"]


def _service_block(body):
    """The text of the postgres service inside the services: block of the test job."""
    m = re.search(r"^    services:\s*\n((?:        .*\n|      .*\n|\s*\n)+)", body + "\n", re.M)
    assert m, "the test job has no services: block"
    block = m.group(1)
    sm = re.search(r"^      postgres:\s*\n((?:        .*\n|\s*\n)+)", block, re.M)
    assert sm, "no postgres service in the test job"
    return sm.group(1)


def test_test_job_has_a_postgres_service_with_the_pinned_image():
    service = _service_block(_test_job())
    image = IMAGE_FILE.read_text(encoding="utf-8").strip()
    assert re.fullmatch(r"postgres:16@sha256:[0-9a-f]{64}", image), image
    m = re.search(r"^\s+image:\s*(\S+)\s*$", service, re.M)
    assert m and m.group(1) == image, (m and m.group(1), image)


def test_postgres_service_is_on_the_loopback_with_a_health_check():
    service = _service_block(_test_job())
    ports = re.findall(r"^\s+-\s*[\"']?([^\s\"']+)[\"']?\s*$", service.split("ports:", 1)[1], re.M) if "ports:" in service else []
    assert ports, service
    assert all(p.startswith("127.0.0.1:") for p in ports), ports
    assert "--health-cmd" in service and "pg_isready" in service
    for option in ("--health-interval", "--health-timeout", "--health-retries"):
        assert option in service, option


def test_test_job_sets_the_server_address_and_ci_without_a_password():
    body = _test_job()
    m = re.search(r"^\s+APIGEN_TEST_PG_URL:\s*(\S+)\s*$", body, re.M)
    assert m, "APIGEN_TEST_PG_URL is not set in the test job"
    url = m.group(1).strip("\"'")
    assert re.match(r"^postgres(ql)?://[^:@/\s]+@127\.0\.0\.1:\d+/\w+$", url), url
    assert re.search(r"^\s+CI:\s*[\"']?(true|1)[\"']?\s*$", body, re.M), "CI is not set in the test job"


def test_no_password_anywhere_in_the_workflow_file():
    text = test_repo._ci_text()
    assert not re.search(r"postgres(ql)?://[^\s@/]*:[^\s@/]+@", text)
    assert "POSTGRES_PASSWORD" not in text
    service = _service_block(_test_job())
    assert re.search(r"POSTGRES_HOST_AUTH_METHOD:\s*[\"']?trust", service), "trust authentication is expected for the loopback service"


def test_test_job_command_is_unchanged_and_other_jobs_are_unchanged():
    jobs = test_repo._jobs(test_repo._ci_text())
    assert sorted(jobs) == ["docker", "secrets-scan", "test"]
    assert ".venv/bin/python -m pytest tests --ignore=tests/test_docker.py" in jobs["test"]
    assert jobs["docker"].strip() == DOCKER_JOB.strip()
    assert jobs["secrets-scan"].strip() == SCAN_JOB.strip()


def test_test_job_installs_the_scanner_and_puts_it_on_the_path():
    body = _test_job()
    assert "scripts/install_gitleaks.py" in body
    assert re.search(r"install_gitleaks\.py\s+--dest\s+\S+", body)
    assert "GITHUB_PATH" in body


def test_service_container_does_not_break_the_existing_workflow_rules():
    text = test_repo._ci_text()
    low = text.lower()
    for word in ("brew", "/home/", "macos", "/users/"):
        assert word not in low, word
    for line in text.splitlines():
        m = re.match(r"^\s*-?\s*uses:\s*(\S+)\s*$", line)
        if m:
            assert re.search(r"@[0-9a-f]{40}$", m.group(1)), line


# ---------------------------------------------------------------- README


def _readme():
    assert README.is_file()
    return README.read_text(encoding="utf-8")


def _section(text, title_part):
    parts = re.split(r"^(?=## )", text, flags=re.M)
    for part in parts:
        head = part.splitlines()[0] if part.strip() else ""
        if head.startswith("## ") and title_part.lower() in head.lower():
            return part
    return None


def test_readme_has_a_database_section_with_the_flag_the_values_and_compose_usage():
    section = _section(_readme(), "database")
    assert section is not None, "no '## ... database ...' section in the README"
    for word in ("--db", "sqlite", "postgres", "seed", "compose", "--db-url", "apigen check"):
        assert word in section, word
    assert re.search(r"docker compose( |\b).*up", section, re.S), "no compose usage"
    assert "APP_DATABASE_URL" in section


def test_readme_database_section_contains_the_difference_list_itself():
    """The known differences between the engines are listed in the README, not in a separate file."""
    section = _section(_readme(), "database")
    assert section is not None
    assert not re.search(r"docs/", section), "the README must not point into docs/ for the list"
    bullets = [ln for ln in section.splitlines() if re.match(r"^\s*([-*]|\d+\.)\s+\S", ln)]
    rows = [ln for ln in section.splitlines() if ln.lstrip().startswith("|") and ln.count("|") >= 3]
    assert len(bullets) + max(0, len(rows) - 2) >= 4, "fewer than four listed differences"
    low = section.lower()
    for topic in ("nul", "backslash", "64", "unreachable"):
        assert topic in low, topic


def test_readme_graphql_section_names_mixed_among_the_known_protocol_values():
    section = _section(_readme(), "GraphQL applications")
    assert section is not None
    m = re.search(r"any other value than ([^;()]*?) is a usage error", section)
    assert m, "the sentence about known protocol values is missing"
    listed = re.findall(r"`(\w+)`", m.group(1))
    assert listed == ["rest", "graphql", "grpc", "mixed"], listed


def test_readme_still_describes_the_default_engine_as_sqlite():
    section = _section(_readme(), "database")
    assert section is not None
    assert re.search(r"default[^.\n]*sqlite|sqlite[^.\n]*default", section, re.I), "the default engine is not stated"
