from . import domains
from .prng import Stream

EXT_PREFIXES = ["", "/api", "/v1", "/v2", "/api/v1", "/api/v2", "/rest", "/svc", "/backend", "/app"]
ADMIN_PREFIXES = ["/admin", "/manage", "/ops", "/staff", "/internal", ""]
LOGIN_PATHS = [
    "/auth/login", "/login", "/session", "/signin", "/token",
    "/auth/token", "/account/login", "/users/login", "/auth/signin", "/sessions",
]
ME_PATHS = [
    "/auth/me", "/me", "/profile", "/account", "/whoami",
    "/users/me", "/self", "/auth/profile", "/account/me", "/user",
]
USERS_LEAVES = ["users", "accounts", "members", "people", "roster", "directory", "logins", "profiles"]
SUMMARY_LEAVES = ["summary", "overview", "stats", "totals", "dashboard", "metrics", "report", "counts"]
RECOUNT_LEAVES = ["recount", "refresh", "resync", "tally", "rebuild", "reindex", "audit", "reconcile"]

_INTERNAL_TEXT = {
    "clinic": "chart_ref mrn triage_code intake_ref record_key ward_ref billing_ref insurer_ref case_ref visit_ref file_ref episode_ref",
    "logistics": "waybill_no route_ref consignment_ref tracking_ref dispatch_ref carrier_ref load_ref docket_ref cargo_ref freight_ref lane_ref tour_ref",
    "school": "student_ref roll_no registry_ref enrol_ref campus_ref term_ref cohort_ref admission_ref tutor_ref class_ref school_ref pupil_ref",
    "warehouse": "stock_ref bin_ref serial_ref batch_ref asset_tag shelf_ref sku_ref aisle_ref store_ref pallet_ref crate_ref depot_ref",
    "rentals": "tenancy_ref unit_ref landlord_ref lease_ref deed_ref parcel_ref estate_ref property_ref keybox_ref meter_ref council_ref lettings_ref",
    "accounting": "ledger_ref voucher_no journal_ref audit_ref cost_centre tax_ref booking_ref entry_ref posting_ref fiscal_ref receipt_ref trace_ref",
}
INTERNAL_POOLS = {key: text.split() for key, text in _INTERNAL_TEXT.items()}

PASSWORD_HASH_FIELDS = [
    "password_hash", "pw_digest", "pass_hash", "credential_hash", "pwd_digest",
    "auth_digest", "key_digest", "passwd_hash", "cred_hash", "verifier",
]
ROLE_FIELDS = [
    "role", "level", "tier", "access", "rank", "grade", "kind", "privilege", "clearance", "standing",
]
OWNER_FIELDS = [
    "owner_id", "user_id", "created_by", "account_id", "author_id",
    "holder_id", "member_id", "principal_id", "creator_id", "assignee_id",
]
ADMIN_ROLES = ["admin", "administrator", "superuser", "manager", "operator", "root", "supervisor", "owner"]
USER_ROLES = ["user", "member", "customer", "regular", "standard", "basic", "client", "guest"]
LOGIN_USER_FIELDS = ["username", "login", "handle", "user_name", "account_name", "email", "uid", "nick"]
LOGIN_PASSWORD_FIELDS = ["password", "passcode", "passwd", "pwd", "passphrase", "phrase", "credential", "pin_code"]

FIXED_FIELDS = ["id", "created_at", "display_name", "api_key", "token"]

REGISTER_PATHS = [
    "/register", "/signup", "/auth/register", "/auth/signup", "/account/register",
    "/account/signup", "/sign-up", "/join", "/enroll", "/auth/enroll",
]

GRAPHQL_PATHS = [
    "/graphql", "/gql", "/query", "/graph", "/api/graphql",
    "/v1/graphql", "/v2/graphql", "/api/gql", "/endpoint", "/api/query",
]


GRPC_PACKAGES = [
    "core.v1", "api.v1", "backend.v1", "platform.v1", "registry.v2", "records.v1",
    "ledger.v2", "catalog.v1", "orders.v2", "portal.v1", "hub.v3", "desk.v1",
]


class NamePoolExhausted(ValueError):
    pass


def pick(stream, pool, avoid):
    items = list(pool)
    blocked = set(avoid)
    if not any(value not in blocked for value in items):
        raise NamePoolExhausted("no value is left in a pool of %d" % len(items))
    for _ in range(4 * len(items)):
        value = items[stream.below(len(items))]
        if value not in blocked:
            return value
    start = stream.below(len(items))
    for step in range(len(items)):
        value = items[(start + step) % len(items)]
        if value not in blocked:
            return value
    raise NamePoolExhausted("no value is left in a pool of %d" % len(items))


def graphql_path(seed):
    return pick(Stream(seed, "names:graphql_path"), GRAPHQL_PATHS, set())


def grpc_package(seed):
    return pick(Stream(seed, "names:grpc_package"), GRPC_PACKAGES, set())


def _first_segment(path):
    return path.strip("/").split("/")[0]


def register_path(seed, drawn, domain_key):
    words = set(domains.alias_candidates(domain_key)) | set(domains.field_candidates(domain_key)) | {"health"}
    for item in ("admin_users_leaf", "admin_summary_leaf", "admin_recount_leaf"):
        words.add(drawn[item])
    avoid = {p for p in REGISTER_PATHS if _first_segment(p) in words}
    return pick(Stream(seed, "names:register_path"), REGISTER_PATHS, avoid)


def build_names(seed, domain_key):
    aliases = domains.alias_candidates(domain_key)
    fields = domains.field_candidates(domain_key)
    words = set(aliases) | set(fields) | {"health"}

    def draw(item, pool, avoid=()):
        return pick(Stream(seed, "names:" + item), pool, avoid)

    out = {}
    out["ext_prefix"] = draw("ext_prefix", EXT_PREFIXES)
    out["admin_prefix"] = draw("admin_prefix", ADMIN_PREFIXES)
    login_avoid = {p for p in LOGIN_PATHS if _first_segment(p) in words}
    out["login_path"] = draw("login_path", LOGIN_PATHS, login_avoid)
    me_avoid = {p for p in ME_PATHS if _first_segment(p) in words}
    me_avoid.add(out["login_path"])
    out["me_path"] = draw("me_path", ME_PATHS, me_avoid)

    used = set(words)
    used.add(out["login_path"].strip("/"))
    used.add(out["me_path"].strip("/"))
    for item, pool in (
        ("admin_users_leaf", USERS_LEAVES),
        ("admin_summary_leaf", SUMMARY_LEAVES),
        ("admin_recount_leaf", RECOUNT_LEAVES),
    ):
        out[item] = draw(item, pool, used)
        used.add(out[item])

    reserved = set(fields) | set(FIXED_FIELDS)
    for item, pool in (
        ("internal_field", INTERNAL_POOLS[domain_key]),
        ("password_hash_field", PASSWORD_HASH_FIELDS),
        ("role_field", ROLE_FIELDS),
        ("owner_field", OWNER_FIELDS),
        ("login_user_field", LOGIN_USER_FIELDS),
        ("login_password_field", LOGIN_PASSWORD_FIELDS),
    ):
        out[item] = draw(item, pool, reserved)
        reserved.add(out[item])

    out["admin_role"] = draw("admin_role", ADMIN_ROLES)
    out["user_role"] = draw("user_role", USER_ROLES, {out["admin_role"]})
    return out
