STATUS = ["open", "closed", "pending", "queued", "paused", "done"]
NOTES = [
    "call back later",
    "needs review",
    "handle with care",
    "see attachment",
    "routine entry",
    "awaiting reply",
    "second reminder",
    "checked twice",
]
LABELS = ["alpha", "bravo", "delta", "echo", "sigma", "omega", "kappa", "zeta"]
CITIES = ["Lyon", "Porto", "Graz", "Turku", "Ghent", "Bern", "Split", "Tartu"]
PEOPLE = [
    "Ana Ruiz",
    "Ben Cole",
    "Chen Wei",
    "Dara Okoye",
    "Eli Brandt",
    "Fay Moreau",
    "Gus Lindqvist",
    "Hana Sato",
]
COLORS = ["red", "blue", "green", "amber", "grey", "white"]
TITLES = ["algebra", "botany", "civics", "drawing", "ethics", "fiction"]
SMALL = [1, 2, 3, 4, 5, 6, 7, 8]
QTY = [5, 10, 12, 20, 40, 75, 100, 250]
MONEY = [15, 30, 45, 80, 120, 260, 540, 990]
YEARS = [2019, 2020, 2021, 2022, 2023, 2024]
AGES = [4, 17, 25, 33, 48, 52, 71, 86]
KIDS = [6, 7, 8, 9, 10, 11, 12, 13]


def _f(names, kind, values):
    return {"names": names, "type": kind, "values": values}


def _r(key, plurals, fields):
    return {"key": key, "plurals": plurals, "fields": fields}


DOMAINS = [
    {
        "key": "clinic",
        "resources": [
            _r("patients", ["patients", "clients", "cases"], [
                _f(["full_name", "patient_name"], "str", PEOPLE),
                _f(["ward", "unit"], "str", LABELS),
                _f(["age", "years"], "int", AGES),
                _f(["note", "remark"], "str", NOTES),
            ]),
            _r("appointments", ["appointments", "bookings", "slots"], [
                _f(["topic", "reason"], "str", NOTES),
                _f(["room", "cabin"], "str", LABELS),
                _f(["duration", "minutes"], "int", [15, 20, 30, 45, 60]),
                _f(["state", "progress"], "str", STATUS),
            ]),
            _r("prescriptions", ["prescriptions", "scripts", "medications"], [
                _f(["drug", "medicine"], "str", ["amoxil", "ibuprox", "cetrazol", "lorvane", "pentol", "zyrid"]),
                _f(["dose", "strength"], "int", [5, 10, 20, 50, 100, 250]),
                _f(["days", "course_days"], "int", SMALL),
                _f(["instructions", "directions"], "str", NOTES),
            ]),
            _r("lab_results", ["lab-results", "test-results", "analyses"], [
                _f(["panel", "test_name"], "str", LABELS),
                _f(["reading", "measurement"], "int", MONEY),
                _f(["unit_label", "measure"], "str", ["mg", "ml", "mmol", "iu"]),
                _f(["result_note", "comment"], "str", NOTES),
            ]),
            _r("referrals", ["referrals", "transfers", "handovers"], [
                _f(["clinic_name", "target"], "str", CITIES),
                _f(["urgency", "priority"], "int", SMALL),
                _f(["reason", "summary"], "str", NOTES),
                _f(["state", "progress"], "str", STATUS),
            ]),
        ],
    },
    {
        "key": "logistics",
        "resources": [
            _r("shipments", ["shipments", "consignments", "parcels"], [
                _f(["label", "tag"], "str", LABELS),
                _f(["origin", "from_city"], "str", CITIES),
                _f(["destination", "to_city"], "str", CITIES),
                _f(["weight", "mass"], "int", QTY),
            ]),
            _r("trips", ["trips", "runs", "journeys"], [
                _f(["driver", "operator"], "str", PEOPLE),
                _f(["stops", "legs"], "int", SMALL),
                _f(["distance", "km"], "int", MONEY),
                _f(["state", "progress"], "str", STATUS),
            ]),
            _r("vehicles", ["vehicles", "trucks", "fleet"], [
                _f(["plate", "registration"], "str", ["AB-101", "CD-202", "EF-303", "GH-404", "JK-505", "LM-606"]),
                _f(["model", "make"], "str", LABELS),
                _f(["year", "built"], "int", YEARS),
                _f(["capacity", "load_limit"], "int", QTY),
            ]),
            _r("depots", ["depots", "hubs", "terminals"], [
                _f(["site", "location"], "str", CITIES),
                _f(["docks", "bays"], "int", SMALL),
                _f(["manager", "lead"], "str", PEOPLE),
                _f(["remark", "memo"], "str", NOTES),
            ]),
            _r("pickups", ["pickups", "collections", "dispatches"], [
                _f(["customer", "client_name"], "str", PEOPLE),
                _f(["timeslot", "period_of_day"], "str", ["morning", "noon", "evening", "night"]),
                _f(["pieces", "parcel_count"], "int", SMALL),
                _f(["state", "progress"], "str", STATUS),
            ]),
        ],
    },
    {
        "key": "school",
        "resources": [
            _r("students", ["students", "pupils", "learners"], [
                _f(["full_name", "student_name"], "str", PEOPLE),
                _f(["form", "class_label"], "str", LABELS),
                _f(["age", "years"], "int", KIDS),
                _f(["guardian", "contact"], "str", PEOPLE),
            ]),
            _r("courses", ["courses", "subjects", "modules"], [
                _f(["title", "heading"], "str", TITLES),
                _f(["credits", "points"], "int", SMALL),
                _f(["teacher", "tutor"], "str", PEOPLE),
                _f(["room", "hall"], "str", LABELS),
            ]),
            _r("grades", ["grades", "marks", "scores"], [
                _f(["subject", "topic"], "str", TITLES),
                _f(["score", "points_awarded"], "int", [40, 55, 62, 70, 78, 85, 93]),
                _f(["term", "period"], "int", SMALL),
                _f(["comment", "feedback"], "str", NOTES),
            ]),
            _r("enrollments", ["enrollments", "registrations", "admissions"], [
                _f(["course_label", "program"], "str", TITLES),
                _f(["year", "season"], "int", YEARS),
                _f(["state", "progress"], "str", STATUS),
                _f(["fee", "tuition"], "int", MONEY),
            ]),
            _r("assignments", ["assignments", "homeworks", "tasks"], [
                _f(["title", "heading"], "str", TITLES),
                _f(["due_days", "deadline_days"], "int", SMALL),
                _f(["share", "portion"], "int", [5, 10, 20, 30]),
                _f(["instructions", "details"], "str", NOTES),
            ]),
        ],
    },
    {
        "key": "warehouse",
        "resources": [
            _r("items", ["items", "goods", "articles"], [
                _f(["sku", "code"], "str", ["K-100", "K-200", "K-300", "K-400", "K-500"]),
                _f(["label", "description"], "str", LABELS),
                _f(["quantity", "units"], "int", QTY),
                _f(["colour", "shade"], "str", COLORS),
            ]),
            _r("pallets", ["pallets", "crates", "containers"], [
                _f(["tag", "barcode"], "str", LABELS),
                _f(["height", "stack"], "int", SMALL),
                _f(["weight", "mass"], "int", QTY),
                _f(["bay", "slot"], "str", LABELS),
            ]),
            _r("receipts", ["receipts", "deliveries", "inbound"], [
                _f(["supplier", "vendor"], "str", PEOPLE),
                _f(["lines", "entries"], "int", SMALL),
                _f(["total", "amount"], "int", MONEY),
                _f(["state", "progress"], "str", STATUS),
            ]),
            _r("picklists", ["picklists", "pick-orders", "picks"], [
                _f(["picker", "handler"], "str", PEOPLE),
                _f(["item_count", "pieces"], "int", SMALL),
                _f(["priority", "urgency"], "int", SMALL),
                _f(["remark", "memo"], "str", NOTES),
            ]),
            _r("stocktakes", ["stocktakes", "audits", "inventories"], [
                _f(["zone", "area"], "str", LABELS),
                _f(["counted", "found"], "int", QTY),
                _f(["expected", "booked"], "int", QTY),
                _f(["comment", "feedback"], "str", NOTES),
            ]),
        ],
    },
    {
        "key": "rentals",
        "resources": [
            _r("units", ["units", "flats", "apartments"], [
                _f(["address", "street"], "str", ["12 Oak Lane", "7 Mill Road", "90 Quay Street", "4 Birch Court", "33 Hill View"]),
                _f(["rooms", "bedrooms"], "int", SMALL),
                _f(["rent", "monthly"], "int", MONEY),
                _f(["floor", "storey"], "int", SMALL),
            ]),
            _r("leases", ["leases", "contracts", "tenancies"], [
                _f(["tenant_name", "resident"], "str", PEOPLE),
                _f(["months", "term"], "int", [6, 12, 18, 24, 36]),
                _f(["deposit", "bond"], "int", MONEY),
                _f(["state", "progress"], "str", STATUS),
            ]),
            _r("viewings", ["viewings", "showings", "inspections"], [
                _f(["visitor", "guest"], "str", PEOPLE),
                _f(["slot", "hour"], "int", [9, 10, 11, 14, 15, 16]),
                _f(["feedback", "impression"], "str", NOTES),
                _f(["state", "progress"], "str", STATUS),
            ]),
            _r("repairs", ["repairs", "tickets", "requests"], [
                _f(["issue", "problem"], "str", ["leaking tap", "broken lock", "cold radiator", "loose tile", "noisy fan"]),
                _f(["urgency", "priority"], "int", SMALL),
                _f(["cost", "estimate"], "int", MONEY),
                _f(["note", "remark"], "str", NOTES),
            ]),
            _r("payments", ["payments", "rents", "installments"], [
                _f(["payer", "sender"], "str", PEOPLE),
                _f(["amount", "sum"], "int", MONEY),
                _f(["method", "channel"], "str", ["card", "transfer", "cash", "cheque"]),
                _f(["month", "period"], "int", SMALL),
            ]),
        ],
    },
    {
        "key": "accounting",
        "resources": [
            _r("invoices", ["invoices", "bills", "statements"], [
                _f(["customer", "client_name"], "str", PEOPLE),
                _f(["amount", "total"], "int", MONEY),
                _f(["currency", "unit_code"], "str", ["EUR", "GBP", "CHF", "SEK"]),
                _f(["state", "progress"], "str", STATUS),
            ]),
            _r("expenses", ["expenses", "spendings", "costs"], [
                _f(["vendor", "payee"], "str", PEOPLE),
                _f(["category", "group_name"], "str", LABELS),
                _f(["amount", "sum"], "int", MONEY),
                _f(["memo", "remark"], "str", NOTES),
            ]),
            _r("ledgers", ["ledgers", "journals", "books"], [
                _f(["account", "heading"], "str", LABELS),
                _f(["debit", "outflow"], "int", MONEY),
                _f(["credit", "inflow"], "int", MONEY),
                _f(["period", "quarter"], "int", SMALL),
            ]),
            _r("budgets", ["budgets", "allocations", "envelopes"], [
                _f(["department", "unit_name"], "str", LABELS),
                _f(["limit_amount", "ceiling"], "int", MONEY),
                _f(["spent", "used"], "int", MONEY),
                _f(["year", "season"], "int", YEARS),
            ]),
            _r("filings", ["filings", "declarations", "returns"], [
                _f(["form_code", "template"], "str", ["F-1", "F-2", "F-3", "F-9"]),
                _f(["year", "season"], "int", YEARS),
                _f(["due_day", "deadline"], "int", [5, 10, 15, 20, 28]),
                _f(["state", "progress"], "str", STATUS),
            ]),
        ],
    },
]
