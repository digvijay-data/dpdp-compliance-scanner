"""Gap rules: compare what the scan found and what the manifest declares with the DPDP Act and Rules."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import date

from . import law
from .catalog import PROTECT_TYPES, RISK_ORDER, TYPES, label
from .fixes import masking_view, retention_sql
from .models import Finding, Inventory
from .policy import Policy

GAP, PASS, UNKNOWN, NA = "gap", "pass", "needs evidence", "not applicable"
SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Result:
    id: str
    title: str
    status: str
    severity: str
    refs: list[str]
    penalty: str  # key into law.yaml penalties
    summary: str
    evidence: list[str] = field(default_factory=list)
    fix: str = ""
    code: str = ""
    assets: list[str] = field(default_factory=list)

    @property
    def ceiling_crore(self) -> int:
        return law.ceiling(self.penalty)

    def to_dict(self) -> dict:
        return asdict(self) | {"ceiling_crore": self.ceiling_crore}


@dataclass
class Ctx:
    inv: Inventory
    policy: Policy
    today: date

    def __post_init__(self):
        self.by_asset: dict[str, list[Finding]] = defaultdict(list)
        for f in self.inv.findings:
            self.by_asset[f.asset].append(f)
        self.kind = {a.id: a.kind for a in self.inv.assets}
        self.meta = {a.id: a.meta for a in self.inv.assets}


RULES: list[Callable[[Ctx], Result]] = []


def rule(id: str, title: str, severity: str, refs: list[str], penalty: str):
    def wrap(fn):
        def run(c: Ctx) -> Result:
            status, summary, *rest = fn(c)
            extra = rest[0] if rest else {}
            return Result(id, title, status, extra.pop("severity", severity), refs, penalty, summary, **extra)
        run.rule_id = id
        RULES.append(run)
        return run
    return wrap


def _declared(value, ok: str, bad: str, ask: str, fix: str):
    if value is None or value == "":
        return UNKNOWN, ask, {"fix": fix}
    return (PASS, ok) if value else (GAP, bad, {"fix": fix})


def _names(types) -> str:
    return ", ".join(label(t) for t in sorted(types, key=lambda t: (RISK_ORDER[TYPES[t].risk], t)))


def _v(count: int, one: str, many: str) -> str:
    return one if count == 1 else many


def _n(count: int, word: str) -> str:
    return f"{count:,} {word}{'' if count == 1 else 's'}"


# ---------------------------------------------------------------- security, from the scan

@rule("SEC-1", "High-risk identifiers stored in plain form", "critical", ["s.8(5)", "r.6(1)(a)"], "security")
def plain_identifiers(c: Ctx):
    hits = [f for f in c.inv.findings if f.kind == "database" and f.type in PROTECT_TYPES and f.protection == "plain" and not f.embedded
            and f.type != "HEALTH"]
    if not hits:
        done = [f for f in c.inv.findings if f.kind == "database" and f.type in PROTECT_TYPES and f.protection not in ("plain", "weakly hashed")]
        return PASS, f"No plain high-risk identifiers in databases ({_n(len(done), 'protected column')} found)"
    ev = [f"{f.asset}.{f.field}: {label(f.type)}, {_n(f.count, 'plain value')}, e.g. {f.sample}" for f in sorted(hits, key=lambda f: RISK_ORDER[TYPES[f.type].risk])]
    asset = max({f.asset for f in hits}, key=lambda a: sum(f.count for f in hits if f.asset == a))
    mine = [f for f in hits if f.asset == asset]
    code = masking_view(asset, c.meta[asset].get("columns", [f.field for f in mine]), mine, c.meta[asset].get("dialect", "postgresql"))
    fix = ("Encrypt or tokenise these columns, and give reporting users a masked view. Hash passwords with argon2 or bcrypt instead of "
           "encrypting them.")
    if any(f.type == "AADHAAR" for f in hits):
        fix += (" If you are an Aadhaar requesting entity, UIDAI also requires full numbers to sit only in an Aadhaar Data Vault, with "
                "reference keys everywhere else.")
    return GAP, f"{_n(len(hits), 'column')} {_v(len(hits), 'holds', 'hold')} high-risk identifiers without masking, hashing or encryption", {
        "evidence": ev, "fix": fix, "code": code, "assets": sorted({f.asset for f in hits})}


@rule("SEC-2", "Personal data written to logs", "high", ["s.8(5)", "r.6(1)(a)"], "security")
def logs(c: Ctx):
    seen = [a for a, k in c.kind.items() if k == "log"]
    hits = [f for f in c.inv.findings if f.kind == "log" and f.protection == "plain" and f.type != "IP"]
    if not seen:
        return UNKNOWN, "No log files were scanned", {"fix": "Include application and access logs in the next scan."}
    if not hits:
        return PASS, f"{_n(len(seen), 'log file')} scanned, no personal data beyond IP addresses"
    return GAP, f"{_n(sum(f.count for f in hits), 'value')} of personal data in {_n(len({f.asset for f in hits}), 'log file')}", {
        "evidence": [f"{f.asset} {', '.join(f.where)}: {label(f.type)}, {_n(f.count, 'value')}, e.g. {f.sample}" for f in hits],
        "assets": sorted({f.asset for f in hits}),
        "fix": "Mask at the logger, then replace the old log files with redacted copies.",
        "code": "import logging\nfrom dpdpscan.detect import redact\n\nclass MaskPersonalData(logging.Filter):\n    def filter(self, record):\n"
                "        record.msg, record.args = redact(record.getMessage()), ()\n        return True\n\n"
                "logging.getLogger().handlers[0].addFilter(MaskPersonalData())"}


@rule("SEC-3", "High-risk data in loose files", "high", ["s.8(5)", "r.6(1)(b)"], "security")
def loose_files(c: Ctx):
    hits = [f for f in c.inv.findings if f.kind not in ("database", "log") and f.type in PROTECT_TYPES and f.protection == "plain"]
    if not hits:
        return PASS, "No high-risk identifiers in exports, documents, scans or emails"
    by = defaultdict(set)
    for f in hits:
        by[f.asset].add(f.type)
    ev = [f"{a}: {_names(t)}" + (" (readable by every user on the machine)" if c.meta[a].get("world_readable") else "") for a, t in sorted(by.items())]
    return GAP, f"{_n(len(by), 'file')} {_v(len(by), 'holds', 'hold')} high-risk identifiers outside any database access control", {
        "evidence": ev, "assets": sorted(by),
        "fix": "Delete copies nobody needs. Move the rest to storage with per-user access, or replace them with redacted copies.",
        "code": "dpdpscan redact ./exports --out ./exports_redacted"}


@rule("SEC-4", "Identifiers typed into free-text fields", "medium", ["s.8(5)", "s.6(1)"], "security")
def free_text(c: Ctx):
    hits = [f for f in c.inv.findings if f.kind == "database" and f.embedded and f.protection == "plain" and f.type in PROTECT_TYPES]
    if not hits:
        return PASS, "No high-risk identifiers inside database free-text columns"
    return GAP, f"{_n(sum(f.count for f in hits), 'free-text row')} {_v(sum(f.count for f in hits), 'contains', 'contain')} identifiers that column-level controls do not protect", {
        "evidence": [f"{f.asset}.{f.field}: {label(f.type)} in {_n(f.count, 'row')}, e.g. {f.sample}" for f in hits],
        "assets": sorted({f.asset for f in hits}),
        "fix": "Redact when the text is saved, and clean the existing rows. Tell support staff not to collect ID numbers in tickets.",
        "code": "from dpdpscan.detect import redact\nticket.message = redact(ticket.message)"}


@rule("SEC-5", "Access control, monitoring and backups", "high", ["r.6(1)(b)", "r.6(1)(c)", "r.6(1)(d)"], "security")
def safeguards(c: Ctx):
    s = c.policy.security
    items = {"access control": s.access_control, "log monitoring": s.log_monitoring, "backups": s.backups}
    bad, ask = [k for k, v in items.items() if v is False], [k for k, v in items.items() if v is None]
    fix = "Put role-based access, reviewed access logs and tested backups in place, then record them in dpdp.yaml."
    if bad:
        return GAP, f"Declared as missing: {', '.join(bad)}", {"fix": fix}
    return (UNKNOWN, f"Not declared: {', '.join(ask)}", {"fix": fix}) if ask else (PASS, "Declared in place: " + ", ".join(items))


@rule("SEC-6", "Logs kept for at least one year", "medium", ["r.6(1)(e)", "r.8(3)"], "security")
def log_retention(c: Ctx):
    d = c.policy.security.log_retention_days
    fix = "Set log retention to 365 days or more, unless another law sets a different period."
    if d is None:
        return UNKNOWN, "Log retention period is not declared", {"fix": fix}
    return (PASS, f"Logs are kept for {d} days") if d >= 365 else (GAP, f"Logs are kept for {d} days, the Rules ask for one year", {"fix": fix})


@rule("SEC-7", "Processor contracts", "high", ["s.8(2)", "r.6(1)(f)"], "security")
def processors(c: Ctx):
    ps = c.policy.processors
    fix = "Sign a contract with each processor that includes security, breach reporting and erasure terms."
    if ps is None:
        return UNKNOWN, "No processors are listed. List them, or declare an empty list if there are none", {"fix": fix}
    bad = [p for p in ps if p.contract is False or p.security_clause is False]
    ask = [p for p in ps if p not in bad and (p.contract is None or p.security_clause is None)]
    if bad:
        return GAP, f"{len(bad)} of {_n(len(ps), 'processor')} lack a contract or a security clause", {"fix": fix, "evidence": [
            f"{p.name} ({p.service}): " + ("no contract" if p.contract is False else "contract has no security clause") for p in bad]}
    if ask:
        return UNKNOWN, f"Contract status not declared for {', '.join(p.name for p in ask)}", {"fix": fix}
    return PASS, f"{_n(len(ps), 'processor')} under contract with security terms"


@rule("SEC-8", "Guessable values protected only by a fast hash", "high", ["s.8(5)", "r.6(1)(a)"], "security")
def weak_hash(c: Ctx):
    hits = [f for f in c.inv.findings if f.protection == "weakly hashed" and f.type in PROTECT_TYPES | {"PHONE"}]
    if not hits:
        return PASS, "No identifiers or passwords rely on a plain MD5 or SHA hash"
    return GAP, f"{_n(len(hits), 'column')} {_v(len(hits), 'uses', 'use')} a plain MD5 or SHA hash, which can be reversed by trying every value", {
        "evidence": [f"{f.asset}.{f.field}: {label(f.type)}, {f.count:,} values" for f in hits], "assets": sorted({f.asset for f in hits}),
        "fix": "Use random tokens or encryption for ID numbers, and argon2 or bcrypt for passwords. UIDAI also rules out a hash of the Aadhaar number as a reference key."}


# ---------------------------------------------------------------- lawful basis, notice, consent

@rule("LAW-1", "Purpose and lawful basis for every store of personal data", "high", ["s.4", "s.6(1)", "s.7"], "other")
def basis(c: Ctx):
    missing = []
    for a in c.by_asset:
        p = c.policy.purpose_for(a)
        if not p or not p.purpose or not p.basis:
            missing.append(a)
    if not c.by_asset:
        return NA, "No personal data found"
    if not missing:
        return PASS, f"All {len(c.by_asset)} stores of personal data have a purpose and a basis"
    return GAP, f"{len(missing)} of {_n(len(c.by_asset), 'store')} of personal data have no recorded purpose or lawful basis", {
        "evidence": [f"{a}: {_names({f.type for f in c.by_asset[a]})}" for a in sorted(missing)], "assets": sorted(missing),
        "fix": "Record why each store exists and which basis applies. If nobody can say, that is a reason to delete it.",
        "code": "systems:\n" + "\n".join(f'  - match: "{a}"\n    purpose: ""      # what it is for\n    basis: ""        # consent | voluntary | legal | employment | medical | state'
                                         for a in sorted(missing)[:3])}


@rule("LAW-2", "Data collected beyond the stated need", "medium", ["s.6(1)"], "other")
def minimisation(c: Ctx):
    ev, assets, stated = [], [], 0
    for a, fs in c.by_asset.items():
        p = c.policy.purpose_for(a)
        if not p or not p.needs:
            continue
        stated += 1
        extra = {f.type for f in fs if not f.embedded or f.kind != "database"} - set(p.needs)
        if extra:
            ev.append(f"{a}: {_names(extra)} not needed for \"{p.purpose}\"")
            assets.append(a)
    if not stated:
        return UNKNOWN, "The manifest does not say which data each purpose needs", {"fix": "Fill in `needs` for each system."}
    if not ev:
        return PASS, f"{_n(stated, 'store')} {_v(stated, 'holds', 'hold')} only the data their purpose needs"
    return GAP, f"{_n(len(ev), 'store')} {_v(len(ev), 'holds', 'hold')} data the declared purpose does not need", {
        "evidence": ev, "assets": assets, "fix": "Stop collecting these fields and erase what is there, or correct the declared need."}


@rule("NOT-1", "Notice lists every type of data actually held", "high", ["s.5", "r.3(b)"], "other")
def notice_items(c: Ctx):
    n = c.policy.notice
    consent_based = {f.type for a, fs in c.by_asset.items() for f in fs
                     if (p := c.policy.purpose_for(a)) is None or p.basis in ("consent", "")}
    if not n.url and not n.items:
        return GAP, "No privacy notice is declared", {"fix": "Publish an itemised notice. `dpdpscan notice` drafts one from this scan.",
                                                      "evidence": [f"Data that needs a notice: {_names(consent_based)}"]}
    missing = consent_based - set(n.items)
    if missing:
        return GAP, f"{_n(len(missing), 'type')} of data {_v(len(missing), 'is', 'are')} held on consent but missing from the notice", {
            "evidence": [f"{label(t)}: found in {', '.join(sorted({f.asset for f in c.inv.findings if f.type == t})[:4])}"
                         for t in sorted(missing, key=lambda t: RISK_ORDER[TYPES[t].risk])],
            "fix": "Add these items and their purpose to the notice, or stop holding them. `dpdpscan notice` drafts the wording."}
    return PASS, f"All {len(consent_based)} types held on consent are itemised in the notice"


@rule("NOT-2", "Notice stands alone and links to withdrawal, rights and complaints", "medium", ["s.5", "s.6(4)", "r.3(c)"], "other")
def notice_links(c: Ctx):
    n = c.policy.notice
    fix = "Keep the notice separate from the terms of use, and link the withdrawal page, the rights page and how to complain to the Board."
    miss = [k for k, v in {"withdrawal link": n.withdraw_link, "rights link": n.rights_link}.items() if not v]
    miss += [k for k, v in {"stand-alone presentation": n.standalone, "how to complain to the Board": n.complaint_info}.items() if v is False]
    if miss:
        return GAP, "Missing from the notice: " + ", ".join(miss), {"fix": fix}
    if n.standalone is None or n.complaint_info is None:
        return UNKNOWN, "Stand-alone presentation or complaint information is not declared", {"fix": fix}
    return PASS, "The notice stands alone and carries all three links"


@rule("CON-1", "A consent record for every person", "high", ["s.6(1)"], "other")
def consent_records(c: Ctx):
    f = c.inv.facts.get("consent")
    uses = any(p.basis == "consent" for p in c.policy.systems)
    fix = "Log consent with person, purpose, notice version, time and status. In a dispute the fiduciary has to prove it."
    if not f:
        return (UNKNOWN, "Consent is a declared basis but no consent log is configured", {"fix": fix}) if uses else (NA, "Consent is not a declared basis")
    if "error" in f:
        return UNKNOWN, f["error"], {"fix": fix}
    if f["no_record"]:
        return GAP, f"{f['no_record']:,} of {_n(f['people'], 'person') if f['people'] == 1 else format(f['people'], ',') + ' people'} have no consent record", {
            "fix": fix, "assets": [f["people_table"]], "evidence": [f"{f['people_table']} compared with {f['log_table']}"]}
    return PASS, f"All {f['people']:,} people have a consent record"


@rule("CON-2", "Data erased after consent is withdrawn", "critical", ["s.6(6)", "s.8(7)"], "other")
def withdrawn(c: Ctx):
    f = c.inv.facts.get("consent")
    if not f or "error" in f:
        return UNKNOWN, f["error"] if f else "Needs a readable consent log", {"fix": "Configure consent_log in dpdp.yaml."}
    if f["withdrawn_but_held"]:
        return GAP, f"{f['withdrawn_but_held']:,} people withdrew consent and their data is still held", {
            "assets": [f["people_table"]], "evidence": [f"Latest status in {f['log_table']} is withdrawn, row still in {f['people_table']}"],
            "fix": "Erase these people everywhere unless a law makes you keep a record. `dpdpscan person` lists every place and drafts the SQL."}
    return PASS, "Nobody who withdrew consent is still held"


# ---------------------------------------------------------------- lifecycle

@rule("RET-1", "Data kept past its declared retention", "high", ["s.8(7)", "r.8(1)", "r.8(2)"], "other")
def retention(c: Ctx):
    facts = c.inv.facts.get("retention", {})
    old = {a: f for a, f in facts.items() if f.get("count")}
    undeclared = [a for a in c.by_asset if c.kind[a] == "database" and not ((p := c.policy.purpose_for(a)) and p.retention_days)]
    if old:
        a, f = max(old.items(), key=lambda kv: kv[1]["count"])
        return GAP, f"{_n(sum(f['count'] for f in old.values()), 'row')} are older than the retention period you set", {
            "assets": sorted(old), "evidence": [f"{k}: {v['count']:,} of {v['rows']:,} rows{' read' if v['total'] > v['rows'] else ''} before {v['cutoff']}, oldest {v['oldest']}" for k, v in old.items()],
            "fix": "Schedule erasure. Third Schedule classes must warn the person at least 48 hours before.",
            "code": retention_sql(a, f["date_column"], f["cutoff"], c.meta[a].get("dialect", "postgresql"))}
    if undeclared:
        return UNKNOWN, f"No retention period for {_n(len(undeclared), 'table')} with personal data", {
            "evidence": sorted(undeclared), "fix": "Set retention_days and date_column for each table."}
    return PASS, "No rows are older than their declared retention"


@rule("RET-2", "Three-year inactivity limit for large platforms", "medium", ["r.8(1)", "r.8(2)"], "other")
def third_schedule(c: Ctx):
    o = c.policy.organisation
    limit = law.law()["third_schedule"].get(o.kind)
    if not limit:
        return NA, "Applies only to large e-commerce, gaming and social media platforms"
    if o.registered_users is None:
        return UNKNOWN, "Number of registered users is not declared", {"fix": "Declare organisation.registered_users."}
    if o.registered_users < limit:
        return NA, f"{o.registered_users:,} registered users, below the {limit:,} threshold"
    long = [p.match for p in c.policy.systems if not p.retention_days or p.retention_days > 1096]
    if long:
        return GAP, "Above the Third Schedule threshold, with retention missing or longer than three years", {
            "evidence": long, "fix": "Erase after three years without contact, with a warning at least 48 hours before."}
    return PASS, "Retention is within three years for every system"


@rule("ACC-1", "Accuracy of identifiers", "low", ["s.8(3)"], "other")
def accuracy(c: Ctx):
    hits = [f for f in c.inv.findings if not f.embedded and f.protection == "plain" and f.invalid and f.count]
    if not hits:
        return PASS, "All structured identifiers pass their format and check-digit tests"
    return GAP, f"{_n(sum(f.invalid for f in hits), 'stored identifier')} cannot be correct", {
        "evidence": [f"{f.asset}.{f.field}: {f.invalid:,} of {f.count:,} {label(f.type)} values fail validation" for f in hits],
        "assets": sorted({f.asset for f in hits}), "fix": "Validate on entry, and ask these people to correct their details."}


@rule("COP-1", "Uncontrolled copies of the same people", "medium", ["s.8(5)", "s.8(7)"], "security")
def copies(c: Ctx):
    where: dict[str, set[str]] = defaultdict(set)
    for r in c.inv.records:
        for p in r.prints:
            where[p].add(r.asset)
    db = {p for p, a in where.items() if any(c.kind[x] == "database" for x in a)}
    dup: dict[str, int] = defaultdict(int)
    for p in db:
        for a in where[p]:
            if c.kind[a] in ("data file", "spreadsheet"):
                dup[a] += 1
    if not dup:
        return PASS, "No exports repeat identifiers held in a database"
    return GAP, f"{_n(len(dup), 'export')} {_v(len(dup), 'repeats', 'repeat')} identifiers already in a database", {
        "evidence": [f"{a}: {_n(n, 'identifier')} also in a database" for a, n in sorted(dup.items(), key=lambda kv: -kv[1])], "assets": sorted(dup),
        "fix": "Delete the exports, or register them with a purpose and an expiry date. An erasure request has to reach every copy."}


# ---------------------------------------------------------------- children

@rule("CHD-1", "Parental consent for children", "critical", ["s.9(1)", "r.10"], "children")
def minors(c: Ctx):
    facts = c.inv.facts.get("minors", {})
    n, miss = sum(f["count"] for f in facts.values()), sum(f["without_guardian_consent"] for f in facts.values())
    fix = "Block or hold these accounts until a parent, checked to be an identifiable adult, gives consent. Ask for age at sign-up."
    if not n:
        if any(f.type == "DOB" for f in c.inv.findings):
            return PASS, "No one under 18 found in the date-of-birth columns"
        return UNKNOWN, "No date of birth is held, so children cannot be ruled out", {"fix": "Decide whether children can sign up, and add an age check."}
    if miss:
        return GAP, f"{miss:,} of {_n(n, 'person')} under 18 have no recorded parental consent".replace("persons", "people"), {
            "assets": sorted(facts), "fix": fix, "evidence": [
                f"{a}: {f['without_guardian_consent']} of {f['count']} under 18" + (f", {f['guardian_column']} is empty or no" if f["guardian_column"] else ", no guardian consent column")
                for a, f in facts.items()]}
    return PASS, f"All {n:,} people under 18 have recorded parental consent"


@rule("CHD-2", "No tracking or targeted ads for children", "critical", ["s.9(3)"], "children")
def child_ads(c: Ctx):
    facts = c.inv.facts.get("minors", {})
    n = sum(f["marketing_on"] for f in facts.values())
    fix = "Turn marketing and behavioural tracking off for everyone under 18, and exclude them from audience exports."
    if n:
        return GAP, f"{n:,} people under 18 have marketing or tracking switched on", {
            "assets": sorted(facts), "fix": fix, "evidence": [f"{a}: {f['marketing_on']} of {f['count']}" for a, f in facts.items() if f["marketing_on"]]}
    return _declared(None if c.policy.children.tracking_or_ads is None else not c.policy.children.tracking_or_ads,
                     "Declared: children are not tracked or targeted, and no such flag was found", "Declared: children are tracked or targeted",
                     "Tracking and advertising to children is not declared", fix)


# ---------------------------------------------------------------- governance

@rule("BRE-1", "Breach response: people and Board told in time", "high", ["s.8(6)", "r.7"], "breach")
def breach(c: Ctx):
    b = c.policy.breach
    fix = "Write a plan that tells affected people and the Board without delay, and sends the Board the detailed report within 72 hours."
    if b.plan is False or b.notify_people is False or (b.board_report_hours or 0) > 72:
        why = "no plan" if b.plan is False else "affected people are not told" if b.notify_people is False else f"Board report planned at {b.board_report_hours} hours"
        return GAP, f"Declared: {why}", {"fix": fix}
    if None in (b.plan, b.notify_people, b.board_report_hours):
        return UNKNOWN, "The breach plan is not fully declared", {"fix": fix}
    return PASS, f"Plan in place, detailed Board report within {b.board_report_hours} hours"


@rule("GOV-1", "Published contact for data questions", "medium", ["s.8(9)", "r.9"], "other")
def contact(c: Ctx):
    k = c.policy.organisation.contact
    if (k.email or k.phone) and k.published_at:
        return PASS, f"Contact published at {k.published_at}"
    return GAP, "No published contact is declared", {"fix": "Publish a named contact on the website or app and add it to every reply to a rights request."}


@rule("GOV-2", "Ways to use rights", "medium", ["s.11", "s.12", "s.14", "r.14"], "other")
def rights(c: Ctx):
    r = c.policy.rights
    items = {"access": r.access, "correction": r.correction, "erasure": r.erasure, "nomination": r.nomination}
    fix = "Publish how to make each request. `dpdpscan person` answers access and erasure requests across every scanned system."
    bad, ask = [k for k, v in items.items() if v is False], [k for k, v in items.items() if v is None]
    if bad:
        return GAP, f"No way to use: {', '.join(bad)}", {"fix": fix}
    return (UNKNOWN, f"Not declared: {', '.join(ask)}", {"fix": fix}) if ask else (PASS, "Access, correction, erasure and nomination are all available")


@rule("GOV-3", "Grievances answered within ninety days", "medium", ["s.8(10)", "s.13", "r.14"], "other")
def grievance(c: Ctx):
    d = c.policy.rights.grievance_days
    fix = "Publish a grievance period of ninety days or less and track it."
    if d is None:
        return UNKNOWN, "Grievance period is not declared", {"fix": fix}
    return (PASS, f"Grievances are answered within {d} days") if d <= 90 else (GAP, f"The grievance period is {d} days, the limit is ninety", {"fix": fix})


@rule("XFR-1", "Transfers outside India", "low", ["s.16", "r.15"], "other")
def transfers(c: Ctx):
    out = [f"{p.match}: {p.region}" for p in c.policy.systems if p.region.upper() != "IN"]
    out += [f"{p.name}: {p.region}" for p in c.policy.processors or [] if p.region.upper() != "IN"]
    if not out:
        return PASS, "All declared systems and processors are in India"
    return UNKNOWN, f"{_n(len(out), 'system or processor')} outside India. This is allowed unless the government restricts the country", {
        "evidence": out, "fix": "Check the current notifications under s.16 and any sector rule, such as RBI's payment data rules."}


@rule("SDF-1", "Significant Data Fiduciary duties", "high", ["s.10", "r.13"], "sdf")
def significant(c: Ctx):
    s = c.policy.significant
    if not s.notified:
        return NA, "Applies only once the Central Government notifies you as a Significant Data Fiduciary"
    miss = [k for k, v in {"Data Protection Officer in India": s.dpo_in_india, "independent data auditor": s.independent_auditor}.items() if not v]
    miss += [f"{k} in the last 12 months" for k, d in {"impact assessment": s.last_dpia, "audit": s.last_audit}.items() if not d or (c.today - d).days > 366]
    return (GAP, "Missing: " + ", ".join(miss), {"fix": "Appoint the officer and auditor, and run the assessment and audit every twelve months."}) if miss else (
        PASS, "Officer, auditor, yearly assessment and audit are in place")


def evaluate(inv: Inventory, policy: Policy, today: date) -> list[Result]:
    c = Ctx(inv, policy, today)
    order = {GAP: 0, UNKNOWN: 1, PASS: 2, NA: 3}
    return sorted((r(c) for r in RULES), key=lambda r: (order[r.status], SEVERITY[r.severity], -r.ceiling_crore, r.id))
