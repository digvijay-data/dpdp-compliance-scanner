"""Row-level answers that need both the data and the manifest: rows past retention, people who withdrew consent."""

from __future__ import annotations

from datetime import date, datetime, timedelta

from .detect import parse_date
from .models import Inventory, Unit
from .policy import Policy


def _day(v) -> date | None:
    if isinstance(v, datetime):
        return v.date()
    return v if isinstance(v, date) else parse_date(str(v)) if v else None


def collect(units: list[Unit], policy: Policy, inv: Inventory, today: date) -> None:
    tables = {u.asset_id: u for u in units if u.table is not None}
    stale: dict[str, dict] = {}
    for aid, u in tables.items():
        p = policy.purpose_for(aid)
        if not p or not p.retention_days or not p.date_column:
            continue
        if p.date_column not in u.table.columns:
            stale[aid] = {"error": f"column {p.date_column} not found"}
            continue
        cutoff = today - timedelta(days=p.retention_days)
        days = [_day(v) for v in u.table.columns[p.date_column]]
        old = [d for d in days if d and d < cutoff]
        stale[aid] = {"count": len(old), "rows": u.table.rows, "total": u.table.total_rows or u.table.rows, "cutoff": cutoff.isoformat(), "oldest": min(old).isoformat() if old else None,
                      "date_column": p.date_column}
    inv.facts["retention"] = stale

    c = policy.consent_log
    if not c:
        return
    log, people = tables.get(c.table), tables.get(c.people)
    need = [x for x in (c.subject, c.status) if log and x not in log.table.columns]
    if not log or not people or need or c.subject not in people.table.columns:
        inv.facts["consent"] = {"error": f"could not read consent log {c.table} against {c.people}"}
        return
    partial = [t.asset_id for t in (log, people) if (t.table.total_rows or 0) > t.table.rows]
    if partial:  # half a consent log would report people as withdrawn who agreed again later
        inv.facts["consent"] = {"error": f"{' and '.join(partial)} only read in part, scan again with a higher --max-rows"}
        return
    rows = list(zip(log.table.columns[c.subject], log.table.columns[c.status],
                    log.table.columns.get(c.at) or range(log.table.rows)))
    rows.sort(key=lambda r: str(r[2]) if c.at else r[2])
    latest = {str(s): str(st).lower() for s, st, _ in rows}
    ids = [str(v) for v in people.table.columns[c.subject]]
    held = [i for i in ids if latest.get(i) == c.withdrawn.lower()]
    inv.facts["consent"] = {"people": len(ids), "no_record": sum(i not in latest for i in ids), "withdrawn_but_held": len(held),
                            "people_table": c.people, "log_table": c.table}
