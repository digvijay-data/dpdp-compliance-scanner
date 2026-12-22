"""Read tables from any SQLAlchemy database (SQLite, PostgreSQL and MySQL are the usual ones). SELECT only."""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import MetaData as SAMeta
from sqlalchemy import Table as SATable
from sqlalchemy import create_engine, func, inspect, select
from sqlalchemy.engine import make_url

from ..models import Table, Unit


def _connect(url: str):
    u = make_url(url)
    if u.get_backend_name() == "sqlite" and u.database and u.database != ":memory:":
        # open read-only, so a wrong path is an error instead of a new empty file
        return create_engine(f"sqlite:///file:{u.database}?mode=ro&uri=true")
    engine = create_engine(url)
    if u.get_backend_name() == "postgresql":
        engine = engine.execution_options(postgresql_readonly=True)
    return engine


def read_database(url: str, system: str, max_rows: int = 50_000) -> Iterator[Unit]:
    engine = _connect(url)
    try:
        insp = inspect(engine)
        default = insp.default_schema_name
        schemas = [s for s in insp.get_schema_names() if s not in ("information_schema", "mysql", "sys", "performance_schema", "temp")
                   and not s.startswith("pg_")]
        for schema in schemas or [None]:
            for name in insp.get_table_names(schema=schema):
                shown = name if schema in (None, default, "main") else f"{schema}.{name}"
                t = SATable(name, SAMeta(), schema=schema, autoload_with=engine, resolve_fks=False)
                pk = [c.name for c in t.primary_key.columns]
                foreign = {fk["constrained_columns"][0]: (fk["referred_table"], fk["referred_columns"][0])
                           for fk in insp.get_foreign_keys(name, schema=schema) if len(fk["constrained_columns"]) == 1}
                with engine.connect() as con:
                    total = con.execute(select(func.count()).select_from(t)).scalar_one()
                    query = select(t).limit(max_rows)
                    if pk:
                        query = query.order_by(*t.primary_key.columns)
                    rows = con.execute(query).all()
                cols = {c.name: [r[i] for r in rows] for i, c in enumerate(t.columns)}
                yield Unit(f"{system}.{shown}", system, "database",
                           Table(shown, cols, pk[0] if len(pk) == 1 else None, foreign, total),
                           meta={"dialect": engine.dialect.name, "columns": list(cols), "rows_read": len(rows), "total_rows": total})
    finally:
        engine.dispose()
