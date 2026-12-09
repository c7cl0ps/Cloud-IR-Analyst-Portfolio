"""Generate synthetic data and load it into the Kusto emulator: one database per ingestion profile.

`harbourline` is the organisation's workspace as configured (baseline + optional sources).
`harbourline_baseline` is the same week with the optional sources switched off. A database
only gets the tables its profile ingests, so a query for, say, MicrosoftGraphActivityLogs
against the baseline profile fails exactly as it would in a real workspace that doesn't ingest
it, and the kit has to handle it.

Usage: python -m itk.load
"""
from __future__ import annotations

import csv
import io
import json

from synthetic.generate import generate

from .kusto import Kusto
from .schema import ALWAYS_PRESENT, TABLES

CHUNK = 400  # rows per inline-ingest command; inline ingestion is for small test data only

# Local stand-in for Sentinel's _GetWatchlist(). Same output columns we rely on (SearchKey,
# WatchlistItem), so detection KQL is portable between the emulator and Sentinel.
GET_WATCHLIST_FN = (".create-or-alter function with (docstring='local _GetWatchlist shim') "
                    "_GetWatchlist(alias:string) { Watchlist | where WatchlistAlias == alias "
                    "| project SearchKey, WatchlistItem }")


def _cell(value, kusto_type: str) -> str:
    if value is None:
        return ""
    if kusto_type == "dynamic":
        return json.dumps(value, separators=(",", ":"))
    if kusto_type == "bool":
        return "true" if value else "false"
    return str(value)


def _csv(rows: list[dict], columns: list[tuple[str, str]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    for r in rows:
        w.writerow([_cell(r.get(name), typ) for name, typ in columns])
    return buf.getvalue()


def load(k: Kusto | None = None) -> None:
    k = k or Kusto()
    if not k.ping():
        raise SystemExit("Kusto emulator not reachable. Run: docker compose -f kusto/docker-compose.yml up -d")
    out = generate()
    # The generator's own list is authoritative (a stale folder on disk must never be loaded).
    truth = json.loads((out / "ground_truth.json").read_text())
    current = set(truth["profiles"])
    for row in k.mgmt("NetDefaultDB", ".show databases"):
        name = row.get("DatabaseName", "")
        stale = name.startswith("tenant_") or (name.startswith(truth["tenant"]) and name not in current)
        if stale:   # an old multi-tenant database, or a profile removed from tenants.yaml
            k.mgmt("NetDefaultDB", f".drop database {name} ifexists")
            print(f"dropped stale database {name}")
    for tdir in sorted(out / t for t in current):
        db = tdir.name
        k.mgmt("NetDefaultDB", f".drop database {db} ifexists")
        k.mgmt("NetDefaultDB", f".create database {db} volatile")
        present = {f.stem for f in tdir.glob("*.jsonl")} | ALWAYS_PRESENT
        for table in sorted(present):
            cols = TABLES[table]
            k.mgmt(db, f".create table {table} (" + ", ".join(f"{n}:{t}" for n, t in cols) + ")")
            path = tdir / f"{table}.jsonl"
            rows = [json.loads(line) for line in path.open(encoding="utf-8")] if path.exists() else []
            for i in range(0, len(rows), CHUNK):
                k.mgmt(db, f".ingest inline into table {table} <|\n" + _csv(rows[i:i + CHUNK], cols))
        k.mgmt(db, GET_WATCHLIST_FN)
        counts = {t: k.query(db, f"{t} | count")[0]["Count"] for t in sorted(present)}
        print(f"{db}: {counts}")


if __name__ == "__main__":
    load()
