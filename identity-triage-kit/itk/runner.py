"""Runs the repo's KQL (rules + enrichments) against a tenant database, ingestion-aware.

The same three steps happen in the Logic App:
  1. capability probe  -> which tables does this tenant ingest?
  2. run the rule      -> only if its required tables exist
  3. run enrichments   -> each one only if its `// requires:` tables exist; otherwise skipped
                          with a reason (the reason ends up on the analyst's card)
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml

from . import ROOT
from .kusto import Kusto

CAPABILITY_PROBE = (ROOT / "enrichment" / "_capability_probe.kql").read_text()


def capabilities(k: Kusto, db: str) -> set[str]:
    """Tables present, plus feature capabilities that a table being present doesn't prove.
    Example: SigninLogs exists in every tenant with P1+, but risk fields are only populated
    with Entra ID P2. Without this check you'd score "not risky" when the truth is "unknown".
    Same .kql file the playbook runs."""
    probe = k.query(db, CAPABILITY_PROBE)[0]["Probe"]
    caps = set(probe["tables"])
    if probe["riskPopulated"]:
        caps.add("IdentityProtection")
    return caps


# --- rules --------------------------------------------------------------------------------

@dataclass
class Rule:
    path: Path
    name: str
    query: str
    required_tables: list[str]

    @classmethod
    def load(cls, path: Path | str) -> "Rule":
        path = ROOT / path if not Path(path).is_absolute() else Path(path)
        doc = yaml.safe_load(path.read_text())
        tables = [t for c in doc.get("requiredDataConnectors", []) for t in c.get("dataTypes", [])]
        return cls(path, doc["name"], doc["query"], tables)

    def with_lookback(self, lookback: str) -> str:
        """Replay a longer window locally; Sentinel runs the file as-is (1h)."""
        q, n = re.subn(r"^let lookback\s*=\s*[^;]+;", f"let lookback = {lookback};", self.query, count=1, flags=re.M)
        if not n:
            raise ValueError(f"{self.path.name}: query must start with `let lookback = <timespan>;`")
        return q


def run_rule(k: Kusto, db: str, rule: Rule, caps: set[str], lookback: str = "8d") -> list[dict] | None:
    """Returns alert rows, or None if this tenant doesn't ingest what the rule needs."""
    if any(t not in caps for t in rule.required_tables):
        return None
    return k.query(db, rule.with_lookback(lookback))


# --- enrichments --------------------------------------------------------------------------

@dataclass
class Enrichment:
    name: str
    body: str
    requires: list[str]
    params: list[tuple[str, str]]
    scope: str  # "tenant" or "mssp"
    returns: str = "row"  # "row" = one summary row; "rows" = a table (e.g. one row per account)

    @classmethod
    def load(cls, path: Path) -> "Enrichment":
        text = path.read_text()
        req = re.search(r"^//\s*requires:\s*(.+)$", text, re.M)
        par = re.search(r"^//\s*params:\s*(.+)$", text, re.M)
        scope = re.search(r"^//\s*scope:\s*(\w+)", text, re.M)
        returns = re.search(r"^//\s*returns:\s*(\w+)", text, re.M)
        params = [tuple(p.strip().split(":")) for p in par.group(1).split(",")] if par else []
        return cls(path.stem, text, [t.strip() for t in req.group(1).split(",")] if req else [],
                   params, scope.group(1) if scope else "tenant", returns.group(1) if returns else "row")

    def render(self, values: dict, source_refs: list[str] | None = None) -> str:
        """source_refs expands __ALL_TENANTS_<Table>__: each ref is a table prefix such as
        'database("tenant_a")' (emulator) or 'workspace("<workspace-id>")' (Sentinel)."""
        lets = []
        for pname, ptype in self.params:
            v = values[pname]
            if ptype == "datetime":
                lit = f"datetime({v.isoformat() if isinstance(v, datetime) else v})"
            elif ptype == "dynamic":
                lit = f"dynamic({json.dumps(v)})"
            elif ptype in ("int", "long", "real"):
                lit = str(int(v) if ptype != "real" else float(v))
            else:
                lit = json.dumps(str(v))  # JSON string escaping is valid KQL string escaping
            lets.append(f"let {pname} = {lit};")
        body = self.body
        if "__ALL_TENANTS_" in body:
            def expand(m):
                table = m.group(1)
                refs = ", ".join(f"{ref}.{table}" for ref in (source_refs or []))
                return f"(union isfuzzy=true {refs})"
            body = re.sub(r"__ALL_TENANTS_(\w+)__", expand, body)
        return "\n".join(lets) + "\n" + body


def load_enrichments(detection: str) -> list[Enrichment]:
    return [Enrichment.load(p) for p in sorted((ROOT / "enrichment" / detection).glob("*.kql"))]


def local_refs(dbs: list[str]) -> list[str]:
    """Emulator equivalent of the Logic App's workspace("<id>") list."""
    return [f'database("{d}")' for d in dbs]
