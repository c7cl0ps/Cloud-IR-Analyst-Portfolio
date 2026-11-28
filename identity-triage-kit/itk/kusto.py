"""Minimal Kusto REST client (stdlib only) for the local emulator.

The emulator speaks the same REST API as Azure Data Explorer:
  POST /v1/rest/query  {"db": ..., "csl": "<KQL>"}
  POST /v1/rest/mgmt   {"db": ..., "csl": ".<control command>"}
It takes no auth, which is why this client is local-only. In Sentinel the Logic App
uses the Azure Monitor Logs connector with a managed identity instead.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

DEFAULT_URL = os.environ.get("ITK_KUSTO_URL", "http://localhost:8080")


class KustoError(RuntimeError):
    pass


class Kusto:
    def __init__(self, url: str = DEFAULT_URL, timeout: int = 60):
        self.url = url.rstrip("/")
        self.timeout = timeout

    def _post(self, path: str, db: str, csl: str) -> list[dict]:
        body = json.dumps({"db": db, "csl": csl}).encode()
        req = urllib.request.Request(self.url + path, data=body, method="POST", headers={
            "Content-Type": "application/json; charset=utf-8", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                payload = json.load(r)
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")
            raise KustoError(f"{e.code} from Kusto: {detail[:2000]}\n--- query ---\n{csl[:2000]}") from None
        table = payload["Tables"][0]  # v1: the first table is the primary result
        cols = [c["ColumnName"] for c in table["Columns"]]
        return [dict(zip(cols, row)) for row in table["Rows"]]

    def query(self, db: str, kql: str) -> list[dict]:
        return self._post("/v1/rest/query", db, kql)

    def mgmt(self, db: str, command: str) -> list[dict]:
        return self._post("/v1/rest/mgmt", db, command)

    def ping(self) -> bool:
        try:
            self.mgmt("NetDefaultDB", ".show version")
            return True
        except Exception:
            return False
