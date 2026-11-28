#!/usr/bin/env python3
"""
capture_screenshots.py: Cloud SOC Lab :: regenerate the evidence screenshots in assets/.

Run after the lab is up and populated (see LocalShackLab.html, "Reproduce the Lab"):
    python capture_screenshots.py            # all
    python capture_screenshots.py p1-exfil   # one

Uses headless Microsoft Edge with a throwaway profile (your own browser profile isn't touched).
Kibana views are real pages from the running stack. deployed-resources.png is the real
output of list_resources.py, rendered as a terminal-style page (no username or path in the prompt).
"""
import html
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ASSETS = HERE / "assets"
KB = "http://localhost:5601"
ES = "http://localhost:9200"
INDEX = "cloudtrail-logs-v1"
EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]

# screenshot name -> (event.action, detection_name prefix) of the document to show
EVIDENCE = {
    "evidence-p1-exfil": ("GetObject", "Sensitive Data Exfiltration"),
    "evidence-p2-baseline": ("GetItem", "Baseline"),
    "evidence-p2-imds": ("AssumeRole", "IMDS Credential Theft"),
    "evidence-p2-scan": ("Scan", "Bulk Database Read"),
    "evidence-p3-snapshot": ("ModifyDBSnapshotAttribute", "Unauthorized Snapshot Sharing"),
}
DISCOVER_COLUMNS = ["event.action", "detection_name", "severity", "source.ip", "mitre_technique",
                    "pathway", "userAgent", "userIdentity"]


def get_json(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def edge():
    for p in EDGE_CANDIDATES:
        if os.path.exists(p):
            return p
    sys.exit("Microsoft Edge not found")


def shoot(url, out: Path, width, height, wait_ms=25000, timeout_s=150):
    """msedge.exe returns immediately and writes the PNG asynchronously, so wait until the file
    has actually been (re)written and its size has stopped changing before moving on. Captures
    therefore run strictly one at a time, and a capture that never lands is an error, not a pass."""
    before = out.stat().st_mtime if out.exists() else 0
    profile = tempfile.mkdtemp(prefix="edge-capture-")
    subprocess.run([edge(), "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                    f"--user-data-dir={profile}", f"--window-size={width},{height}",
                    f"--virtual-time-budget={wait_ms}", f"--screenshot={out}", url],
                   check=True, capture_output=True, timeout=60)
    deadline, last_size = time.time() + timeout_s, -1
    while time.time() < deadline:
        if out.exists() and out.stat().st_mtime > before:
            size = out.stat().st_size
            if size == last_size and size > 0:
                print(f"  {out.name} ({size // 1024} KB)  <- {url[:80]}")
                return
            last_size = size
        time.sleep(2)
    sys.exit(f"capture of {out.name} never completed")


def data_view_id():
    for dv in get_json(f"{KB}/api/data_views")["data_view"]:
        if dv["title"] == "cloudtrail-logs-*":
            return dv["id"]
    sys.exit("data view cloudtrail-logs-* missing: create it, then run create_dashboards.py")


def doc_id(action, detection_prefix):
    hits = get_json(f"{ES}/{INDEX}/_search?size=50")["hits"]["hits"]
    for h in hits:
        s = h["_source"]
        if s["event"]["action"] == action and s["detection_name"].startswith(detection_prefix):
            return h["_id"]
    sys.exit(f"no document for {action} / {detection_prefix}")


def terminal_page() -> Path:
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    out = subprocess.run([sys.executable, str(HERE / "list_resources.py")], capture_output=True,
                         text=True, encoding="utf-8", env=env, cwd=HERE).stdout
    page = Path(tempfile.mkdtemp()) / "terminal.html"
    page.write_text(
        "<html><body style='margin:0;background:#fff'><pre style=\"margin:0;padding:12px 14px;"
        "font:15px/1.35 'Cascadia Mono',Consolas,monospace;color:#1e1e1e\">"
        "<span style='color:#0a7d2c'>PS&gt;</span> <span style='color:#b8860b'>python</span> list_resources.py\n"
        + html.escape(out) + "</pre></body></html>", encoding="utf-8")
    return page


def wait_for_kibana(timeout_s=300):
    """Kibana's healthcheck passes before its API serves; poll until it actually answers."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            if get_json(f"{KB}/api/status")["status"]["overall"]["level"] == "available":
                return
        except Exception:
            pass
        time.sleep(5)
    sys.exit("Kibana not available")


def hide_announcements():
    """Kibana's own 'Hide announcements' advanced setting: no feature tours in the captures."""
    req = urllib.request.Request(f"{KB}/api/kibana/settings", method="POST",
                                 data=json.dumps({"changes": {"hideAnnouncements": True}}).encode(),
                                 headers={"kbn-xsrf": "true", "Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=30).close()


def main(only=None):
    ASSETS.mkdir(exist_ok=True)
    wait_for_kibana()
    hide_announcements()
    dv = data_view_id()
    g = "_g=(time:(from:now-30d,to:now%2B1d))"
    jobs = {
        "deployed-resources": lambda o: shoot(terminal_page().as_uri(), o, 940, 600, 2000),
        "kibana-dashboard": lambda o: shoot(f"{KB}/app/dashboards#/view/soc-cloudtrail-dashboard?{g}", o, 1600, 1100),
        "kibana-discover": lambda o: shoot(
            f"{KB}/app/discover#/?{g}&_a=(dataSource:(dataViewId:'{dv}',type:dataView),"
            f"columns:!({','.join(DISCOVER_COLUMNS)}),sort:!(!('@timestamp',desc)))", o, 1850, 1420),
    }
    for name, (action, det) in EVIDENCE.items():
        jobs[name] = (lambda a, d: lambda o: shoot(
            f"{KB}/app/discover#/doc/{dv}/{INDEX}?id={doc_id(a, d)}", o, 820, 1430))(action, det)
    for name, job in jobs.items():
        if only and only not in name:
            continue
        job(ASSETS / f"{name}.png")
        time.sleep(1)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
