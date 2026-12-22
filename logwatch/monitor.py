"""Reading logs into the store, running the rules, keeping incidents up to date, and the dashboard's summary."""
from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

from . import parsers, rules
from .search import build as build_query
from .store import Store, iso

LOOKBACK_DAYS = 2  # the rules look at events this far back from the newest one
MAX_READ = 50 * 1024 * 1024


class Monitor:
    def __init__(self, store: Store):
        self.s = store

    # ---------- reading ----------
    def ingest(self, path: str | Path, year: int | None = None, host: str = "web", from_last: bool = True) -> dict:
        """Read a log file. Line-based logs are read from where the last run stopped (a rotated or replaced log
        is read from the start); Windows XML and JSON exports are read whole, and repeats are skipped."""
        p = Path(path)
        size = p.stat().st_size
        with open(p, "rb") as f:
            head = f.read(64).lstrip()
        whole = head.startswith((b"<", b"[", b"\xef\xbb\xbf<", b"\xef\xbb\xbf["))
        offsets = self.s.meta("offsets", {})
        key = str(p.resolve())
        start = 0 if whole or not from_last or offsets.get(key, 0) > size else offsets.get(key, 0)
        with open(p, "rb") as f:
            f.seek(start)
            chunk = f.read(MAX_READ)
        if not whole:
            chunk = chunk[:chunk.rfind(b"\n") + 1]  # whole lines only; a half-written one waits for the next run
            offsets[key] = start + len(chunk)
            self.s.set_meta("offsets", offsets)
        fmt, events = parsers.parse_text(chunk.decode("utf-8-sig", errors="replace"), year, host)
        new = self.s.add_events(events, p.name)
        return {"format": fmt, "parsed": len(events), "new": new}

    def collect_windows(self, out_dir: str | Path, count: int = 2000) -> list[dict]:
        """On Windows: export the newest Security, System and Task Scheduler events with wevtutil and read them.
        Reading the Security log needs an administrator window."""
        if os.name != "nt":
            raise RuntimeError("collect works on Windows; elsewhere, read your logs with: python -m logwatch ingest FILE")
        out = []
        for log in ("Security", "System", "Microsoft-Windows-TaskScheduler/Operational"):
            dest = Path(out_dir) / f"{log.split('/')[0].replace('Microsoft-Windows-', '')}.xml"
            res = subprocess.run(["wevtutil", "qe", log, f"/c:{count}", "/rd:true", "/f:xml"], capture_output=True, text=True, encoding="utf-8", errors="replace")
            if res.returncode != 0:
                out.append({"log": log, "error": res.stderr.strip() or "wevtutil failed (run as administrator for the Security log)"})
                continue
            dest.write_text(res.stdout, encoding="utf-8")
            out.append({"log": log} | self.ingest(dest))
        return out

    # ---------- rules and incidents ----------
    def analyze(self, limits: dict | None = None) -> list[dict]:
        newest = self.s.q("SELECT MAX(at) AS t FROM events")[0]["t"]
        if not newest:
            return []
        since = (datetime.fromisoformat(newest) - timedelta(days=LOOKBACK_DAYS)).isoformat(timespec="seconds")
        events = self.s.q("SELECT * FROM events WHERE at >= ? ORDER BY at, id", since)
        added = []
        for a in rules.check(events, limits):
            aid = self.s.add_alert(a)
            if aid:
                added.append({"id": aid, "rule": a.rule, "severity": a.severity, "title": a.title, "detail": a.detail, "at": a.at})
        self.update_incidents()
        return added

    def update_incidents(self) -> None:
        recent = self.s.q("SELECT * FROM (SELECT * FROM alerts ORDER BY at DESC LIMIT 5000) ORDER BY at")
        by_id = {a["id"]: a for a in recent}
        for g in rules.group(recent):
            members = [by_id[i] for i in g["alerts"]]
            existing = sorted({m["incident_id"] for m in members if m["incident_id"]})
            top = max(members, key=lambda m: rules.SEV[m["severity"]])
            hosts = sorted({m["host"] for m in members if m["host"]})
            title = (f"Possible break-in on {', '.join(hosts) or 'a host'}: a way in and a foothold" if g["chain"]
                     else top["title"] + (f" (and {len(members) - 1} more)" if len(members) > 1 else ""))
            fields = (g["first"], g["last"], g["severity"], title, sorted(g["entities"]), sorted(g["rules"]), int(g["chain"]))
            if existing:
                iid = existing[0]
                old = self.s.q("SELECT status FROM incidents WHERE id = ?", iid)[0]
                grew = any(m["incident_id"] is None for m in members)
                self.s.run("""UPDATE incidents SET first = ?, last = ?, severity = ?, title = ?, entities = ?, rules = ?, chain = ?,
                              status = CASE WHEN ? THEN 'open' ELSE status END, closed = CASE WHEN ? THEN NULL ELSE closed END WHERE id = ?""",
                           fields[0], fields[1], fields[2], fields[3], json.dumps(fields[4]), json.dumps(fields[5]), fields[6],
                           int(grew and old["status"] == "closed"), int(grew and old["status"] == "closed"), iid)
            else:
                iid = self.s.run("INSERT INTO incidents (opened, first, last, severity, title, entities, rules, chain) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                 iso(), fields[0], fields[1], fields[2], fields[3], json.dumps(fields[4]), json.dumps(fields[5]), fields[6])
            for m in members:
                if m["incident_id"] != iid:
                    self.s.run("UPDATE alerts SET incident_id = ? WHERE id = ?", iid, m["id"])

    def close_incident(self, iid: int, note: str = "") -> None:
        self.s.run("UPDATE incidents SET status = 'closed', closed = ?, note = ? WHERE id = ?", iso(), note or None, iid)

    def reopen_incident(self, iid: int) -> None:
        self.s.run("UPDATE incidents SET status = 'open', closed = NULL WHERE id = ?", iid)

    # ---------- reading back ----------
    def search(self, query: str, limit: int = 500) -> list[dict]:
        sql, args = build_query(query, limit=limit)
        return self.s.q(sql, *args)

    def incident(self, iid: int) -> dict | None:
        rows = self.s.q("SELECT * FROM incidents WHERE id = ?", iid)
        if not rows:
            return None
        inc = rows[0]
        inc["alerts"] = self.s.q("SELECT * FROM alerts WHERE incident_id = ? ORDER BY at", iid)
        ids = sorted({e for a in inc["alerts"] for e in a["events"]})[:500]
        inc["timeline"] = self.s.q(f"SELECT id, at, host, kind, user, ip, severity, message FROM events WHERE id IN ({', '.join('?' * len(ids))}) ORDER BY at", *ids) if ids else []  # securecode: ignore SC005 -- only placeholders are joined
        return inc

    def status(self) -> dict:
        hours = self.s.q("SELECT substr(at, 1, 13) AS hour, COUNT(*) AS n, SUM(kind = 'auth_failure') AS fails FROM events GROUP BY hour ORDER BY hour DESC LIMIT 72")[::-1]
        return {
            "events": self.s.q("SELECT COUNT(*) AS n FROM events")[0]["n"],
            "hours": hours,
            "kinds": self.s.q("SELECT kind, COUNT(*) AS n FROM events GROUP BY kind ORDER BY n DESC"),
            "hosts": self.s.q("SELECT host, COUNT(*) AS n, SUM(severity IN ('medium', 'high')) AS notable FROM events GROUP BY host ORDER BY n DESC LIMIT 10"),
            "users": self.s.q("SELECT user, COUNT(*) AS n, SUM(kind = 'auth_failure') AS fails FROM events WHERE user != '' GROUP BY user ORDER BY fails DESC, n DESC LIMIT 10"),
            "alerts": self.s.q("SELECT id, rule, severity, title, detail, at, host, user, ip, incident_id FROM alerts ORDER BY at DESC LIMIT 200"),
            "incidents": self.s.q("SELECT * FROM incidents ORDER BY status = 'closed', last DESC LIMIT 100"),
            "open": self.s.q("SELECT COUNT(*) AS n FROM incidents WHERE status = 'open'")[0]["n"],
        }
