"""python -m logwatch <command>   (each takes --db, default logwatch.db)

  ingest FILE... [--year 2026] [--host NAME] [--all]   read logs (line logs: only what's new), then run the rules
  collect [--out DIR] [--count 2000]                   Windows: export and read the Security, System and Task Scheduler logs
  search QUERY                                         e.g. "user:alice kind:auth_failure since:2h"
  alerts                                               every alert
  incidents [--all]                                    open incidents (or all)
  incident ID                                          one incident with its alerts and timeline
  close ID [--note TEXT] | reopen ID
  serve [--port 8769]                                  the dashboard, on this computer only
  lab DIR                                              safe practice logs (Linux, Windows and web) with two attacks
"""
from __future__ import annotations

import argparse
import json
import sys

from . import lab
from .monitor import Monitor
from .server import serve
from .store import Store


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="logwatch", description="A mini SIEM: Windows and Linux logs in one format, searched and correlated into incidents.")
    ap.add_argument("--db", default="logwatch.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("ingest")
    i.add_argument("files", nargs="+")
    i.add_argument("--year", type=int, help="the year for classic syslog lines, which leave it out (default: this year)")
    i.add_argument("--host", default="web", help="the host name for web logs that don't say")
    i.add_argument("--all", action="store_true", help="read whole files again (repeats are skipped)")
    c = sub.add_parser("collect")
    c.add_argument("--out", default=".")
    c.add_argument("--count", type=int, default=2000)
    sub.add_parser("search").add_argument("query")
    sub.add_parser("alerts")
    inc = sub.add_parser("incidents")
    inc.add_argument("--all", action="store_true")
    sub.add_parser("incident").add_argument("id", type=int)
    cl = sub.add_parser("close")
    cl.add_argument("id", type=int)
    cl.add_argument("--note", default="")
    sub.add_parser("reopen").add_argument("id", type=int)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8769)
    sub.add_parser("lab").add_argument("dir")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    if a.cmd == "lab":
        for f in lab.make(a.dir):
            print(f"Wrote {f}")
        return 0
    if a.cmd == "serve":
        serve(a.db, a.port)
        return 0
    store = Store(a.db)
    m = Monitor(store)
    try:
        if a.cmd in ("ingest", "collect"):
            if a.cmd == "ingest":
                for f in a.files:
                    r = m.ingest(f, a.year, a.host, from_last=not a.all)
                    print(f"{f}: {r['format']}, {r['parsed']} events read, {r['new']} new")
            else:
                for r in m.collect_windows(a.out, a.count):
                    print(f"{r['log']}: {r.get('error') or str(r['new']) + ' new events'}")
            added = m.analyze()
            for x in added:
                print(f"  [{x['severity'].upper()}] {x['rule']} {x['title']}")
            print(f"{len(added)} new alerts; {m.status()['open']} open incidents.")
            return 2 if any(x["severity"] in ("high", "critical") for x in added) else 0
        if a.cmd == "search":
            for e in m.search(a.query):
                print(f"{e['at']}  {e['host']:12} {e['kind']:17} {e['severity']:6} {e['user'] or '-':12} {e['ip'] or '-':16} {e['message']}")
        elif a.cmd == "alerts":
            for x in store.q("SELECT * FROM alerts ORDER BY at"):
                print(f"{x['at']}  [{x['severity'].upper()}] {x['rule']} {x['title']} (incident {x['incident_id']})")
        elif a.cmd == "incidents":
            for x in store.q("SELECT * FROM incidents " + ("" if a.all else "WHERE status = 'open' ") + "ORDER BY last DESC"):
                print(f"#{x['id']:<4} {x['severity']:8} {x['status']:6} {x['first']} → {x['last']}  {x['title']}")
        elif a.cmd == "incident":
            r = m.incident(a.id)
            print(json.dumps(r, indent=2) if r else "No such incident.")
        elif a.cmd == "close":
            m.close_incident(a.id, a.note)
            print(f"Incident {a.id} closed.")
        elif a.cmd == "reopen":
            m.reopen_incident(a.id)
            print(f"Incident {a.id} reopened.")
    except (OSError, RuntimeError, ValueError, SyntaxError) as e:  # SyntaxError: XML that is not well-formed
        print(f"Error: {e}", file=sys.stderr)
        return 1
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
