"""Searching events with a small query language:

    user:alice kind:auth_failure host:web1 since:2h        fields, all of which must match
    ip:203.0.113.5 severity:high until:2026-12-20          dates or ages (30m, 2h, 7d)
    "invalid user" sudo                                    anything else is looked for in the message

Values are always passed to SQLite as parameters, never pasted into the query.
"""
from __future__ import annotations

import re
import shlex
from datetime import datetime, timedelta, timezone

FIELDS = {"user", "ip", "host", "kind", "source", "severity", "file"}
SEVERITIES = ["info", "low", "medium", "high", "critical"]


def _when(v: str, now: datetime) -> str:
    m = re.fullmatch(r"(\d+)([mhd])", v)
    if m:
        n, unit = int(m[1]), m[2]
        return (now - timedelta(**{"m": {"minutes": n}, "h": {"hours": n}, "d": {"days": n}}[unit])).isoformat(timespec="seconds")
    t = datetime.fromisoformat(v)
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")


def build(query: str, now: datetime | None = None, limit: int = 500) -> tuple[str, list]:
    now = now or datetime.now(timezone.utc)
    where, args = [], []
    try:
        parts = shlex.split(query)
    except ValueError:
        parts = query.split()
    for p in parts:
        k, sep, v = p.partition(":")
        k = k.lower()
        if sep and v and k in FIELDS:
            if k == "severity" and v.endswith("+") and v[:-1] in SEVERITIES:
                levels = SEVERITIES[SEVERITIES.index(v[:-1]):]
                where.append(f"severity IN ({', '.join('?' * len(levels))})")
                args += levels
            else:
                where.append(f"lower({k}) = lower(?)")
                args.append(v)
        elif sep and v and k in ("since", "until"):
            where.append("at >= ?" if k == "since" else "at <= ?")
            args.append(_when(v, now) if k == "since" or re.fullmatch(r"\d+[mhd]", v) else _when(v, now) if "T" in v else v + "T23:59:59+00:00")
        elif p:
            where.append("(message LIKE ? OR raw LIKE ?)")
            args += [f"%{p}%"] * 2
    sql = "SELECT id, at, host, source, kind, user, ip, severity, message, details FROM events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    return sql + " ORDER BY at DESC, id DESC LIMIT ?", args + [limit]
