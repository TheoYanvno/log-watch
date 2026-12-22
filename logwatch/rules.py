"""Detection rules that look across events, and joining their alerts into incidents.

Each alert names the rule, the threshold and the events behind it. Alerts that share a user, an address or a host
within an hour become one incident, and an incident with both a way in (password guessing that worked, spraying)
and a sign of a foothold (a new admin, a new service, a cleared log, a suspicious command) is raised to critical.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

LIMITS = {"brute": 5, "brute_window": 10, "then_success": 3, "then_window": 30, "spray_users": 5, "spray_window": 30, "lockouts": 3, "lockout_window": 30,
          "new_admin_hours": 24, "incident_join_minutes": 60}
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
WAY_IN = {"LW002", "LW003"}
FOOTHOLD = {"LW004", "LW005", "LW006", "LW007"}

# Commands attackers use and admins rarely do: encoded or downloaded PowerShell, Windows tools abused to fetch or run
# code ("living off the land"), and shells piped from the internet.
SUSPICIOUS_COMMANDS = [
    (r"powershell.*\s-(e|ec|enc|encodedcommand)\s", "PowerShell with an encoded (hidden) command"),
    (r"(iex|invoke-expression).*(downloadstring|invoke-webrequest|iwr|net\.webclient)", "PowerShell downloading and running code"),
    (r"(downloadstring|downloadfile)\(", "PowerShell downloading a file"),
    (r"certutil.*-urlcache", "certutil used to download a file"),
    (r"bitsadmin.*/transfer", "bitsadmin used to download a file"),
    (r"mshta(\.exe)?\s+(https?:|javascript:|vbscript:)", "mshta running a script from the web"),
    (r"rundll32(\.exe)?.*javascript:", "rundll32 running script"),
    (r"regsvr32.*/i:https?:", "regsvr32 loading a script from the web"),
    (r"(curl|wget)\s[^|]*\|\s*(ba|z|da)?sh", "a script downloaded straight into a shell"),
    (r"vssadmin.*delete\s+shadows|wmic.*shadowcopy.*delete|wbadmin.*delete", "backups (shadow copies) being deleted, as ransomware does"),
    (r"(net|net1)(\.exe)?\s+user\s+\S+\s+\S+\s+/add", "an account created from the command line"),
    (r"(mimikatz|sekurlsa|lsadump|procdump.*lsass)", "a password-stealing tool"),
    (r"bash\s+-i\s+>&\s*/dev/tcp/|nc(\.exe)?\s.*-e\s", "a reverse shell"),
]
SUSPICIOUS_RE = [(re.compile(p, re.I), why) for p, why in SUSPICIOUS_COMMANDS]
ODD_PLACES = re.compile(r"(\\temp\\|\\appdata\\|\\users\\public\\|\\downloads\\|\\programdata\\[^\\]+\.exe|/tmp/|/dev/shm/)", re.I)


@dataclass
class Alert:
    rule: str
    severity: str
    title: str
    detail: str
    at: str
    host: str = ""
    user: str = ""
    ip: str = ""
    events: list = field(default_factory=list)  # event ids

    @property
    def key(self) -> str:
        return f"{self.rule}|{self.host}|{self.user}|{self.ip}|{self.at[:15]}"


def _t(e: dict) -> datetime:
    return datetime.fromisoformat(e["at"])


def _window(events: list[dict], minutes: int):
    j = 0
    for i, first in enumerate(events):
        j = max(j, i)
        end = _t(first) + timedelta(minutes=minutes)
        while j + 1 < len(events) and _t(events[j + 1]) <= end:
            j += 1
        yield first, events[i:j + 1]


def check(events: list[dict], limits: dict | None = None) -> list[Alert]:
    """events: dicts from the store (with id), sorted by time."""
    L = {**LIMITS, **(limits or {})}
    out: list[Alert] = []
    fails = [e for e in events if e["kind"] == "auth_failure"]
    # LW001: repeated failures for one account, or from one address
    for field_ in ("user", "ip"):
        groups = defaultdict(list)
        for e in fails:
            if e[field_]:
                groups[(e["host"], e[field_])].append(e)
        for (host, who), es in groups.items():
            for first, win in _window(es, L["brute_window"]):
                if len(win) >= L["brute"]:
                    users = sorted({e["user"] for e in win if e["user"]})
                    out.append(Alert("LW001", "medium", f"Repeated failed sign-ins {'for ' + who if field_ == 'user' else 'from ' + who}",
                                     f"{len(win)} failed sign-ins on {host} within {L['brute_window']} minutes (the limit is {L['brute']})"
                                     + (f", for {', '.join(users[:5])}" if field_ == "ip" and users else "") + ".", first["at"], host,
                                     who if field_ == "user" else "", who if field_ == "ip" else "", [e["id"] for e in win]))
                    break
    # LW002: failures and then a success from the same address
    by_ip = defaultdict(list)
    for e in events:
        if e["ip"] and e["kind"] in ("auth_failure", "auth_success"):
            by_ip[e["ip"]].append(e)
    for ip, es in by_ip.items():
        streak: list[dict] = []
        for e in es:
            if e["kind"] == "auth_failure":
                streak = [x for x in streak if _t(e) - _t(x) <= timedelta(minutes=L["then_window"])] + [e]
            elif len(streak) >= L["then_success"] and _t(e) - _t(streak[-1]) <= timedelta(minutes=L["then_window"]):
                out.append(Alert("LW002", "high", f"Sign-in succeeded after {len(streak)} failures from {ip}",
                                 f"{ip} failed to sign in {len(streak)} times and then got in as {e['user'] or 'someone'} on {e['host']} "
                                 f"(the limit is {L['then_success']} failures within {L['then_window']} minutes). The password may have been guessed.",
                                 e["at"], e["host"], e["user"], ip, [x["id"] for x in streak] + [e["id"]]))
                streak = []
    # LW003: one address failing against many accounts (password spraying)
    by_ip_fail = defaultdict(list)
    for e in fails:
        if e["ip"]:
            by_ip_fail[e["ip"]].append(e)
    for ip, es in by_ip_fail.items():
        for first, win in _window(es, L["spray_window"]):
            users = sorted({e["user"] for e in win if e["user"]})
            if len(users) >= L["spray_users"]:
                out.append(Alert("LW003", "high", f"Password spraying from {ip}", f"{ip} tried {len(users)} different accounts within {L['spray_window']} "
                                 f"minutes (the limit is {L['spray_users']}): {', '.join(users[:8])}{'…' if len(users) > 8 else ''}.", first["at"],
                                 first["host"], "", ip, [e["id"] for e in win]))
                break
    # LW004: an account given admin rights (high when the account is new)
    created = {(e["host"], e["user"].lower()): _t(e) for e in events if e["kind"] == "account_created" and e["user"]}
    for e in events:
        if e["kind"] == "group_added" and e["details"].get("admin"):
            new = created.get((e["host"], e["user"].lower()))
            fresh = new is not None and timedelta(0) <= _t(e) - new <= timedelta(hours=L["new_admin_hours"])
            out.append(Alert("LW004", "high" if fresh else "medium", f"{e['user']} given admin rights" + (" right after being created" if fresh else ""),
                             f"{e['user']} was added to {e['details'].get('group')} on {e['host']}" + (f" by {e['details']['by']}" if e["details"].get("by") else "")
                             + (". The account was created minutes or hours before, a common way to keep access." if fresh else ". Check that this was planned."),
                             e["at"], e["host"], e["user"], "", [e["id"]]))
    # LW005: a cleared log
    for e in events:
        if e["kind"] == "log_cleared":
            out.append(Alert("LW005", "high", f"An event log was cleared on {e['host']}", f"{e['message']}. Clearing the log is how an intruder hides what "
                             "they did; the events before it may be gone.", e["at"], e["host"], e["user"], "", [e["id"]]))
    # LW006: a new service or scheduled task (high when it runs from an odd place or runs a suspicious command)
    for e in events:
        if e["kind"] in ("service_installed", "task_created"):
            text = f"{e['details'].get('image', '')} {e['details'].get('content', '')}"
            why = next((w for rx, w in SUSPICIOUS_RE if rx.search(text)), None) or ("it runs from a temporary or user folder" if ODD_PLACES.search(text) else None)
            what = "service" if e["kind"] == "service_installed" else "scheduled task"
            out.append(Alert("LW006", "high" if why else "medium", f"New {what} on {e['host']}" + (f": {why}" if why else ""),
                             f"{e['message']}. New services and tasks are how programs make themselves start again after a restart"
                             + (f", and this one looks wrong: {why}." if why else "; check that it was expected."), e["at"], e["host"], e["user"], "", [e["id"]]))
    # LW007: a suspicious command
    for e in events:
        cmd = e["details"].get("commandLine", "") if e["kind"] in ("process", "privilege") else ""
        if cmd:
            hit = next((w for rx, w in SUSPICIOUS_RE if rx.search(cmd)), None)
            if hit:
                out.append(Alert("LW007", "high", f"Suspicious command on {e['host']}: {hit}", f"{e['user'] or 'Someone'} ran: {cmd[:300]}", e["at"], e["host"],
                                 e["user"], "", [e["id"]]))
    # LW008: several lockouts
    locks = [e for e in events if e["kind"] == "lockout"]
    for first, win in _window(locks, L["lockout_window"]):
        users = sorted({e["user"] for e in win if e["user"]})
        if len(users) >= L["lockouts"]:
            out.append(Alert("LW008", "medium", f"{len(users)} accounts locked out", f"{len(users)} accounts were locked within {L['lockout_window']} minutes "
                             f"(the limit is {L['lockouts']}): {', '.join(users[:8])}.", first["at"], first["host"], "", "", [e["id"] for e in win]))
            break
    return sorted(out, key=lambda a: a.at)


def entities(a: dict) -> set[str]:
    return {f"{k}:{a[k].lower()}" for k in ("user", "ip") if a.get(k)} | ({f"host:{a['host'].lower()}"} if a.get("host") else set())


def group(alerts: list[dict], minutes: int = LIMITS["incident_join_minutes"]) -> list[dict]:
    """Join alerts (dicts with id, at, rule, severity, user, ip, host) into incidents."""
    incidents: list[dict] = []
    for a in sorted(alerts, key=lambda x: x["at"]):
        ents, t = entities(a), datetime.fromisoformat(a["at"])
        home = next((i for i in incidents if i["entities"] & ents and t - datetime.fromisoformat(i["last"]) <= timedelta(minutes=minutes)), None)
        if home is None:
            home = {"entities": set(), "alerts": [], "rules": set(), "first": a["at"], "last": a["at"], "severity": "info"}
            incidents.append(home)
        home["entities"] |= ents
        home["alerts"].append(a["id"])
        home["rules"].add(a["rule"])
        home["last"] = max(home["last"], a["at"])
        if SEV[a["severity"]] > SEV[home["severity"]]:
            home["severity"] = a["severity"]
    for i in incidents:
        i["chain"] = bool(i["rules"] & WAY_IN and i["rules"] & FOOTHOLD)
        if i["chain"]:
            i["severity"] = "critical"
    return incidents
