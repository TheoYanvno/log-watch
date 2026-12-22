"""Turning Windows and Linux logs into one event format.

Every source becomes the same Event: when, which host, which source, what kind of thing happened, the user and
the address involved, a severity and a one-line message. The original line is kept with it.

Sources:
- Windows Security, System and Task Scheduler events, as XML from `wevtutil qe Security /f:xml` (the `collect`
  command runs it for you on Windows), or as JSON from PowerShell's Get-WinEvent.
- Linux auth and syslog lines (sshd, sudo, su, useradd, usermod, gpasswd, pam), in the classic or ISO timestamp format.
- Web server access logs (Caddy JSON, or Apache/nginx combined).
- JSON lines already in this format.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

KINDS = ("auth_success", "auth_failure", "lockout", "privilege", "account_created", "account_changed", "group_added", "process", "service_installed",
         "task_created", "log_cleared", "web", "other")


@dataclass
class Event:
    at: str
    host: str
    source: str
    kind: str
    user: str = ""
    ip: str = ""
    severity: str = "info"
    message: str = ""
    details: dict = field(default_factory=dict)
    raw: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _iso(t: datetime) -> str:
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")


# ---------- Windows ----------
ADMIN_GROUPS = re.compile(r"^(administrators|domain admins|enterprise admins|schema admins|backup operators|remote desktop users|account operators)$", re.I)
LOGON_TYPES = {"2": "at the keyboard", "3": "over the network", "4": "batch", "5": "service", "7": "unlock", "8": "network (clear text)", "9": "new credentials",
               "10": "Remote Desktop", "11": "cached"}
WIN = {
    4624: ("auth_success", "info", "Signed in"), 4625: ("auth_failure", "low", "Failed sign-in"), 4648: ("auth_success", "info", "Signed in with explicit credentials"),
    4672: ("privilege", "info", "Special privileges given at sign-in"), 4688: ("process", "info", "Process started"), 4720: ("account_created", "medium", "Account created"),
    4722: ("account_changed", "low", "Account enabled"), 4724: ("account_changed", "medium", "Password reset by another account"),
    4728: ("group_added", "medium", "Added to a security group"), 4732: ("group_added", "medium", "Added to a security group"),
    4756: ("group_added", "medium", "Added to a security group"), 4740: ("lockout", "medium", "Account locked out"),
    1102: ("log_cleared", "high", "The Security log was cleared"), 104: ("log_cleared", "high", "An event log was cleared"),
    7045: ("service_installed", "medium", "Service installed"), 4697: ("service_installed", "medium", "Service installed"),
    4698: ("task_created", "medium", "Scheduled task created"), 106: ("task_created", "medium", "Scheduled task registered"),
}


def _clean(v: str | None) -> str:
    v = (v or "").strip()
    return "" if v in ("-", "::1", "127.0.0.1", "N/A") else v


def windows_event(eid: int, at: str, host: str, data: dict, raw: str = "") -> Event | None:
    if eid not in WIN:
        return None
    kind, sev, msg = WIN[eid]
    user = _clean(data.get("TargetUserName") or data.get("SubjectUserName") or data.get("AccountName") or data.get("UserName"))
    if user.endswith("$"):  # computer accounts sign in all the time
        if kind in ("auth_success", "privilege"):
            return None
    domain = _clean(data.get("TargetDomainName"))
    e = Event(at, host, "windows", kind, user, _clean(data.get("IpAddress") or data.get("ClientAddress")), sev, msg, {"eventId": eid}, raw[:2000])
    if eid in (4624, 4625):
        lt = data.get("LogonType", "")
        e.details["logonType"] = LOGON_TYPES.get(lt, lt)
        if eid == 4625:
            e.details["reason"] = {"0xc000006a": "wrong password", "0xc0000064": "no such user", "0xc0000234": "account locked",
                                   "0xc0000072": "account disabled"}.get((data.get("SubStatus") or "").lower(), data.get("SubStatus", ""))
        e.message = f"{msg}: {user}{' (' + domain + ')' if domain else ''} {e.details['logonType']}".strip()
    elif eid in (4728, 4732, 4756):
        group = data.get("TargetUserName", "")
        member = _clean(data.get("MemberName") or data.get("MemberSid"))
        member = re.sub(r"^CN=([^,]+).*$", r"\1", member)
        e.user, e.details["group"] = member, group
        e.details["admin"] = bool(ADMIN_GROUPS.match(group))
        e.details["by"] = data.get("SubjectUserName", "")
        e.severity = "high" if e.details["admin"] else "medium"
        e.message = f"{member} added to {group} by {e.details['by']}"
    elif eid == 4720:
        e.message = f"Account {user} created by {data.get('SubjectUserName', '')}"
        e.details["by"] = data.get("SubjectUserName", "")
    elif eid == 4688:
        image, cmd = data.get("NewProcessName", ""), data.get("CommandLine", "")
        e.user = _clean(data.get("SubjectUserName"))
        e.details.update(image=image, commandLine=cmd[:1000], parent=data.get("ParentProcessName", ""))
        e.message = f"{e.user} started {image}"
    elif eid in (7045, 4697):
        e.details.update(service=data.get("ServiceName", ""), image=data.get("ImagePath") or data.get("ServiceFileName", ""), account=data.get("AccountName") or data.get("ServiceAccount", ""))
        e.user = _clean(data.get("SubjectUserName"))  # the account the service runs as is in the details, not who installed it
        e.message = f"Service {e.details['service']} installed: {e.details['image']}"
    elif eid in (4698, 106):
        e.details["task"] = data.get("TaskName", "")
        e.details["content"] = (data.get("TaskContent") or "")[:1000]
        e.message = f"Scheduled task {e.details['task']} created by {e.user}"
    elif eid in (1102, 104):
        e.user = _clean(data.get("SubjectUserName") or user)
        e.message = f"{msg} by {e.user or 'someone'}"
    elif eid == 4740:
        e.message = f"{user} locked out (from {data.get('TargetDomainName') or data.get('CallerComputerName') or 'unknown'})"
    return e


def _win_time(s: str) -> str:
    """Windows writes seven decimal places (2026-12-20T09:00:01.1234567Z); Python reads at most six."""
    s = re.sub(r"(\.\d{1,6})\d*", r"\1", s.strip()).replace("Z", "+00:00")
    return _iso(datetime.fromisoformat(s))


def windows_xml(text: str) -> list[Event]:
    """Events from wevtutil's XML (one <Event> after another, with or without a wrapping element)."""
    body = re.sub(r"<\?xml[^>]*\?>", "", text)
    root = ET.fromstring(f"<Events>{body}</Events>")
    out = []
    for ev in root.iter():
        if not ev.tag.endswith("}Event") and ev.tag != "Event":
            continue
        sysel = next((c for c in ev if c.tag.endswith("System")), None)
        if sysel is None:
            continue
        get = {c.tag.split("}")[-1]: c for c in sysel}
        try:
            eid = int(get["EventID"].text)
        except (KeyError, TypeError, ValueError):
            continue
        t = get.get("TimeCreated")
        at = _win_time(t.get("SystemTime")) if t is not None and t.get("SystemTime") else ""
        host = (get.get("Computer").text or "") if get.get("Computer") is not None else ""
        data = {}
        for section in ev:
            if section.tag.split("}")[-1] in ("EventData", "UserData"):
                for d in section.iter():
                    name = d.get("Name") or d.tag.split("}")[-1]
                    if d is not section and d.text and d.text.strip():
                        data[name] = d.text.strip()
        if (e := windows_event(eid, at, host.split(".")[0], data, ET.tostring(ev, encoding="unicode"))):
            out.append(e)
    return out


def windows_json(text: str) -> list[Event]:
    """Events from PowerShell: Get-WinEvent ... | ForEach-Object { $x = [xml]$_.ToXml(); ... } is best (use XML);
    this reads the plain ConvertTo-Json output, taking names and addresses from the message text."""
    data = json.loads(text)
    rows = data if isinstance(data, list) else [data]
    out = []
    for r in rows:
        eid = int(r.get("Id") or r.get("EventID") or 0)
        tc = str(r.get("TimeCreated") or "")
        m = re.match(r"/Date\((\d+)\)/", tc)
        at = _iso(datetime.fromtimestamp(int(m[1]) / 1000, timezone.utc)) if m else _iso(datetime.fromisoformat(tc.replace("Z", "+00:00"))) if tc else ""
        msg = r.get("Message") or ""
        names = re.findall(r"Account Name:\s+(\S+)", msg)
        fields = {"SubjectUserName": names[0] if names else "", "TargetUserName": names[-1] if names else "",
                  "IpAddress": (re.search(r"Source Network Address:\s+(\S+)", msg) or [None, ""])[1],
                  "LogonType": (re.search(r"Logon Type:\s+(\d+)", msg) or [None, ""])[1],
                  "ServiceName": (re.search(r"Service Name:\s+(.+)", msg) or [None, ""])[1].strip(),
                  "ImagePath": (re.search(r"Service File Name:\s+(.+)", msg) or [None, ""])[1].strip(),
                  "NewProcessName": (re.search(r"New Process Name:\s+(.+)", msg) or [None, ""])[1].strip(),
                  "CommandLine": (re.search(r"Process Command Line:\s+(.+)", msg) or [None, ""])[1].strip(),
                  "MemberName": (re.search(r"Member:\s+Security ID:.*?\n\s+Account Name:\s+(.+)", msg, re.S) or [None, ""])[1].strip(),
                  "TaskName": (re.search(r"Task Name:\s+(.+)", msg) or [None, ""])[1].strip()}
        grp = re.search(r"Group:\s+Security ID:.*?\n\s+Group Name:\s+(.+)", msg, re.S)
        if grp and eid in (4728, 4732, 4756):
            fields["TargetUserName"] = grp[1].strip()
        if (e := windows_event(eid, at, str(r.get("MachineName") or "").split(".")[0], fields, json.dumps(r)[:2000])):
            out.append(e)
    return out


# ---------- Linux ----------
SYSLOG = re.compile(r"^(?P<t>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?) (?P<host>\S+) (?P<prog>[\w.\-/()]+?)(?:\[\d+\])?: (?P<msg>.*)$")
LINUX = [
    (re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"), "auth_failure", "low", "Failed SSH sign-in"),
    (re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"), "auth_failure", "low", "SSH sign-in for an account that doesn't exist"),
    (re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+)"), "auth_success", "info", "SSH sign-in"),
    (re.compile(r"authentication failure;.*?rhost=(?P<ip>\S*)\s+user=(?P<user>\S+)"), "auth_failure", "low", "Failed sign-in (PAM)"),
    (re.compile(r"^\s*(?P<user>\S+) : (?:.*?; )?(?:TTY=\S+ ; )?PWD=\S+ ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.+)$"), "privilege", "info", "sudo"),
    (re.compile(r"^\s*(?P<user>\S+) : (?:\d+ incorrect password attempts?|user NOT in sudoers)"), "auth_failure", "medium", "sudo refused"),
    (re.compile(r"(?:Successful su|pam_unix\(su(?:-l)?:session\): session opened) for (?:user )?(?P<target>[^\s(]+)(?:\(uid=\d+\))?(?: by (?P<user>[^\s(]*))?"), "privilege", "info", "su"),
    (re.compile(r"new user: name=(?P<user>[^,\s]+)"), "account_created", "medium", "Account created"),
    (re.compile(r"(?:add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'|user (?P<user2>\S+) added by \S+ to group (?P<group2>\S+))"), "group_added", "medium", "Added to a group"),
    (re.compile(r"password changed for (?P<user>\S+)"), "account_changed", "low", "Password changed"),
    (re.compile(r"(?:pam_faillock|faillock).*?(?:user|account) (?P<user>\S+).*?locked", re.I), "lockout", "medium", "Account locked"),
]
LINUX_ADMIN = re.compile(r"^(sudo|wheel|admin|root|adm)$")


def linux_line(line: str, year: int) -> Event | None:
    m = SYSLOG.match(line.strip())
    if not m:
        return None
    t = m["t"]
    try:
        at = _iso(datetime.fromisoformat(t.replace("Z", "+00:00"))) if t[0].isdigit() else _iso(datetime.strptime(f"{year} {t}", "%Y %b %d %H:%M:%S"))
    except ValueError:
        return None
    prog, msg = m["prog"], m["msg"]
    for rx, kind, sev, label in LINUX:
        if kind == "privilege" and label == "sudo" and prog != "sudo":
            continue
        if label == "sudo refused" and prog != "sudo":
            continue
        g = rx.search(msg)
        if not g:
            continue
        d = {k: v for k, v in g.groupdict().items() if v}
        e = Event(at, m["host"], "linux", kind, d.get("user") or d.get("user2") or "", d.get("ip", "").strip(), sev, f"{label}: {msg[:200]}", {"program": prog}, line.strip()[:2000])
        if kind == "privilege":
            e.details["as"] = d.get("target", "")
            if d.get("cmd"):
                e.details["commandLine"] = d["cmd"][:1000]
        if kind == "group_added":
            group = d.get("group") or d.get("group2") or ""
            e.details.update(group=group, admin=bool(LINUX_ADMIN.match(group)))
            e.severity = "high" if e.details["admin"] else "medium"
        if e.ip in ("::1", "127.0.0.1"):
            e.ip = ""
        return e
    return None


# ---------- web ----------
WEB_COMBINED = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<t>[^\]]+)\] "(?P<m>[A-Z]+) (?P<u>\S+)[^"]*" (?P<s>\d{3}) ')


def web_line(line: str, host: str = "web") -> Event | None:
    line = line.strip()
    if line.startswith("{"):
        try:
            d = json.loads(line)
        except ValueError:
            return None
        req = d.get("request")
        if not isinstance(req, dict):
            return None
        ts = d.get("ts")
        at = _iso(datetime.fromtimestamp(float(ts), timezone.utc)) if isinstance(ts, (int, float)) else str(ts or "")
        ip, method, uri, status = req.get("client_ip") or req.get("remote_ip") or "", req.get("method", ""), req.get("uri", ""), int(d.get("status") or 0)
        h = req.get("host") or host
    else:
        m = WEB_COMBINED.match(line)
        if not m:
            return None
        try:
            at = _iso(datetime.strptime(m["t"], "%d/%b/%Y:%H:%M:%S %z"))
        except ValueError:
            return None
        ip, method, uri, status, h = m["ip"], m["m"], m["u"], int(m["s"]), host
    sev = "low" if status in (401, 403) else "info"
    kind = "auth_failure" if method == "POST" and status in (401, 403) and re.search(r"login|signin|auth|session|token", uri, re.I) else "web"
    return Event(at, h, "web", kind, "", ip, sev, f"{method} {uri[:200]} → {status}", {"status": status, "method": method, "path": uri[:500]}, line[:2000])


# ---------- detecting the format ----------
def parse_text(text: str, year: int | None = None, host: str = "web") -> tuple[str, list[Event]]:
    """(format, events) for the contents of a log file."""
    year = year or datetime.now(timezone.utc).year
    head = text.lstrip()[:2000]
    if head.startswith("<"):
        return "windows-xml", windows_xml(text)
    if head.startswith("["):
        return "windows-json", windows_json(text)
    out: list[Event] = []
    fmt = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        s = line.lstrip()
        if s.startswith("{"):
            try:
                d = json.loads(s)
            except ValueError:
                continue
            if "kind" in d and "at" in d:
                fmt = fmt or "events-json"
                out.append(Event(**{k: d.get(k, v) for k, v in Event("", "", "", "").as_dict().items()} | {"raw": s[:2000]}))
                continue
            if "Id" in d and "TimeCreated" in d:
                fmt = fmt or "windows-json"
                out += windows_json(s)
                continue
            if (e := web_line(s, host)):
                fmt = fmt or "web"
                out.append(e)
            continue
        if (e := linux_line(s, year)):
            fmt = fmt or "linux"
            out.append(e)
        elif (e := web_line(s, host)):
            fmt = fmt or "web"
            out.append(e)
    return fmt or "unknown", out
