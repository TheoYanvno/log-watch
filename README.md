# 📜 LogWatch

A mini SIEM: read logs from Windows and Linux, put them into one format, search them and correlate related events into incidents.

## Features

- **Windows, Linux and web logs in one format.** Every event records when, the host, the source, the kind (sign-in, failed sign-in, lockout, privilege use, account created or changed, added to a group, process started, service installed, scheduled task, log cleared, web request), the user, the address, a severity and a one-line message. The original record is kept with it.
  - **Windows:** Security, System and Task Scheduler events as XML from `wevtutil` (the `collect` command runs it for you), or as JSON from PowerShell's `Get-WinEvent`. It reads sign-ins (with the logon type, such as Remote Desktop, and the failure reason), lockouts, new accounts, admin group changes, processes with their command lines, new services and tasks, and cleared logs. The computer's own routine sign-ins are left out.
  - **Linux:** auth and syslog lines in the classic or ISO timestamp format: sshd, sudo (with the command), su, PAM, useradd, usermod, gpasswd and faillock.
  - **Web:** Caddy's JSON access log, or Apache/nginx combined. Refused POSTs to sign-in addresses count as failed sign-ins.
- **Reads only what's new:** line-based logs continue from where the last run stopped. A rotated log is read from the start, and a half-written last line waits. Windows exports are read whole, and events already stored are skipped, so it's safe to run on a schedule.
- **Correlation rules,** each naming its threshold and the events behind it:

| Rule | Fires when | Severity |
|---|---|---|
| LW001 | 5 or more failed sign-ins for one account, or from one address, within 10 minutes | medium |
| LW002 | 3 or more failures from an address, then a successful sign-in from it within 30 minutes (the password may have been guessed) | high |
| LW003 | One address fails against 5 or more different accounts within 30 minutes (password spraying) | high |
| LW004 | An account is added to an admin group (Administrators, Domain Admins, sudo, wheel and others); high if it was created within the day | medium / high |
| LW005 | An event log is cleared | high |
| LW006 | A new service or scheduled task; high if it runs from a temporary or user folder or runs a suspicious command | medium / high |
| LW007 | A suspicious command: encoded or downloading PowerShell, certutil or bitsadmin downloads, mshta/rundll32/regsvr32 scripts, a script piped into a shell, deleting shadow copies, password-stealing tools, reverse shells | high |
| LW008 | 3 or more accounts locked out within 30 minutes | medium |

- **Incidents:** alerts that share a user, an address or a host within an hour become one incident, with a timeline of every event behind it. An incident with both a way in (LW002 or LW003) and a foothold (LW004 to LW007) is raised to **critical** as a possible break-in. Close an incident with a note of what was done; if new alerts join it later, it opens again.
- **Search** with a small query language: `user:alice kind:auth_failure host:web1 since:2h`, `severity:high+`, `until:2026-12-20`, and any other words or `"quoted phrases"` search the message. Values are always passed to SQLite as parameters.
- **A React dashboard** on this computer only: incidents with their alerts and timeline (close or reopen them), events per hour with failed sign-ins, the busiest hosts and accounts, and search.
- **A safe practice lab:** `lab` writes a Linux web server's auth log, a Windows front-desk PC's Security events and a web log. Two attacks run through ordinary activity: a guessed SSH password followed by a new sudo account and a piped script, and a hidden PowerShell command followed by a service in a public folder, a new admin and a cleared log.

## Run it

Works on Windows, macOS and Linux with Python 3.10 or newer; nothing to install.

```
python -m logwatch lab C:\LogWatchLab
python -m logwatch ingest C:\LogWatchLab\auth.log C:\LogWatchLab\Security.xml C:\LogWatchLab\access.log --year 2026
python -m logwatch incidents
python -m logwatch incident 1
python -m logwatch search "user:deploy kind:auth_failure"
python -m logwatch close 1 --note "rebuilt web1, reset deploy's password"
python -m logwatch collect --out C:\LogWatch                # Windows, as administrator: this PC's own logs
python -m logwatch serve                                    # http://127.0.0.1:8769
```

Every command takes `--db FILE` (default `logwatch.db`). `ingest` and `collect` exit 2 when a new alert is high or critical, so they can run from Task Scheduler or cron. On Windows, turn on "Audit Process Creation" (and "Include command line in process creation events") to get process events. Tests: `python -m unittest discover tests`. To rebuild the dashboard: `npm install` then `npm run build`.

## Built with

Python (standard library: `xml.etree`, `sqlite3`, `http.server`, `subprocess` for `wevtutil`), SQLite, React, esbuild

## Responsible use

Built for learning and defense. Collect logs only from computers and servers you own or are authorized to monitor. Logs hold names, addresses and commands, so keep the database private.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
