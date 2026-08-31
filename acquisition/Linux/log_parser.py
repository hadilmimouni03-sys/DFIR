import re
from pathlib import Path
from datetime import datetime, timedelta, timezone


def get_timezone_offset(collected_dir):
    """
    Linux syslog writes LOCAL time with no offset marker. Without this the
    whole Linux timeline sits hours away from Windows artifacts.
    Returns the offset to subtract to reach UTC.
    """
    tzfile = Path(collected_dir) / "etc" / "timezone"
    if not tzfile.exists():
        print("  /etc/timezone missing, assuming UTC")
        return timedelta(0)

    name = tzfile.read_text(encoding="utf-8", errors="replace").strip()
    print(f"  target timezone: {name}")
    try:
        from zoneinfo import ZoneInfo
        return datetime.now(ZoneInfo(name)).utcoffset() or timedelta(0)
    except Exception:
        print(f"  could not resolve {name}, assuming UTC")
        return timedelta(0)


SYSLOG_LINE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")

PATTERNS = [
    ("ssh_login_success", re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)")),
    ("ssh_login_failed",  re.compile(r"Failed \w+ for (?:invalid user )?(\S+) from (\S+)")),
    ("ssh_invalid_user",  re.compile(r"Invalid user (\S+) from (\S+)")),
    ("sudo_command",      re.compile(r"COMMAND=(.+)$")),
    ("su_session",        re.compile(r"session opened for user (\S+)")),
    ("user_added",        re.compile(r"new user: name=(\S+)")),
    ("group_added",       re.compile(r"new group: name=(\S+)")),
]


def parse_log_file(path, year, tz_offset, host="unknown"):
    """Yield (row_index, record) from auth.log, secure, syslog or messages."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            m = SYSLOG_LINE.match(line.strip())
            if not m:
                continue

            try:
                dt = datetime.strptime(
                    f"{year} {m['month']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
            except ValueError:
                continue

            dt = (dt - tz_offset).replace(tzinfo=timezone.utc)   # local -> UTC
            ts = dt.strftime("%Y-%m-%d %H:%M:%S.%f")

            msg = m["msg"]
            event_type = "syslog_entry"
            for name, pattern in PATTERNS:
                if pattern.search(msg):
                    event_type = name
                    break

            yield i, {
                "artifact_type": event_type,
                "source": "linux_disk",
                "host": host,
                "timestamps": [("logged", ts)],
                "description": f"{m['proc']}: {msg}"[:300],
                "raw_data": {"process": m["proc"], "pid": m["pid"],
                             "message": msg, "log_host": m["host"]},
            }