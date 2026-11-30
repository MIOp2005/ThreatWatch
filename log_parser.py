import re
from datetime import datetime, timezone

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_RE = re.compile(r"(?:user|username)=['\"]?([\w.@-]+)", re.I)
TIME_RE = re.compile(r"\[([^\]]+)\]")

def parse_line(line):
    ip_match = IP_RE.search(line)
    user_match = USER_RE.search(line)
    time_match = TIME_RE.search(line)
    timestamp = time_match.group(1) if time_match else datetime.now(timezone.utc).isoformat()
    return {
        "timestamp": timestamp,
        "source_ip": ip_match.group(0) if ip_match else "Unknown",
        "username": user_match.group(1) if user_match else None,
        "raw_log": line.strip()
    }
