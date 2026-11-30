import re
from collections import Counter

FAILED_RE = re.compile(r"failed password|authentication failure|login failed|invalid password", re.I)
SUCCESS_RE = re.compile(r"accepted password|login successful|authenticated successfully", re.I)
SQLI_RE = re.compile(r"(union\s+select|select.+from|or\s+['\"]?1['\"]?\s*=\s*['\"]?1|\bwaitfor\s+delay)", re.I)
TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e%5c)", re.I)
SCANNER_RE = re.compile(r"(nikto|sqlmap|nmap|masscan|nessus)", re.I)

def analyze_lines(parsed_lines):
    failures = Counter()
    for item in parsed_lines:
        if FAILED_RE.search(item["raw_log"]) and item["source_ip"] != "Unknown":
            failures[item["source_ip"]] += 1

    events = []
    for item in parsed_lines:
        raw = item["raw_log"]
        ip = item["source_ip"]
        event_type = None
        severity = "Low"
        description = "Authentication activity observed"

        if FAILED_RE.search(raw):
            event_type = "Failed Login"
            severity = "Medium"
            description = "A failed authentication attempt was recorded."
            if ip != "Unknown" and failures[ip] >= 5:
                event_type = "Brute Force"
                severity = "Critical"
                description = f"{failures[ip]} failed login attempts detected from this source IP in the uploaded batch."
        elif SQLI_RE.search(raw):
            event_type = "SQL Injection"
            severity = "High"
            description = "The request contains a SQL injection pattern."
        elif TRAVERSAL_RE.search(raw):
            event_type = "Path Traversal"
            severity = "High"
            description = "The request contains a directory traversal pattern."
        elif SCANNER_RE.search(raw):
            event_type = "Scanner Activity"
            severity = "Medium"
            description = "A known security scanning tool signature was found."
        elif SUCCESS_RE.search(raw):
            event_type = "Successful Login"
            severity = "Low"
            description = "A successful authentication event was recorded."

        if event_type:
            events.append({
                **item,
                "event_type": event_type,
                "severity": severity,
                "description": description
            })
    return events
