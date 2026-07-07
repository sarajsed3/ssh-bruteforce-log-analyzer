#!/usr/bin/env python3
"""
log_analyzer.py

A lightweight SSH auth-log analyzer that detects brute-force login attempts.

Given a Linux-style auth.log (the format sshd writes to /var/log/auth.log
on Debian/Ubuntu, or /var/log/secure on RHEL), this script:
  1. Parses failed and successful login attempts.
  2. Flags any source IP that exceeds a configurable failure threshold
     within a configurable time window (a brute-force signature).
  3. Flags any IP that fails repeatedly and then succeeds (a strong
     indicator of a successful brute-force compromise).
  4. Outputs a Markdown incident report summarizing findings.

Usage:
    python3 log_analyzer.py sample_auth.log
    python3 log_analyzer.py sample_auth.log --threshold 5 --window 60 --out report.md

Author: <your name> — built as a cybersecurity portfolio project
"""

import argparse
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# --- Regex patterns for standard sshd auth.log lines ---------------------
# Example failed line:
#   Jul  6 03:14:22 webserver sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 51514 ssh2
# Example successful line:
#   Jul  6 03:15:01 webserver sshd[1234]: Accepted password for root from 203.0.113.7 port 51520 ssh2

FAILED_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+"
)

ACCEPTED_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted password for (?P<user>\S+) from (?P<ip>[\d.]+) port \d+"
)

# Log lines don't include a year, so we assume the current year for parsing.
CURRENT_YEAR = datetime.now().year


def parse_timestamp(ts_str):
    """Parse a syslog-style timestamp ('Jul  6 03:14:22') into a datetime."""
    try:
        return datetime.strptime(f"{CURRENT_YEAR} {ts_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_log(filepath):
    """Read the log file and return lists of failed and accepted login events."""
    failed_events = []
    accepted_events = []

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            fmatch = FAILED_RE.search(line)
            if fmatch:
                ts = parse_timestamp(fmatch.group("timestamp"))
                failed_events.append({
                    "timestamp": ts,
                    "user": fmatch.group("user"),
                    "ip": fmatch.group("ip"),
                })
                continue

            amatch = ACCEPTED_RE.search(line)
            if amatch:
                ts = parse_timestamp(amatch.group("timestamp"))
                accepted_events.append({
                    "timestamp": ts,
                    "user": amatch.group("user"),
                    "ip": amatch.group("ip"),
                })

    return failed_events, accepted_events


def detect_brute_force(failed_events, threshold, window_minutes):
    """
    Group failed attempts by source IP and flag IPs whose failure count
    within any rolling window (in minutes) meets or exceeds the threshold.
    """
    by_ip = defaultdict(list)
    for event in failed_events:
        if event["timestamp"]:
            by_ip[event["ip"]].append(event)

    flagged = {}
    for ip, events in by_ip.items():
        events.sort(key=lambda e: e["timestamp"])
        timestamps = [e["timestamp"] for e in events]

        # Sliding window check
        max_in_window = 0
        window_start_idx = 0
        for i in range(len(timestamps)):
            while (timestamps[i] - timestamps[window_start_idx]).total_seconds() > window_minutes * 60:
                window_start_idx += 1
            count_in_window = i - window_start_idx + 1
            max_in_window = max(max_in_window, count_in_window)

        if max_in_window >= threshold:
            usernames = sorted({e["user"] for e in events})
            flagged[ip] = {
                "total_failures": len(events),
                "max_attempts_in_window": max_in_window,
                "usernames_tried": usernames,
                "first_seen": timestamps[0],
                "last_seen": timestamps[-1],
            }

    return flagged


def detect_compromise(failed_events, accepted_events, flagged_ips):
    """
    Cross-reference flagged brute-force IPs against successful logins.
    An IP that brute-forced and later succeeded is a likely compromise.
    """
    compromised = {}
    for event in accepted_events:
        ip = event["ip"]
        if ip in flagged_ips and event["timestamp"]:
            flagged_info = flagged_ips[ip]
            if flagged_info["first_seen"] and event["timestamp"] >= flagged_info["first_seen"]:
                compromised[ip] = {
                    "successful_user": event["user"],
                    "success_time": event["timestamp"],
                }
    return compromised


def generate_report(flagged_ips, compromised, failed_count, accepted_count, threshold, window_minutes):
    lines = []
    lines.append("# Incident Report — Brute-Force Login Analysis\n")
    lines.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    lines.append(f"**Detection threshold:** {threshold} failed attempts within {window_minutes} minute(s)\n")
    lines.append("## Summary\n")
    lines.append(f"- Total failed login attempts analyzed: **{failed_count}**")
    lines.append(f"- Total successful logins analyzed: **{accepted_count}**")
    lines.append(f"- Source IPs flagged for brute-force behavior: **{len(flagged_ips)}**")
    lines.append(f"- Flagged IPs with a subsequent successful login (likely compromise): **{len(compromised)}**\n")

    if not flagged_ips:
        lines.append("No brute-force activity detected at the current threshold.\n")
    else:
        lines.append("## Flagged Source IPs\n")
        for ip, info in sorted(flagged_ips.items(), key=lambda x: -x[1]["max_attempts_in_window"]):
            lines.append(f"### {ip}")
            lines.append(f"- Total failed attempts: {info['total_failures']}")
            lines.append(f"- Peak attempts within {window_minutes}-minute window: **{info['max_attempts_in_window']}**")
            lines.append(f"- Usernames attempted: {', '.join(info['usernames_tried'])}")
            lines.append(f"- Activity window: {info['first_seen']} → {info['last_seen']}")
            if ip in compromised:
                c = compromised[ip]
                lines.append(
                    f"- ⚠️ **LIKELY COMPROMISE**: successful login as `{c['successful_user']}` "
                    f"at {c['success_time']}"
                )
            lines.append("")

    lines.append("## Recommended Response\n")
    if compromised:
        lines.append(
            "- Immediately rotate credentials for the compromised account(s) listed above and "
            "review subsequent activity from that session."
        )
        lines.append(
            "- Block the offending source IP(s) at the firewall / fail2ban and review "
            "whether MFA is enforced for SSH."
        )
    if flagged_ips:
        lines.append(
            "- Consider rate-limiting or blocking flagged IPs even without a confirmed "
            "compromise, since repeated failures indicate active reconnaissance or attack."
        )
        lines.append(
            "- Review whether password-based SSH auth can be disabled in favor of key-based auth."
        )
    if not flagged_ips:
        lines.append("- No action required based on current log data; continue routine monitoring.")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Detect brute-force SSH login attempts in an auth.log file.")
    parser.add_argument("logfile", type=str, help="Path to the auth.log file to analyze")
    parser.add_argument("--threshold", type=int, default=5, help="Number of failed attempts to trigger a flag (default: 5)")
    parser.add_argument("--window", type=int, default=5, help="Time window in minutes for the threshold (default: 5)")
    parser.add_argument("--out", type=str, default="report.md", help="Output path for the Markdown report (default: report.md)")
    args = parser.parse_args()

    if not Path(args.logfile).exists():
        print(f"Error: log file not found: {args.logfile}")
        return

    failed_events, accepted_events = parse_log(args.logfile)
    flagged_ips = detect_brute_force(failed_events, args.threshold, args.window)
    compromised = detect_compromise(failed_events, accepted_events, flagged_ips)

    report = generate_report(
        flagged_ips, compromised, len(failed_events), len(accepted_events),
        args.threshold, args.window
    )

    with open(args.out, "w", encoding="utf-8") as f:
        f.write(report)

    print(f"Analysis complete. {len(flagged_ips)} IP(s) flagged, {len(compromised)} likely compromise(s).")
    print(f"Report written to: {args.out}")


if __name__ == "__main__":
    main()
