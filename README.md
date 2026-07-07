# SSH Brute-Force Log Analyzer

A Python tool that parses Linux SSH authentication logs (`auth.log`), detects
brute-force login attempts, flags likely account compromises, and generates
a Markdown incident report — the same kind of analysis a SOC analyst does
manually when triaging failed-login alerts.

## Why I built this

As a Cybersecurity Engineering student, I wanted hands-on experience with
detection logic instead of just reading about it. This project simulates
the first step of an incident response workflow: turning raw log noise into
an actionable report.

## How it works

1. **Parses** `auth.log` for `Failed password` and `Accepted password` sshd events.
2. **Detects brute-force patterns** using a sliding time window — if a single
   IP exceeds a configurable number of failed attempts within a configurable
   number of minutes, it's flagged.
3. **Detects likely compromises** by checking whether a flagged IP later
   achieved a successful login.
4. **Generates a Markdown incident report** summarizing findings and
   recommending a response (block IP, rotate credentials, enforce key-based
   auth, etc.).

## Usage

```bash
python3 log_analyzer.py sample_auth.log --threshold 5 --window 5 --out report.md
```

| Flag | Description | Default |
|---|---|---|
| `logfile` | Path to the auth.log file to analyze | required |
| `--threshold` | Failed attempts needed to trigger a flag | 5 |
| `--window` | Time window in minutes for the threshold | 5 |
| `--out` | Output path for the Markdown report | `report.md` |

## Example output

Running the tool against `sample_auth.log` (included in this repo, with
synthetic data) detects a brute-force attack from `203.0.113.7` that
succeeds on its 8th attempt, and a smaller reconnaissance attempt from
`45.33.32.156` that doesn't cross the compromise line. Full sample output
is in [`report.md`](report.md).

## Design notes

- Uses a **sliding window** (not a fixed bucket) so an attacker can't evade
  detection by pacing requests just under a naive per-minute count.
- Cross-references failed and successful logins by IP and timestamp to
  separate "noisy but harmless" scanning from **actual compromises** —
  the distinction that matters most when triaging real alerts.
- Zero third-party dependencies — pure Python standard library (`re`,
  `argparse`, `collections`, `datetime`), so it runs anywhere Python 3 does.

## Possible extensions

- Add IP geolocation / abuse-database lookups (e.g., AbuseIPDB API) to
  enrich flagged IPs with reputation data.
- Support `/var/log/secure` (RHEL/CentOS) syslog format in addition to
  Debian/Ubuntu.
- Feed output into a Slack/email webhook for real-time alerting.
- Pair with the [SOC lab project](#) — use this script to parse logs
  pulled from a Security Onion / Wazuh sensor.

## Tech stack

Python 3 · Regex · Standard library only

---

Built by Saraj — Cybersecurity Engineering student, George Mason University.
