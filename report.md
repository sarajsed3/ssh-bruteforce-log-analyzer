# Incident Report — Brute-Force Login Analysis

**Generated:** 2026-07-07 20:22:27

**Detection threshold:** 5 failed attempts within 5 minute(s)

## Summary

- Total failed login attempts analyzed: **15**
- Total successful logins analyzed: **5**
- Source IPs flagged for brute-force behavior: **2**
- Flagged IPs with a subsequent successful login (likely compromise): **1**

## Flagged Source IPs

### 203.0.113.7
- Total failed attempts: 7
- Peak attempts within 5-minute window: **7**
- Usernames attempted: admin, oracle, root, test
- Activity window: 2026-07-06 03:14:01 → 2026-07-06 03:14:47
- ⚠️ **LIKELY COMPROMISE**: successful login as `root` at 2026-07-06 03:15:01

### 45.33.32.156
- Total failed attempts: 6
- Peak attempts within 5-minute window: **6**
- Usernames attempted: git, postgres, ubuntu
- Activity window: 2026-07-06 19:03:12 → 2026-07-06 19:03:48

## Recommended Response

- Immediately rotate credentials for the compromised account(s) listed above and review subsequent activity from that session.
- Block the offending source IP(s) at the firewall / fail2ban and review whether MFA is enforced for SSH.
- Consider rate-limiting or blocking flagged IPs even without a confirmed compromise, since repeated failures indicate active reconnaissance or attack.
- Review whether password-based SSH auth can be disabled in favor of key-based auth.