# Security Escalation Memo — Post-Exit Activity (Q3 2026-27 Access Review)

**To:** Security Lead, IT Team  
**From:** Cyber Security Intern (Lakshit Bansal)  
**Date:** 30 November 2026  
**Priority:** Critical — Immediate Action Required Today

---

## Summary

During the Q3 2026-27 User Access Review (exports taken 30 November 2026 at 09:00 IST), **two former employees** showed confirmed authentication or session activity **after** 23:59:59 IST on their HR `exit_date`. Both individuals also still have enabled accounts.

No expired contractors showed post-exit activity.

---

## Case 1: Aarti Deshpande (`GCL-0181`) — VPN and Directory

- **HR Exit Date:** `2026-11-14` (access allowed until `2026-11-14 23:59:59 IST`)
- **Accounts Still Enabled:** `aarti.deshpande` (`directory`: `enabled=TRUE`; `vpn`: `enabled=yes`, group `staff`)
- **Post-Exit Activity (all times in IST):**
  1. **VPN Session `VS100227`**
     - Start: `2026-11-15 00:35:33 IST` (`2026-11-14T19:05:33Z`)
     - End: `2026-11-15 03:18:02 IST` (`2026-11-14T21:48:02Z`)
     - Client IP: `192.0.2.201`
     - Traffic: `bytes_in = 2,118,004` (~2.12 MB), `bytes_out = 389,551,210` (~389.55 MB)
  2. **VPN Session `VS100247`**
     - Start: `2026-11-21 22:10:12 IST` (`2026-11-21T16:40:12Z`)
     - End: `2026-11-21 23:32:40 IST` (`2026-11-21T18:02:40Z`)
     - Client IP: `192.0.2.201`
     - Traffic: `bytes_in = 1,004,877` (~1.00 MB), `bytes_out = 612,904,335` (~612.90 MB)
  3. **Directory Logon (`aarti.deshpande`)**
     - Last Logon: `2026-11-21 22:11:07 IST` (`2026-11-21T16:41:07Z`) — 55 seconds after VPN session `VS100247` began.
- **Additional Log Context:** Prior to exit (sessions `VS100109`, `VS100167`, `VS100207`), this account connected from `198.51.100.23` with `bytes_out` of `2,331,902` (~2.33 MB) per session. The two post-exit sessions originated from a different IP (`192.0.2.201`) and transferred ~1.00 GB outbound in total.

---

## Case 2: Ashwini Ghorpade (`GCL-0138`) — Booking Console

- **HR Exit Date:** `2026-10-31` (access allowed until `2026-10-31 23:59:59 IST`)
- **Account Still Enabled:** `ashwini.ghorpade@ghatpath.example` (`booking_console`: `status=Active`, roles: `agent`)
- **Post-Exit Activity (IST):**
  - **Booking Console Login:** `2026-11-02 10:12:00 IST` (exported as `02/11/2026 10:12`, two days after exit).
- **Note:** Her directory account (`ashwini.ghorpade`) is disabled (`FALSE`) and last logged on `2026-10-31 19:29:00 IST` (within her last working day).

---

## How We Checked

1. Parsed all HR `exit_date` and contractor `access_end` calendar days in IST and set the allowed cutoff to `23:59:59 IST` on that date.
2. Converted all UTC timestamps (`directory.last_logon_utc`, `finance.last_login`, `vpn_sessions.start_utc`) to IST (`UTC+05:30`) and parsed `booking_console.last_login_ist` as `DD/MM/YYYY HH:MM` IST.
3. Checked **all** accounts belonging to leavers and expired contractors—including currently disabled accounts—for any timestamp strictly greater than the exit cutoff.

---

## Immediate Recommended Actions

Per Section 8 of `policy/ACCESS-POLICY.md`, please take the following steps **today**:

1. **Disable all accounts immediately** for `GCL-0181` (Aarti Deshpande: directory and VPN) and `GCL-0138` (Ashwini Ghorpade: Booking Console), and revoke any active tokens or sessions.
2. **Preserve all logs** (VPN session logs, directory authentication logs, firewall/proxy logs for `192.0.2.201`, and Booking Console audit logs) for incident investigation.
3. **Do not contact the former employees** directly while the security lead investigates.
