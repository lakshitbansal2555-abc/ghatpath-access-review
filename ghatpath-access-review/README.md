# Task 2: Quarterly User Access Review

**Ghatpath Coach Lines (fictional) — Q3 2026-27 User Access Review**  
**Prepared by:** Lakshit Bansal · **Review Date:** 30 November 2026 (09:00 IST)

---

## Quick Summary (START-HERE.md)

- **Policy rules (`policy/ACCESS-POLICY.md`):** Access for leavers and expired contractors is only allowed until **23:59:59 IST** on their `exit_date` / `access_end`. The review uses **Monday 30 November 2026 (09:00 IST)** as the review date, and treats `Locked` Booking Console accounts as enabled.
- **Leavers & Expired Contractors Still Enabled:**

| Person | System | Problem | What to do |
| --- | --- | --- | --- |
| Aarti Deshpande (`GCL-0181`) | `directory`, `vpn` | Left `2026-11-14`; both accounts still enabled AND used after exit (VPN on `2026-11-15 00:35 IST` & `2026-11-21 22:10 IST`; directory on `2026-11-21 22:11 IST`) | **Escalate today**, disable all accounts immediately, keep all logs, do not contact former employee |
| Ashwini Ghorpade (`GCL-0138`) | `booking_console` | Left `2026-10-31`; account `Active` AND logged in after exit on `2026-11-02 10:12 IST` | **Escalate today**, disable account immediately, keep all logs, do not contact former employee |
| Harshad Shaikh (`GCL-0182`) | `directory`, `finance`, `vpn` | Left `2026-10-16`; all three accounts still enabled | Disable within 1 working day |
| Nikhil Ghorpade (`GCL-0028`) | `booking_console` | Left `2026-08-14`; account still `Active` | Disable within 1 working day |
| Pallavi Hiremath (`GCL-0049`) | `booking_console` | Left `2026-10-30`; account still `Locked` (counts as enabled) | Disable within 1 working day |
| Madhuri Gavade (`GCL-0037`) | `vpn` | Left `2026-09-30`; VPN account still enabled | Disable within 1 working day |
| Seema Pujari (`CTR-04`) | `directory`, `booking_console` | Contractor `access_end` was `2026-10-31`; both accounts still enabled | Disable within 1 working day and tell the sponsor |
| Kailas Sawant (`CTR-12`) | `vpn` | Contractor `access_end` was `2026-11-15`; VPN account still enabled | Disable within 1 working day and tell the sponsor |

- **Message to the IT Team:**
  > Hi IT team, I've completed the Q3 user access review as of 30 November 2026. **The most urgent issue today** is that two former employees—**Aarti Deshpande (`GCL-0181`)** and **Ashwini Ghorpade (`GCL-0138`)**—still have active accounts that were used *after* their exit dates (Aarti connected to VPN twice from a new IP with ~1 GB outbound traffic and signed into directory on 21 Nov; Ashwini logged into Booking Console on 2 Nov). Please disable their accounts immediately, preserve all logs for the security lead, and do not contact them. We also have 4 other leavers and 2 expired contractors with enabled accounts that should be disabled within 1 working day. Thanks!

---

## Full Project Deliverables

- [`findings.csv`](findings.csv) — 48 findings across all 9 rule types (`POST_EXIT_ACTIVITY`, `LEAVER_ENABLED`, `CONTRACTOR_EXPIRED`, `UNMATCHED_ACCOUNT`, `SOD_CONFLICT`, `EXCESS_ROLE`, `UNREGISTERED_SERVICE`, `ORPHANED_OWNER`, `DORMANT`).
- [`identity_map.csv`](identity_map.csv) — all 261 accounts across `directory`, `booking_console`, `finance`, and `vpn` mapped to HR/contractors or marked `non_person`/`unmatched`.
- [`ESCALATION.md`](ESCALATION.md) — security escalation memo for post-exit activity (all times in IST).
- [`ACCESS-REVIEW-REPORT.md`](ACCESS-REVIEW-REPORT.md) — full two-page review report.
- [`run_review.py`](run_review.py) — Python 3 script (standard library only) that reproduces `identity_map.csv` and `findings.csv`.

## How to Repeat This Review

From the repository root, run:

```bash
python3 run_review.py
python3 tools/check_findings.py findings.csv
```

## Verification Output (`tools/check_findings.py`)

```text
PASS  file is UTF-8
PASS  header is exactly: finding_id,finding_type,rule_ref,system,account,person_id,evidence,severity,action
PASS  file has finding rows (48)
PASS  every row has 9 columns
PASS  every finding_id looks like F-001
PASS  finding_id values are unique
PASS  finding_type is one of the 9 codes
PASS  rule_ref matches the finding_type
PASS  severity matches the finding_type
PASS  system is one of the allowed names
PASS  SOD-4 rows use system booking_console+finance
PASS  every account exists in the export of that system (exact spelling)
PASS  every person_id exists in hr_roster.csv or contractors.csv
PASS  person_id is filled in where the policy needs it
PASS  no duplicate findings for the same rule and account
PASS  every row has evidence
PASS  every row has an action

Your counts by finding_type (for your report, not a score):
  LEAVER_ENABLED         9
  POST_EXIT_ACTIVITY     3
  CONTRACTOR_EXPIRED     3
  EXCESS_ROLE            8
  DORMANT                11
  UNMATCHED_ACCOUNT      4
  UNREGISTERED_SERVICE   3
  ORPHANED_OWNER         1
  SOD_CONFLICT           6

17 PASS, 0 FAIL
```
