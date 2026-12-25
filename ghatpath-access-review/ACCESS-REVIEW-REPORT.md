# Q3 2026-27 User Access Review — Ghatpath Coach Lines (fictional)

Prepared by: Lakshit Bansal · Date: 30 November 2026 · Review date: 30 November 2026

## 1. Summary

This review audited all 261 accounts across four systems (`directory`, `booking_console`, `finance`, `vpn`) against HR records (`hr_roster.csv`, `contractors.csv`) and `policy/ACCESS-POLICY.md` as of 30 November 2026 at 09:00 IST. We identified **48 findings** in total: **3 Critical**, **22 High**, **12 Medium**, and **11 Low**. The single most urgent action for the security lead today is to disable the active VPN, directory, and Booking Console accounts of two former employees (`GCL-0181` Aarti Deshpande and `GCL-0138` Ashwini Ghorpade) who show confirmed post-exit activity, while preserving all logs for incident response.

## 2. Findings by type and system

| finding_type | directory | booking_console | finance | vpn | booking_console+finance | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| POST_EXIT_ACTIVITY | 1 | 1 | 0 | 1 | 0 | 3 |
| LEAVER_ENABLED | 2 | 3 | 1 | 3 | 0 | 9 |
| CONTRACTOR_EXPIRED | 1 | 1 | 0 | 1 | 0 | 3 |
| UNMATCHED_ACCOUNT | 1 | 1 | 1 | 1 | 0 | 4 |
| SOD_CONFLICT | 0 | 2 | 2 | 0 | 2 | 6 |
| EXCESS_ROLE | 0 | 4 | 3 | 1 | 0 | 8 |
| UNREGISTERED_SERVICE | 1 | 1 | 1 | 0 | 0 | 3 |
| ORPHANED_OWNER | 1 | 0 | 0 | 0 | 0 | 1 |
| DORMANT | 6 | 2 | 1 | 2 | 0 | 11 |
| **Total** | **13** | **15** | **9** | **9** | **2** | **48** |

## 3. Top three risks

1. **Post-Exit Access and Activity (`POST_EXIT_ACTIVITY`, 3 Critical; `LEAVER_ENABLED`, 9 High; `CONTRACTOR_EXPIRED`, 3 High):**
   - *Finding:* Aarti Deshpande (`GCL-0181`, left 14 Nov 2026) connected to VPN twice after exit (`2026-11-15 00:35:33 IST` and `2026-11-21 22:10:12 IST`) from a new IP (`192.0.2.201`) with ~1.00 GB outbound traffic and logged into directory (`2026-11-21 22:11:07 IST`). Ashwini Ghorpade (`GCL-0138`, left 31 Oct 2026) logged into Booking Console on `2026-11-02 10:12:00 IST`. Nine leaver accounts (including `Locked` account `pallavi.hiremath@ghatpath.example` and Finance account `GCL0182`) and three expired contractor accounts remain enabled.
   - *Why it matters:* Former staff or external contractors with live VPN, directory, Booking Console, or Finance access can exfiltrate passenger/financial data, issue fraudulent refunds, or manipulate supplier payments.
   - *Fix:* Disable all leaver and expired contractor accounts immediately, preserve logs for `GCL-0181` and `GCL-0138`, and automate deprovisioning from HR exit dates.

2. **Segregation of Duties Conflicts (`SOD_CONFLICT`, 6 High) & Shared Finance Login (`UNREGISTERED_SERVICE`, 1 Medium):**
   - *Finding:* Six active SoD conflicts exist across Booking Console and Finance—including `GCL-0013` (Finance Manager holding `vendor_master` + `payment_approver`), `GCL-0093` (Accounts Executive holding `payment_creator` + `payment_approver`), two Refunds Officers (`GCL-0053`, `GCL-0088`) holding `refund_approver` + `payment_creator`, and two staff (`GCL-0116`, `GCL-0198`) holding `refund_initiator` + `refund_approver`. Additionally, `ACCTSHARED` (`Accounts shared login`) is active in Finance.
   - *Why it matters:* A single person can create a fake supplier and approve bank payments to it, or raise and approve fraudulent ticket refunds without independent oversight—and a shared Finance login eliminates individual accountability.
   - *Fix:* Remove conflicting roles (or document signed compensating controls), and retire `ACCTSHARED` in favour of named Finance accounts.

3. **Unmatched & Excess-Privilege Accounts (`UNMATCHED_ACCOUNT`, 4 High; `EXCESS_ROLE`, 8 Medium):**
   - *Finding:* Four enabled accounts (`test.booking`, `training01@ghatpath.example`, `GCL0999`, `r.kulkarni`) have no valid HR or contractor owner. Eight current employees hold unapproved privileges, including Marketing Executive `GCL-0086` holding `user_admin` in Booking Console and `admin` in VPN, and Depot Supervisor `GCL-0040` holding `ap_clerk|payment_creator` in Finance.
   - *Why it matters:* Unowned accounts bypass accountability, and excess admin/payment roles let non-IT or non-finance staff unlock accounts or initiate bank payments.
   - *Fix:* Disable unmatched accounts within 1 working day unless an owner is verified, and strip unapproved roles within 5 working days.

## 4. Problems in the role matrix itself

Two SoD conflicts are built directly into `policy/role_matrix.csv` rather than caused by admin error:
- **`Finance Manager` (SOD-2):** The matrix grants both `vendor_master` and `payment_approver` in `finance`. *Suggested fix:* Move `vendor_master` to a separate role (e.g., Accounts Executive or a dedicated Vendor Master clerk) or require dual approval for supplier bank-detail changes.
- **`Refunds Officer` (SOD-4):** The matrix grants `refund_approver` in `booking_console` and `payment_creator` in `finance`. *Suggested fix:* Restrict `Refunds Officer` to `refund_approver` and `report_viewer` in Booking Console (and `gl_viewer` only in Finance), leaving `payment_creator` solely with `Accounts Executive`.

## 5. Problems in the data

1. **Mixed HR date formats:** `hr/hr_roster.csv` mixes `DD-MM-YYYY` (e.g., `GCL-0001` `join_date` = `01-03-2015`, `exit_date` = `19-01-2026`) with `YYYY-MM-DD` (e.g., `GCL-0003` `join_date` = `2021-05-08`). *Handled by:* Detecting both regex patterns explicitly so day and month are never swapped.
2. **Duplicate HR `employee_id`:** `GCL-0060` (Komal Salunkhe) appears twice in `hr/hr_roster.csv`—an older `Left` row (`join_date` `01-07-2021`) and a current `Active` rehire row (`join_date` `2026-02-02`). *Handled by:* Selecting the row with the latest `join_date` per Section 3.
3. **Day-first IST timestamps vs UTC timestamps:** `exports/booking_console_users.csv` stores `last_login_ist` as `DD/MM/YYYY HH:MM` IST (e.g., `02/11/2026 10:12` = 2 November 2026, not 11 February), whereas `directory_accounts.csv` (`2026-11-14T19:05:33Z`), `vpn_sessions.csv`, and `finance_users.csv` (`2026-11-12 09:57:01 UTC`) use UTC. *Handled by:* Parsing each format explicitly and converting all UTC timestamps to IST (`UTC+05:30`).
4. **Legacy email domain:** `exports/booking_console_users.csv` contains 16 accounts using `@ghatpathcoaches.example` (e.g., `anand.lokhande@ghatpathcoaches.example`) instead of `@ghatpath.example`. *Handled by:* Normalizing `@ghatpathcoaches.example` to `@ghatpath.example` before matching against `directory_accounts.csv`.
5. **Inconsistent enabled flags & missing IDs:** Systems use `TRUE`/`FALSE` (`directory`), `Active`/`Locked`/`Disabled` (`booking_console`), `Y`/`N` (`finance`), and `yes`/`no` (`vpn`); `finance_users.csv` strips hyphens from `user_code` (e.g., `GCL0013` for `GCL-0013`); and 14 directory `user` accounts have blank `employee_id`. *Handled by:* Normalizing each system's status and ID format per Sections 4 and 6.

## 6. Method

- **Matching (`identity_map.csv`, 261 total accounts):**
  - `directory` (117): `employee_id` (99), `name` (11), `contractor_email` (1), `non_person` (4), `unmatched` (2).
  - `booking_console` (98): `directory_email` (90), `non_person` (6), `unmatched` (2).
  - `finance` (16): `user_code` (13), `non_person` (2), `unmatched` (1).
  - `vpn` (30): `vpn_username` (29), `unmatched` (1).
- **Tools & Repeatability:** Implemented in Python 3 (`run_review.py`, standard library only) and validated with `tools/check_findings.py`. Anyone can reproduce `identity_map.csv` and `findings.csv` by running `python3 run_review.py`.

## 7. Limits

- **Point-in-time exports only:** We could not inspect Booking Console or Finance transaction/audit logs (e.g., whether `GCL-0138` issued refunds on 2 November, or what `GCL-0181` accessed over VPN).
- **No MFA/password-hygiene data:** Exports do not show MFA enrollment, password age, or privileged session recordings.
- **Next time:** Request full Booking Console and Finance audit logs for all leavers, MFA status per account, and an automated HR-to-IT termination feed.
