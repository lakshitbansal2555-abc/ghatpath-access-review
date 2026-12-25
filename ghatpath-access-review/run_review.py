#!/usr/bin/env python3
"""Automated Q3 2026-27 User Access Review for Ghatpath Coach Lines."""
from __future__ import annotations

import csv
import re
from datetime import datetime, date, timedelta, timezone
from pathlib import Path

KIT = Path(__file__).resolve().parent
IST = timezone(timedelta(hours=5, minutes=30))
REVIEW_DATE = date(2026, 11, 30)
DORMANT_CUTOFF_IST = datetime(2026, 9, 1, 0, 0, 0, tzinfo=IST)
CREATED_CUTOFF_DATE = date(2026, 10, 31)
CREATED_CUTOFF_IST = datetime(2026, 10, 31, 0, 0, 0, tzinfo=IST)

ACTIONS = {
    "POST_EXIT_ACTIVITY": "Escalate to the security lead today as a possible incident. Disable all of the person's accounts. Keep all logs. Do not contact the former employee.",
    "LEAVER_ENABLED": "Disable within 1 working day.",
    "CONTRACTOR_EXPIRED": "Disable within 1 working day and tell the sponsor.",
    "UNMATCHED_ACCOUNT": "Disable within 1 working day unless an owner is found and recorded.",
    "SOD_CONFLICT": "Remove one of the two roles, or record a signed exception with a compensating control.",
    "EXCESS_ROLE": "Remove the extra roles within 5 working days.",
    "UNREGISTERED_SERVICE": "Register with an owner within 5 working days, or disable. In finance, replace the shared login with named accounts.",
    "ORPHANED_OWNER": "Assign a new owner within 5 working days.",
    "DORMANT": "Ask the manager to confirm the need; disable if there is no reply in 10 working days.",
}

SEVERITIES = {
    "POST_EXIT_ACTIVITY": "Critical",
    "LEAVER_ENABLED": "High",
    "CONTRACTOR_EXPIRED": "High",
    "UNMATCHED_ACCOUNT": "High",
    "SOD_CONFLICT": "High",
    "EXCESS_ROLE": "Medium",
    "UNREGISTERED_SERVICE": "Medium",
    "ORPHANED_OWNER": "Medium",
    "DORMANT": "Low",
}


def load_csv(rel: str) -> list[dict[str, str]]:
    with open(KIT / rel, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def parse_hr_date(s: str) -> date | None:
    s = s.strip()
    if not s:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return datetime.strptime(s, "%Y-%m-%d").date()
    if re.fullmatch(r"\d{2}-\d{2}-\d{4}", s):
        return datetime.strptime(s, "%d-%m-%Y").date()
    raise ValueError(f"Unrecognized HR date format: {s}")


def parse_utc_iso(s: str) -> datetime | None:
    s = s.strip()
    if not s:
        return None
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(IST)


def parse_finance_utc(s: str) -> datetime | None:
    s = s.strip()
    if not s:
        return None
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc).astimezone(IST)


def parse_bc_ist(s: str) -> datetime | None:
    s = s.strip()
    if not s:
        return None
    return datetime.strptime(s, "%d/%m/%Y %H:%M").replace(tzinfo=IST)


def norm_name(s: str) -> str:
    s = s.strip()
    if "," in s:
        parts = [p.strip() for p in s.split(",", 1)]
        s = f"{parts[1]} {parts[0]}"
    return " ".join(s.lower().split())


def fmt_ist(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S IST")


def main() -> None:
    # 1. Load HR & Contractors
    hr_raw = load_csv("hr/hr_roster.csv")
    hr_by_id: dict[str, dict] = {}
    for r in hr_raw:
        eid = r["employee_id"].strip()
        jd = parse_hr_date(r["join_date"])
        ed = parse_hr_date(r["exit_date"])
        rec = {**r, "id": eid, "kind": "employee", "join_d": jd, "exit_d": ed, "role": r["job_title"].strip()}
        if eid not in hr_by_id or jd > hr_by_id[eid]["join_d"]:
            hr_by_id[eid] = rec

    ctr_raw = load_csv("hr/contractors.csv")
    ctr_by_id: dict[str, dict] = {}
    ctr_by_email: dict[str, dict] = {}
    for r in ctr_raw:
        cid = r["contractor_id"].strip()
        sd = parse_hr_date(r["access_start"])
        ed = parse_hr_date(r["access_end"])
        rec = {
            **r,
            "id": cid,
            "kind": "contractor",
            "join_d": sd,
            "exit_d": ed,
            "role": r["contractor_role"].strip(),
            "work_email_l": r["work_email"].strip().lower(),
        }
        ctr_by_id[cid] = rec
        ctr_by_email[rec["work_email_l"]] = rec

    people: dict[str, dict] = {**hr_by_id, **ctr_by_id}
    for pid, p in people.items():
        if p["kind"] == "employee":
            p["is_leaver"] = (p["status"].strip() == "Left" and p["exit_d"] is not None and p["exit_d"] <= REVIEW_DATE)
            p["is_expired"] = False
        else:
            p["is_leaver"] = False
            p["is_expired"] = (p["exit_d"] is not None and p["exit_d"] < REVIEW_DATE)

    # Name index across current employees + contractors
    name_index: dict[str, list[str]] = {}
    for pid, p in people.items():
        n = norm_name(p["full_name"])
        name_index.setdefault(n, []).append(pid)

    # Load role matrix, SoD rules, service register
    role_matrix = {r["job_title"].strip(): r for r in load_csv("policy/role_matrix.csv")}
    sod_rules = load_csv("policy/sod_rules.csv")
    svc_reg = {(r["system"].strip(), r["account"].strip().lower()): r for r in load_csv("policy/service_accounts_register.csv")}

    # Load exports
    dir_rows = load_csv("exports/directory_accounts.csv")
    bc_rows = load_csv("exports/booking_console_users.csv")
    fin_rows = load_csv("exports/finance_users.csv")
    vpn_rows = load_csv("exports/vpn_accounts.csv")
    vpn_sessions = load_csv("exports/vpn_sessions.csv")

    identity_map: list[dict[str, str]] = []
    dir_by_user: dict[str, dict] = {}
    dir_by_email: dict[str, dict] = {}

    # 2. Match directory
    for r in dir_rows:
        uname = r["username"].strip()
        atype = r["account_type"].strip()
        eid = r["employee_id"].strip()
        email_l = r["email"].strip().lower()
        pid, mby = "", ""
        if atype in ("service", "shared"):
            mby = "non_person"
        else:
            if eid and eid in people:
                pid, mby = eid, "employee_id"
            elif email_l in ctr_by_email:
                pid, mby = ctr_by_email[email_l]["id"], "contractor_email"
            else:
                nn = norm_name(r["display_name"])
                cands = name_index.get(nn, [])
                if len(cands) == 1:
                    pid, mby = cands[0], "name"
                else:
                    pid, mby = "", "unmatched"
        identity_map.append({"system": "directory", "account": uname, "person_id": pid, "matched_by": mby})
        rec = {**r, "person_id": pid, "matched_by": mby, "enabled_b": r["enabled"].strip() == "TRUE"}
        dir_by_user[uname.lower()] = rec
        dir_by_email[email_l] = rec

    # 3. Match booking_console
    bc_matched: list[dict] = []
    for r in bc_rows:
        lemail = r["login_email"].strip()
        utype = r["user_type"].strip()
        pid, mby = "", ""
        if utype in ("shared", "api"):
            mby = "non_person"
        else:
            norm_e = lemail.lower().replace("@ghatpathcoaches.example", "@ghatpath.example")
            dacc = dir_by_email.get(norm_e)
            if dacc and dacc["person_id"]:
                pid, mby = dacc["person_id"], "directory_email"
            elif norm_e in ctr_by_email:
                pid, mby = ctr_by_email[norm_e]["id"], "contractor_email"
            else:
                pid, mby = "", "unmatched"
        identity_map.append({"system": "booking_console", "account": lemail, "person_id": pid, "matched_by": mby})
        roles = [x.strip() for x in r["roles"].split(";") if x.strip()]
        bc_matched.append({**r, "person_id": pid, "matched_by": mby, "enabled_b": r["status"].strip() in ("Active", "Locked"), "roles_list": roles})

    # 4. Match finance
    fin_matched: list[dict] = []
    for r in fin_rows:
        ucode = r["user_code"].strip()
        ftype = r["type"].strip()
        pid, mby = "", ""
        if ftype in ("shared", "system"):
            mby = "non_person"
        else:
            m = re.fullmatch(r"(GCL|CTR)(\d+)", ucode, re.IGNORECASE)
            cand = f"{m.group(1).upper()}-{m.group(2)}" if m else ucode
            if cand in people:
                pid, mby = cand, "user_code"
            else:
                pid, mby = "", "unmatched"
        identity_map.append({"system": "finance", "account": ucode, "person_id": pid, "matched_by": mby})
        roles = [x.strip() for x in r["roles"].split("|") if x.strip()]
        fin_matched.append({**r, "person_id": pid, "matched_by": mby, "enabled_b": r["active"].strip() == "Y", "roles_list": roles})

    # 5. Match vpn
    vpn_matched: list[dict] = []
    sessions_by_user: dict[str, list[dict]] = {}
    for s in vpn_sessions:
        sessions_by_user.setdefault(s["username"].strip().lower(), []).append({
            **s,
            "start_ist": parse_utc_iso(s["start_utc"]),
            "end_ist": parse_utc_iso(s["end_utc"]),
        })
    for r in vpn_rows:
        uname = r["username"].strip()
        dacc = dir_by_user.get(uname.lower())
        if dacc and dacc["person_id"]:
            pid, mby = dacc["person_id"], "vpn_username"
        else:
            pid, mby = "", "unmatched"
        identity_map.append({"system": "vpn", "account": uname, "person_id": pid, "matched_by": mby})
        vpn_matched.append({**r, "person_id": pid, "matched_by": mby, "enabled_b": r["enabled"].strip() == "yes"})

    # Write identity_map.csv
    with open(KIT / "identity_map.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["system", "account", "person_id", "matched_by"])
        w.writeheader()
        w.writerows(identity_map)

    # 6. Apply Rules
    findings: list[dict[str, str]] = []

    def add_finding(ftype: str, rule_ref: str, system: str, account: str, person_id: str, evidence: str) -> None:
        findings.append({
            "finding_type": ftype,
            "rule_ref": rule_ref,
            "system": system,
            "account": account,
            "person_id": person_id,
            "evidence": evidence,
            "severity": SEVERITIES[ftype],
            "action": ACTIONS[ftype],
        })

    # Helper to check post-exit activity
    def exit_cutoff_ist(p: dict) -> datetime:
        d = p["exit_d"]
        return datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=IST)

    # Track person active roles on non-leaver/non-expired enabled accounts for SoD
    person_roles: dict[str, dict[str, set[str]]] = {}  # pid -> system -> set of roles
    person_accounts: dict[str, dict[str, list[str]]] = {}  # pid -> system -> list of account names

    # --- DIRECTORY ---
    for r in dir_rows:
        uname = r["username"].strip()
        rec = dir_by_user[uname.lower()]
        pid = rec["person_id"]
        is_person = r["account_type"].strip() == "user"
        enabled = rec["enabled_b"]
        last_logon = parse_utc_iso(r["last_logon_utc"])
        created = parse_utc_iso(r["created_utc"])

        if pid:
            p = people[pid]
            if p["is_leaver"] or p["is_expired"]:
                cutoff = exit_cutoff_ist(p)
                if last_logon and last_logon > cutoff:
                    add_finding("POST_EXIT_ACTIVITY", "AR-2", "directory", uname, pid,
                                f"{p['full_name']} ({pid}) left on {p['exit_d']}; directory last logon was {fmt_ist(last_logon)}, after cutoff {fmt_ist(cutoff)}.")
                if enabled:
                    if p["is_leaver"]:
                        add_finding("LEAVER_ENABLED", "AR-1", "directory", uname, pid,
                                    f"Employee {p['full_name']} ({pid}) left on {p['exit_d']}, but directory account '{uname}' is still enabled.")
                    else:
                        add_finding("CONTRACTOR_EXPIRED", "AR-3", "directory", uname, pid,
                                    f"Contractor {p['full_name']} ({pid}) access ended on {p['exit_d']}, but directory account '{uname}' is still enabled.")
                continue  # Precedence: skip AR-4, AR-5

            if enabled and is_person:
                # AR-5 Dormant
                if last_logon is None:
                    if created and created < CREATED_CUTOFF_IST:
                        add_finding("DORMANT", "AR-5", "directory", uname, pid,
                                    f"Directory account '{uname}' for {p['full_name']} ({pid}) was created on {created.date()} (before 2026-10-31) and has never logged on.")
                elif last_logon < DORMANT_CUTOFF_IST:
                    add_finding("DORMANT", "AR-5", "directory", uname, pid,
                                f"Directory account '{uname}' for {p['full_name']} ({pid}) last logged on {fmt_ist(last_logon)}, before 2026-09-01 00:00 IST.")
        else:
            if enabled:
                if is_person:
                    add_finding("UNMATCHED_ACCOUNT", "AR-6", "directory", uname, "",
                                f"Enabled directory user account '{uname}' ({r['display_name']}, {r['email']}) could not be uniquely matched to HR or contractors.")
                else:
                    if ("directory", uname.lower()) not in svc_reg:
                        add_finding("UNREGISTERED_SERVICE", "AR-7", "directory", uname, "",
                                    f"Enabled directory {r['account_type']} account '{uname}' is not listed in service_accounts_register.csv.")

    # --- BOOKING CONSOLE ---
    for r in bc_matched:
        lemail = r["login_email"].strip()
        pid = r["person_id"]
        is_person = r["user_type"].strip() == "staff"
        enabled = r["enabled_b"]
        last_login = parse_bc_ist(r["last_login_ist"])

        if pid:
            p = people[pid]
            if p["is_leaver"] or p["is_expired"]:
                cutoff = exit_cutoff_ist(p)
                if last_login and last_login > cutoff:
                    add_finding("POST_EXIT_ACTIVITY", "AR-2", "booking_console", lemail, pid,
                                f"{p['full_name']} ({pid}) left on {p['exit_d']}; Booking Console last login was {fmt_ist(last_login)}, after cutoff {fmt_ist(cutoff)}.")
                if enabled:
                    if p["is_leaver"]:
                        add_finding("LEAVER_ENABLED", "AR-1", "booking_console", lemail, pid,
                                    f"Employee {p['full_name']} ({pid}) left on {p['exit_d']}, but Booking Console account '{lemail}' is still {r['status']}.")
                    else:
                        add_finding("CONTRACTOR_EXPIRED", "AR-3", "booking_console", lemail, pid,
                                    f"Contractor {p['full_name']} ({pid}) access ended on {p['exit_d']}, but Booking Console account '{lemail}' is still {r['status']}.")
                continue

            if enabled and is_person:
                # Record for SoD
                person_roles.setdefault(pid, {}).setdefault("booking_console", set()).update(r["roles_list"])
                person_accounts.setdefault(pid, {}).setdefault("booking_console", []).append(lemail)

                # AR-4 Excess role
                allowed_str = role_matrix[p["role"]]["booking_console"].strip()
                allowed = set() if allowed_str == "none" else {x.strip() for x in allowed_str.split(";") if x.strip()}
                extra = [role for role in r["roles_list"] if role not in allowed]
                if allowed_str == "none":
                    add_finding("EXCESS_ROLE", "AR-4", "booking_console", lemail, pid,
                                f"{p['full_name']} ({pid}, {p['role']}) should have no Booking Console access per role_matrix.csv, but holds roles: {', '.join(r['roles_list'])}.")
                elif extra:
                    add_finding("EXCESS_ROLE", "AR-4", "booking_console", lemail, pid,
                                f"{p['full_name']} ({pid}, {p['role']}) holds unapproved Booking Console role(s): {', '.join(extra)} (allowed: {', '.join(sorted(allowed))}).")

                # AR-5 Dormant
                if last_login is None:
                    if p["join_d"] and p["join_d"] < CREATED_CUTOFF_DATE:
                        add_finding("DORMANT", "AR-5", "booking_console", lemail, pid,
                                    f"Booking Console account '{lemail}' for {p['full_name']} ({pid}, joined {p['join_d']}) has never logged in.")
                elif last_login < DORMANT_CUTOFF_IST:
                    add_finding("DORMANT", "AR-5", "booking_console", lemail, pid,
                                f"Booking Console account '{lemail}' for {p['full_name']} ({pid}) last logged in {fmt_ist(last_login)}, before 2026-09-01 00:00 IST.")
        else:
            if enabled:
                if is_person:
                    add_finding("UNMATCHED_ACCOUNT", "AR-6", "booking_console", lemail, "",
                                f"Enabled Booking Console staff account '{lemail}' ({r['full_name']}, status={r['status']}) could not be matched to HR or contractors.")
                else:
                    if ("booking_console", lemail.lower()) not in svc_reg:
                        add_finding("UNREGISTERED_SERVICE", "AR-7", "booking_console", lemail, "",
                                    f"Enabled Booking Console {r['user_type']} account '{lemail}' is not listed in service_accounts_register.csv.")

    # --- FINANCE ---
    for r in fin_matched:
        ucode = r["user_code"].strip()
        pid = r["person_id"]
        is_person = r["type"].strip() == "named"
        enabled = r["enabled_b"]
        last_login = parse_finance_utc(r["last_login"])

        if pid:
            p = people[pid]
            if p["is_leaver"] or p["is_expired"]:
                cutoff = exit_cutoff_ist(p)
                if last_login and last_login > cutoff:
                    add_finding("POST_EXIT_ACTIVITY", "AR-2", "finance", ucode, pid,
                                f"{p['full_name']} ({pid}) left on {p['exit_d']}; Finance last login was {fmt_ist(last_login)}, after cutoff {fmt_ist(cutoff)}.")
                if enabled:
                    if p["is_leaver"]:
                        add_finding("LEAVER_ENABLED", "AR-1", "finance", ucode, pid,
                                    f"Employee {p['full_name']} ({pid}) left on {p['exit_d']}, but Finance account '{ucode}' is still active (Y).")
                    else:
                        add_finding("CONTRACTOR_EXPIRED", "AR-3", "finance", ucode, pid,
                                    f"Contractor {p['full_name']} ({pid}) access ended on {p['exit_d']}, but Finance account '{ucode}' is still active (Y).")
                continue

            if enabled and is_person:
                person_roles.setdefault(pid, {}).setdefault("finance", set()).update(r["roles_list"])
                person_accounts.setdefault(pid, {}).setdefault("finance", []).append(ucode)

                allowed_str = role_matrix[p["role"]]["finance"].strip()
                allowed = set() if allowed_str == "none" else {x.strip() for x in allowed_str.split("|") if x.strip()}
                extra = [role for role in r["roles_list"] if role not in allowed]
                if allowed_str == "none":
                    add_finding("EXCESS_ROLE", "AR-4", "finance", ucode, pid,
                                f"{p['full_name']} ({pid}, {p['role']}) should have no Finance access per role_matrix.csv, but holds roles: {', '.join(r['roles_list'])}.")
                elif extra:
                    add_finding("EXCESS_ROLE", "AR-4", "finance", ucode, pid,
                                f"{p['full_name']} ({pid}, {p['role']}) holds unapproved Finance role(s): {', '.join(extra)} (allowed: {', '.join(sorted(allowed))}).")

                if last_login is None:
                    if p["join_d"] and p["join_d"] < CREATED_CUTOFF_DATE:
                        add_finding("DORMANT", "AR-5", "finance", ucode, pid,
                                    f"Finance account '{ucode}' for {p['full_name']} ({pid}, joined {p['join_d']}) has never logged in.")
                elif last_login < DORMANT_CUTOFF_IST:
                    add_finding("DORMANT", "AR-5", "finance", ucode, pid,
                                f"Finance account '{ucode}' for {p['full_name']} ({pid}) last logged in {fmt_ist(last_login)}, before 2026-09-01 00:00 IST.")
        else:
            if enabled:
                if is_person:
                    add_finding("UNMATCHED_ACCOUNT", "AR-6", "finance", ucode, "",
                                f"Enabled Finance named account '{ucode}' ({r['name']}) could not be matched to HR or contractors.")
                else:
                    if r["type"].strip() == "shared" or ("finance", ucode.lower()) not in svc_reg:
                        reason = "Shared logins are never allowed in finance" if r["type"].strip() == "shared" else "not listed in service_accounts_register.csv"
                        add_finding("UNREGISTERED_SERVICE", "AR-7", "finance", ucode, "",
                                    f"Enabled Finance {r['type']} account '{ucode}' ({r['name']}): {reason}.")

    # --- VPN ---
    for r in vpn_matched:
        uname = r["username"].strip()
        pid = r["person_id"]
        enabled = r["enabled_b"]
        group = r["group"].strip()
        created = parse_hr_date(r["created_on"])
        user_sess = sessions_by_user.get(uname.lower(), [])
        latest_sess = max((s["start_ist"] for s in user_sess), default=None)

        if pid:
            p = people[pid]
            if p["is_leaver"] or p["is_expired"]:
                cutoff = exit_cutoff_ist(p)
                post_sess = [s for s in user_sess if s["start_ist"] > cutoff]
                if post_sess:
                    latest_post = max(post_sess, key=lambda s: s["start_ist"])
                    add_finding("POST_EXIT_ACTIVITY", "AR-2", "vpn", uname, pid,
                                f"{p['full_name']} ({pid}) left on {p['exit_d']}; {len(post_sess)} VPN session(s) started after {fmt_ist(cutoff)}, latest at {fmt_ist(latest_post['start_ist'])} from {latest_post['client_ip']}.")
                if enabled:
                    if p["is_leaver"]:
                        add_finding("LEAVER_ENABLED", "AR-1", "vpn", uname, pid,
                                    f"Employee {p['full_name']} ({pid}) left on {p['exit_d']}, but VPN account '{uname}' is still enabled.")
                    else:
                        add_finding("CONTRACTOR_EXPIRED", "AR-3", "vpn", uname, pid,
                                    f"Contractor {p['full_name']} ({pid}) access ended on {p['exit_d']}, but VPN account '{uname}' is still enabled.")
                continue

            if enabled:
                allowed_vpn = role_matrix[p["role"]]["vpn"].strip()
                if allowed_vpn == "none":
                    add_finding("EXCESS_ROLE", "AR-4", "vpn", uname, pid,
                                f"{p['full_name']} ({pid}, {p['role']}) should have no VPN access per role_matrix.csv, but has VPN group '{group}'.")
                elif group != allowed_vpn:
                    add_finding("EXCESS_ROLE", "AR-4", "vpn", uname, pid,
                                f"{p['full_name']} ({pid}, {p['role']}) has VPN group '{group}' (allowed: '{allowed_vpn}').")

                if latest_sess is None and created and created < CREATED_CUTOFF_DATE:
                    add_finding("DORMANT", "AR-5", "vpn", uname, pid,
                                f"VPN account '{uname}' for {p['full_name']} ({pid}, created {created}) has no VPN sessions since 2026-09-01 00:00 IST.")
        else:
            if enabled:
                add_finding("UNMATCHED_ACCOUNT", "AR-6", "vpn", uname, "",
                            f"Enabled VPN account '{uname}' (group={group}) could not be matched via directory_accounts.csv to HR or contractors.")

    # --- AR-8 ORPHANED_OWNER ---
    for (sys_name, acc_l), reg in svc_reg.items():
        owner_id = reg["owner_employee_id"].strip()
        owner = people.get(owner_id)
        if owner is None:
            add_finding("ORPHANED_OWNER", "AR-8", sys_name, reg["account"].strip(), owner_id,
                        f"Registered {reg['account_kind']} account '{reg['account']}' in {sys_name} lists owner '{owner_id}', who does not exist in HR.")
        elif owner["is_leaver"]:
            add_finding("ORPHANED_OWNER", "AR-8", sys_name, reg["account"].strip(), owner_id,
                        f"Registered {reg['account_kind']} account '{reg['account']}' in {sys_name} is owned by {owner['full_name']} ({owner_id}), who left on {owner['exit_d']}.")

    # --- SOD-1 .. SOD-4 ---
    for pid, sys_roles in sorted(person_roles.items()):
        p = people[pid]
        for rule in sod_rules:
            rid = rule["rule_id"].strip()
            sa, ra = rule["system_a"].strip(), rule["role_a"].strip()
            sb, rb = rule["system_b"].strip(), rule["role_b"].strip()
            if ra in sys_roles.get(sa, set()) and rb in sys_roles.get(sb, set()):
                if sa == sb:
                    sys_val = sa
                    acc_val = person_accounts[pid][sa][0]
                else:
                    sys_val = f"{sa}+{sb}"
                    acc_val = f"{person_accounts[pid][sa][0]}; {person_accounts[pid][sb][0]}"
                add_finding("SOD_CONFLICT", rid, sys_val, acc_val, pid,
                            f"{p['full_name']} ({pid}, {p['role']}) holds both {sa}:{ra} and {sb}:{rb}. {rule['why']}")

    # Sort findings by severity priority then system/account
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings.sort(key=lambda x: (sev_order[x["severity"]], x["finding_type"], x["system"], x["account"]))

    out_rows = []
    for idx, f in enumerate(findings, 1):
        out_rows.append({"finding_id": f"F-{idx:03d}", **f})

    with open(KIT / "findings.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["finding_id", "finding_type", "rule_ref", "system", "account", "person_id", "evidence", "severity", "action"])
        w.writeheader()
        w.writerows(out_rows)

    print(f"Wrote {len(identity_map)} rows to identity_map.csv and {len(out_rows)} findings to findings.csv.")


if __name__ == "__main__":
    main()
