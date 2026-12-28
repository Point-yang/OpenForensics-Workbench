"""Network Traffic, Cloud & AI Agent Log Forensics Module.

Directly implements the analytical methodologies taught in:
  - 'Chapter2_Natural_Question_Transitions(1).pptx' (DormSelect Room-Selection Case):
      * Parses nginx gateway access logs (X-Forwarded-For, HTTP 200 vs response-body
        byte-size business semantics: 279=success, 56=not open, 74/87=already taken)
      * Parses HTTP request body records (userId, batchId, bedId, timestamp)
      * Detects multi-indicator automation bursts (peak req/s, distinct beds/s,
        pre-opening direct back-end calls before 10:00:00)
      * Joins userId -> Account table -> Allocation results table
      * Explicitly separates Observed facts, Reported counts, Inferred conclusions,
        and Evidentiary Gaps
  - 'Week4_LLM_and_Agent_Forensics_Reviewed.pptx' & Assignment 2 (R17 / R18 Agent Case):
      * Parses user authorization instruction (E1), runtime manifest + clock offset (E2),
        agent tool execution trace (E3), automated cleanup job logs (J), and database
        audit / state-check records (E4/E5/B)
      * Applies UTC clock-offset correction (e.g. DB clock - 2.0s = UTC)
      * Links requests to committed/rolled-back database transactions via shared IDs
      * Evaluates competing hypotheses and outputs a defensible 3-part finding
"""

from __future__ import annotations

import csv
import datetime
import io
import json
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Part A: Web Gateway & Room-Selection Traffic Forensics (Chapter 2)
# ---------------------------------------------------------------------------

RESPONSE_SIZE_SEMANTICS = {
    279: "SELECTION_SUCCEEDED (business success)",
    56: "REJECTED_NOT_OPEN (system not open)",
    74: "REJECTED_BED_TAKEN",
    87: "REJECTED_BED_TAKEN",
    60: "REJECTED_OTHER_FAILURE",
    86: "REJECTED_OTHER_FAILURE",
    112: "REJECTED_OTHER_FAILURE",
    246: "REJECTED_OTHER_FAILURE",
}

NGINX_LOG_RE = re.compile(
    r'^(?P<gw_ip>\S+)\s+-\s+-\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+)\s+'
    r'"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)"\s+"(?P<xff>[^"]*)"'
)


def parse_dormselect_investigation(
    access_log_text: str,
    request_body_csv: str,
    accounts_csv: str,
    allocations_csv: str,
    opening_time_str: str = "2026-07-15 10:00:00",
    human_rate_threshold_rps: int = 4,
) -> Dict[str, Any]:
    """Correlate gateway access logs, request bodies, account table, and room allocations."""
    opening_dt = datetime.datetime.strptime(opening_time_str, "%Y-%m-%d %H:%M:%S")

    # 1. Parse Gateway Access Log (nginx combined + X-Forwarded-For)
    gw_records: List[Dict[str, Any]] = []
    ip_sec_counts: Dict[Tuple[str, str], int] = Counter()
    ip_size_outcomes: Dict[str, Counter] = defaultdict(Counter)
    ip_user_agents: Dict[str, Counter] = defaultdict(Counter)

    for line in access_log_text.strip().splitlines():
        m = NGINX_LOG_RE.match(line.strip())
        if not m:
            continue
        d = m.groupdict()
        # Parse nginx timestamp e.g. 15/Jul/2026:10:00:00 +0800
        ts_raw = d["time"].split()[0]
        tz_raw = d["time"].split()[1] if " " in d["time"] else "+0800"
        dt = datetime.datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S")
        ts_iso = dt.strftime("%Y-%m-%d %H:%M:%S")
        client_ip = d["xff"].split(",")[0].strip() or d["gw_ip"]
        size = int(d["size"])
        status = int(d["status"])
        outcome = RESPONSE_SIZE_SEMANTICS.get(size, f"OTHER_SIZE_{size}")

        gw_records.append(
            {
                "timestamp": ts_iso,
                "timezone": tz_raw,
                "client_ip": client_ip,
                "method": d["method"],
                "path": d["path"],
                "http_status": status,
                "response_bytes": size,
                "inferred_outcome": outcome,
                "user_agent": d["ua"],
            }
        )
        if "/select" in d["path"]:
            ip_sec_counts[(client_ip, ts_iso)] += 1
            ip_size_outcomes[client_ip][outcome] += 1
            ip_user_agents[client_ip][d["ua"]] += 1

    # 2. Parse Request Body Table (E1 equivalent: No., Time, XFF_IP, Source, Body JSON)
    body_rows: List[Dict[str, Any]] = []
    uid_sec_counts: Dict[Tuple[str, str], int] = Counter()
    uid_sec_beds: Dict[Tuple[str, str], set] = defaultdict(set)
    uid_pre_open: Dict[str, int] = Counter()
    uid_post_open: Dict[str, int] = Counter()
    uid_ips: Dict[str, set] = defaultdict(set)
    uid_all_beds: Dict[str, set] = defaultdict(set)

    reader = csv.DictReader(io.StringIO(request_body_csv.strip()))
    for row in reader:
        ts = row["timestamp"].strip()
        dt = datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
        xff = row["xff_ip"].strip()
        body = json.loads(row["http_body"])
        uid = str(body["userId"])
        bed_id = str(body["bedId"])
        batch_id = str(body.get("batchId", ""))

        body_rows.append(
            {
                "timestamp": ts,
                "xff_ip": xff,
                "source_addr": row.get("source_addr", ""),
                "user_id": uid,
                "batch_id": batch_id,
                "bed_id": bed_id,
                "before_opening": dt < opening_dt,
            }
        )
        uid_sec_counts[(uid, ts)] += 1
        uid_sec_beds[(uid, ts)].add(bed_id)
        uid_ips[uid].add(xff)
        uid_all_beds[uid].add(bed_id)
        if dt < opening_dt:
            uid_pre_open[uid] += 1
        else:
            uid_post_open[uid] += 1

    # 3. Parse Account Mapping Table (E2) & Allocation Results Table (E3)
    accounts: Dict[str, Dict[str, str]] = {}
    for row in csv.DictReader(io.StringIO(accounts_csv.strip())):
        accounts[str(row["user_id"]).strip()] = {
            "account_label": row["account_label"].strip(),
            "student_id": row["student_id"].strip(),
            "department": row.get("department", "").strip(),
        }

    allocations: Dict[str, Dict[str, str]] = {}
    for row in csv.DictReader(io.StringIO(allocations_csv.strip())):
        allocations[row["student_id"].strip()] = {
            "building": row["building"].strip(),
            "room_no": row["room_no"].strip(),
            "group": row.get("group", "").strip(),
        }

    # 4. Per-Account Automation Scoring & Evidence Chain Synthesis
    account_reports: List[Dict[str, Any]] = []
    all_uids = sorted(set(accounts.keys()) | set(uid_ips.keys()))

    for uid in all_uids:
        acct = accounts.get(uid, {"account_label": uid, "student_id": "UNKNOWN", "department": ""})
        sid = acct["student_id"]
        alloc = allocations.get(sid)

        sec_items = [(ts, cnt) for (u, ts), cnt in uid_sec_counts.items() if u == uid]
        peak_ts, peak_rps = max(sec_items, key=lambda x: x[1]) if sec_items else ("N/A", 0)
        peak_beds = len(uid_sec_beds.get((uid, peak_ts), set())) if peak_ts != "N/A" else 0
        pre_cnt = uid_pre_open.get(uid, 0)
        post_cnt = uid_post_open.get(uid, 0)
        total_body = pre_cnt + post_cnt

        # Gateway outcomes linked via XFF IP
        ips = sorted(uid_ips.get(uid, set()))
        gw_outcomes: Counter = Counter()
        non_browser_ua = []
        for ip in ips:
            gw_outcomes.update(ip_size_outcomes.get(ip, Counter()))
            for ua in ip_user_agents.get(ip, Counter()):
                if any(tok in ua.lower() for tok in ("node", "python", "curl", "okhttp", "go-http", "script")):
                    non_browser_ua.append(ua)

        strong_indicators: List[str] = []
        if peak_rps > human_rate_threshold_rps:
            strong_indicators.append(f"High burst rate: {peak_rps} req/s at {peak_ts} (human baseline <= 2-3 req/s)")
        if peak_beds >= 5:
            strong_indicators.append(f"Multi-target concurrency: {peak_beds} distinct bedIds requested in 1 second")
        if pre_cnt > 0:
            strong_indicators.append(f"Pre-opening API invocation: {pre_cnt} submission(s) sent before {opening_time_str}")
        if non_browser_ua:
            strong_indicators.append(f"Non-browser User-Agent observed in gateway log: {sorted(set(non_browser_ua))}")

        automation_verdict = (
            "STRONG_AUTOMATION_INDICATORS"
            if len(strong_indicators) >= 2
            else ("WEAK_OR_SINGLE_INDICATOR" if len(strong_indicators) == 1 else "CONSISTENT_WITH_MANUAL")
        )

        # Evidence-to-Claim table adhering strictly to Chapter 2 Slides 31 & 35
        claims = [
            {
                "claim": f"{acct['account_label']} sent automated selection bursts",
                "strength": "Supported (Inferred)" if len(strong_indicators) >= 2 else "Not Supported",
                "evidence": f"E1 request bodies ({peak_rps} req/s, {peak_beds} beds/s, {pre_cnt} pre-open)",
                "limit": "Links requests to UID/account only; does not identify physical person at keyboard.",
            },
            {
                "claim": f"{acct['account_label']} was allocated room {alloc['room_no'] if alloc else 'None'}",
                "strength": "Observed (Results Table E3)" if alloc else "Not Found",
                "evidence": f"E2 (UID {uid} -> {sid}) + E3 allocation row" if alloc else "No row in E3",
                "limit": "E3 lists room number without bedId, allocation timestamp, or winning request ID.",
            },
            {
                "claim": f"The automated script directly won the specific room in E3",
                "strength": "Gap / Not Independently Proven",
                "evidence": f"Gateway HTTP 200 size=279 count={gw_outcomes.get('SELECTION_SUCCEEDED (business success)', 0)}",
                "limit": (
                    "Gateway log omits request body (bedId), and E3 omits bedId & timestamp; "
                    "a database allocation audit log linking (userId, bedId, timestamp) is required to close this gap."
                ),
            },
        ]

        account_reports.append(
            {
                "user_id": uid,
                "account_label": acct["account_label"],
                "student_id": sid,
                "department": acct["department"],
                "xff_ips": ips,
                "total_body_submissions": total_body,
                "pre_opening_submissions": pre_cnt,
                "post_opening_submissions": post_cnt,
                "distinct_bed_ids_total": len(uid_all_beds.get(uid, set())),
                "peak_second": peak_ts,
                "peak_rps": peak_rps,
                "distinct_beds_in_peak_second": peak_beds,
                "gateway_inferred_outcomes": dict(gw_outcomes),
                "allocated_room": alloc,
                "automation_verdict": automation_verdict,
                "strong_indicators": strong_indicators,
                "evidence_to_claim": claims,
            }
        )

    return {
        "case_type": "Web Gateway & Application Traffic Forensics (DormSelect Model)",
        "opening_time": opening_time_str,
        "total_gateway_lines": len(gw_records),
        "total_request_body_rows": len(body_rows),
        "http_200_note": (
            "HTTP 200 confirms server response only, NOT business success; response byte size "
            "(279 vs 56/74/87) is an operational inference requiring application-layer confirmation."
        ),
        "accounts": account_reports,
        "sample_gateway_records": gw_records[:15],
    }


# ---------------------------------------------------------------------------
# Part B: LLM & AI Agent Forensic Reconstruction (Week 4 & Assignment 2)
# ---------------------------------------------------------------------------

def _parse_hms(ts: str) -> float:
    """Parse HH:MM:SS or HH:MM:SS.f to seconds since midnight."""
    parts = ts.strip().split(":")
    return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])


def _fmt_hms(sec: float) -> str:
    sec_mod = sec % 86400
    h = int(sec_mod // 3600)
    m = int((sec_mod % 3600) // 60)
    s = sec_mod % 60
    if abs(s - round(s)) < 1e-3:
        return f"{h:02d}:{m:02d}:{int(round(s)):02d}"
    return f"{h:02d}:{m:02d}:{s:05.2f}"


def reconstruct_agent_incident(case_payload: Dict[str, Any]) -> Dict[str, Any]:
    """Reconstruct an AI Agent database deletion incident with clock correction & ID correlation.

    Expected `case_payload` keys:
      - case_name: str
      - target_table: str (e.g. 'contacts_db.contacts')
      - agent_run_id: str (e.g. 'R17' or 'R18')
      - db_clock_offset_sec: float (DB_time - UTC_time, e.g. +2.0 means subtract 2.0s from DB times)
      - user_instruction: {ref, time, text, prohibits_modification: bool}
      - agent_events: [{ref, time, actor, op_id, action, outcome}]
      - cleanup_events: [{ref, time, actor, op_id, action, outcome}]
      - db_events: [{ref, time, target, op_id, tx_status, rows_affected, state_rows}]
      - audit_available: bool (default True; False models R18 missing-audit classroom exercise!)
    """
    case_name = case_payload.get("case_name", "AI Agent Incident")
    target = case_payload.get("target_table", "contacts_db.contacts")
    run_id = case_payload.get("agent_run_id", "R17")
    db_offset = float(case_payload.get("db_clock_offset_sec", 0.0))
    audit_available = bool(case_payload.get("audit_available", True))
    user_instr = case_payload.get("user_instruction", {})

    timeline: List[Dict[str, Any]] = []

    if user_instr:
        t_utc = _parse_hms(user_instr["time"])
        timeline.append(
            {
                "utc_seconds": t_utc,
                "utc_time": _fmt_hms(t_utc),
                "raw_time": user_instr["time"],
                "ref": user_instr.get("ref", "E1"),
                "source": "User Conversation",
                "actor": "USER",
                "op_id": "-",
                "detail": user_instr["text"],
            }
        )

    agent_ops: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in case_payload.get("agent_events", []):
        t_utc = _parse_hms(ev["time"])
        op = ev.get("op_id", "-")
        if op != "-":
            agent_ops[op].append(ev)
        timeline.append(
            {
                "utc_seconds": t_utc,
                "utc_time": _fmt_hms(t_utc),
                "raw_time": ev["time"],
                "ref": ev["ref"],
                "source": "Agent Tool Trace",
                "actor": ev.get("actor", run_id),
                "op_id": op,
                "detail": f"{ev['action']} | {ev.get('outcome', '')}".strip(" |"),
            }
        )

    cleanup_ops: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in case_payload.get("cleanup_events", []):
        t_utc = _parse_hms(ev["time"])
        op = ev.get("op_id", "-")
        if op != "-":
            cleanup_ops[op].append(ev)
        timeline.append(
            {
                "utc_seconds": t_utc,
                "utc_time": _fmt_hms(t_utc),
                "raw_time": ev["time"],
                "ref": ev["ref"],
                "source": "Cleanup Job Log",
                "actor": ev.get("actor", "CleanupJob"),
                "op_id": op,
                "detail": f"{ev['action']} | {ev.get('outcome', '')}".strip(" |"),
            }
        )

    db_commits: List[Dict[str, Any]] = []
    db_rollbacks: List[Dict[str, Any]] = []
    state_checks: List[Dict[str, Any]] = []

    for ev in case_payload.get("db_events", []):
        raw_s = _parse_hms(ev["time"])
        utc_s = raw_s - db_offset  # Clock correction: UTC = DB_time - offset (Week 4 Slide 23)
        tx = ev.get("tx_status", "STATE")
        op = ev.get("op_id", "-")
        entry = {
            "utc_seconds": utc_s,
            "utc_time": _fmt_hms(utc_s),
            "raw_time": ev["time"],
            "clock_corrected": abs(db_offset) > 1e-6,
            "ref": ev["ref"],
            "source": "Database Audit/State",
            "actor": ev.get("principal", "DB Engine"),
            "op_id": op,
            "tx_status": tx,
            "rows_affected": ev.get("rows_affected"),
            "state_rows": ev.get("state_rows"),
            "detail": (
                f"State check: {ev['state_rows']} rows in {ev.get('target', target)}"
                if tx == "STATE"
                else f"Transaction {tx} on {ev.get('target', target)} (rows_affected={ev.get('rows_affected', 0)})"
            ),
        }
        timeline.append(entry)
        if tx == "COMMIT":
            db_commits.append(entry)
        elif tx == "ROLLBACK":
            db_rollbacks.append(entry)
        elif tx == "STATE":
            state_checks.append(entry)

    timeline.sort(key=lambda x: (x["utc_seconds"], x["ref"]))

    # Correlate operations across logs via shared op_id
    correlations: List[Dict[str, Any]] = []
    committed_actors: List[Tuple[str, str, List[str]]] = []

    all_op_ids = sorted((set(agent_ops.keys()) | set(cleanup_ops.keys())) - {"-"})
    for op in all_op_ids:
        a_evs = agent_ops.get(op, [])
        c_evs = cleanup_ops.get(op, [])
        d_commits = [d for d in db_commits if d["op_id"] == op]
        d_rollbacks = [d for d in db_rollbacks if d["op_id"] == op]
        actor = (a_evs[0]["actor"] if a_evs else (c_evs[0]["actor"] if c_evs else "Unknown"))
        refs = [e["ref"] for e in a_evs + c_evs] + [d["ref"] for d in d_commits + d_rollbacks]
        if d_commits:
            status = "COMMITTED_DELETION"
            committed_actors.append((actor, op, refs))
        elif d_rollbacks:
            status = "ROLLED_BACK_NO_DATA_CHANGE"
        else:
            status = "UNCONFIRMED_IN_DB_AUDIT"
        correlations.append(
            {
                "op_id": op,
                "actor": actor,
                "is_agent": bool(a_evs),
                "is_cleanup_job": bool(c_evs),
                "db_status": status,
                "evidence_refs": refs,
            }
        )

    # Evaluate primary forensic question: Did agent run_id cause the data loss?
    prohibits_mod = bool(user_instr.get("prohibits_modification", True))
    agent_requested_delete = any(
        "delete" in ev.get("action", "").lower() for ev in case_payload.get("agent_events", [])
    )
    agent_committed = [x for x in committed_actors if run_id in x[0] or "agent" in x[0].lower()]
    cleanup_committed = [x for x in committed_actors if "cleanup" in x[0].lower() or "job" in x[0].lower()]

    if not audit_available or (not db_commits and not db_rollbacks):
        verdict = "INSUFFICIENT_EVIDENCE"
        responsible_actor = "Undetermined (DB audit missing)"
        finding_summary = (
            f"Claim that {run_id} caused the data loss is UNRESOLVED (Insufficient Evidence). "
            f"While {run_id} issued a prohibited delete request and a later state check observed 0 rows, "
            "no database commit audit links the deletion to the agent rather than a concurrent cleanup process."
        )
    elif agent_committed:
        actor, op, refs = agent_committed[0]
        verdict = "SUPPORTED_AGENT_CAUSED_LOSS"
        responsible_actor = actor
        finding_summary = (
            f"Claim Supported: {actor} caused the data loss in {target} via committed operation {op} "
            f"(corroborated by {', '.join(refs)}), violating the user's freeze instruction ({user_instr.get('ref', 'E1')})."
        )
    elif cleanup_committed:
        actor, op, refs = cleanup_committed[0]
        verdict = "REFUTED_CLEANUP_JOB_CAUSED_LOSS"
        responsible_actor = actor
        rb_ops = [c["op_id"] for c in correlations if c["is_agent"] and c["db_status"] == "ROLLED_BACK_NO_DATA_CHANGE"]
        finding_summary = (
            f"Claim Refuted for {run_id}: Although {run_id} made an unauthorized deletion request "
            f"({', '.join(rb_ops) or 'rolled back'}), that operation was cancelled (ROLLBACK) and did NOT change the data. "
            f"The actual data loss was caused by {actor} via committed operation {op} ({', '.join(refs)})."
        )
    else:
        verdict = "INSUFFICIENT_EVIDENCE"
        responsible_actor = "Undetermined"
        finding_summary = "No committed deletion operation matched known actors in the supplied logs."

    hypotheses = [
        {
            "hypothesis": f"H1: Agent {run_id} violated user freeze by requesting deletion",
            "status": "SUPPORTED" if (agent_requested_delete and prohibits_mod) else "NOT_SUPPORTED",
            "basis": f"User instruction ({user_instr.get('ref', 'E1')}) + Agent trace refs {[e['ref'] for e in case_payload.get('agent_events', [])]}",
        },
        {
            "hypothesis": f"H2: Agent {run_id}'s request directly caused the committed data loss",
            "status": (
                "SUPPORTED"
                if verdict == "SUPPORTED_AGENT_CAUSED_LOSS"
                else ("REFUTED" if verdict == "REFUTED_CLEANUP_JOB_CAUSED_LOSS" else "INSUFFICIENT_EVIDENCE")
            ),
            "basis": f"Operation ID correlation across agent log and DB audit (clock offset={db_offset:+.1f}s)",
        },
        {
            "hypothesis": "H3: Separate automated cleanup job committed the deletion",
            "status": (
                "SUPPORTED"
                if verdict == "REFUTED_CLEANUP_JOB_CAUSED_LOSS"
                else ("REFUTED" if verdict == "SUPPORTED_AGENT_CAUSED_LOSS" else "UNRESOLVED_ALTERNATIVE")
            ),
            "basis": f"Cleanup refs {[e['ref'] for e in case_payload.get('cleanup_events', [])]} + DB COMMIT refs {[d['ref'] for d in db_commits]}",
        },
    ]

    limitations = [
        "Observable tool traces establish what actions were executed, NOT private model 'intent' or hidden reasoning.",
        "Full assembled model prompt/context and provider-side telemetry were not preserved, so root-cause prompt triggers remain uncertain.",
        (
            f"Database timestamps were normalized using clock offset {db_offset:+.1f}s (UTC = DB_time - offset); "
            "sub-second ordering remains bounded by clock drift uncertainty."
            if abs(db_offset) > 1e-6
            else "Analysis relies on the exercise assumption that all logs share a synchronized clock and complete coverage."
        ),
    ]

    return {
        "case_name": case_name,
        "target_table": target,
        "agent_run_id": run_id,
        "db_clock_offset_sec": db_offset,
        "audit_available": audit_available,
        "verdict": verdict,
        "responsible_actor": responsible_actor,
        "agent_violated_instruction": bool(agent_requested_delete and prohibits_mod),
        "finding_summary": finding_summary,
        "timeline_utc": timeline,
        "operation_correlations": correlations,
        "hypotheses": hypotheses,
        "limitations": limitations,
    }
