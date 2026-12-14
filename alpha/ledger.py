"""Build stable evidence entries without inferring root cause."""

import hashlib

from trace_audit import CLOCK_BARRIERS


METHODS = {
    "transient_tail_cluster": "consecutive same-stream RC1 MAD tail observations",
    "isolated_tail_observation": "same-stream RC1 MAD tail observation",
    "tail_cluster_without_observed_recovery": "consecutive same-stream RC1 MAD tail observations",
    "persistent_wait_elevation": "two consecutive matched-reference robust windows",
    "robust_wait_outlier": "within-stream median/MAD",
    "budget_overrun": "operator scheduling-wait budget",
    "observed_cpu_transition": "consecutive RUNNING records in source order",
}
UNRESOLVED = CLOCK_BARRIERS | {"export_id_gap", "export_id_nonmonotonic", "export_id_missing",
                             "incomplete_thread_record", "missing_thread_identity", "ambiguous_duplicate_record",
                             "incomplete_process_boundary", "running_without_ready", "ready_without_running"}


def add_ledger(report, output, extra=(), reference=None):
    source = output.splitlines() if isinstance(output, str) else None
    event_index = (dict() if report.get("evidence_ledger") is None
                   else report["evidence_ledger"]["source_events"])
    timeline = {event["line"]: event for thread in report["thread_timelines"] for event in thread["events"]}
    samples = {item["running_line"]: item for item in report["samples"]}
    entries = []
    records = [*report["anomalies"], *report["temporal_episodes"]] if source is not None else list(extra)
    for item in records:
        kind = item["type"]
        lines = item["evidence_lines"]
        rendered = [str(line) for line in lines]
        if source is not None:
            for line in lines:
                event_index[str(line)] = source[line - 1]
        if any(line not in event_index for line in rendered) and source is None:
            # Comparison entries reference waits even if they did not create a local finding.
            raise ValueError("Persistent evidence is unavailable for the cited lines.")
        interval_lines = ([line for line in lines if line <= item["related_line"]]
                          if item.get("recovery_running_line") else lines)
        markers = [timeline[line] for line in interval_lines if line in timeline]
        cpus = {event["cpu"] for event in markers}
        span = ([markers[0]["resolved_tick_hex"], markers[-1]["resolved_tick_hex"]]
                if len(cpus) == 1 and len(markers) == len(interval_lines) and kind not in UNRESOLVED else None)
        quality = "quarantined-or-incomplete" if kind in UNRESOLVED else "observed-scope-only"
        limitations = ["Timing and source order are limited to the cited recording CPU."] if span else [
            "A common elapsed-time interval is unavailable for these records."]
        if kind == "observed_cpu_transition":
            limitations.append("Recording CPU changes in source order do not establish migration time or cause.")
        if kind in {"robust_wait_outlier", "budget_overrun", "transient_tail_cluster", "isolated_tail_observation"}:
            limitations.append("The finding describes scheduling waits. Application deadlines and root cause require separate evidence.")
        if kind == "persistent_wait_elevation":
            limitations.append("Interpretation assumes operator-confirmed capture and workload comparability.")
        identity = f"{report['sha256']}:{kind}:{','.join(rendered)}"
        entries.append({
            "id": hashlib.sha256(identity.encode()).hexdigest()[:24], "type": kind,
            "assessment": "insufficient-evidence" if kind in UNRESOLVED else item.get("assessment", "observed"),
            "pid": item.get("pid"), "tid": item.get("tid"), "recording_cpu": item.get("cpu"),
            "cpu_evidence": sorted(cpus),
            "epoch": item.get("segment", samples.get(item.get("related_line", lines[-1]), {}).get("segment")),
            "interval_ticks_hex": span, "clock_hz": report["clock_hz"], "source_lines": lines,
            "input_sha256": report["sha256"], "method": METHODS.get(kind, "trace structure/sequence audit"),
            "effect": {key: item[key] for key in ("observed_ticks", "threshold_ticks", "pairs", "peak_wait_us",
                                                 "max_excess_ticks", "effect_above_cutoff_us", "reference_cutoff_us",
                                                 "first_missing", "last_missing", "recovery_running_line") if key in item},
            "integrity": quality, "limitations": limitations,
            "hypotheses": [],
            "additional_evidence": item["next_check"], "recommended_action": item["next_check"],
            **({"reference": {"input_sha256": reference["sha256"],
                              "source_lines": item["reference_evidence_lines"]}} if reference is not None else {}),
        })
    report.setdefault("evidence_ledger", {"source_events": event_index, "findings": []})["findings"].extend(entries)
    return report


def link_persistence(candidate, baseline, findings, candidate_lines, baseline_lines):
    if not findings:
        return
    for finding in findings:
        for data, raw, refs in ((candidate, candidate_lines, finding["evidence_lines"]),
                                (baseline, baseline_lines, finding["reference_evidence_lines"])):
            stored = data["evidence_ledger"]["source_events"]
            for line in refs:
                stored[str(line)] = raw[line - 1]
    add_ledger(candidate, None, findings, baseline)
