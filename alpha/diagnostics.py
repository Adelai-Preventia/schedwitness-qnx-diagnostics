"""Auditable diagnostics layered on the documented traceprinter parser."""

import hashlib
import statistics
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from schedwitness import analyze, block_sensitivity

from integrity import ATTESTATION, scan
from shift import compare_windows
from episodes import group_tails
from ledger import add_ledger
from trace_audit import CLOCK_BARRIERS, inspect_clock


BARRIERS = {"export_id_gap", "export_id_nonmonotonic", "export_id_missing", "missing_thread_identity",
            "ambiguous_duplicate_record", "incomplete_thread_record", "incomplete_process_boundary"}
BARRIERS |= CLOCK_BARRIERS
BOUNDARIES = BARRIERS | {"observed_process_boundary", "cpu_interval_resumed"}
GUIDANCE = {
    "observed_cpu_transition": "Inspect affinity and scheduler events. The RUNNING events were registered on different CPUs. The time of any hand-off remains unknown.",
    "ready_run_cpu_change": "The READY event and dispatch were logged on different CPUs. Inspect placement; no cross-CPU wait is reported.",
    "robust_wait_outlier": "Inspect the cited READY and RUNNING lines and nearby activity. A tail observation does not identify its cause.",
    "budget_overrun": "Compare the cited wait with the scheduling budget. Application deadlines require separate release and completion markers.",
    "export_id_gap": "Check the original capture and exporter; an export gap is not proof of kernel event loss.",
    "running_without_ready": "The start of this wait is missing. Inspect capture boundaries and event filters.",
    "ready_without_running": "The end of this wait is missing. Inspect capture boundaries and event filters.",
    "ambiguous_duplicate_record": "The same thread record appears twice at the same CPU and tick. Review the original capture or exporter before joining across it.",
    "incomplete_thread_record": "Inspect the original export for the thread state and identity before joining events across this line.",
    "kernel_drop_marker": "Inspect buffer load for the cited recording CPU and recapture with a suitable buffer configuration.",
    "buffer_sequence_discontinuity": "Check exporter order and capture settings before interpreting the sequence gap as a loss.",
    "buffer_structure_uncertain": "Verify whether the capture starts or stops within a buffer; retain the original markers.",
    "ambiguous_cpu_clock": "Recapture with explicit 64-bit ticks or documented TIME anchors on the recording CPU.",
    "missing_cpu_anchor": "Provide a valid TIME anchor or full timestamp for the affected CPU.",
    "clock_predecessor_unknown": "Check TIME anchors before joining events across the observed high-word jump.",
    "observed_process_boundary": "PID reuse is possible at a process boundary. Observe a new READY or RUNNING before making inferences about this identity.",
}


def diagnose(report):
    flags = list(report["anomalies"])
    boundaries = [(item["line"], item.get("pid") if item["type"] == "observed_process_boundary" else None)
                  for item in flags if item["type"] in BOUNDARIES]
    boundaries.sort(key=lambda item: item[0])
    observations = defaultdict(dict)
    processes = defaultdict(int)
    lifetimes = defaultdict(int)
    events = sorted(
        (event["line"], thread["pid"], thread["tid"], event)
        for thread in report["thread_timelines"] for event in thread["events"]
    )
    cohorts = defaultdict(list)
    by_start = {sample["ready_line"]: sample for sample in report["samples"]}
    epoch = 0
    separators = iter(boundaries)
    boundary = next(separators, None)
    for line, pid, tid, event in events:
        while boundary is not None and line >= boundary[0]:
            _, affected_pid = boundary
            if affected_pid is None:
                observations.clear()
                epoch += 1
            else:
                observations.pop(affected_pid, None)
                processes[affected_pid] += 1
            boundary = next(separators, None)
        key = (pid, tid)
        state = event["state"]
        if state in {"THCREATE", "THDEAD", "THDESTROY"}:
            lifetimes[key] += 1
            observations[pid].pop(tid, None)
        if state == "THRUNNING":
            prior = observations[pid].get(tid)
            if prior and prior["cpu"] != event["cpu"]:
                flags.append({"type": "observed_cpu_transition", "line": line, "related_line": prior["line"],
                              "pid": pid, "tid": tid, "cpu": event["cpu"], "from_cpu": prior["cpu"]})
            observations[pid][tid] = event
        if line in by_start:
            sample = by_start[line]
            sample["segment"] = [epoch, processes[pid], lifetimes[key]]
            cohorts[(pid, tid, sample["cpu"], *sample["segment"])].append(sample)

    clock = report["clock_hz"]
    streams = []
    for (pid, tid, cpu, epoch, generation, lifetime), samples in sorted(cohorts.items()):
        delay = [item["ticks"] for item in samples]
        center = statistics.median(delay)
        mad = statistics.median(abs(value - center) for value in delay)
        jitter = [abs(right - left) for left, right in zip(delay, delay[1:])]
        streams.append({"pid": pid, "tid": tid, "lifetime": lifetime, "cpu": cpu,
                        "segment": [epoch, generation, lifetime], "samples": len(delay), "median_step_jitter_us":
                        statistics.median(jitter) * 1_000_000 / clock if jitter and clock else None,
                        "tail_status": "scored" if len(delay) >= 20 and mad else "insufficient-scale"})
        if len(delay) >= 20 and mad:
            cutoff = center + 6 * 1.4826 * mad
            for row in samples:
                if row["ticks"] > cutoff:
                    flags.append({"type": "robust_wait_outlier", "line": row["running_line"],
                                  "related_line": row["ready_line"], "pid": pid, "tid": tid, "cpu": cpu,
                                  "observed_ticks": row["ticks"], "threshold_ticks": round(cutoff, 3)})
    budget_lines = set(report["budget_exceeded_lines"] or ())
    flags.extend({"type": "budget_overrun", "line": row["running_line"], "related_line": row["ready_line"],
                  "pid": row["pid"], "tid": row["tid"], "cpu": row["cpu"]}
                 for row in report["samples"] if row["running_line"] in budget_lines)
    for item in flags:
        item["evidence_lines"] = sorted({item["line"], item.get("related_line", item["line"])})
        item["assessment"] = "observed"
        item["cause"] = "undetermined"
        item["next_check"] = GUIDANCE.get(item["type"], "Inspect the cited lines and capture settings before assigning a cause.")
    return {**report, "anomalies": sorted(flags, key=lambda item: (item["line"], item["type"])),
            "wait_streams": streams,
            "clock_scope": ATTESTATION + " Waits use same-CPU ticks only.",
            "supported_clock_segments": "same-CPU, within verified local clock intervals"}


def evaluate_capture(raw, provenance, budget=None, check_ids=False, reported_loss=None):
    output = raw.decode("utf-8-sig")
    integrity, ticks, resets, omitted = inspect_clock(output)
    sources = scan(output, audit_clock=ticks is not None)
    sources.update(resets)
    report = analyze(output, budget, check_ids, source_controls=sources, resolved_ticks=ticks, suppressed_lines=omitted)
    report = {**report, "trace_integrity": integrity, "sha256": hashlib.sha256(raw).hexdigest(), "provenance": provenance,
              "provenance_attested": False, "reported_lost_events": reported_loss}
    report = diagnose(report)
    report["temporal_episodes"] = group_tails(report)
    return add_ledger(report, output)


def comparison_blockers(report):
    reasons = {item["type"] for item in report["anomalies"] if item["type"] in BARRIERS}
    reasons.update(item["reason"] for item in report["trace_integrity"]["quarantine"])
    seen = {}
    for thread in report["thread_timelines"]:
        events = thread["events"]
        seen[(thread["pid"], thread["tid"])] = events[0]["line"], events[-1]["line"]
    for item in report["anomalies"]:
        if item["type"] == "running_without_ready":
            first, last = seen[(item["pid"], item["tid"])]
            if first < item["line"] < last:
                reasons.add("interior-running-without-ready")
        if item["type"] == "repeated_ready":
            reasons.add("ambiguous-ready-sequence")
    if report["reported_lost_events"]:
        reasons.add("reported-capture-loss")
    if report["snapshot_id_integrity"] == "no-event-ids":
        reasons.add("missing-certified-event-sequence")
    segments = defaultdict(set)
    for sample in report["samples"]:
        segments[(sample["pid"], sample["tid"], sample["cpu"])].add(tuple(sample["segment"]))
    if any(len(unique) > 1 for unique in segments.values()):
        reasons.add("multiple-lifetimes-or-segments")
    return sorted(reasons)


def evaluate_pair(baseline, candidate, limit):
    blockers = {label: problems for label, report in (("baseline", baseline), ("candidate", candidate))
                if (problems := comparison_blockers(report))}
    if blockers:
        return {"status": "insufficient-comparable-evidence", "runs": [], "blockers": blockers,
                "adaptive": {"status": "abstained", "reason": "Capture integrity needs review.", "streams": []}}
    if max(len(baseline["samples"]), len(candidate["samples"])) > 8000:
        return {"status": "interactive-sample-limit", "runs": []}
    return {**block_sensitivity(baseline, candidate, limit, [4, 8, 16]),
            "adaptive": compare_windows(baseline, candidate)}
