"""Offline analysis for the documented traceprinter text format."""

import argparse
import hashlib
import json
import math
import random
import re
import statistics
from collections import Counter, defaultdict
from html import escape
from pathlib import Path

THREAD = re.compile(
    r"^t:0x([0-9a-f]+)\s+CPU:(\d+)\s+THREAD\s*:(TH\w+)\s+(.*)$",
    re.IGNORECASE,
)
IDENTITY = re.compile(r"\bpid:(\d+)\s+tid:(\d+)\b")
CLOCK = re.compile(r"^TRACE_CYCLES_PER_SEC::\s*(\d+)$")
TIME_MARKER = re.compile(r"^t:0x[0-9a-f]+\s+CPU:\d+\s+CONTROL\s*:TIME\b", re.IGNORECASE)
EVENT_ID = re.compile(r"^e:(\d+)\s+(?=t:0x)", re.IGNORECASE)


def latency_distribution(ticks, clock_hz):
    if not ticks or not clock_hz:
        return None
    ordered = sorted(ticks)
    return {
        "count": len(ordered),
        **{f"p{percentile}_us": ordered[math.ceil(len(ordered) * percentile / 100) - 1] * 1_000_000 / clock_hz
           for percentile in (50, 90, 95, 99)},
        "max_us": ordered[-1] * 1_000_000 / clock_hz,
    }


def rank(values, percentile):
    return sorted(values)[math.ceil(len(values) * percentile / 100) - 1]


def analyze(output, budget_us=None, check_ids=False, source_controls=None, *,
            resolved_ticks=None, suppressed_lines=()):
    lines = output.splitlines()
    if not output.lstrip().startswith("TRACEPRINTER version "):
        raise ValueError("Expected formatted traceprinter output")
    if resolved_ticks is None and sum(bool(TIME_MARKER.match(EVENT_ID.sub("", line.strip()))) for line in lines) > 1:
        raise ValueError("Multiple clock segments are not supported")
    clocks = {int(match[1]) for line in lines
              if (match := CLOCK.fullmatch(line.strip()))}
    if len(clocks) > 1 or 0 in clocks:
        raise ValueError("Conflicting or invalid clock metadata")
    clock_hz = next(iter(clocks), None)
    sizes = Counter()
    gaps = Counter()
    last = {}
    ready = defaultdict(dict)
    validated = source_controls is not None
    source_controls = source_controls or {}
    samples = []
    anomalies = []
    threads = defaultdict(list)
    previous_id = None

    def flag(kind, line, **evidence):
        gaps[kind] += 1
        anomalies.append({"type": kind, "line": line, **evidence})

    for line_no, line in enumerate(lines, 1):
        line = line.strip()
        label = EVENT_ID.match(line)
        if label:
            line = line[label.end():]
            event_id = int(label[1])
            if check_ids and previous_id is not None:
                if event_id > previous_id + 1:
                    flag("export_id_gap", line_no, first_missing=previous_id + 1, last_missing=event_id - 1)
                    ready.clear()
                elif event_id <= previous_id:
                    flag("export_id_nonmonotonic", line_no, previous_id=previous_id, event_id=event_id)
                    ready.clear()
                    if validated:
                        continue
            previous_id = event_id
        elif check_ids and line.startswith("t:0x"):
            flag("export_id_missing", line_no)
            ready.clear()
            continue
        control = source_controls.get(line_no)
        if control:
            kind = control["type"]
            flag(kind, line_no, **{key: value for key, value in control.items() if key != "type"})
            if kind == "observed_process_boundary":
                ready.pop(control["pid"], None)
            else:
                ready.clear()
            if kind != "cpu_interval_resumed":
                continue
        if line_no in suppressed_lines:
            continue
        event = THREAD.match(line)
        if not event:
            continue
        raw_tick, raw_cpu, state, detail = event.groups()
        cpu = int(raw_cpu)
        tick = int(raw_tick, 16) if resolved_ticks is None else resolved_ticks.get(line_no)
        if tick is None:
            continue
        state = state.upper()
        sizes[state] += 1
        if tick < last.get(cpu, tick):
            raise ValueError(f"Nonmonotonic CPU {cpu} ticks at line {line_no}")
        last[cpu] = tick
        identity = IDENTITY.search(detail)
        if not identity:
            flag("missing_thread_identity", line_no, cpu=cpu)
            gaps["pending_discarded_after_missing_identity"] += sum(map(len, ready.values()))
            ready.clear()
            continue
        pid, tid = map(int, identity.groups())
        key = (pid, tid)
        threads[key].append({"line": line_no, "cpu": cpu, "tick_low": int(raw_tick, 16) & 0xffffffff, "tick_hex": raw_tick,
                             "resolved_tick_hex": format(tick, "x"), "state": state})
        pending_by_thread = ready.get(pid)
        pending = pending_by_thread.pop(tid, None) if pending_by_thread else None
        if state == "THREADY":
            if pending is not None:
                flag("repeated_ready", line_no, related_line=pending[2], pid=pid, tid=tid)
                ready[pid][tid] = (None, tick, line_no)
            else:
                ready[pid][tid] = (cpu, tick, line_no)
        elif state == "THRUNNING":
            if pending is None:
                flag("running_without_ready", line_no, cpu=cpu, pid=pid, tid=tid)
            elif pending[0] != cpu:
                gaps["cross_cpu_or_ambiguous"] += 1
                flag("coupling_ambiguous" if pending[0] is None else "ready_run_cpu_change",
                     line_no, related_line=pending[2], from_cpu=pending[0], cpu=cpu, pid=pid, tid=tid)
            else:
                elapsed = tick - pending[1]
                samples.append({
                    "cpu": cpu, "pid": pid, "tid": tid, "ready_line": pending[2],
                    "running_line": line_no, "ticks": elapsed,
                })
        elif pending is not None:
            flag("intervening_thread_state", line_no, related_line=pending[2], state=state, pid=pid, tid=tid)
    for pid, pending in ready.items():
        for tid, (_, _, line) in pending.items():
            flag("ready_without_running", line, pid=pid, tid=tid)
    gaps.setdefault("ready_without_running", 0)
    delays = [item["ticks"] for item in samples]
    integrity = "unchecked"
    if check_ids:
        integrity = ("gaps-observed" if any(name.startswith("export_id_") for name in gaps)
                     else "contiguous" if previous_id is not None else "no-event-ids")
    return {
        "provenance": "unverified", "analysis": "observed_ready_to_running",
        "clock_hz": clock_hz, "thread_events": dict(sizes), "omissions": dict(gaps), "anomalies": anomalies,
        "thread_timelines": [{"pid": pid, "tid": tid, "events": events} for (pid, tid), events in sorted(threads.items())],
        "snapshot_id_integrity": integrity,
        "latency_distribution": latency_distribution(delays, clock_hz),
        "application_deadlines": "requires_correlated_release_and_completion_events",
        "priority_inversion": "requires_priority_and_blocking_owner_evidence",
        "samples": samples, "max_ticks": max(delays, default=None),
        "spread_ticks": max(delays) - min(delays) if len(delays) > 1 else None,
        "median_us": statistics.median(delays) * 1_000_000 / clock_hz if delays and clock_hz else None,
        "budget_us": budget_us,
        "budget_exceeded_lines": [
            item["running_line"] for item in samples
            if item["ticks"] * 1_000_000 > budget_us * clock_hz
        ] if budget_us is not None and clock_hz and samples else None,
    }


def read_report(path, budget, provenance="unverified", reported_loss=None, check_ids=False):
    raw = path.read_bytes()
    report = analyze(raw.decode("utf-8"), budget, check_ids)
    return {**report, "sha256": hashlib.sha256(raw).hexdigest(),
            "provenance": provenance, "provenance_attested": False, "reported_lost_events": reported_loss}


def render_html(report):
    sections = []
    captures = [(label, report[label]) for label in ("baseline", "candidate")] if "candidate" in report else [
        ("capture", report),
    ]
    for label, data in captures:
        rows = [[item["type"], item.get("related_line", ""), item["line"], item.get("cpu", "")]
                for item in data["anomalies"]]
        exceeded = set(data["budget_exceeded_lines"] or [])
        rows += [["Scheduling budget exceeded", sample["ready_line"], sample["running_line"], sample["cpu"]]
                 for sample in data["samples"] if sample["running_line"] in exceeded]
        body = "".join("<tr>" + "".join(f"<td>{escape(str(cell))}</td>" for cell in row) + "</tr>" for row in rows)
        distribution = data["latency_distribution"]
        stats = "Clock or samples unavailable" if distribution is None else " · ".join(
            f"{label} {distribution[key]:g} µs" for label, key in (("p50", "p50_us"), ("p95", "p95_us"), ("max", "max_us"))
        )
        timeline = "".join(
            f"<details><summary>PID {item['pid']} · TID {item['tid']}</summary><ul>" +
            "".join(f"<li>Line {event['line']} · CPU {event['cpu']} · tick {event['tick_low']} · {escape(event['state'])}</li>"
                    for event in item["events"]) + "</ul></details>"
            for item in data["thread_timelines"]
        )
        sections.append(
            f"<h2>{escape(label.title())}</h2><p>Declared origin: {escape(data['provenance'])} · "
            f"Pairs: {len(data['samples'])} · Median (µs): {data['median_us']} · Reported loss: "
            f"{data['reported_lost_events']} · SHA-256 <code>{data['sha256']}</code></p><p>{stats}</p>"
            "<table><thead><tr><th>Finding</th><th>Related line</th><th>Event line</th><th>CPU</th>"
            "</tr></thead><tbody>" + body + "</tbody></table><h3>Thread timelines</h3>" + timeline
        )
    status = report.get("latency_regression")
    overview = "" if not status else f"<p>p95 comparison · {escape(status['status'])} · delta {status['delta_us']} µs</p>"
    if status and status.get("interval_us"):
        low, high = status["interval_us"]
        overview += f"<p>95% bootstrap interval · {low:g} to {high:g} µs · block length {status['block_size']}</p>"
    sensitivity = report.get("block_sensitivity")
    if sensitivity:
        overview += f"<p>Block sensitivity · {escape(sensitivity['status'])}</p><ul>" + "".join(
            f"<li>Block {run['block_size']} · {escape(run['status'])} · interval {escape(str(run['interval_us']))} µs</li>"
            for run in sensitivity["runs"]
        ) + "</ul>"
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><title>SchedWitness review</title>"
            "<style>body{font:16px system-ui;max-width:70rem;margin:3rem auto;padding:0 1rem;color:#142842}"
            "table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.65rem;border-bottom:1px solid #bcc9da}"
            "h1,h2{color:#173c61}code{overflow-wrap:anywhere}</style>"
            "<h1>SchedWitness trace review</h1><p>Evidence lines refer to the original traceprinter text. "
            "Origin and reported loss are supplied by the operator.</p>" + overview + "".join(sections) + "</html>")


def incomplete_evidence(report):
    return (report["reported_lost_events"] or
            report["snapshot_id_integrity"] in {"gaps-observed", "no-event-ids"})


def compare_latency(baseline, candidate, limit):
    previous = baseline["latency_distribution"]
    current = candidate["latency_distribution"]
    # Fixed process and thread identifiers avoid a misleading comparison across workloads.
    def cohort(report):
        return Counter((pair["pid"], pair["tid"], pair["cpu"]) for pair in report["samples"])

    if (incomplete_evidence(baseline) or incomplete_evidence(candidate) or
            previous is None or current is None or cohort(baseline) != cohort(candidate)):
        return {"status": "insufficient-comparable-evidence", "delta_us": None, "limit_us": limit}
    difference = current["p95_us"] - previous["p95_us"]
    return {"status": "observed-regression" if difference > limit else "within-limit",
            "delta_us": difference, "limit_us": limit}


def bootstrap_p95(baseline, candidate, limit, block_size, draws=600):
    observed = compare_latency(baseline, candidate, limit)
    parameters = {"minimum_pairs": 100, "block_size": block_size, "draws": draws, "seed": 408}
    unavailable = {**parameters, "status": "insufficient-evidence", "delta_us": observed["delta_us"],
                   "limit_us": limit, "interval_us": None}
    if observed["delta_us"] is None or any(len(report["samples"]) < parameters["minimum_pairs"]
                                           for report in (baseline, candidate)):
        return unavailable
    groups = []
    for report in (baseline, candidate):
        strata = defaultdict(list)
        for sample in report["samples"]:
            group = (sample["pid"], sample["tid"], sample["cpu"])
            strata[group].append(sample["ticks"] * 1_000_000 / report["clock_hz"])
        groups.append([strata[group] for group in sorted(strata)])
    if any(len(stratum) < 2 * block_size for capture in groups for stratum in capture):
        return unavailable

    rng = random.Random(parameters["seed"])
    def replicate(capture):
        samples = []
        for stratum in capture:
            selected = []
            while len(selected) < len(stratum):
                start = rng.randrange(len(stratum))
                selected.extend(stratum[(start + offset) % len(stratum)] for offset in range(block_size))
            samples.extend(selected[:len(stratum)])
        return rank(samples, 95)

    differences = [replicate(groups[1]) - replicate(groups[0]) for _ in range(draws)]
    low, high = rank(differences, 2.5), rank(differences, 97.5)
    status = "supported-regression" if low > limit else "within-limit" if high <= limit else "inconclusive"
    return {**parameters, "status": status, "delta_us": observed["delta_us"],
            "limit_us": limit, "interval_us": [low, high]}


def block_sensitivity(baseline, candidate, limit, block_sizes):
    runs = [bootstrap_p95(baseline, candidate, limit, size) for size in sorted(set(block_sizes))]
    verdicts = {run["status"] for run in runs}
    if len(runs) < 2 or "insufficient-evidence" in verdicts:
        verdict = "insufficient-evidence"
    elif len(verdicts) == 1:
        verdict = runs[0]["status"]
    else:
        verdict = "block-sensitive"
    return {"status": verdict, "runs": runs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--budget-us", type=int)
    origins = ("unverified", "synthetic", "historical", "native-declared")
    parser.add_argument("--provenance", choices=origins, default="unverified")
    parser.add_argument("--baseline-provenance", choices=origins, default="unverified")
    parser.add_argument("--reported-loss", type=int)
    parser.add_argument("--baseline-reported-loss", type=int)
    parser.add_argument("--regression-us", type=int, default=0)
    parser.add_argument("--statistical", action="store_true", help="Use a stratified block bootstrap for the p95 decision.")
    parser.add_argument("--block-size", type=int, default=8)
    parser.add_argument("--sensitivity-blocks", nargs="+", type=int)
    parser.add_argument("--expect-contiguous-ids", action="store_true",
                        help="Check export continuity only for a known sequential ID scheme.")
    parser.add_argument("--html", type=Path)
    args = parser.parse_args()
    if args.budget_us is not None and args.budget_us <= 0:
        parser.error("--budget-us must be positive")
    if any(value is not None and value < 0 for value in (args.reported_loss, args.baseline_reported_loss)):
        parser.error("Reported event loss must be nonnegative")
    if args.regression_us < 0:
        parser.error("--regression-us must be nonnegative")
    if args.block_size < 1:
        parser.error("--block-size must be positive")
    if args.sensitivity_blocks and (not args.baseline or min(args.sensitivity_blocks) < 1):
        parser.error("--sensitivity-blocks needs a baseline and positive block sizes")
    report = read_report(args.trace, args.budget_us, args.provenance, args.reported_loss, args.expect_contiguous_ids)
    if args.baseline:
        baseline = read_report(args.baseline, args.budget_us, args.baseline_provenance,
                               args.baseline_reported_loss, args.expect_contiguous_ids)
        before = baseline["budget_exceeded_lines"]
        after = report["budget_exceeded_lines"]
        comparable = before is not None and after is not None and baseline["samples"] and report["samples"]
        loss_reported = incomplete_evidence(baseline) or incomplete_evidence(report)
        normalized = (len(after) / len(report["samples"]) - len(before) / len(baseline["samples"])
                      if comparable and not loss_reported else None)
        report = {"baseline": baseline, "candidate": report,
                  "budget_exceedance_delta": len(after) - len(before)
                  if comparable else None, "observed_exceedance_rate_delta": normalized,
                  "latency_regression": (bootstrap_p95(baseline, report, args.regression_us, args.block_size)
                                         if args.statistical else compare_latency(baseline, report, args.regression_us))}
        if args.sensitivity_blocks:
            report["block_sensitivity"] = block_sensitivity(baseline, report["candidate"], args.regression_us,
                                                            args.sensitivity_blocks)
    if args.html:
        rendered = render_html(report)
        with args.html.open("x", encoding="utf-8") as target:
            target.write(rendered)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
