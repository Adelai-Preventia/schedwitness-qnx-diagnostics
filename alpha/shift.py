"""Compare robust window medians against an independent reference stream."""

import statistics
from collections import defaultdict


WINDOW = 8
MINIMUM_PAIRS = 64
PRACTICAL_FLOOR_US = 35
ROBUST_SIGMAS = 3
CONFIRM_WINDOWS = 2


def streams(report):
    groups = defaultdict(list)
    for sample in report["samples"]:
        groups[(sample["pid"], sample["tid"], sample["cpu"])].append(sample)
    return groups


def compare_windows(baseline, candidate):
    reference, observations = streams(baseline), streams(candidate)
    result = {
        "status": "abstained",
        "method": {"window_pairs": WINDOW, "minimum_pairs_per_stream": MINIMUM_PAIRS,
                   "practical_floor_us": PRACTICAL_FLOOR_US, "robust_sigmas": ROBUST_SIGMAS,
                   "confirm_windows": CONFIRM_WINDOWS},
        "streams": [],
    }
    clocks = baseline["clock_hz"], candidate["clock_hz"]
    if not all(clocks) or not reference or reference.keys() != observations.keys():
        result["reason"] = "Missing clock or unmatched stream identities."
        return result

    for key, before in sorted(reference.items()):
        after = observations[key]
        pid, tid, cpu = key
        details = {"pid": pid, "tid": tid, "cpu": cpu, "status": "abstained"}
        result["streams"].append(details)
        if any(len({tuple(sample["segment"]) for sample in group}) != 1 for group in (before, after)):
            details["reason"] = "Multiple observed lifetimes or integrity segments share this identity."
            continue
        if min(len(before), len(after)) < MINIMUM_PAIRS:
            details["reason"] = "Too few paired waits in this reference or candidate stream."
            continue
        reference_us = [item["ticks"] * 1_000_000 / clocks[0] for item in before]
        center = statistics.median(reference_us)
        scale = 1.4826 * statistics.median(abs(value - center) for value in reference_us)
        if not scale:
            details["reason"] = "Zero median absolute deviation in the reference stream."
            continue
        margin = max(PRACTICAL_FLOOR_US, ROBUST_SIGMAS * scale)
        details.update(status="no-persistent-shift", reference_median_us=center, margin_us=margin,
                       reference_range=[before[0]["ready_line"], before[-1]["running_line"]])
        windows = []
        for offset in range(0, len(after) - WINDOW + 1, WINDOW):
            block = after[offset:offset + WINDOW]
            observed = statistics.median(item["ticks"] * 1_000_000 / clocks[1] for item in block)
            if observed <= center + margin:
                windows.clear()
                continue
            windows.append({"median_us": observed, "first_ready_line": block[0]["ready_line"],
                            "last_running_line": block[-1]["running_line"],
                            "evidence_lines": [line for item in block
                                               for line in (item["ready_line"], item["running_line"])]})
            if len(windows) == CONFIRM_WINDOWS:
                details.update(status="persistent-elevation", windows=windows, cause="undetermined",
                               next_check="Compare capture configuration, CPU activity and workload markers over these windows.")
                break
    statuses = {stream["status"] for stream in result["streams"]}
    if "persistent-elevation" in statuses:
        result["status"] = "persistent-elevation"
    elif statuses == {"no-persistent-shift"}:
        result["status"] = "no-persistent-shift"
    elif "no-persistent-shift" in statuses:
        result["status"] = "partial-coverage"
    return result
