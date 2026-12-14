"""Group measured tail observations within a thread and evidence segment."""

from bisect import bisect_right
from collections import defaultdict

from rules import EPISODE_MIN_CONSECUTIVE


INTERRUPTIONS = {"running_without_ready", "ready_run_cpu_change", "coupling_ambiguous",
                 "repeated_ready", "intervening_thread_state", "observed_cpu_transition"}


def group_tails(report):
    tails = {item["line"]: item for item in report["anomalies"] if item["type"] == "robust_wait_outlier"}
    interruptions = defaultdict(list)
    for item in report["anomalies"]:
        if item["type"] in INTERRUPTIONS:
            interruptions[item["pid"], item["tid"]].append(item["line"])
    streams = defaultdict(list)
    for sample in report["samples"]:
        streams[sample["pid"], sample["tid"]].append(sample)
    episodes = []
    for key, samples in streams.items():
        boundaries = sorted(interruptions[key])
        burst = []
        previous = None
        for sample in samples:
            identity = sample["cpu"], *sample["segment"]
            line = sample["running_line"]
            if previous is not None:
                barrier = bisect_right(boundaries, previous["running_line"])
                uninterrupted = ((previous["cpu"], *previous["segment"]) == identity and
                                 (barrier == len(boundaries) or boundaries[barrier] >= sample["ready_line"]))
                if not uninterrupted:
                    if burst:
                        episodes.append(make_episode(burst, tails, report["clock_hz"]))
                    burst = []
            if line in tails:
                burst.append(sample)
            elif burst:
                episodes.append(make_episode(burst, tails, report["clock_hz"], recovery=sample))
                burst = []
            previous = sample
        if burst:
            episodes.append(make_episode(burst, tails, report["clock_hz"]))
    return sorted(episodes, key=lambda item: item["line"])


def make_episode(samples, outliers, clock_hz, recovery=None):
    first, last = samples[0], samples[-1]
    evidence = [line for item in samples for line in (item["ready_line"], item["running_line"])]
    maximum = max(item["ticks"] for item in samples)
    max_excess = max(item["ticks"] - outliers[item["running_line"]]["threshold_ticks"] for item in samples)
    if recovery is not None:
        evidence.extend((recovery["ready_line"], recovery["running_line"]))
    kind = "isolated_tail_observation"
    if len(samples) >= EPISODE_MIN_CONSECUTIVE:
        kind = "transient_tail_cluster" if recovery is not None else "tail_cluster_without_observed_recovery"
    return {"type": kind,
            "pid": first["pid"], "tid": first["tid"], "cpu": first["cpu"], "segment": first["segment"],
            "line": first["ready_line"], "related_line": last["running_line"], "evidence_lines": evidence,
            "assessment": "supported-interpretation", "cause": "undetermined",
            "pairs": len(samples), "peak_wait_ticks": maximum,
            "peak_wait_us": maximum * 1e6 / clock_hz if clock_hz else None,
            "max_excess_ticks": round(max_excess, 3), "recovery_running_line": recovery["running_line"] if recovery else None,
            "next_check": "Inspect the neighboring same-CPU waits and record the workload phase before attributing a cause."}


def persistence_findings(comparison):
    adaptive = comparison.get("adaptive", {})
    findings = []
    for stream in adaptive.get("streams", ()):
        if stream["status"] == "persistent-elevation":
            windows = stream["windows"]
            lines = [line for window in windows for line in window["evidence_lines"]]
            cutoff = stream["reference_median_us"] + stream["margin_us"]
            findings.append({"type": "persistent_wait_elevation", "line": lines[0],
                             "related_line": lines[-1], "evidence_lines": lines,
                             "pid": stream["pid"], "tid": stream["tid"], "cpu": stream["cpu"],
                             "effect_above_cutoff_us": [window["median_us"] - cutoff for window in windows],
                             "reference_evidence_lines": stream["reference_range"], "reference_cutoff_us": cutoff,
                             "assessment": "supported-interpretation", "next_check": stream["next_check"]})
    return findings
