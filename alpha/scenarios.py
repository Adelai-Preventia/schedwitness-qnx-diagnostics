"""Generate three independent-label synthetic demonstration runs."""

import json
import random
import sys
from pathlib import Path

from diagnostics import evaluate_capture, evaluate_pair


def emit(add, spikes):
    rng = random.Random(341)
    lines = ["TRACEPRINTER version synthetic fixture", "TRACE_CYCLES_PER_SEC:: 1000000"]
    for index in range(320):
        cpu = index % 2
        start = (index + 1) * 8192
        wait = 420 + rng.randrange(80) + add + (1000 if index in spikes else 0)
        lines.append(f"e:{2 * index + 1:06d} t:0x{start:08x} CPU:{cpu:02d} THREAD :THREADY pid:12 tid:{cpu+1}")
        lines.append(f"e:{2 * index + 2:06d} t:0x{start + wait:08x} CPU:{cpu:02d} THREAD :THRUNNING pid:12 tid:{cpu+1}")
    return ("\n".join(lines) + "\n").encode()


def main(output):
    output.mkdir(mode=0o700)
    injected = {41, 158, 279}
    profiles = {"normal": emit(0, set()), "degraded": emit(300, set()), "injected": emit(0, injected)}
    results = {}
    for name, trace in profiles.items():
        (output / (name + ".txt")).write_bytes(trace)
        results[name] = evaluate_capture(trace, "synthetic", 925, True)
    summary = {}
    for name, result in results.items():
        outliers = [item["line"] for item in result["anomalies"] if item["type"] == "robust_wait_outlier"]
        summary[name] = {"sha256": result["sha256"], "distribution": result["latency_distribution"],
                         "outliers": outliers, "coverage": result["snapshot_id_integrity"],
                         "regression": evaluate_pair(results["normal"], result, 200) if name != "normal" else None}
    expected = sorted(2 * index + 4 for index in injected)
    assert summary["injected"]["outliers"] == expected
    assert not summary["normal"]["outliers"] and not summary["degraded"]["outliers"]
    assert summary["degraded"]["regression"]["status"] == "supported-regression"
    assert summary["injected"]["regression"]["status"] == "within-limit"
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))


def audit_demo(compromised):
    report = ["TRACEPRINTER version synthetic RC2 fixture", "TRACE_CYCLES_PER_SEC:: 1000000"]

    def add(tick, kind):
        report.append(f"t:0x{tick:x} CPU:00 {kind}")

    add(0x1fffffe00, "CONTROL :TIME msb:0x1 lsb(offset):0xfffffe00")
    add(0x1fffffe00, "CONTROL :BUFFER sequence = 1, num_events = 4")
    add(0x1fffffffe, "THREAD :THREADY pid:12 tid:1")
    add(0x200000002, "CONTROL :TIME msb:0x2 lsb(offset):0x2")
    add(0x200000028, "THREAD :THRUNNING pid:12 tid:1")
    add(0x200000030, "CONTROL :BUFFER_END")
    add(0x200000040, "CONTROL :TIME msb:0x2 lsb(offset):0x40")
    add(0x200000040, "CONTROL :BUFFER sequence = 2, num_events = 4")
    add(0x200000050, "THREAD :THREADY pid:12 tid:1")
    if compromised:
        add(0x200000060, "CONTROL :DROPPED")
    else:
        add(0x200000067, "THREAD :THRUNNING pid:12 tid:1")
        add(0x200000068, "CONTROL :BUFFER_END")
    add(0x200000070, "CONTROL :TIME msb:0x2 lsb(offset):0x70")
    add(0x200000070, "CONTROL :BUFFER sequence = 3, num_events = 4")
    add(0x200000080, "THREAD :THREADY pid:12 tid:1")
    add(0x20000009e, "THREAD :THRUNNING pid:12 tid:1")
    add(0x2000000a0, "CONTROL :BUFFER_END")
    return ("\n".join(report) + "\n").encode()


def transient_demo(burst):
    rng = random.Random(3610)
    lines = ["TRACEPRINTER version synthetic RC2 fixture", "TRACE_CYCLES_PER_SEC:: 1000000"]
    for index in range(160):
        tick = (index + 1) * 8192
        wait = 490 + rng.randint(-12, 12) + (100 if burst and 64 <= index < 72 else 0)
        lines.append(f"t:0x{tick:x} CPU:00 THREAD :THREADY pid:12 tid:1")
        lines.append(f"t:0x{tick + wait:x} CPU:00 THREAD :THRUNNING pid:12 tid:1")
    return ("\n".join(lines) + "\n").encode()
