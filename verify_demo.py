"""Reproduce public synthetic results without using any reserved bank."""

import base64
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "alpha"))
from workbench import make_report
from scenarios import audit_demo, emit, transient_demo


def analyze(before, after, sequential=False):
    request = {"baseline": base64.b64encode(before).decode(),
               "candidate": base64.b64encode(after).decode(),
               "baseline_provenance": "synthetic", "candidate_provenance": "synthetic",
               "check_ids": sequential, "confirm_comparable": True, "budget": 925, "tolerance": 200}
    return make_report(request)


examples = ROOT / "evidence" / "scenarios"
normal, degraded = ((examples / f"{name}.txt").read_bytes() for name in ("normal", "degraded"))
report = analyze(normal, degraded, True)
assert [report[name]["latency_distribution"]["p95_us"] for name in ("baseline", "candidate")] == [496, 796]
assert report["comparison"]["status"] == "supported-regression"
out = analyze(emit(0, set()), (examples / "injected.txt").read_bytes(), True)
assert len(out["candidate"]["temporal_episodes"]) == 3
burst = analyze(transient_demo(False), transient_demo(True))
episode, = burst["candidate"]["temporal_episodes"]
assert episode["pairs"] == 8 and episode["recovery_running_line"]
loss = analyze(audit_demo(False), audit_demo(True))
assert loss["comparison"]["status"] == "insufficient-comparable-evidence"
assert loss["candidate"]["trace_integrity"]["quarantine"]
entry = next(item for item in loss["candidate"]["evidence_ledger"]["findings"]
             if item["type"] == "kernel_drop_marker")
assert "DROPPED" in loss["candidate"]["evidence_ledger"]["source_events"][str(entry["source_lines"][-1])]
print("4/4 synthetic demonstrations verified")
