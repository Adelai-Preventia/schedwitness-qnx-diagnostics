"""Audit traceprinter's source order and reconstruct only supported CPU clocks."""

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass

from schedwitness import EVENT_ID
from integrity import ENVELOPE


CONTROL = re.compile(r"^CONTROL\s*:\s*(BUFFER_END|BUFFER|TIME|DROPPED)\b(.*)$", re.I)
ANCHOR = re.compile(r"\bmsb:0x([0-9a-f]{1,8}),?\s+lsb\(offset\):0x([0-9a-f]{1,8})\b", re.I)
SEQUENCE = re.compile(r"\bsequence\s*=\s*(\d+)\b", re.I)
MISSING = object()
LOW_MASK = 0xffffffff
CLOCK_BARRIERS = {"kernel_drop_marker", "buffer_sequence_discontinuity", "buffer_structure_uncertain",
                  "ambiguous_cpu_clock", "missing_cpu_anchor", "clock_predecessor_unknown"}


@dataclass
class Cpu:
    first: int
    buffer: int = None
    sequence: int = None
    anchor: tuple = None
    last_full: int = None
    gap: tuple = None
    next_anchor: bool = False


def inspect_clock(output):
    rows = []
    for line, raw in enumerate(output.splitlines(), 1):
        timed = ENVELOPE.fullmatch(EVENT_ID.sub("", raw.strip()))
        if timed:
            control = CONTROL.match(timed[3] or "")
            rows.append((line, int(timed[2]), timed[1], control))
    anchored = any(control and control[1].upper() == "TIME" for _, _, _, control in rows)
    explicit = any(len(word) > 8 for _, _, word, _ in rows)
    audited = anchored or explicit or any(row[3] for row in rows)
    findings, intervals, resets, ticks = [], [], {}, {}
    cpus = {}
    markers = defaultdict(int)
    cpu_rows = defaultdict(list)
    whole_word = defaultdict(int)
    evidence = {"status": "locally-observed", "clock_mode": "anchors-or-explicit-64" if anchored or explicit else "relative-low32",
                "global_clock_alignment": "unverified", "coverage_denominator": None}
    if not audited:
        return evidence | {"controls": {}, "quarantine": [], "findings": []}, None, {}, set()

    def interrupt(state, cpu, reason, line, start):
        findings.append({"type": reason, "cpu": cpu, "line": line})
        if state.gap is None:
            state.gap = (start, line, reason)
        else:
            first, marker, prior = state.gap
            state.gap = min(start, first), marker, prior

    def close_gap(state, cpu, resume):
        start, line, kind = state.gap
        intervals.append({"cpu": cpu, "first_line": start, "last_line": (resume - 1 if resume is not None else cpu_rows[cpu][-1]),
                          "resume_line": resume, "evidence_line": line, "reason": kind})
        state.gap = None

    for line, cpu, word, control in rows:
        state = cpus.setdefault(cpu, Cpu(line))
        cpu_rows[cpu].append(line)
        tick = int(word, 16)
        low = tick & LOW_MASK
        full = tick if len(word) > 8 else MISSING
        kind = control[1].upper() if control else None
        if kind:
            markers[(cpu, kind)] += 1
        if kind == "TIME":
            state.next_anchor = False
            match = ANCHOR.search(control[2])
            if not match:
                interrupt(state, cpu, "ambiguous_cpu_clock", line, line)
                continue
            high, offset = (int(part, 16) for part in match.groups())
            if high > LOW_MASK or offset > low or full is not MISSING and full >> 32 != high:
                interrupt(state, cpu, "ambiguous_cpu_clock", line, line)
                continue
            full = (high << 32) | low
            if state.anchor == (high, offset) and state.last_full != full:
                raise ValueError(f"Repeated incompatible TIME anchor at line {line}")
            if state.last_full is not None and full < state.last_full:
                interrupt(state, cpu, "ambiguous_cpu_clock", line, line)
                continue
            if state.last_full is not None and high > (state.last_full >> 32) + 1 and state.gap is None:
                reason = "clock_predecessor_unknown"
                findings.append({"type": reason, "cpu": cpu, "line": line})
                resets[line] = {"type": reason, "cpu": cpu}
            state.anchor = high, offset
            state.last_full = full
            state.next_anchor = True
            if state.gap and state.gap[2] in {"ambiguous_cpu_clock", "missing_cpu_anchor"}:
                close_gap(state, cpu, line)
            continue
        if kind == "BUFFER":
            # In the documented stream TIME at the same CPU can precede BUFFER.
            has_anchor = state.next_anchor and state.last_full is not None and state.last_full & LOW_MASK == low
            if state.gap and has_anchor:
                close_gap(state, cpu, line)
            seq = SEQUENCE.search(control[2])
            seq = int(seq[1]) if seq else None
            if state.buffer is not None:
                interrupt(state, cpu, "buffer_structure_uncertain", line, state.buffer)
            if state.sequence is not None and seq is not None and seq != state.sequence + 1:
                # The discontinuity does not establish a kernel drop. When the new buffer is
                # anchored, its own payload can be used, with a barrier at its start.
                if has_anchor and state.gap is None:
                    kind = "buffer_sequence_discontinuity"
                    findings.append({"type": kind, "cpu": cpu, "line": line,
                                     "previous_sequence": state.sequence, "sequence": seq})
                    resets[line] = {"type": kind, "cpu": cpu, "previous_sequence": state.sequence, "sequence": seq}
                else:
                    interrupt(state, cpu, "buffer_sequence_discontinuity", line, line)
            state.buffer, state.sequence, state.next_anchor = line, seq, False
            continue
        state.next_anchor = False
        if kind == "BUFFER_END":
            if state.buffer is None:
                interrupt(state, cpu, "buffer_structure_uncertain", line, state.first)
            state.buffer = None
            continue
        if kind == "DROPPED":
            interrupt(state, cpu, "kernel_drop_marker", line, state.buffer or line)
            state.buffer = None
            continue
        if full is MISSING:
            if state.anchor is not None:
                full = (state.anchor[0] << 32) | low
            elif anchored or explicit:
                if state.gap is None:
                    interrupt(state, cpu, "missing_cpu_anchor", line, line)
                continue
            else:
                full = low
        else:
            whole_word[cpu] += 1
        if state.gap:
            continue
        if state.last_full is not None and full < state.last_full:
            interrupt(state, cpu, "ambiguous_cpu_clock", line, line)
            continue
        state.last_full = full
        ticks[line] = full
    for cpu, state in cpus.items():
        if state.buffer is not None:
            interrupt(state, cpu, "buffer_structure_uncertain", cpu_rows[cpu][-1], state.buffer)
        if state.gap:
            close_gap(state, cpu, None)

    suppressed = set()
    for interval in sorted(intervals, key=lambda row: row["first_line"]):
        first, last = interval["first_line"], interval["last_line"]
        related = interval["evidence_line"]
        resets.setdefault(first, {"type": interval["reason"], "cpu": interval["cpu"], "related_line": related})
        resume = interval["resume_line"]
        if resume is not None:
            resets.setdefault(resume, {"type": "cpu_interval_resumed", "cpu": interval["cpu"], "related_line": related})
        # Only timestamped records from the affected recording CPU are excluded.
        indexes = cpu_rows[interval["cpu"]]
        suppressed.update(indexes[bisect_left(indexes, first):bisect_right(indexes, last)])
    controls = {str(cpu): {kind: markers[cpu, kind] for kind in ("BUFFER", "BUFFER_END", "DROPPED", "TIME")}
                for cpu in sorted(cpus)}
    evidence.update(controls=controls, explicit_64_records=dict(whole_word), quarantine=intervals,
                    findings=findings, status=("intervals-quarantined" if intervals else "discontinuity-observed" if findings
                            else "no-audited-discontinuity-observed"))
    return evidence, ticks, resets, suppressed
