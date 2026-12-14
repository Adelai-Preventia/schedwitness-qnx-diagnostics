"""Recognize conservative evidence boundaries in traceprinter text."""

import re

from schedwitness import CLOCK, EVENT_ID, THREAD


ENVELOPE = re.compile(r"^t:0x([0-9a-f]{1,16})\s+CPU:(\d{1,2})(?:\s+(.*))?$", re.I)
PROCESS = re.compile(r"^PROCESS\s*:\s*(PROCCREATE(?:_NAME)?|PROCDESTROY)\b(.*)$")
PID = re.compile(r"\bpid:(\d+)\b")
PID_FIELD = re.compile(r"^pid:(\d+)\s*$")
TH_CLASS = re.compile(r"^THREAD\s*:", re.I)
ATTESTATION = "Source order only. CPU identifies the recording CPU; a placement change is observed between RUNNING records."


def scan(output, audit_clock=False):
    lines = output.splitlines()
    if not re.match(r"^TRACEPRINTER version \S", output.lstrip()):
        raise ValueError("Expected formatted traceprinter output")
    controls = {}
    last = {}
    thread_records = 0
    for index, raw in enumerate(lines):
        line = raw.strip()
        if line.startswith("TRACE_CYCLES_PER_SEC") and not CLOCK.fullmatch(line):
            raise ValueError(f"Malformed clock frequency at line {index + 1}")
        item = EVENT_ID.sub("", line)
        if not item.lower().startswith("t:") and not line.lower().startswith("e:"):
            continue
        event = ENVELOPE.fullmatch(item)
        if not event:
            raise ValueError(f"Malformed timestamped record at line {index + 1}")
        tick, cpu, detail = int(event[1], 16), int(event[2]), event[3] or ""
        prior = last.get(cpu)
        if prior and tick < prior[0] and not audit_clock:
            raise ValueError(f"Nonmonotonic CPU {cpu} ticks at line {index + 1}")
        last[cpu] = (tick, detail, index + 1)
        if TH_CLASS.match(detail):
            if not THREAD.fullmatch(item):
                controls[index + 1] = {"type": "incomplete_thread_record", "cpu": cpu}
            else:
                thread_records += 1
                if prior and (tick, detail) == prior[:2]:
                    controls[index + 1] = {"type": "ambiguous_duplicate_record", "cpu": cpu,
                                           "related_line": prior[2]}
        match = PROCESS.match(detail)
        if match:
            pid = PID.search(match[2])
            if not pid:
                # The documented wide output places ppid, pid and name on separate lines.
                for continuation in lines[index + 1:index + 5]:
                    if not continuation[:1].isspace() or ENVELOPE.match(continuation.lstrip()):
                        break
                    pid = PID_FIELD.fullmatch(continuation.strip())
                    if pid:
                        break
            controls[index + 1] = ({"type": "observed_process_boundary", "pid": int(pid[1]),
                                    "state": match[1]} if pid else {"type": "incomplete_process_boundary"})
    if not thread_records:
        raise ValueError("No supported thread records found")
    return controls
