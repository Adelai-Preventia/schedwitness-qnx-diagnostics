# SchedWitness RC2

**Real-Time Diagnostic Intelligence**

Evidence-driven diagnostics for QNX 8.0.

SchedWitness is a macOS host workbench for QNX SDP 8.0 scheduling traces. It checks the trace before making a comparison, separates isolated waits from bursts and sustained elevation, and links results to original events. Use it to triage scheduling regressions and decide when a capture needs to be repeated.

## Run on the host

Tested on macOS with Python 3.9.6 and Chromium. Use Python 3.9 or later and a modern browser. Python's standard library is the only runtime dependency. The workbench runs on the host using loopback and keeps imported traces in memory. Stop it with Ctrl+C.

```sh
python3 -B alpha/workbench.py --port 8765
```

Open the [local workbench](http://127.0.0.1:8765/). Run a bundled synthetic scenario or import UTF-8 traceprinter text up to 2 MB per file. Use **Export JSON** to retain input hashes and source references. Keep reports private whenever the trace itself is private. [Start the codelab](CODELAB.md).

## QNX 8.0 capture workflow

SchedWitness consumes text exports from the traceprinter utility for QNX SDP 8.0. The intended source is a licensed QNX 8.0 target on hardware or QEMU with an instrumented kernel and SAT capture enabled. On that target or an appropriate licensed QNX toolchain, export an existing capture using the following documented format. The full cycle field keeps the clock information available, and the two-digit CPU identifies the recording CPU.

```sh
traceprinter -f authorized-capture.kev -p 't:0x%016c CPU:%02C %-16Z:%-18z' -o authorized-capture.txt
```

Retain the trace header, applicable thread and control events, and the original capture. Enable export ID continuity checks only when the chosen exporter guarantees sequential IDs. Record the target, SDP version, capture settings, workload phase and logical thread mapping before comparing separate captures. The bundled demonstration uses original synthetic records modeled on the documented format, and its results were measured on the macOS host. Validation against an authorized live QNX 8.0 export is pending. See [traceprinter options and licensing](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/t/traceprinter.html) and the [SAT control-event definitions](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.sat/topic/events_Control_class.html).

## Evidence and limits

- `tests/schedwitness.py::analyze` reads the trace frequency, recording CPU and PID/TID, and pairs observed READY and RUNNING events when the clock and identity support a wait.
- `alpha/trace_audit.py::inspect_clock` audits TIME, BUFFER, BUFFER_END and DROPPED. A gap in the export alone does not prove a kernel drop. Quarantined regions can block comparison while usable observations remain visible.
- `alpha/episodes.py::group_tails` separates individual tail observations and contiguous bursts with recovery. `alpha/shift.py::compare_windows` checks persistence against an operator-confirmed reference.
- `alpha/ledger.py::add_ledger` links the input SHA-256 and exact source lines to observations, supported interpretations and abstentions. A recorded scheduling wait alone cannot establish an application deadline violation, a mutex owner or the cause of a placement change.

```sh
python3 -B verify_demo.py
shasum -a 256 -c SHA256SUMS.txt
```
