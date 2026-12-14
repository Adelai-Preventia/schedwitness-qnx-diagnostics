"""Local-only SchedWitness workbench. Trace uploads stay in memory."""

import argparse
import base64
import binascii
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from diagnostics import evaluate_capture, evaluate_pair
from scenarios import emit, audit_demo, transient_demo
from episodes import persistence_findings
from ledger import link_persistence


ASSETS = Path(__file__).resolve().parent
LIMIT = 5_350_000
ORIGINS = {"synthetic", "historical", "native-declared", "unverified"}


def make_report(request):
    budget, tolerance = request.get("budget"), request.get("tolerance", 200)
    if (budget is not None and (type(budget) is not int or budget <= 0)) or type(tolerance) is not int or tolerance < 0:
        raise ValueError("Specify a positive budget and a nonnegative tolerance in microseconds.")
    report = {"schema": "schedwitness-rc/1", "method": {"budget_us": budget, "tolerance_us": tolerance,
              "block_lengths": [4, 8, 16], "contiguous_ids": request.get("check_ids") is True}}
    originals = {}
    for label in ("baseline", "candidate"):
        provenance = request.get(label + "_provenance", "unverified")
        if provenance not in ORIGINS:
            raise ValueError("Select a valid provenance label.")
        encoded = request.get(label, "")
        reported_loss = request.get(label + "_loss")
        if type(encoded) is not str or len(encoded) > 2_666_672:
            raise ValueError("Each trace must be text under 2 MB.")
        try:
            trace = base64.b64decode(encoded, validate=True)
        except binascii.Error as error:
            raise ValueError("Invalid upload encoding.") from error
        if len(trace) > 2_000_000:
            raise ValueError("Each trace must be text under 2 MB.")
        if reported_loss is not None and (type(reported_loss) is not int or reported_loss < 0):
            raise ValueError("Reported loss must be a nonnegative integer.")
        if trace:
            originals[label] = trace.decode("utf-8-sig").splitlines()
            report[label] = evaluate_capture(trace, provenance, budget,
                                             request.get("check_ids") is True, reported_loss)
    if "candidate" not in report:
        raise ValueError("Choose a candidate trace.")
    if "baseline" in report:
        before, after = report["baseline"], report["candidate"]
        if before["provenance"] != after["provenance"]:
            comparison = {"status": "different-provenance", "runs": []}
        elif request.get("confirm_comparable") is not True:
            comparison = {"status": "confirm-workload-and-thread-mapping", "runs": []}
        else:
            comparison = evaluate_pair(before, after, tolerance)
            if comparison["runs"] and comparison["runs"][0]["delta_us"] is not None:
                comparison["descriptive_delta_us"] = {
                    metric: after["latency_distribution"][metric] - before["latency_distribution"][metric]
                    for metric in ("p50_us", "p95_us", "p99_us")
                }
            link_persistence(after, before, persistence_findings(comparison), originals["candidate"], originals["baseline"])
        report["comparison"] = comparison
    return report


class Workbench(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def respond(self, status, payload, kind):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(payload)

    def expected_origin(self):
        return "127.0.0.1:" + str(self.server.server_port)

    def do_GET(self):
        files = {"/": ("index.html", "text/html"), "/workbench.js": ("workbench.js", "text/javascript")}
        if self.headers.get("Host") != self.expected_origin():
            return self.respond(404, b"Not found", "text/plain")
        if self.path in {"/demo", "/demo/degraded", "/demo/integrity", "/demo/burst"}:
            degraded = self.path == "/demo/degraded"
            baseline = emit(0, set())
            candidate = emit(300, set()) if degraded else emit(0, {41, 158, 279})
            if self.path == "/demo/integrity":
                baseline, candidate = audit_demo(False), audit_demo(True)
            elif self.path == "/demo/burst":
                baseline, candidate = transient_demo(False), transient_demo(True)
            payload = {
                "baseline": base64.b64encode(baseline).decode(),
                "candidate": base64.b64encode(candidate).decode(),
                "baseline_provenance": "synthetic", "candidate_provenance": "synthetic",
                "check_ids": self.path not in {"/demo/integrity", "/demo/burst"}, "confirm_comparable": True, "budget": 925, "tolerance": 200,
            }
            return self.respond(200, json.dumps(payload).encode(), "application/json")
        if self.path not in files:
            return self.respond(404, b"Not found", "text/plain")
        name, kind = files[self.path]
        self.respond(200, (ASSETS / name).read_bytes(), kind + "; charset=utf-8")

    def do_POST(self):
        authority = self.expected_origin()
        if (self.path != "/analyze" or self.headers.get("Host") != authority or
                self.headers.get("Origin") != "http://" + authority or
                self.headers.get_content_type() != "application/json"):
            return self.respond(403, b"Unexpected request origin or content type", "text/plain")
        try:
            count = int(self.headers.get("Content-Length", "0"))
            if not 0 < count <= LIMIT:
                raise ValueError("The request is larger than this workbench supports.")
            request = json.loads(self.rfile.read(count))
            if not isinstance(request, dict):
                raise ValueError("Expected a structured analysis request.")
            response = json.dumps(make_report(request), allow_nan=False).encode()
        except (ValueError, TypeError) as error:
            return self.respond(400, json.dumps({"error": str(error)}).encode(), "application/json")
        self.respond(200, response, "application/json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    with HTTPServer(("127.0.0.1", args.port), Workbench) as server:
        print(f"SchedWitness listens only at http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
