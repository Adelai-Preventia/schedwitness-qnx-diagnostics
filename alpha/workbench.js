"use strict";

const element = (id) => document.getElementById(id);
const number = (id) => element(id).value === "" ? null : Number(element(id).value);
const reports = () => report[element("runSelect").value];
const sourceLines = (text) => text.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/);
let report;
let binaryReport;
let sources = {};
let points = [];

function node(tag, value) {
  const item = document.createElement(tag);
  item.textContent = value;
  return item;
}

function fill(id, entries) {
  const menu = element(id);
  menu.replaceChildren(...entries.map(([value, label]) => {
    const option = node("option", label);
    option.value = value;
    return option;
  }));
}

function showLines(lines) {
  const source = sources[element("runSelect").value] || [];
  element("source").textContent = lines.map((line) => `${line}  ${source[line - 1] ?? ""}`).join("\n");
}

function eventsOnCPU() {
  const thread = reports().thread_timelines[Number(element("thread").value)];
  return (thread?.events ?? []).filter((event) => String(event.cpu) === element("cpu").value);
}

function redraw() {
  const events = eventsOnCPU();
  const page = events.slice(Number(element("start").value), Number(element("start").value) + 120);
  const canvas = element("timeline");
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  const tick = (event) => BigInt("0x" + (event.resolved_tick_hex ?? event.tick_hex));
  const anchor = page.length ? tick(page[0]) : 0n;
  const distance = page.length ? Number(tick(page.at(-1)) - anchor) || 1 : 1;
  const lanes = { THREADY: 34, THRUNNING: 64 };
  ctx.strokeStyle = "#426477";
  for (const y of [34, 64, 94]) {
    ctx.beginPath();
    ctx.moveTo(22, y);
    ctx.lineTo(978, y);
    ctx.stroke();
  }
  points = page.map((event) => {
    const x = 22 + 956 * Number(tick(event) - anchor) / distance;
    const y = lanes[event.state] ?? 94;
    ctx.fillStyle = event.state === "THRUNNING" ? "#6ae4c3" : event.state === "THREADY" ? "#ffbe73" : "#9db7d3";
    ctx.beginPath();
    ctx.arc(x, y, 4, 0, 2 * Math.PI);
    ctx.fill();
    return { x, y, line: event.line };
  });
  fill("event", page.map((event) => [event.line, `Line ${event.line} · ${event.state} · 0x${event.tick_hex} ticks`]));
  const length = reports().clock_hz ? `${(distance * 1e6 / reports().clock_hz).toFixed(2)} µs` : `${distance} ticks`;
  element("units").textContent = page.length
    ? `Window ${length} · same-CPU elapsed time · top READY, middle RUNNING, bottom other states`
    : "No matching events on this CPU.";
  const thread = reports().thread_timelines[Number(element("thread").value)];
  const jitter = reports().wait_streams.filter((stream) => thread && stream.pid === thread.pid &&
    stream.tid === thread.tid && stream.cpu === Number(element("cpu").value) && stream.median_step_jitter_us !== null);
  if (jitter.length) {
    element("units").textContent += " · Median step jitter by segment: " +
      jitter.map((stream) => stream.median_step_jitter_us.toFixed(1)).join(", ") + " µs";
  }
  showLines(page.length ? [page[0].line] : []);
}

function selectCPU() {
  const slider = element("start");
  slider.value = 0;
  slider.max = Math.max(0, eventsOnCPU().length - 120);
  redraw();
}

function selectThread() {
  const thread = reports().thread_timelines[Number(element("thread").value)];
  const cpus = [...new Set((thread?.events ?? []).map(({ cpu }) => cpu))];
  fill("cpu", cpus.map((cpu) => [cpu, "CPU " + cpu]));
  selectCPU();
}

function selectRun() {
  const capture = reports();
  fill("thread", capture.thread_timelines.map(({ pid, tid }, index) => [index, `${pid} / ${tid}`]));
  selectThread();
  const rows = capture.anomalies.slice(0, 500).map((item) => {
    const row = node("tr", "");
    const action = node("button", item.evidence_lines.join(", "));
    action.type = "button";
    action.addEventListener("click", () => showLines(item.evidence_lines));
    const lines = node("td", "");
    lines.append(action);
    row.append(node("td", item.type.replaceAll("_", " ")), lines, node("td", item.next_check));
    return row;
  });
  element("diagnostics").replaceChildren(...rows);
  const audit = capture.trace_integrity;
  element("integrity").textContent = audit.status.replaceAll("-", " ") +
    " · " + audit.quarantine.length + " quarantined intervals · Capture completeness and global CPU order are unverified.";
  const entries = capture.evidence_ledger.findings.filter((entry) =>
    entry.assessment !== "observed" || entry.type === "observed_cpu_transition");
  element("episodes").replaceChildren(...entries.slice(0, 30).map((entry) => {
    const item = node("p", entry.type.replaceAll("_", " ") + " · " + entry.assessment.replaceAll("-", " "));
    if (entry.effect.pairs) item.append(node("span", " · " + entry.effect.pairs + " paired waits"));
    const button = node("button", "Evidence " + entry.source_lines[0] + "–" + entry.source_lines.at(-1));
    button.type = "button";
    button.addEventListener("click", () => showLines(entry.source_lines));
    item.append(node("span", " "), button, node("small", " " + entry.recommended_action));
    return item;
  }));
  if (entries.length > 30) element("episodes").append(node("p", "JSON contains all evidence entries."));
  element("limits").textContent = capture.clock_scope + (capture.anomalies.length > rows.length ?
    " The first 500 findings appear here; JSON contains the complete set." : "");
}

function display() {
  const labels = ["candidate", "baseline"].filter((key) => report[key]);
  fill("runSelect", labels.map((key) => [key, key]));
  element("metric").replaceChildren(...labels.map((key) => {
    const capture = report[key];
    const stats = capture.latency_distribution;
    const card = node("div", "");
    card.append(node("h3", `${key} · ${capture.provenance}`),
      node("p", stats ? `${stats.count} pairs · p50 ${stats.p50_us.toFixed(1)} · p95 ${stats.p95_us.toFixed(1)} · p99 ${stats.p99_us.toFixed(1)} µs` :
        "The clock or complete pairs are unavailable."),
      node("code", capture.sha256));
    return card;
  }));
  const comparison = report.comparison;
  element("verdict").textContent = comparison ? [
    "p95 comparison " + comparison.status, ...comparison.runs.map((run) => `Block ${run.block_size}: ${run.status} ${run.interval_us?.join("–") ?? ""}`),
  ].join(" · ") : "Choose a baseline to compare matched cohorts.";
  const adaptive = comparison?.adaptive;
  const adaptiveList = element("adaptive");
  adaptiveList.replaceChildren();
  if (adaptive) {
    adaptiveList.append(node("h3", "Persistent wait elevation"));
    adaptiveList.append(node("p", adaptive.status.replaceAll("-", " ") + (adaptive.reason ? ". " + adaptive.reason : "")));
    for (const stream of adaptive.streams) {
      const item = node("p", `PID ${stream.pid} / TID ${stream.tid} · recording CPU ${stream.cpu} · ` +
        (stream.reason ?? stream.status.replaceAll("-", " ")));
      if (stream.windows) {
        const button = node("button", "Show confirming events");
        button.type = "button";
        button.addEventListener("click", () => {
          element("runSelect").value = "candidate";
          selectRun();
          showLines(stream.windows.flatMap((window) => [window.first_ready_line, window.last_running_line]));
        });
        const cutoff = stream.reference_median_us + stream.margin_us;
        item.append(node("span", ` · Reference cutoff ${cutoff.toFixed(1)} µs · ` +
          `Window medians ${stream.windows.map(({ median_us }) => median_us.toFixed(1)).join(", ")} µs. ${stream.next_check} `), button);
      }
      adaptiveList.append(item);
    }
  }
  if (comparison?.blockers) {
    for (const [label, reasons] of Object.entries(comparison.blockers)) {
      adaptiveList.append(node("p", `${label} · ${reasons.join(", ")}`));
    }
  }
  element("results").hidden = false;
  element("export").disabled = false;
  selectRun();
}

async function upload(id) {
  const file = element(id).files[0];
  if (!file) return { data: "", lines: [] };
  if (file.size > 2_000_000) throw new Error("Choose a trace under 2 MB.");
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 16384) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 16384));
  }
  return { data: btoa(binary), lines: sourceLines(new TextDecoder().decode(bytes)) };
}

async function perform(request) {
  element("run").disabled = true;
  element("demo").disabled = true;
  element("export").disabled = true;
  element("results").hidden = true;
  element("status").textContent = "Analyzing…";
  try {
    const { payload, lines } = await request();
    const response = await fetch("/analyze", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });
    const content = await response.text();
    const result = JSON.parse(content);
    if (!response.ok) throw new Error(result.error ?? "Analysis failed.");
    binaryReport = content;
    report = result;
    sources = lines;
    display();
    element("status").textContent = "Analysis complete";
  } catch (error) {
    element("status").textContent = error.message;
  } finally {
    element("run").disabled = false;
    element("demo").disabled = false;
  }
}

element("capture").addEventListener("submit", (event) => {
  event.preventDefault();
  perform(async () => {
    const [baseline, candidate] = await Promise.all(["baseline", "candidate"].map(upload));
    return { lines: { baseline: baseline.lines, candidate: candidate.lines }, payload: {
      baseline: baseline.data, candidate: candidate.data,
      baseline_provenance: element("baselineProvenance").value, candidate_provenance: element("candidateProvenance").value,
      candidate_loss: number("candidateLoss"), baseline_loss: number("baselineLoss"), budget: number("budget"),
      tolerance: number("tolerance"), check_ids: element("ids").checked,
      confirm_comparable: element("comparable").checked,
    } };
  });
});
element("demo").addEventListener("click", () => {
  perform(async () => {
    const demos = {injected: "/demo", degraded: "/demo/degraded", burst: "/demo/burst", integrity: "/demo/integrity"};
    const response = await fetch(demos[element("demoScenario").value]);
    if (!response.ok) throw new Error("Synthetic demo unavailable.");
    const payload = await response.json();
    const lines = Object.fromEntries(["baseline", "candidate"].map((key) => [key, sourceLines(atob(payload[key]))]));
    return { payload, lines };
  });
});

element("runSelect").addEventListener("change", selectRun);
element("thread").addEventListener("change", selectThread);
element("cpu").addEventListener("change", selectCPU);
element("start").addEventListener("input", redraw);
element("event").addEventListener("change", () => showLines([Number(element("event").value)]));
element("timeline").addEventListener("click", (event) => {
  if (!points.length) return;
  const bounds = event.target.getBoundingClientRect();
  const x = (event.clientX - bounds.left) * event.target.width / bounds.width;
  const y = (event.clientY - bounds.top) * event.target.height / bounds.height;
  const distance = (point) => Math.hypot(point.x - x, point.y - y);
  const point = points.reduce((best, candidate) => distance(candidate) < distance(best) ? candidate : best);
  element("event").value = point.line;
  showLines([point.line]);
});
element("export").addEventListener("click", () => {
  if (element("export").disabled) return;
  const url = URL.createObjectURL(new Blob([binaryReport], { type: "application/json" }));
  const link = node("a", "");
  link.href = url;
  link.download = "schedwitness-analysis.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
