"use strict";

const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
const transcript = document.querySelector("#terminal-text code");
const replayButton = document.querySelector("#terminal-replay");

// The terminal replays text already present in the HTML. It never runs commands.
if (transcript && replayButton) {
  const lines = transcript.textContent.trimEnd().split("\n");
  const fullTranscript = lines.join("\n");
  let timer;
  let playing = false;

  function stopReplay() {
    window.clearTimeout(timer);
    transcript.textContent = fullTranscript;
    playing = false;
    replayButton.textContent = "Replay session";
  }

  function replay() {
    if (playing || reducedMotion.matches) {
      stopReplay();
      return;
    }

    let line = 0;
    let character = 0;
    let completed = "";
    playing = true;
    replayButton.textContent = "Show full transcript";

    function typeNext() {
      if (line >= lines.length) {
        stopReplay();
        return;
      }
      const current = lines[line];
      const commandStart = current.indexOf("$ ");
      let delay = 200;
      if (commandStart >= 0 && character < current.length) {
        character = Math.max(character + 1, commandStart + 2);
        transcript.textContent = completed + current.slice(0, character);
        delay = 23;
      } else {
        completed += current + "\n";
        transcript.textContent = completed;
        character = 0;
        line += 1;
      }
      timer = window.setTimeout(typeNext, delay);
    }
    typeNext();
  }

  replayButton.hidden = false;
  replayButton.addEventListener("click", replay);
  reducedMotion.addEventListener("change", stopReplay);
  if (!reducedMotion.matches) replay();
}

const number = new Intl.NumberFormat();
const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" });
const regions = typeof Intl.DisplayNames === "function"
  ? new Intl.DisplayNames([document.documentElement.lang || "en"], { type: "region" }) : null;
const statsKey = "hyshield-public-stats-v2";
const status = document.querySelector("#stats-status");
let displayedStats;

function renderStats(data, cached = false) {
  if (!data || !["sessions", "ips", "commands", "countries"].every(
    (key) => Number.isSafeInteger(data[key]) && data[key] >= 0
  ) || !Number.isFinite(Date.parse(data.updated_at)) || !Array.isArray(data.country_sessions) ||
      !data.country_sessions.every(({ code, sessions }) =>
        /^(unknown|[A-Z]{2})$/.test(code) && Number.isSafeInteger(sessions) && sessions >= 0
      ) || data.country_sessions.reduce((sum, row) => sum + row.sessions, 0) !== data.sessions) {
    throw new Error("Invalid public metrics");
  }
  const windowStart = data.collection_window?.start;
  const windowEnd = data.collection_window?.end;
  const dates = windowStart && windowEnd ? [date.format(new Date(windowStart)), date.format(new Date(windowEnd))] : [];
  displayedStats = { data, cached };
  updateStatsAge();
  for (const field of document.querySelectorAll("[data-stat]")) {
    const key = field.dataset.stat;
    field.textContent = key === "collection_window"
      ? (dates.length ? [...new Set(dates)].join(" – ") + " UTC" : "No events retained")
      : number.format(data[key]);
  }
  const bars = document.querySelector("#country-bars");
  bars.replaceChildren();
  document.querySelector("#country-status").textContent = data.sessions
    ? number.format(data.sessions) + " sessions in the collection window" : "No sessions retained";
  for (const { code, sessions } of data.country_sessions) {
    const item = document.createElement("li");
    const label = document.createElement("span");
    const country = code === "unknown" ? "Unknown" : (regions?.of(code) || code);
    const percent = data.sessions ? (sessions * 100 / data.sessions).toFixed(1) : "0.0";
    label.textContent = country + " · " + number.format(sessions) + " (" + percent + "%)";
    const gauge = document.createElement("meter");
    gauge.max = Math.max(1, data.sessions);
    gauge.value = sessions;
    gauge.setAttribute("aria-label", label.textContent);
    item.append(label, gauge);
    bars.append(item);
  }
}

function updateStatsAge() {
  if (!displayedStats) return;
  const { data, cached } = displayedStats;
  const minutes = Math.max(0, Math.floor((Date.now() - Date.parse(data.updated_at)) / 60000));
  status.textContent = (cached || data.stale ? "Cached telemetry" : "Live telemetry") +
    " · updated " + (minutes ? minutes + " min ago" : "just now");
}

async function loadStats() {
  try {
    const response = await fetch("/api/public-stats", { signal: AbortSignal.timeout(7000) });
    if (!response.ok) throw new Error("Public stats unavailable");
    const data = await response.json();
    renderStats(data);
    try { localStorage.setItem(statsKey, JSON.stringify(data)); } catch { /* Storage can be disabled. */ }
  } catch {
    try { renderStats(JSON.parse(localStorage.getItem(statsKey)), true); }
    catch { updateStatsAge(); }
  }
}
loadStats();
window.setInterval(updateStatsAge, 60000);
window.setInterval(loadStats, 300000);

async function loadFindings() {
  try {
    const response = await fetch("/api/public-findings", { signal: AbortSignal.timeout(7000) });
    if (!response.ok) return;
    const data = await response.json();
    const peaks = data.hourly_failed_logins;
    const block = document.querySelector("#findings-chart");
    const max = Math.max(1, ...peaks.map((row) => row.count));
    for (const row of peaks) {
      const label = document.createElement("label");
      label.textContent = row.hour + " UTC · " + number.format(row.count);
      const bar = document.createElement("meter");
      bar.value = row.count;
      bar.max = max;
      label.append(bar);
      block.append(label);
    }
    for (const [selector, entries] of [
      ["#findings-credentials", [...data.usernames, ...data.passwords]],
      ["#findings-commands", data.commands]
    ]) {
      const list = document.querySelector(selector);
      for (const row of entries) {
        const item = document.createElement("li");
        item.textContent = row.label + " · " + number.format(row.count);
        list.append(item);
      }
    }
    document.querySelector("#findings-status").textContent = data.mode === "sample"
      ? "Illustrative distribution · not measured results" : "Measured distribution";
  } catch { /* The visible unavailable message is already present. */ }
}
loadFindings();

// Illustrative node details and replay. No commands or network requests are executed.
const nodes = {
  client: ["SSH / Telnet", "A client opens a session and submits a command.", "SSH/Telnet", "$ uname -a", 108, 129],
  cowrie: ["Cowrie", "Cowrie captures the interaction and hands supported commands to the bridge.", "Cowrie", '{"eventid":"cowrie.command.input","input":"uname -a"}', 319, 129],
  bridge: ["Local bridge", "The bridge dispatches the command and sanitizes returned output.", "Python TCP bridge", "command=uname -a · output sanitized", 584, 129],
  docker: ["Docker executor", "The decoy returns system information to the bridge.", "Docker", "Linux decoy-container 5.15.0-generic x86_64 GNU/Linux", 947, 129],
  groq: ["Optional Groq refinement", "Selected command output can be aligned with the configured decoy profile.", "Groq SDK", "Static example: Linux decoy-container 5.15.0-generic x86_64 GNU/Linux\nRefined example: Linux research-decoy 5.15.0-generic x86_64 GNU/Linux", 947, 202],
  json: ["Cowrie JSON", "Cowrie writes structured telemetry to its event log.", "JSON Lines", '{"eventid":"cowrie.login.failed","src_ip":"203.0.113.x"}', 319, 331],
  ingest: ["SIEM ingestor", "The ingestor reads the log and normalizes saved fields.", "Python", "normalized · event=cowrie.login.failed", 584, 331],
  sqlite: ["SQLite", "The SIEM stores searchable session and event records.", "SQLite", "raw_events · eventid=cowrie.login.failed", 758, 331],
  siem: ["Python SIEM", "An analyst can open the event in its session context.", "FastAPI + Jinja", "02:06:45 UTC · Login failed · 203.0.113.x", 947, 331]
};
const packet = document.querySelector("#system-packet");
const inspector = document.querySelector(".system-inspector");
const nodeButtons = [...document.querySelectorAll("[data-select-node]")];
let replayId = 0;

function selectNode(key, returning = false) {
  const [title, description, technology, output] = nodes[key];
  inspector.open = true;
  document.querySelector("#stage-title").textContent = title;
  document.querySelector("#stage-description").textContent = returning
    ? "Cowrie returns the prepared response to the client." : description;
  document.querySelector("#stage-tech").textContent = technology;
  document.querySelector("#stage-output").textContent = returning
    ? "Linux research-decoy 5.15.0-generic x86_64 GNU/Linux" : output;
  for (const button of nodeButtons) {
    button.setAttribute("aria-pressed", String(button.dataset.selectNode === key));
  }
  for (const node of document.querySelectorAll("[data-node]")) {
    node.classList.toggle("node-active", node.dataset.node === key);
  }
}

function inspect(key) {
  replayId += 1;
  packet.setAttribute("visibility", "hidden");
  selectNode(key);
}
for (const button of nodeButtons) button.addEventListener("click", () => inspect(button.dataset.selectNode));
const diagram = document.querySelector(".system-diagram");
diagram.addEventListener("click", (event) => {
  const hit = event.target.closest("[data-node]") ||
    document.elementFromPoint(event.clientX, event.clientY)?.closest("[data-node]");
  if (hit) inspect(hit.dataset.node);
});

function position(x, y) {
  packet.setAttribute("cx", x);
  packet.setAttribute("cy", y);
}

async function walk(path, mode) {
  const id = ++replayId;
  packet.classList.toggle("packet-telemetry", mode === "telemetry");
  packet.setAttribute("visibility", reducedMotion.matches ? "hidden" : "visible");
  for (const [index, key] of path.entries()) {
    if (id !== replayId) return;
    const [, , , , x, y] = nodes[key];
    if (index && !reducedMotion.matches) {
      const [, , , , previousX, previousY] = nodes[path[index - 1]];
      await new Promise((resolve) => {
        let start;
        function move(now) {
          if (id !== replayId || reducedMotion.matches) { resolve(); return; }
          start ??= now;
          const progress = Math.min((now - start) / 320, 1);
          position(previousX + (x - previousX) * progress, previousY + (y - previousY) * progress);
          if (progress < 1) requestAnimationFrame(move);
          else resolve();
        }
        requestAnimationFrame(move);
      });
    }
    if (id !== replayId) return;
    if (reducedMotion.matches) packet.setAttribute("visibility", "hidden");
    position(x, y);
    selectNode(key, mode === "command" && index === path.length - 1);
    await new Promise((resolve) => window.setTimeout(resolve, key === "groq" ? 2000 : 1050));
  }
  if (id === replayId) packet.setAttribute("visibility", "hidden");
}

document.querySelector("#run-command").addEventListener("click", () =>
  walk(["client", "cowrie", "bridge", "docker", "bridge", "groq", "bridge", "cowrie"], "command"));
document.querySelector("#show-telemetry").addEventListener("click", () =>
  walk(["json", "ingest", "sqlite", "siem"], "telemetry"));

const navLinks = [...document.querySelectorAll("nav a[href^='#']")];
const targets = navLinks.map((link) => document.querySelector(link.hash)).filter(Boolean);
let navFrame = false;
function highlightSection() {
  const marker = Math.max(110, window.innerHeight * 0.32);
  const active = targets.filter((target) => {
    const bounds = target.getBoundingClientRect();
    return bounds.top <= marker && bounds.bottom > marker;
  }).at(-1);
  for (const link of navLinks) {
    if (active && link.hash === "#" + active.id) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  }
  navFrame = false;
}
window.addEventListener("scroll", () => {
  if (!navFrame) {
    navFrame = true;
    window.requestAnimationFrame(highlightSection);
  }
}, { passive: true });
window.addEventListener("resize", highlightSection);
highlightSection();
