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

const numberFormat = new Intl.NumberFormat();
const pluralRules = new Intl.PluralRules();
const metricFields = Array.from(document.querySelectorAll("[data-stat]"));
const statsStatus = document.querySelector("#stats-status");

function formatUptime(seconds) {
  const [value, unit] = seconds >= 86400
    ? [Math.floor(seconds / 86400), "day"]
    : seconds >= 3600
      ? [Math.floor(seconds / 3600), "hour"]
      : [Math.floor(seconds / 60), "minute"];
  return numberFormat.format(value) + " " + unit + (pluralRules.select(value) === "one" ? "" : "s");
}

function renderStats(data, progress) {
  for (const field of metricFields) {
    const key = field.dataset.stat;
    const count = Math.round(data[key] * progress);
    field.textContent = key === "uptime_seconds" ? formatUptime(count) : numberFormat.format(count);
  }
}

async function loadStats() {
  if (!statsStatus) return;
  try {
    const response = await fetch("/api/public-stats", { headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error("Stats request failed");
    const data = await response.json();
    const validMetrics = metricFields.every(({ dataset }) =>
      Number.isSafeInteger(data[dataset.stat]) && data[dataset.stat] >= 0);
    if (!validMetrics || !["sample", "live"].includes(data.mode)) throw new Error("Invalid stats");

    statsStatus.textContent = data.mode === "live" ? "Live aggregate telemetry" : "Sample telemetry · illustrative figures";
    if (reducedMotion.matches) {
      renderStats(data, 1);
      return;
    }

    let start;
    function animate(now) {
      start ??= now;
      const progress = reducedMotion.matches ? 1 : Math.min((now - start) / 280, 1);
      renderStats(data, progress);
      if (progress < 1) window.requestAnimationFrame(animate);
    }
    window.requestAnimationFrame(animate);
  } catch {
    statsStatus.textContent = "Public metrics are currently unavailable.";
  }
}

loadStats();
