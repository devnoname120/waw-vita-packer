/* Frontend controller for the WAW Zombies PSARC browser packer. */

const engineBadge = document.getElementById("engineBadge");
const engineText = document.getElementById("engineText");
const swapNotice = document.getElementById("swapNotice");

const slots = {
  iphone: {
    zone: document.getElementById("dropIphone"),
    input: document.getElementById("fileIphone"),
    body: document.getElementById("bodyIphone"),
    status: document.getElementById("statusIphone"),
    clearBtn: document.getElementById("clearIphone"),
    file: null,
    buffer: null,
    info: null,
  },
  ipad: {
    zone: document.getElementById("dropIpad"),
    input: document.getElementById("fileIpad"),
    body: document.getElementById("bodyIpad"),
    status: document.getElementById("statusIpad"),
    clearBtn: document.getElementById("clearIpad"),
    file: null,
    buffer: null,
    info: null,
  },
};

const buildBtn = document.getElementById("buildBtn");
const downloadBtn = document.getElementById("downloadBtn");
const progressWrap = document.getElementById("progressWrap");
const progressLabel = document.getElementById("progressLabel");
const progressPct = document.getElementById("progressPct");
const progressBar = document.getElementById("progressBar");
const progressLog = document.getElementById("progressLog");
const resultBox = document.getElementById("resultBox");
const errorBox = document.getElementById("errorBox");

let engineReady = false;
let busyBuilding = false;
let inspectSeq = 0;
const pendingInspects = new Map();
let lastDownloadUrl = null;

const worker = new Worker("./worker.js");

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function setEngineState(kind, text) {
  engineBadge.className = `pill pill-${kind}`;
  engineText.textContent = text;
}

function updateBuildButton() {
  const iphoneOk = Boolean(slots.iphone.info && slots.iphone.info.ok && slots.iphone.buffer);
  const ipadOk = Boolean(slots.ipad.info && slots.ipad.info.ok && slots.ipad.buffer);
  const alreadyMergedConflict = Boolean(slots.iphone.info && slots.iphone.info.already_merged);
  buildBtn.disabled = !engineReady || busyBuilding || !iphoneOk || !ipadOk || alreadyMergedConflict;
  slots.iphone.clearBtn.disabled = busyBuilding;
  slots.ipad.clearBtn.disabled = busyBuilding;
}

function renderSlot(slotKey) {
  const s = slots[slotKey];
  s.zone.classList.remove("valid", "invalid");
  s.clearBtn.hidden = !s.file;

  if (!s.file) {
    s.body.hidden = false;
    s.status.innerHTML = "";
    updateBuildButton();
    return;
  }

  s.body.hidden = true;
  if (!s.info) {
    s.status.innerHTML = `<div class="status-pill status-wait"><strong>${escapeHtml(s.file.name)}</strong> (${formatBytes(s.file.size)})<br/>Inspecting IPA&hellip;</div>`;
    updateBuildButton();
    return;
  }

  if (s.info.ok) {
    if (slotKey === "iphone" && s.info.already_merged) {
      s.zone.classList.add("invalid");
      s.status.innerHTML = `<div class="status-pill status-err"><strong>${escapeHtml(s.file.name)}</strong><br/>Already contains merged HD shaders. Use the original unmodified iPhone v1.5.0 IPA.</div>`;
      updateBuildButton();
      return;
    }
    s.zone.classList.add("valid");
    const extra = slotKey === "iphone"
      ? `Decrypted &bull; ${s.info.maps.length} maps (${escapeHtml(s.info.maps.join(", "))})`
      : `HD assets ready &bull; HD textures, models, shaders &amp; ${escapeHtml(s.info.maps.join(", "))} lights`;
    s.status.innerHTML = `<div class="status-pill status-ok">
      <strong>&#10004; ${escapeHtml(s.file.name)}</strong> (${formatBytes(s.file.size)})<br/>
      <code>${escapeHtml(s.info.bundle_id)}</code> &bull; v${escapeHtml(s.info.version)}<br/>
      ${extra}
    </div>`;
  } else {
    s.zone.classList.add("invalid");
    const hint = s.info.hint ? `<br/><span style="opacity:0.9">${escapeHtml(s.info.hint)}</span>` : "";
    s.status.innerHTML = `<div class="status-pill status-err">
      <strong>&#10006; ${escapeHtml(s.file.name)}</strong><br/>
      ${escapeHtml(s.info.error)}${hint}
    </div>`;
  }
  updateBuildButton();
}

function clearSlot(slotKey) {
  if (busyBuilding) return;
  const s = slots[slotKey];
  s.file = null;
  s.buffer = null;
  s.info = null;
  s.input.value = "";
  renderSlot(slotKey);
}

async function handleFile(slotKey, file) {
  if (!file || busyBuilding) return;
  swapNotice.hidden = true;
  errorBox.hidden = true;

  const s = slots[slotKey];
  s.file = file;
  s.buffer = null;
  s.info = null;
  renderSlot(slotKey);

  const buf = await file.arrayBuffer();
  if (slots[slotKey].file !== file) return;
  s.buffer = buf;

  const id = ++inspectSeq;
  pendingInspects.set(id, { slotKey, file, buf });
  // Copy buffer for worker inspect so main thread retains s.buffer for build
  const copy = buf.slice(0);
  worker.postMessage(
    { type: "inspect", id, slot: slotKey, expectedRole: slotKey, buffer: copy },
    [copy]
  );
}

function wireDropzone(slotKey) {
  const s = slots[slotKey];
  s.zone.addEventListener("click", (e) => {
    if (busyBuilding || e.target === s.clearBtn || e.target === s.input) return;
    s.input.click();
  });
  s.zone.addEventListener("keydown", (e) => {
    if (busyBuilding) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      s.input.click();
    }
  });
  s.input.addEventListener("change", () => {
    if (s.input.files && s.input.files[0]) {
      handleFile(slotKey, s.input.files[0]);
    }
  });
  s.clearBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    clearSlot(slotKey);
  });
  s.zone.addEventListener("dragover", (e) => {
    e.preventDefault();
    s.zone.classList.add("dragover");
  });
  s.zone.addEventListener("dragleave", () => {
    s.zone.classList.remove("dragover");
  });
  s.zone.addEventListener("drop", (e) => {
    e.preventDefault();
    s.zone.classList.remove("dragover");
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) handleFile(slotKey, file);
  });
}

function appendLog(line) {
  const ts = new Date().toLocaleTimeString();
  progressLog.textContent += `[${ts}] ${line}\n`;
  progressLog.scrollTop = progressLog.scrollHeight;
}

function triggerDownload(url, filename) {
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
}

buildBtn.addEventListener("click", () => {
  if (buildBtn.disabled) return;
  busyBuilding = true;
  updateBuildButton();
  errorBox.hidden = true;
  resultBox.hidden = true;
  downloadBtn.hidden = true;
  progressWrap.hidden = false;
  progressLog.textContent = "";
  progressBar.style.width = "2%";
  progressPct.textContent = "2%";
  progressLabel.textContent = "Starting build...";
  appendLog("Starting local build...");

  const iphoneCopy = slots.iphone.buffer.slice(0);
  const ipadCopy = slots.ipad.buffer.slice(0);
  const transfer = [iphoneCopy, ipadCopy];
  worker.postMessage(
    { type: "build", iphoneBuffer: iphoneCopy, ipadBuffer: ipadCopy },
    transfer
  );
});

downloadBtn.addEventListener("click", () => {
  if (lastDownloadUrl) triggerDownload(lastDownloadUrl, "kiwi.app.psarc");
});

worker.onmessage = (event) => {
  const msg = event.data;

  if (msg.type === "status") {
    setEngineState("loading", msg.message);
    return;
  }

  if (msg.type === "ready") {
    engineReady = true;
    setEngineState("ready", "Engine ready (local Python + LZMA)");
    updateBuildButton();
    return;
  }

  if (msg.type === "inspect_result") {
    const req = pendingInspects.get(msg.id);
    if (!req) return;
    pendingInspects.delete(msg.id);

    const res = msg.result;
    // Auto-place into the matching slot if the user dropped a valid iPad IPA into iPhone or vice versa
    if (res.ok && res.role && res.role !== req.slotKey) {
      const targetKey = res.role;
      slots[targetKey].file = req.file;
      slots[targetKey].buffer = req.buf;
      slots[targetKey].info = { ...res, swapped: false };
      if (slots[req.slotKey].file === req.file) {
        clearSlot(req.slotKey);
      }
      renderSlot(targetKey);
      swapNotice.textContent = `Detected ${targetKey === "ipad" ? "iPad HD" : "iPhone Base"} IPA (${req.file.name}) and moved it to the matching slot automatically.`;
      swapNotice.hidden = false;
      return;
    }

    if (slots[req.slotKey].file === req.file) {
      slots[req.slotKey].info = res;
      renderSlot(req.slotKey);
    }
    return;
  }

  if (msg.type === "progress") {
    progressBar.style.width = `${msg.pct}%`;
    progressPct.textContent = `${msg.pct}%`;
    progressLabel.textContent = msg.message;
    appendLog(msg.message);
    return;
  }

  if (msg.type === "done") {
    busyBuilding = false;
    updateBuildButton();

    if (lastDownloadUrl) URL.revokeObjectURL(lastDownloadUrl);
    const blob = new Blob([msg.psarc], { type: "application/octet-stream" });
    lastDownloadUrl = URL.createObjectURL(blob);
    downloadBtn.hidden = false;

    const r = msg.report;
    const hdLine = r.hd_enabled
      ? `<br/><strong>HD Merge:</strong> HD player/weapon/zombie textures, models &amp; shaders (${r.material_sets} weapon material sets, ${r.new_materials} new materials, ${r.nacht_lights} Nacht &amp; ${r.verruckt_lights} Verr&uuml;ckt lights)`
      : `<br/><strong>Mode:</strong> SD Base (iPhone v${escapeHtml(r.iphone_version)})`;
    resultBox.innerHTML = `
      <strong>&#10004; Built <code>${escapeHtml(r.filename)}</code> (${formatBytes(r.bytes)})</strong>
      &bull; ${r.file_count} files packed
      ${hdLine}
      <br/><strong>Maps:</strong> ${escapeHtml(r.maps.join(", "))}
      <br/><strong>SHA-256:</strong> <code>${escapeHtml(r.sha256)}</code>
    `;
    resultBox.hidden = false;
    triggerDownload(lastDownloadUrl, r.filename);
    return;
  }

  if (msg.type === "error") {
    if (msg.id && pendingInspects.has(msg.id)) {
      const req = pendingInspects.get(msg.id);
      pendingInspects.delete(msg.id);
      if (slots[req.slotKey].file === req.file) {
        slots[req.slotKey].info = { ok: false, error: msg.message };
        renderSlot(req.slotKey);
      }
      return;
    }
    busyBuilding = false;
    updateBuildButton();
    if (!engineReady) {
      setEngineState("error", "Engine failed to load");
    }
    errorBox.textContent = `Error: ${msg.message}`;
    errorBox.hidden = false;
  }
};

worker.onerror = (event) => {
  busyBuilding = false;
  updateBuildButton();
  if (!engineReady) {
    setEngineState("error", "Engine failed to load");
  }
  errorBox.textContent = `Worker error: ${event.message || "Failed to initialize Python WebAssembly runtime. Check your connection and reload."}`;
  errorBox.hidden = false;
};

wireDropzone("iphone");
wireDropzone("ipad");
worker.postMessage({ type: "init" });
