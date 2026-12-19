/* Web Worker running Pyodide + waw_packer.py completely client-side. */
/* global importScripts, loadPyodide */

const PYODIDE_BASE = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
let pyodide = null;
let initPromise = null;

async function ensureReady() {
  if (pyodide) return pyodide;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    self.postMessage({ type: "status", message: "Loading Python WebAssembly runtime (~12 MB)..." });
    importScripts(PYODIDE_BASE + "pyodide.js");
    pyodide = await loadPyodide({ indexURL: PYODIDE_BASE });

    self.postMessage({ type: "status", message: "Loading LZMA compression module..." });
    await pyodide.loadPackage("lzma");

    self.postMessage({ type: "status", message: "Loading WAW HD merger & PSARC packer..." });
    const resp = await fetch("./waw_packer.py", { cache: "no-cache" });
    if (!resp.ok) {
      throw new Error(`Failed to fetch waw_packer.py (${resp.status})`);
    }
    const code = await resp.text();
    pyodide.FS.writeFile("/home/pyodide/waw_packer.py", code);

    await pyodide.runPythonAsync(`
import json
import waw_packer

_last_psarc = None

def _js_inspect(u8_proxy, expected_role):
    raw = bytes(u8_proxy.to_py())
    res = waw_packer.inspect_ipa(raw, expected_role or None)
    return json.dumps(res)

def _js_build(iphone_proxy, ipad_proxy, progress_cb):
    global _last_psarc
    _last_psarc = None
    iphone_raw = bytes(iphone_proxy.to_py())
    ipad_raw = bytes(ipad_proxy.to_py()) if ipad_proxy is not None else None
    psarc_bytes, report = waw_packer.build_psarc(
        iphone_raw,
        ipad_raw,
        progress=lambda pct, msg: progress_cb(int(pct), str(msg)),
    )
    _last_psarc = psarc_bytes
    return json.dumps(report)
`);

    self.postMessage({ type: "ready" });
    return pyodide;
  })();

  try {
    return await initPromise;
  } catch (err) {
    initPromise = null;
    pyodide = null;
    throw err;
  }
}

self.onmessage = async (event) => {
  const msg = event.data;
  try {
    if (msg.type === "init") {
      await ensureReady();
      return;
    }

    const py = await ensureReady();

    if (msg.type === "inspect") {
      const fn = py.globals.get("_js_inspect");
      let jsonStr;
      try {
        const u8 = new Uint8Array(msg.buffer);
        jsonStr = fn(u8, msg.expectedRole || "");
      } finally {
        fn.destroy();
      }
      const result = JSON.parse(jsonStr);
      self.postMessage({ type: "inspect_result", id: msg.id, slot: msg.slot, result });
      return;
    }

    if (msg.type === "build") {
      const fn = py.globals.get("_js_build");
      const iphoneU8 = new Uint8Array(msg.iphoneBuffer);
      const ipadU8 = msg.ipadBuffer ? new Uint8Array(msg.ipadBuffer) : null;
      const progressCb = (pct, text) => {
        self.postMessage({ type: "progress", pct, message: text });
      };
      let reportJson;
      try {
        reportJson = fn(iphoneU8, ipadU8, progressCb);
      } finally {
        fn.destroy();
      }

      const report = JSON.parse(reportJson);
      const pyBytes = py.globals.get("_last_psarc");
      let outCopy;
      try {
        const bufView = pyBytes.getBuffer("u8");
        try {
          outCopy = new Uint8Array(bufView.data.length);
          outCopy.set(bufView.data);
        } finally {
          bufView.release();
        }
      } finally {
        pyBytes.destroy();
        await py.runPythonAsync("_last_psarc = None");
      }

      self.postMessage(
        { type: "done", psarc: outCopy.buffer, report },
        [outCopy.buffer]
      );
    }
  } catch (err) {
    const text = err && err.message ? err.message : String(err);
    self.postMessage({
      type: "error",
      id: msg && msg.id ? msg.id : null,
      slot: msg && msg.slot ? msg.slot : null,
      message: text,
    });
  }
};
