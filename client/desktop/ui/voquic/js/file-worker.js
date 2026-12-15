// Writes incoming files straight to the browser's private disk area (OPFS)
// with synchronous access handles: in-place writes, no 10 GB copies in memory.
const handles = new Map();

async function handle(name) {
  let h = handles.get(name);
  if (!h) {
    const root = await navigator.storage.getDirectory();
    const fh = await root.getFileHandle(name, { create: true });
    h = await fh.createSyncAccessHandle();
    handles.set(name, h);
  }
  return h;
}

onmessage = async ({ data: m }) => {
  try {
    let out = null;
    if (m.op === "open") {
      const h = await handle(m.name);
      if (typeof m.truncate === "number") h.truncate(m.truncate);
      out = { size: h.getSize() };
    } else if (m.op === "write") {
      const h = await handle(m.name);
      h.write(new Uint8Array(m.buf), { at: m.at });
      if (m.flush) h.flush();
    } else if (m.op === "close") {
      const h = handles.get(m.name);
      if (h) { h.flush(); h.close(); handles.delete(m.name); }
    } else if (m.op === "delete") {
      const h = handles.get(m.name);
      if (h) { h.close(); handles.delete(m.name); }
      const root = await navigator.storage.getDirectory();
      await root.removeEntry(m.name).catch(() => {});
    }
    postMessage({ id: m.id, ok: true, ...out });
  } catch (e) {
    postMessage({ id: m.id, ok: false, error: String(e && e.message || e) });
  }
};
