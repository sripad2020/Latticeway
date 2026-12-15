// Bridge to the native backend through the Tauri globals injected into the
// window. Nothing is fetched from the network.
const T = () => window.__TAURI__;

export async function call(cmd, args = {}) {
  if (!T()) throw new Error("Native bridge unavailable");
  try {
    return await T().core.invoke(cmd, args);
  } catch (e) {
    throw new Error(typeof e === "string" ? e : e?.message || String(e));
  }
}

export async function pickFile({ title, filters, multiple = false, directory = false, defaultPath } = {}) {
  return T().dialog.open({ title, filters, multiple, directory, defaultPath });
}

export async function saveFile({ title, defaultPath, filters } = {}) {
  return T().dialog.save({ title, defaultPath, filters });
}

export async function listen(event, fn) {
  return T().event.listen(event, (e) => fn(e.payload));
}

export async function onFileDrop(fn) {
  return T().webview.getCurrentWebview().onDragDropEvent((e) => fn(e.payload));
}
