// Small DOM toolkit. All dynamic text is set with textContent, never parsed
// as HTML, so data from logs, file names or peers cannot inject markup.
import { icon } from "./icons.js";

export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k === "class") el.className = v;
    // Inline styles go through the CSSOM, which the strict CSP permits.
    else if (k === "style") el.style.cssText = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "icon") el.insertAdjacentHTML("afterbegin", icon(v, attrs.iconClass || ""));
    else if (k === "iconClass") continue;
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** A trusted static icon as a node. */
export function ico(name, cls = "") {
  const t = document.createElement("template");
  t.innerHTML = icon(name, cls);
  return t.content.firstChild;
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function mount(el, ...children) {
  clear(el);
  el.append(...children.flat(Infinity).filter(Boolean));
  return el;
}

// ---------- formatting ----------
const dtf = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const tf = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const df = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "2-digit" });
export const fmtTime = (ms) => (ms ? dtf.format(new Date(ms)) : "—");
export const fmtClock = (ms) => (ms ? tf.format(new Date(ms)) : "—");
export const fmtDate = (ms) => (ms ? df.format(new Date(ms)) : "—");
export function fmtAgo(ms, now = Date.now()) {
  if (!ms) return "—";
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  const hr = Math.floor(m / 60);
  if (hr < 24) return `${hr}h ${String(m % 60).padStart(2, "0")}m`;
  return `${Math.floor(hr / 24)}d ${hr % 24}h`;
}
export function fmtBytes(n) {
  if (n === null || n === undefined) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${u[i]}`;
}
export const fmtNum = (n) => (n === null || n === undefined ? "—" : new Intl.NumberFormat().format(n));
export const shortId = (id) => (id && id.length > 18 ? `${id.slice(0, 10)}…${id.slice(-6)}` : id || "—");
/** "zt1abcd..." -> "zt1 abcd efgh ..." for reading aloud over the phone. */
export const groupId = (id) => (id ? `${id.slice(0, 3)} ${id.slice(3).match(/.{1,4}/g).join(" ")}` : "");

// ---------- components ----------
export function pill(text, kind = "", extra = "") {
  return h("span", { class: `pill ${kind} ${extra}`.trim() }, text);
}

export function chip(text, display) {
  const b = h("button", { title: "Copy to clipboard", "aria-label": "Copy", icon: "copy", iconClass: "sm" });
  b.addEventListener("click", async (e) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(text);
      toast("Copied to clipboard", "", "success", 2200);
    } catch {
      toast("Copy failed", "The clipboard is not available.", "error");
    }
  });
  return h("span", { class: "chip", title: text }, h("span", {}, display || text), b);
}

export function meter(value) {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  const kind = v >= 70 ? "" : v >= 40 ? "warning" : "danger";
  const fill = h("div", { class: `fill ${kind}` });
  fill.style.width = `${v}%`;
  return h("div", { class: "meter" }, h("div", { class: "track" }, fill), h("span", { class: "v" }, v.toFixed(0)));
}

export function empty(iconName, title, text, action) {
  return h("div", { class: "empty" }, h("div", { class: "ico" }, ico(iconName, "xl")), h("div", { class: "t" }, title), text ? h("div", {}, text) : null, action || null);
}

export function banner(kind, title, text, iconName) {
  const name = iconName || { info: "info", success: "shieldCheck", warning: "alert", danger: "alert" }[kind];
  return h("div", { class: `banner ${kind}` }, ico(name), h("div", {}, title ? h("div", { class: "t" }, title) : null, text ? h("div", {}, text) : null));
}

export function field(label, input, help) {
  return h("div", { class: "field" }, h("label", {}, label), input, help ? h("div", { class: "help" }, help) : null);
}

// ---------- toasts ----------
let toastHost;
export function toast(title, detail = "", kind = "info", ms = 4500) {
  if (!toastHost) {
    toastHost = h("div", { class: "toasts", role: "status", "aria-live": "polite" });
    document.body.append(toastHost);
  }
  const iconName = kind === "success" ? "check" : kind === "error" ? "alert" : "info";
  const t = h("div", { class: `toast ${kind}` }, ico(iconName), h("div", {}, h("div", { class: "t" }, title), detail ? h("div", { class: "d" }, detail) : null));
  toastHost.append(t);
  setTimeout(() => t.remove(), ms);
}

// ---------- modal ----------
/**
 * Shows a modal. `actions`: [{ label, kind, onClick(close) -> value|false }].
 * Returning false from onClick keeps the modal open. Resolves with the value.
 */
export function modal({ title, text, iconName = "info", tone = "", body = null, actions = [] }) {
  return new Promise((resolve) => {
    let done = false;
    const close = (v) => {
      if (done) return;
      done = true;
      back.remove();
      document.removeEventListener("keydown", onKey);
      resolve(v);
    };
    const onKey = (e) => {
      if (e.key === "Escape") close(null);
      if (e.key === "Enter" && e.target.tagName === "INPUT") foot.lastChild?.click();
    };
    const foot = h("div", { class: "modal-foot" });
    for (const a of actions) {
      const b = h("button", { class: `btn ${a.kind || ""}` }, a.label);
      b.addEventListener("click", async () => {
        if (!a.onClick) return close(a.value ?? null);
        busy(b, true, a.busyLabel);
        try {
          const r = await a.onClick(close);
          if (r !== false) close(r ?? a.value ?? true);
        } catch (e) {
          toast("Action failed", String(e.message || e), "error", 8000);
        } finally {
          busy(b, false);
        }
      });
      foot.append(b);
    }
    const dialog = h(
      "div",
      { class: "modal", role: "dialog", "aria-modal": "true" },
      h("div", { class: "modal-head" }, h("div", { class: `ico ${tone}` }, ico(iconName, "lg")), h("div", {}, h("h2", {}, title), text ? h("p", {}, text) : null)),
      body ? h("div", { class: "modal-body" }, body) : null,
      foot,
    );
    const back = h("div", { class: "modal-backdrop" }, dialog);
    back.addEventListener("mousedown", (e) => { if (e.target === back) close(null); });
    document.addEventListener("keydown", onKey);
    document.body.append(back);
    const first = dialog.querySelector("input, textarea");
    setTimeout(() => (first || foot.lastChild)?.focus(), 30);
  });
}

export function busy(btn, on, label) {
  if (on) {
    if (!btn.dataset.html) btn.dataset.html = btn.innerHTML;
    btn.disabled = true;
    clear(btn).append(h("span", { class: "spinner" }), label || btn.textContent || "Working…");
  } else {
    btn.disabled = false;
    if (btn.dataset.html) {
      btn.innerHTML = btn.dataset.html;
      delete btn.dataset.html;
    }
  }
}

export function strength(pw) {
  if (!pw) return 0;
  let s = 0;
  if (pw.length >= 12) s++;
  if (pw.length >= 16) s++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) s++;
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) s++;
  return pw.length < 12 ? 1 : Math.max(1, s);
}

export function strengthMeter() {
  const el = h("div", { class: "strength" }, h("i"), h("i"), h("i"), h("i"));
  return {
    el,
    update(pw) {
      el.className = `strength s${strength(pw)}`;
    },
  };
}
