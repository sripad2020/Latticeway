// Latticeway enrolment portal. The status token lives in the page address
// after "#" (never sent to the server in a URL, so it stays out of logs)
// and in this browser's local storage.
{
  const $ = (id) => document.getElementById(id);
  const views = ["signup", "verify", "pending", "approved", "done", "rejected", "expired"];
  let token = null;
  let poll = null;

  const remember = (t) => {
    token = t;
    try { t ? localStorage.setItem("zt-portal", t) : localStorage.removeItem("zt-portal"); } catch (_) {}
    history.replaceState(null, "", t ? "#s=" + t : location.pathname);
  };

  const show = (v, step) => {
    for (const x of views) $("v-" + x).hidden = x !== v;
    document.querySelectorAll("#steps li").forEach((li) => {
      const s = +li.dataset.s;
      li.className = s < step ? "done" : s === step ? "now" : "";
    });
  };

  async function api(path, body) {
    const r = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body || {}) });
    let j = {};
    try { j = await r.json(); } catch (_) {}
    if (!r.ok) throw new Error(j.error || "Something went wrong (" + r.status + ")");
    return j;
  }

  const b64url = (s) => btoa(unescape(encodeURIComponent(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  async function refresh() {
    if (!token) return show("signup", 1);
    let s;
    try {
      s = await api("/api/status", { token });
    } catch (e) {
      remember(null);
      $("x-title").textContent = "This link no longer works";
      $("x-text").textContent = e.message;
      return show("expired", 1);
    }
    clearTimeout(poll);
    document.querySelectorAll(".who").forEach((w) => (w.textContent = s.name));
    switch (s.state) {
      case "verifying":
        $("v-email").textContent = s.email;
        return show("verify", 2);
      case "code expired":
        $("v-email").textContent = s.email;
        $("e-verify").textContent = "The code has expired. Send a new one.";
        return show("verify", 2);
      case "pending":
        poll = setTimeout(refresh, 15000);
        return show("pending", 3);
      case "approved": {
        const key = "ztenrol1:" + b64url(JSON.stringify({ u: location.host, k: s.enrol_token, f: s.portal_cert_sha256 }));
        $("key").textContent = key;
        $("until").textContent = new Date(s.link_expires_ms).toLocaleString();
        $("svcs").textContent = (s.services || []).map((x) => ({ ztop: "Secure files", voquic: "Calls and chat", messages: "Secure messages" })[x] || x).join(", ");
        $("dl").hidden = !s.installer;
        $("dl-none").hidden = !!s.installer;
        poll = setTimeout(refresh, 30000);
        return show("approved", 4);
      }
      case "enrolled":
        $("done-at").textContent = s.enrolled_ms ? " on " + new Date(s.enrolled_ms).toLocaleString() : "";
        return show("done", 5);
      case "rejected":
        $("reason").textContent = s.reason ? "Reason: " + s.reason : "";
        return show("rejected", 3);
      case "link expired":
        $("x-title").textContent = "Your approval has expired";
        $("x-text").textContent = "The download link and enrolment key are no longer valid. Ask your IT administrators to approve you again; this page will then work again.";
        return show("expired", 4);
      default:
        return show("signup", 1);
    }
  }

  $("f-signup").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = e.submitter || e.target.querySelector("button");
    $("e-signup").textContent = "";
    btn.disabled = true;
    try {
      const r = await api("/api/signup", { name: $("name").value, email: $("email").value, department: $("dept").value });
      remember(r.token);
      $("v-min").textContent = r.code_minutes;
      await refresh();
      $("code").focus();
    } catch (err) {
      $("e-signup").textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  });

  $("f-verify").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("e-verify").textContent = "";
    $("m-verify").textContent = "";
    try {
      await api("/api/verify", { token, code: $("code").value.trim() });
      await refresh();
    } catch (err) {
      $("e-verify").textContent = err.message;
    }
  });

  $("resend").addEventListener("click", async () => {
    $("e-verify").textContent = "";
    try {
      await api("/api/resend", { token });
      $("m-verify").textContent = "A new code is on its way.";
    } catch (err) {
      $("e-verify").textContent = err.message;
    }
  });

  $("dl").addEventListener("click", async () => {
    try {
      const r = await api("/api/download-ticket", { token });
      location.href = r.url;
    } catch (err) {
      alert(err.message);
    }
  });

  $("copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("key").textContent);
      $("copy").textContent = "Copied";
    } catch (_) {
      const r = document.createRange();
      r.selectNodeContents($("key"));
      getSelection().removeAllRanges();
      getSelection().addRange(r);
      $("copy").textContent = "Press Ctrl+C";
    }
    setTimeout(() => ($("copy").textContent = "Copy"), 2500);
  });

  const restart = () => { remember(null); show("signup", 1); };
  $("again1").addEventListener("click", restart);
  $("again2").addEventListener("click", restart);

  fetch("/api/info").then((r) => r.json()).then((i) => {
    $("org").textContent = i.organisation || "";
    if (i.domains && i.domains.length) $("domains").textContent = "Use your address at " + i.domains.map((d) => d.replace(/^\./, "")).join(" or ") + ".";
  }).catch(() => {});

  const m = /#s=([0-9a-f]{32}\.[0-9a-f]{32})/.exec(location.hash);
  let saved = null;
  try { saved = localStorage.getItem("zt-portal"); } catch (_) {}
  token = m ? m[1] : saved;
  if (token) remember(token);
  refresh();
}
