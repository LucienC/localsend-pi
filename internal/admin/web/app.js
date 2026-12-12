"use strict";

const $ = (id) => document.getElementById(id);

function fmtBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + " " + units[i];
}

function fmtTime(iso) {
  return new Date(iso).toLocaleString();
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: opts.body ? { "Content-Type": "application/json" } : {},
    ...opts,
  });
  const noRedirect = ["/api/login", "/api/password", "/api/setup"];
  if (res.status === 401 && !noRedirect.includes(path)) { showLogin(); throw new Error("not logged in"); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "request failed");
  return data;
}

function show(which) {
  for (const id of ["setup", "login", "app"]) $(id).hidden = id !== which;
}

function showLogin() {
  show("login");
  $("password").value = "";
}

function cell(text, cls) {
  const td = document.createElement("td");
  td.textContent = text;
  if (cls) td.className = cls;
  return td;
}

async function loadStatus() {
  const s = await api("/api/status");
  const d = s.disk || {};
  const used = d.totalBytes ? 1 - d.freeBytes / d.totalBytes : 0;
  $("bar-fill").style.width = Math.round(used * 100) + "%";
  $("disk-text").textContent =
    `${fmtBytes(d.freeBytes || 0)} free of ${fmtBytes(d.totalBytes || 0)}. ` +
    `${d.fileCount || 0} received file(s) use ${fmtBytes(d.usedByFiles || 0)}. ` +
    `Limits: ${fmtBytes(s.maxFileBytes)} per file, ${fmtBytes(s.minFreeBytes)} kept free.`;
  $("alias").value = s.alias;
  $("password-form").hidden = s.passwordManaged;
  $("password-managed").hidden = !s.passwordManaged;
  $("pin-state").textContent = s.pinSet
    ? "A PIN is set. Senders must enter it."
    : "No PIN is set: the receiver refuses every transfer until you set one.";
}

async function loadFiles() {
  const files = await api("/api/files");
  const body = $("files");
  body.replaceChildren();
  $("files-empty").hidden = files.length > 0;
  for (const f of files) {
    const tr = document.createElement("tr");
    tr.append(cell(f.name, "name"), cell(fmtBytes(f.size), "num"), cell(fmtTime(f.modTime)));
    const actions = document.createElement("td");
    const dl = document.createElement("a");
    dl.className = "dl";
    dl.textContent = "Download";
    dl.href = "/api/files/download?name=" + encodeURIComponent(f.name);
    const del = document.createElement("button");
    del.className = "danger";
    del.textContent = "Delete";
    del.addEventListener("click", async () => {
      if (!confirm("Delete " + f.name + "?")) return;
      try {
        await api("/api/files?name=" + encodeURIComponent(f.name), { method: "DELETE" });
        refresh();
      } catch (e) { alert(e.message); }
    });
    actions.append(dl, del);
    tr.append(actions);
    body.append(tr);
  }
}

async function loadTransfers() {
  const rows = await api("/api/transfers");
  const body = $("transfers");
  body.replaceChildren();
  $("transfers-empty").hidden = rows.length > 0;
  for (const t of rows) {
    const tr = document.createElement("tr");
    const result = t.detail ? `${t.result}: ${t.detail}` : t.result;
    tr.append(
      cell(fmtTime(t.time)),
      cell(`${t.sender} (${t.ip})`),
      cell(t.file || "", "name"),
      cell(t.size ? fmtBytes(t.size) : "", "num"),
      cell(result, "r-" + t.result),
    );
    body.append(tr);
  }
}

async function refresh() {
  try {
    await Promise.all([loadStatus(), loadFiles(), loadTransfers()]);
    show("app");
  } catch (e) { /* login screen is shown by api() */ }
}

async function start() {
  try {
    const s = await api("/api/session");
    if (s.state === "setup") show("setup");
    else if (s.state === "ok") refresh();
    else showLogin();
  } catch (e) { showLogin(); }
}

$("setup-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("setup-error").textContent = "";
  if ($("setup-password").value !== $("setup-password2").value) {
    $("setup-error").textContent = "The two passwords differ.";
    return;
  }
  try {
    await api("/api/setup", { method: "POST", body: JSON.stringify({ password: $("setup-password").value }) });
    $("setup-password").value = $("setup-password2").value = "";
    refresh();
  } catch (e) { $("setup-error").textContent = e.message; }
});

$("password-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = $("settings-msg");
  try {
    await api("/api/password", { method: "POST", body: JSON.stringify({ current: $("pw-current").value, new: $("pw-new").value }) });
    $("pw-current").value = $("pw-new").value = "";
    out.textContent = "Password changed.";
    out.className = "r-ok";
  } catch (e) {
    out.textContent = e.message;
    out.className = "error";
  }
});

$("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("login-error").textContent = "";
  try {
    await api("/api/login", { method: "POST", body: JSON.stringify({ password: $("password").value }) });
    refresh();
  } catch (e) { $("login-error").textContent = e.message; }
});

$("logout").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch (e) { /* already logged out */ }
  showLogin();
});

async function saveSettings(payload, okMsg) {
  const out = $("settings-msg");
  out.className = "";
  try {
    await api("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
    out.textContent = okMsg;
    out.className = "r-ok";
    $("pin").value = "";
    loadStatus();
  } catch (e) {
    out.textContent = e.message;
    out.className = "error";
  }
}

$("alias-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  saveSettings({ alias: $("alias").value }, "Name saved.");
});

$("pin-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  saveSettings({ pin: $("pin").value }, "PIN changed.");
});

start();
setInterval(() => { if (!$("app").hidden) refresh(); }, 15000);
