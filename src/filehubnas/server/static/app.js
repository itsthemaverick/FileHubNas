/* FileHubNAS browser fallback.
 *
 * The desktop app is the primary UI; this exists for the case that matters most — the user's own
 * phone is the client — and has to do the hard part properly: a resumable uploader. Everything here
 * is same-origin fetch, no build step, no dependencies.
 */
"use strict";

const TOKEN_HEADER = "X-FileHub-Token";
let token = "";
let cwd = "/";

const $ = (id) => document.getElementById(id);
const status = (msg, kind) => {
  const el = $("status");
  el.textContent = msg || "";
  el.className = "status " + (kind || "");
};

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers);
  if (options.method && options.method !== "GET" && token) headers[TOKEN_HEADER] = token;
  const response = await fetch(path, Object.assign({ credentials: "same-origin" }, options, { headers }));
  if (response.status === 401) { location.href = "/login"; throw new Error("signed out"); }
  const body = await response.json().catch(() => ({}));
  if (!response.ok || body.ok === false) throw new Error(body.error || body.message || response.statusText);
  return body;
}

/* ---------------------------------------------------------------- login */
const loginForm = $("login");
if (loginForm) {
  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = loginForm.querySelector("button");
    button.disabled = true;
    status("Signing in…");
    try {
      const result = await api("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pin: $("pin").value, device: $("device").value || navigator.platform || "device" }),
      });
      token = result.csrf;
      sessionStorage.setItem("fh", JSON.stringify({ token: token, role: result.role }));
      location.href = "/";
    } catch (error) {
      status(error.message, "error");
      button.disabled = false;
      $("pin").select();
    }
  });
  $("pin").focus();
}

/* ---------------------------------------------------------------- listing */
const stored = JSON.parse(sessionStorage.getItem("fh") || "null");
if (stored) token = stored.token;

async function load(path) {
  const result = await api("/api/fs?path=" + encodeURIComponent(path));
  cwd = result.path;
  renderCrumbs(cwd);
  const list = $("listing");
  list.textContent = "";
  if (!result.entries.length) {
    const empty = document.createElement("li");
    empty.className = "empty";
    empty.textContent = "Nothing here yet.";
    list.appendChild(empty);
  }
  for (const entry of result.entries) list.appendChild(row(entry));
  status("");
}

function renderCrumbs(path) {
  const bar = $("crumbs");
  bar.textContent = "";
  const parts = path.split("/").filter(Boolean);
  const home = document.createElement("a");
  home.href = "#";
  home.textContent = "Share";
  home.addEventListener("click", () => load("/"));
  bar.appendChild(home);
  let acc = "";
  for (const part of parts) {
    acc += "/" + part;
    const target = acc;
    bar.append(" / ");
    const link = document.createElement("a");
    link.href = "#";
    link.textContent = part;
    link.addEventListener("click", () => load(target));
    bar.appendChild(link);
  }
}

function row(entry) {
  const li = document.createElement("li");
  const link = document.createElement("a");
  link.className = "name";
  link.textContent = entry.name;
  link.href = "#";
  if (entry.is_dir) {
    link.addEventListener("click", () => load(cwd === "/" ? "/" + entry.name : cwd + "/" + entry.name));
  } else {
    const url = "/blob" + (cwd === "/" ? "" : cwd) + "/" + encodeURIComponent(entry.name);
    link.href = url;
    link.dataset.src = url;
    link.addEventListener("click", (event) => {
      if (/\.(mp4|webm|mov|m4v|mkv)$/i.test(entry.name) || /\.(mp3|m4a|aac|ogg|flac|wav)$/i.test(entry.name) || /\.(jpg|jpeg|png|gif|webp|heic)$/i.test(entry.name)) {
        event.preventDefault();
        preview(url, entry);
      }
    });
  }
  const meta = document.createElement("span");
  meta.className = "meta";
  meta.textContent = entry.is_dir ? "" : human(entry.size);
  li.appendChild(link);
  li.appendChild(meta);
  if (stored && stored.role === "readwrite") {
    const del = document.createElement("button");
    del.className = "ghost small";
    del.textContent = "Delete";
    del.addEventListener("click", async () => {
      if (!confirm("Move " + entry.name + " to the trash?")) return;
      const target = (cwd === "/" ? "/" : cwd) + "/" + entry.name;
      try {
        const out = await api("/api/delete", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: target }),
        });
        status(out.message || "Moved to trash.");
        load(cwd);
      } catch (error) { status(error.message, "error"); }
    });
    li.appendChild(del);
  }
  return li;
}

function preview(url, entry) {
  const old = document.querySelector(".preview");
  if (old) old.remove();
  const box = document.createElement("div");
  box.className = "preview";
  const media = /\.(mp4|webm|mov|m4v|mkv)$/i.test(entry.name)
    ? Object.assign(document.createElement("video"), { src: url, controls: true })
    : /\.(mp3|m4a|aac|ogg|flac|wav)$/i.test(entry.name)
      ? Object.assign(document.createElement("audio"), { src: url, controls: true })
      : Object.assign(document.createElement("img"), { src: url, alt: entry.name });
  const close = document.createElement("button");
  close.className = "ghost small";
  close.textContent = "Close";
  close.addEventListener("click", () => box.remove());
  box.append(close, document.createElement("br"), media);
  $("listing").before(box);
}

const human = (bytes) => {
  if (!bytes) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const power = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return (bytes / Math.pow(1024, power)).toFixed(power ? 1 : 0) + " " + units[power];
};

/* ---------------------------------------------------------------- uploader */
/* Resume state lives in IndexedDB, not localStorage: the map is per-file and can be large, and
 * localStorage is synchronous and 5 MB. The key is (name, size, lastModified) — if any of those change
 * the file was replaced and the old map is worthless, so we start over rather than corrupt it. */
const DB_NAME = "filehubnas", STORE = "uploads";

function openDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function idbPut(key, value) {
  const database = await openDB();
  return new Promise((resolve, reject) => {
    const tx = database.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function idbGet(key) {
  const database = await openDB();
  return new Promise((resolve, reject) => {
    const tx = database.transaction(STORE, "readonly");
    const read = tx.objectStore(STORE).get(key);
    read.onsuccess = () => resolve(read.result);
    read.onerror = () => reject(read.error);
  });
}

async function idbDel(key) {
  const database = await openDB();
  return new Promise((resolve, reject) => {
    const tx = database.transaction(STORE, "readwrite");
    tx.objectStore(STORE).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

const fingerprint = (file) => `fh:${file.name}:${file.size}:${file.lastModified}`;

const joinPath = (dir, name) => (dir === "/" ? "/" + name : dir + "/" + name);

async function sha256(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function upload(file) {
  const card = queueCard(file.name);
  let saved = await idbGet(fingerprint(file));
  if (saved && saved.size !== file.size) saved = null;

  let state = saved;
  if (!state) {
    card.textContent = file.name + " — starting…";
    state = await api("/api/upload/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // dest is the final path, and it has to name the folder being looked at: without it every
      // upload landed at the share root, so "open photos/2026, tap Upload, pick 12 files" filled the
      // top of the share instead of the folder the user was standing in.
      body: JSON.stringify({
        filename: file.name, size: file.size, mtime: file.lastModified / 1000,
        dest: joinPath(cwd, file.name),
      }),
    });
    state.done = [];
    await idbPut(fingerprint(file), state);
  }
  const chunk = state.chunk_size;
  const have = new Set(state.done);

  for (let index = 0; index * chunk < file.size; index += 1) {
    if (have.has(index)) continue;
    const blob = file.slice(index * chunk, Math.min(file.size, (index + 1) * chunk));
    const buffer = await blob.arrayBuffer();
    card.style.setProperty("--p", String(Math.round((index * chunk / file.size) * 100)) + "%");
    card.textContent = `${file.name} — ${human(index * chunk)} of ${human(file.size)}`;
    await send(state.upload_id, index, buffer, card);
    state.done.push(index);
    await idbPut(fingerprint(file), state);
  }

  card.textContent = file.name + " — verifying…";
  const result = await api(`/upload/${state.upload_id}/assemble`, { method: "POST" });
  // A same-named file is never replaced; the server renamed this one instead. Say so, or the user
  // reads "done" as "my upload overwrote that photo" and goes looking for a file that is still there.
  const savedAs = String(result.path || "").split("/").pop();
  const renamed = savedAs && savedAs !== file.name ? ` — saved as ${savedAs}` : "";
  card.textContent = file.name + " — " + (result.verified ? "done" : "uploaded (unverified)") + renamed;
  await idbDel(fingerprint(file));
  load(cwd);
}

async function send(uploadId, index, buffer, card, attempt = 0) {
  try {
    return await api(`/upload/${uploadId}/part/${index}`, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream" },
      body: buffer,
    });
  } catch (error) {
    // The hotspot drops when the phone sleeps or the PC's radio blinks; both look like a network
    // failure and both are worth retrying, with backoff, because the work already done is kept.
    if (attempt >= 5) throw error;
    const wait = Math.min(30000, 500 * Math.pow(2, attempt));
    card.textContent = `${card.textContent.replace(/ \(retrying.*/, "")} (retrying in ${Math.round(wait / 1000)}s)`;
    await new Promise((done) => setTimeout(done, wait));
    return send(uploadId, index, buffer, card, attempt + 1);
  }
}

function queueCard(name) {
  const box = $("queue");
  box.hidden = false;
  const card = document.createElement("div");
  card.className = "card";
  card.textContent = name;
  box.appendChild(card);
  return card;
}

const picker = $("pick");
if (picker) {
  picker.addEventListener("click", () => $("file").click());
  $("file").addEventListener("change", async (event) => {
    for (const file of Array.from(event.target.files)) {
      try { await upload(file); } catch (error) { status(error.message, "error"); }
    }
    event.target.value = "";
  });
  $("out").addEventListener("click", async () => {
    try { await api("/api/logout", { method: "POST" }); } catch (_) { /* already gone */ }
    sessionStorage.removeItem("fh");
    location.href = "/login";
  });
  load(cwd);
}
