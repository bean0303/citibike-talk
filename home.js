"use strict";
(() => {
  const el = id => document.getElementById(id);
  const landing = el("landing");
  const room = el("room");
  const password = el("password");
  const submit = el("enter");
  const encoder = new TextEncoder();
  const from64 = str => Uint8Array.from(atob(str), c => c.charCodeAt(0));
  const ctx = name => encoder.encode("citi-talk/v1/" + name);
  const initial = () => ({k: 0, f: 0});
  let unlocked = null;
  let selected = null;
  let frame = el("deck");
  let frameReady = false;
  let sessionNumber = 0;
  let sync = null;
  let lastState = initial();
  let pending = null;
  let formBusy = false;

  function feedback(text, error = false) {
    const msg = el("feedback");
    msg.hidden = !text;
    msg.dataset.error = String(error);
    msg.textContent = text;
  }

  function labels() {
    const role = document.querySelector('input[name="role"]:checked').value;
    el("enter-label").textContent = formBusy ? "正在打开演讲…" : role === "speaker" ? "进入演讲者模式" : "进入投影器";
    el("password-row").hidden = Boolean(unlocked);
    el("home-lock").hidden = !unlocked;
    password.required = !unlocked;
    submit.disabled = formBusy;
  }

  async function getManifest() {
    const res = await fetch("./deck.json", {cache: "no-store", credentials: "same-origin"});
    if (!res.ok) throw new Error("无法读取演讲文件。请检查网络后重试。");
    const m = await res.json();
    if (m.version !== 1 || m.iterations !== 600000 || !Number.isSafeInteger(m.cipherBytes) ||
        m.cipherBytes < 17 || m.cipherBytes > 256 * 1024 * 1024 || !Array.isArray(m.chunks) ||
        !m.chunks.length || !m.chunks.every(path => /^deck-[a-f0-9]{16}-\d+\.bin$/.test(path))) {
      throw new Error("演讲文件索引无效，请刷新页面。");
    }
    return m;
  }

  async function decryptDeck(secret) {
    if (!globalThis.crypto?.subtle || (!globalThis.DecompressionStream && !globalThis.pako?.ungzip)) {
      throw new Error("请用新版 Safari、Chrome、Edge 或 Firefox，通过 HTTPS 打开此页。");
    }
    feedback("正在验证密码…");
    const m = await getManifest();
    const subtle = crypto.subtle;
    const pass = await subtle.importKey("raw", encoder.encode(secret), "PBKDF2", false, ["deriveBits"]);
    const rootBits = new Uint8Array(await subtle.deriveBits(
      {name: "PBKDF2", hash: "SHA-256", salt: from64(m.salt), iterations: m.iterations}, pass, 256
    ));
    const root = await subtle.importKey("raw", rootBits, "HKDF", false, ["deriveBits", "deriveKey"]);
    rootBits.fill(0);
    const hkdf = label => ({name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: ctx(label)});
    const aes = await subtle.deriveKey(hkdf("content"), root, {name: "AES-GCM", length: 256}, false, ["decrypt"]);
    try {
      const check = await subtle.decrypt(
        {name: "AES-GCM", iv: from64(m.checkIv), additionalData: ctx("check")}, aes, from64(m.check)
      );
      if (new TextDecoder().decode(check) !== "citi-talk/verified") throw new Error();
    } catch {
      const err = new Error("密码不正确，请重新输入。");
      err.name = "PasswordError";
      throw err;
    }
    const sizes = new Array(m.chunks.length).fill(0);
    const parts = new Array(m.chunks.length);
    let next = 0;
    feedback("密码正确，正在载入演讲…");
    async function loadPart() {
      while (next < m.chunks.length) {
        const i = next++;
        const response = await fetch("./" + m.chunks[i], {credentials: "same-origin"});
        if (!response.ok) throw new Error("部分演讲内容未能载入，请检查网络后重试。");
        parts[i] = new Uint8Array(await response.arrayBuffer());
        sizes[i] = parts[i].length;
        const count = sizes.reduce((total, n) => total + n, 0);
        feedback("正在载入演讲 " + Math.min(100, Math.round(count * 100 / m.cipherBytes)) + "%");
      }
    }
    await Promise.all(Array.from({length: Math.min(4, parts.length)}, loadPart));
    const payload = new Uint8Array(await new Blob(parts).arrayBuffer());
    if (payload.length !== m.cipherBytes) throw new Error("演讲内容未完整载入，请重试。");
    let packed;
    try {
      packed = await subtle.decrypt({name: "AES-GCM", iv: from64(m.iv), additionalData: ctx("html-gzip")}, aes, payload);
    } catch {
      throw new Error("演讲内容校验失败，请刷新并重新载入。");
    }
    let html;
    if (globalThis.DecompressionStream && Blob.prototype.stream) {
      const stream = new Blob([packed]).stream().pipeThrough(new DecompressionStream("gzip"));
      html = await new Response(stream).text();
    } else {
      html = new TextDecoder().decode(globalThis.pako.ungzip(new Uint8Array(packed)));
    }
    const keyMaterial = new Uint8Array(await subtle.deriveBits(hkdf("sync"), root, 256));
    return {html, keyMaterial};
  }

  function stateFrom(value) {
    if (!value || !Number.isInteger(value.k) || value.k < 0 || value.k > 10000 ||
        !Number.isFinite(value.f) || value.f < 0 || value.f > 1) return null;
    return {k: value.k, f: value.f};
  }

  function sendFrame(type) {
    if (frameReady && frame.contentWindow) {
      frame.contentWindow.postMessage({type, role: selected, state: {...lastState}, ...lastState}, location.origin);
    }
  }

  function resetFrame() {
    frameReady = false;
    const clean = document.createElement("iframe");
    for (const a of frame.attributes) {
      if (a.name !== "src" && a.name !== "srcdoc") clean.setAttribute(a.name, a.value);
    }
    frame.replaceWith(clean);
    frame = clean;
  }

  function detach() {
    sessionNumber += 1;
    sync?.close();
    sync = null;
    pending = null;
    selected = null;
    resetFrame();
    el("room-tools").open = false;
    room.hidden = true;
    document.body.classList.remove("in-room");
    delete document.body.dataset.role;
    landing.hidden = false;
  }

  function home(lock) {
    detach();
    if (lock) {
      unlocked?.keyMaterial.fill(0);
      unlocked = null;
      lastState = initial();
    }
    feedback("");
    password.value = "";
    password.type = "password";
    el("reveal").textContent = "显示";
    el("reveal").setAttribute("aria-label", "显示密码");
    el("reveal").setAttribute("aria-pressed", "false");
    labels();
    (lock ? password : document.querySelector('input[name="role"]:checked')).focus({preventScroll: true});
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    else if (document.webkitFullscreenElement) document.webkitExitFullscreen?.();
  }

  async function openRoom(role) {
    const id = ++sessionNumber;
    pending = null;
    selected = role;
    frameReady = false;
    el("room-tools").open = false;
    el("sync-status").textContent = "正在连接同步服务…";
    document.body.classList.add("in-room");
    document.body.dataset.role = role;
    landing.hidden = true;
    room.hidden = false;
    frame.srcdoc = unlocked.html;
    const keyMaterial = unlocked.keyMaterial.slice();
    try {
      if (typeof window.createTalkSync !== "function") throw new Error("同步模块未载入");
      const handle = await window.createTalkSync({
        keyMaterial, role,
        onState(value) {
          if (id !== sessionNumber) return;
          const state = stateFrom(value);
          if (!state || (state.k === lastState.k && state.f === lastState.f)) return;
          lastState = state;
          sendFrame("talk-state");
        },
        onStatus(value) {
          if (id === sessionNumber) el("sync-status").textContent = String(value);
        }
      });
      if (id !== sessionNumber) {
        handle.close();
        return;
      }
      sync = handle;
      if (pending && role === "speaker") {
        sync.publish(pending);
        pending = null;
      }
    } catch {
      if (id === sessionNumber) el("sync-status").textContent = "同步连接不可用。可在当前设备继续演讲。";
    }
  }

  window.addEventListener("message", event => {
    if (!selected || event.source !== frame.contentWindow || event.origin !== location.origin) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "talk-ready") {
      frameReady = true;
      sendFrame("talk-init");
      frame.focus({preventScroll: true});
    } else if (msg.type === "talk-home") {
      home(false);
    } else if (msg.type === "talk-change" && selected === "speaker") {
      const state = stateFrom(msg);
      if (!state || (state.k === lastState.k && state.f === lastState.f)) return;
      lastState = state;
      if (sync) sync.publish(state);
      else pending = state;
    }
  });

  el("login-form").addEventListener("submit", async event => {
    event.preventDefault();
    if (formBusy) return;
    formBusy = true;
    labels();
    try {
      if (!unlocked) unlocked = await decryptDeck(password.value);
      password.value = "";
      feedback("");
      const role = document.querySelector('input[name="role"]:checked').value;
      void openRoom(role);
    } catch (error) {
      feedback(error instanceof Error ? error.message : "无法载入演讲，请重试。", true);
      if (error.name === "PasswordError") {
        password.focus();
        password.select();
      }
    } finally {
      formBusy = false;
      labels();
    }
  });
  document.querySelectorAll('input[name="role"]').forEach(input => input.addEventListener("change", labels));
  el("home").onclick = () => home(false);
  el("lock").onclick = el("home-lock").onclick = () => home(true);
  el("reveal").onclick = () => {
    const visible = password.type === "password";
    password.type = visible ? "text" : "password";
    el("reveal").textContent = visible ? "隐藏" : "显示";
    el("reveal").setAttribute("aria-label", visible ? "隐藏密码" : "显示密码");
    el("reveal").setAttribute("aria-pressed", String(visible));
  };
  el("fullscreen").onclick = async () => {
    try {
      if (document.fullscreenElement || document.webkitFullscreenElement) {
        await (document.exitFullscreen || document.webkitExitFullscreen)?.call(document);
      } else {
        await (document.documentElement.requestFullscreen || document.documentElement.webkitRequestFullscreen)?.call(document.documentElement);
      }
    } catch {}
    el("room-tools").open = false;
  };
  // A history traversal from the browser cache should return to the locked home.
  addEventListener("pagehide", () => { if (unlocked) home(true); });
  labels();
})();
