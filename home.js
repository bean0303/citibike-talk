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
  let notes=null, expiryTimer;
  const loginKey='citibike.login.v2.'+location.pathname.replace(/index\.html$/,'');
  const viewKey=loginKey+'.view';
  let expires=0, storedLogin=null;
  function lockIfExpired(){
    if(unlocked && Date.now()>=expires)home(true);
  }
  function rememberView(){
    try{sessionStorage.setItem(viewKey,JSON.stringify({role:selected,...lastState}));}catch{}
  }
  function armLogin(result){
    expires=result.expires;
    clearTimeout(expiryTimer);
    expiryTimer=setTimeout(lockIfExpired,Math.max(0,expires-Date.now()));
  }
  function post(message){
    if(frameReady)frame.contentWindow.postMessage(message,location.origin);
  }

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

  async function decryptDeck(secret, cached=null) {
    if (!globalThis.crypto?.subtle || (!globalThis.DecompressionStream && !globalThis.pako?.ungzip)) {
      throw new Error("请用新版 Safari、Chrome、Edge 或 Firefox，通过 HTTPS 打开此页。");
    }
    feedback("正在验证密码…");
    const m = await getManifest();
    const subtle = crypto.subtle;
    let rootBits;
    if(cached){
      if(cached.salt!==m.salt || cached.expires<=Date.now())throw Error('请重新输入密码。');
      rootBits=from64(cached.bits);
    }else{
      const pass=await subtle.importKey('raw',encoder.encode(secret),'PBKDF2',false,['deriveBits']);
      rootBits=new Uint8Array(await subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:from64(m.salt),iterations:m.iterations},pass,256));
    }
    const login=cached||{salt:m.salt,bits:btoa(String.fromCharCode(...rootBits)),expires:Date.now()+3600000};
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
    const noteKey=await subtle.deriveKey(hkdf('notes'),root,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
    if(login.expires<=Date.now()) throw Error('登录已到期，请重新输入密码。');
    if(cached){
      const active=JSON.parse(localStorage.getItem(loginKey)||'null');
      if(!active || active.bits!==cached.bits || active.expires!==cached.expires)throw Error('登录已结束。');
    }else{
      try{localStorage.setItem(loginKey,JSON.stringify(login));}catch{}
    }
    storedLogin=login;
    return {html,keyMaterial,noteKey,edition:m.salt,expires:login.expires};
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
    notes?.close();notes=null;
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
    rememberView();
    if (lock) {
      clearTimeout(expiryTimer);
      try{localStorage.removeItem(loginKey);sessionStorage.removeItem(viewKey);}catch{}
      storedLogin=null;expires=0;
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
    selected = role;rememberView();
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
      if(role==='speaker'){
        const book=await openTalkNotes(unlocked.noteKey,unlocked.edition,(page,note)=>{
          if(id===sessionNumber)post({type:'talk-note',page,text:note.text,revision:note.revision});
        });
        if(id!==sessionNumber){book.close();return;}
        notes=book;
      }
      const handle = await window.createTalkSync({notes,
        keyMaterial, role,
        onState(value) {
          if (id !== sessionNumber) return;
          const state = stateFrom(value);
          if (!state || (state.k === lastState.k && state.f === lastState.f)) return;
          lastState = state;rememberView();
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
      for(const [page,note] of notes?.records||[])post({type:'talk-note',page,text:note.text,revision:note.revision});
      frame.focus({preventScroll: true});
    } else if(msg.type==='talk-save-note' && selected==='speaker'){
      const id=sessionNumber,{page,text,revision}=msg;
      if(!notes || !Number.isInteger(page)||page<1||page>39||typeof text!=='string'||!text.trim()||text.length>8000){
        post({type:'talk-saved',ok:false,message:'暂时无法保存，请稍后重试。'});return;
      }
      notes.save(page,text,revision).then(sealed=>{
        if(id!==sessionNumber)return;
        sync?.publishNote(page,sealed);
        post({type:'talk-saved',ok:true,message:'已保存'});
      }).catch(()=>{if(id===sessionNumber)post({type:'talk-saved',ok:false,message:'保存失败，请检查浏览器存储或重新核对本页。'});});
    } else if (msg.type === "talk-home") {
      home(false);
    } else if (msg.type === "talk-change" && selected === "speaker") {
      const state = stateFrom(msg);
      if (!state || (state.k === lastState.k && state.f === lastState.f)) return;
      lastState = state;rememberView();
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
      if(!unlocked){unlocked=await decryptDeck(password.value);armLogin(unlocked);}
      if(expires<=Date.now()){home(true);return;}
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
  addEventListener('storage',e=>{
    if(e.key===loginKey && unlocked && !e.newValue)home(true);
  });
  addEventListener('pageshow',lockIfExpired);
  document.addEventListener('visibilitychange',lockIfExpired);
  async function restore(){
    try{storedLogin=JSON.parse(localStorage.getItem(loginKey)||'null');}catch{}
    if(!storedLogin)return;
    if(!Number.isFinite(storedLogin.expires)||storedLogin.expires<=Date.now()||storedLogin.expires>Date.now()+3600000){home(true);return;}
    formBusy=true;labels();
    try{
      const cached=storedLogin;
      unlocked=await decryptDeck(null,cached);armLogin(unlocked);
      const view=JSON.parse(sessionStorage.getItem(viewKey)||'null');
      feedback('');
      if(view && ['projector','speaker'].includes(view.role)){
        lastState=stateFrom(view)||initial();
        lastState.resumeAuto=view.role==='speaker' && lastState.k>=20 && lastState.k<=24;
        el('as-'+view.role).checked=true;void openRoom(view.role);
      }
    }catch{home(true);}
    finally{formBusy=false;labels();}
  }
  labels();void restore();
})();
