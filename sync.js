/* 课堂放映位置同步。只接收由房间密钥认证的状态；WebSocket 中传输 MQTT 3.1.1 二进制帧。 */
(() => {
  'use strict';
  const endpoint = 'wss://broker.emqx.io:8084/mqtt';
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const hours = 3600000;
  const stateLifetime = 3 * hours;
  const clockTolerance = 120000;
  const maxPosition = 177; // 39 页 174 条原稿，加 4 个看板演示步骤
  const hex = bytes => [...bytes].map(n => n.toString(16).padStart(2, '0')).join('');
  function concat(...arrays) {
    const joined = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
    let offset = 0;
    for (const a of arrays) { joined.set(a, offset); offset += a.length; }
    return joined;
  }
  function field(text) {
    const b = encoder.encode(text);
    return concat([b.length >> 8, b.length & 255], b);
  }
  function packet(header, ...fields) {
    const body = concat(...fields);
    const prefix = [header];
    let length = body.length;
    do {
      const digit = length % 128;
      length = Math.floor(length / 128);
      prefix.push(digit | (length ? 128 : 0));
    } while (length);
    return concat(prefix, body);
  }
  function position(k, f) {
    return Number.isInteger(k) && k >= 0 && k <= maxPosition && (f === 0 || f === 0.5 || f === 1);
  }
  function newer(a, b) {
    return !b || a[1] > b[1] || (a[1] === b[1] && a[2] > b[2]);
  }

  window.createTalkSync = async ({keyMaterial, role, onState, onStatus, notes}) => {
    if (!['projector', 'speaker'].includes(role) || keyMaterial?.byteLength !== 32) {
      throw Error('放映房间参数有误');
    }
    const master = await crypto.subtle.importKey('raw', keyMaterial, 'HKDF', false, ['deriveBits']);
    const derived = async name => crypto.subtle.deriveBits({
      name:'HKDF', hash:'SHA-256', salt:encoder.encode('CitiBike classroom sync v1'), info:encoder.encode(name)
    }, master, 256);
    const [topicBits, encryptionBits] = await Promise.all([derived('channel'), derived('messages')]);
    const key = await crypto.subtle.importKey('raw', encryptionBits, 'AES-GCM', false, ['encrypt', 'decrypt']);
    const channelId = hex(new Uint8Array(topicBits, 0, 18));
    const topic = 'classroom/v1/' + channelId;
    const topicField = field(topic);
    const aad = encoder.encode(topic);
    const clientId = hex(crypto.getRandomValues(new Uint8Array(8)));
    let socket, local, retryTimer, handshakeTimer, keepalive, announceTimer;
    let closed = false, online = false, tries = 0, awaitingPing = false;
    let last = null, sealed = null, sendQueue = Promise.resolve();
    const replyTimers = new Map();

    function status(text) { if (!closed) onStatus?.(text); }
    async function encrypt(value) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const cipher = await crypto.subtle.encrypt({name:'AES-GCM', iv, additionalData:aad}, key, encoder.encode(JSON.stringify(value)));
      return concat(iv, new Uint8Array(cipher));
    }
    function emit(bytes, via, retain) {
      if (closed) return;
      if (via !== 'broker' && local) {
        try { local.postMessage(bytes); } catch { /* 退出角色时通道可能已关闭。 */ }
      }
      if (via !== 'local' && online && socket?.readyState === WebSocket.OPEN) {
        try { socket.send(packet(retain ? 0x31 : 0x30, topicField, bytes)); } catch { socket.close(); }
      }
    }
    async function ask(via) {
      const bytes = await encrypt(['q', Date.now(), clientId]);
      emit(bytes, via, false);
    }
    async function receive(raw, via) {
      if (closed || !raw || raw.byteLength < 28 || raw.byteLength > 256) return;
      let msg;
      const bytes = new Uint8Array(raw);
      try {
        const plain = await crypto.subtle.decrypt({name:'AES-GCM', iv:bytes.subarray(0,12), additionalData:aad}, key, bytes.subarray(12));
        msg = JSON.parse(decoder.decode(plain));
      } catch { return; }
      if (closed || !Array.isArray(msg) || !Number.isSafeInteger(msg[1]) ||
          typeof msg[2] !== 'string' || !/^[a-f0-9]{16}$/.test(msg[2]) ||
          msg[1] > Date.now() + clockTolerance || msg[1] < Date.now() - stateLifetime) return;
      if (msg[0] === 'q' && msg.length === 3) {
        // 仅最近的演讲者回复追帧请求，避免多个观众同时回复。
        if (msg[2] !== clientId && Math.abs(Date.now() - msg[1]) < clockTolerance &&
            sealed && last[2] === clientId && !replyTimers.has(via)) {
          // 同一通道的同时入场者共享一次回复，稍后入场的设备也能单独追帧。
          replyTimers.set(via, setTimeout(() => {
            replyTimers.delete(via);
            if (sealed && last[2] === clientId && Date.now() - last[1] < stateLifetime) {
              emit(sealed, via, via === 'broker');
            }
          }, 40));
        }
        return;
      }
      if (msg[0] !== 's' || !(msg.length===5 || (msg.length===6 && msg[5]===true)) ||
          !position(msg[3], msg[4]) || !newer(msg, last)) return;
      last = msg; sealed = bytes;
      onState?.({k:msg[3], f:msg[4], paused:msg[5]===true});
    }
    function publish({k, f, paused=false} = {}) {
      if (closed || role !== 'speaker' || !position(k, f) ||
          (last?.[3] === k && last?.[4] === f && (last?.[5]===true)===paused)) return;
      const event = ['s', Math.max(Date.now(), (last?.[1] || 0) + 1), clientId, k, f];
      if(paused)event.push(true);
      last = event; sealed = null;
      sendQueue = sendQueue.then(async () => {
        const bytes = await encrypt(event);
        // 快速滑动时只发末次位置，避免加密完成顺序扰乱当前页。
        if (closed || last !== event) return;
        sealed = bytes; emit(bytes, 'all', true);
      }).catch(() => status('位置发送失败，请再翻动一页'));
    }

    const notePrefix=topic+'/notes/';
    function publishNote(page,sealed) {
      if(!notes || !online || !socket || socket.readyState!==WebSocket.OPEN)return;
      socket.send(packet(0x31,field(notePrefix+page),encoder.encode(sealed)));
    }

    function connect() {
      if (closed) return;
      let ws;
      function retry() {
        if (closed) return;
        status(local ? '跨设备连接中断 · 同一浏览器仍可同步' : '跨设备连接中断 · 正在重连');
        const wait = Math.min(30000, 1100 * 2 ** Math.min(5, tries++));
        retryTimer = setTimeout(connect, wait + Math.random() * 500);
      }
      try { ws = new WebSocket(endpoint, 'mqtt'); } catch { retry(); return; }
      socket = ws; ws.binaryType = 'arraybuffer';
      let subscribed = false, acked = false, buffer = new Uint8Array();
      function clearTimers() { clearTimeout(handshakeTimer); clearInterval(keepalive); clearTimeout(announceTimer); }
      handshakeTimer = setTimeout(() => ws.close(), 12000);
      ws.onopen = () => {
        if (closed || ws !== socket) return;
        // MQTT 3.1.1，Clean Session，45 秒保活。
        ws.send(packet(0x10, field('MQTT'), [4, 2, 0, 45], field('c' + clientId)));
      };
      function process(type, body) {
        if (type === 0x20 && body.length === 2 && !acked && body[1] === 0) {
          acked = true; ws.send(packet(0x82, [0,1], topicField, [0]));
        } else if (type === 0x90 && body.length === 3 && body[0] === 0 && body[1] === 1 &&
                   body[2] === 0 && acked && !subscribed) {
          subscribed = true; online = true; awaitingPing = false; tries = 0;
          clearTimeout(handshakeTimer);
          status('跨设备同步已连接');
          if(notes) ws.send(packet(0x82,[0,2],field(notePrefix+'+'),[0]));
          ask('broker').catch(() => {});
          // 等待 broker 下发保留状态，再补发在离线期间产生的最后一次翻页。
          announceTimer = setTimeout(() => {
            if (sealed && last[2] === clientId && Date.now() - last[1] < stateLifetime) emit(sealed, 'broker', true);
          }, 650);
          keepalive = setInterval(() => {
            if (ws !== socket || ws.readyState !== WebSocket.OPEN) return;
            if (awaitingPing) { ws.close(); return; }
            awaitingPing = true; ws.send(packet(0xc0));
          }, 20000);
        } else if(type===0x90 && body[1]===2 && notes){
          // Allow the broker to deliver retained revisions before restoring locally saved pages.
          setTimeout(()=>{if(!closed && socket===ws && online)for(const [page,note] of notes.records)publishNote(page,note.sealed);},2500);
        } else if((type & 0xfe)===0x30 && notes && body.length>2 && body.length<=66000 &&
            decoder.decode(body.slice(2,2+(body[0]<<8)+body[1])).startsWith(notePrefix)){
          const end=2+(body[0]<<8)+body[1];
          const page=Number(decoder.decode(body.slice(2,end)).slice(notePrefix.length));
          const sealed=decoder.decode(body.slice(end));
          notes.accept(page,sealed,true).then(accepted=>{
            const cached=notes.records.get(page);
            if(!closed && !accepted && cached && cached.sealed!==sealed)publishNote(page,cached.sealed);
          }).catch(()=>{});
        } else if ((type & 0xfe) === 0x30 && subscribed && body.length >= topicField.length + 28 &&
                   topicField.every((b,i) => body[i] === b)) {
          receive(body.subarray(topicField.length), 'broker').catch(() => {});
        } else if (type === 0xd0 && body.length === 0) {
          awaitingPing = false;
        } else if ((type >> 4) !== 3) { ws.close(); }
      }
      ws.onmessage = event => {
        if (ws !== socket || closed || !(event.data instanceof ArrayBuffer) || event.data.byteLength > 262144) return;
        buffer = concat(buffer, new Uint8Array(event.data));
        while (buffer.length >= 2) {
          let n = 0, offset = 1, scale = 1, byte;
          do {
            if (offset >= buffer.length) return;
            if (offset > 4) { ws.close(); return; }
            byte = buffer[offset++]; n += (byte & 127) * scale; scale *= 128;
          } while (byte & 128);
          if (n > 66000) { ws.close(); return; }
          if (buffer.length < offset + n) return;
          process(buffer[0], buffer.subarray(offset, offset+n));
          buffer = buffer.subarray(offset+n);
        }
      };
      ws.onerror = () => { if (!closed && ws === socket) ws.close(); };
      ws.onclose = () => {
        if (socket !== ws) return;
        clearTimers(); online = false; retry();
      };
    }
    try {
      if (typeof BroadcastChannel === 'function') {
        local = new BroadcastChannel('citibike-' + channelId);
        local.onmessage = event => receive(event.data, 'local').catch(() => {});
        ask('local').catch(() => {});
      }
    } catch { local = null; }
    status('正在连接跨设备同步'); connect();
    return {publish, publishNote, close() {
      closed = true; online = false;
      clearInterval(keepalive); clearTimeout(retryTimer); clearTimeout(handshakeTimer); clearTimeout(announceTimer);
      for (const timer of replyTimers.values()) clearTimeout(timer);
      replyTimers.clear();
      try { socket?.close(); } catch {}
      local?.close(); last = null; sealed = null;
    }};
  };
})();
