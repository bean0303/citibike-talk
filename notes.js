// Store each page separately so concurrent edits to different pages are independent.
async function openTalkNotes(key, edition, onNote) {
  const prefix='citibike.notes.'+edition+'.';
  const encoder=new TextEncoder(), decoder=new TextDecoder();
  const records=new Map();
  const writer=crypto.getRandomValues(new Uint32Array(2)).join('-');
  let listener, closed=false;
  const encode=b=>btoa(Array.from(new Uint8Array(b),n=>String.fromCharCode(n)).join(''));
  const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const params=(page,iv)=>({name:'AES-GCM',iv,additionalData:encoder.encode(prefix+page)});
  const newer=(a,b)=>!b || a.time>b.time || (a.time===b.time && a.writer>b.writer);
  async function accept(page,sealed,save=false) {
    if(!Number.isInteger(page)||page<1||page>39||typeof sealed!=='string'||sealed.length>65000)return false;
    const data=decode(sealed);
    const plain=await crypto.subtle.decrypt(params(page,data.slice(0,12)),key,data.slice(12));
    const note=JSON.parse(decoder.decode(plain));
    if(closed||!Number.isSafeInteger(note.time)||typeof note.writer!=='string'||typeof note.text!=='string'||note.text.length>8000)return false;
    if(!newer(note,records.get(page)))return false;
    if(save)localStorage.setItem(prefix+page,sealed);
    note.sealed=sealed;note.revision=note.time+'/'+note.writer;
    records.set(page,note);
    onNote(page,note);
    return true;
  }
  listener=e=>{if(e.key?.startsWith(prefix)&&e.newValue)accept(Number(e.key.slice(prefix.length)),e.newValue).catch(()=>{});};
  addEventListener('storage',listener);
  await Promise.all(Array.from({length:39},async(_,i)=>{
    const sealed=localStorage.getItem(prefix+(i+1));
    if(sealed)await accept(i+1,sealed).catch(()=>{});
  }));
  return {records,accept,close(){closed=true;removeEventListener('storage',listener);records.clear();},
    async save(page,text,revision){
      const current=records.get(page);
      if((current?.revision||'')!==revision)throw Error('本页有新版本，请重新核对后保存。');
      const note={time:Math.max(Date.now(),(current?.time||0)+1),writer,text};
      const iv=crypto.getRandomValues(new Uint8Array(12));
      const encrypted=await crypto.subtle.encrypt(params(page,iv),key,encoder.encode(JSON.stringify(note)));
      const bytes=new Uint8Array(12+encrypted.byteLength);bytes.set(iv);bytes.set(new Uint8Array(encrypted),12);
      const sealed=encode(bytes);
      if(!await accept(page,sealed,true))throw Error('本页有更新，请重试。');
      return sealed;
    }
  };
}
