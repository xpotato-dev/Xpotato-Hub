// This view uses no ambient session cookie, persistent storage, URL credential,
// service worker or external link. Reloading/closing deliberately drops access.
export const readerPage='<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Hub 本人閲覧</title><h1>Hub 本人閲覧</h1><p>このタブで登録済みパスキーを使います。再読み込みするとサインインし直します。</p><button type="button" id="go">パスキーでサインイン</button> <button type="button" id="titles" hidden>許可された課題を表示</button> <button type="button" id="leave" hidden>サインアウト</button><button type="button" id="refresh" hidden>利用できる操作を更新</button><section id="panel" hidden><h2>端末ごとの疎通同意</h2><button type="button" id="choose">対象の端末を確認</button><dl id="details"></dl><button type="button" id="confirm" hidden>表示中の一台にパスキーで同意する</button> <button type="button" id="receipt" hidden>送信済みの受領を照会</button></section><p id="out" role="status"></p><ul id="items"></ul><script src="/owner/login/ui.js" defer></script></html>';
export const readerScript=`(()=>{
 const go=document.querySelector('#go'),titles=document.querySelector('#titles'),leave=document.querySelector('#leave'),out=document.querySelector('#out'),items=document.querySelector('#items');
 const dec=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
 const enc=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
 const token=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s);
 let session,attempt,dead=false,wait,epoch=0;
 const current=n=>!dead&&n===epoch;
 function clear(){resetProbe();refresh.hidden=true;panel.hidden=true;session=undefined;attempt=undefined;epoch++;titles.hidden=true;leave.hidden=true;items.replaceChildren();}
 addEventListener('pagehide',()=>{dead=true;clear();clearTimeout(wait);});
 addEventListener('pageshow',e=>{if(e.persisted)location.reload();});
 async function call(path,method,body,proof){
   const only=method==='GET'?['/owner/self','/owner/view/tasks']:method==='POST'?['/owner/login/options','/owner/login/finish','/owner/login/logout','/owner/runner-approval/offer','/owner/runner-approval/options','/owner/runner-approval/assert','/owner/runner-approval/receipt']:[];
   if(!only.includes(path))throw Error();
   const headers={};if(body!==undefined)headers['content-type']='application/json';if(proof)headers.Authorization='Bearer '+proof;
   return fetch(path,{method,credentials:'omit',mode:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'same-origin',headers,
     ...(body===undefined?{}:{body:JSON.stringify(body)})});
 }
 function hold(ms){
   if(dead)return;go.disabled=true;out.textContent='もう一度サインインできるまで、あと最大'+Math.ceil(ms/1000)+'秒です。';
   wait=setTimeout(()=>{if(!dead){go.disabled=false;out.textContent='パスキーでサインインできます。';}},ms);
 }
 go.addEventListener('click',async()=>{
   if(go.disabled||dead)return;clear();const n=epoch;go.disabled=true;let until=0;
   try{
     const res=await call('/owner/login/options','POST',{});if(!current(n))return;
     if(res.status===409){const s=Number(res.headers.get('retry-after'));hold((Number.isInteger(s)&&s>=1&&s<=120?s:120)*1000);return;}
     if(!res.ok)throw Error();const b=await res.json();if(!current(n)||!token(b.attemptProof))throw Error();
     attempt=b.attemptProof;until=performance.now()+120000;
     const o=b.options,publicKey={...o,challenge:dec(o.challenge),allowCredentials:o.allowCredentials.map(k=>({...k,id:dec(k.id)}))};
     const k=await navigator.credentials.get({publicKey});if(!current(n))return;if(!k)throw Error();
     const credential=serialize(k);
     const p=attempt;attempt=undefined;until=0;const r=await call('/owner/login/finish','POST',{browserBinding:b.browserBinding,response:credential},p);
     if(!current(n))return;if(!r.ok)throw Error();const x=await r.json();if(!current(n)||!token(x.sessionProof))throw Error();
     session=x.sessionProof;leave.hidden=false;
     const q=await call('/owner/self','GET',undefined,session);if(!current(n))return;
     if(!q.ok)throw Error();const self=await q.json();if(!current(n))return;
     showSelf(self);out.textContent='サインインしました。';
   }catch{if(current(n)){clear();if(until>performance.now()){hold(Math.ceil(until-performance.now()));}else{go.disabled=false;out.textContent='サインインできませんでした。';}}}
 });
 // The session proof stays in THIS closure. Offer/receipt identifiers are tab-local, not credentials or write authority.
 const refresh=document.querySelector('#refresh'),choose=document.querySelector('#choose'),confirm=document.querySelector('#confirm'),receipt=document.querySelector('#receipt'),panel=document.querySelector('#panel'),details=document.querySelector('#details');
 let g=0,chosen,sent,authenticating,loading=false;
 const prefix='/owner/runner-approval/';
 function resetProbe(){g++;chosen=undefined;sent=undefined;authenticating?.abort();authenticating=undefined;loading=false;choose.disabled=false;confirm.hidden=true;receipt.hidden=true;details.replaceChildren();}
 function showSelf(x){titles.hidden=x.taskTitles!==true;refresh.hidden=typeof x.connectivity!=='boolean';panel.hidden=x.connectivity!==true;if(panel.hidden)resetProbe();}
 async function readJson(path,method,data,proof){const r=await call(path,method,data,proof);if(!r.ok)throw Error();return r.json();}
 function row(k,v){const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=k;
  const parts=String(v).match(/.{1,16}/gu)||[];parts.forEach((v,i)=>{if(i)dd.append(document.createElement('wbr'));dd.append(document.createTextNode(v));});details.append(dt,dd);}
 const validOffer=v=>!!v&&v.confirmation==='target-passkey'&&v.profile==='runner-status-only/v1'&&v.workspaceId==='connectivity-only'&&v.projectId==='none'&&v.repoId==='none'&&
    typeof v.runner==='string'&&v.runner.length>0&&typeof v.fingerprint==='string'&&/^(?:[A-F0-9]{2}:){31}[A-F0-9]{2}$/.test(v.fingerprint)&&
    typeof v.nonce==='string'&&/^[a-f0-9-]{36}$/.test(v.nonce)&&/^[a-f0-9]{64}$/.test(v.packageSha256)&&Number.isSafeInteger(v.expiresAt);
 refresh.addEventListener('click',async()=>{if(!session||dead||authenticating||loading)return;const n=epoch;refresh.disabled=true;
  try{const x=await readJson('/owner/self','GET',undefined,session);if(current(n))showSelf(x);}catch{if(current(n)){clear();go.disabled=false;out.textContent='ログインし直してください。';}}
  finally{refresh.disabled=false;}});
 choose.addEventListener('click',async()=>{if(!session||dead||panel.hidden||loading||authenticating||sent)return;resetProbe();const n=epoch,j=g,s=session;loading=true;choose.disabled=true;
  try{const o=await readJson(prefix+'offer','POST',{},s);if(!current(n)||g!==j)return;if(!validOffer(o))throw Error();
   row('端末',o.runner);row('証明書の指紋',o.fingerprint);row('配布物の SHA-256',o.packageSha256);row('同意の範囲','この端末の疎通確認のみ');row('期限',new Date(o.expiresAt).toLocaleString());
   const b=await readJson(prefix+'options','POST',{nonce:o.nonce},s);if(!current(n)||g!==j)return;
   if(b.options?.userVerification!=='required'||!Array.isArray(b.options.allowCredentials)||Date.now()>=o.expiresAt)throw Error();
   const k=b.options;chosen={nonce:o.nonce,expires:o.expiresAt,options:{...k,challenge:dec(k.challenge),allowCredentials:k.allowCredentials.map(c=>({...c,id:dec(c.id)}))}};
   confirm.hidden=false;confirm.disabled=false;out.textContent='表示中の一台だけに同意します。接続結果や作業許可ではありません。';
  }catch{if(current(n)&&g===j){details.replaceChildren();out.textContent='現在の端末と疎通権限を確認できません。署名は求めません。';}}
  finally{if(current(n)&&g===j){choose.disabled=false;loading=false;}}});
 confirm.addEventListener('click',async()=>{if(!session||!chosen||dead||authenticating||loading||sent||panel.hidden)return;
  const c=chosen,n=epoch,j=g,s=session;chosen=undefined;confirm.hidden=true;choose.disabled=true;
  if(Date.now()>=c.expires){choose.disabled=false;out.textContent='期限が切れました。対象を確認し直してください。';return;}
  let signing=true;authenticating=new AbortController();
  try{const k=await navigator.credentials.get({publicKey:c.options,signal:authenticating.signal});
   if(!current(n)||g!==j)return;if(!k)throw Error();const response=serialize(k);sent=c.nonce;signing=false;
   const v=await readJson(prefix+'assert','POST',{nonce:c.nonce,response},s);if(!current(n)||g!==j)return;
   if(v.state!=='connectivity-consent-recorded')throw Error();
   sent=undefined;out.textContent='この一台の疎通同意を記録しました。まだ接続結果ではありません。';details.replaceChildren();
  }catch{if(current(n)&&g===j){out.textContent=signing?'本人確認は完了していません。同意は送信していません。':'送信結果は未確認です。再読み込みせず、このタブで受領を照会してください。';receipt.hidden=signing;}}
  finally{if(current(n)&&g===j){authenticating=undefined;choose.disabled=!!sent;}}});
 receipt.addEventListener('click',async()=>{if(!session||dead||!sent||loading)return;const n=epoch,j=g,lookup=sent;loading=true;receipt.disabled=true;
  try{const v=await readJson(prefix+'receipt','POST',{nonce:lookup},session);if(!current(n)||g!==j)return;
   if(v.state!=='previously-confirmed-connectivity'&&v.state!=='no-confirmed-receipt')throw Error();
   out.textContent=v.state==='previously-confirmed-connectivity'?'受領済みです。疎通の成否は別途確認します。':'現時点で受領はありません。同意は再送していません。';
   sent=undefined;receipt.hidden=true;choose.disabled=false;details.replaceChildren();
  }catch{if(current(n)&&g===j)out.textContent='受領を確認できません。同意は再送していません。';}finally{receipt.disabled=false;loading=false;}});
 function serialize(k){const v=k.response;return {id:k.id,rawId:enc(k.rawId),type:k.type,clientExtensionResults:k.getClientExtensionResults(),response:{
   clientDataJSON:enc(v.clientDataJSON),authenticatorData:enc(v.authenticatorData),signature:enc(v.signature),...(v.userHandle?{userHandle:enc(v.userHandle)}:{})}};}
 titles.addEventListener('click',async()=>{
   if(!session||dead)return;const n=epoch;titles.disabled=true;
   try{const r=await call('/owner/view/tasks','GET',undefined,session);if(!current(n))return;
     if(!r.ok){clear();go.disabled=false;out.textContent='閲覧の有効期限または許可を確認できません。';return;}
     const j=await r.json();if(!current(n))return;items.replaceChildren(...j.tasks.map(t=>{const li=document.createElement('li');li.textContent=t.title;return li;}));
     out.textContent=j.tasks.length?'閲覧できる課題を表示しています。':'閲覧できる課題はありません。';
   }catch{if(current(n)){items.replaceChildren();out.textContent='課題を取得できませんでした。';}}
   finally{titles.disabled=false;}
 });
 leave.addEventListener('click',async()=>{if(!session)return;const old=session;clear();go.disabled=false;out.textContent='このタブの認証情報を破棄しました。';
   try{await call('/owner/login/logout','POST',{},old);}catch{/* A lost response never restores local access. */}});
})();`;
