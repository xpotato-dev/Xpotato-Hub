import { createServer } from 'node:https';
import { TLSSocket } from 'node:tls';
const root='/owner/runner-approval';
const page='<!doctype html><html lang="ja"><meta name="viewport" content="width=device-width"><meta charset="utf-8"><title>Runner の登録</title><h1>Runner の登録</h1><p id="label">承認する対象を読み込んでいます。</p><dl></dl><button id="allow" disabled>この端末・用途で一度承認する</button><button id="status" hidden>受付結果を確認する</button><button id="again" hidden>新たに承認する対象を確認する</button><p id="result" role="status"></p><script src="/owner/runner-approval/ui.js" defer></script></html>';
const script=`
const base='/owner/runner-approval',allow=document.querySelector('#allow'),check=document.querySelector('#status'),again=document.querySelector('#again'),label=document.querySelector('#label'),out=document.querySelector('#result');
let n,alive=true,publicKey,attempt;
const dec=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const enc=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');

addEventListener('pagehide',()=>{alive=false;allow.disabled=true;attempt?.abort();});
addEventListener('pageshow',e=>{if(e.persisted)location.reload();});
async function post(path,obj){const r=await fetch(base+path,{method:'POST',credentials:'same-origin',cache:'no-store',referrerPolicy:'no-referrer',headers:{'Content-Type':'application/json'},body:JSON.stringify(obj)});if(!r.ok){const err=Error();if(r.status===503 && (await r.json()).state==='approval-source-unavailable')err.reason='missing-authority';throw err;}return r.json();}
function show(k,v){const a=document.createElement('dt'),b=document.createElement('dd');a.textContent=k;
 // Add wrap opportunities without altering a fingerprint, hash or other long value when copied.
 for(const part of String(v).split(/([!-~]{17,})/u)){
   const chunks=/^[!-~]{17,}$/u.test(part)?part.match(/.{1,16}/gu):[part];
   chunks.forEach((chunk,i)=>{if(i)b.append(document.createElement('wbr'));b.append(document.createTextNode(chunk));});
 }document.querySelector('dl').append(a,b);}
async function lookup(){try{const x=await post('/receipt',{nonce:n});out.textContent=x.state==='previously-confirmed-connectivity'?'この端末の疎通確認への同意は記録済みです。接続状態や作業の許可は示しません。':x.state==='previously-activated'?'この承認は記録されています（現在も有効とは限りません）。':'この承認の受付は確認できません。再送していません。';again.hidden=false;}catch{out.textContent='受付結果を確認できません。再送していません。';}}
async function load(){try{n=sessionStorage.getItem('runner-approval-sent');if(n){check.hidden=false;label.textContent='前回送信した承認の受付結果を確認します。';await lookup();return;}const x=await post('/offer',{});if(!alive)return;n=x.nonce;label.textContent=x.profile==='runner-status-only/v1'?'この端末の疎通確認だけに同意します。作業実行・Git操作・公開は許可しません。':'登録を許す対象を確認してください。ほかの用途や端末は許可しません。';for(const [k,v] of [['端末',x.runner],['Runnerの証明書指紋',x.fingerprint],['許可対象の配布物（SHA-256）',x.packageSha256],['範囲',x.workspaceId+' / '+x.projectId+' / '+x.repoId],['用途',x.profile],['承認期限',new Date(x.expiresAt).toLocaleString()]])show(k,v);
 if(x.confirmation==='target-passkey'){
  const {options}=await post('/options',{nonce:n});if(!alive)return;
  publicKey={...options,challenge:dec(options.challenge),allowCredentials:options.allowCredentials.map(c=>({...c,id:dec(c.id)}))};
 }
 allow.disabled=false;}catch(e){out.textContent=e.reason==='missing-authority'?'この端末を承認できる権限の供給元が設定されていません。登録は変更していません。':'承認対象を確認できません。';}}
allow.addEventListener('click',async()=>{if(!alive||allow.disabled)return;allow.disabled=true;
 let response;
 if(publicKey){
  try{
   attempt=new AbortController();const k=await navigator.credentials.get({publicKey,signal:attempt.signal});if(!alive)return;if(!k)throw Error();
   const v=k.response;response={id:k.id,rawId:enc(k.rawId),type:k.type,clientExtensionResults:k.getClientExtensionResults(),
    response:{clientDataJSON:enc(v.clientDataJSON),authenticatorData:enc(v.authenticatorData),signature:enc(v.signature),...(v.userHandle?{userHandle:enc(v.userHandle)}:{})}};
  }catch{if(alive){out.textContent='本人確認は完了していません。承認は送信していません。';again.hidden=false;}return;}
 }
 try{sessionStorage.setItem('runner-approval-sent',n);check.hidden=false;const x=response ? await post('/assert',{nonce:n,response}) : await post('/confirm',{nonce:n});out.textContent=x.state==='connectivity-consent-recorded'?'この端末の疎通確認への同意を記録しました。まだ接続結果ではありません。':x.state==='activation-committed'?'この端末の登録を承認しました。':'受付は未確認です。';}catch(e){out.textContent=e.reason==='missing-authority'?'この端末を承認する権限の供給元が設定されていません。登録は変更していません。':'受付は未確認です。再送せず、受付結果を確認してください。';}});
check.addEventListener('click',lookup);again.addEventListener('click',()=>{sessionStorage.removeItem('runner-approval-sent');location.reload();});load();
`;
const reply=(res,n,m,x)=>{res.writeHead(n,{'content-type':m,'cache-control':'no-store','referrer-policy':'no-referrer',
 'x-content-type-options':'nosniff','content-security-policy':"default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"});res.end(x);};
const reject=(res,n)=>reply(res,n,'application/json','{"state":"unavailable"}');
async function body(req,limit){let len=0,chunks=[];for await(const chunk of req){len+=chunk.length;if(len>limit)throw Error();chunks.push(chunk);}return new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks));}
// Optional isolated listener factory. Never listens by itself and never falls back to an HTTP Viewer.
// TLS credentials are held by the selected supervisor. The browser must trust the origin independently.
export function createRunnerApprovalHandler(api){
 if(!api||!['authenticate','offer','confirm','lookup'].every(x=>typeof api[x]==='function'))throw TypeError('Explicit protected host required');
 const origin=api.origin,host=new URL(origin).host;
 return async(req,res)=>{
  if(!(req.socket instanceof TLSSocket)||req.socket.encrypted!==true||req.headers.host!==host)return reject(res,403);
  try {
   const p=req.url;
   if(![root,root+'/ui.js',root+'/offer',root+'/confirm',root+'/options',root+'/assert',root+'/receipt'].includes(p))return reject(res,404);
   if(p===root||p===root+'/ui.js'){
    if(req.method!=='GET')return reject(res,405);api.authenticate(req);
    return p===root?reply(res,200,'text/html; charset=utf-8',page):reply(res,200,'text/javascript; charset=utf-8',script);
   }
   if(req.method!=='POST')return reject(res,405);
   const asserting=p===root+'/assert',limit=asserting?24576:160;
   if(req.headers.origin!==origin||(req.headers['sec-fetch-site']&&req.headers['sec-fetch-site']!=='same-origin')||req.headers['content-type']!=='application/json'||Number(req.headers['content-length']??0)>limit)return reject(res,403);
   api.authenticate(req);const raw=await body(req,limit);let value;
   if(p===root+'/offer'){if(raw!=='{}')return reject(res,400);value=api.offer(req);}
   else if(asserting){
    if(req.aborted||req.socket.destroyed||res.destroyed)return;
    let x;try{x=JSON.parse(raw);}catch{return reject(res,400);}
    if(!x || typeof x.nonce!=='string'|| !/^[a-f0-9-]{36}$/u.test(x.nonce) || !x.response ||
       raw!==JSON.stringify({nonce:x.nonce,response:x.response}))return reject(res,400);
    const ctl=new globalThis.AbortController(),close=()=>ctl.abort();res.once('close',close);
    try{value=await api.assertTarget(req,x.nonce,x.response,ctl.signal);}finally{res.off('close',close);}
   }else{
    if(req.aborted||req.socket.destroyed||res.destroyed)return;
    // Only one canonical JSON field. No client-supplied role, runner, scope, fingerprint or package.
    const n=/"nonce":"([a-f0-9-]{36})"/u.exec(raw)?.[1];if(!n||raw!==JSON.stringify({nonce:n}))return reject(res,400);
    if(p===root+'/confirm'){
      const ctl=new globalThis.AbortController(),close=()=>ctl.abort();res.once('close',close);
      try{value=await api.confirm(req,n,ctl.signal);}finally{res.off('close',close);}
    }else if(p===root+'/options')value=api.options(req,n);else value=api.lookup(req,n);
   }
   return reply(res,200,'application/json',JSON.stringify(value));
  }catch(e){if(res.destroyed)return;if(e?.reason==='approval-source-unavailable')return reply(res,503,'application/json','{"state":"approval-source-unavailable"}');if(e?.reason==='outcome-unconfirmed-check-receipt')return reply(res,503,'application/json','{"state":"outcome-unconfirmed-check-receipt"}');return reject(res,403);}
 };
}
export function createRunnerApprovalFrontdoor(api,{key,cert}={}){
 if(!key||!cert)throw TypeError('Held HTTPS server credentials required');
 return createServer({key,cert,minVersion:'TLSv1.3',requestTimeout:10000,headersTimeout:5000,maxHeaderSize:8192},createRunnerApprovalHandler(api));
}
