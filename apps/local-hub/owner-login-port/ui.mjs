export const loginPage='<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Hub にサインイン</title><h1>Hub にサインイン</h1><p>登録済みのパスキーで本人確認します。端末の登録や作業の実行は許可しません。</p><button id="go" type="button">パスキーでサインイン</button><p id="out" role="status"></p><script src="/owner/login/ui.js" defer></script></html>';
// This fixed GET is rendered only by a host that mounted the protected approval handler.
export const joinedLoginPage=loginPage.replace('<script src=', '<a hidden id="runner-next" href="/owner/runner-approval">登録待ち端末を確認</a><script src=');
export const loginScript=`
const b=document.querySelector('#go'),out=document.querySelector('#out'),next=document.querySelector('#runner-next');
const dec=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const enc=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
let retired=false,attempt,resumeTimer,blockedUntil=0;
function waitForRetry(until){
 blockedUntil=until;
 const remaining=Math.ceil(until-performance.now());
 if(remaining<=0){blockedUntil=0;b.disabled=false;out.textContent='もう一度サインインできます。';return;}
 b.disabled=true;
 out.textContent='前の本人確認が終わるまで、あと最大'+Math.ceil(remaining/1000)+'秒お待ちください。自動では再試行しません。';
 resumeTimer=setTimeout(()=>{if(!retired)waitForRetry(until);},remaining);
}
addEventListener('pagehide',()=>{retired=true;b.disabled=true;if(next)next.hidden=true;clearTimeout(resumeTimer);attempt?.abort();});
addEventListener('pageshow',e=>{if(e.persisted)location.reload();});
async function submit(path,value,signal) {
 const r=await fetch('/owner/login/'+path,{method:'POST',credentials:'same-origin',cache:'no-store',referrerPolicy:'no-referrer',headers:{'Content-Type':'application/json'},body:JSON.stringify(value),signal});
 if(!r.ok){const e=Error();if(path==='options'&&r.status===409){
   const n=Number(r.headers.get('retry-after'));e.waitMs=Number.isInteger(n)&&n>=1&&n<=120?n*1000:120000;
 }throw e;}return r.status===204?null:r.json();
}
b.addEventListener('click',async()=>{
 if(retired||attempt||blockedUntil)return; attempt=new AbortController();b.disabled=true;if(next)next.hidden=true;const {signal}=attempt;let until=0;
 try{
   if(!navigator.credentials?.get)throw Error();
   const {browserBinding,options}=await submit('options',{},signal);until=performance.now()+120000;
   const publicKey={...options,challenge:dec(options.challenge),allowCredentials:options.allowCredentials.map(c=>({...c,id:dec(c.id)}))};
   const k=await navigator.credentials.get({publicKey,signal});if(retired)return;if(!k)throw Error();
   const v=k.response;const response={id:k.id,rawId:enc(k.rawId),type:k.type,clientExtensionResults:k.getClientExtensionResults(),response:{
     clientDataJSON:enc(v.clientDataJSON),authenticatorData:enc(v.authenticatorData),signature:enc(v.signature),
     ...(v.userHandle?{userHandle:enc(v.userHandle)}:{})}};
   until=0;await submit('finish',{browserBinding,response},signal);
   if(!retired){out.textContent='本人確認ができました。端末の登録はまだ承認していません。';
     if(next)next.hidden=false;}
 }catch(e){if(!retired&&(e?.waitMs||until>performance.now())){waitForRetry(e?.waitMs?performance.now()+e.waitMs:until);}else if(!retired)out.textContent='本人確認を完了できませんでした。自動では再送しません。';}
 finally{if(!retired){attempt=undefined;b.disabled=!!blockedUntil;}}
});`;
