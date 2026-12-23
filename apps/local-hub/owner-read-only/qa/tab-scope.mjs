// Opt-in browser QA only. WebKit uses a throwaway context and a software authenticator.
// The interception bridge relays this exact application to TLS with certificate verification;
// it is not a tailnet, a hardware authenticator, iPhone Safari, or a network-deployment test.
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';
import {origin as defaultOrigin,host,base,assertion} from '../../owner-login-port/tls-authenticator.test-helper.mjs';
import {fixture} from '../scope.test-helper.mjs';
const req=createRequire(import.meta.url),{webkit}=req(process.env.QA_PLAYWRIGHT||'playwright');
const realPeer=process.argv.includes('--tcp-peer'),probing=realPeer||process.argv.includes('--connectivity'),a='/owner/runner-approval';
const done=[];const t={after:fn=>done.push(fn)},net=realPeer?await (await import('../../owner-tailnet-peer/connection-tab.test-helper.mjs')).socketTabFixture(t):null;
const x=net?.x??(probing?await (await import('../connectivity-scope.test-helper.mjs')).attachFixture(t):null),f=x?.f??await fixture(t),origin=net?.origin??defaultOrigin;
if(!probing)assert.ok(f.open());const call=net?.call??(probing?x.e.call:f.call()),browser=await webkit.launch({headless:true});
try{
 const ctx=await browser.newContext({serviceWorkers:'block',viewport:{width:390,height:844},isMobile:true,hasTouch:true});
 const page=await ctx.newPage(),errors=[],routes=[],sibling='https://'+host+':49444';let startOptions;let operations=0,lastLost=false,siblingHits=0;
 page.on('pageerror',e=>errors.push(String(e)));
 await page.exposeFunction('qaGet', challenge=>{assert.equal(challenge,startOptions.options.challenge);operations++;return assertion(startOptions,operations,origin).response;});
 let observedOptions=0;await page.exposeFunction('qaFetchConfig',(redirect,credentials,mode)=>{assert.equal(redirect,'error');assert.equal(credentials,'omit');assert.equal(mode,'same-origin');observedOptions++;});
 await page.addInitScript(()=>{
  const forward=globalThis.fetch.bind(globalThis);globalThis.fetch=(path,init)=>{if(typeof path==='string'&&path.startsWith('/owner/runner-approval/')){void globalThis.qaFetchConfig(init.redirect,init.credentials,init.mode);}return forward(path,init);};
  const enc=a=>globalThis.btoa(String.fromCharCode(...new Uint8Array(a))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  const dec=s=>Uint8Array.from(globalThis.atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0)).buffer;
  Object.defineProperty(globalThis.navigator,'credentials',{value:{get:async({publicKey})=>{const r=await globalThis.qaGet(enc(publicKey.challenge));return {
   type:r.type,id:r.id,rawId:dec(r.rawId),getClientExtensionResults:()=>({}),response:Object.fromEntries(Object.entries(r.response).map(([k,v])=>[k,dec(v)]))};}}});
 });
 await ctx.route('**/*',async route=>{
  const rq=route.request(),u=new URL(rq.url()),hdr=await rq.allHeaders();
  if(u.origin===sibling){
    siblingHits++;assert.equal(u.pathname,'/empty');assert.equal(hdr.authorization,undefined);assert.equal(hdr.cookie,undefined);
    routes.push(['sibling',false]);return route.fulfill({status:200,contentType:'text/plain',body:'empty sibling'});
  }
  assert.equal(u.origin,origin);assert.equal(u.search,'');assert.equal(hdr.cookie,undefined);
  const send=Object.fromEntries(Object.entries(hdr).filter(([k])=>['authorization','cookie','origin','sec-fetch-site','content-type'].includes(k)));
  if(rq.method()==='POST')assert.equal(send.origin,origin);
  const raw=rq.postData();const r=await call(u.pathname,rq.method(),raw?JSON.parse(raw):undefined,send);
  assert.deepEqual(r.cookies,[]);if((u.pathname===base+'/options'||u.pathname===a+'/options')&&r.status===200)startOptions=JSON.parse(r.body);
  const headers=Object.fromEntries(Object.entries(r.headers).filter(([k])=>!['connection','keep-alive','transfer-encoding','content-length'].includes(k)));
  routes.push([u.pathname,!!send.authorization]);
  if(probing&&u.pathname===a+'/assert'&&!lastLost&&r.status===200){lastLost=true;return route.abort('failed');}
  await route.fulfill({status:r.status,headers,body:r.body});
 });
 await page.goto(origin+'/owner/console');await page.locator('#go').tap();
 await page.locator('#titles').waitFor({state:'visible',timeout:6000});
 await page.locator('#titles').tap();await page.locator('#items li').waitFor({timeout:5000});
 assert.deepEqual(await page.locator('#items li').allTextContents(),['Title <A> & note']);assert.equal(operations,1);

 if(probing){
  assert.ok(await x.attach(x.candidate()));await page.locator('#refresh').tap();
  // An unavailable source must not trigger an authenticator request or invalidate the reader.
  x.revoke();await page.locator('#choose').tap();await page.getByText('現在の端末と疎通権限を確認できません。署名は求めません。',{exact:true}).waitFor({timeout:5000});
  assert.equal(siblingHits,0);assert.equal(operations,1);assert.deepEqual(x.receipts(),[]);
  x.enable();if(net){net.allowPeer(false);
   const seen=page.waitForResponse(rr=>rr.url().endsWith(a+'/offer')&&rr.status()===403,{timeout:4000});await page.locator('#choose').tap();await seen;
   assert.equal(operations,1);assert.deepEqual(x.receipts(),[]);net.allowPeer(true);
  }const ids=['runner-a','runner-b'],expected=[x.fp,x.other];
  for(let i=0;i<2;i++){
   if(i)x.selectSecond();
   await page.locator('#choose').tap();await page.locator('#confirm').waitFor({state:'visible',timeout:5000});
   const dd=await page.locator('#details dd').allTextContents();assert.equal(dd[0],ids[i]);assert.equal(dd[1],expected[i]);assert.equal(dd[2],'a'.repeat(64));
   assert.equal(operations,i+1);assert.equal(x.receipts().length,i);
   await page.locator('#confirm').tap();
   if(!i){await page.locator('#receipt').waitFor({state:'visible',timeout:5000});assert.deepEqual(x.receipts(),[['runner-a','reg1']]);
    await page.locator('#receipt').tap();await page.getByText('受領済みです。疎通の成否は別途確認します。',{exact:true}).waitFor({timeout:5000});
   }else await page.getByText('この一台の疎通同意を記録しました。まだ接続結果ではありません。',{exact:true}).waitFor({timeout:5000});
   assert.equal(x.receipts().length,i+1);assert.deepEqual(x.states(),['pending','pending']);
  }
  assert.equal(operations,3);assert.equal(x.q.inspect().tasks.length,0);assert.equal(x.q.inspect().gitGrants.length,0);
  assert.equal(routes.filter(([p])=>p===a+'/assert').length,2);assert.equal(routes.filter(([p])=>p===base+'/finish').length,1);
  assert.equal(routes.filter(([p])=>p===a+'/receipt').length,1);assert.ok(observedOptions>=7);
  await page.locator('#titles').tap();assert.deepEqual(await page.locator('#items li').allTextContents(),['Title <A> & note']);
 }
 if(net){net.allowPeer(false);const denied=page.waitForResponse(rr=>rr.url().endsWith('/owner/view/tasks')&&rr.status()===403,{timeout:4000});
  await page.locator('#titles').tap();await denied;await page.getByText('閲覧の有効期限または許可を確認できません。',{exact:true}).waitFor();
  assert.equal(await page.locator('#items li').count(),0);assert.equal(operations,3);assert.deepEqual(x.states(),['pending','pending']);net.allowPeer(true);
 }
 assert.deepEqual(await ctx.cookies(),[]);assert.deepEqual(await page.evaluate(()=>[globalThis.sessionStorage.length,globalThis.localStorage.length,globalThis.document.cookie]),[0,0,'']);
 const sp=await ctx.newPage();await sp.goto(sibling+'/empty');await sp.close();
 await page.reload();assert.ok(await page.locator('#go').isEnabled());assert.ok(await page.locator('#titles').isHidden());
 assert.equal(operations,probing?3:1);
 await page.locator('#go').tap();await page.locator('#leave').waitFor({state:'visible',timeout:6000});
 const logout=page.waitForResponse(r=>r.url().endsWith('/logout')&&r.status()===204,{timeout:4000});
 await page.locator('#leave').tap();await logout;
 assert.equal(siblingHits,1);assert.equal(operations,probing?4:2);assert.equal(f.counter(),operations);assert.deepEqual(errors,[]);
 const proofs=routes.filter(([,v])=>v).map(([p])=>p);assert(proofs.every(p=>[base+'/finish','/owner/self','/owner/view/tasks',base+'/logout',...(probing?['/offer','/options','/assert','/receipt'].map(v=>a+v):[])].includes(p)));
 assert(routes.some(([p,v])=>p==='sibling'&&!v));assert.equal(await f.hash(),f.before);
 console.log(JSON.stringify({engine:browser.version(),...(probing?{signedTargetsBeforeReload:2,loginBeforeReload:1,receivedFor:x.receipts(),runnerStates:x.states(),uncertainSendReceiptRecovered:lastLost,fixedFetchOptionsObserved:observedOptions}:{}),softwareAuthenticatorCalls:operations,ownerCookies:0,browserStorageEntries:0,siblingReceivedOwnerProof:false,restoredAfterReload:false,htmlTitles:1,...(net?{verifiedTcpRequests:net.observed(),clientPorts:net.checkedPorts()}:{}),scope:net?'real WebKit via test relay to native TCP/TLS; protected LocalAPI responses and identities are fixtures':'real browser UI plus certificate-verified in-memory test HTTP transport'}));
}finally{await browser.close();for(const f of done.reverse())await f();}
