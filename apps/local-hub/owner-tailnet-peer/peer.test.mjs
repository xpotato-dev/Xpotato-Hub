import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer,request} from 'node:https';
import {X509Certificate,createHash} from 'node:crypto';
import {once} from 'node:events';
import {cert,key,host,id,publicKey,assertion} from '../owner-login-port/tls-authenticator.test-helper.mjs';
import {fixture as originalHub,grant as ownerGrant,titles} from '../owner-read-only/scope.test-helper.mjs';
import {mountOwnerReadOnly} from '../owner-read-only/mount.mjs';
import {composePeerGate,tailAddress} from './peer-guard.mjs';
import {parseLocalMetadata} from './windows-localapi.mjs';
import {mountWindowsTailnetReadHost} from './windows-host.mjs';
const frozen=Object.freeze,uid='9007199254740993';
const status={TUN:true,BackendState:'Running',CurrentTailnet:{StableID:'t-protected'},Self:{Online:true,ID:'n-host',DNSName:host+'.',TailscaleIPs:['127.0.0.1']}};
const whoRaw='{"Node":{"StableID":"n-phone","MachineAuthorized":true,"Addresses":["127.0.0.1/32"],"User":'+uid+'},"UserProfile":{"ID":'+uid+'}}';
async function fixture(t){
 const server=createServer({key,cert,minVersion:'TLSv1.3'});server.listen(0,'127.0.0.1');await once(server,'listening');
 const {port}=server.address(),installation=frozen({}),realm=frozen({origin:'https://'+host+':'+port}),ctl=new globalThis.AbortController();
 let current=true,fired=0,seq=[],peer,ss=()=>structuredClone(status),ws=()=>parseLocalMetadata(whoRaw);
 const lease=frozen({server,installation,realm,purpose:'owner.read.direct-tailnet/v1',port,localAddress:'127.0.0.1',
  leafFingerprint256:new X509Certificate(cert).fingerprint256,expiresAt:Date.now()+30000,signal:ctl.signal,
  tailnetId:'t-protected',localNodeId:'n-host',peerNodeId:'n-phone',ownerUserId:uid,current:()=>current});
 const make=(modify={})=>composePeerGate({server,realm,installation,lease,
  // Test-owned trusted IO, NOT the production fixed pipe. Real positive socket is loopback.
  peerAddressAllowed:v=>v==='127.0.0.1',localAPI:{
   status:async sig=>{seq.push('status');return ss(sig);},
   whoIs:async(a,p,sig)=>{seq.push('whois');peer={a,p};return ws(sig);}},
  handler:(_q,r)=>{fired++;r.end('reached');},...modify});
 let gate=make();server.on('request',(q,r)=>gate(q,r));
 const call=(headers={})=>new Promise((ok,no)=>{let clientPort;const q=request({hostname:'127.0.0.1',port,servername:host,ca:cert,rejectUnauthorized:true,
  agent:false,path:'/owner/console',headers:{host:host+':'+port,...headers}},r=>{r.resume();r.on('end',()=>ok({status:r.statusCode,clientPort}));});
 q.on('socket',s=>s.once('secureConnect',()=>{clientPort=s.localPort;}));q.on('error',no);q.end();});
 t.after(async()=>{ctl.abort();server.closeAllConnections();await new Promise(r=>server.close(r));});
 return {call,lease,server,installation,realm,ctl,make,setGate:v=>gate=v,setStatus:v=>ss=v,setWho:v=>ws=v,
   deny:()=>{current=false;},obs:()=>({seq:[...seq],peer,fired}),clear:()=>{seq=[];}};
}
test('real loopback TLS, exact socket source port and immutable IDs; each request checks the daemon again',async t=>{
 const f=await fixture(t),a=await f.call(),b=await f.call();
 assert.equal(a.status,200);assert.equal(b.status,200);assert.deepEqual(f.obs().peer,{a:'127.0.0.1',p:b.clientPort});
 assert.deepEqual(f.obs().seq,['status','whois','status','status','whois','status']);assert.equal(f.obs().fired,2);
 for(const p of ['127.0.0.1','::1','192.168.1.2','0.0.0.0','100.128.0.1'])assert.equal(tailAddress(p),false);
 assert(tailAddress('100.84.5.6'));assert(tailAddress('fd7a:115c:a1e0::1'));
});
test('no forwarded identity, no invalid certificate pin, no worker-controlled selection or wrong installation',async t=>{
 const f=await fixture(t);for(const k of ['forwarded','x-forwarded-for','tailscale-user-login','x-real-ip'])assert.equal((await f.call({[k]:'untrusted'})).status,403);
 assert.equal(f.obs().seq.length,0);f.setGate(f.make({lease:frozen({...f.lease,leafFingerprint256:'00'+f.lease.leafFingerprint256.slice(2)})}));
 assert.equal((await f.call()).status,403);assert.equal(f.obs().seq.length,0);
 for(const overrides of [{installation:frozen({})},{purpose:'runner.activate'},{expiresAt:Date.now()-5},{ownerUserId:42},{peerNodeId:'n-host'}])
  assert.equal(f.make({lease:frozen({...f.lease,...overrides})}),null);
 assert.equal(f.make({peerAddressAllowed:tailAddress}),null);
 assert.equal(mountWindowsTailnetReadHost({server:f.server,installation:f.installation,realm:f.realm,signal:f.ctl.signal},()=>{}),null);
 assert.equal(f.obs().fired,0);
});
test('tailnet/profile mismatch, different user/device, expired/key-disabled machine or wider subnet never reaches the reader',async t=>{
 const f=await fixture(t);
 for(const g of [
  ()=>({...status,TUN:false}),()=>({...status,BackendState:'Stopped'}),()=>({...status,CurrentTailnet:{StableID:'other'}}),
  ()=>({...status,Self:{...status.Self,ID:'other'}}),()=>({...status,Self:{...status.Self,TailscaleIPs:['127.0.0.2']}}),
  ()=>({...status,Self:{...status.Self,KeyExpiry:new Date(Date.now()-50).toISOString()}})]){
  f.setStatus(g);assert.equal((await f.call()).status,403);}
 f.setStatus(()=>status);
 for(const update of [x=>{x.Node.StableID='other';},x=>{x.Node.Tags=['tag:test'];},x=>{x.Node.MachineAuthorized=false;},
   x=>{x.Node.Expired=true;},x=>{x.Node.KeyExpiry='2000-01-01T00:00:00Z';},x=>{x.Node.KeyExpiry='invalid';},
   x=>{x.Node.Addresses=['127.0.0.1/24'];},x=>{x.Node.Sharer=1;},x=>{x.Node.UnsignedPeerAPIOnly=true;},
   x=>{x.UserProfile.ID='9007199254740993';},x=>{x.Node.User={decimal:uid};}]){
  f.setWho(()=>{const x=parseLocalMetadata(whoRaw);update(x);return x;});assert.equal((await f.call()).status,403);}
 // Distinct large user IDs must not round to the same JavaScript Number.
 f.setWho(()=>parseLocalMetadata(whoRaw.replaceAll(uid,'9007199254740992')));assert.equal((await f.call()).status,403);
 assert.equal(f.obs().fired,0);
});
test('scope or daemon state changing during lookup, missing WhoIs, timeout or unavailable LocalAPI: no dispatch',async t=>{
 const f=await fixture(t);let n=0;f.setStatus(()=>++n===2?{...status,BackendState:'Stopped'}:status);assert.equal((await f.call()).status,403);
 f.setStatus(()=>status);f.setWho(()=>{throw Error('test LocalAPI unavailable');});assert.equal((await f.call()).status,403);
 f.setWho(()=>null);assert.equal((await f.call()).status,403);
 f.setWho(signal=>new Promise((_,no)=>signal.addEventListener('abort',()=>no(Error('deadline')),{once:true})));
 assert.equal((await f.call()).status,403);
 f.setWho(()=>{f.deny();return parseLocalMetadata(whoRaw);});assert.equal((await f.call()).status,403);
 assert.equal(f.obs().fired,0);
});

test('the same TLS connection reaches the same reader; a WhoIs match alone reveals no tasks, stale peer denies the existing session',async t=>{
 const f=await fixture(t),src=await originalHub(t),realm=frozen({issuer:'hub-owner',rpID:host,origin:f.realm.origin}),hub=frozen({...src.hub,realm});
 // Existing credential fixture for the ephemeral test origin. No production credentials or registration calls.
 hub.ownerStore.prepare('INSERT INTO owner_passkey_credentials VALUES (?,?,?,?,?,?,?,?)').run('hub-owner',realm.origin,host,id,'v1',publicKey,0,1);
 const ownerId=createHash('sha256').update(JSON.stringify(['pinned-owner/v1','hub-owner',realm.origin,host,id,'v1'])).digest('hex');
 const g=ownerGrant(titles,ownerId),read=mountOwnerReadOnly(hub,{holdReadOnlyInstallation:()=>frozen({...hub,hub,grant:g,
  purpose:'owner-read-console/v1',signal:src.revoke.signal,expiresAt:Date.now()+30000,current:()=>true,release:()=>{}})});
 assert.ok(read);t.after(()=>read.close());f.setGate(f.make({handler:read.handle}));
 const app=async(path,body,proof)=>new Promise((ok,no)=>{const port=f.server.address().port;
  const q=request({hostname:'127.0.0.1',port,servername:host,ca:cert,rejectUnauthorized:true,agent:false,path,
   method:body===undefined?'GET':'POST',headers:{host:host+':'+port,...(body===undefined?{}:{'content-type':'application/json',origin:realm.origin}),
   ...(proof?{authorization:'Bearer '+proof}:{})}},
  r=>{let b='';r.setEncoding('utf8');r.on('data',s=>b+=s);r.on('end',()=>ok({status:r.statusCode,body:b,cookies:r.headers['set-cookie']}));});
  q.on('error',no);q.end(body===undefined?undefined:JSON.stringify(body));});
 assert.equal((await app('/owner/view/tasks')).status,403);
 const begin=await app('/owner/login/options',{});assert.equal(begin.status,200);const ch=JSON.parse(begin.body);
 const done=await app('/owner/login/finish',assertion(ch,1,realm.origin),ch.attemptProof);assert.equal(done.status,200);assert.equal(done.cookies,undefined);
 const token=JSON.parse(done.body).sessionProof,out=await app('/owner/view/tasks',undefined,token);assert.equal(out.status,200);
 assert.deepEqual(JSON.parse(out.body).tasks.map(x=>x.taskId),['read-a']);
 f.setWho(()=>null);assert.equal((await app('/owner/view/tasks',undefined,token)).status,403);assert.equal(await src.hash(),src.before);
});

test('optional daemon booleans distinguish missing or false from malformed or disallowed flags; absent KeyExpiry is valid',async t=>{
 const f=await fixture(t);const flags=['Expired','UnsignedPeerAPIOnly','IsWireGuardOnly','IsJailed'];
 assert.equal((await f.call()).status,200); // no optional flags or expiry in either document
 f.setStatus(()=>({...status,Self:{...status.Self,Expired:false}}));
 f.setWho(()=>{const x=parseLocalMetadata(whoRaw);for(const k of flags)x.Node[k]=false;return x;});assert.equal((await f.call()).status,200);
 for(const bad of [null,'false',0,true]){
  f.setStatus(()=>({...status,Self:{...status.Self,Expired:bad}}));assert.equal((await f.call()).status,403);
 }
 f.setStatus(()=>status);
 for(const flag of flags)for(const bad of [null,'false',0,true]){
  f.setWho(()=>{const x=parseLocalMetadata(whoRaw);x.Node[flag]=bad;return x;});
  assert.equal((await f.call()).status,403);
 }
 assert.equal(f.obs().fired,2);
});
