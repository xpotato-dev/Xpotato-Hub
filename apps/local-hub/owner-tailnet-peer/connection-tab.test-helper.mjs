// Test-only. The TCP connection, TLS/SNI/certificate verification, application, SQLite and signatures are real.
// Only the protected LocalAPI/installation and roles, device identities, credentials and loopback selection are fixtures.
import assert from 'node:assert/strict';
import {X509Certificate} from 'node:crypto';
import {createServer,request} from 'node:https';
import {once} from 'node:events';
import {cert,key,host} from '../owner-login-port/tls-authenticator.test-helper.mjs';
import {attachFixture} from '../owner-read-only/connectivity-scope.test-helper.mjs';
import {composePeerGate} from './peer-guard.mjs';
import {parseLocalMetadata} from './windows-localapi.mjs';
export async function socketTabFixture(t){
 const srv=createServer({key,cert,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'});srv.listen(0,'127.0.0.1');await once(srv,'listening');
 const {port}=srv.address(),fixtureOrigin='https://'+host+':'+port,uid='9007199254740993',local='127.0.0.1';
 const observations=[],client=new Map();let peer=true,alive=true,expireNext=false,delayTo=0,completedExpiryWaits=0;
 const raw='{"Node":{"StableID":"n-fixture-phone","MachineAuthorized":true,"Addresses":["127.0.0.1/32"],"User":'+uid+'},"UserProfile":{"ID":'+uid+'}}';
 t.after(async()=>{alive=false;srv.closeAllConnections();await new Promise(y=>srv.close(y));});
 function mountDirectTls(handler,realm,life){
  assert.strictEqual(this.realm,realm);assert.equal(realm.origin,fixtureOrigin);assert.equal(srv.listenerCount('request'),0);
  const installation=this.installation,lease=Object.freeze({server:srv,installation,realm,purpose:'owner.read.direct-tailnet/v1',signal:life,
   expiresAt:Date.now()+60000,port,localAddress:local,leafFingerprint256:new X509Certificate(cert).fingerprint256,
   tailnetId:'t-fixture',localNodeId:'n-fixture-self',peerNodeId:'n-fixture-phone',ownerUserId:uid,current:()=>alive&&!life.aborted});
  const localAPI={status:async()=>{
    if(delayTo){const t=delayTo;delayTo=0;while(Date.now()<=t)await new Promise(y=>setTimeout(y,Math.max(1,t-Date.now()+1)));completedExpiryWaits++;}
    return {TUN:true,BackendState:'Running',CurrentTailnet:{StableID:'t-fixture'},Self:{ID:'n-fixture-self',Online:true,DNSName:host+'.',TailscaleIPs:[local]}};
   },whoIs:async(ip,port)=>{
    observations.push({ip,port});if(!peer)return null;const meta=parseLocalMetadata(raw);
    if(expireNext){expireNext=false;delayTo=Date.now()+150;meta.Node.KeyExpiry=new Date(delayTo).toISOString();}
    return meta;}};
  const gate=composePeerGate({server:srv,installation,realm,lease,localAPI,peerAddressAllowed:ip=>ip===local,handler});
  assert.equal(typeof gate,'function');srv.on('request',gate);return ()=>{srv.off('request',gate);};
 }
 const x=await attachFixture(t,{fixtureOrigin,mountDirectTls});
 const call=(path,method='GET',payload,headers={})=>new Promise((yes,no)=>{
  let source;const req=request({agent:false,hostname:local,port,servername:host,ca:cert,rejectUnauthorized:true,minVersion:'TLSv1.3',
   method,path,headers:{host:host+':'+port,...(method==='POST'?{origin:fixtureOrigin,'content-type':'application/json'}:{}),...headers}},res=>{
   let body='';res.setEncoding('utf8');res.on('error',no);res.on('data',s=>body+=s);res.on('end',()=>{
    const found=observations.some(v=>v.ip===local&&v.port===source);if(!found){no(Error('LocalAPI did not see the actual TCP tuple'));return;}
    client.set(source,true);yes({body,status:res.statusCode,headers:res.headers,cookies:res.headers['set-cookie']??[]});
   });});
  req.on('socket',s=>s.once('secureConnect',()=>{source=s.localPort;}));
  req.on('error',no);req.end(payload===undefined?undefined:JSON.stringify(payload));
 });
 return {x,call,origin:fixtureOrigin,allowPeer:value=>{peer=value;},expireDuringFinalStatus:()=>{expireNext=true;},expiryWaits:()=>completedExpiryWaits,observed:()=>observations.length,checkedPorts:()=>client.size};
}
