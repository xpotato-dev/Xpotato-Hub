import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {Agent,request} from 'node:https';
import {connect} from 'node:tls';
import {Duplex} from 'node:stream';
export const host='owner-login.example.test',origin='https://'+host+':49443',base='/owner/login';
const pem=execFileSync('openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-days','1','-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host,'-keyout','-','-out','-'],{encoding:'utf8',stdio:['ignore','pipe','ignore']});
export const key=pem.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/u)[0],cert=pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/u)[0];
// Synthetic, newly generated fixture authenticator. Use the existing product verifier, not an accept stub.
const pair=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),{x,y}=pair.publicKey.export({format:'jwk'});
export const publicKey=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(x,'base64url'),Buffer.from('225820','hex'),Buffer.from(y,'base64url')]);
export const id=Buffer.from('qa-only-credential').toString('base64url');
export function assertion(c,seq=1,fixtureOrigin=origin) {
 const clientData=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:c.options.challenge,origin:fixtureOrigin}));
 const ad=Buffer.concat([createHash('sha256').update(host).digest(),Buffer.alloc(5)]);ad[32]=0x05;ad.writeUInt32BE(seq,33);
 const signature=sign('sha256',Buffer.concat([ad,createHash('sha256').update(clientData).digest()]),pair.privateKey);
 return {browserBinding:c.browserBinding,response:{id,rawId:id,type:'public-key',clientExtensionResults:{},response:{clientDataJSON:clientData.toString('base64url'),authenticatorData:ad.toString('base64url'),signature:signature.toString('base64url')}}};
}
export function memoryTlsClient(t,server,runnerCreds){
 const agent=new Agent({keepAlive:false,maxCachedSessions:0});
 agent.createConnection=opt=>{
  const side=()=>new Duplex({read(){},write(b,_,cb){this.peer.push(b);cb();},final(cb){this.peer.push(null);cb();},destroy(e,cb){this.peer.push(null);cb(e);}});
  const client=side(),peer=side();client.peer=peer;peer.peer=client;server.emit('connection',peer);
  return connect({...opt,socket:client,servername:host,ca:cert,rejectUnauthorized:true,...(runnerCreds??{})});};
 t.after(()=>{agent.destroy();server.close();});
 const call=(p,method='GET',data,headers={})=>new Promise((yes,no)=>{const r=request(origin+p,{method,agent,headers:{...(method==='POST'?{...(!runnerCreds?{origin}:{}),'content-type':'application/json'}:{}),...headers}},s=>{let v='';s.setEncoding('utf8');s.on('data',x=>v+=x);s.on('end',()=>yes({status:s.statusCode,body:v,headers:s.headers,cookies:s.headers['set-cookie']??[]}));});r.on('error',no);r.end(data===undefined?undefined:JSON.stringify(data));});
 return call;
}
