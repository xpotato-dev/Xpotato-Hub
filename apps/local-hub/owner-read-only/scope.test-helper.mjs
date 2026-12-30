import {createHash} from 'node:crypto';
import {createServer} from 'node:https';
import {DatabaseSync} from 'node:sqlite';
import {readFile,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {localProjectId,writeData} from '../storage/store.mjs';
import {startLocalHubRuntime} from '../local-runtime.mjs';
import {host,origin,key,cert,publicKey,id,memoryTlsClient} from '../owner-login-port/tls-authenticator.test-helper.mjs';
import {mountOwnerReadOnly} from './mount.mjs';

export const lock=Object.freeze, self='owner.self.read',titles='owner.viewer.task-titles.read',pid=localProjectId('QA');
export const ownerIdFor=fixtureOrigin=>createHash('sha256').update(JSON.stringify(['pinned-owner/v1','hub-owner',fixtureOrigin,host,id,'v1'])).digest('hex');
export const ownerId=ownerIdFor(origin);
export const pair=taskId=>lock({projectId:pid,taskId});
export const grant=(scope=titles,who=ownerId)=>lock({scope,ownerId:who,pairs:lock(scope===titles?[pair('read-a'),pair('read-c')]:[])});
const digest=x=>createHash('sha256').update(x).digest('hex');
export async function fixture(t,{unscoped=false,deferRuntime=false,fixtureOrigin=origin}={}){
  // Single current synthetic installation. No repository or production DB is opened.
  const tmp=await mkdtemp(join(tmpdir(),'hub-owner-read-')),dataPath=join(tmp,'tasks.json');
  const stamp=new Date().toISOString(),tasks=['read-a','read-b','read-c'].map((v,i)=>({id:v,project:'QA',title:i===0?'Title <A> & note':'Title '+i,
    status:'未確認',nextAction:'private action',owner:'private name',deadline:null,updatedAt:stamp,verifiedAt:null,
    sourceUrl:null,progressThread:null,progressRef:null,notes:'private notes',completionNote:''}));
  await writeData(dataPath,{schemaVersion:1,revision:1,seededAt:stamp,updatedAt:stamp,sourceNote:'QA',sourceThread:null,history:[],tasks});
  const hash=async()=>digest(await readFile(dataPath)),before=await hash(),ctl=new globalThis.AbortController(),revoke=new globalThis.AbortController();
  const db=new DatabaseSync(join(tmp,'qa-owner.sqlite'));
  db.exec('CREATE TABLE owner_passkey_credentials(issuer TEXT NOT NULL,origin TEXT NOT NULL,rp_id TEXT NOT NULL,credential_id TEXT NOT NULL,version TEXT NOT NULL,public_key BLOB NOT NULL,counter INTEGER NOT NULL,active INTEGER NOT NULL,PRIMARY KEY(issuer,origin,rp_id,credential_id)) STRICT');
  db.prepare('INSERT INTO owner_passkey_credentials VALUES (?,?,?,?,?,?,?,?)').run('hub-owner',fixtureOrigin,host,id,'v1',publicKey,0,1);
  const runtime=deferRuntime?null:await startLocalHubRuntime({dataPath,port:0,signal:ctl.signal,viewerOptions:unscoped?{}:{visibleProjectIds:[pid],visibleTaskIds:[pair('read-a'),pair('read-b')]}});
  const viewer=runtime?.viewer,realm=lock({issuer:'hub-owner',origin:fixtureOrigin,rpID:host}),pin=lock({credentialId:id,version:'v1'});
  let pinned=pin,released=0,held=true,route;
  const hub=lock({viewer,realm,pin,installationHeld:()=>true,installation:lock({}),root:lock({}),ownerStore:db,signal:ctl.signal,readPinnedOwner:()=>pinned});
  // QA-only authority; not a production issuer, signature or deployment proof.
  const select=(g=grant(),override={})=>({holdReadOnlyInstallation(actual){if(actual!==hub)return null;
    return lock({...hub,hub,grant:g,purpose:'owner-read-console/v1',signal:revoke.signal,expiresAt:Date.now()+300000,
      current:()=>held,release:()=>{released++;},...override});}});
  const open=(g=grant(),changes={})=>{route=mountOwnerReadOnly(hub,select(g,changes));return route;};
  const call=()=>memoryTlsClient(t,createServer({key,cert,minVersion:'TLSv1.3'},route.handle));
  const counter=()=>db.prepare('SELECT counter FROM owner_passkey_credentials').get().counter;
  t.after(async()=>{route?.close();ctl.abort();await runtime?.close();db.close();await rm(tmp,{recursive:true,force:true});});
  return {open,call,select,hub,runtime,dataPath,ctl,hash,before,counter,db,release:()=>released,revoke,rotate:()=>{pinned=lock({credentialId:id,version:'v2'});},
    expire:()=>{held=false;}, restore:()=>{held=true;}};
}
