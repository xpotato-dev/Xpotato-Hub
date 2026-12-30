import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {readFileSync} from 'node:fs';
import {copyFile,writeFile,mkdtemp,mkdir,readdir,rm,stat} from 'node:fs/promises';
import pins from './pins.json' with {type:'json'};

const win=process.platform==='win32'&&process.arch==='x64';
// QA ONLY: this selects a previously verified, isolated copy of the real diagnostic and packaged tools.
const root=process.env.HUB_TEST_WINDOWS_PACKAGES, local=fileURLToPath(new URL('./cli.mjs',import.meta.url));
const run=(cli,...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:35000});
const read=(cli,...args)=>{const x=run(cli,...args);assert.equal(x.status,0);assert.equal(x.stderr,'');return JSON.parse(x.stdout)};
const unknown={state:'unknown',reason:'not-configured'};
test('v1 and the v2 default stay unchanged; explicit Windows execution is not a v1 option',()=>{
  assert.equal(run(local,'--windows-native').status,2);
  assert.deepEqual(read(local),{schema:'hub.optional-tools.local.v1',pscope:unknown,nbeat:unknown});
  if(!win){assert.equal(run(local,'--all-tools','--windows-native').status,2);return;}
  assert.deepEqual(read(local,'--all-tools','--windows-native'),{schema:'hub.optional-tools.local.v2',pscope:unknown,nbeat:unknown,wkeep:unknown});
});
test('the Windows helper pins only the three actual package digests',()=>{
 const cs=readFileSync(new URL('./HubOptionalRead.cs',import.meta.url),'utf8');
 const pairs=Object.fromEntries([...cs.matchAll(/\{"(pscope|nbeat|wkeep)","([0-9a-f]{64})"\}/gu)].map(m=>[m[1],m[2]]));
 assert.deepEqual(pairs,Object.fromEntries(Object.entries(pins).map(([n,p])=>[n,p.targets['win32/x64']])));
});
test('explicit private Windows placement: original triple, selected directory unmodified; v1 still does not execute',{skip:!root||!win},async()=>{
 const cli=join(root,'hub-optional-tools','cli.mjs'), sel=join(root,'capacity'),tool=n=>join(root,n);
 const opts=['--pscope-dir',tool('pscope'),'--nbeat-dir',tool('nbeat'),'--capacity-dir',sel];
 const prior=await Promise.all(['pscope','nbeat','wkeep'].map(n=>stat(join(tool(n),n+'.exe'),{bigint:true})));
 const before=await readdir(sel),v1=read(cli,...opts),o=read(cli,'--windows-native','--wkeep-dir',tool('wkeep'),...opts);
 assert.equal(v1.pscope.reason,'execution-policy-unverified');assert.equal(v1.nbeat.reason,'execution-policy-unverified');
 assert.equal(o.schema,'hub.optional-tools.local.v2');assert.equal(o.pscope.gate,'not-configured');assert.equal(o.pscope.effectAvailable,false);assert.equal(o.pscope.issuanceAvailable,false);
 assert.equal(o.wkeep.inspectionCapability,'available');assert.equal(o.wkeep.applyAvailable,false);
 assert.equal(o.nbeat.state,'unknown');assert.equal(o.nbeat.reason,'capacity-unavailable');assert.deepEqual(await readdir(sel),before);
 for(const [i,n] of ['pscope','nbeat','wkeep'].entries()){
  assert.deepEqual(o[n].build,{packageId:pins[n].packageId,sourceRevision:pins[n].revision,binarySha256:pins[n].targets['win32/x64']});
  const after=await stat(join(tool(n),n+'.exe'),{bigint:true});assert.equal(prior[i].ino,after.ino);assert.equal(prior[i].mtimeNs,after.mtimeNs);
 }
 assert.equal(JSON.stringify(o).includes(root),false);
});
test('unknown hash, alternate streams, unrelated sidecar, and directory junction cannot be selected',{skip:!root||!win},async t=>{
 const cli=join(root,'hub-optional-tools','cli.mjs'),b=await mkdtemp(join(root,'boundary-'));
 t.after(()=>rm(b,{recursive:true,force:true}));const one=dir=>read(cli,'--windows-native','--wkeep-dir',dir).wkeep;
 const d=join(b,'unknown');await mkdir(d);await writeFile(join(d,'wkeep.exe'),'inert fixture, not a PE');assert.equal(one(d).reason,'unrecognized-binary');
 const zone=join(b,'zone');await mkdir(zone);const marked=join(zone,'wkeep.exe');await copyFile(join(root,'wkeep','wkeep.exe'),marked);
 await writeFile(marked+':Zone.Identifier','[ZoneTransfer]\r\nZoneId=3\r\n');assert.equal(one(zone).reason,'execution-not-permitted');
 assert.match(readFileSync(marked+':Zone.Identifier','utf8'),/ZoneId=3/u);
 const side=join(b,'extra');await mkdir(side);await copyFile(join(root,'wkeep','wkeep.exe'),join(side,'wkeep.exe'));
 await writeFile(join(side,'another-document.txt'),'inert fixture');assert.equal(one(side).reason,'untrusted-placement');
 const link=join(b,'alias');const {symlink}=await import('node:fs/promises');await symlink(join(root,'wkeep'),link,'junction');
 assert.equal(one(link).reason,'untrusted-placement');
 const outside=root.slice(0,2)+'\\';assert.equal(one(outside).state,'unknown');
});
