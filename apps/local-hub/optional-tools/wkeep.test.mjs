import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdir,mkdtemp,readdir,rm,stat} from 'node:fs/promises';
import {homedir,tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import pins from './pins.json' with {type:'json'};
import {inspectThreeOptionalTools,project} from './probe.mjs';

const cli=fileURLToPath(new URL('./cli.mjs',import.meta.url)),empty={state:'unknown',reason:'not-configured'};
const run=args=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:20000});
const wire={schema:'workspace-lifecycle.cli.v1',version:'0.1.0-stage.3',command:'status',status:'available',
  apply_available:false,mutated:false,platforms:{linux:'inspection-only',windows:'isolated-native-evidence',macos:'not-tested'}};
const projected={state:'observed',inspectionCapability:'available',applyAvailable:false};

test('explicit v2 opt-in preserves the exact v1 report; an omitted installation is not an observation',async()=>{
  assert.deepEqual(JSON.parse(run([]).stdout),{schema:'hub.optional-tools.local.v1',pscope:empty,nbeat:empty});
  assert.deepEqual(JSON.parse(run(['--all-tools']).stdout),{schema:'hub.optional-tools.local.v2',pscope:empty,nbeat:empty,wkeep:empty});
  assert.deepEqual((await inspectThreeOptionalTools({wkeepDir:'not-an-absolute-dir'})).wkeep,{state:'unknown',reason:'invalid-directory'});
  for(const args of [['--all-tools','--all-tools'],['--wkeep-dir','a','--wkeep-dir','b'],['--work-id','nope'],['--apply']]){
    const r=run(args);assert.equal(r.status,2);assert.equal(r.stdout,'');
  }
});
test('strict public projection cannot report an enrolled/running workspace, modify or offer a raw file path',()=>{
  assert.deepEqual(project('wkeep',wire),projected);
  for(const patch of [{schema:'other'},{version:'0.1.0-stage.4'},{command:'cleanup'},{status:'unresolved'},
    {apply_available:true},{mutated:true},{work_id:'sample'},{platforms:{...wire.platforms,extra:'/private'}},
    {platforms:{...wire.platforms,linux:'write-capable'}}]){
    assert.equal(project('wkeep',{...wire,...patch}),null);
  }
  const {mutated,...incomplete}=wire;assert.equal(project('wkeep',incomplete),null);
});
test('real packaged Wkeep + pScope + nbeat: same existing original-file runner, no workspace state or files created',
 {skip:!process.env.HUB_TEST_PINNED_CLI_DIR||process.platform!=='linux'},async t=>{
  const base=process.env.HUB_TEST_PINNED_CLI_DIR,dir=join(base,'wkeep'),file=join(dir,'wkeep');
  const selected=await mkdtemp(join(process.env.HUB_TEST_PRIVATE_TMPDIR||homedir(),'hub-wkeep-selected-'));
  t.after(()=>rm(selected,{recursive:true,force:true}));
  const before=await readdir(dir),st=await stat(file,{bigint:true});
  const r=run(['--wkeep-dir',dir,'--pscope-dir',join(base,'pscope'),'--nbeat-dir',join(base,'nbeat'),'--capacity-dir',selected]);assert.equal(r.status,0);assert.equal(r.stderr,'');
  const o=JSON.parse(r.stdout);assert.equal(o.schema,'hub.optional-tools.local.v2');
  assert.equal(o.pscope.gate,'not-configured');assert.equal(o.nbeat.capacityState,'fresh');
  const pin=pins.wkeep;assert.deepEqual(o.wkeep,{...projected,build:{packageId:pin.packageId,sourceRevision:pin.revision,binarySha256:pin.targets['linux/'+process.arch]}});
  assert.equal(r.stdout.includes(base),false);assert.equal(r.stdout.includes(selected),false);
  assert.deepEqual(await readdir(dir),before);assert.deepEqual(await readdir(selected),[]);
  const after=await stat(file,{bigint:true});assert.equal(after.ino,st.ino);assert.equal(after.mtimeNs,st.mtimeNs);
});
test('missing one tool leaves its own state unknown, not the state of the other products',{skip:process.platform!=='linux'},async t=>{
  const path=await mkdtemp(join(process.env.HUB_TEST_PRIVATE_TMPDIR||homedir(),'hub-wkeep-no-bin-'));t.after(()=>rm(path,{recursive:true,force:true}));
  await mkdir(join(path,'no-exe'));
  const r=await inspectThreeOptionalTools({wkeepDir:join(path,'no-exe')});assert.deepEqual(r.wkeep,{state:'unknown',reason:'not-found'});assert.deepEqual(r.pscope,empty);assert.deepEqual(r.nbeat,empty);
});
test('Wkeep on an unimplemented host never reports an observed Linux capability',{skip:process.platform==='linux'},async()=>{
  const r=await inspectThreeOptionalTools({wkeepDir:tmpdir()});assert.deepEqual(r.wkeep,{state:'unknown',reason:'unsupported-platform'});assert.deepEqual(r.pscope,empty);
});
