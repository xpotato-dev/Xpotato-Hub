import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {readFileSync} from 'node:fs';

const cli=fileURLToPath(new URL('./cli.mjs',import.meta.url));
const root=process.env.HUB_TEST_WINDOWS_CAPACITY_PAIR;
const run=(file,args)=>spawnSync(process.execPath,[file,...args],{encoding:'utf8',timeout:15000});
test('private capacity trial cannot replace the default nbeat build',()=>{
 const p=JSON.parse(readFileSync(new URL('./pins.json',import.meta.url),'utf8'));
 assert.equal(p.nbeat.targets['win32/x64'],'6695c4b64bf76d63e9e1a168ef9b6595a0c291c90e0855c9febce1c1f401bcfe');
 for(const args of [[],['--all-tools'],['--windows-native'],['--all-tools','--windows-native']]){
  const x=run(cli,[...args,'--nbeat-capacity-preview']);assert.equal(x.status,2);assert.equal(x.stdout,'');
 }
});
test('opposite original and trial executables are both rejected, with no fallback',
 {skip:!root||process.platform!=='win32'||process.arch!=='x64'},()=>{
 const local=join(root,'hub-optional-tools','cli.mjs');
 for(const preview of [true,false]){
  const x=run(local,['--all-tools','--windows-native',...(preview?['--nbeat-capacity-preview']:[]),
   '--nbeat-dir',join(root,preview?'nbeat':'nbeat-preview'),'--capacity-dir',join(root,'selected-capacity')]);
  assert.equal(x.status,0);assert.equal(x.stderr,'');const out=JSON.parse(x.stdout);
  assert.deepEqual(out.nbeat,{state:'unknown',reason:'unrecognized-binary'});
  assert.deepEqual(out.wkeep,{state:'unknown',reason:'not-configured'});
 }
});
