import {runnerAssets} from '../runner/assets.mjs';
import {posix} from 'node:path';
import {readFileSync} from 'node:fs';
import {isBuiltin,stripTypeScriptTypes} from 'node:module';
import vm from 'node:vm';

const runner=runnerAssets.map(x=>'apps/local-runner/'+x);
const extra=[
  'apps/local-runner/hub.mjs','apps/local-runner/storage.mjs','apps/local-runner/schedule.mjs',
  'apps/local-runner/cooperative-run.mjs','apps/local-runner/cooperative-git-run.mjs',
  'apps/local-runner/cooperative-codex-read.mjs','apps/local-runner/official-codex-read.mjs',
  'apps/local-runner/cooperative-arithmetic-child.mjs','apps/local-runner/cooperative-git-child.mjs',
  'apps/local-runner/cooperative-git-windows.mjs','apps/local-runner/cooperative-windows-run.mjs',
  'apps/local-runner/held-git-route.mjs','packages/hub-contracts/work-claim.ts',
  'packages/hub-contracts/research-evidence-summary.mjs',
  'apps/local-hub/optional-tools/cli.mjs','apps/local-hub/optional-tools/probe.mjs',
  'apps/local-hub/optional-tools/windows-native.mjs',
];
export const moduleAssets=[...new Set([...runner,...extra])].sort();
export const staticAssets=['LICENSE','NOTICE','THIRD_PARTY_NOTICES.md','apps/local-hub/optional-tools/pins.json',
  'apps/local-hub/optional-tools/windows-launch.ps1'];
const roots=['apps/local-runner/cli.mjs','apps/local-runner/hub.mjs','apps/local-hub/optional-tools/cli.mjs',
  'apps/local-hub/optional-tools/windows-native.mjs','apps/local-runner/cooperative-run.mjs',
  'apps/local-runner/cooperative-git-run.mjs','apps/local-runner/cooperative-codex-read.mjs',
  'apps/local-runner/cooperative-arithmetic-child.mjs','apps/local-runner/cooperative-git-child.mjs'];
const repo=new URL('../../../',import.meta.url);
export function verifyAddonAssets(){
 // Builder/test only; users do not need the VM-modules flag.
 const pending=[...roots],seen=new Set();
 for(const name of pending){
  if(seen.has(name))continue;seen.add(name);
  if(!moduleAssets.includes(name))throw Error('Missing add-on asset '+name);
  let src=readFileSync(new URL(name,repo),'utf8');
  if(name.endsWith('.ts'))src=stripTypeScriptTypes(src,{mode:'strip'});
  const mod=new vm.SourceTextModule(src,{identifier:name});
  const imports=mod.moduleRequests?.map(x=>x.specifier)??mod.dependencySpecifiers;
  for(const spec of imports){
   if(isBuiltin(spec))continue;
   if(!spec.startsWith('./')&&!spec.startsWith('../'))throw Error('External add-on dependency: '+spec);
   pending.push(posix.normalize(posix.join(posix.dirname(name),spec)));
  }
 }
 if(moduleAssets.some(x=>!seen.has(x)))throw Error('Unused optional add-on source');
}
