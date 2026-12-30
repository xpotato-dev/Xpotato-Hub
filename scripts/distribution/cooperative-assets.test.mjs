import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {posix} from 'node:path';

const repo=new URL('../../',import.meta.url);
const read=path=>readFileSync(new URL(path,repo),'utf8');

test('Default SEA includes the static Runner guard dependency closure, not optional worker commands',()=>{
  // The launcher materializes the explicitly declared default assets; a
  // missing static import breaks even a Viewer that never selects a worker.
  const block=read('scripts/distribution/build.mjs').match(/const assets = \[([\s\S]*?)^\];/m)?.[1];
  assert.ok(block);
  const included=new Set([...block.matchAll(/['"](apps\/local-runner\/[^'"]+)['"]/g)].map(x=>x[1]));
  const visited=new Set();
  function visit(path){
    if(visited.has(path))return;
    visited.add(path);assert.ok(included.has(path),'missing static SEA asset: '+path);
    for(const row of read(path).matchAll(/^\s*(?:import\s+[^;]+?\sfrom\s+|import\s*|export\s+[^;]+?\sfrom\s+)['"](\.{1,2}\/[^'"]+)['"]\s*;?/gm)){
      const child=posix.normalize(posix.join(posix.dirname(path),row[1]));
      if(child.startsWith('apps/local-runner/'))visit(child);
    }
  }
  visit('apps/local-runner/storage.mjs');visit('apps/local-runner/transport.mjs');
  for(const path of ['cooperative-workspace','workspace-paths'])assert.ok(visited.has('apps/local-runner/'+path+'.mjs'));
  for(const name of ['cli','hub','official-codex-read','cooperative-codex-read','cooperative-run','cooperative-git-run'])
    assert.ok(!included.has('apps/local-runner/'+name+'.mjs'),'default Viewer bundled a separate optional CLI');
});
