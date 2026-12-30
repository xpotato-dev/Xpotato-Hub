// QA ONLY. Loaded externally into the Hub CLI subprocess via --require.
// Production code has no test flag, injected transport or fake child. This
// wrapper surrounds the synchronous OS call to the actual pinned Wkeep binary.
const cp = require('node:child_process');
const {syncBuiltinESMExports}=require('node:module');
const {readFileSync,writeFileSync}=require('node:fs');
const assert=require('node:assert/strict');
const real=cp.execFileSync;
const mode=process.env.QA_COOP_BOUNDARY;
const expected=process.env.QA_COOP_BIN;
const proof=process.env.QA_COOP_PROOF;
assert.ok(['before', 'after', 'foreign'].includes(mode));
assert.equal(readFileSync(proof+'/fixture-only','utf8'),'disposable');
cp.execFileSync=function(program,args,options){
  if(program!==expected || args[0]!=='cooperative' || args[1]!=='register') return real(program,args,options);
  if(mode==='before'){
    writeFileSync(proof+'/reached','before');
    process.kill(process.pid,'SIGKILL');
    throw Error('force termination did not occur');
  }
  if(mode==='foreign'){
    const foreign=JSON.parse(real(program,['cooperative','register','--work-id',args[3],'--json'],options));
    assert.equal(foreign.state,'recorded'); assert.equal(foreign.durable_stage,'bound-unresolved');
    writeFileSync(proof+'/reached','foreign');
    return real(program,args,options);
  }
  const bytes=real(program,args,options);
  const issued=JSON.parse(bytes);
  assert.equal(issued.state,'recorded');assert.equal(issued.durable_stage,'bound-unresolved');
  writeFileSync(proof+'/receipt-ignored.json',bytes);
  writeFileSync(proof+'/reached','after');
  process.kill(process.pid,'SIGKILL');
  throw Error('force termination did not occur');
};
syncBuiltinESMExports();
