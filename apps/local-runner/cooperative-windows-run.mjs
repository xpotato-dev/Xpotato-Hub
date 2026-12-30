import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { fields } from './protocol.mjs';
import { sameCooperativePhysical } from './cooperative-workspace.mjs';
import { localPath } from './workspace-paths.mjs';
// Explicitly pinned helper holds the actual NTFS handle. Its input is one
// local permission from the already authorized client, not independent authority.
export async function holdWindowsArithmetic(held){
  if(process.platform!=='win32'||!held.helper) throw Error('Windows helper unavailable');
  held.check();
  const child=spawn(held.helper,held.args,{windowsHide:true,shell:false,stdio:['pipe','pipe','ignore'],
    env:{USERPROFILE:localPath(homedir()),SystemRoot:localPath(process.env.SystemRoot)}});
  let buffer='',count=0,ready,reply,failed=false,closed=false,requested=false;
  let readyOk,readyBad,done;
  const waiting=new Promise((ok,bad)=>{readyOk=ok;readyBad=bad;});
  const finished=new Promise(ok=>{done=ok;});
  const reject=()=>{failed=true;readyBad(Error('Windows held-child proof unavailable'));if(!closed)child.kill();};
  const timer=setTimeout(reject,15000);
  child.on('error',reject);
  child.stdin.on('error',reject);
  child.stdout.on('data',b=>{
    try{
      count+=b.length;if(count>8192)throw Error('Oversized helper reply');
      buffer+=b.toString('utf8');
      for(;;){
        const sep=buffer.indexOf('\n');if(sep===-1)break;
        const record=JSON.parse(buffer.slice(0,sep));buffer=buffer.slice(sep+1);
        if(!ready){
          fields(record,['phase','physical']);
          if(record.phase!=='ready'||!sameCooperativePhysical(record.physical,held.physical)) throw Error('Different ready object');
          ready=record;clearTimeout(timer);readyOk();
        }else{
          fields(record,['phase','physical','answer']);
          if(!requested||reply||record.phase!=='completed'||!Number.isSafeInteger(record.answer)||!sameCooperativePhysical(record.physical,held.physical)) throw Error('Unexpected reply');
          reply=record;
        }
      }
    }catch{reject();}
  });
  child.on('close',code=>{
    closed=true;clearTimeout(timer);
    if(!ready)readyBad(Error('Helper exited'));
    done(code===0&&!failed&&buffer.trim()===''&&reply?reply:null);
  });
  try{await waiting;}catch(e){await finished;throw e;}
  const check=()=>{
    if(closed||failed||child.exitCode!==null||!ready)throw Error('Held child unavailable');
    held.check();
  };
  return {
    check,
    async launch(startedAt,addends){
      check();if(requested||!Number.isSafeInteger(startedAt)||startedAt<=0)throw Error('Missing start acknowledgement');
      requested=true;
      child.stdin.end(JSON.stringify({started_at:startedAt,addends}));
      const limit=setTimeout(reject,10000);
      try{return await finished;}finally{clearTimeout(limit);}
    },
    async close(){
      if(!closed){
        if(!requested) child.stdin.end();
        const limit=setTimeout(()=>{if(!closed)child.kill();},2000);
        await finished;clearTimeout(limit);
      }
    }};
}
