// Fixed child, no command execution or workspace writes. The actual kernel cwd
// and inherited descriptor must both be the exact committed directory object.
import { fstatSync, statSync } from 'node:fs';
import { expectedAnswer } from './protocol.mjs';
function main([device,inode,brief,...extra]){
  if(extra.length||process.platform!=='linux'||process.getuid()===0) throw Error('Invalid cooperative child');
  const same=s=>s.isDirectory()&&String(s.dev)===device&&String(s.ino)===inode;
  if(!same(fstatSync(3,{bigint:true}))||!same(statSync('.',{bigint:true}))) throw Error('Different workspace');
  console.log(JSON.stringify({device,inode,answer:expectedAnswer(brief)}));
}
try{main(process.argv.slice(2));}catch{process.exitCode=1;}
