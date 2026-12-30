import { constants,openSync,closeSync,fstatSync,lstatSync,readdirSync,statSync,realpathSync } from 'node:fs';
import { relative,join,isAbsolute,sep,dirname } from 'node:path';
import { createHeldGitPreflight } from './git-preflight.mjs';

const id=s=>[String(s.dev),String(s.ino)].join(':');
const privateEntry=s=>s.uid===BigInt(process.getuid())&&(s.mode&0o022n)===0n;
const dir=s=>s.isDirectory()&&privateEntry(s);
const denied=()=>{throw Error('Unproved detached cooperative Git checkout');};
// This intentionally accepts only small, ordinary standalone Git metadata,
// no pointers/linked worktrees, external objects, symlinks, filters or remotes.
function boundedTree(anchor){
  let count=0,bytes=0n;
  function visit(path,relativeName){
    if(++count>4096||relativeName.length>4096)denied();
    const s=lstatSync(path,{bigint:true});
    if(!privateEntry(s))denied();
    const name=relativeName.split('/').at(-1);
    if(relativeName.endsWith('/.git')||relativeName==='.gitmodules'||name==='.gitattributes'||
      ['.git/objects/info/alternates','.git/objects/info/http-alternates','.git/commondir','.git/gitdir','.git/config.worktree','.git/info/attributes'].includes(relativeName))denied();
    if(s.isDirectory()){
      for(const child of readdirSync(path)){
        if(/[\x00-\x1f\x7f]/u.test(child))denied();
        visit(join(path,child),relativeName?relativeName+'/'+child:child);
      }
    }else if(s.isFile()&&s.nlink===1n&&s.size<=16n*1024n*1024n){
      bytes+=s.size;if(bytes>64n*1024n*1024n)denied();
    }else denied();
  }
  for(const name of readdirSync(anchor))visit(join(anchor,name),name);
}
export function heldRoute(root,rootFd,gitFd,rootIdentity,gitIdentity){
  if(process.platform!=='linux'||process.getuid()===0||!isAbsolute(root))denied();
  const proc='/proc/'+process.pid+'/fd/';
  const anchor=proc+rootFd,metadata=proc+gitFd;
  const check=()=>{
    const r=fstatSync(rootFd,{bigint:true}),g=fstatSync(gitFd,{bigint:true});
    if(!dir(r)||!dir(g)||id(r)!==rootIdentity||id(g)!==gitIdentity||
      id(lstatSync(root,{bigint:true}))!==rootIdentity||realpathSync.native(root)!==root||
      id(lstatSync(join(anchor,'.git'),{bigint:true}))!==gitIdentity||!dir(lstatSync(join(anchor,'.git'),{bigint:true})))denied();
    boundedTree(anchor);
  };
  const path=p=>{
    const r=relative(root,p);
    if(r==='..'||r.startsWith('..'+sep)||isAbsolute(r))denied();
    return r==='.git'?metadata:r.startsWith('.git'+sep)?join(metadata,r.slice(5)):r?join(anchor,r):anchor;
  };
  check();return {check,path};
}
export function prepareHeldGit(held,config,target){
  if(!config||Object.keys(config).length!==2||typeof config.executable!=='string'||!isAbsolute(config.executable)||
    !config.checkouts||Object.keys(config.checkouts).length!==1||config.checkouts[target.repoId]!==held.path)denied();
  // As in ordinary Git preflight, the local operator explicitly names the fixed
  // executable; no executable or checkout path arrives in the Hub assignment.
  const exe=realpathSync.native(config.executable);
  if(!lstatSync(exe).isFile())denied();
  const root=held.path,rootId=held.physical.device+':'+held.physical.inode;
  const gitFd=openSync('/proc/'+process.pid+'/fd/'+held.fd+'/.git',constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_DIRECTORY);
  try{
    const gitId=id(fstatSync(gitFd,{bigint:true}));
    const route=heldRoute(root,held.fd,gitFd,rootId,gitId);
    return {exe,root,rootId,gitId,gitFd,check:route.check,close:()=>closeSync(gitFd)};
  }catch(e){closeSync(gitFd);throw e;}
}
export async function inspectHeldGit(root,rootId,gitId,exe,repoId,expectedSha){
  if(id(statSync('.',{bigint:true}))!==rootId||id(fstatSync(3,{bigint:true}))!==rootId)denied();
  const route=heldRoute(root,3,4,rootId,gitId);
  const probe=createHeldGitPreflight({executable:exe,checkouts:{[repoId]:root}},route);
  return probe({scope:{repoId},expectedSha});
}
