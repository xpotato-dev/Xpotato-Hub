import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {lstatSync,mkdirSync,readFileSync,readdirSync,realpathSync,writeFileSync} from 'node:fs';
import {dirname,isAbsolute,join,normalize,relative,sep} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {moduleAssets,staticAssets,verifyAddonAssets} from './assets.mjs';
import {privateMetadataKinds} from './privacy-guard.mjs';

const repo=realpathSync.native(fileURLToPath(new URL('../../../',import.meta.url)));
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const spec=JSON.parse(readFileSync(new URL('./artifacts.json',import.meta.url),'utf8'));
const external=p=>{if(!isAbsolute(p)||normalize(p)!==p)throw Error('Use explicit absolute builder paths.');
 const r=relative(repo,p);if(!r||(!isAbsolute(r)&&r!=='..'&&!r.startsWith('..'+sep)))throw Error('Output/input must be outside checkout.');return p;};
const canonical=p=>realpathSync.native(p)===p;
function load(p,digest,size){
 const s=lstatSync(p);
 if(!s.isFile()||s.nlink!==1||!canonical(p)||s.size!==size||size>16*1024*1024)throw Error('Invalid pinned input');
 const b=readFileSync(p);if(b.length!==size||hash(b)!==digest)throw Error('Pinned input mismatch');return b;
}
function tree(root){const files=[];function visit(p){
 if(!lstatSync(p).isDirectory()||!canonical(p))throw Error('Unexpected input placement');
 for(const e of readdirSync(p,{withFileTypes:true})){const child=join(p,e.name);
  if(e.isDirectory())visit(child);else if(e.isFile())files.push(relative(root,child).split(sep).join('/'));
  else throw Error('Unexpected input entry');
 }
 }visit(root);return files.sort();}
function cleanGit(){
 execFileSync('git',['diff','--quiet','HEAD'],{cwd:repo,stdio:'ignore'});
 const rev=execFileSync('git',['rev-parse','--verify','HEAD'],{cwd:repo,encoding:'utf8'}).trim();
 if(!/^[a-f0-9]{40}$/u.test(rev))throw Error('Fixed checkout required');
 return rev;
}
function gitFile(name){return execFileSync('git',['show','HEAD:'+name],{cwd:repo,maxBuffer:16*1024*1024});}
export function buildAddon(inputArg,outputArg){
 verifyAddonAssets();
 const input=external(inputArg),output=external(outputArg);
 if(!canonical(input)||!lstatSync(input).isDirectory()||lstatSync(output,{throwIfNoEntry:false})||!canonical(dirname(output)))throw Error('Use a new output below an existing canonical directory.');
 if(spec.schema!=='hub.addon.artifacts.v1'||!Array.isArray(spec.entries))throw Error('Bad artifact specification');
 const expected=spec.entries.map(x=>x.path).sort();
 if(new Set(expected).size!==expected.length||expected.some(x=>!x.split('/').every(y=>/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(y)&&y!=='.'&&y!=='..'))||
    JSON.stringify(tree(input))!==JSON.stringify(expected))throw Error('Exact staged input tree required');
 const rev=cleanGit(),items=new Map();
 function add(name,bytes,executable=false){
  if(items.has(name)||bytes.length<1||bytes.length>16*1024*1024)throw Error('Invalid output entry');
  if(/\.(?:mjs|ts|md|json|ps1|txt)$|NOTICE$/.test(name)&&privateMetadataKinds(bytes).length)throw Error('Private metadata not allowed in package');
  items.set(name,{bytes,executable});
 }
 for(const name of [...moduleAssets,...staticAssets])add(name,gitFile(name));
 add('addon.mjs',gitFile('scripts/distribution/addon/entry.mjs'));
 add('bootstrap.mjs',gitFile('scripts/distribution/addon/bootstrap.mjs'));
 add('rotation.mjs',gitFile('scripts/distribution/addon/rotation.mjs'));
 add('START-HERE.md',gitFile('scripts/distribution/addon/START-HERE.md'));
 for(const a of spec.entries)add(a.path,load(join(input,a.path),a.sha256,a.size),a.executable);
 for(const key of ['win32-x64','linux-x64']){
  const parent='tools/'+key+'/cooperative/';
  const binaries=spec.entries.filter(x=>x.path.startsWith(parent)&&(x.executable||x.path.endsWith('.exe'))).map(({path,sha256,size})=>({name:path.slice(parent.length),sha256,size}));
  add(parent+'BUILD.json',Buffer.from(JSON.stringify({schema:'hub.addon.cooperative-build.v1',sourceRevision:spec.wkeepRevision,
    target:key,toolchain:'Go 1.26.8',publisherSignature:false,isOfficialRelease:false,binaries},null,2)+'\n'));
 }
 for(const key of ['win32-x64','linux-x64']){const parent='tools/'+key+'/bootstrap/';const binary=spec.entries.find(x=>x.path===parent+(key==='win32-x64'?'hub-local-keygen.exe':'hub-local-keygen'));if(!binary)throw Error('Missing bootstrap helper');add(parent+'BUILD.json',Buffer.from(JSON.stringify({sourceRevision:rev,source:'scripts/distribution/addon/localkeys',goToolchain:'Go 1.26.8',sha256:binary.sha256,isOfficialRelease:false,publisherSignature:false},null,2)+'\n'));}
 add('package.json',Buffer.from(JSON.stringify({name:'xpotato-hub-optional-addon',private:true,type:'module',engines:{node:'24.x'}},null,2)+'\n'));
 const files=[...items].map(([path,{bytes,executable}])=>({path,size:bytes.length,sha256:hash(bytes),executable})).sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
 const manifest={schema:'hub.addon.manifest.v1',stage:'private-unpublished',sourceRevision:rev,files};
 mkdirSync(output);
 for(const [path,{bytes,executable}] of items){const f=join(output,path);mkdirSync(dirname(f),{recursive:true});
  writeFileSync(f,bytes,{flag:'wx',mode:executable?0o755:0o644});}
 writeFileSync(join(output,'manifest.json'),JSON.stringify(manifest,null,2)+'\n',{flag:'wx'});
 return {sourceRevision:rev,files:files.length,bytes:files.reduce((a,b)=>a+b.size,0)};
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
 try{const args=process.argv.slice(2);if(args.length!==2)throw Error('Usage: node --experimental-vm-modules build.mjs <absolute-staged-artifacts> <absolute-new-output>');console.log(JSON.stringify(buildAddon(...args)));}
 catch(e){console.error(e.message);process.exitCode=1;}
}
