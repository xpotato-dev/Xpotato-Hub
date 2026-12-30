import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { constants, readFileSync } from 'node:fs';
import { access, lstat, open, realpath, statfs } from 'node:fs/promises';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { promisify } from 'node:util';

const pins = JSON.parse(readFileSync(new URL('./pins.json', import.meta.url), 'utf8'));

const capacityPreviewPin={packageId:'private-ga48bd30f610e.p1',revision:'a48bd30f610e404baf4b96af9b73118c50c93278',targets:{'win32/x64':'5350c1f253ec4ac3bf6406cfb54249688d17956df3aa28a37a3ca27069098f98'}};
const execute = promisify(execFile);
const maxFile = 16 * 1024 * 1024;
const target = process.platform + '/' + process.arch;
const unknown = reason => ({ state: 'unknown', reason });
const validPath = path => typeof path === 'string' && isAbsolute(path) && !path.includes('\0') &&
  (process.platform !== 'win32' || /^[A-Za-z]:[\\/]/u.test(path));
const hex = bytes => createHash('sha256').update(bytes).digest('hex');
const now = () => Math.floor(Date.now() / 1000);

// SHA-256 identifies a known artifact; it is not a grant of execution rights.
// Only the local operator and root are trusted to control this deployment. A
// malicious process acting as that operator can also change Hub itself. This
// diagnostic is not an adversarial same-user integrity or authorization gate.
const linuxFilesystems = new Set([0xef53, 0x58465342, 0x9123683e, 0x01021994, 0x794c7630]);
const localFs = async p => linuxFilesystems.has((await statfs(p)).type >>> 0);
const fail = reason => Object.assign(new Error(reason), {reason});
const fields = (obj, keys) => obj !== null && typeof obj === 'object' && !Array.isArray(obj) &&
  Object.keys(obj).length === keys.length && keys.every(k => Object.hasOwn(obj, k));
const identical = (a, b) => ['dev','ino','size','ctimeNs','mtimeNs','uid','gid','mode'].every(k=>a[k]===b[k]);

async function deployment(dir, filename) {
  if (!validPath(dir) || dir !== resolve(dir)) throw fail('invalid-directory');
  // Walk from root; do not resolve a link/junction into an apparently safe
  // destination. Reject shared-writable ancestors, including sticky /tmp.
  let cur=dir;
  const dirs=[];
  for (;;) { dirs.unshift(cur); const prev=dirname(cur); if (prev === cur) break; cur=prev; }
  const uid=BigInt(process.geteuid());
  for (const entry of [...dirs, join(dir,filename)]) {
    const s=await lstat(entry,{bigint:true});
    const isDir=entry!==join(dir,filename);
    if ((isDir ? !s.isDirectory() : !s.isFile()) || (s.uid!==0n && s.uid!==uid) ||
        (s.mode & 0o022n) !== 0n || !await localFs(entry)) throw fail('untrusted-placement');
    if (!isDir) {
      if (s.size<1n || s.size>BigInt(maxFile) || (s.mode & 0o6000n)!==0n) throw fail('invalid-file');
      return s;
    }
  }
}

async function runOriginal(dir, file, digest, args) {
  const stat=await deployment(dir,file), path=join(dir,file);
  const handle=await open(path,constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    if (!identical(stat,await handle.stat({bigint:true}))) throw fail('placement-changed');
    const bytes=Buffer.alloc(Number(stat.size));
    let at=0;
    while (at<bytes.length) {
      const {bytesRead}=await handle.read(bytes,at,bytes.length-at,at);
      if (!bytesRead) throw fail('placement-changed');
      at+=bytesRead;
    }
    if (hex(bytes)!==digest) throw fail('unrecognized-binary');
    const check=async()=>{
      if (!identical(stat,await handle.stat({bigint:true})) || !identical(stat,await deployment(dir,file)))
        throw fail('placement-changed');
    };
    try { await access(path,constants.X_OK); } catch { throw fail('execution-not-permitted'); }
    await check();
    // Use only the original absolute pathname. Never stage, chmod, unblock or
    // choose another path if native OS execution is refused. Go needs no
    // inherited environment for these two fixed commands on Linux.
    let result;
    try { result=await execute(path,args,{cwd:dir,shell:false,windowsHide:true,env:{},
      encoding:'utf8',maxBuffer:8192,timeout:4000,killSignal:'SIGKILL'}); }
    catch (e) { throw fail(['EACCES','EPERM'].includes(e.code)?'execution-not-permitted':'probe-failed'); }
    await check();
    return result;
  } finally { await handle.close(); }
}

export function project(name, raw, ref, t=now()) {
  if (name === 'wkeep') {
    if (!fields(raw,['schema','version','command','status','apply_available','mutated','platforms']) ||
        raw.schema!=='workspace-lifecycle.cli.v1' || raw.version!=='0.1.0-stage.3' || raw.command!=='status' ||
        raw.status!=='available' || raw.apply_available!==false || raw.mutated!==false ||
        !fields(raw.platforms,['linux','windows','macos']) || raw.platforms.linux!=='inspection-only' ||
        raw.platforms.windows!=='isolated-native-evidence' || raw.platforms.macos!=='not-tested') return null;
    // No per-work-ID is passed or supported in this build. Do not report a workspace or launch authority.
    return {state:'observed',inspectionCapability:'available',applyAvailable:false};
  }
  if (name === 'pscope') {
    if (!fields(raw,['schema','state','effect_available','issuance_available']) ||
        raw.schema!=='permit.status.v1' || raw.state!=='not-configured' ||
        raw.effect_available!==false || raw.issuance_available!==false) return null;
    return {state:'observed',gate:'not-configured',effectAvailable:false,issuanceAvailable:false};
  }
  if (name!=='nbeat' || !fields(raw,['status','observation']) ||
      !['fresh','unknown','stale'].includes(raw.status)) return null;
  const o=raw.observation;
  if (!fields(o,['schema','scope','scope_ref','observed_at','expires_at','available_bytes']) ||
      o.schema!=='endpoint-observation.capacity.v1' || o.scope!=='selected-local' || o.scope_ref!==ref ||
      !Number.isSafeInteger(o.observed_at) || !Number.isSafeInteger(o.expires_at) ||
      o.observed_at<0 || o.expires_at-o.observed_at!==30) return null;
  if(o.available_bytes===null) return unknown('capacity-unavailable');
  if(!Number.isSafeInteger(o.available_bytes)||o.available_bytes<0) return unknown('capacity-unrepresentable');
  // The observer and the independently checked window must BOTH say current.
  if(raw.status!=='fresh' || t<o.observed_at || t>=o.expires_at) return unknown('not-current');
  return {state:'observed',capacityState:'fresh'};
}

async function observe(name, dir, capacityDir, windowsNative=false, capacityPreview=false) {
  if (dir === undefined) return unknown('not-configured');
  if (!validPath(dir)) return unknown('invalid-directory');
  const win=windowsNative && process.platform==='win32' && process.arch==='x64';
  if (name==='wkeep' && process.platform==='win32' && !win) return unknown('unsupported-platform');
  const preview=win && name==='nbeat' && capacityPreview===true;
  const pin=preview?capacityPreviewPin:pins[name], digest=pin.targets[target];
  if (!digest) return unknown('unsupported-platform');
  // Node's POSIX mode bits do not establish a trustworthy Windows ACL, macOS
  // ACL or quarantine policy. Do not try the command to find out.
  if (process.platform!=='linux' && !win) return unknown('execution-policy-unverified');
  if (!win && (process.geteuid()===0 || process.getuid()!==process.geteuid())) return unknown('elevated-process');
  const build={packageId:pin.packageId,sourceRevision:pin.revision,binarySha256:digest};
  let args,scope;
  if (name==='nbeat') {
    if (!validPath(capacityDir) || capacityDir!==resolve(capacityDir)) return unknown('invalid-capacity-directory');
    if (!win) try {
      if ((await realpath(capacityDir))!==capacityDir || !(await lstat(capacityDir)).isDirectory() ||
          !await localFs(capacityDir)) return unknown('invalid-capacity-directory');
    } catch { return unknown('capacity-unavailable'); }
    scope=randomBytes(16).toString('hex');
    args=['--scope-ref',scope,'--ttl','30',capacityDir];
  } else args=name==='wkeep' ? ['status','--json'] : ['status'];
  try {
    const {stdout,stderr}=win ? await (await import('./windows-native.mjs')).windowsRead(name,dir,capacityDir,scope,preview) : await runOriginal(dir,name,digest,args);
    if(stderr) return {...unknown('unexpected-output'),build};
    let raw;
    try { raw=JSON.parse(stdout); } catch { return {...unknown('invalid-report'),build}; }
    return {...(project(name,raw,scope)||unknown('invalid-report')),build};
  } catch(e) { return unknown(e.reason || (e.code==='ENOENT'?'not-found':'unreadable')); }
}
export async function inspectOptionalTools({pscopeDir, nbeatDir, capacityDir}={}) {
  // This is a local diagnostic. Never forward this to authorization or an HTTP handler.
  return {schema:'hub.optional-tools.local.v1',
    pscope:await observe('pscope',pscopeDir), nbeat:await observe('nbeat',nbeatDir,capacityDir)};
}
export async function inspectThreeOptionalTools({pscopeDir,nbeatDir,capacityDir,wkeepDir,windowsNative=false,capacityPreview=false}={}) {
  return {schema:'hub.optional-tools.local.v2',pscope:await observe('pscope',pscopeDir,undefined,windowsNative),
    nbeat:await observe('nbeat',nbeatDir,capacityDir,windowsNative,capacityPreview),wkeep:await observe('wkeep',wkeepDir,undefined,windowsNative)};
}
