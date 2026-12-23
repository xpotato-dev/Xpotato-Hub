import {execFile} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
const run=promisify(execFile);
// This is an opt-in local Windows x64 read adapter, not a general command runner.
// Never look up executable code through user PATH, cwd, environment, PowerShell profiles or an operator argument.
const windows='C:\\Windows';
const inbox=windows+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const launcher=fileURLToPath(new URL('./windows-launch.ps1',import.meta.url));
const rejected={10:'invalid-directory',11:'untrusted-placement',12:'unrecognized-binary',
  13:'not-found',14:'execution-not-permitted',15:'probe-failed',16:'elevated-process'};
export async function windowsRead(name,dir,capacity,ref,preview=false){
  const args=['-NoLogo','-NoProfile','-NonInteractive','-File',launcher,preview && name==='nbeat' ? 'nbeat-capacity-preview' : name,dir];
  if(name==='nbeat')args.push(capacity,ref);
  try {
    return await run(inbox,args,{shell:false,windowsHide:true,encoding:'utf8',maxBuffer:8192,timeout:12000,
      cwd:windows+'\\System32',env:{SystemRoot:windows,windir:windows,PATHEXT:'.EXE',PSModulePath:windows+'\\System32\\WindowsPowerShell\\v1.0\\Modules',PATH:windows+'\\System32'}});
  }catch(e){throw Object.assign(new Error('Windows read unavailable'),{reason:rejected[e.code]||'execution-policy-unverified'});}
}
