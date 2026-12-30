import { parseArgs } from 'node:util';
import { inspectOptionalTools, inspectThreeOptionalTools } from './probe.mjs';

const usage = 'Usage: node apps/local-hub/optional-tools/cli.mjs [--all-tools] [--windows-native [--nbeat-capacity-preview]] [--wkeep-dir DIR] [--pscope-dir DIR] [--nbeat-dir DIR --capacity-dir DIR]';
let values;
try {
  const options = Object.fromEntries(['pscope-dir','nbeat-dir','capacity-dir','wkeep-dir'].map(key=>[key,{type:'string'}]));
  options['all-tools']={type:'boolean'};options['windows-native']={type:'boolean'}; options['nbeat-capacity-preview']={type:'boolean'};
  const parsed = parseArgs({options,allowPositionals:false,tokens:true});
  const { tokens } = parsed;
  values = parsed.values;
  if (values['windows-native'] && (process.platform!=='win32' || process.arch!=='x64' || !(values['all-tools'] || Object.hasOwn(values,'wkeep-dir')))) throw new Error();
  if (values['nbeat-capacity-preview'] && !(values['windows-native'] && values['all-tools'] && values['nbeat-dir'] && values['capacity-dir'])) throw new Error();
  if (new Set(tokens.map(t=>t.name)).size !== tokens.length || Object.values(values).some(v=>!v) ||
      Object.hasOwn(values,'nbeat-dir') !== Object.hasOwn(values,'capacity-dir')) throw new Error();
} catch { console.error(usage); process.exitCode = 2; }
if (process.exitCode !== 2) try {
  const inputs={pscopeDir:values['pscope-dir'],nbeatDir:values['nbeat-dir'],capacityDir:values['capacity-dir']};
  const result=values['all-tools'] || Object.hasOwn(values,'wkeep-dir')
    ? await inspectThreeOptionalTools({...inputs,wkeepDir:values['wkeep-dir'],windowsNative:values['windows-native']===true,capacityPreview:values['nbeat-capacity-preview']===true})
    : await inspectOptionalTools(inputs);
  console.log(JSON.stringify(result));
} catch { console.error('Optional diagnostics unavailable'); process.exitCode = 1; }
