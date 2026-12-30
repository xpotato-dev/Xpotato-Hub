import { readRecord } from './record.mjs';
const [name,file,...rest]=process.argv.slice(2);
if(!['pscope','nbeat'].includes(name)||!file||rest.length) {
  console.error('Usage: node apps/local-hub/optional-tool-records/cli.mjs pscope|nbeat ABSOLUTE_JSON_FILE');
  process.exitCode=2;
} else {
  try { console.log(JSON.stringify(await readRecord(name,file))); }
  catch { console.error('Record reader unavailable');process.exitCode=1; }
}
