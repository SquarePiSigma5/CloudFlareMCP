#!/usr/bin/env node
// Build a cloudflare_deploy_worker input from an existing Wrangler build. No credentials are read.
import { readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { prepareWorkerBundle } from '../dist/worker-bundle.js';

const [serverDir, assetDir, scriptName, accountId, output] = process.argv.slice(2);
if (!serverDir || !assetDir || !scriptName || !accountId || !output) {
  throw new Error('Usage: node scripts/build-worker-payload.mjs <server-dir> <assets-dir> <script-name> <account-id> <output.json>');
}
async function walk(dir, prefix='') {
  const files=[];
  for (const f of await readdir(dir,{withFileTypes:true})) {
    if (f.name.startsWith('.') || f.isSymbolicLink()) continue;
    const rel=prefix+f.name;
    if (f.isDirectory()) files.push(...await walk(path.join(dir,f.name),rel+'/'));
    else if (f.isFile()) files.push(rel);
  }
  return files;
}
const config=JSON.parse(await readFile(path.join(serverDir,'wrangler.json'),'utf8'));
const modules=[];
for (const name of await walk(serverDir)) {
  if (!/\.(?:m?js|wasm)$/.test(name)) continue;
  modules.push({name,content_type:name.endsWith('.wasm')?'application/wasm':'application/javascript+module',content_base64:(await readFile(path.join(serverDir,name))).toString('base64')});
}
const types={'.html':'text/html','.css':'text/css','.js':'application/javascript','.json':'application/json','.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.svg':'image/svg+xml','.webp':'image/webp','.ico':'image/x-icon','.woff':'font/woff','.woff2':'font/woff2','.txt':'text/plain','.xml':'application/xml'};
const files=[];
let ignored=[];
try { ignored=(await readFile(path.join(assetDir,'.assetsignore'),'utf8')).split(/\r?\n/).map(s=>s.trim()).filter(s=>s&&!s.startsWith('#')); } catch(e) { if(e.code!=='ENOENT') throw e; }
if(ignored.some(s=>/[*!?\[\]]/.test(s))) throw new Error('Expand non-literal .assetsignore patterns before using this helper.');
for (const name of await walk(assetDir)) {
  if(ignored.some(v=>name===v||name.startsWith(v+'/'))) continue;
  if(name==='_headers'||name==='_redirects') {
    modules.push({name,content_type:'text/plain',content_base64:(await readFile(path.join(assetDir,name))).toString('base64')});
    continue;
  }
  files.push({path:'/'+name,content_type:types[path.extname(name)]??'application/octet-stream',content_base64:(await readFile(path.join(assetDir,name))).toString('base64')});
}
// Preserve the build's bindings. Do not read local .env files, secrets or the user's filesystem.
const bindings=(config.send_email??[]).map(v=>({type:'send_email',...v}));
if (['d1_databases','r2_buckets','kv_namespaces','services'].some(k=>config[k]?.length)) {
  throw new Error('Build has additional bindings: supply their complete Cloudflare metadata explicitly before deployment.');
}
const mainModule=config.main??'index.js';
const bundle=prepareWorkerBundle({mainModule,moduleType:'esm',modules,assets:files});
const payload={script_name:scriptName,account_id:accountId,main_module:mainModule,module_type:'esm',compatibility_date:config.compatibility_date,compatibility_flags:config.compatibility_flags,bindings,modules,assets:{files},confirm:true};
await writeFile(output,JSON.stringify(payload));
console.log(JSON.stringify({output,modules:modules.length,assets:files.length,decoded_bytes:bundle.size}));
