import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareWorkerBundle, buildBundleForm, uploadWorkerAssets } from '../dist/worker-bundle.js';
import { registerTools } from '../dist/tools.js';

const account = 'a'.repeat(32);
const b64 = s => Buffer.from(s).toString('base64');
const entry = { mainModule: 'index.js', moduleType: 'esm', script: 'export default {}' };
const asset = { path: '/logo.png', content_type: 'image/png', content_base64: b64('image') };

test('nested modules and binary files retain names, MIME types and bytes in multipart', async () => {
  const binary = Buffer.from([0, 255, 128, 1]);
  const bundle = prepareWorkerBundle({ ...entry, modules: [
    { name: 'ssr/chunk~a.js', content_type: 'application/javascript+module', content_base64: b64('export const x=1') },
    { name: 'wasm/core.wasm', content_type: 'application/wasm', content_base64: binary.toString('base64') },
  ] });
  const form = buildBundleForm({ main_module: 'index.js' }, bundle);
  assert.equal(await form.get('ssr/chunk~a.js').text(), 'export const x=1');
  assert.equal(form.get('wasm/core.wasm').type, 'application/wasm');
  assert.deepEqual(Buffer.from(await form.get('wasm/core.wasm').arrayBuffer()), binary);
  assert.equal(JSON.parse(await form.get('metadata').text()).main_module, 'index.js');
});

test('complete bundle can supply its own entrypoint without script', () => {
  assert.equal(prepareWorkerBundle({ mainModule: 'nested/main.js', moduleType: 'esm', modules: [
    { name: 'nested/main.js', content_type: 'application/javascript+module', content_base64: b64('export default {}') },
  ] }).parts.size, 1);
});

test('rejects traversal, reserved names, duplicate parts, missing entrypoints and invalid base64', () => {
  for (const name of ['../main.js', '/main.js', 'x/../main.js', 'x//main.js', 'metadata', 'x\\main.js']) {
    assert.throws(() => prepareWorkerBundle({ ...entry, mainModule: name }));
  }
  assert.throws(() => prepareWorkerBundle({ ...entry, modules: [{name:'index.js', content_type:'text/plain',content_base64:b64('x')}] }), /Duplicate/);
  assert.throws(() => prepareWorkerBundle({mainModule:'index.js',moduleType:'esm'}), /main_module/);
  for (const content_base64 of ['!!!', 'YQ', 'YQ===', 'YR==']) {
    assert.throws(() => prepareWorkerBundle({...entry,assets:[{...asset,content_base64}]}), /base64/);
  }
});

test('validates complete manifest, MIME types and aggregate limits before remote calls', () => {
  for (const path of ['/../x', '/x/./y', '//x', '/x%2fy', '/x?y', '/x#y']) {
    assert.throws(() => prepareWorkerBundle({...entry,assets:[{...asset,path}]}));
  }
  assert.throws(() => prepareWorkerBundle({...entry,assets:[asset,asset]}), /Duplicate/);
  assert.throws(() => prepareWorkerBundle({...entry,assets:[{...asset,content_type:'image/png\r\nBad: x'}]}), /content_type/);
  assert.throws(() => prepareWorkerBundle({...entry,moduleType:'service_worker',assets:[asset]}), /esm/);
  const large = Buffer.alloc(11 * 1024 * 1024).toString('base64');
  assert.throws(() => prepareWorkerBundle({...entry,assets:[{...asset,content_base64:large},{...asset,path:'/other',content_base64:large}]}), /20 MiB/);
});

test('manifest hashes include content type; identical assets deduplicate without losing paths', () => {
  const a = prepareWorkerBundle({...entry,assets:[asset,{...asset,path:'/other.png'}]});
  assert.equal(Object.keys(a.manifest).length, 2);
  assert.equal(a.assetsByHash.size,1);
  const b = prepareWorkerBundle({...entry,assets:[{...asset,content_type:'text/plain'}]});
  assert.notEqual(a.manifest['/logo.png'].hash,b.manifest['/logo.png'].hash);
  assert.equal(a.manifest['/logo.png'].size,5);
});

test('reuses cached assets, rejects unknown hashes and requires completion JWT', async () => {
  const bundle = prepareWorkerBundle({...entry,assets:[asset]});
  const hash = bundle.manifest['/logo.png'].hash;
  let uploads=0;
  const form = async () => { uploads++; return {result:{}}; };
  assert.equal(await uploadWorkerAssets(account,'site',bundle,{json:async()=>({result:{jwt:'cached',buckets:[]}}),form}),'cached');
  assert.equal(uploads,0);
  await assert.rejects(uploadWorkerAssets(account,'site',bundle,{json:async()=>({result:{jwt:'session',buckets:[['unknown']]}}),form}),/unknown/);
  await assert.rejects(uploadWorkerAssets(account,'site',bundle,{json:async()=>({result:{jwt:'session',buckets:[[hash]]}}),form}),/completion/);
});

// Exercise the actual MCP handler and HTTP pipeline with a mocked Cloudflare API.
async function withDeploy(fn) {
  const oldFetch=globalThis.fetch;
  const oldEnv={...process.env};
  process.env.CLOUDFLARE_API_TOKEN='test-api-token';
  process.env.CLOUDFLARE_WORKERS_DEPLOY_ENABLE='true';
  delete process.env.CLOUDFLARE_WORKER_SECRET_SCRIPT_ALLOWLIST;
  const handlers=new Map();
  registerTools({registerTool:(name,config,handler)=>handlers.set(name,{config,handler})});
  const calls=[];
  globalThis.fetch=async(url,options)=>{
    const path=new URL(url).pathname;
    calls.push({url:String(url),...options});
    let result;
    if(path.endsWith('/assets-upload-session')) {
      const manifest=JSON.parse(options.body).manifest;
      result={jwt:'upload-jwt',buckets:[Object.values(manifest).map(f=>f.hash)]};
    } else if(path.endsWith('/workers/assets/upload')) result={jwt:'completion-jwt'};
    else result={id:'deployed',etag:'v1'};
    return new Response(JSON.stringify({success:true,result}),{status:200,headers:{'content-type':'application/json'}});
  };
  try {
    const {handler}=handlers.get('cloudflare_deploy_worker');
    const args={script_name:'site',account_id:account,main_module:'index.js',module_type:'esm',script:'export default {}',confirm:true,keep_assets:true};
    await fn(handler,args,calls);
  } finally {
    globalThis.fetch=oldFetch;
    for(const k of Object.keys(process.env)) if(!(k in oldEnv)) delete process.env[k];
    Object.assign(process.env,oldEnv);
  }
}

test('MCP deploy uploads assets with session JWT, then attaches completion JWT and all modules', async()=>{
  await withDeploy(async(handler,args,calls)=>{
    const result=await handler({...args,modules:[{name:'ssr/chunk.js',content_type:'application/javascript+module',content_base64:b64('export const x=1')}],assets:{files:[asset],config:{html_handling:'none'}}});
    assert.equal(result.isError,undefined);
    assert.equal(calls.length,3);
    assert.equal(calls[0].headers.Authorization,'Bearer test-api-token');
    assert.equal(calls[1].headers.Authorization,'Bearer upload-jwt');
    assert.equal(new URL(calls[1].url).search,'?base64=true');
    assert.equal(calls[2].headers.Authorization,'Bearer test-api-token');
    const metadata=JSON.parse(await calls[2].body.get('metadata').text());
    assert.deepEqual(metadata.assets,{jwt:'completion-jwt',config:{html_handling:'none'}});
    assert.equal(metadata.keep_assets,undefined);
    assert.ok(calls[2].body.get('ssr/chunk.js'));
    assert.equal(JSON.stringify(result).includes('completion-jwt'),false);
    assert.equal(JSON.stringify(result).includes('upload-jwt'),false);
  });
});

test('code-only deployment preserves assets; gates block all uploads before any network call',async()=>{
  await withDeploy(async(handler,args,calls)=>{
    await handler(args);
    assert.equal(JSON.parse(await calls[0].body.get('metadata').text()).keep_assets,true);
    calls.length=0;
    for (const override of [{confirm:false},{assets:{files:[{...asset,content_base64:'!'}]}}]) {
      assert.equal((await handler({...args,...override})).isError,true);
      assert.equal(calls.length,0);
    }
    process.env.CLOUDFLARE_WORKER_SECRET_SCRIPT_ALLOWLIST='site';
    assert.equal((await handler({...args,assets:{files:[asset]}})).isError,true);
    assert.equal(calls.length,0);
    delete process.env.CLOUDFLARE_WORKER_SECRET_SCRIPT_ALLOWLIST;
    process.env.CLOUDFLARE_WORKERS_DEPLOY_ENABLE='false';
    assert.equal((await handler(args)).isError,true);
    assert.equal(calls.length,0);
  });
});
