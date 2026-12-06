import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';
import { build } from 'esbuild';
import { createRouter } from '@songloft/plugin-sdk';

const require = createRequire(import.meta.url);
async function compile(path) {
  const result = await build({entryPoints:[path],platform:'node',format:'cjs',bundle:true,write:false,packages:'external',logLevel:'silent'});
  const mod = {exports:{}};
  new Function('module','exports','require',result.outputFiles[0].text)(mod,mod.exports,require);
  return mod.exports;
}
const [{registerConfigHandlers},{registerChatHandlers},{registerAccountHandlers},{ConfigManager}] = await Promise.all([
  compile('src/handlers/config.ts'), compile('src/handlers/chat.ts'),
  compile('src/handlers/account.ts'), compile('src/config/manager.ts'),
]);
function setupStorage() {
  const stored = new Map();
  globalThis.songloft = {
    storage: {get: async k => stored.get(k) ?? null, set: async (k,v) => {stored.set(k,typeof v === 'string'?v:JSON.stringify(v));}},
    plugin: {getNetworkAddresses:async()=>[]},
    log: {info(){},warn(){},error(){}},
  };
  return {stored, config:new ConfigManager()};
}
async function request(router,method,path,body,query='') {
  const res = await router.handle({method,path,query,body:body===undefined?undefined:JSON.stringify(body)});
  return {status:res.statusCode, payload:JSON.parse(res.body)};
}
const MASK='••••••••';
test('real account creation handler does not return raw credentials',async()=>{
  const router=createRouter();
  registerAccountHandlers(router,{createAccount:async()=>({
    id:'a',account:'test@example.invalid',auth_type:'password',login_method:'password',
    password:'secret-password',pass_token:'secret-pass-token',user_id:'1',
    services:{micoapi:{service_token:'secret-service',ssecurity:'secret-ssecurity',expires_at:42}},
    devices:[],last_selected_device_id:'',created_at:'2026-01-01',updated_at:'2026-01-01',
    new_secret:'unrecognized-sensitive-field',
  })},{});
  const result=await request(router,'POST','/accounts',{account:'test@example.invalid'});
  assert.equal(result.payload.data.pass_token,'***');
  for (const secret of ['secret-password','secret-pass-token','secret-service','secret-ssecurity','unrecognized-sensitive-field'])
    assert.equal(JSON.stringify(result.payload).includes(secret),false);
});
test('real GET /config redacts secrets; POST /config keeps unchanged masked credentials',async()=>{
  const {stored,config}=setupStorage();
  stored.set('config',JSON.stringify({
    server_host:'http://localhost:58091',
    external_search_token:'private-external-token',
    external_search_sources:[{id:'sourceA',name:'A',url:'https://example.invalid/music',token:'private-source-token',enabled:true}],
  }));
  stored.set('ai_config',JSON.stringify({
    enabled:false,api_url:'https://example.invalid/v1',api_key:'private-ai-key',
    custom_headers:{'X-Synthetic-Trace':'private-header'},model:'mock',timeout:10,
  }));
  const router=createRouter();
  registerConfigHandlers(router,config,{start:async()=>{},stop(){}},{start(){},stop(){}},{setEnabled(){}},{});
  const get=await request(router,'GET','/config');
  assert.equal(get.payload.data.ai_config.api_key,MASK);
  assert.equal(get.payload.data.ai_config.custom_headers['X-Synthetic-Trace'],MASK);
  assert.equal(get.payload.data.external_search_token,MASK);
  assert.equal(get.payload.data.external_search_sources[0].token,MASK);
  for(const secret of ['private-ai-key','private-header','private-external-token','private-source-token'])
    assert.equal(JSON.stringify(get.payload).includes(secret),false);
  const changed=await request(router,'POST','/config',{
    external_search_token:MASK,
    external_search_sources:[{...get.payload.data.external_search_sources[0],name:'Updated'}],
    ai_config:{api_key:MASK,custom_headers:{'x-synthetic-trace':MASK},model:'changed'},
  });
  assert.equal(changed.payload.success,true,JSON.stringify(changed.payload));
  assert.equal(JSON.parse(stored.get('ai_config')).api_key,'private-ai-key');
  assert.equal(JSON.parse(stored.get('ai_config')).custom_headers['x-synthetic-trace'],'private-header');
  assert.equal(JSON.parse(stored.get('config')).external_search_token,'private-external-token');
  assert.equal(JSON.parse(stored.get('config')).external_search_sources[0].token,'private-source-token');
});
test('real chat GET/PUT /chat/config masks key and headers while retaining stored values',async()=>{
  const {stored,config}=setupStorage();
  stored.set('chat_config:v1',JSON.stringify({
    enabled:false,connection:'independent',
    api_url:'https://example.invalid/v1',api_key:'private-chat-key',
    custom_headers:{'X-Synthetic-Chat':'private-chat-header'},model:'mock',
  }));
  const router=createRouter();
  registerChatHandlers(router,config,{cancelAll:async()=>{},configurationChanged(){}});
  const get=await request(router,'GET','/chat/config');
  assert.equal(get.payload.api_key,MASK);
  assert.equal(get.payload.custom_headers['x-synthetic-chat'],MASK);
  assert.equal(JSON.stringify(get.payload).includes('private-chat-key'),false);
  assert.equal(JSON.stringify(get.payload).includes('private-chat-header'),false);
  const updated=await request(router,'PUT','/chat/config',{...get.payload,model:'test-new'});
  assert.equal(updated.payload.model,'test-new',JSON.stringify(updated.payload));
  assert.equal(updated.payload.api_key,MASK);
  assert.equal(JSON.parse(stored.get('chat_config:v1')).api_key,'private-chat-key');
  assert.equal(JSON.parse(stored.get('chat_config:v1')).custom_headers['x-synthetic-chat'],'private-chat-header');
});
