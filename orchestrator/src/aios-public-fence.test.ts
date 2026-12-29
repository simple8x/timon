import "./test-home.js";
import test from 'node:test';
import assert from 'node:assert/strict';
import { bindAiosBackendLaunch, parseAiosFenceProfile } from './aios-public-fence.js';
const op='a'.repeat(64);
const profile={version:'aios.timon-backend-fence.v1',operation:op,agent:'aios-fenced-'+op.slice(0,24),
  workspace:'/work/public',review:'b'.repeat(64),effect:'c'.repeat(64),shim:'/opt/aios/shim.py',shim_sha256:'d'.repeat(64),
  receiver_config:'/opt/aios/config.json',receiver_state:'/var/lib/aios/receiver',receiver_key:'/var/lib/aios/key',receiver:'receiver',plan:'/opt/aios/plan.json',native_fence_sha256:'e'.repeat(64),timon_commit:'f'.repeat(40),timon_tree:'1'.repeat(40),timon_state:'/var/lib/timon',timon_repo:'/opt/timon',timon_unit:'timon-test.service',timon_api:'http://127.0.0.1:33002'};
const ctx={agent:profile.agent,mission:'00000000-0000-4000-8000-000000000001',cwd:profile.workspace,
 backend:'opencode',model:'opencode/deepseek-v4.1-flash-free',strict:true,freeOnly:true,nativeFence:true,platform:'linux'};
const launch={cmd:'/usr/bin/true',args:[]};
test('exact immutable public fence profile rejects extra or rebound fields',()=>{
  assert.deepEqual(parseAiosFenceProfile(profile),profile);
  for(const bad of [{...profile,extra:true},{...profile,agent:'aios-fenced-'+'f'.repeat(24)},
      {...profile,shim:'/tmp/../etc/passwd'},{...profile,operation:'f'},{...profile,receiver:''}])
    assert.throws(()=>parseAiosFenceProfile(bad));
});
test('ordinary launch unchanged while protected namespace fails closed without profile',()=>{
  assert.equal(bindAiosBackendLaunch({...ctx,agent:'other'},launch,''),launch);
  assert.throws(()=>bindAiosBackendLaunch(ctx,launch,''));
  assert.throws(()=>bindAiosBackendLaunch({...ctx,agent:'AIOS-FENCED-'+op.slice(0,24)},launch,''));
});
test('protected launch refuses route, scope and runtime drift before opening profile',()=>{
  for(const bad of [{backend:'claude'},{model:'paid'},{strict:false},{freeOnly:false},{nativeFence:false},{platform:'win32'},{mission:'invalid'}])
    assert.throws(()=>bindAiosBackendLaunch({...ctx,...bad},launch,'/never/read'),/exact strict free/);
});

test('durable mission marker cannot rebind, disappear or reuse an ID',async()=>{
  const {default:Database}=await import('better-sqlite3');
  const {AIOS_FENCED_MISSION_SQL,requireAiosMissionBinding}=await import('./aios-public-fence.js');
  const db=new Database(':memory:');
  try {
    db.exec('CREATE TABLE missions(id TEXT PRIMARY KEY,agent_name TEXT NOT NULL)');
    db.exec(AIOS_FENCED_MISSION_SQL);
    const put=db.prepare('INSERT INTO missions VALUES(?,?)');
    put.run(ctx.mission,ctx.agent);
    assert.deepEqual(db.prepare('SELECT * FROM aios_fenced_missions').get(),{id:ctx.mission,agent_name:ctx.agent});
    assert.throws(()=>db.prepare('UPDATE missions SET agent_name=? WHERE id=?').run('ordinary',ctx.mission));
    assert.throws(()=>db.exec('DELETE FROM aios_fenced_missions'));
    assert.doesNotThrow(()=>requireAiosMissionBinding(ctx.agent,ctx.agent));
    assert.throws(()=>requireAiosMissionBinding('ordinary',ctx.agent));
    assert.throws(()=>requireAiosMissionBinding(ctx.agent,undefined));
    db.prepare('DELETE FROM missions WHERE id=?').run(ctx.mission);
    db.exec(AIOS_FENCED_MISSION_SQL); // same durable store, daemon restart
    assert.throws(()=>put.run(ctx.mission,'ordinary'));
  } finally {db.close();}
});

test('protected trusted shim rejects loader injection and wrapper drift',async()=>{
 const {finalizeAiosBackendLaunch}=await import('./aios-public-fence.js');
 const env={TIMON_AGENT:ctx.agent,TIMON_MISSION_ID:ctx.mission};
 const direct={cmd:'/usr/bin/python3',args:['-I','/opt/aios/shim.py']};
 assert.equal(finalizeAiosBackendLaunch(ctx,direct,env),direct);
 for(const k of ['LD_PRELOAD','LD_LIBRARY_PATH','PYTHONPATH','TIMON_AIOS_LOCAL_FD1','NODE_OPTIONS'])
   assert.throws(()=>finalizeAiosBackendLaunch(ctx,direct,{...env,[k]:'x'}));
 assert.throws(()=>finalizeAiosBackendLaunch(ctx,{cmd:'systemd-run',args:['--','nice','-n','5','ionice','-c','3','/bin/sh']},env));
});

test('protected first turn cannot use remote, alternate route, read-only exemption or inherited context',async()=>{
 const {requireAiosInitialRoute}=await import('./aios-public-fence.js');
 const first={agent:ctx.agent,marker:ctx.agent,backend:'opencode',model:ctx.model,strict:true,resume:false,remote:false};
 assert.doesNotThrow(()=>requireAiosInitialRoute(first,'/pinned'));
 for(const v of [{resume:true},{remote:true},{strict:false},{backend:'claude'},{model:'different'},{agent:'ordinary'}])
   assert.throws(()=>requireAiosInitialRoute({...first,...v},'/pinned'));
 assert.throws(()=>requireAiosInitialRoute(first,''));
});

test('protected resource scope gets only its own manager bus, shim gets none',async t=>{
 if(process.platform!=='linux'||process.getuid===undefined){t.skip('Linux resource scope');return;}
 const {protectedManagerScope}=await import('./aios-public-fence.js');
 const env={TIMON_AGENT:ctx.agent,TIMON_MISSION_ID:ctx.mission,HOME:'/private',
   XDG_RUNTIME_DIR:'/attacker',DBUS_SESSION_BUS_ADDRESS:'unix:path=/attacker'};
 const outer={cmd:'systemd-run',args:['--user','--scope','--quiet','--collect','--unit=timon-test.scope','--',
   '/usr/bin/nice','-n','5','/usr/bin/ionice','-c','3','/usr/bin/python3','-I','/opt/aios/shim.py']};
 const sealed=protectedManagerScope(outer.args,5,env,process.getuid());
 const runtime='/run/user/'+process.getuid();
 assert.equal(sealed.cmd,'/usr/bin/systemd-run');
 assert.equal(sealed.env?.XDG_RUNTIME_DIR,runtime);
 assert.equal(sealed.env?.DBUS_SESSION_BUS_ADDRESS,'unix:path='+runtime+'/bus');
 assert.equal(env.XDG_RUNTIME_DIR,'/attacker');
 assert.deepEqual(sealed.args.slice(6),['/usr/bin/env','-u','XDG_RUNTIME_DIR','-u','DBUS_SESSION_BUS_ADDRESS','-u','INVOCATION_ID','-u','SYSTEMD_EXEC_PID','--',
   '/usr/bin/nice','-n','5','/usr/bin/ionice','-c','3','/usr/bin/python3','-I','/opt/aios/shim.py']);
});
