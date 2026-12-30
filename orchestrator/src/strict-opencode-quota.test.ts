import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync, appendFileSync, symlinkSync, linkSync, renameSync, rmSync, truncateSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createOpenCodeQuotaProbe } from './strict-opencode-quota.js';

const marker='ERROR 2026-12-30T00:53:46.724Z error=free usage limit reached\n';
const options={skip:process.platform!=='linux'};
function fixture(){
 const home=mkdtempSync(join(tmpdir(),'strict-quota-'));
 const log=join(home,'data','opencode','log');mkdirSync(log,{recursive:true});
 const probe=createOpenCodeQuotaProbe(home,'opencode');
 return {home,log,probe,begin:()=>probe.beginTurn!(),close:()=>{probe.endTurn!();rmSync(home,{recursive:true,force:true});}};
}
test('only a complete explicit ERROR line appended during the active turn counts',options,()=>{
 const f=fixture();
 try{
  const file=join(f.log,'provider.log');writeFileSync(file,marker);
  f.begin();assert.equal(f.probe(),null,'stale quota is not this turn');
  appendFileSync(file,'INFO 2026-12-30T00:53:46.724Z free usage limit reached\nERROR 2026-12-30T00:53:46.724Z HTTP 429\nERROR free usage limit reached\n');
  assert.equal(f.probe(),null);
  appendFileSync(file,marker.slice(0,-1));assert.equal(f.probe(),null);
  appendFileSync(file,'\n');assert.match(f.probe()!,/free usage limit reached/);
 }finally{f.close();}
});
test('log first created during the active turn is observed',options,()=>{
 const f=fixture();
 try{f.begin();assert.equal(f.probe(),null);writeFileSync(join(f.log,'new.log'),marker);assert.match(f.probe()!,/free usage limit reached/);}
 finally{f.close();}
});
test('symlink, hardlink, FIFO and multiple logs are unavailable, not quota evidence',options,()=>{
 for(const kind of ['symlink','hardlink','fifo','multiple']){
  const f=fixture();
  try{
   const outside=join(f.home,'outside.log');writeFileSync(outside,marker);f.begin();
   if(kind==='symlink')symlinkSync(outside,join(f.log,'x.log'));
   else if(kind==='hardlink')linkSync(outside,join(f.log,'x.log'));
   else if(kind==='fifo')assert.equal(spawnSync('mkfifo',[join(f.log,'x.log')]).status,0);
   else{writeFileSync(join(f.log,'a.log'),marker);writeFileSync(join(f.log,'b.log'),marker);}
   assert.equal(f.probe(),null,kind);
  }finally{f.close();}
 }
});
test('active root, log directory and log-file path replacement cannot contribute evidence',options,()=>{
 for(const kind of ['data','log-dir','log-file']){
  const f=fixture();
  try{
   const file=join(f.log,'provider.log');writeFileSync(file,'start\n');f.begin();
   if(kind==='data'){renameSync(join(f.home,'data'),join(f.home,'old'));mkdirSync(f.log,{recursive:true});}
   else if(kind==='log-dir'){renameSync(f.log,join(f.home,'old'));mkdirSync(f.log);}
   else renameSync(file,join(f.home,'old.log'));
   writeFileSync(file,marker);
   assert.equal(f.probe(),null,kind);
  }finally{f.close();}
 }
});
test('inode reuse before the turn cannot impersonate the original data directory',options,()=>{
 const f=fixture();
 try{
  rmSync(join(f.home,'data'),{recursive:true});mkdirSync(f.log,{recursive:true});f.begin();
  writeFileSync(join(f.log,'provider.log'),marker);assert.equal(f.probe(),null);
 }finally{f.close();}
});
test('read cap and observed truncation fail unknown; no stale or raw body is retained',options,()=>{
 for(const kind of ['cap','truncate']){
  const f=fixture();
  try{
   const file=join(f.log,'provider.log');writeFileSync(file,'start\n');f.begin();
   if(kind==='cap')appendFileSync(file,'x'.repeat(80*1024)+'\n'+marker);
   else{truncateSync(file,0);assert.equal(f.probe(),null);appendFileSync(file,marker);}
   assert.equal(f.probe(),null);
  }finally{f.close();}
 }
});

test('observed negative diagnostic survives closing FDs but is reset on a new turn',options,()=>{
 const f=fixture();
 try{
  f.begin();writeFileSync(join(f.log,'new.log'),marker);
  assert.match(f.probe()!,/free usage limit reached/);
  f.probe.endTurn!();assert.equal(f.probe(),null);
  assert.equal(f.probe.observedFailure!(),true);
  f.begin();assert.equal(f.probe.observedFailure!(),false);assert.equal(f.probe(),null);
 }finally{f.close();}
});

test('progressive scans keep quota evidence after a verbose burst over 64 KiB',options,()=>{
 const f=fixture();
 try {
  const file=join(f.log,'provider.log');writeFileSync(file,'start\n');f.begin();
  for(let i=0;i<800;i++)appendFileSync(file,`INFO 2026-12-30T00:53:46 retry ${i} padding=${'x'.repeat(100)}\n`);
  assert.equal(f.probe(),null);appendFileSync(file,marker);assert.match(f.probe()!,/free usage limit reached/);
 }finally{f.close();}
});

test('successive small polls advance the offset beyond 64 KiB cumulatively',options,()=>{
 const f=fixture();
 try {
  const file=join(f.log,'provider.log');writeFileSync(file,'start\n');f.begin();
  for(let i=0;i<120;i++){appendFileSync(file,`INFO retry ${i} ${'y'.repeat(600)}\n`);assert.equal(f.probe(),null);}
  appendFileSync(file,marker);assert.match(f.probe()!,/free usage limit reached/);
 }finally{f.close();}
});

test('bounded poll will not scan an arbitrary backlog in a single synchronous call',options,()=>{
 const f=fixture();
 try {
  const file=join(f.log,'provider.log');writeFileSync(file,'start\n');f.begin();
  appendFileSync(file,('INFO '+ 'x'.repeat(1018)+'\n').repeat(400)+marker);
  assert.equal(f.probe(),null,'backlog exceeds total synchronous budget');
  assert.match(f.probe()!,/free usage limit reached/,'a later poll reaches the same complete line');
 }finally{f.close();}
});

test('a line begun before the turn cannot become current quota evidence by appending its suffix',options,()=>{
 const f=fixture();
 try {
  const file=join(f.log,'provider.log');writeFileSync(file,'INFO stale line ');f.begin();
  appendFileSync(file,marker);assert.equal(f.probe(),null);
  appendFileSync(file,marker);assert.match(f.probe()!,/free usage limit reached/);
 }finally{f.close();}
});
