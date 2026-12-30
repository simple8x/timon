/** Negative-only local diagnostic of explicit free quota refusal. A bounded
 * reader owns the current turn's directory and file descriptors; it never
 * reports stale bytes, follows a replaced path, or exposes a log body.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, opendirSync, readSync, type BigIntStats } from 'node:fs';
import { join } from 'node:path';
import type { RouteFailureProbe } from './backends/types.js';

const MAX_BYTES = 64 * 1024;
// Bound TOTAL synchronous work per poll, not merely the allocation for each read.
const MAX_WINDOWS_PER_POLL = 4;
const MAX_ENTRIES = 64;
const DIR_FLAGS = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const FILE_FLAGS = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const QUOTA = 'free usage limit reached (OpenCode provider log; no retry)';
const stat = (fd:number):BigIntStats => fstatSync(fd,{bigint:true});
const same = (a:BigIntStats,b:BigIntStats):boolean => a.dev===b.dev && a.ino===b.ino && a.uid===b.uid && a.birthtimeNs===b.birthtimeNs;
const fdpath = (fd:number,name?:string):string => `/proc/self/fd/${fd}${name?'/'+name:''}`;
const absent = (e:unknown):boolean => (e as NodeJS.ErrnoException)?.code==='ENOENT';

function quotaLine(line:string):boolean {
  return /(?:^|\s)ERROR(?:\s|$)/.test(line) && /\b20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d/.test(line)
    && /\bfree usage limit reached\b/i.test(line);
}

export function createOpenCodeQuotaProbe(home:string,providerDirectory:string):RouteFailureProbe {
  if(!/^[a-z][a-z0-9-]*$/.test(providerDirectory))throw new Error('invalid provider log directory');
  const data=join(home,'data');
  const initial=lstatSync(data,{bigint:true});
  if(!initial.isDirectory())throw new Error('strict provider data directory missing');
  let root:number|undefined, log:number|undefined, file:number|undefined, filename:string|undefined;
  let offset=0n, highWater=0n, invalid=false, observed=false, skipBaselineTail=false;
  const endTurn=():void=>{
    for(const fd of [file,log,root])if(fd!==undefined)try{closeSync(fd);}catch{/* already closed */}
    root=log=file=undefined;filename=undefined;offset=highWater=0n;invalid=false;skipBaselineTail=false;
  };
  const logDir=():number|undefined=>{
    if(root===undefined)return;
    let provider:number|undefined, next:number|undefined;
    try{
      provider=openSync(fdpath(root,providerDirectory),DIR_FLAGS);
      next=openSync(fdpath(provider,'log'),DIR_FLAGS);
      if(stat(provider).uid!==initial.uid||stat(next).uid!==initial.uid)throw new Error('owner mismatch');
      if(log!==undefined){if(!same(stat(next),stat(log)))throw new Error('log directory changed');return log;}
      log=next;next=undefined;return log;
    }catch(e){if(!absent(e)||log!==undefined)invalid=true;return undefined;}
    finally{if(next!==undefined)closeSync(next);if(provider!==undefined)closeSync(provider);}
  };
  const findLog=(directory:number,baseline:boolean):void=>{
    let name:string|undefined;
    const d=opendirSync(fdpath(directory));
    try{
      let count=0;
      for(;;){
        const entry=d.readSync();if(!entry)break;
        if(++count>MAX_ENTRIES){invalid=true;return;}
        if(!entry.name.endsWith('.log'))continue;
        if(name!==undefined||!entry.isFile()){invalid=true;return;}
        name=entry.name;
      }
    }finally{d.closeSync();}
    if(name===undefined){if(file!==undefined)invalid=true;return;}
    let next:number|undefined;
    try{
      next=openSync(fdpath(directory,name),FILE_FLAGS);
      const s=stat(next);
      if(!s.isFile()||s.nlink!==1n||s.uid!==initial.uid)throw new Error('unsafe log');
      if(file!==undefined){
        if(name!==filename||!same(s,stat(file))||s.size<highWater)throw new Error('log changed');
        highWater=s.size;return;
      }
      file=next;next=undefined;filename=name;offset=baseline?s.size:0n;highWater=s.size;
      // A line begun before this turn is not evidence of the current turn.
      if(baseline&&offset>0n){
        const last=Buffer.alloc(1);
        if(readSync(file,last,0,1,offset-1n)!==1){invalid=true;return;}
        skipBaselineTail=last[0]!==0x0a;
      }
    }finally{if(next!==undefined)closeSync(next);}
  };
  const probe:RouteFailureProbe=()=>{
    if(root===undefined||invalid)return null;
    let check:number|undefined;
    try{
      check=openSync(data,DIR_FLAGS);
      if(!same(stat(check),stat(root))){invalid=true;return null;}
      const d=logDir();if(d===undefined||invalid)return null;
      findLog(d,false);
      if(file===undefined||invalid)return null;
      if(observed)return QUOTA;
      const size=stat(file).size;
      if(size<highWater||size<offset){invalid=true;return null;}
      highWater=size;
      // Read only what this turn appended, in windows of at most MAX_BYTES, and move past each
      // complete line: the cap bounds one read, not the whole turn (a turn of retries can log
      // far more than one window). A partial last line is read again on the next call.
      for(let window=0;window<MAX_WINDOWS_PER_POLL&&offset<size;window++){
        const want=size-offset>BigInt(MAX_BYTES)?MAX_BYTES:Number(size-offset);
        const bytes=Buffer.alloc(want);
        const n=readSync(file,bytes,0,want,offset);
        if(n!==want)return null;
        const end=bytes.lastIndexOf(0x0a);
        if(end<0){if(want===MAX_BYTES)invalid=true;return null;} // one line longer than a window: unknown
        const lines=bytes.subarray(0,end).toString('utf8').split('\n');
        if(skipBaselineTail){lines.shift();skipBaselineTail=false;}
        offset+=BigInt(end+1);
        if(lines.some(quotaLine)){observed=true;return QUOTA;}
      }
      return null;
    }catch{invalid=true;return null;}
    finally{if(check!==undefined)closeSync(check);}
  };
  probe.beginTurn=()=>{
    endTurn();
    observed=false;
    try{
      root=openSync(data,DIR_FLAGS);
      // Reuse before the turn began cannot be proven on a filesystem without
      // birth time. During the turn, held descriptors pin all observed inodes.
      if(initial.birthtimeNs===0n||!same(stat(root),initial)){invalid=true;return;}
      const d=logDir();if(d!==undefined&&!invalid)findLog(d,true);
    }catch{invalid=true;}
  };
  probe.endTurn=endTurn;
  probe.observedFailure=()=>observed;
  return probe;
}
