"""Disposable Linux root qualification, no provider, no system install."""
import fcntl,hashlib,json,os,pathlib,pwd,grp,secrets,shutil,subprocess,sys,tempfile,time
from pathlib import Path
stage=Path(__file__).resolve().parent
assert os.geteuid()==0 and (stage/'timon-fence.c').is_file()
base=Path(tempfile.mkdtemp(prefix='timon-native-fence-',dir='/run'));base.chmod(0o755)
try:
    source=stage/'timon-fence.c'
    native=base/'timon-fence'
    subprocess.run(['/usr/bin/cc','-O2','-Wall','-Wextra','-Werror','-static','-o',str(native),str(source)],check=True)
    native.chmod(0o555)
    assert subprocess.check_output([str(native),'--aios-local-fence-version']).strip()==b'aios-local-fence/1'
    b=base/'backend.c';b.write_text(r'''
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/prctl.h>
int main(int argc,char**argv){
  if(argc!=4)return 1;
  for(int i=1;i<argc;i++){errno=0;if(fcntl(atoi(argv[i]),F_GETFD)!=-1||errno!=EBADF)return 2;}
  if(getenv("TIMON_AIOS_LOCAL_FD1")||getenv("TIMON_AIOS_LOCAL_FD2")||getenv("TIMON_AIOS_LOCAL_DEADLINE"))return 3;
  if(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)return 4;
  puts("NATIVE_BACKEND_EXEC_NO_AUTHORITY_FDS");return 0;
}
''')
    backend=base/'backend'
    subprocess.run(['/usr/bin/cc','-static','-O2','-o',str(backend),str(b)],check=True);backend.chmod(0o555)
    reserved={p.pw_uid for p in pwd.getpwall()}|{g.gr_gid for g in grp.getgrall()}
    for p in Path('/proc').iterdir():
        if p.name.isdigit():
            try:reserved.add(p.stat().st_uid);reserved.add(p.stat().st_gid)
            except FileNotFoundError:pass
    ids=[]
    while len(ids)<4:
        n=45000+secrets.randbelow(15000)
        if n not in ids and n not in reserved:ids.append(n)
    k,w,recv,gid=ids
    files=[base/'kernel.lock',base/'witness.lock']
    for p,uid in zip(files,(k,w)):
        p.touch(mode=0o600);os.chown(p,uid,gid);p.chmod(0o600)
    prefix=['/usr/bin/setpriv','--reuid='+str(recv),'--regid='+str(gid),'--clear-groups','--no-new-privs','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all']
    def probe(case):
        fds=[]
        for p in files:
            fd=os.open(p,os.O_RDWR|os.O_CLOEXEC);fcntl.flock(fd,fcntl.LOCK_EX);fds.append(fd)
        mem=os.memfd_create('policy',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        try:
            policy=b'timon-fence/1\0unix-sockets\0deny\0ro\0'+os.fsencode(backend)+b'\0'
            if case=='namespace':policy=b'timon-fence/1\0mechanism\0namespaces\0unix-sockets\0deny\0ro\0'+os.fsencode(backend)+b'\0'
            os.write(mem,policy);os.lseek(mem,0,os.SEEK_SET)
            if case!='mutable-policy':
                fcntl.fcntl(mem,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
            e={'PATH':'/usr/bin:/bin','TIMON_AGENT':'aios-fenced-'+'a'*24,'TIMON_AIOS_LOCAL_FD1':str(fds[0]),'TIMON_AIOS_LOCAL_FD2':str(fds[1]),'TIMON_AIOS_LOCAL_DEADLINE':str(int(time.time())+(0 if case=='expired' else 15))}
            if case=='missing':e.pop('TIMON_AIOS_LOCAL_FD2')
            if case=='wrong-uid':os.chown(files[1],k,gid)
            cmd=prefix+[str(native),'--policy',f'/proc/self/fd/{mem}','--',str(backend),*map(str,(*fds,mem))]
            p=subprocess.Popen(cmd,pass_fds=(*fds,mem),stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=e)
            # Parent copies gone: native launcher owns the only lock handles.
            for f in fds:os.close(f)
            fds=[]
            out,err=p.communicate(timeout=15)
            for path in files:
                fd=os.open(path,os.O_RDWR);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);os.close(fd)
            return {'case':case,'rc':p.returncode,'stdout':out.decode().strip(),'stderr':err.decode().strip()}
        finally:
            for f in fds:os.close(f)
            os.close(mem);os.chown(files[1],w,gid)
    rows=[probe(c) for c in ('good','missing','wrong-uid','expired','mutable-policy','namespace')]
    assert rows[0]['rc']==0 and rows[0]['stdout']=='NATIVE_BACKEND_EXEC_NO_AUTHORITY_FDS',rows
    assert all(r['rc']==78 and not r['stdout'] for r in rows[1:]),rows
    out={'status':'PASS_REAL_NATIVE_FENCE','uids':{'kernel':k,'witness':w,'receiver':recv},'rows':rows,
        'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'binary_sha256':hashlib.sha256(native.read_bytes()).hexdigest(),
        'model_calls':0,'production':'HOLD'}
    print(json.dumps(out))
finally:shutil.rmtree(base)
