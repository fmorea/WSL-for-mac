#!/opt/local/bin/python3.13
"""0.40.1 maintenance: source-level UTS version correction and signed APT acceptance gate. Never writes to active 0.40 or 0.31 guest state.
The original rootfs is the rollback snapshot. A successful promotion owns a
separate APFS clone; rolling back later does not carry over subsequent changes.
No automatic deletion of older dependencies or modification of system services.
"""
import argparse, ast, base64, contextlib, fcntl, hashlib, json, os, pathlib, platform, plistlib, re, secrets, shlex, shutil, stat, subprocess, sys, tempfile
P=pathlib.Path
HOME=P.home(); NOAH=HOME/'.noah'; RELEASES=NOAH/'releases'
OLD=RELEASES/'0.31.8ydw4ls5'; RC=RELEASES/'0.40rc2.a96d801bb72c6cf1'; NEW=RELEASES/'0.40.dual.a96d801bb72c6cf1'; ENTRY=P('/opt/local/bin/wsl')
OLDQ=NOAH/'experimental/023a1.023f2.4yxMpeXT/preproduction-023g2e.VKDu8KVT'
ROOTNAME='apt-root-WHMnhGwh'
PIN={'wsl':'92db992e6be4a26abe1e5f813feab1cd4bdb9643c2a8250a23970b5fc642b32a','wsl-engine':'4289d3dee605a0507086e43f03f318caccc164412d03796d2e417a08035b3d08','launch.py':'70b388bf36d142eef73431ae6f042db2db3c1b4bc0f9424ae9e60f9c642cf314'}
ENG='a96d801bb72c6cf1e4e13a2f17c2ca068c76386d411661efc81273412dd793da'; LIB='51c4a6f3ce22628ecd3acd1c49b921a818ffb989ca2c473134cc7eb06094f256'
BUILDER='265e896cfbd2eca376e80e134a480c7cb4e5c6f52c5343f89f3dcdd5ba3ccc2a'; OUTER='cdd190944748e70e4c3325f02a13a17f435f8e2404cf91559862ea124bb937e7'
STATE=('rootfs.sparsebundle','owner-db','proc-reg'); FLAGS={'DARWIN_WSL_034A_FULL':'1','DARWIN_WSL_034B_INTERACTIVE':'1','DARWIN_WSL_040_PRODUCTION':'1','DARWIN_WSL_034C_MOUNTS':'1','DARWIN_WSL_034D_SELECTIVE':'1','DARWIN_WSL_035E_THREADS':'1','DARWIN_WSL_THREAD_ABI_EXPERIMENTAL':'1','LD_LIBRARY_PATH':'/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu'}

def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(p):
    h=hashlib.sha256()
    with P(p).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()
def regular(p):
    need(p.is_file() and not p.is_symlink() and p.resolve()==p,'Unsafe file: '+str(p)); return p
def directory(p):
    need(p.is_dir() and not p.is_symlink() and p.resolve()==p and p.stat().st_uid==os.getuid(),'Unsafe directory: '+str(p)); return p
def run(args,timeout=180,**kw):
    return subprocess.run([str(x) for x in args],check=True,timeout=timeout,**kw)
def read_json(p): return json.loads(regular(p).read_text())
def write_json(p,value):
    with p.open('x') as f:
        json.dump(value,f,indent=2,sort_keys=True); f.write('\n'); f.flush(); os.fsync(f.fileno())
def copy(src,dst,h=None):
    regular(src); before=sha(src); need(h is None or before==h,'Hash mismatch: '+str(src)); shutil.copy2(src,dst); need(sha(dst)==before,'Copy mismatch: '+str(dst))
def edit_once(s,a,b):
    need(s.count(a)==1,'Launcher anchor mismatch: '+a[:80]); return s.replace(a,b,1)
def replaced(s,q,d): return s.replace(str(OLDQ),str(q)).replace(str(OLD),str(d))
def json_replace(x,q,d):
    if isinstance(x,str): return replaced(x,q,d)
    if isinstance(x,dict): return {k:json_replace(v,q,d) for k,v in x.items()}
    if isinstance(x,list): return [json_replace(v,q,d) for v in x]
    return x

def images():
    return plistlib.loads(subprocess.check_output(['/usr/bin/hdiutil','info','-plist'],timeout=30)).get('images',[])
def idle(q):
    m=q/'volume'; i=q/'rootfs.sparsebundle'; directory(m)
    need(not os.path.ismount(m) and not any(m.iterdir()),'Volume not idle: '+str(m))
    for item in images():
        ip=item.get('image-path')
        need(not ip or P(ip).resolve()!=i.resolve(),'Image attached: '+str(i))
def entry_is(p):
    return ENTRY.is_symlink() and os.readlink(ENTRY)==str(p)

def tree_hash(root):
    # Compare content, types, permissions, uid/gid and links; not host inode
    # numbers (APFS clones have distinct host inodes). Image-internal inodes
    # are preserved by cloning its bands, not by copying the guest files.
    directory(root); h=hashlib.sha256()
    for folder,dirs,files in os.walk(root,followlinks=False):
        dirs.sort(); files.sort(); base=P(folder)
        need(not os.path.ismount(base),'Mounted subtree: '+str(base))
        for n in sorted(dirs+files):
            p=base/n; s=p.lstat(); kind=stat.S_IFMT(s.st_mode)
            if stat.S_ISLNK(s.st_mode): val=os.readlink(p)
            elif stat.S_ISREG(s.st_mode): val=sha(p)
            elif stat.S_ISDIR(s.st_mode): val='dir'
            else: raise RuntimeError('Unexpected special file: '+str(p))
            row=[str(p.relative_to(root)),kind,stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid,val]
            h.update(json.dumps(row,ensure_ascii=True,separators=(',',':')).encode()+b'\n')
    return h.hexdigest()

def source_snapshot(): return {name:tree_hash(OLDQ/name) for name in STATE}

# Explicit production bootstrap; laboratory gates remain intact. The launcher
# starts the engine under its existing sandbox and owns the mounted image lock.
PROD_GATE=r'''/* WSL 0.40: explicit production entry, separate from the laboratory PTY. */
static int dw040_prod_entry(const char *root,int argc,char **argv){
 const char *opt=getenv("DARWIN_WSL_040_PRODUCTION");
 const char *full=getenv("DARWIN_WSL_034A_FULL"),*interactive=getenv("DARWIN_WSL_034B_INTERACTIVE");
 const char *own=getenv("DARWIN_WSL_OWNERSHIP"),*dev=getenv("DARWIN_WSL_DEVFS_023F2"),*vr=getenv("DARWIN_WSL_VROOT");
 const char *scope=getenv("DARWIN_WSL_GUEST_ROOT"),*db=getenv("DARWIN_WSL_OWNER_DB"),*pd=getenv("DARWIN_WSL_PROC_DIR");
 const char *lib=getenv("DARWIN_WSL_033Y_UNICORN");
 char path[PATH_MAX],expected[PATH_MAX];struct stat st;
 if(!opt||strcmp(opt,"1")||!full||strcmp(full,"1")||!interactive||strcmp(interactive,"1")||
    !own||strcmp(own,"1")||!dev||strcmp(dev,"1")||!vr||(strcmp(vr,"0")&&strcmp(vr,"1"))||
    getenv("DARWIN_WSL_035B_VROOT_TEST")||getenv("DARWIN_WSL_034B1_HOST_SESSION")||
    getuid()==0||geteuid()!=getuid()||getegid()!=getgid()||argc<1||!argv||!argv[0]||argv[0][0]!='/'||
    !scope||strcmp(scope,root)||!db||!pd||!lib||lib[0]!='/')return 0;
 if(isatty(0)){if(tcgetpgrp(0)!=getpgrp())return 0;}
 else if(getsid(0)!=getpid()||getpgrp()!=getpid())return 0;
 if(!realpath(".",path)||strcmp(path,root)||lstat(root,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=getuid())return 0;
 if(!realpath("../../owner-db",expected)||strcmp(db,expected)||lstat(db,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0077))return 0;
 if(!realpath("../../proc-reg",expected)||strcmp(pd,expected)||lstat(pd,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0077))return 0;
 if(lstat("var/lib/dpkg/status",&st)||!S_ISREG(st.st_mode))return 0;
 return 1;
}
'''
SESSION_ANCHOR='static int dw034b1_host_session(const char *root,int argc,char **argv){'
BOOT_ANCHOR=' dw034b_interactive=dw034a_full&&interactive&&!strcmp(interactive,"1");\n'
BOOT_START=' if(!library||library[0]!=\'/\'||getuid()==0||getsid(0)!=getpid()||getpgrp()!=getpid()||!realpath(dw034a_full?"full-root":"glibc-root",expected)||strcmp(root,expected))return 98;\n'
BOOT_END=' dw033y_bash='

def patch_production_bridge(s):
    need(s.count(SESSION_ANCHOR)==1 and s.count(BOOT_ANCHOR)==1,'Production bootstrap anchor drift')
    # The return of zero here deliberately keeps wsl027c_first_run active.
    s=edit_once(s,SESSION_ANCHOR,PROD_GATE+'\n'+SESSION_ANCHOR+'''\n if(getenv("DARWIN_WSL_040_PRODUCTION")){
  if(!dw040_prod_entry(root,argc,argv)){dw_host_trace("NOAH040_PROD_ENTRY_REJECTED");return -1;}
  return 0;
 }''')
    start=s.index(BOOT_ANCHOR)+len(BOOT_ANCHOR)
    need(s.startswith(BOOT_START,start),'Unexpected experimental boot guard')
    end=s.index(BOOT_END,start)
    old=s[start:end]
    need('dw034b1_host_session(root,argc,argv)!=1' in old and 'realpath("owner-db",owner)' in old and 'dw034a_script' in old,'Experimental boot contract mismatch')
    s=s[:start]+''' if(getenv("DARWIN_WSL_040_PRODUCTION")){
  if(!dw040_prod_entry(root,argc,argv)){dw_host_trace("NOAH040_PROD_BOOT_REJECTED");return 98;}
  dw_host_trace("NOAH040_PROD_BOOT_OK");
 }else{
'''+old+' }\n'+s[end:]
    return s

def build_production_engine(dest,data):
    import runpy
    builder=runpy.run_path(str(RC/'build-040rc2.py'))
    ns=builder['load_runner'](RC/builder['DONOR_NAME'])
    api=ns['embedded']('wsl-for-mac-034b2-checkpoint-fix.py')
    base=api['BASE']; original=base/'source'; prior=P(data['baseline'])
    need(prior==ns['storage_base']()/ns['PRIOR'],'RC baseline mismatch')
    need(sha(regular(prior/'source/include/cpu-bridge-033f.inc'))==ns['EXPECTED_BRIDGE'],'Baseline CPU source changed')
    bridge=regular(RC/'source/include/cpu-bridge-033f.inc')
    need(sha(bridge)=='de5aa57e0a8ad36ce7929ee031691a6632337d306e64975cecd4690bf6caf8e7','RC2 source changed')
    patched=patch_production_bridge(bridge.read_text())
    anchor='if(f.arg[0]!=UINT64_C(0x3d0f00)&&f.arg[0]!=UINT64_C(0x13d0f00))reject=95;'
    patched=edit_once(patched,anchor,'if(getenv("DARWIN_WSL_040_PRODUCTION") && !getenv("DARWIN_WSL_040_THREAD_PROFILE")){\n      reject=95;dw_host_trace("NOAH040_BROKER_THREAD_REFUSED_BEFORE_ADMISSION");\n     }else '+anchor)
    fork_source=regular(prior/'source/src/proc/fork.c').read_text()
    need('if (dw_bg_guest_enabled() && ((clone_flags & LINUX_CLONE_THREAD) || proc.nr_tasks!=1)) return -LINUX_EOPNOTSUPP;' in fork_source and 'if(wsl028g6b1_enabled()&&((clone_flags&LINUX_CLONE_THREAD)||proc.nr_tasks!=1||' in fork_source,'Original broker/PIDFD thread guard changed')
    print('WSL040_BROKER_PIDFD_GUARDS_PRESERVED',flush=True)
    work=dest/'bootstrap-build';work.mkdir(mode=0o700);src=work/'source';cache=work/'cache';cache.mkdir()
    try:
        run(['/bin/cp','-cRp',prior/'source',src],timeout=300)
        for name in ('include/cpu-bridge-033f.inc','src/ipc/futex.c','src/proc/parallel.c'):
            regular(src/name); regular(RC/'source'/name)
            if name=='include/cpu-bridge-033f.inc':(src/name).write_text(patched)
            else:shutil.copy2(RC/'source'/name,src/name)
        main=regular(src/'src/main.c').read_text()
        need('host_session=dw034b1_host_session(root,argc,argv)' in re.sub(r'\s+','',main) and 'if(!host_session&&wsl027c_first_run' in re.sub(r'\s+','',main) and 'dw033y_boot(root,argc,argv)' in re.sub(r'\s+','',main),'Main identity/bootstrap contract changed')
        db,entries=api['get_entries'](base,original);ref=read_json(api['PRIOR']/'report.json')
        need(sha(db)==ref['compile_database_sha256'] and len(entries)==33,'Compilation database changed')
        matches=[(cwd,args) for f,cwd,args in entries if f==original/'src/main.c' and api['target_of'](args)=='noah']
        need(len(matches)==1,'Missing main translation unit')
        cwd,args=matches[0];headers=list((base/'abi-034b2-checkpoint-fix.7lkb03mv/dependency/x86_64').rglob('unicorn.h'))
        need(len(headers)==1 and headers[0].parent.name=='unicorn','Unicorn headers unavailable')
        obj=work/'main-x86_64.o';flags=[x.replace(str(original),str(src)) for x in args]+['-I'+str(headers[0].parent.parent),'-DDW_UNICORN_ONLY=1']
        rc,log=api['run'](api['command'](flags,'x86_64',obj,cache),cwd=cwd)
        need(not rc and api['verify_object'](obj,'x86_64'),'Main compilation failed:\n'+log[-6000:])
        native=read_json(RC/'proofs/native-report.json');inputs=[];libs=[];changes=0;manifest={}
        for path,h in native['link_input_sha256'].items():
            name=P(path).name;p=regular(RC/'objects'/name);need(sha(p)==h,'RC object changed: '+name)
            if p.suffix=='.a':libs.append(p);manifest[name]=h;continue
            if name=='main-x86_64.o':p=obj;changes+=1
            inputs.append(p);manifest[name]=sha(p)
        need(len(inputs)==27 and len(libs)==1 and changes==1,'Link inventory mismatch')
        sdk=args[args.index('-isysroot')+1] if '-isysroot' in args else None
        exe=dest/'wsl-engine';need(not exe.exists(),'Unexpected engine destination')
        rc,log=api['run']([api['CLANG'],'-arch','x86_64']+(['-isysroot',sdk] if sdk else [])+inputs+['-pthread','-lsqlite3','-lproc']+libs+['-o',exe]);need(not rc,'Link failed:\n'+log[-6000:])
        # Preserve the RC's entitlement set, including the optional Intel module.
        ent=work/'entitlements.plist'
        p=subprocess.run(['/usr/bin/codesign','-d','--entitlements',':-',str(RC/'bin/noah-x86_64')],capture_output=True,check=True,timeout=30)
        plistlib.loads(p.stdout);ent.write_bytes(p.stdout)
        run(['/usr/bin/codesign','--force','--sign','-','--entitlements',ent,exe]);run(['/usr/bin/codesign','--verify','--strict',exe]);run(['/usr/bin/lipo',exe,'-verify_arch','x86_64'])
        pure=api['verify_pure_engine'](exe,'x86_64');h=sha(exe)
        need(h!=ENG,'Production bootstrap engine did not change')
        (dest/'cpu-bridge-production.inc').write_text(patched);shutil.copy2(obj,dest/'main-production-x86_64.o')
        write_json(dest/'bootstrap-build-proof.json',{'parent_engine_sha256':ENG,'engine_sha256':h,'bridge_sha256':sha(dest/'cpu-bridge-production.inc'),'main_object_sha256':sha(obj),'only_recompiled_object':'main-x86_64.o','link_inputs':manifest,'pure_intel':pure,'production_path_preserves_first_run':True})
        print('WSL040_BOOTSTRAP_RELINK_OK',h,flush=True)
        return h
    finally:
        shutil.rmtree(work)


def launch_source(s,candidate=False):
    if candidate:
        s=edit_once(s,"WSL for Mac 0.31 (Linux x86_64 / Ubuntu 16.04; consolidated)","WSL for Mac 0.40 (Linux x86_64 / Ubuntu 16.04; Intel; dual profile)")
        anchor="            env.update(profile['guest'])"
        patch=anchor+'\n            env.update('+repr(FLAGS)+')\n            env.pop(\'DARWIN_WSL_034B1_HOST_SESSION\',None)\n            env.pop(\'DARWIN_WSL_035B_VROOT_TEST\',None)\n            env[\'DARWIN_WSL_033Y_UNICORN\']=str(D/\'libunicorn.2.dylib\')\n            if (D/\'.promotion-trace\').is_file():\n                env[\'DARWIN_WSL_HOST_TRACE\']=str(Q/\'proc-reg\'/\'promotion.trace\')'
        s=edit_once(s,anchor,patch)
        s=edit_once(s,"args=sys.argv[1:]; vr='0'; timeout=None", "args=sys.argv[1:]; vr='0'; timeout=None; thread_profile=False")
        s=edit_once(s,"        if args[0]=='--root': vr='1'; args=args[1:]", "        if args[0]=='--threads': thread_profile=True; args=args[1:]\n        elif args[0]=='--root': vr='1'; args=args[1:]")
        s=edit_once(s,"wsl [--root] [--timeout seconds]", "wsl [--threads] [--root] [--timeout seconds]")
        s=edit_once(s,"One active guest invocation at a time.", "One active guest invocation at a time. --threads: no IPC broker or pidfd extensions; default preserves broker IPC.")
        a="            left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)"
        b="            if pending: on_signal(pending[-1],None)"
        need(s.count(a)==1 and s.count(b)==1,'Broker launcher anchors changed')
        start=s.index(a);end=s.index(b,start);old=s[start:end]
        need("env['DARWIN_WSL_BROKER_FDS']" in old and "str(D/'seq-broker')" in old and "str(D/'wsl-engine')" in old,'Broker launch contract changed')
        prefix="""            env.pop('DARWIN_WSL_040_THREAD_PROFILE',None)
            if thread_profile:
                for key in list(env):
                    if key.startswith('DARWIN_WSL_') and ('BROKER' in key or key.startswith('DARWIN_WSL_PIDFD_')):
                        env.pop(key,None)
                env['DARWIN_WSL_040_THREAD_PROFILE']='1'
                child=subprocess.Popen(prefix+[str(D/'wsl-engine'),'-m',str(R),*args],cwd=R,env=env,start_new_session=not tty,close_fds=True)
            else:
"""
        s=s[:start]+prefix+''.join('    '+line if line.strip() else line for line in old.splitlines(keepends=True))+s[end:]
    compile(s,'launch.py','exec'); return s

FINGERPRINT=r'''set -eu
[ "$(uname -s)" = Linux ]; [ "$(uname -m)" = x86_64 ]
[ "$(dpkg --print-architecture)" = amd64 ]
[ "$(stat -c '%u:%g:%a' /usr/bin/sudo)" = '0:0:4755' ]
[ "$(stat -c '%u:%g' /etc/passwd)" = '0:0' ]
id -u; id -g; id -G
for f in / /etc /etc/passwd /etc/shadow /usr/bin/sudo /var/lib/dpkg/status; do
  stat -c '%u:%g:%a:%s' "$f"
done
sha256sum /etc/passwd /var/lib/dpkg/status
getent passwd "$(id -u)"
dpkg --audit
printf 'WSL040_IDENTITY_OK\n'
'''

def thread_evidence(trace):
    from collections import deque
    if not trace.is_file() or trace.is_symlink():return {'present':False}
    pids=set()
    with trace.open(errors='replace') as f:
        for line in f:
            m=re.match(r'pid=(\d+) .*EXEC_READY path=(?:[^ ]*/)?thread(?: |$)',line)
            if m:pids.add(m[1])
    tail=deque(maxlen=240); focus=deque(maxlen=160)
    with trace.open(errors='replace') as f:
        for line in f:
            m=re.match(r'pid=(\d+) ',line)
            if not m or (pids and m[1] not in pids):continue
            tail.append(line.rstrip()[:1000])
            if re.search(r'NOAH033Y_(?:TRAP|RETURN) nr=(?:56|435|9|10|11|12|202|158|218|273|14|24|204|97)(?: |$)|CLONE|THREAD|CAPACITY|HOST_BUSY|HOST_QUERY|REJECT',line):focus.append(line.rstrip()[:1000])
    return {'present':True,'fixture_pids':sorted(pids),'focus':list(focus),'tail':list(tail)}

THREAD_REPORTS={}
def record_thread(label,rc,out,err,trace):
    evidence={'exit':rc,'stdout':out.decode(errors='replace')[-3500:],'stderr':err.decode(errors='replace')[-3500:],'trace':thread_evidence(trace)}
    THREAD_REPORTS[label]=evidence
    for line in (evidence['stdout']+'\n'+evidence['stderr']).splitlines():
        if 'WSL040_THREAD_' in line or line.strip()=='WSL040_PTHREAD_OK':print(label,line,flush=True)
    if rc!=0:
        fd,name=tempfile.mkstemp(prefix='wsl-for-mac-040-thread-report-',suffix='.json',dir=HOME/'Downloads')
        with os.fdopen(fd,'w') as f:json.dump(THREAD_REPORTS,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
        print('WSL040_THREAD_REPORT',name,flush=True)
        for line in evidence['trace'].get('focus',[])[-30:]:print(line,flush=True)
    return evidence

def guest(d,cmd,root=False,timeout=90,expect=0,threads=False):
    args=[d/'wsl']+(['--threads'] if threads else [])+(['--root'] if root else [])+['--timeout',str(timeout),'--','/bin/bash','-c',cmd]
    # The launcher owns the timeout and detaches cleanly. The host timeout
    # is only a final guard; cleanup refuses any still-attached image.
    p=subprocess.run([str(x) for x in args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout+60)
    if './thread\n' in cmd:
        record_thread('production',p.returncode,p.stdout,p.stderr,d/'state/proc-reg/promotion.trace')
    if p.returncode!=expect:
        print(p.stdout.decode(errors='replace')[-2500:],p.stderr.decode(errors='replace')[-2500:],file=sys.stderr)
        trace=d/'state/proc-reg/promotion.trace'
        if trace.is_file() and not trace.is_symlink():
            from collections import deque
            with trace.open(errors='replace') as stream: tail=list(deque(stream,maxlen=80))
            print('===== BOOT TRACE =====', ''.join(tail),file=sys.stderr)
        raise RuntimeError('Guest exit '+str(p.returncode)+' expected '+str(expect))
    return p.stdout

def identity(d,threads=False):
    values={}
    for root in (False,True):
        out=guest(d,FINGERPRINT,root=root,threads=threads)
        lines=out.splitlines(); need(lines and lines[-1]==b'WSL040_IDENTITY_OK','Missing identity marker')
        need(lines[0]==str(0 if root else os.getuid()).encode(),'Wrong guest UID')
        values[str(root)]=hashlib.sha256(out).hexdigest()
    return values

def guest_test_source():
    tree=ast.parse(regular(RC/'build-040rc2.py').read_text())
    vals=[ast.literal_eval(node.value) for node in tree.body if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='GUEST_TEST' for t in node.targets)]
    need(len(vals)==1 and isinstance(vals[0],str),'Missing pinned application test'); return vals[0]

PTHREAD=r'''#include <pthread.h>
#include <stdio.h>
#include <string.h>
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static int n;
static void *job(void *p){(void)p; for(int i=0;i<1000;i++){if(pthread_mutex_lock(&lock))return (void*)1; ++n; if(pthread_mutex_unlock(&lock))return (void*)1;}return 0;}
int main(void){
 pthread_t a,b;void *x=0,*y=0;int ra,rb,ja,jb;
 fprintf(stderr,"WSL040_THREAD_START\n");
 ra=pthread_create(&a,0,job,0);
 fprintf(stderr,"WSL040_THREAD_CREATE index=1 rc=%d (%s)\n",ra,strerror(ra));
 if(ra)return 41;
 rb=pthread_create(&b,0,job,0);
 fprintf(stderr,"WSL040_THREAD_CREATE index=2 rc=%d (%s)\n",rb,strerror(rb));
 if(rb){(void)pthread_join(a,&x);return 42;}
 ja=pthread_join(a,&x);jb=pthread_join(b,&y);
 fprintf(stderr,"WSL040_THREAD_JOIN a=%d b=%d workers=%d/%d count=%d\n",ja,jb,x!=0,y!=0,n);
 if(ja||jb||x||y||n!=2000)return 43;
 puts("WSL040_PTHREAD_OK");return 0;
}
'''

BROKER_PROBE=r'''#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
static int fail(const char *s){perror(s);return 51;}
int main(void){
 int sv[2],st=0;char b[8]={0};
 alarm(15);
 if(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sv))return fail("socketpair");
 if(send(sv[0],"abc",3,0)!=3)return fail("send");
 if(recv(sv[1],b,sizeof b,0)!=3||memcmp(b,"abc",3))return fail("recv");
 if(close(sv[0])||close(sv[1]))return fail("close");
 pid_t p=fork();if(p<0)return fail("fork");if(!p)_exit(23);
 if(waitpid(p,&st,0)!=p||!WIFEXITED(st)||WEXITSTATUS(st)!=23)return fail("waitpid");
 puts("WSL040_BROKER_PROFILE_OK");return 0;
}
'''

def compiler_inventory(d,threads=False):
    # Compare against the old engine on the identical clone. Missing GCC
    # must not be used to conceal a lookup regression in the new engine.
    cmd="""set -eu
if c=$(command -v gcc); then
  test -x "$c"
  printf 'GCC=%s\\n' "$c"
else
  printf 'GCC=ABSENT\\n'
fi
if [ -e /usr/bin/gcc ] || [ -L /usr/bin/gcc ]; then printf 'GCC_PATH=PRESENT\\n'; else printf 'GCC_PATH=ABSENT\\n'; fi
printf 'GCC_PACKAGE='
/usr/bin/dpkg-query -W -f='${Status}' gcc 2>/dev/null || :
printf '\\n'
"""
    out=guest(d,cmd,threads=threads).decode('utf-8','strict').splitlines()
    need(len(out)==3 and out[0].startswith('GCC=') and out[1] in ('GCC_PATH=PRESENT','GCC_PATH=ABSENT') and out[2].startswith('GCC_PACKAGE='),'Invalid GCC inventory: '+repr(out))
    if out[0]=='GCC=ABSENT':
        need(out[1]=='GCC_PATH=ABSENT' and out[2]!='GCC_PACKAGE=install ok installed','GCC path/package exists but command lookup failed')
    else:
        need(out[0].startswith('GCC=/'),'Unexpected GCC executable path')
    return out

def encoded(s):
    if isinstance(s,str): s=s.encode()
    return shlex.quote(base64.b64encode(s).decode('ascii'))

def fixture_bytes(path,root):
    import struct
    need(path.resolve(strict=True).is_relative_to(root.resolve(strict=True)) and path.resolve()==path and path.is_file() and not path.is_symlink(),'Unsafe probe artifact: '+str(path))
    need(64<=path.stat().st_size<=65536,'Unexpected fixture size: '+str(path))
    raw=path.read_bytes()
    need(raw[:7]==b'\x7fELF\x02\x01\x01' and struct.unpack_from('<H',raw,16)[0] in (2,3) and struct.unpack_from('<H',raw,18)[0]==62,'Expected Linux x86-64 ELF fixture')
    return raw

def fixture_build_plan(scratch, sources):
    # Each source is transferred and compiled in its own authenticated PTY
    # session. Never send the combined base64 payload as one canonical line.
    need(tuple(sources)==('futex','thread','broker'),'Unexpected fixture inventory')
    plan=[]
    for i,(name,source) in enumerate(sources.items()):
        marker='WSL040_FIXTURE_BUILT '+name
        cmd='set -eu\numask 077\n'
        if i==0: cmd+='mkdir -- '+shlex.quote(scratch)+'\n'
        cmd+='cd '+shlex.quote(scratch)+'\n'
        cmd+='printf %s '+encoded(source)+' | /usr/bin/base64 -d > '+name+'.c\n'
        cmd+='/usr/bin/gcc -std=gnu11 -Wall -Wextra -Werror -O2 -s '+('-pthread ' if name=='thread' else '')+name+'.c -o '+name+'\n'
        cmd+='printf "\\n%s\\n" '+shlex.quote(marker)+'\nexit 0\n'
        plan.append((name,marker,cmd))
    return plan

def xenial_fixtures(data):
    # Reuse the pinned RC2 canary, including all of its APFS clone, integrity,
    # isolation and cleanup checks. After its ordinary smoke, compile exactly
    # the three production probes in separate sessions on that disposable clone.
    import runpy
    builder=runpy.run_path(str(RC/'build-040rc2.py'))
    ns=builder['load_runner'](RC/builder['DONOR_NAME'])
    original=ns['pump_pty']; prev=ns['embedded']('wsl-for-mac-035c3-sudo-resume.py')
    fixtures={}; token='wsl040-fixtures-'+secrets.token_hex(8)
    scratch='/tmp/'+token
    sources={'futex':guest_test_source(),'thread':PTHREAD,'broker':BROKER_PROBE}
    # Use the *actual* donor compound encoder, not a guessed PTY limit.
    # Validate all packets before attaching the canary image.
    packets=[]
    for name,marker,cmd in fixture_build_plan(scratch,sources):
        payload=prev['compound'](os.getuid(),cmd).encode()
        need(len(payload)<=3000,'Unexpected oversized fixture PTY packet: '+name)
        packets.append((name,marker,payload))
    print('WSL040_PTY_PREFLIGHT_OK',[(name,len(payload)) for name,_,payload in packets],flush=True)
    def compile_after_smoke(argv,wd,env,log,commands,timeout=90):
        rc,out=original(argv,wd,env,log,commands,timeout=timeout)
        need(rc==0 and b'WSL040RC2_RELOCATED_CANARY_OK' in out.replace(b'\r',b'').splitlines(),'Fixture donor smoke failed')
        need(not fixtures and P(argv[0])==RC/'bin/noah-x86_64' and len(argv)==5 and argv[1]=='-m' and list(argv[3:])==['/bin/bash','-i'],'Unexpected fixture donor invocation')
        root=P(argv[2]); folder=root/'tmp'/token
        need(not os.path.lexists(folder),'Fixture directory already exists')
        for name,marker,payload in packets:
            proc=P(wd)/('proc-fixture-build-'+name);proc.mkdir(mode=0o700)
            e=dict(env,DARWIN_WSL_HOST_TRACE=str(P(wd)/('fixture-build-'+name+'.trace')),DARWIN_WSL_PROC_DIR=str(proc))
            fr,fo=original(argv,wd,e,P(wd)/('fixture-build-'+name+'.log'),payload,timeout=180)
            need(fr==0 and marker.encode() in fo.replace(b'\r',b'').splitlines(),'Xenial fixture compilation failed '+name+': '+repr(fo[-1500:]))
            need((folder/(name+'.c')).read_bytes()==sources[name].encode(),'Fixture source changed: '+name)
            fixtures[name]=fixture_bytes(folder/name,root)
            print('WSL040_FIXTURE_COMPILE_OK',name,flush=True)
        # Same exact ELF, with the original RC2 lab thread configuration.
        tproc=P(wd)/'proc-fixture-thread';tproc.mkdir(mode=0o700)
        tr=P(wd)/'fixture-thread.trace'
        te=dict(env,DARWIN_WSL_PROC_DIR=str(tproc),DARWIN_WSL_HOST_TRACE=str(tr),DARWIN_WSL_035E_THREADS='1',DARWIN_WSL_THREAD_ABI_EXPERIMENTAL='1')
        tcmd='cd '+shlex.quote(scratch)+' || exit 91\n./thread\nrc=$?\nprintf "\\nWSL040_DONOR_THREAD_EXIT=%s\\n" "$rc"\nexit "$rc"\n'
        tc,to=original(argv,wd,te,P(wd)/'fixture-thread.log',prev['compound'](os.getuid(),tcmd).encode(),timeout=90)
        record_thread('laboratory',tc,to,b'',tr)
        need(tc==0 and b'WSL040_PTHREAD_OK' in to.replace(b'\r',b'').splitlines(),'Exact pthread fixture failed in RC2 laboratory; see thread report')
        print('WSL040_DONOR_PTHREAD_PASS',flush=True)
        return rc,out
    ns['pump_pty']=compile_after_smoke
    try: result=builder['canary'](ns,RC,data)
    finally: ns['pump_pty']=original
    need(result.get('ok') is True and result.get('workspace_removed') is True and result.get('volume_detached') is True and result.get('production_unchanged') is True and set(fixtures)=={'futex','thread','broker'},'Fixture donor proof incomplete')
    print('WSL040_FIXTURES_BUILT 3/3 (Xenial amd64; production package set untouched)',flush=True)
    return fixtures

def fixture_command(probes,body):
    prepare=''
    for name,raw in probes.items():
        digest=hashlib.sha256(raw).hexdigest()
        prepare+='printf %s '+encoded(raw)+' | /usr/bin/base64 -d > '+name+'\n'
        prepare+='printf "%s  %s\\n" '+shlex.quote(digest)+' '+name+' | /usr/bin/sha256sum -c -\n'
        prepare+='chmod 700 '+name+'\n'
    return 'set -eu\nscratch=$(mktemp -d /tmp/wsl040prod.XXXXXX)\ntrap \'rm -rf -- "$scratch"\' EXIT\ncd "$scratch"\n'+prepare+body

def broker_check(d,probes):
    out=guest(d,fixture_command({'broker':probes['broker']},'./broker\n'),timeout=90)
    need(b'WSL040_BROKER_PROFILE_OK' in out.splitlines(),'Broker profile failed')
    return out

def application(d,inventory,data,probes,broker_reference):
    need(broker_check(d,probes)==broker_reference,'Default broker profile differs from 0.31')
    print('WSL040_BROKER_PROFILE_MATCH_031',flush=True)
    # Broker profile must refuse threads cleanly before activating the CPU thread state.
    neg=guest(d,fixture_command({'thread':probes['thread']},'''set +e
./thread > thread.log 2>&1
rc=$?
set -e
cat thread.log
[ "$rc" = 41 ]
grep -F 'WSL040_THREAD_CREATE index=1 rc=95 ' thread.log >/dev/null
printf 'WSL040_BROKER_THREAD_REFUSAL_OK\\n'
'''),timeout=90)
    need(b'WSL040_BROKER_THREAD_REFUSAL_OK' in neg.splitlines(),'Broker refusal not controlled')
    print('WSL040_BROKER_THREAD_REFUSAL_OK',flush=True)
    cmd=fixture_command({k:probes[k] for k in ('futex','thread')},'''./futex
./thread
if command -v make >/dev/null; then printf 'all:\\n\\t@echo MAKE_OK\\n' > Makefile; [ "$(make -s)" = MAKE_OK ]; echo WSL040_MAKE_OK; else echo WSL040_MAKE_ABSENT; fi
if command -v python3 >/dev/null; then [ "$(python3 -c 'print(sum(range(10)))')" = 45 ]; echo WSL040_PYTHON_OK; else echo WSL040_PYTHON_ABSENT; fi
printf 'WSL040_APPLICATIONS_OK\\n'
''')
    out=guest(d,cmd,timeout=180,threads=True)
    for marker in (b'WSL040RC2_NABI_FUTEX_OK 40/40',b'WSL040_PTHREAD_OK',b'WSL040_APPLICATIONS_OK'):need(marker in out.splitlines(),'Missing thread profile marker '+repr(marker))
    # Verify both ordinary invocation and the explicit alternate profile.
    for mode in (False,True):
        need(guest(d,'printf "%s\\n" "a b *"',threads=mode)==b'a b *\n','Argument test failed')
        guest(d,'exit 37',expect=37,threads=mode)
    print(out.decode(errors='replace').strip(),flush=True)
    print('WSL040_THREAD_PROFILE_PASS',flush=True)
    return {'mode':'explicit-dual-profile','default_broker':True,'default_pthread':False,'threads_profile_broker':False,'threads_profile_pidfd_extensions':False,'threads_profile_pthread':True,'futex_checks':40,'gcc_inventory':inventory,'fixture_sha256':{k:hashlib.sha256(v).hexdigest() for k,v in probes.items()}}

def verify_inputs():
    for d in (NOAH,RELEASES,OLD,RC,OLDQ): directory(d)
    for n,h in PIN.items(): need(sha(regular(OLD/n))==h,'Old production changed: '+n)
    need(regular(OLD/'candidate-path').read_text().strip()==str(OLDQ),'Production root pointer changed')
    need(sha(regular(RC/'build-040rc2.py'))==BUILDER,'Unrecognized RC verifier')
    run([sys.executable,'-I',RC/'build-040rc2.py','--verify',RC])
    data=read_json(RC/'manifest.json')
    need(data['engine_sha256']==ENG and data['files']['bin/libunicorn.2.dylib']==LIB,'Wrong candidate')
    need(sha(regular(RC/'proofs/outer-report.json'))==OUTER,'Wrong native report')
    need(data['canary']['engine_sha256']==ENG and data['canary']['unicorn_sha256']==LIB and data['canary']['ok'] is True,'Wrong relocated proof')
    for k in ('runtime-profile.json','seq-broker','candidate-path'): regular(OLD/k)
    for k in STATE: directory(OLDQ/k)
    regular(OLDQ/'sandbox-devfs2-literal.sb'); regular(OLDQ/'.wsl024.lock')
    return data

def switch(old,new):
    need(entry_is(old),'Production link changed before switch')
    tmp=ENTRY.parent/('.wsl-switch-'+secrets.token_hex(10))
    run(['/usr/bin/sudo','/bin/ln','-s',new,tmp],timeout=60)
    try:
        need(entry_is(old),'Production link changed during switch')
        run(['/usr/bin/sudo','/bin/mv','-fh',tmp,ENTRY],timeout=60)
        need(entry_is(new),'Atomic switch not observed')
    finally:
        if os.path.lexists(tmp): run(['/usr/bin/sudo','/bin/rm','-f',tmp],timeout=30)

def cleanup_failed(q):
    # Only the directory made by this invocation; never follow a mounted
    # subtree or delete a surviving candidate used by an active process.
    if not NEW.exists(): return
    directory(NEW)
    if q.exists() and (q/'volume').exists(): idle(q)
    ps=subprocess.check_output(['/bin/ps','-axo','pid=,command='],text=True,timeout=20)
    for line in ps.splitlines():
        if str(NEW) in line and line.strip().split(None,1)[0]!=str(os.getpid()): raise RuntimeError('Candidate process still active; retained '+str(NEW))
    for path,dirs,files in os.walk(NEW,followlinks=False): need(not os.path.ismount(path),'Mounted subtree; retained '+path)
    need(entry_is(OLD/'wsl'),'Cannot remove active release'); shutil.rmtree(NEW)

@contextlib.contextmanager
def exclusive(path):
    regular(path)
    with path.open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB); yield


# 0.40.1 maintenance transaction. Only the currently active 0.40 is a donor.
CURRENT=RELEASES/'0.40.dual.a96d801bb72c6cf1'
CQ=CURRENT/'state'
NEXT=RELEASES/'0.40.1.maintenance.a96d801bb72c6cf1'
VERSION='WSL for Mac 0.40.1'
CURRENT_ENGINE='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'
RUNTIME=('wsl','launch.py','wsl-engine','libunicorn.2.dylib','seq-broker','runtime-profile.json','candidate-path','noah-hvf-036b.dylib')
REPORT={}

def version_header(s):
    return edit_once(s,'#define LINUX_VERSION "WSL for Mac 0.34d"','#define LINUX_VERSION "'+VERSION+'"')

def relocate(s): return s.replace(str(CURRENT),str(NEXT))

def relocate_json(x):
    if isinstance(x,str):return relocate(x)
    if isinstance(x,dict):return {k:relocate_json(v) for k,v in x.items()}
    if isinstance(x,list):return [relocate_json(v) for v in x]
    return x

def verify_current():
    data=verify_inputs()
    directory(CURRENT);directory(CQ);need(entry_is(CURRENT/'wsl'),'Expected active 0.40 dual profile')
    proof=read_json(CURRENT/'promotion-proof.json');activation=read_json(CURRENT/'activation.json')
    need(activation['status']=='DUAL_PROFILE_PRODUCTION_PASS' and activation['engine_sha256']==CURRENT_ENGINE and proof['engine_sha256']==CURRENT_ENGINE,'Unrecognized active engine')
    need(proof['runtime_files'].keys()>=set(RUNTIME),'Incomplete runtime manifest')
    for n in RUNTIME:need(sha(regular(CURRENT/n))==proof['runtime_files'][n],'Active runtime differs: '+n)
    need(regular(CURRENT/'candidate-path').read_text().strip()==str(CQ),'Active state differs')
    build=read_json(CURRENT/'bootstrap-build-proof.json');need(build['engine_sha256']==CURRENT_ENGINE,'Invalid link proof')
    need(sha(regular(CURRENT/'main-production-x86_64.o'))==build['main_object_sha256'],'Main object mismatch')
    need(sha(regular(CURRENT/'cpu-bridge-production.inc'))==build['bridge_sha256'],'Bridge mismatch')
    return data,proof,build

def stage_state(proof):
    q=NEXT/'state';q.mkdir(mode=0o700);(q/'volume').mkdir(mode=0o700);(q/'.wsl024.lock').touch(mode=0o600)
    before={n:tree_hash(CQ/n) for n in STATE}
    for n in STATE:
        run(['/bin/cp','-cRp',CQ/n,q/n],timeout=1200)
        need(tree_hash(q/n)==before[n],'State clone differs: '+n)
        need(shutil.disk_usage(RELEASES).free>=10*2**30,'Disk reserve breached')
    for n in ('wsl-engine','seq-broker','libunicorn.2.dylib','noah-hvf-036b.dylib'):
        copy(CURRENT/n,NEXT/n,proof['runtime_files'][n])
    (NEXT/'candidate-path').write_text(str(q)+'\n')
    write_json(NEXT/'runtime-profile.json',relocate_json(read_json(CURRENT/'runtime-profile.json')))
    policy=relocate(regular(CQ/'sandbox-devfs2-literal.sb').read_text());need(str(CURRENT) not in policy,'Old state reference in sandbox')
    for p in (q/'volume'/ROOTNAME,q/'owner-db',q/'proc-reg'):need(json.dumps(str(p)) in policy,'Sandbox binding missing '+str(p))
    (q/'sandbox-devfs2-literal.sb').write_text(policy);(q/'sandbox-devfs2-literal.sb').chmod(0o600)
    (NEXT/'wsl').write_text('#!/bin/sh\nexec /opt/local/bin/python3.13 -I '+shlex.quote(str(NEXT/'launch.py'))+' "$@"\n');(NEXT/'wsl').chmod(0o700)
    print('WSL0401_STATE_CLONED 3/3',flush=True)
    return before

def launcher(variant='normal',version=True):
    s=relocate(regular(CURRENT/'launch.py').read_text())
    if version:s=edit_once(s,'WSL for Mac 0.40 (Linux x86_64 / Ubuntu 16.04; Intel; dual profile)',VERSION+' (Linux x86_64 / Ubuntu 16.04; Intel; dual profile)')
    anchor="            env.pop('DARWIN_WSL_040_THREAD_PROFILE',None)"
    # A single change per variant; retain the broker and PIDFD policy.
    if variant=='native-library-search':extra="\n            env.pop('LD_LIBRARY_PATH',None)"
    elif variant=='conservative-cpu':extra="\n            env.pop('DARWIN_WSL_034D_SELECTIVE',None)"
    elif variant=='conservative-both':extra="\n            env.pop('LD_LIBRARY_PATH',None)\n            env.pop('DARWIN_WSL_034D_SELECTIVE',None)"
    elif variant=='normal':extra=''
    else:raise RuntimeError('Unknown variant')
    s=edit_once(s,anchor,extra.lstrip('\n')+'\n'+anchor if extra else anchor)
    compile(s,'launch.py','exec');(NEXT/'launch.py').write_text(s)
    (NEXT/'launch.py').chmod(0o600)

def rebuild_version(data,build):
    # Start from the exact published link inventory. Recompile only the
    # translation units containing the old UTS string. No binary patching.
    import runpy
    builder=runpy.run_path(str(RC/'build-040rc2.py'));ns=builder['load_runner'](RC/builder['DONOR_NAME'])
    api=ns['embedded']('wsl-for-mac-034b2-checkpoint-fix.py');base=api['BASE'];original=base/'source'
    db,entries=api['get_entries'](base,original);ref=read_json(api['PRIOR']/'report.json')
    need(sha(db)==ref['compile_database_sha256'] and len(entries)==33,'Compile database changed')
    headers=list((base/'abi-034b2-checkpoint-fix.7lkb03mv/dependency/x86_64').rglob('unicorn.h'));need(len(headers)==1,'Unicorn headers unavailable')
    old=read_json(RC/'proofs/native-report.json')['link_input_sha256'];expected=build['link_inputs'];work=NEXT/'version-build';work.mkdir(mode=0o700)
    src=work/'source';cache=work/'cache';cache.mkdir()
    records={};new_objects=[];inputs=[];libs=[];sdk=None
    try:
        for path,h in old.items():
            name=P(path).name
            p=regular(CURRENT/'main-production-x86_64.o') if name=='main-x86_64.o' else regular(RC/'objects'/name)
            need(sha(p)==expected[name],'Production link object mismatch: '+name)
            if p.suffix=='.a':
                need(b'WSL for Mac 0.34d' not in p.read_bytes(),'Unexpected version in archive');libs.append(p);continue
            if b'WSL for Mac 0.34d' in p.read_bytes():
                need(name in ('fs-x86_64.o','process-x86_64.o','019-sys.o'),'Unrecognized version-bearing object: '+name)
                file_name={'fs-x86_64.o':'fs.c','process-x86_64.o':'process.c','019-sys.o':'sys.c'}[name]
                matches=[(f,cwd,args) for f,cwd,args in entries if f.name==file_name and api['target_of'](args)=='noah']
                need(len(matches)==1,'Ambiguous version translation unit: '+name);f,cwd,args=matches[0]
                tree=P(path).parent/'source'
                if not tree.is_dir():tree=P(path).parent.parent.parent/'source'
                directory(tree);rel=f.relative_to(original);regular(tree/rel)
                # Preserve the exact corresponding source tree, not a later
                # CPU tree that could contain unrelated changes.
                if src.exists():shutil.rmtree(src)
                run(['/bin/cp','-cRp',tree,src],timeout=300)
                hdr=regular(src/'include/noah.h');hdr.write_text(version_header(hdr.read_text()))
                obj=work/name;flags=[x.replace(str(original),str(src)) for x in args]+['-I'+str(headers[0].parent.parent),'-DDW_UNICORN_ONLY=1']
                rc,log=api['run'](api['command'](flags,'x86_64',obj,cache),cwd=cwd)
                need(not rc and api['verify_object'](obj,'x86_64'),'Version compilation failed '+name+'\n'+log[-6000:])
                need(b'WSL for Mac 0.34d' not in obj.read_bytes() and VERSION.encode() in obj.read_bytes(),'Version object did not change correctly: '+name)
                if '-isysroot' in args:sdk=args[args.index('-isysroot')+1]
                new_objects.append(obj);records[name]={'before':sha(p),'after':sha(obj),'source':str(tree/rel),'source_sha256':sha(tree/rel),'header_before':sha(tree/'include/noah.h'),'header_after':sha(hdr)};p=obj
            inputs.append(p)
        need(len(inputs)==27 and len(libs)==1 and new_objects,'Invalid version link inventory')
        exe=work/'wsl-engine';rc,log=api['run']([api['CLANG'],'-arch','x86_64']+(['-isysroot',sdk] if sdk else [])+inputs+['-pthread','-lsqlite3','-lproc']+libs+['-o',exe]);need(not rc,'Version link failed\n'+log[-6000:])
        ent=work/'entitlements.plist';raw=subprocess.check_output(['/usr/bin/codesign','-d','--entitlements',':-',str(CURRENT/'wsl-engine')],timeout=30);plistlib.loads(raw);ent.write_bytes(raw)
        run(['/usr/bin/codesign','--force','--sign','-','--entitlements',ent,exe]);run(['/usr/bin/codesign','--verify','--strict',exe]);run(['/usr/bin/lipo',exe,'-verify_arch','x86_64'])
        need(VERSION.encode() in exe.read_bytes() and b'WSL for Mac 0.34d' not in exe.read_bytes(),'Version strings inconsistent')
        api['verify_pure_engine'](exe,'x86_64')
        saved=NEXT/'version-objects';saved.mkdir(mode=0o700)
        for obj in new_objects:copy(obj,saved/obj.name)
        shutil.copy2(src/'include/noah.h',NEXT/'noah-version.h')
        os.replace(exe,NEXT/'wsl-engine');REPORT['version_objects']=records;print('WSL0401_UTS_RELINK_OK',list(records),sha(NEXT/'wsl-engine'),flush=True)
    finally:shutil.rmtree(work)

APT_OFFLINE=r'''set -eu
found=0
for f in /var/lib/apt/lists/*_InRelease; do
 [ -f "$f" ] || continue
 echo "WSL0401_VERIFY $f"
 /usr/bin/apt-key --quiet --readonly verify --status-fd 1 "$f" || exit 81
 found=$((found+1))
done
[ "$found" -ge 1 ] || exit 82
printf 'WSL0401_OFFLINE_SIGNATURES=%s\n' "$found"
'''
APT_ONLINE=r'''set -eu
/usr/bin/apt-get -o Debug::Acquire::gpgv=true -o Acquire::Retries=0 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false update
printf 'WSL0401_APT_UPDATE_EXIT0\n'
'''
BAD_APT=re.compile(r'(?im)^(?:W:|E:|Err:|WARNING:)|Unknown error executing apt-key|NO_PUBKEY|BADSIG|ERRSIG|NODATA|EXPKEYSIG|REVKEYSIG|signature verification failed|failed to fetch|some index files failed|gpgv exited with status [1-9]')
def apt_pass(rc,text,online):
    if rc!=0 or BAD_APT.search(text):return False
    if online:
        return 'WSL0401_APT_UPDATE_EXIT0' in text.splitlines() and len(re.findall(r'(?m)^gpgv exited with status 0\s*$',text))>=4
    m=re.search(r'(?m)^WSL0401_OFFLINE_SIGNATURES=(\d+)$',text)
    return bool(m and int(m[1])>=1 and text.count('[GNUPG:] VALIDSIG')>=int(m[1]))

def run_capture(label,cmd,threads=False,timeout=240,root=True):
    trace=NEXT/'state/proc-reg/promotion.trace';need(not trace.is_symlink(),'Unsafe trace')
    if trace.exists():trace.unlink()
    args=[NEXT/'wsl']+(['--threads'] if threads else [])+(['--root'] if root else [])+['--timeout',str(timeout),'--','/bin/bash','-c',cmd]
    marker=NEXT/'.promotion-trace'
    trace_enabled=marker.exists()
    if label.endswith('online') and trace_enabled:marker.unlink()
    try:
        p=subprocess.run([str(x) for x in args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout+60)
    finally:
        if label.endswith('online') and trace_enabled:marker.touch(mode=0o600)
    out=p.stdout.decode(errors='replace');focus=[];tail=[]
    if trace.is_file():
        from collections import deque
        fd=deque(maxlen=150);last=deque(maxlen=100)
        with trace.open(errors='replace') as f:
            for line in f:
                last.append(line.rstrip()[:1000])
                if re.search(r'EXEC|REJECT|REFUS|CPU_ERROR|UNSUPPORTED|NOAH034A_EXIT status=[1-9]|NOAH033Y_RETURN nr=(?:56|57|58|59|61|72|90|91|92|93|105|106|113|114|116|117|119|122|123|126|157|202|257|268|269) ret=-',line):fd.append(line.rstrip()[:1000])
        focus=list(fd);tail=list(last);trace.unlink()
    REPORT.setdefault('cases',{})[label]={'exit':p.returncode,'output':out[-30000:],'trace_focus':focus,'trace_tail':tail}
    print('WSL0401_CASE',label,'exit',p.returncode,flush=True)
    if label.endswith('online') or p.returncode:print(out[-4000:],flush=True)
    return p.returncode,out

def quick_regression(base):
    need(identity(NEXT)==base and identity(NEXT,threads=True)==base,'Identity/ownership changed')
    for t in (False,True):
        out=guest(NEXT,'uname -v; cat /proc/sys/kernel/version; cat /proc/version',threads=t)
        lines=out.decode().splitlines();need(len(lines)==3 and lines[:2]==[VERSION,VERSION] and VERSION in lines[2],'UTS/proc version mismatch: '+repr(lines))
        guest(NEXT,'exit 37',expect=37,threads=t)
    # Use installed CPython (validated in 0.40). Do not install GCC/Make.
    cmd="""python3 - <<'PYTEST'
import socket
s,t=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
s.send(b'abc'); assert t.recv(16)==b'abc'; t.send(b'def'); assert s.recv(16)==b'def'
s.close();t.close();print('WSL0401_BROKER_ROUNDTRIP_OK')
PYTEST"""
    need(b'WSL0401_BROKER_ROUNDTRIP_OK' in guest(NEXT,cmd).splitlines(),'Broker roundtrip failed')
    cmd="""python3 - <<'PYTEST'
import threading
lock=threading.Lock(); counter=[0]
def worker():
 for i in range(1000):
  with lock: counter[0]+=1
threads=[threading.Thread(target=worker) for i in range(2)]
for t in threads:t.start()
for t in threads:t.join()
assert counter[0]==2000
print('WSL0401_PTHREAD_OK')
PYTEST"""
    need(b'WSL0401_PTHREAD_OK' in guest(NEXT,cmd,threads=True,timeout=90).splitlines(),'Thread regression')
    print('WSL0401_IDENTITY_VERSION_BROKER_PTHREAD_OK',flush=True)

def save_report():
    fd,n=tempfile.mkstemp(prefix='wsl-for-mac-0401-report-',suffix='.json',dir=HOME/'Downloads')
    with os.fdopen(fd,'w') as f:json.dump(REPORT,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    print('WSL0401_REPORT',n,flush=True)

def repair():
    need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Run as normal Intel macOS user')
    need(not os.path.lexists(NEXT),'Existing candidate: inspect first')
    data,proof,build=verify_current();free=shutil.disk_usage(RELEASES).free;need(free>=15*2**30,'Insufficient disk reserve')
    committed=False;created=False;q=NEXT/'state';REPORT.update(version='0.40.1',production_before=str(CURRENT),status='BLOCKED')
    with exclusive(CQ/'.wsl024.lock'):
        idle(CQ)
        try:
            NEXT.mkdir(mode=0o700);created=True;before=stage_state(proof);launcher(version=False)
            base=identity(NEXT);(NEXT/'.promotion-trace').touch(mode=0o600)
            # Reproduce on the same clone before touching the engine.
            rc,out=run_capture('040-baseline-offline',APT_OFFLINE);REPORT['baseline_offline_pass']=apt_pass(rc,out,False)
            rebuild_version(data,build)
            selected=None
            for variant in ('normal','native-library-search','conservative-cpu','conservative-both'):
                launcher(variant);rc,out=run_capture(variant+'-offline',APT_OFFLINE)
                if variant!='normal' and not apt_pass(rc,out,False):continue
                rc,out=run_capture(variant+'-online',APT_ONLINE,timeout=480)
                if apt_pass(rc,out,True):selected=variant;break
            if selected is None:
                # Useful contrast only: do not advertise a thread-only APT pass as a default fix.
                launcher('normal');rc,out=run_capture('threads-offline',APT_OFFLINE,threads=True)
                if apt_pass(rc,out,False):
                    rc,out=run_capture('threads-online',APT_ONLINE,threads=True,timeout=480);REPORT['threads_apt_pass']=apt_pass(rc,out,True)
                # Run the exact old engine/profile on the current clone, not the frozen 0.31 filesystem.
                # No promotion with the old engine. This isolates an actual backend regression.
                os.replace(NEXT/'wsl-engine',NEXT/'version-engine');copy(OLD/'wsl-engine',NEXT/'wsl-engine',PIN['wsl-engine'])
                old_launch=regular(OLD/'launch.py').read_text();(NEXT/'launch.py').write_text(old_launch)
                # Use original 0.31 profile with only its release/state paths relocated.
                saved=(NEXT/'runtime-profile.json').read_bytes();(NEXT/'runtime-profile.json').write_text(json.dumps(json_replace(read_json(OLD/'runtime-profile.json'),q,NEXT)))
                try:
                    rc,out=run_capture('031-control-offline',APT_OFFLINE);REPORT['old_engine_apt_key_pass']=apt_pass(rc,out,False)
                    if REPORT['old_engine_apt_key_pass']:
                        rc,out=run_capture('031-control-online',APT_ONLINE,timeout=480);REPORT['old_engine_apt_pass']=apt_pass(rc,out,True)
                finally:
                    (NEXT/'runtime-profile.json').write_bytes(saved);os.replace(NEXT/'version-engine',NEXT/'wsl-engine');launcher('normal')
                raise RuntimeError('Default APT verification still fails; no promotion. See report.')
            REPORT['selected_profile']=selected;print('WSL0401_APT_VERIFIED',selected,flush=True)
            quick_regression(base);idle(q)
            for n in STATE:need(tree_hash(CQ/n)==before[n],'Live state changed '+n)
            for n in RUNTIME:need(sha(CURRENT/n)==proof['runtime_files'][n],'Active runtime changed '+n)
            (NEXT/'.promotion-trace').unlink(missing_ok=True);(q/'proc-reg/promotion.trace').unlink(missing_ok=True)
            REPORT.update(status='PRE_SWITCH_PASS',engine_sha256=sha(NEXT/'wsl-engine'),runtime_files={n:sha(NEXT/n) for n in RUNTIME},rollback=str(CURRENT/'wsl'),broker_thread_unified=False,arm64_runtime_executed=False)
            write_json(NEXT/'maintenance-proof.json',REPORT);run(['/usr/bin/sudo','-v'],timeout=120)
            with exclusive(q/'.wsl024.lock'):
                switch(CURRENT/'wsl',NEXT/'wsl')
                out=subprocess.check_output([ENTRY,'--version'],timeout=30,text=True);need(out.startswith(VERSION+' ('),'Public version mismatch')
                write_json(NEXT/'activation.json',{'version':'0.40.1','status':'PRODUCTION_PASS','rollback':str(CURRENT/'wsl'),'engine_sha256':REPORT['engine_sha256']})
                committed=True
            REPORT['status']='PRODUCTION_PASS';print(out.strip(),flush=True);print('WSL0401_STORAGE_DELTA_BYTES',shutil.disk_usage(RELEASES).free-free,flush=True);print('WSL0401_VERDICT PRODUCTION_PASS',flush=True)
        except BaseException as e:
            REPORT['error']=repr(e)
            if not committed and entry_is(NEXT/'wsl'):switch(NEXT/'wsl',CURRENT/'wsl')
            if created and not committed:
                try:
                    if q.exists() and (q/'volume').exists():idle(q)
                    ps=subprocess.check_output(['/bin/ps','-axo','pid=,command='],text=True,timeout=20)
                    need(not any(str(NEXT) in line and line.strip().split(None,1)[0]!=str(os.getpid()) for line in ps.splitlines()),'Candidate process alive')
                    for d,_,_ in os.walk(NEXT,followlinks=False):need(not os.path.ismount(d),'Mounted subtree')
                    need(entry_is(CURRENT/'wsl'),'Active link mismatch');shutil.rmtree(NEXT)
                except Exception as cleanup:REPORT['cleanup_error']=repr(cleanup);print('WSL0401_RETAINED',cleanup,flush=True)
            raise
        finally:save_report()

def local_test():
    need(version_header('#define LINUX_VERSION "WSL for Mac 0.34d"')=='#define LINUX_VERSION "WSL for Mac 0.40.1"','version guard')
    valid='[GNUPG:] VALIDSIG abc\nWSL0401_OFFLINE_SIGNATURES=1\n';need(apt_pass(0,valid,False),'offline good');need(not apt_pass(0,valid+'W: Failed to fetch\n',False),'offline warn');need(not apt_pass(81,valid,False),'offline exit');need(not apt_pass(0,'WSL0401_OFFLINE_SIGNATURES=1\n',False),'offline no signature')
    good='gpgv exited with status 0\n'*4+'WSL0401_APT_UPDATE_EXIT0\n';need(apt_pass(0,good,True),'online good');need(not apt_pass(0,'WSL0401_APT_UPDATE_EXIT0\n',True),'online no proof');need(not apt_pass(0,good+'Unknown error executing apt-key\n',True),'online false success');need(not apt_pass(0,good+'gpgv exited with status 2\n',True),'online invalid');need(not apt_pass(0,good+'Err:1 mirror\n',True),'online err')
    print('WSL0401_LOCAL_GUARDS_OK 10/10')

if __name__=='__main__':
    ap=argparse.ArgumentParser(description='WSL 0.40.1 signed APT maintenance and UTS correction');ap.add_argument('--run',action='store_true');ap.add_argument('--selftest',action='store_true');a=ap.parse_args()
    local_test()
    if a.run:
        try:repair()
        except (Exception,KeyboardInterrupt) as e:print('WSL0401_BLOCKED',repr(e),file=sys.stderr,flush=True);print('WSL0401_VERDICT BLOCKED',flush=True);raise SystemExit(2)
    elif not a.selftest:ap.error('Specify --run or --selftest')
