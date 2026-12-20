#!/opt/local/bin/python3.13
"""0.40 dual-profile release: default broker IPC, explicit --threads (no broker or pidfd extensions). Never writes to 0.31 guest state.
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

def promote():
    need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0 and os.getuid()==os.geteuid(),'Run as ordinary user on Intel macOS')
    data=verify_inputs(); need(entry_is(OLD/'wsl'),'Expected active 0.31 link'); need(not os.path.lexists(NEW),'Target exists; inspect before retry')
    # Reserve 15 GiB even if clonefile falls back to copying. cp -c requests
    # APFS cloning; size verification is independent of clone implementation.
    free=shutil.disk_usage(RELEASES).free; need(free>=15*2**30,'Insufficient disk reserve')
    q=NEW/'state'; owned=False; committed=False; switched=False
    with exclusive(OLDQ/'.wsl024.lock'):
        idle(OLDQ); before=source_snapshot()
        aux={str(p):sha(p) for p in (OLD/'runtime-profile.json',OLD/'seq-broker',OLD/'candidate-path',OLDQ/'sandbox-devfs2-literal.sb')}
        try:
            NEW.mkdir(mode=0o700); owned=True; q.mkdir(mode=0o700); (q/'volume').mkdir(mode=0o700); (q/'.wsl024.lock').touch(mode=0o600)
            for name in STATE:
                run(['/bin/cp','-cRp',OLDQ/name,q/name],timeout=1200)
                need(tree_hash(q/name)==before[name],'State clone differs: '+name)
                need(shutil.disk_usage(RELEASES).free>=10*2**30,'Disk reserve breached')
            print('WSL040_PRODUCTION_STATE_CLONED 3/3',flush=True)
            (NEW/'candidate-path').write_text(str(q)+'\n')
            profile=read_json(OLD/'runtime-profile.json'); need(set(('guest','broker'))<=profile.keys(),'Unexpected runtime profile')
            write_json(NEW/'runtime-profile.json',json_replace(profile,q,NEW))
            s=regular(OLDQ/'sandbox-devfs2-literal.sb').read_text(); newpol=replaced(s,q,NEW)
            for p in (q/'volume'/ROOTNAME,q/'owner-db',q/'proc-reg'): need(json.dumps(str(p)) in newpol,'Sandbox binding missing '+str(p))
            (q/'sandbox-devfs2-literal.sb').write_text(newpol+'\n(allow file-read* (literal '+json.dumps(str(NEW/'libunicorn.2.dylib'))+'))\n'); (q/'sandbox-devfs2-literal.sb').chmod(0o600)
            copy(OLD/'seq-broker',NEW/'seq-broker',aux[str(OLD/'seq-broker')]); copy(OLD/'wsl-engine',NEW/'wsl-engine',PIN['wsl-engine'])
            copy(RC/'bin/libunicorn.2.dylib',NEW/'libunicorn.2.dylib',LIB)
            # Keep the original launcher logic; a relative shell entrypoint
            # avoids relying on unknown absolute paths in the old Mach-O stub.
            (NEW/'wsl').write_text('#!/bin/sh\nexec /opt/local/bin/python3.13 -I '+shlex.quote(str(NEW/'launch.py'))+' "$@"\n'); (NEW/'wsl').chmod(0o700)
            src=regular(OLD/'launch.py').read_text(); (NEW/'launch.py').write_text(launch_source(src))
            base=identity(NEW); old_inventory=compiler_inventory(NEW); idle(q); print('WSL040_CONTROL_CLONE_OK',flush=True)
            print('WSL040_GCC_CONTROL',old_inventory,flush=True)
            probes=xenial_fixtures(data)
            broker_reference=broker_check(NEW,probes)
            print('WSL040_BROKER_CONTROL_PASS',flush=True)
            # Never modify the verified RC; recompile only the bootstrap translation unit.
            (NEW/'wsl-engine').unlink()
            new_engine_sha=build_production_engine(NEW,data)
            copy(RC/'bin/noah-hvf-036b.dylib',NEW/'noah-hvf-036b.dylib',data['files']['bin/noah-hvf-036b.dylib'])
            (NEW/'launch.py').write_text(launch_source(src,True)); (NEW/'.promotion-trace').touch(mode=0o600)
            need(identity(NEW)==base,'Candidate guest identity/ownership/package state differs from 0.31')
            print('WSL040_IDENTITY_MATCH normal+root',flush=True)
            inventory=compiler_inventory(NEW); need(inventory==old_inventory,'Compiler availability differs between old and new engines: '+repr((old_inventory,inventory)))
            print('WSL040_GCC_INVENTORY_MATCH',inventory,flush=True)
            need(identity(NEW,threads=True)==base,'Thread profile identity differs from 0.31')
            need(compiler_inventory(NEW,threads=True)==old_inventory,'Thread profile compiler inventory differs')
            application_proof=application(NEW,inventory,data,probes,broker_reference); need(identity(NEW)==base and identity(NEW,threads=True)==base,'Application tests changed identity or package state'); idle(q)
            trace=q/'proc-reg/promotion.trace'; need(trace.is_file() and not trace.is_symlink(),'No native trace from production launcher')
            marker='NOAH039L3_CPU_SLICE count=50000 timeout_us=0'
            with trace.open(errors='replace') as f: need(any(marker in line for line in f),'Counted CPU path not observed')
            with trace.open(errors='replace') as f: need(any('NOAH040_PROD_BOOT_OK' in line for line in f),'Production C bootstrap not observed')
            with trace.open(errors='replace') as f: need(any('NOAH040_BROKER_THREAD_REFUSED_BEFORE_ADMISSION' in line for line in f),'Early broker guard not observed')
            with trace.open(errors='replace') as f: need(any('NOAH035E_THREAD_MODE_ACTIVE' in line for line in f),'Native thread mode not observed')
            trace.unlink(); (NEW/'.promotion-trace').unlink()
            need(sha(NEW/'wsl-engine')==new_engine_sha and sha(NEW/'libunicorn.2.dylib')==LIB,'Runtime bytes changed')
            run(['/usr/bin/codesign','--verify','--strict',NEW/'wsl-engine']); run(['/usr/bin/lipo',NEW/'wsl-engine','-verify_arch','x86_64'])
            need(source_snapshot()==before and all(sha(P(p))==h for p,h in aux.items()) and all(sha(OLD/n)==h for n,h in PIN.items()),'Old production changed')
            idle(OLDQ); idle(q); print('WSL040_ROLLBACK_UNCHANGED',flush=True)
            proof={'version':'0.40','engine_sha256':new_engine_sha,'parent_rc_engine_sha256':ENG,'unicorn_sha256':LIB,'candidate':str(RC),'rollback_entry':str(OLD/'wsl'),'rollback_state':str(OLDQ),'new_state':str(q),'rollback_state_sha256':before,'identity_sha256':base,'application_proof':application_proof,'runtime_files':{n:sha(NEW/n) for n in ('wsl','launch.py','wsl-engine','libunicorn.2.dylib','seq-broker','runtime-profile.json','candidate-path','noah-hvf-036b.dylib')},'arm64_runtime_executed':False,'general_hvf_backend':False,'status':'PRE_SWITCH_DUAL_PROFILE_PASS'}
            write_json(NEW/'promotion-proof.json',proof)
            print('WSL040_PRODUCTION_GATE_PASS',flush=True)
            run(['/usr/bin/sudo','-v'],timeout=120)
            switch(OLD/'wsl',NEW/'wsl'); switched=True
            out=subprocess.check_output([ENTRY,'--version'],timeout=30,text=True)
            need(out.startswith('WSL for Mac 0.40 '),'Public launcher version mismatch')
            write_json(NEW/'activation.json',{'version':'0.40','status':'DUAL_PROFILE_PRODUCTION_PASS','entry':str(ENTRY),'target':str(NEW/'wsl'),'rollback':str(OLD/'wsl'),'engine_sha256':new_engine_sha})
            committed=True
            print(out.strip(),flush=True); print('WSL040_PRODUCTION',NEW,flush=True); print('WSL040_ROLLBACK',OLD,flush=True); print('WSL040_STORAGE_DELTA_BYTES',shutil.disk_usage(RELEASES).free-free,flush=True); print('WSL040_VERDICT DUAL_PROFILE_PRODUCTION_PASS',flush=True)
        except BaseException:
            # Even a failure between mv and return is recoverable by checking
            # the real public pointer rather than a local Boolean alone.
            if not committed and entry_is(NEW/'wsl'):
                switch(NEW/'wsl',OLD/'wsl'); print('WSL040_ROLLBACK_RESTORED',flush=True)
            if owned and not committed:
                try: cleanup_failed(q)
                except Exception as e: print('WSL040_RETAINED_FOR_SAFETY',e,file=sys.stderr,flush=True)
            raise

def selftest():
    sample="""def main():
    args=sys.argv[1:]; vr='0'; timeout=None
    if args==['--version']:
        print('WSL for Mac 0.31 (Linux x86_64 / Ubuntu 16.04; consolidated)'); return 0
    if args==['--help']:
        print('wsl [--root] [--timeout seconds]. One active guest invocation at a time.'); return 0
    while args:
        if args[0]=='--root': vr='1'; args=args[1:]
        else: break
    if True:
        if True:
            env.update(profile['guest'])
            left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
            try:
                broker=subprocess.Popen(prefix+[str(D/'seq-broker')])
                env['DARWIN_WSL_BROKER_FDS']=str(left.fileno())
                child=subprocess.Popen(prefix+[str(D/'wsl-engine')])
            finally:
                left.close(); right.close()
            if pending: on_signal(pending[-1],None)
"""
    out=launch_source(sample,True);tree=ast.parse(out)
    need('if thread_profile:' in out and 'DARWIN_WSL_040_THREAD_PROFILE' in out and "key.startswith('DARWIN_WSL_PIDFD_')" in out and "str(D/'seq-broker')" in out,'Dual launcher contract failed')
    need(launch_source(sample)==sample,'Original launcher modified')
    need('env.pop' in out and 'close_fds=True' in out,'Profile isolation absent')
    import struct
    raw=bytearray(64);raw[:7]=b'\x7fELF\x02\x01\x01';struct.pack_into('<HH',raw,16,2,62)
    with tempfile.TemporaryDirectory() as td:
        root=P(td).resolve();p=root/'f';p.write_bytes(raw);need(fixture_bytes(p,root)==raw,'Fixture parser failed')
        p.write_bytes(b'bad')
        try:fixture_bytes(p,root)
        except RuntimeError:pass
        else:raise RuntimeError('Invalid ELF accepted')
    cmd=fixture_command({'thread':bytes(raw)},'./thread\n')
    need('/usr/bin/sha256sum -c -' in cmd and 'chmod 700 thread' in cmd and './thread' in cmd,'Fixture integrity gate failed')
    print('WSL040_DUAL_PROFILE_SELFTEST_OK 5/5',flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True);g.add_argument('--run-dual-profile',action='store_true');g.add_argument('--selftest',action='store_true');a=p.parse_args()
    if a.selftest: selftest(); return 0
    try: promote();return 0
    except (Exception,KeyboardInterrupt) as e: print('WSL040_BLOCKED',repr(e),file=sys.stderr,flush=True);print('WSL040_VERDICT BLOCKED',flush=True);return 2
if __name__=='__main__': raise SystemExit(main())
