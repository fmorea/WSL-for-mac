#!/opt/local/bin/python3.13
"""0.40: native thread-local RPC client object, no guest execution or installation."""
import argparse,fcntl,hashlib,io,json,os,pathlib,platform,shutil,socket,subprocess,sys,tempfile,zipfile
P=pathlib.Path
A=P.home()/'.noah/releases/0.40.dual.a96d801bb72c6cf1'; ENTRY=P('/opt/local/bin/wsl')
PIN='ef863e1f552bea38bcf93f7709cd10d80c6a55986bb5d2a951158ed928238ecc';ENGINE='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'; SOURCE='f78e153517bae042059ffd72dbcd28670847850bf20aa66ab51a60eb2e853cc5'
ROUTE='/* Explicitly bound private RPC lane. Caller retains FD ownership, and must\n * reserve the lane on its exclusively owned channel before starting a task.\n * No lazy allocation, no global RPC mutex, no fallback on wrong group. */\nstatic _Thread_local int dw_lane_primary=-1, dw_lane_private=-1;\nstatic _Thread_local pid_t dw_lane_pid;\nint dw_broker_lane_bind(int primary,int lane){\n    if(dw_lane_private>=0){errno=EBUSY;return -1;}\n    if(primary<0||lane<0||primary==lane){errno=EINVAL;return -1;}\n    int type=0;socklen_t len=sizeof type;\n    struct sockaddr_storage peer;socklen_t plen=sizeof peer;\n    if(fcntl(primary,F_GETFD)<0 || getsockopt(lane,SOL_SOCKET,SO_TYPE,&type,&len)<0 || getpeername(lane,(struct sockaddr*)&peer,&plen)<0)return -1;\n    if(type!=SOCK_STREAM||peer.ss_family!=AF_UNIX){errno=EINVAL;return -1;}\n    if(protect(lane)<0)return -1;\n    dw_lane_primary=primary;dw_lane_private=lane;dw_lane_pid=getpid();return 0;\n}\nint dw_broker_lane_unbind(void){\n    if(dw_lane_private<0){errno=ENOENT;return -1;}\n    if(dw_lane_pid!=getpid()){errno=ECHILD;return -1;}\n    int fd=dw_lane_private;dw_lane_private=dw_lane_primary=-1;dw_lane_pid=0;return fd;\n}\nstatic int dw_broker_lane_route(int fd){\n    if(dw_lane_private<0)return fd;\n    if(dw_lane_pid!=getpid()){errno=ECHILD;return -1;}\n    if(fd!=dw_lane_primary){errno=EXDEV;return -1;}\n    return dw_lane_private;\n}\n'
TEST='#include "seqbroker.h"\n#include <assert.h>\n#include <errno.h>\n#include <pthread.h>\n#include <poll.h>\n#include <stdatomic.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n#include <sys/wait.h>\n#include <fcntl.h>\nstatic int base, lanes[4];static uint64_t r,w,x,y;static atomic_int ready;static int done[4];\nstatic struct dw_broker_reply rpc(unsigned op,uint64_t id,unsigned n,int timeout,const void *in,void *out){\n struct dw_broker_request q={.op=op,.handle=id,.length=n,.timeout_ms=timeout};struct dw_broker_reply z={0};\n if(dw_broker_call(base,&q,in,&z,out,out?n:0)){perror("rpc");abort();}return z;\n}\nstatic void *worker(void *p){unsigned i=(unsigned)(uintptr_t)p;assert(dw_broker_lane_bind(base,lanes[i])==0);\n assert(dw_broker_lane_bind(base,lanes[i])==-1&&errno==EBUSY);\n struct dw_broker_request q={.op=DW_B_READY,.handle=r};struct dw_broker_reply z={0};\n assert(dw_broker_call(lanes[i],&q,NULL,&z,NULL,0)==-1&&errno==EXDEV);\n assert(dw_broker_fork_channel(base,NULL,0)==-1&&errno==EOPNOTSUPP);\n if(i==0){atomic_store(&ready,1);assert(rpc(DW_B_WAIT_READ,x,0,2000,NULL,NULL).result&POLLIN);char b[4];assert(rpc(DW_B_RECV,x,4,0,NULL,b).length==4&&!memcmp(b,"wake",4));}\n if(i==1){while(!atomic_load(&ready))usleep(1000);usleep(30000);assert(rpc(DW_B_SEND,y,4,0,"wake",NULL).result==4);}\n if(i==2){int f[2];uint64_t id;assert(!pipe(f));assert(!dw_broker_native_open(base,f[0],&id));assert(id);rpc(DW_B_CLOSE,id,0,0,NULL,NULL);close(f[0]);close(f[1]);}\n if(i==3){int extra=dw_broker_thread_channel(base);assert(extra>=0);close(extra);}\n for(unsigned j=0;j<200;j++){uint32_t pair[2]={i,j};assert(rpc(DW_B_VPIPE_WRITE,w,sizeof pair,0,pair,NULL).result==sizeof pair);}\n assert(dw_broker_lane_unbind()==lanes[i]);close(lanes[i]);assert(dw_broker_lane_unbind()==-1&&errno==ENOENT);done[i]=1;return NULL;\n}\nint main(int argc,char **argv){assert(argc==2);alarm(15);base=atoi(argv[1]);assert(dw_broker_lane_bind(base,base)==-1&&errno==EINVAL);\n struct dw_broker_reply z=rpc(DW_B_VPIPE_PAIR,0,0,0,NULL,NULL);r=z.first;w=z.second;\n z=rpc(DW_B_PAIR,0,0,0,NULL,NULL);x=z.first;y=z.second;\n for(int i=0;i<4;i++){lanes[i]=dw_broker_thread_channel(base);assert(lanes[i]>=0);}\n pthread_t t[4];for(unsigned i=0;i<4;i++)assert(!pthread_create(&t[i],NULL,worker,(void*)(uintptr_t)i));\n for(int i=0;i<4;i++){assert(!pthread_join(t[i],NULL));assert(done[i]);}\n puts("CLIENT_PASS independent_rpc_and_blocking_wait");puts("CLIENT_PASS native_scm_rights_and_nested_lane");puts("CLIENT_PASS explicit_bind_and_wrong_group_rejection");\n uint32_t data[1600];assert(rpc(DW_B_VPIPE_READ,r,sizeof data,0,NULL,data).length==sizeof data);unsigned char seen[4][200]={0};for(int i=0;i<1600;i+=2){unsigned a=data[i],b=data[i+1];assert(a<4&&b<200&&!seen[a][b]);seen[a][b]=1;}puts("CLIENT_PASS atomic_800_writes");\n int extra=dw_broker_thread_channel(base);assert(extra>=0);assert(!dw_broker_lane_bind(base,extra));pid_t child=fork();assert(child>=0);if(!child){struct dw_broker_request q={.op=DW_B_READY,.handle=r};struct dw_broker_reply a={0};_exit(dw_broker_call(base,&q,NULL,&a,NULL,0)==-1&&errno==ECHILD?0:1);}int st;assert(waitpid(child,&st,0)==child&&WIFEXITED(st)&&!WEXITSTATUS(st));assert(dw_broker_lane_unbind()==extra);close(extra);puts("CLIENT_PASS inherited_tls_rejected");\n rpc(DW_B_CLOSE,r,0,0,NULL,NULL);rpc(DW_B_CLOSE,w,0,0,NULL,NULL);rpc(DW_B_CLOSE,x,0,0,NULL,NULL);rpc(DW_B_CLOSE,y,0,0,NULL,NULL);close(base);puts("CLIENT_PASS main_channel_preserved");return 0;}\n'
def need(ok,msg):
 if not ok:raise RuntimeError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def edit(s,a,b):
 need(s.count(a)==1,'source anchor '+a);return s.replace(a,b)
def patch(w):
 c=w/'src/net/seqbroker.c';h=w/'src/net/seqbroker.h';s=c.read_text();t=h.read_text()
 s=edit(s,'static int input_op(uint32_t op)',ROUTE+'\nstatic int input_op(uint32_t op)')
 for a in ('struct dw_broker_reply *r,void *output,size_t cap) {','static int native_fd_call(int fd,const struct dw_broker_request *q,int target,struct dw_broker_reply *r){','static int new_channel(int fd,const uint64_t *ids,size_t count,uint32_t op) {'):
  s=edit(s,a,a+'\n    fd=dw_broker_lane_route(fd);if(fd<0)return -1;'+ ('\n    if(op==DW_B_FORK_CHANNEL&&dw_lane_private>=0){errno=EOPNOTSUPP;return -1;}' if a.startswith('static int new_channel') else ''))
 t=edit(t,'int dw_broker_thread_channel(int control);','int dw_broker_thread_channel(int control);\nint dw_broker_lane_bind(int primary,int lane);\nint dw_broker_lane_unbind(void);')
 c.write_text(s);h.write_text(t);(w/'route-test.c').write_text(TEST)
def unpack(z,w):
 need(sha(z)==SOURCE,'source bundle hash');
 with zipfile.ZipFile(z) as f:
  rows=dict((n,h) for h,n in (l.split('  ',1) for l in f.read('SHA256SUMS').decode().splitlines()))
  need(len(f.namelist())==len(set(f.namelist())) and set(f.namelist())==set(rows)|{'SHA256SUMS'},'bundle inventory')
  for n,h in rows.items():
   p=P(n);need(not p.is_absolute() and '..' not in p.parts,'unsafe name');data=f.read(n);need(hashlib.sha256(data).hexdigest()==h,'bundle pin '+n)
   dst=w/p;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(data)
def clean():return {k:v for k,v in os.environ.items() if not k.startswith(('DARWIN_WSL_','DYLD_'))}
def call(cmd,**kw):return subprocess.run(list(map(str,cmd)),check=True,timeout=60,env=clean(),**kw)
def replay(binary,client):
 a,b=socket.socketpair(); env=dict(clean(),DARWIN_WSL_BROKER_THREAD_LANES='1',DARWIN_WSL_BROKER_MAX_CLIENTS='256',DARWIN_WSL_BROKER_VPIPE_029F699J='1',DARWIN_WSL_BROKER_NATIVEWATCH_029F6='1',DARWIN_WSL_BROKER_NATIVEOFD_029F62='1')
 p=None
 try:
  p=subprocess.Popen([str(binary),'--dw-broker-serve',str(b.fileno())],env=env,pass_fds=(b.fileno(),),stdin=subprocess.DEVNULL);b.close()
  out=subprocess.check_output([str(client),str(a.fileno())],pass_fds=(a.fileno(),),env=clean(),timeout=20,text=True);print(out,end='',flush=True)
  need(len(set(l for l in out.splitlines() if l.startswith('CLIENT_PASS ')))==6,'client markers')
  a.close();need(p.wait(timeout=5)==0,'broker exit');return out
 finally:
  a.close();b.close()
  if p is not None and p.poll() is None:p.kill();p.wait()
def run(local=None):
 stage=A/'thread-lanes-candidate';z=local if local else stage/'source.zip'
 if not local:
  need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Intel normal user')
  need(ENTRY.is_symlink() and ENTRY.resolve()==A/'wsl' and A.resolve()==A and A.stat().st_uid==os.getuid(),'active release')
  need(stage.is_dir() and stage.resolve()==stage,'staged broker path')
  need(sha(A/'seq-broker')==PIN and sha(A/'wsl-engine')==ENGINE,'active binary pins')
  report=json.loads((stage/'report.json').read_text());need(report['status']=='NATIVE_THREAD_LANES_STAGED' and report['source_sha256']==SOURCE and report['engine_sha256']==ENGINE and report['production_broker_sha256']==PIN,'native report');binary=stage/'seq-broker';need(sha(binary)==report['binary_sha256'],'staged binary hash')
  call(['/usr/bin/codesign','--verify','--strict',binary]);call(['/usr/bin/lipo',binary,'-verify_arch','x86_64'])
 with tempfile.TemporaryDirectory(prefix='wsl040-client-') as d:
  w=P(d);unpack(z,w);patch(w);net=w/'src/net';cc='cc' if local else '/usr/bin/clang';opts=[] if local else ['-arch','x86_64'];obj=w/'seqbroker-client.o';test=w/'route-test'
  if local:
   binary=w/'broker';call([cc,'-O3','-std=gnu11','-pthread',*[net/(n+'.c') for n in ('seqbroker','seqcore','seqbroker_main','seqbroker_test','seqbroker_dynamic_test','pipe_atomic_core')],'-o',binary])
  call([cc,*opts,'-O3','-std=gnu11','-pthread','-DDW_BROKER_CLIENT_ONLY','-c',net/'seqbroker.c','-o',obj]);call([cc,*opts,'-O3','-std=gnu11','-pthread','-I'+str(net),w/'route-test.c',obj,'-o',test]);out=replay(binary,test)
  print('WSL040_CLIENT_NATIVE_PASS 6/6',flush=True)
  if local:return
  lock=A/'state/.wsl024.lock';need(lock.is_file() and not lock.is_symlink(),'lock')
  with lock.open('r+') as f:
   fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);need(ENTRY.resolve()==A/'wsl' and sha(A/'seq-broker')==PIN and sha(A/'wsl-engine')==ENGINE and sha(binary)==report['binary_sha256'],'runtime changed')
   dst=stage/'client';need(not dst.exists(),'client already staged; preserve it')
   temp=P(tempfile.mkdtemp(prefix='.client-',dir=stage))
   try:
    for n in ('seqbroker.c','seqbroker.h','seqcore.h'):shutil.copy2(net/n,temp/n)
    shutil.copy2(obj,temp/obj.name);shutil.copy2(w/'route-test.c',temp/'route-test.c');(temp/'native.log').write_text(out)
    rec={'status':'NATIVE_RPC_CLIENT_STAGED','engine_integrated':False,'production_changed':False,'broker_sha256':sha(binary),'source_bundle_sha256':SOURCE,'files':{p.name:sha(p) for p in temp.iterdir()}}
    (temp/'report.json').write_text(json.dumps(rec,indent=2)+'\n');os.rename(temp,dst)
   finally:
    if temp.exists():shutil.rmtree(temp)
  print('WSL040_CLIENT_STAGED',dst,flush=True);print('WSL040_CLIENT_VERDICT NATIVE_RPC_CLIENT_STAGED',flush=True)
if __name__=='__main__':
 p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group(required=True);g.add_argument('--run',action='store_true');g.add_argument('--selftest',type=P);a=p.parse_args()
 try:run(a.selftest)
 except (Exception,KeyboardInterrupt) as e:print('WSL040_CLIENT_BLOCKED',repr(e),flush=True);sys.exit(1)
