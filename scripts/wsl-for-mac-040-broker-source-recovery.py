#!/opt/local/bin/python3.13
"""WSL 0.40: recover exact 029f699t sources by SHA-256, then scale only the broker."""
import io, tarfile, zipfile, resource, shutil, difflib, argparse, array, ast, contextlib, errno, fcntl, hashlib, json, os, pathlib, platform, plistlib, re, select, socket, stat, struct, subprocess, sys, tempfile, time
P=pathlib.Path
HOME=P.home(); ACTIVE=HOME/'.noah/releases/0.40.dual.a96d801bb72c6cf1'; ENTRY=P('/opt/local/bin/wsl'); Q=ACTIVE/'state'
PIN='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'
KEY='DARWIN_WSL_BROKER_MAX_CLIENTS'; MAX=256
# Exact 029f699 family wire ABI: request 96 bytes, reply 112 bytes,
# DW_B_FORK_CHANNEL=21, SCM_RIGHTS in request after header, 0x46 byte.
REQUEST=struct.Struct('<IIIiQQ8Q'); REPLY=struct.Struct('<iiIIIIQQII8Q')
HEADER=REQUEST.pack(21,0,0,0,0,0,*([0]*8))
BAD=re.compile(r'(?im)^(?:W:|E:|Err:)|Unknown error executing apt-key|NO_PUBKEY|BADSIG|ERRSIG|NODATA|EXPKEYSIG|REVKEYSIG|failed to fetch|some index files failed|gpgv exited with status [1-9]')
CMD=['--root','--timeout','180','--','/usr/bin/apt-get','-o','Debug::Acquire::gpgv=true','-o','Acquire::Retries=0','-o','Acquire::http::Timeout=8','-o','Acquire::https::Timeout=8','-o','Acquire::AllowInsecureRepositories=false','-o','Acquire::AllowDowngradeToInsecureRepositories=false','-o','APT::Get::AllowUnauthenticated=false','update']
def need(ok,msg):
 if not ok: raise RuntimeError(msg)
def sha_bytes(b):return hashlib.sha256(b).hexdigest()
def sha(p):return sha_bytes(p.read_bytes())
def owned(p,directory=False):
 need(not p.is_symlink() and (p.is_dir() if directory else p.is_file()) and p.resolve()==p and p.stat().st_uid==os.getuid(),'Unsafe path: '+str(p));return p
def recv_exact(s,n):
 out=bytearray()
 while len(out)<n:
  b=s.recv(n-len(out))
  if not b:raise RuntimeError('Unexpected broker EOF; wire ABI not verified')
  out.extend(b)
 return bytes(out)
def request_child(root):
 local,remote=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
 try:
  root.sendall(HEADER)
  sent=root.sendmsg([b'F'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[remote.fileno()]))]);need(sent==1,'Incomplete SCM_RIGHTS request')
  r=REPLY.unpack(recv_exact(root,REPLY.size));need(r[2]==0 and r[0]>=0,'Unexpected broker fork response')
  if r[0]:local.close();return None,r[0]
  return local,0
 except BaseException:
  local.close();raise
 finally:remote.close()
def measure(command,env,limit=MAX):
 root,server=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM);root.settimeout(2.0)
 held=[];p=None;reclaim=False;start=time.monotonic();details={}
 try:
  p=subprocess.Popen([str(x) for x in command]+[str(server.fileno())],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(server.fileno(),),close_fds=True)
  server.close()
  # Hold channels simultaneously, without guest processes, until the broker
  # explicitly rejects a new channel. Only the EAGAIN reply is accepted.
  for _ in range(limit+1):
   need(time.monotonic()-start<12,'Native broker probe deadline')
   child,e=request_child(root)
   if e:
    need(e==errno.EAGAIN,'Broker returned host errno '+str(e)+' instead of EAGAIN');break
   held.append(child)
  else:raise RuntimeError('No capacity boundary within source-defined maximum')
  cap=1+len(held);need(2<=cap<=limit,'Unexpected capacity '+str(cap))
  # Release exactly one channel and verify that the server reclaims it.
  held.pop().close();deadline=time.monotonic()+1.0
  while time.monotonic()<deadline:
   child,e=request_child(root)
   if not e:
    held.append(child);reclaim=True;break
   need(e==errno.EAGAIN,'Unexpected reclaim errno '+str(e));time.sleep(.01)
  need(reclaim,'Broker did not reclaim a released channel')
  details={'capacity':cap,'server_eagain':e if not reclaim else errno.EAGAIN,'reclaim':reclaim,'elapsed_seconds':round(time.monotonic()-start,6)}
 finally:
  for s in held:s.close()
  root.close();server.close()
  if p is not None:
   try:out,err=p.communicate(timeout=2)
   except subprocess.TimeoutExpired:
    p.terminate()
    try:out,err=p.communicate(timeout=1)
    except subprocess.TimeoutExpired:p.kill();out,err=p.communicate()
   details.update(server_exit=p.returncode,stderr=err.decode(errors='replace')[-2000:])
 need(details.get('server_exit')==0,'Broker failed to shut down normally: '+repr(details))
 return details

def patched_launcher(src):
 # Read the same profile the public launcher reads, but change only the
 # broker's environment for this test. Never alter the original launcher.
 t=ast.parse(src);matches=[];calls=[]
 for n in ast.walk(t):
  if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='profile' for x in n.targets):
   if 'runtime-profile.json' in (ast.get_source_segment(src,n) or ''):matches.append(n)
  if isinstance(n,ast.Call):
   for kw in n.keywords:
    v=kw.value
    if kw.arg=='env' and isinstance(v,ast.Subscript) and isinstance(v.value,ast.Name) and v.value.id=='profile' and isinstance(v.slice,ast.Constant) and v.slice.value=='broker':calls.append(n)
 need(len(matches)==1 and len(calls)==1,'Unknown launcher profile contract')
 n=matches[0];lines=src.splitlines(keepends=True);line=lines[n.end_lineno-1];need(line.endswith('\n'),'Profile assignment must end on a line')
 need(not line.rstrip().endswith('\\'),'Unexpected profile assignment')
 indent=' '*n.col_offset;lines.insert(n.end_lineno,indent+f"profile['broker'][{KEY!r}] = {str(MAX)!r}\n")
 result=''.join(lines);compile(result,'capacity-test-launch.py','exec');return result

def signed_pass(rc,out):
 return rc==0 and not BAD.search(out) and len(re.findall(r'(?m)^gpgv exited with status 0\s*$',out))>=4 and len(re.findall(r'(?m)^Got trusted VALIDSIG, key ID:',out))>=4

def atomic(p,b,mode):
 fd,name=tempfile.mkstemp(prefix='.'+p.name+'.',dir=p.parent);tmp=P(name)
 try:
  with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),mode);f.write(b);f.flush();os.fsync(f.fileno())
  os.replace(tmp,p)
 finally:
  if tmp.exists():tmp.unlink()
def serialize(v):return (json.dumps(v,indent=2,sort_keys=True)+'\n').encode()
@contextlib.contextmanager
def idle_lock():
 with owned(Q/'.wsl024.lock').open('a') as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  need(ENTRY.is_symlink() and ENTRY.resolve()==ACTIVE/'wsl','Production pointer changed')
  data=plistlib.loads(subprocess.check_output(['/usr/bin/hdiutil','info','-plist'],timeout=10));img=Q/'rootfs.sparsebundle'
  need(not os.path.ismount(Q/'volume') and not any(P(x['image-path']).resolve()==img.resolve() for x in data.get('images',[]) if x.get('image-path')),'Ubuntu image still attached; close WSL')
  yield


BROKER_PIN='9dd390055d5045e794ef40da80fdbffc7eb8edcc359e6084b6258432da7a84d9'
SOURCE_PINS={
 'src/net/seqbroker.c':'adfe25ea956b8298dc10e14562062d51ee9bef65c1a9f244b4529ee769bb523c',
 'src/net/seqbroker.h':'7dcdfe2db7f5f0a556685a51bef16fffed77b3d683b9fe2cbc2f9c2d000c8927',
 'src/net/pipe_atomic_core.c':'66b5f2af45ddcd44cc75c2ddb9ca2002ac981e9227769579ad9c19d37d1bd457',
 'src/net/pipe_atomic_core.h':'1529472e628f8112e2e18fb9c0eb605f38892f575c88a30cbbd578e72b881846',
 'src/net/test-xfer.c':'de2f267de2573c2f830e1d01db5aadaccd2f4b8725c25359fe4229a6fb1a49e4',
 'src/net/seqcore.c':'4a5135579484a034647e0610e6d8682ccb81b683d5a9702b57225e86170a8804',
 'src/net/seqcore.h':'46a3b444ca1338110515c680eaf906e5a4410a235d3b4bf01ba4e3e98ccf5b59',
 'src/net/seqbroker_main.c':'9ace9f89163a434807edd89ad7108f17d7552aa440bef16f7a621672ad146b7f',
 'src/net/seqbroker_test.c':'d4292a6bb360035dcf4b646c583273459b0b988737cdb802ce23cb56b897d725',
 'src/net/seqbroker_dynamic_test.c':'9127313168d92d2fae3d0bcebe86c3b4f425bdb3af334393bafb0fa4c24f78a9',
 'src/proc/wsl028g1_lifetime.h':'c935c4c57b0058b81df776174ec986da16e8577bfbcee577ff43e91cccd3ed81',
 'src/proc/wsl028g3b3_identity.h':'39a8b8f9a21f820dc8963939797e0b0a2c069c0e5b66e7d859efafe0a6281a3f',
}
PARENT=HOME/'.noah/releases/0.24.nApHQHxO'
# The production server source is NOT the engine's client-only source tree.
SOURCES=[(PARENT/'abi-029f63.scriptadmit030ah.r1ujojem/broker-source',PARENT/'abi-029f63.scriptadmit030ah.r1ujojem/runtime/seq-broker'),
 (PARENT/'abi-029f63.portable032e.dmnojyqx/broker-source',PARENT/'abi-029f63.portable032e.dmnojyqx/runtime/seq-broker'),
 (PARENT/'abi-029f63.vpipereadvm.eert__q4/atomic-pair-transfer-029f699t.bd7zpibj/src',PARENT/'abi-029f63.vpipereadvm.eert__q4/atomic-pair-transfer-029f699t.bd7zpibj/dw-broker')]
def replace(s,a,b):
 need(s.count(a)==1,'Source anchor mismatch: '+a[:120]);return s.replace(a,b,1)
def patch_source(c,h):
 h=replace(h,'#define DW_BROKER_MAX_CLIENTS 32','#define DW_BROKER_MAX_CLIENTS 256')
 # Preserve ALL virtual-pipe logic and all request/reply layouts.
 # Start with the minimal capacity change, not the experimental scan rewrite.
 c=replace(c,'#include <sys/mman.h>','#include <sys/mman.h>\n#include <sys/resource.h>')
 c=replace(c,'    b->n=n;', '''    b->n=n;
    if(b->dynamic && n>32){
        struct rlimit rl;
        if(getrlimit(RLIMIT_NOFILE,&rl)<0){result=-1;goto done;}
        rlim_t wanted=(rlim_t)(n*2+DW_BROKER_SLOTS*DW_B_EP_WATCH+128);
        if(rl.rlim_cur<wanted){
            if(rl.rlim_max!=RLIM_INFINITY && wanted>rl.rlim_max)wanted=rl.rlim_max;
            if(wanted>rl.rlim_cur){rl.rlim_cur=wanted;if(setrlimit(RLIMIT_NOFILE,&rl)<0){result=-1;goto done;}}
        }
    }''')
 return c,h

def fd_budget():
 soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
 want=1024 if hard==resource.RLIM_INFINITY else min(1024,hard)
 need(want>=MAX+64,'Host FD hard limit too low for capacity probe')
 if soft!=resource.RLIM_INFINITY and soft<want:resource.setrlimit(resource.RLIMIT_NOFILE,(want,hard))

def recover_sources(work, roots, archives=(), budget=18):
 # Match bytes, not historical path or binary adjacency. Never execute archives.
 # Only accept named regular source members with the exact known SHA-256.
 deadline=time.monotonic()+budget;found={};seen={};errors=[];count=0
 by_name={P(k).name:k for k in SOURCE_PINS}
 def accept(name,data,origin):
  k=by_name.get(P(name).name)
  if k is None or k in found:return
  h=sha_bytes(data);seen.setdefault(k,[])
  if h!=SOURCE_PINS[k]:
   if len(seen[k])<8 and h not in [x['sha256'] for x in seen[k]]:seen[k].append({'path':origin,'sha256':h})
   return
  out=work/k.removeprefix('src/');out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data);found[k]=origin
  print('WSL040_SOURCE_RECOVERED',k,flush=True)
 def visit(p):
  nonlocal count
  if p.name not in by_name or by_name[p.name] in found:return
  try:
   if p.is_symlink() or not p.is_file() or p.stat().st_size>2*1024*1024:return
   count+=1;accept(p.name,p.read_bytes(),str(p))
  except OSError as e:
   if len(errors)<12:errors.append(str(e))
 # Search historical roots first, then all surviving .noah checkpoint trees.
 for root in roots:
  if not root.is_dir() or root.is_symlink():continue
  for path,dirs,files in os.walk(root,followlinks=False,onerror=lambda e:errors.append(str(e)) if len(errors)<12 else None):
   if len(found)==len(SOURCE_PINS) or time.monotonic()>=deadline:break
   dirs[:]=[d for d in dirs if not d.endswith(('.sparsebundle','.sparseimage','.app')) and d not in ('volume','full-root','rootfs','ubuntu','owner-db','proc-reg','.git','__pycache__','node_modules','cache','bands')]
   # Prefer broker-specific sources before generic engine source.
   dirs.sort(key=lambda d:(0 if d in ('broker-source','net','proc','src') else 1,d))
   for name in files:
    if name in by_name:visit(P(path)/name)
 # Archives are read, never extracted. Limit compressed file size, member
 # count and uncompressed bytes consumed; ignore links and non-source files.
 for arc in archives:
  if len(found)==len(SOURCE_PINS) or time.monotonic()>=deadline:break
  try:
   if arc.is_symlink() or not arc.is_file() or arc.stat().st_size>128*1024*1024:continue
   if arc.name.endswith('.zip'):
    with zipfile.ZipFile(arc) as z:
     for m in z.infolist()[:30000]:
      if time.monotonic()>=deadline or len(found)==len(SOURCE_PINS):break
      if P(m.filename).name in by_name and not m.is_dir() and m.file_size<=2*1024*1024:
       accept(m.filename,z.read(m),str(arc)+'!'+m.filename)
   else:
    with tarfile.open(arc,'r|*') as t:
     total=0
     for i,m in enumerate(t):
      total+=max(0,m.size)
      if i>=30000 or total>256*1024*1024 or time.monotonic()>=deadline or len(found)==len(SOURCE_PINS):break
      if m.isfile() and P(m.name).name in by_name and m.size<=2*1024*1024:
       f=t.extractfile(m)
       if f is not None:accept(m.name,f.read(),str(arc)+'!'+m.name)
  except (OSError,ValueError,RuntimeError,tarfile.TarError,zipfile.BadZipFile) as e:
   if len(errors)<12:errors.append(str(arc)+': '+str(e))
 return {'found':found,'missing':{k:v for k,v in SOURCE_PINS.items() if k not in found},'other_revisions':{k:v for k,v in seen.items() if k not in found},'files_hashed':count,'search_deadline_reached':time.monotonic()>=deadline,'errors':errors}

def find_source(report,work):
 archive=ACTIVE/'broker-source-029f699t.tar.gz'
 roots=[p for p,_ in SOURCES]+[ACTIVE,HOME/'.noah',HOME/'Downloads']
 archives=[archive]
 for p in (HOME/'Downloads',HOME/'.noah/releases',PARENT):
  if not p.is_dir():continue
  for f in sorted(p.iterdir()):
   name=f.name.lower()
   if ('wsl' in name or 'noah' in name or 'broker' in name or '029f' in name) and ('source' in name or '699t' in name or 'broker' in name) and name.endswith(('.tar.gz','.tgz','.tar.xz','.tar.bz2','.tar','.zip')):archives.append(f)
 # The saved source archive gets priority if it already exists.
 if archive.is_file():
  inventory=recover_sources(work,[],[archive],budget=3)
  if not inventory['missing']:
   report['source_recovery']=inventory;report['source_archive_sha256']=sha(archive);return work
 inventory=recover_sources(work,roots,list(dict.fromkeys(archives)))
 report['source_recovery']=inventory
 print('WSL040_SOURCE_INVENTORY',len(inventory['found']),len(SOURCE_PINS),flush=True)
 if inventory['missing']:
  for k,h in inventory['missing'].items():print('WSL040_SOURCE_MISSING',k,h,flush=True)
  raise RuntimeError('Exact sources incomplete; no compilation or APT attempted')
 # Preserve source itself before building. No historical workspace or rootfs copy.
 if not archive.exists():
  out=io.BytesIO()
  with tarfile.open(fileobj=out,mode='w:gz') as t:
   for k,h in sorted(SOURCE_PINS.items()):
    q=work/k.removeprefix('src/');need(sha(q)==h,'Recovery pin changed')
    t.add(q,arcname=k,recursive=False)
  atomic(archive,out.getvalue(),0o600)
 else:
  need(not archive.is_symlink(),'Unexpected source archive symlink')
  with tempfile.TemporaryDirectory(prefix='wsl040-archive-check-') as d:
   check=recover_sources(P(d),[],[archive],budget=3)
   need(not check['missing'],'Existing source archive is not the exact revision')
 report['source_archive_sha256']=sha(archive)
 print('WSL040_SOURCE_ARCHIVE_PINNED',archive,flush=True)
 return work

def build(source,work,output):
 for k,v in SOURCE_PINS.items():
  q=work/k;q.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source/k.removeprefix('src/'),q);need(sha(q)==v,'Copied source mismatch '+k)
 c=work/'src/net/seqbroker.c';h=work/'src/net/seqbroker.h';c0,h0=c.read_text(),h.read_text();c2,h2=patch_source(c0,h0);c.write_text(c2);h.write_text(h2)
 patch=''.join(difflib.unified_diff(c0.splitlines(True),c2.splitlines(True),fromfile='a/src/net/seqbroker.c',tofile='b/src/net/seqbroker.c'))+''.join(difflib.unified_diff(h0.splitlines(True),h2.splitlines(True),fromfile='a/src/net/seqbroker.h',tofile='b/src/net/seqbroker.h'))
 # Compile only the standalone broker target, not Noah or the guest.
 sdk=subprocess.check_output(['/usr/bin/xcrun','--show-sdk-path'],text=True,timeout=10).strip()
 names=['seqbroker_main.c','seqbroker.c','seqcore.c','pipe_atomic_core.c','seqbroker_test.c','seqbroker_dynamic_test.c']
 cmd=['/usr/bin/clang','-arch','x86_64','-isysroot',sdk,'-std=gnu11','-O3','-DNDEBUG','-I'+str(work/'include'),*[str(work/'src/net'/n) for n in names],'-pthread','-lproc','-o',str(output)]
 r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=60)
 need(r.returncode==0,'Broker compilation failed:\n'+r.stdout[-7000:])
 subprocess.run(['/usr/bin/codesign','--force','--sign','-',str(output)],check=True,timeout=15)
 subprocess.run(['/usr/bin/codesign','--verify','--strict',str(output)],check=True,timeout=15)
 # Reuse the original 029f699t wire test against the newly compiled server.
 wire=work/'pair-wire-client'
 cmd=['/usr/bin/clang','-arch','x86_64','-isysroot',sdk,'-std=gnu11','-O2','-DDW_BROKER_CLIENT_ONLY','-I'+str(work/'src/net'),str(c),str(work/'src/net/test-xfer.c'),'-pthread','-lproc','-o',str(wire)]
 r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=60)
 need(r.returncode==0,'Pair wire client compilation failed: '+r.stdout[-7000:])
 # Explicitly clean feature flags: the historical test sets its own per-server profile.
 env={k:v for k,v in os.environ.items() if not k.startswith(('DARWIN_WSL_','DYLD_'))}
 r=subprocess.run([str(wire),str(output)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=45)
 lines=r.stdout.splitlines();checks=[x for x in lines if x.startswith('WSL029F699T_PASS ')]
 need(r.returncode==0 and len(checks)==30 and len(set(checks))==30 and lines[-1]=='WSL029F699T_NATIVE_OK 30/30','Production pipe ABI failed: '+r.stdout[-6000:])
 print('WSL040_SCALE_PAIR_WIRE_OK 30/30',flush=True)
 return {'source':str(source),'source_pins':SOURCE_PINS,'patched_c':sha(c),'patched_h':sha(h),'candidate_sha256':sha(output),'source_patch':patch,'pair_wire_checks':30,'pair_wire_log':r.stdout[-6000:]}

def launch_candidate(src,name):
 need(re.fullmatch(r'\.scale-[A-Za-z0-9_-]+',name) is not None,'Bad candidate filename')
 out=replace(patched_launcher(src),"str(D/'seq-broker')",f"str(D/{name!r})")
 compile(out,'scale-test-launch.py','exec');return out

def test_apt(tmp,rp):
 log=rp.with_suffix('.log');cmd=[sys.executable,'-I',str(tmp),*CMD];p=None
 with log.open('xb') as f:
  p=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
  try:
   deadline=time.monotonic()+215
   with log.open('rb') as live:
    while True:
     chunk=live.read()
     if chunk:sys.stdout.buffer.write(chunk);sys.stdout.buffer.flush()
     if p.poll() is not None:
      chunk=live.read()
      if chunk:sys.stdout.buffer.write(chunk);sys.stdout.buffer.flush()
      break
     if time.monotonic()>=deadline:raise RuntimeError('APT launcher timeout')
     time.sleep(.2)
  except BaseException:
   p.terminate();p.wait(timeout=25);raise
 out=log.read_text(errors='replace');return p.returncode,out,str(log)

def main(report,rp):
 with tempfile.TemporaryDirectory(prefix="wsl040-source-recovery-") as d:
  return run_recovered(report,rp,P(d))

def run_recovered(report,rp,recovered):
 need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Run from Intel macOS as normal user')
 owned(ACTIVE,True);owned(Q,True);fd_budget()
 pf=owned(ACTIVE/'runtime-profile.json');pp=owned(ACTIVE/'promotion-proof.json');launch=owned(ACTIVE/'launch.py');broker=owned(ACTIVE/'seq-broker');engine=owned(ACTIVE/'wsl-engine');sb=owned(Q/'sandbox-devfs2-literal.sb')
 with idle_lock():
  need(owned(ACTIVE/'candidate-path').read_text().strip()==str(Q),'Unexpected state pointer')
  need(sha(engine)==PIN and sha(broker)==BROKER_PIN,'Unexpected production binaries')
  before=pf.read_bytes();proof_bytes=pp.read_bytes();proof=json.loads(proof_bytes);profile=json.loads(before)
  need(proof['engine_sha256']==PIN,'Wrong production proof')
  for n in ('wsl','launch.py','wsl-engine','libunicorn.2.dylib','seq-broker','runtime-profile.json','candidate-path','noah-hvf-036b.dylib'):need(sha(owned(ACTIVE/n))==proof['runtime_files'][n],'Runtime manifest mismatch '+n)
  need(profile['broker'].get(KEY)=='32','Requires successful committed APT repair (32 channels)')
  need(any(x.get('apt_signed_update') and x.get('capacity_after')==32 for x in proof.get('maintenance_history',[])),'Missing signed APT repair proof')
  source=find_source(report,recovered);old=measure(['/usr/bin/sandbox-exec','-f',str(sb),str(broker),'--dw-broker-serve'],profile['broker'],32);need(old['capacity']==32,'Baseline capacity changed');report['old']=old
  print('WSL040_SCALE_BEFORE',old,flush=True)
  fd,name=tempfile.mkstemp(prefix='.scale-',dir=ACTIVE);os.close(fd);candidate=P(name);candidate.unlink()
  tmp=None
 try:
  with tempfile.TemporaryDirectory(prefix='wsl040-scale-build-') as w:report['build']=build(source,P(w),candidate)
  command=['/usr/bin/sandbox-exec','-f',str(sb),str(candidate),'--dw-broker-serve']
  # Same wire protocol, same sandbox and profile. Compare equal channel counts, then exercise the ceiling.
  same=measure(command,profile['broker'],32);need(same['capacity']==32,'Legacy ceiling regression')
  newenv=dict(profile['broker'],**{KEY:str(MAX)});new=measure(command,newenv,MAX);need(new['capacity']==MAX and new['reclaim'],'Expanded capacity/reclaim failed')
  report.update(equal_capacity=same,new=new);print('WSL040_SCALE_NATIVE_PASS',new,flush=True)
  # The existing native suite checks inherited refs, rejection, GC, fork, IPC and the 32-channel boundary.
  env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C'}
  r=subprocess.run([str(candidate),'--dw-dynamic-fork-selftest'],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=60)
  report['native_suite_tail']=r.stdout[-6000:];need(r.returncode==0,'Native regression suite failed: '+r.stdout[-5000:]);print('WSL040_SCALE_NATIVE_REGRESSION_PASS',flush=True)
  fd,name=tempfile.mkstemp(prefix='.scale-launch-',suffix='.py',dir=ACTIVE);tmp=P(name)
  with os.fdopen(fd,'w') as f:f.write(launch_candidate(launch.read_text(),candidate.name))
  print('WSL040_SCALE_APT_GATE (one signed update)',flush=True);start=time.monotonic();rc,out,log=test_apt(tmp,rp);report.update(apt_exit=rc,apt_verified=signed_pass(rc,out),log=log,apt_elapsed_seconds=round(time.monotonic()-start,3))
  need(report['apt_verified'],'Signed APT gate did not pass; no commit')
  with idle_lock():
   need(pf.read_bytes()==before and pp.read_bytes()==proof_bytes and sha(broker)==BROKER_PIN and sha(engine)==PIN,'Runtime changed concurrently')
   oldbin=broker.read_bytes();oldmode=stat.S_IMODE(broker.stat().st_mode);newbin=candidate.read_bytes();profile['broker'][KEY]=str(MAX);after=serialize(profile)
   proof['runtime_files']['seq-broker']=sha_bytes(newbin);proof['runtime_files']['runtime-profile.json']=sha_bytes(after)
   proof.setdefault('maintenance_history',[]).append({'kind':'broker-699t-capacity','capacity_before':32,'capacity_after':MAX,'broker_before_sha256':BROKER_PIN,'broker_after_sha256':sha_bytes(newbin),'apt_signed_update':True,'build':report['build'],'report':str(rp),'source_archive_sha256':report['source_archive_sha256']})
   # Journal old binary as the sole small component rollback, not a rootfs copy.
   backup=ACTIVE/'seq-broker.pre-scale';need(not backup.exists(),'Existing component rollback must be reconciled')
   atomic(backup,oldbin,oldmode);report.update(status='COMMIT_PENDING',rollback=str(backup),original_profile=json.loads(before),original_promotion_proof=json.loads(proof_bytes));rp.write_bytes(serialize(report))
   pm=stat.S_IMODE(pf.stat().st_mode);qm=stat.S_IMODE(pp.stat().st_mode)
   try:
    atomic(broker,newbin,oldmode);atomic(pf,after,pm);atomic(pp,serialize(proof),qm)
    need(sha(broker)==proof['runtime_files']['seq-broker'] and sha(pf)==proof['runtime_files']['runtime-profile.json'],'Commit verification failed')
    subprocess.run(['/usr/bin/codesign','--verify','--strict',str(broker)],check=True,timeout=15)
   except BaseException:
    atomic(broker,oldbin,oldmode);atomic(pf,before,pm);atomic(pp,proof_bytes,qm);backup.unlink();raise
  report['status']='BROKER_256_APT_PASS';print('WSL040_SCALE_COMMITTED 32 -> 256',flush=True);return 0
 finally:
  if tmp is not None:tmp.unlink(missing_ok=True)
  candidate.unlink(missing_ok=True)

def selftest():
 global SOURCE_PINS
 need(REQUEST.size==96 and REPLY.size==112,'Wire widths')
 # Source anchor fixtures, not a fake native compilation.
 c='''    size_t n;
    int dynamic, x;
    if(target==b->n)return EAGAIN;
    if(c->received_fd<0)return EPROTO;
    c->received_fd=-1;return 0;
}
static int allocate(
    b->n=n;
    const char *nativewatch=0;
        }while(progress);
        for(size_t i=0;i<n;i++){
    for(size_t i=0;i<n;i++)drop(b,i);
    free(b);return result;
#include <sys/mman.h>'''
 h='#define DW_BROKER_MAX_CLIENTS 32\n#define DW_BROKER_SLOTS 32'
 a,b=patch_source(c,h);need('getrlimit(RLIMIT_NOFILE,&rl)' in a and 'DW_BROKER_MAX_CLIENTS 256' in b and 'DW_BROKER_SLOTS 32' in b and 'if(target==b->n)return EAGAIN;' in a,'Capacity edits')
 try:patch_source(c.replace('    b->n=n;','bad'),h)
 except RuntimeError:pass
 else:raise RuntimeError('Missing source anchor accepted')
 src="def main():\n    profile=json.loads((D/'runtime-profile.json').read_text())\n    p=subprocess.Popen([str(D/'seq-broker')],env=profile['broker'])\n"
 a=launch_candidate(src,'.scale-test');need("'256'" in a and "'.scale-test'" in a,'Candidate launcher')
 good=('gpgv exited with status 0\nGot trusted VALIDSIG, key ID: example\n')*4
 need(signed_pass(0,good) and not signed_pass(124,good) and not signed_pass(0,good+'W: Failed to fetch'),'APT gate')
 need(SOURCE_PINS['src/net/seqbroker.c'].startswith('adfe25ea') and 'src/net/pipe_atomic_core.c' in SOURCE_PINS and all(p.name in ('broker-source','src') for p,_ in SOURCES),'Exact production lineage')
 # Exercise actual recovery logic on fragmented sources and an archive,
 # including a same-named wrong revision and a missing source.
 saved=SOURCE_PINS
 try:
  SOURCE_PINS={'src/net/seqbroker.c':sha_bytes(b'correct C'),'src/net/seqbroker.h':sha_bytes(b'correct H'),'src/proc/test.h':sha_bytes(b'correct P')}
  with tempfile.TemporaryDirectory() as d:
   p=P(d);(p/'a').mkdir();(p/'b').mkdir();(p/'a/seqbroker.c').write_bytes(b'wrong');(p/'b/seqbroker.c').write_bytes(b'correct C');(p/'a/seqbroker.h').write_bytes(b'correct H')
   z=p/'s.tgz'
   with tarfile.open(z,'w:gz') as t:
    data=b'correct P';m=tarfile.TarInfo('arbitrary/proc/test.h');m.size=len(data);t.addfile(m,io.BytesIO(data))
   result=recover_sources(p/'out',[p/'a',p/'b'],[z],budget=5);need(not result['missing'],'Fragmented recovery');need((p/'out/net/seqbroker.c').read_bytes()==b'correct C','Wrong revision accepted');need((p/'out/proc/test.h').read_bytes()==b'correct P','Archive recovery')
   result=recover_sources(p/'other',[p/'a'],[],budget=5);need(set(result['missing'])=={'src/net/seqbroker.c','src/proc/test.h'},'Missing recovery test')
 finally:SOURCE_PINS=saved
 print('WSL040_SCALE_LOCAL_OK (wire, anchors, launcher, signed gate, fragmented hash recovery, archive, missing source)',flush=True)

if __name__=='__main__':
 a=argparse.ArgumentParser(description=__doc__);g=a.add_mutually_exclusive_group(required=True);g.add_argument('--run',action='store_true');g.add_argument('--selftest',action='store_true');opts=a.parse_args();selftest()
 if opts.run:
  fd,name=tempfile.mkstemp(prefix='wsl-for-mac-040-broker-source-recovery-',suffix='.json',dir=HOME/'Downloads');os.close(fd);rp=P(name);report={'status':'BLOCKED','scope':'active 0.40; standalone broker only; no rootfs clone','multithreading_default':False};rc=2
  try:rc=main(report,rp)
  except (Exception,KeyboardInterrupt) as e:report.update(status='BLOCKED',error=repr(e));print('WSL040_SCALE_BLOCKED',repr(e),flush=True)
  finally:rp.write_bytes(serialize(report));print('WSL040_SCALE_REPORT',rp,flush=True);print('WSL040_SCALE_VERDICT',report['status'],flush=True)
  sys.exit(rc)
