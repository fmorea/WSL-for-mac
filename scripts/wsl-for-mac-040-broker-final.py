#!/opt/local/bin/python3.13
"""WSL 0.40: complete the verified broker-capacity repair.
Only if a larger supported capacity is demonstrated, test that configuration
on the existing Ubuntu and commit it after a real signed apt-get update.
No old release, source build, clone, key change, sandbox change or package install.
"""
import argparse, array, ast, contextlib, errno, fcntl, hashlib, json, os, pathlib, platform, plistlib, re, select, socket, stat, struct, subprocess, sys, tempfile, time
P=pathlib.Path
HOME=P.home(); ACTIVE=HOME/'.noah/releases/0.40.dual.a96d801bb72c6cf1'; ENTRY=P('/opt/local/bin/wsl'); Q=ACTIVE/'state'
PIN='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'
KEY='DARWIN_WSL_BROKER_MAX_CLIENTS'; MAX=32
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
 root,server=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM);root.settimeout(1.0)
 held=[];p=None;reclaim=False;start=time.monotonic();details={}
 try:
  p=subprocess.Popen([str(x) for x in command]+[str(server.fileno())],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(server.fileno(),),close_fds=True)
  server.close()
  # Hold channels simultaneously, without guest processes, until the broker
  # explicitly rejects a new channel. Only the EAGAIN reply is accepted.
  for _ in range(limit+1):
   need(time.monotonic()-start<8,'Native broker probe deadline')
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
  details={'capacity':cap,'server_eagain':e if not reclaim else errno.EAGAIN,'reclaim':reclaim}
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

def main(report,report_path):
 need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Run from Intel macOS as normal user')
 owned(ACTIVE,True);owned(Q,True);need(owned(ACTIVE/'candidate-path').read_text().strip()==str(Q),'Unexpected state pointer')
 pf=owned(ACTIVE/'runtime-profile.json');pp=owned(ACTIVE/'promotion-proof.json');launch=owned(ACTIVE/'launch.py');broker=owned(ACTIVE/'seq-broker');engine=owned(ACTIVE/'wsl-engine');sb=owned(Q/'sandbox-devfs2-literal.sb')
 with idle_lock():
  need(sha(engine)==PIN,'Unexpected engine')
  proof_bytes=pp.read_bytes();proof=json.loads(proof_bytes);act=json.loads(owned(ACTIVE/'activation.json').read_text())
  need(proof['engine_sha256']==PIN and act['engine_sha256']==PIN and act['status']=='DUAL_PROFILE_PRODUCTION_PASS','Unexpected production proof')
  for name in ('wsl','launch.py','wsl-engine','libunicorn.2.dylib','seq-broker','runtime-profile.json','candidate-path','noah-hvf-036b.dylib'):
   need(sha(owned(ACTIVE/name))==proof['runtime_files'][name],'Runtime manifest mismatch: '+name)
  before=pf.read_bytes();profile=json.loads(before);benv=profile['broker'];need(isinstance(benv,dict) and all(isinstance(k,str) and isinstance(v,str) for k,v in benv.items()),'Invalid broker environment')
  # Confirm existing binary advertises this documented runtime option.
  need(KEY.encode() in broker.read_bytes(),'Installed broker has no capacity option')
  report.update(engine=PIN,broker_sha256=sha(broker),configured=benv.get(KEY,'<unset>'),profile_before_sha256=sha_bytes(before))
  print('WSL040_BROKER_CONFIGURED',report['configured'],flush=True)
  command=['/usr/bin/sandbox-exec','-f',str(sb),str(broker),'--dw-broker-serve']
  old=measure(command,benv);report['native_before']=old;print('WSL040_BROKER_NATIVE_BEFORE',old,flush=True)
  if old['capacity']==MAX:
   report['status']='MAX_ALREADY_ACTIVE';print('WSL040_NO_CHANGE: the installed broker already supports 32 simultaneous channels',flush=True);return 3
  newenv=dict(benv,**{KEY:str(MAX)});new=measure(command,newenv);report['native_after']=new;print('WSL040_BROKER_NATIVE_AFTER',new,flush=True)
  need(new['capacity']==MAX and new['capacity']>old['capacity'],'Capacity increase not demonstrated')
  script=patched_launcher(launch.read_text());fd,filename=tempfile.mkstemp(prefix='.capacity-test-',suffix='.py',dir=ACTIVE);tmp=P(filename)
  try:
   with os.fdopen(fd,'w') as f:os.fchmod(f.fileno(),0o700);f.write(script);f.flush();os.fsync(f.fileno())
  except BaseException:tmp.unlink(missing_ok=True);raise
 # The real launcher acquires its own state lock. No profile mutation yet.
 log=report_path.with_suffix('.log');p=None
 try:
  print('WSL040_APT_UPDATE_BEGIN (one run, 180s guest timeout, no trace)',flush=True)
  with log.open('xb') as f:
   p=subprocess.Popen([sys.executable,'-I',str(tmp),*CMD],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
   try:
    # Display progress while APT runs, without adding a syscall trace.
    deadline=time.monotonic()+215
    with log.open('rb') as live:
     while True:
      chunk=live.read()
      if chunk:sys.stdout.buffer.write(chunk);sys.stdout.buffer.flush()
      if p.poll() is not None:
       chunk=live.read()
       if chunk:sys.stdout.buffer.write(chunk);sys.stdout.buffer.flush()
       rc=p.returncode;break
      if time.monotonic()>=deadline:raise subprocess.TimeoutExpired(p.args,215)
      time.sleep(.2)
   except (KeyboardInterrupt,subprocess.TimeoutExpired):
    p.terminate()
    try:rc=p.wait(timeout=20)
    except subprocess.TimeoutExpired:raise RuntimeError('Launcher cleanup incomplete; close WSL before proceeding')
    raise RuntimeError('APT acceptance interrupted')
  out=log.read_text(errors='replace');report.update(apt_exit=rc,apt_verified=signed_pass(rc,out),log=str(log),signatures=len(re.findall(r'(?m)^gpgv exited with status 0\s*$',out)))
  if not report['apt_verified']:
   report['status']='APT_COMPLETION_TIMEOUT' if rc==124 and report['signatures']>=4 and not BAD.search(out) else 'APT_STILL_BLOCKED';return 2
  # Commit only the verified profile. Preserve proof provenance and the
  # original compact profile in the local report, not another runtime copy.
  with idle_lock():
   need(pf.read_bytes()==before and pp.read_bytes()==proof_bytes and sha(engine)==PIN,'Concurrent runtime change')
   profile['broker'][KEY]=str(MAX);after=serialize(profile);report['original_profile']=json.loads(before);report['profile_after_sha256']=sha_bytes(after)
   proof['runtime_files']['runtime-profile.json']=sha_bytes(after)
   proof.setdefault('maintenance_history',[]).append({'kind':'broker-capacity','before_sha256':sha_bytes(before),'after_sha256':sha_bytes(after),'capacity_before':old['capacity'],'capacity_after':new['capacity'],'apt_signed_update':True,'report':str(report_path)})
   # Journal the originals before changing two files. No symlink or state switch.
   report['original_profile_bytes']=before.decode();report['original_promotion_proof']=json.loads(proof_bytes);report['status']='COMMIT_PENDING';report_path.write_bytes(serialize(report))
   pm=stat.S_IMODE(pf.stat().st_mode);qm=stat.S_IMODE(pp.stat().st_mode)
   try:
    atomic(pf,after,pm);atomic(pp,serialize(proof),qm)
    need(sha(pf)==proof['runtime_files']['runtime-profile.json'],'Commit verification failed')
   except BaseException:
    atomic(pf,before,pm);atomic(pp,proof_bytes,qm);raise
  report['status']='APT_SIGNED_UPDATE_PASS';print('WSL040_BROKER_CAPACITY_COMMITTED',old['capacity'],'->',MAX,flush=True);return 0
 finally:
  # If the launcher is still alive its script is already loaded, but retain
  # the path for diagnosis instead of hiding a cleanup failure.
  if p is None or p.poll() is not None:tmp.unlink(missing_ok=True)
  else:report['retained_test_launcher']=str(tmp)

# Test only the wire framing and transaction predicates locally; no claim
# that Linux mock results certify the Darwin broker or guest runtime.
def mock_broker(fd,cap):
 root=socket.socket(fileno=fd);held=[]
 try:
  while True:
   ready,_,_=select.select([root,*held],[],[],2)
   for s in list(held):
    if s in ready and not s.recv(1):s.close();held.remove(s)
   if root not in ready:continue
   b=root.recv(REQUEST.size)
   if not b:return
   while len(b)<REQUEST.size:b+=root.recv(REQUEST.size-len(b))
   need(b==HEADER,'Mock malformed request')
   d,anc,fl,addr=root.recvmsg(1,socket.CMSG_SPACE(array.array('i').itemsize));need(d==b'F' and len(anc)==1,'Mock malformed SCM rights')
   a=array.array('i');a.frombytes(anc[0][2]);child=socket.socket(fileno=a[0]);e=0
   if len(held)+1>=cap:child.close();e=errno.EAGAIN
   else:held.append(child)
   root.sendall(REPLY.pack(e,0,*([0]*16)))
 finally:
  for s in held:s.close()
  root.close()

def selftest():
 need(REQUEST.size==96 and REPLY.size==112 and len(HEADER)==96,'Wire lengths')
 src="def main():\n    profile=json.loads((D/'runtime-profile.json').read_text())\n    p=subprocess.Popen(['x'],env=profile['broker'])\n"
 s=patched_launcher(src);need(s.count(KEY)==1 and ' = \'32\'' in s,'Launcher edit')
 try:patched_launcher(src.replace('runtime-profile.json','other.json'))
 except RuntimeError:pass
 else:raise RuntimeError('Missing anchor not refused')
 good=('gpgv exited with status 0\nGot trusted VALIDSIG, key ID: example\n')*4
 need(signed_pass(0,good) and not signed_pass(124,good) and not signed_pass(0,good+'W: Failed to fetch') and not signed_pass(0,good.splitlines()[0]),'APT strict gate')
 for cap in (8,32):
  d=measure([sys.executable,'-I',str(P(__file__).resolve()),'--mock-broker',str(cap)],os.environ.copy());need(d['capacity']==cap and d['reclaim'],'Mock capacity/reclamation')
 print('WSL040_BROKER_LOCAL_OK (wire mock 8/32, reclaim, launcher guard, signature gate)',flush=True)

if __name__=='__main__':
 if len(sys.argv)==4 and sys.argv[1]=='--mock-broker':mock_broker(int(sys.argv[3]),int(sys.argv[2]));sys.exit(0)
 a=argparse.ArgumentParser();g=a.add_mutually_exclusive_group(required=True);g.add_argument('--run',action='store_true');g.add_argument('--selftest',action='store_true');opts=a.parse_args();selftest()
 if opts.run:
  fd,name=tempfile.mkstemp(prefix='wsl-for-mac-040-broker-final-',suffix='.json',dir=HOME/'Downloads');os.close(fd);rp=P(name);report={'status':'BLOCKED','scope':'active 0.40 only; complete broker repair'};rc=2
  try:rc=main(report,rp)
  except (Exception,KeyboardInterrupt) as e:report.update(status='BLOCKED',error=repr(e));print('WSL040_BROKER_BLOCKED',repr(e),flush=True)
  finally:
   rp.write_bytes(serialize(report));print('WSL040_BROKER_REPORT',rp,flush=True);print('WSL040_BROKER_VERDICT',report['status'],flush=True)
  sys.exit(rc)
