#!/opt/local/bin/python3.13
"""Relink 0.40 using the already validated thread RPC client; stage only.
No APT, rootfs clone, source compilation, or production switch. The two
existing guest profiles remain separate. Use only the active 0.40 release.
"""
import argparse, contextlib, fcntl, hashlib, json, os, pathlib, platform, plistlib, re, shutil, subprocess, sys, tempfile
P=pathlib.Path
HOME=P.home(); A=HOME/'.noah/releases/0.40.dual.a96d801bb72c6cf1'; RC=HOME/'.noah/releases/0.40rc2.a96d801bb72c6cf1'; ENTRY=P('/opt/local/bin/wsl'); Q=A/'state'; ST=A/'thread-lanes-candidate'; C=ST/'client'; NEXT=ST/'engine-link'
ENGINE='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'; BROKER='ef863e1f552bea38bcf93f7709cd10d80c6a55986bb5d2a951158ed928238ecc'; BUNDLE='f78e153517bae042059ffd72dbcd28670847850bf20aa66ab51a60eb2e853cc5'
CLIENT='015-seqbroker_client.o'; MAIN='main-x86_64.o'
def need(ok,msg):
 if not ok: raise RuntimeError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def own(p,dir=False):
 need(not p.is_symlink() and (p.is_dir() if dir else p.is_file()) and p.resolve()==p and p.stat().st_uid==os.getuid(),'Unsafe path '+str(p));return p
def read(p):return json.loads(own(p).read_text())
def run(cmd,timeout=60):
 p=subprocess.run(list(map(str,cmd)),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout,text=True);need(p.returncode==0,'Command failed '+str(cmd[0])+'\n'+p.stdout[-8000:]);return p.stdout
@contextlib.contextmanager
def idle():
 with own(Q/'.wsl024.lock').open('r+') as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  need(ENTRY.is_symlink() and ENTRY.resolve()==A/'wsl','Production entry changed')
  h=plistlib.loads(subprocess.check_output(['/usr/bin/hdiutil','info','-plist'],timeout=10));img=Q/'rootfs.sparsebundle'
  need(not os.path.ismount(Q/'volume') and not any(P(x['image-path']).resolve()==img.resolve() for x in h.get('images',[]) if x.get('image-path')),'Close WSL; image attached')
  yield

def patched_launcher(src,engine_rel):
 need(re.fullmatch(r'thread-lanes-candidate/\.engine-link-[A-Za-z0-9_]+/wsl-engine',engine_rel) is not None,'Bad candidate path')
 need(src.count("str(D/'wsl-engine')")==2 and src.count("str(D/'seq-broker')")==1,'Unexpected launcher contract')
 s=src.replace("str(D/'wsl-engine')",f'str(D/{engine_rel!r})').replace("str(D/'seq-broker')","str(D/'thread-lanes-candidate/seq-broker')")
 # Enable the capability on the candidate SERVER only; do not enable new
 # clone paths or make the engine claim guest pthread/broker compatibility.
 import ast
 t=ast.parse(s);matches=[]
 for n in ast.walk(t):
  if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='profile' for x in n.targets) and 'runtime-profile.json' in (ast.get_source_segment(s,n) or ''):matches.append(n)
 need(len(matches)==1,'Profile assignment missing');n=matches[0];lines=s.splitlines(keepends=True)
 need(lines[n.end_lineno-1].endswith('\n'),'Profile assignment layout')
 lines.insert(n.end_lineno,' '*n.col_offset+"profile['broker']['DARWIN_WSL_BROKER_THREAD_LANES']='1'\n")
 s=''.join(lines);compile(s,'candidate-launch.py','exec');return s

def link_plan(old,build):
 # RC's link order is authoritative; main is the production bootstrap object.
 rows={P(k).name:v for k,v in old.items()}
 need(len(rows)==len(old)==28 and len([n for n in rows if n.endswith('.o')])==27 and len([n for n in rows if n.endswith('.a')])==1 and CLIENT in rows and MAIN in rows,'Bad link inventory')
 need(set(rows)==set(build) and all(build[n]==h for n,h in rows.items() if n!=MAIN),'Production object inventory drift')
 return list(rows)

def exports(p):
 out=run(['/usr/bin/nm','-gU',p]);return set(re.findall(r'(?m)^\s*[0-9a-fA-F]+\s+[A-Za-z]\s+(_\w+)\s*$',out))

def validate():
 need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Native Intel Mac, normal user required')
 for d in (A,RC,ST,C,Q):own(d,True)
 need(ENTRY.is_symlink() and ENTRY.resolve()==A/'wsl','Not active 0.40')
 proof=read(A/'promotion-proof.json');need(proof['engine_sha256']==ENGINE,'Production proof changed')
 for n,h in proof['runtime_files'].items():need(P(n).name==n and sha(own(A/n))==h,'Production hash '+n)
 need(sha(A/'wsl-engine')==ENGINE and sha(A/'seq-broker')==BROKER,'Production binaries changed')
 need(read(A/'runtime-profile.json')['broker']['DARWIN_WSL_BROKER_MAX_CLIENTS']=='256','Production capacity')
 need(own(A/'candidate-path').read_text().strip()==str(Q),'State mismatch')
 server=read(ST/'report.json');client=read(C/'report.json')
 need(server['status']=='NATIVE_THREAD_LANES_STAGED' and server['engine_sha256']==ENGINE and server['production_broker_sha256']==BROKER and server['source_sha256']==BUNDLE,'Server report mismatch')
 need(sha(own(ST/'seq-broker'))==server['binary_sha256'] and sha(own(ST/'source.zip'))==BUNDLE,'Server artifact mismatch')
 need(client['status']=='NATIVE_RPC_CLIENT_STAGED' and client['broker_sha256']==server['binary_sha256'] and client['source_bundle_sha256']==BUNDLE and client['engine_integrated'] is False,'Client report mismatch')
 for n,h in client['files'].items():need(P(n).name==n and sha(own(C/n))==h,'Client pin '+n)
 need(set(re.findall(r'(?m)^CLIENT_PASS (\w+)$',(C/'native.log').read_text()))=={'independent_rpc_and_blocking_wait','native_scm_rights_and_nested_lane','explicit_bind_and_wrong_group_rejection','atomic_800_writes','inherited_tls_rejected','main_channel_preserved'},'Client evidence incomplete')
 b=read(A/'bootstrap-build-proof.json');need(b['engine_sha256']==ENGINE and b['main_object_sha256']==b['link_inputs'][MAIN],'Production bootstrap evidence')
 native=read(RC/'proofs/native-report.json');names=link_plan(native['link_input_sha256'],b['link_inputs']);inputs=[]
 for n in names:
  p=A/'main-production-x86_64.o' if n==MAIN else RC/'objects'/n
  need(sha(own(p))==b['link_inputs'][n],'Link object changed '+n);inputs.append(own(C/'seqbroker-client.o') if n==CLIENT else p)
 orig=exports(RC/'objects'/CLIENT);new=exports(C/'seqbroker-client.o');need(bool(orig) and orig<=new and {'_dw_broker_lane_bind','_dw_broker_lane_unbind','_dw_broker_thread_channel'}<=new,'RPC symbol compatibility failed')
 return inputs,proof,server,client,names

BROKER_SMOKE='''set -eu
[ "$(uname -s)" = Linux ]
[ "$(printf abc | /bin/cat)" = abc ]
/usr/bin/python3 - <<'PYTEST'
import socket,os
s,t=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
s.send(b'abc'); assert t.recv(16)==b'abc'; t.send(b'def'); assert s.recv(16)==b'def'
s.close();t.close()
r,w=os.pipe();os.write(w,b'pipe');assert os.read(r,4)==b'pipe';os.close(r);os.close(w)
print('WSL040_LINK_BROKER_OK')
PYTEST
'''
THREAD_SMOKE='''set -eu
/usr/bin/python3 - <<'PYTEST'
import threading
lock=threading.Lock(); counter=[0]
def worker():
 for i in range(250):
  with lock: counter[0]+=1
threads=[threading.Thread(target=worker) for i in range(2)]
for t in threads:t.start()
for t in threads:t.join()
assert counter[0]==500
print('WSL040_LINK_THREADS_OK')
PYTEST
'''
def smoke(launcher,cmd,marker,threads=False):
 args=[sys.executable,'-I',str(launcher)]+(['--threads'] if threads else [])+['--timeout','45','--','/bin/bash','-c',cmd]
 # Do not impose a tighter host timeout than the launcher's cleanup budget.
 out=run(args,timeout=105);need(marker in out.splitlines(),'Missing guest marker '+marker+'\n'+out[-4000:]);print(marker,flush=True);return out

def main():
 report={ 'status':'BLOCKED','scope':'active 0.40 only; staged client relink','production_changed':False,'multithreading_default':False,'guest_thread_lanes_integrated':False};work=None;launch=None;ok=False
 try:
  with idle():
   inputs,proof,server,client,names=validate();need(not NEXT.exists(),'Engine-link candidate already staged; preserve it')
   work=P(tempfile.mkdtemp(prefix='.engine-link-',dir=ST));exe=work/'wsl-engine'
   sdk=run(['/usr/bin/xcrun','--sdk','macosx','--show-sdk-path']).strip();need(P(sdk).is_dir(),'SDK missing')
   # Use original object order and original production main object; swap only client.
   obj=[p for p in inputs if p.suffix=='.o'];libs=[p for p in inputs if p.suffix=='.a']
   run(['/usr/bin/clang','-arch','x86_64','-isysroot',sdk,*obj,'-pthread','-lsqlite3','-lproc',*libs,'-o',exe],timeout=120)
   raw=subprocess.check_output(['/usr/bin/codesign','-d','--entitlements',':-',str(A/'wsl-engine')],timeout=20);plistlib.loads(raw);ent=work/'entitlements.plist';ent.write_bytes(raw)
   run(['/usr/bin/codesign','--force','--sign','-','--entitlements',ent,exe]);run(['/usr/bin/codesign','--verify','--strict',exe]);run(['/usr/bin/lipo',exe,'-verify_arch','x86_64'])
   syms=exports(exe);need({'_dw_broker_lane_bind','_dw_broker_lane_unbind','_dw_broker_thread_channel'}<=syms,'New functions absent from engine')
   report.update(engine_sha256=sha(exe),server_sha256=server['binary_sha256'],client_sha256=sha(C/'seqbroker-client.o'),link_inputs={n:sha(p) for n,p in zip(names,inputs)})
   print('WSL040_LINK_ENGINE_OK',report['engine_sha256'],flush=True)
   # Keep launcher beside production launcher so D and the state pointer are unchanged.
   fd,path=tempfile.mkstemp(prefix='.thread-link-launch-',suffix='.py',dir=A);launch=P(path)
   with os.fdopen(fd,'w') as f:f.write(patched_launcher((A/'launch.py').read_text(),str(exe.relative_to(A))))
  report['broker_smoke']=smoke(launch,BROKER_SMOKE,'WSL040_LINK_BROKER_OK');report['threads_smoke']=smoke(launch,THREAD_SMOKE,'WSL040_LINK_THREADS_OK',True)
  with idle():
   validate();need(sha(exe)==report['engine_sha256'] and not NEXT.exists(),'Candidate changed')
   report['status']='ENGINE_RPC_CLIENT_LINKED';(work/'report.json').write_text(json.dumps(report,indent=2)+'\n');os.rename(work,NEXT);work=None;ok=True
  print('WSL040_LINK_STAGED',NEXT,flush=True);print('WSL040_LINK_VERDICT ENGINE_RPC_CLIENT_LINKED',flush=True)
 except (Exception,KeyboardInterrupt) as e:report['error']=repr(e);print('WSL040_LINK_BLOCKED',repr(e),flush=True)
 finally:
  if launch is not None:launch.unlink(missing_ok=True)
  if work is not None and work.exists():shutil.rmtree(work)
  fd,n=tempfile.mkstemp(prefix='wsl-for-mac-040-thread-link-',suffix='.json',dir=HOME/'Downloads')
  with os.fdopen(fd,'w') as f:json.dump(report,f,indent=2);f.write('\n')
  print('WSL040_LINK_REPORT',n,flush=True)
 return 0 if ok else 1

def selftest():
 s="profile=json.loads((D/'runtime-profile.json').read_text())\nif thread_profile:\n    child=Popen([str(D/'wsl-engine')])\nelse:\n    broker=Popen([str(D/'seq-broker')],env=profile['broker'])\n    child=Popen([str(D/'wsl-engine')])\n"
 out=patched_launcher(s,'thread-lanes-candidate/.engine-link-test/wsl-engine');need(out.count('thread-lanes-candidate/.engine-link-test/wsl-engine')==2 and out.count('DARWIN_WSL_BROKER_THREAD_LANES')==1,'Launcher selftest')
 try:patched_launcher(s.replace("str(D/'seq-broker')","str(D/'wrong')"),'thread-lanes-candidate/.engine-link-test/wsl-engine')
 except RuntimeError:pass
 else:raise RuntimeError('Launcher guard failed')
 names=[MAIN,CLIENT]+[f'x{i}.o' for i in range(25)]+['libinotify.a'];old={f'/x/{n}':'a'*64 for n in names};b={n:'a'*64 for n in names};b[MAIN]='b'*64;need(link_plan(old,b)==names,'Link plan selftest');b[CLIENT]='c'*64
 try:link_plan(old,b)
 except RuntimeError:pass
 else:raise RuntimeError('Manifest guard failed')
 print('WSL040_LINK_LOCAL_OK (launcher and link inventory guards)',flush=True)
if __name__=='__main__':
 p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group(required=True);g.add_argument('--run',action='store_true');g.add_argument('--selftest',action='store_true');a=p.parse_args();selftest();sys.exit(main() if a.run else 0)
