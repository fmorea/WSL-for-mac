#!/opt/local/bin/python3.13
"""Recover the interrupted 0.40.1 candidate. No production writes or promotion.
Retain exact compiled engine, run short GPG method probes on disposable state,
then detach and remove the failed clone. All signature checks are real.
"""
import argparse, contextlib, fcntl, hashlib, json, os, pathlib, platform, plistlib, re, shutil, subprocess, sys, tempfile
P=pathlib.Path; H=P.home(); R=H/'.noah/releases'; C=R/'0.40.dual.a96d801bb72c6cf1'; N=R/'0.40.1.maintenance.a96d801bb72c6cf1'; O=R/'0.31.8ydw4ls5'; Q=N/'state'; ENTRY=P('/opt/local/bin/wsl'); IMAGE=Q/'rootfs.sparsebundle'; VOL=Q/'volume'
PIN='97ad2931882935c788df5b469ba25fa4f8fdac96e23e492cd84841e94e98c3ae'; OLD_PIN='4289d3dee605a0507086e43f03f318caccc164412d03796d2e417a08035b3d08'; CUR_PIN='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'
report={'cases':{},'promotion':False}
def need(ok,msg):
 if not ok: raise RuntimeError(msg)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def regular(p):
 need(p.is_file() and not p.is_symlink() and p.resolve()==p,'Unsafe file '+str(p));return p
def directory(p):
 need(p.is_dir() and not p.is_symlink() and p.resolve()==p and p.stat().st_uid==os.getuid(),'Unsafe directory '+str(p));return p
def call(args,timeout=30):return subprocess.check_output([str(a) for a in args],timeout=timeout)
@contextlib.contextmanager
def lock(p):
 with regular(p).open('a') as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
def active():need(ENTRY.is_symlink() and os.readlink(ENTRY)==str(C/'wsl'),'Production is not 0.40')
def no_process():
 ps=call(['/bin/ps','-axo','pid=,command=']).decode(errors='replace')
 need(not any(str(N) in x and x.strip().split(None,1)[0]!=str(os.getpid()) for x in ps.splitlines() if x.strip()),'Candidate process still alive: no detach or deletion')
def attached():
 data=plistlib.loads(call(['/usr/bin/hdiutil','info','-plist']))
 return [x for x in data.get('images',[]) if x.get('image-path') and P(x['image-path']).resolve()==IMAGE]
def detach():
 no_process();rows=attached();need(len(rows)<=1,'Ambiguous candidate image')
 if rows:
  entities=rows[0].get('system-entities',[])
  mounts=[x for x in entities if x.get('mount-point')]
  need(all(P(x['mount-point'])==VOL for x in mounts),'Unexpected mountpoint')
  devices=[x['dev-entry'] for x in entities if re.fullmatch(r'/dev/disk\d+',x.get('dev-entry',''))]
  need(len(devices)==1,'Cannot identify whole disk')
  print('WSL0401_DETACH',devices[0],flush=True);subprocess.run(['/usr/bin/hdiutil','detach',devices[0]],check=True,timeout=60)
 need(not attached() and not os.path.ismount(VOL) and not any(VOL.iterdir()),'Candidate still attached or mount directory not empty')
# Actual Xenial method and direct apt-key; no package installation or config changes.
# apt-key diagnostic wrapper forwards every argument, keeps descriptor 3 and exit status.
PROBE=r'''set -eu
umask 077
d=$(mktemp -d /tmp/wsl-apt-method.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT
chmod 755 "$d"
mkdir "$d/logs"; chmod 1777 "$d/logs"
cat > "$d/key" <<'WRAP'
#!/bin/sh
p=${0%/*}/logs
log=$(mktemp "$p/aptkey.XXXXXXXX") || exit 111
# Record only public signature data, identity and the error stream.
{ printf 'uid='; id -u; printf 'status-fd='; ls -l /proc/self/fd/3 || :; } > "$log" 2>&1
/usr/bin/apt-key "$@" 2>> "$log"
rc=$?
printf '\nAPTKEY_EXIT=%s\n' "$rc" >> "$log"
exit "$rc"
WRAP
chmod 755 "$d/key"
f=/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_xenial_InRelease
[ -r "$f" ] || exit 80
printf '\n=== DIRECT FD3 ===\n'
set +e
/usr/bin/apt-key --quiet --readonly verify --status-fd 3 "$f" 3>&1
printf 'DIRECT_FD3_EXIT=%s\n' "$?"
printf '\n=== APT METHOD (cached, no network) ===\n'
# Configuration sent through APT's own worker protocol.
{ printf '601 Configuration\nConfig-Item: Debug::Acquire::gpgv=true\nConfig-Item: Dir::Bin::apt-key=%s/key\nConfig-Item: APT::Sandbox::User=_apt\n\n' "$d"; printf '600 URI Acquire\nURI: gpgv:%s\nFilename: %s\n\n' "$f" "$f"; } | /usr/lib/apt/methods/gpgv
printf 'METHOD_EXIT=%s\n' "$?"
for l in "$d"/logs/*; do [ -f "$l" ] || continue; printf '\n=== APTKEY STDERR ===\n'; cat "$l"; done
exit 0
'''
ONLINE=r'''set -eu
/usr/bin/apt-get -o Debug::Acquire::gpgv=true -o Acquire::Retries=0 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o Acquire::AllowInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false update
printf 'APT_UPDATE_EXIT0\n'
'''
# Native reference uses original 0.31 launcher & profile, with only private clone paths relocated.
def relocate(s,old,new):return s.replace(str(old),str(new))
def put(p,b):
 t=p.with_name(p.name+'.recover-tmp');need(not os.path.lexists(t),'Unexpected temporary file');t.write_bytes(b);t.chmod(p.stat().st_mode & 0o777);os.replace(t,p)
def run_case(name,cmd,thread=False,root=True,timeout=90,trace=False):
 marker=N/'.promotion-trace';tr=Q/'proc-reg/promotion.trace'
 if marker.exists():regular(marker).unlink()
 if tr.exists():regular(tr).unlink()
 if trace:marker.touch(mode=0o600)
 args=[N/'wsl']+(['--threads'] if thread else [])+(['--root'] if root else [])+['--timeout',str(timeout),'--','/bin/bash','-c',cmd]
 print('WSL0401_BEGIN',name,flush=True)
 p=subprocess.run([str(x) for x in args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout+45)
 text=p.stdout.decode(errors='replace');print(text[-14000:],flush=True)
 focus=[]
 if tr.is_file() and not tr.is_symlink():
  from collections import deque
  f=deque(maxlen=400)
  with tr.open(errors='replace') as stream:
   for line in stream:
    if re.search(r'EXEC|REJECT|REFUS|CPU_ERROR|UNSUPPORTED|NOAH034A_EXIT status=[1-9]|NOAH033Y_RETURN nr=(?:0|1|3|22|32|33|56|57|58|59|61|72|90|91|92|93|105|106|113|114|116|117|119|122|123|126|157|202|257|268|269|292|293) ret=-',line):f.append(line.rstrip()[:1000])
  focus=list(f);tr.unlink()
 report['cases'][name]={'exit':p.returncode,'output':text[-40000:],'trace_focus':focus}
 if marker.exists():marker.unlink()
 detach();return p.returncode,text
BAD=re.compile(r'(?im)^(?:W:|E:|Err:)|Unknown error executing apt-key|NO_PUBKEY|BADSIG|ERRSIG|NODATA|EXPKEYSIG|REVKEYSIG|gpgv exited with status [1-9]|failed to fetch|some index files failed')
def online_ok(rc,s):return rc==0 and not BAD.search(s) and 'APT_UPDATE_EXIT0' in s.splitlines() and len(re.findall(r'(?m)^gpgv exited with status 0\s*$',s))>=4
def method_ok(rc,s):return rc==0 and 'DIRECT_FD3_EXIT=0' in s and '201 URI Done' in s and '400 URI Failure' not in s and 'APTKEY_EXIT=0' in s

def main():
 need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Run from Intel macOS as normal user');active()
 for p in (C,N,O,Q,VOL,IMAGE):directory(p)
 need(sha(regular(C/'wsl-engine'))==CUR_PIN and sha(regular(N/'wsl-engine'))==PIN and sha(regular(O/'wsl-engine'))==OLD_PIN,'Unexpected engine')
 need(regular(N/'candidate-path').read_text().strip()==str(Q),'Candidate root differs')
 # Lock active state to prevent simultaneous public sessions; candidate launcher owns its own lock.
 with lock(C/'state/.wsl024.lock'):
  with lock(Q/'.wsl024.lock'):detach()
  old_launch=regular(N/'launch.py').read_bytes();old_profile=regular(N/'runtime-profile.json').read_bytes()
  source=regular(C/'launch.py').read_text();s=relocate(source,C,N);s=s.replace('WSL for Mac 0.40 (','WSL for Mac 0.40.1 (',1);compile(s,'launch.py','exec')
  put(N/'launch.py',s.encode());normal=s.encode()
  try:
   # Run the actual method without another round of network updates or recompile.
   results={}
   for label,threads in [('default-method',False),('threads-method',True)]:
    rc,out=run_case(label,PROBE,thread=threads,trace=True,timeout=75);results[label]=method_ok(rc,out)
   # Try one online verification on the first new profile whose worker succeeds.
   for label,threads in [('default-method',False),('threads-method',True)]:
    if results[label]:
     rc,out=run_case(label+'-online',ONLINE,thread=threads,root=True,timeout=120);report[label+'_online_pass']=online_ok(rc,out)
     break
   # Exact original native engine and profile. Do not mount the frozen 0.31 rootfs.
   version=N/'wsl-engine.0401-saved';need(not os.path.lexists(version),'Saved engine already exists');os.rename(N/'wsl-engine',version)
   try:
    shutil.copy2(O/'wsl-engine',N/'wsl-engine');need(sha(N/'wsl-engine')==OLD_PIN,'Native engine copy')
    oq=P(regular(O/'candidate-path').read_text().strip());native=regular(O/'launch.py').read_text();native=relocate(relocate(native,O,N),oq,Q);compile(native,'launch.py','exec');put(N/'launch.py',native.encode())
    p=regular(O/'runtime-profile.json').read_text();p=relocate(relocate(p,O,N),oq,Q);json.loads(p);put(N/'runtime-profile.json',p.encode())
    rc,out=run_case('031-native-method',PROBE,trace=False,timeout=75);results['031-native-method']=method_ok(rc,out)
    if results['031-native-method'] and not any(report.get(k+'_online_pass') for k in ('default-method','threads-method')):
     rc,out=run_case('031-native-online',ONLINE,root=True,timeout=120);report['native_online_pass']=online_ok(rc,out)
   finally:
    put(N/'launch.py',normal);put(N/'runtime-profile.json',old_profile);os.replace(version,N/'wsl-engine')
   report['method_pass']=results;print('WSL0401_METHOD_MATRIX',results,flush=True)
   # Keep compiled version sources and proof; discard the interrupted private state safely.
   active();with_cleanup()
  finally:
   if N.exists() and (N/'launch.py').exists():put(N/'launch.py',old_launch);put(N/'runtime-profile.json',old_profile)

def with_cleanup():
 with lock(Q/'.wsl024.lock'):
  detach();active();no_process()
  for d,_,_ in os.walk(Q,followlinks=False):need(not os.path.ismount(d),'Mounted subtree')
  # The current root remains untouched; only disposable state from aborted maintenance is removed.
  shutil.rmtree(Q)
 report['discarded_stale_clone']=True;print('WSL0401_STALE_CLONE_REMOVED; compiled engine retained',flush=True)

def selftest():
 good='DIRECT_FD3_EXIT=0\n201 URI Done\nAPTKEY_EXIT=0\n';need(method_ok(0,good),'method pass');need(not method_ok(0,good+'400 URI Failure\n'),'method reject');need(not method_ok(0,good.replace('APTKEY_EXIT=0','APTKEY_EXIT=2')),'status reject');need(not method_ok(0,'METHOD_EXIT=0'),'no proof')
 good='gpgv exited with status 0\n'*4+'APT_UPDATE_EXIT0\n';need(online_ok(0,good),'online pass');need(not online_ok(0,good+'W: Failed to fetch\n'),'online reject');need(not online_ok(0,'APT_UPDATE_EXIT0\n'),'no signatures')
 subprocess.run(['/bin/sh','-n'],input=PROBE.encode(),check=True);print('WSL0401_RECOVERY_LOCAL_OK 8/8',flush=True)
if __name__=='__main__':
 ap=argparse.ArgumentParser();g=ap.add_mutually_exclusive_group(required=True);g.add_argument('--run',action='store_true');g.add_argument('--selftest',action='store_true');a=ap.parse_args();selftest()
 if a.run:
  code=0
  try:main();report['status']='DIAGNOSTIC_COMPLETE'
  except (Exception,KeyboardInterrupt) as e:report.update(status='BLOCKED',error=repr(e));print('WSL0401_RECOVERY_BLOCKED',repr(e),flush=True);code=2
  finally:
   fd,p=tempfile.mkstemp(prefix='wsl-for-mac-0401-recovery-',suffix='.json',dir=H/'Downloads')
   with os.fdopen(fd,'w') as f:json.dump(report,f,indent=2);f.write('\n')
   print('WSL0401_RECOVERY_REPORT',p,flush=True)
  sys.exit(code)
