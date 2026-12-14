#!/opt/local/bin/python3.13
"""Promote the exact, already tested 0.40 reconstructed broker. No guest launch.
Keep one compact component rollback and source archive. Do not touch the rootfs.
"""
import argparse, contextlib, fcntl, hashlib, json, os, pathlib, platform, plistlib, re, resource, signal, stat, subprocess, tempfile
P=pathlib.Path
HOME=P.home(); ACTIVE=HOME/'.noah/releases/0.40.dual.a96d801bb72c6cf1'; Q=ACTIVE/'state'; ENTRY=P('/opt/local/bin/wsl')
REPORT=HOME/'Downloads/wsl-for-mac-040-broker-reconstruction-6f3w6lrz.json'
OLD='9dd390055d5045e794ef40da80fdbffc7eb8edcc359e6084b6258432da7a84d9'
NEW='ef863e1f552bea38bcf93f7709cd10d80c6a55986bb5d2a951158ed928238ecc'
ENGINE='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'
SOURCE='e65d6cb1a88d66d36e0eb8714a6c2cbe8ecdf70d98aa261fef59817af112ca05'
PROFILE='0f31a3af634e894c5ecfe38ca6f97a70f7b64a060123d9542fb86e79ddb8ea36'
KEY='DARWIN_WSL_BROKER_MAX_CLIENTS'; STAGED='seq-broker.reconstructed-256'; ARCHIVE='broker-reconstructed-source.zip'; BACKUP='broker-rollback-32'
FILES=('seq-broker','runtime-profile.json','promotion-proof.json')
RUNTIME=('wsl','launch.py','wsl-engine','libunicorn.2.dylib','seq-broker','runtime-profile.json','candidate-path','noah-hvf-036b.dylib')
BAD=re.compile(r'(?im)^(?:W:|E:|Err:)|Unknown error executing apt-key|NO_PUBKEY|BADSIG|ERRSIG|NODATA|EXPKEYSIG|REVKEYSIG|failed to fetch|some index files failed|gpgv exited with status [1-9]')
def need(ok,msg):
 if not ok: raise RuntimeError(msg)
def digest(b):return hashlib.sha256(b).hexdigest()
def sha(p):return digest(p.read_bytes())
def js(v):return (json.dumps(v,indent=2,sort_keys=True)+'\n').encode()
def owned(p,directory=False):
 need(not p.is_symlink() and (p.is_dir() if directory else p.is_file()) and p.resolve()==p and p.stat().st_uid==os.getuid(),'Unsafe or missing path: '+str(p));return p
def atomic(p,b,mode):
 fd,n=tempfile.mkstemp(prefix='.'+p.name+'.',dir=p.parent);tmp=P(n)
 try:
  with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),mode);f.write(b);f.flush();os.fsync(f.fileno())
  os.replace(tmp,p)
 finally:tmp.unlink(missing_ok=True)
def snapshot(d):return {n:sha(owned(d/n)) for n in FILES}
def verify_report(r,root,log):
 need(r['status']=='SIGNED_APT_CANDIDATE_STAGED' and r['production_changed'] is False,'Report is not a staged signed candidate')
 need(r['candidate_sha256']==NEW and r['production_broker_sha256']==OLD and r['production_engine_sha256']==ENGINE and r['source_archive_sha256']==SOURCE,'Report provenance mismatch')
 need(P(r['staged_candidate'])==root/STAGED and P(r['source_archive'])==root/ARCHIVE,'Report path mismatch')
 ref=r['reference_checks'];cur=r['candidate_checks'];need(len(ref)==30 and len(set(ref))==30 and len(cur)==36 and len(set(cur))==36 and cur[:30]==ref,'Missing native comparisons')
 cap=r['native_capacity'];need(cap['capacity']==256 and cap['reclaim'] is True and cap['pipe_at_capacity'] is True,'Capacity gate failed')
 need(len(r['legacy_selftests'])==2 and all(x['exit']==0 for x in r['legacy_selftests'].values()),'Legacy gate failed')
 need(r['apt_exit']==0 and r['apt_verified'] is True and not BAD.search(log) and len(re.findall(r'(?m)^gpgv exited with status 0\s*$',log))>=4 and len(re.findall(r'(?m)^Got trusted VALIDSIG, key ID:',log))>=4,'Signed APT gate not proven')
def manifest(root):
 proof=json.loads(owned(root/'promotion-proof.json').read_text());need(proof['engine_sha256']==ENGINE,'Engine proof mismatch')
 for n in RUNTIME:need(sha(owned(root/n))==proof['runtime_files'][n],'Manifest mismatch: '+n)
 return proof
@contextlib.contextmanager
def idle():
 owned(ACTIVE,True);owned(Q,True)
 with owned(Q/'.wsl024.lock').open('r+') as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  need(ENTRY.is_symlink() and ENTRY.resolve()==ACTIVE/'wsl','Public entry changed')
  need(owned(ACTIVE/'candidate-path').read_text().strip()==str(Q),'State pointer mismatch')
  h=plistlib.loads(subprocess.check_output(['/usr/bin/hdiutil','info','-plist'],timeout=10));img=Q/'rootfs.sparsebundle'
  need(not os.path.ismount(Q/'volume') and not any(P(x['image-path']).resolve()==img.resolve() for x in h.get('images',[]) if x.get('image-path')),'Close WSL; image attached')
  yield

def restore(root,b):
 j=json.loads(owned(b/'transaction.json').read_text());now=snapshot(root)
 for n in FILES:
  need(sha(owned(b/n))==j['before'][n] and now[n] in (j['before'][n],j['after'][n]),'Unrecognized state; refusing recovery: '+n)
 for n in FILES:atomic(root/n,(b/n).read_bytes(),j['modes'][n])
 need(snapshot(root)==j['before'],'Restore failed')
 atomic(b/'state',b'RESTORED\n',0o600)

def transaction(root,newbytes,fail=False):
 b=root/BACKUP;need(not b.exists() and not b.is_symlink(),'Rollback folder already exists')
 before=snapshot(root);modes={n:stat.S_IMODE((root/n).stat().st_mode) for n in FILES};after={n:digest(newbytes[n]) for n in FILES}
 # Prepare a complete rollback directory before making it visible.
 with tempfile.TemporaryDirectory(prefix='.broker-rollback-prep-',dir=root) as t:
  stage=P(t)/'backup';stage.mkdir(mode=0o700)
  for n in FILES:atomic(stage/n,(root/n).read_bytes(),modes[n])
  atomic(stage/'transaction.json',js(dict(before=before,after=after,modes=modes)),0o600)
  atomic(stage/'state',b'PENDING\n',0o600);os.rename(stage,b)
 try:
  for i,n in enumerate(FILES):
   atomic(root/n,newbytes[n],modes[n]);need(sha(root/n)==after[n],'File replacement mismatch')
   if fail and i==1:raise RuntimeError('Injected test interruption')
  need(snapshot(root)==after,'Commit verification failed');atomic(b/'state',b'COMMITTED\n',0o600)
 except BaseException:
  restore(root,b);raise
 return b

def selftest():
 with tempfile.TemporaryDirectory() as t:
  root=P(t).resolve();old={n:('old '+n).encode() for n in FILES};new={n:('new '+n).encode() for n in FILES}
  for n,v in old.items():atomic(root/n,v,0o700 if n=='seq-broker' else 0o600)
  b=transaction(root,new);need(snapshot(root)=={n:digest(v) for n,v in new.items()},'Commit selftest');restore(root,b);need(snapshot(root)=={n:digest(v) for n,v in old.items()},'Restore selftest')
 with tempfile.TemporaryDirectory() as t:
  root=P(t).resolve()
  for n,v in old.items():atomic(root/n,v,0o600)
  try:transaction(root,new,True)
  except RuntimeError as e:need(str(e)=='Injected test interruption','Unexpected selftest error')
  else:raise RuntimeError('Fault injection not exercised')
  need(snapshot(root)=={n:digest(v) for n,v in old.items()},'Failure recovery selftest')
  need((root/BACKUP/'state').read_text().strip()=='RESTORED','Recovery journal selftest')
 print('WSL040_BROKER_PROMOTION_LOCAL_OK (commit, rollback, injected interruption)',flush=True)

def run(report_path):
 need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Run from Intel macOS as normal user')
 with idle():
  backup=ACTIVE/BACKUP;staged=ACTIVE/STAGED
  if backup.exists():
   owned(backup,True);state=owned(backup/'state').read_text().strip()
   if state=='PENDING':restore(ACTIVE,backup);raise RuntimeError('Interrupted promotion restored; rollback journal retained for inspection')
   if state=='COMMITTED':
    j=json.loads(owned(backup/'transaction.json').read_text());need(snapshot(ACTIVE)==j['after'],'Committed files changed');manifest(ACTIVE)
    if staged.exists():need(sha(owned(staged))==NEW,'Unexpected staged file');staged.unlink()
    print('WSL040_BROKER_ALREADY_COMMITTED 256',flush=True);return
   raise RuntimeError('Existing restored rollback journal; no automatic deletion')
  report=json.loads(owned(report_path).read_text());lp=P(report['log']);need(lp==report_path.with_suffix('.log'),'Unexpected log path');log=owned(lp).read_text(errors='replace');verify_report(report,ACTIVE,log)
  proof=manifest(ACTIVE);need(sha(ACTIVE/'wsl-engine')==ENGINE and sha(ACTIVE/'seq-broker')==OLD and sha(ACTIVE/'runtime-profile.json')==PROFILE,'Current production not the tested baseline')
  need(sha(owned(staged))==NEW and sha(owned(ACTIVE/ARCHIVE))==SOURCE,'Staged binary or source archive changed')
  subprocess.run(['/usr/bin/codesign','--verify','--strict',str(staged)],check=True,timeout=15);subprocess.run(['/usr/bin/lipo',str(staged),'-verify_arch','x86_64'],check=True,timeout=10)
  profile=json.loads((ACTIVE/'runtime-profile.json').read_text());need(profile['broker'][KEY]=='32','Unexpected baseline capacity');profile['broker'][KEY]='256';pf=js(profile)
  proof['runtime_files']['seq-broker']=NEW;proof['runtime_files']['runtime-profile.json']=digest(pf)
  proof.setdefault('maintenance_history',[]).append(dict(kind='reconstructed-broker',before_sha256=OLD,after_sha256=NEW,capacity_before=32,capacity_after=256,source_archive_sha256=SOURCE,reference_checks=30,candidate_checks=36,apt_signed_update=True,report=str(report_path),report_sha256=sha(report_path),apt_log_sha256=sha(lp),multithreading_default=False))
  # The journal guards the multi-file transaction under the runtime lock.
  b=transaction(ACTIVE,{'seq-broker':staged.read_bytes(),'runtime-profile.json':pf,'promotion-proof.json':js(proof)})
  try:manifest(ACTIVE)
  except BaseException:restore(ACTIVE,b);raise
  staged.unlink()
  print('WSL040_BROKER_CAPACITY_COMMITTED 32 -> 256',flush=True)
  print('WSL040_BROKER_SOURCE_RETAINED',ACTIVE/ARCHIVE,flush=True)
  print('WSL040_BROKER_COMPONENT_ROLLBACK',b,flush=True)
  soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE);print('WSL040_HOST_NOFILE_SOFT',soft,'HARD',hard,flush=True)
  print('WSL040_BROKER_VERDICT PRODUCTION_256_PASS',flush=True)

if __name__=='__main__':
 a=argparse.ArgumentParser(description=__doc__);g=a.add_mutually_exclusive_group(required=True);g.add_argument('--run',action='store_true');g.add_argument('--selftest',action='store_true');a.add_argument('--report',type=P,default=REPORT);args=a.parse_args();selftest()
 if args.run:
  def interrupted(s,f):raise KeyboardInterrupt('Signal '+str(s))
  signal.signal(signal.SIGTERM,interrupted)
  try:run(args.report.expanduser().resolve())
  except (Exception,KeyboardInterrupt) as e:print('WSL040_BROKER_PROMOTION_BLOCKED',repr(e),flush=True);raise SystemExit(2)
