#!/opt/local/bin/python3.13
"""Private compact development archive, verified before pruning. No guest launch.
Do not publish this recovery archive: it contains private build provenance.
Restore into a separate directory: --restore ARCHIVE --to DIRECTORY.
"""
import argparse, contextlib, fcntl, hashlib, json, os, pathlib, platform, plistlib, re, shutil, stat, subprocess, sys, tempfile, time, zipfile
P=pathlib.Path
HOME=P.home(); N=HOME/'.noah'; R=N/'releases'; A=R/'0.40.dual.a96d801bb72c6cf1'; RC=R/'0.40rc2.a96d801bb72c6cf1'; Q=A/'state'; ENTRY=P('/opt/local/bin/wsl')
ANCESTOR=R/'0.24.nApHQHxO'; BASE=ANCESTOR/'abi-029f63.portable032e.dmnojyqx'; SCRIPT=ANCESTOR/'abi-029f63.scriptadmit030ah.r1ujojem'
ENGINE='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'; BROKER='ef863e1f552bea38bcf93f7709cd10d80c6a55986bb5d2a951158ed928238ecc'
CHUNK=1024*1024; LIMIT=256*1024*1024
SKIP_DIR={'state','volume','owner-db','proc-reg','ubuntu','xenial','rootfs','mnt','mount','mounts','lost+found','__pycache__'}
IMG=('.sparseimage','.sparsebundle','.dmg','.img','.qcow2','.vmdk','.iso','.raw')
RUNTIME=('wsl','launch.py','wsl-engine','libunicorn.2.dylib','seq-broker','runtime-profile.json','candidate-path','noah-hvf-036b.dylib')
def need(ok,msg):
 if not ok: raise RuntimeError(msg)
def msg(*args):print(*args,flush=True)
def sha_stream(f,deadline=float('inf')):
 h=hashlib.sha256()
 while True:
  need(time.monotonic()<deadline,'Time budget reached')
  b=f.read(CHUNK)
  if not b: return h.hexdigest()
  h.update(b)
def sha(p,deadline=float('inf')):
 with p.open('rb') as f:return sha_stream(f,deadline)
def owned(p,directory=False):
 need(p.resolve()==p and not p.is_symlink() and (p.is_dir() if directory else p.is_file()) and p.stat().st_uid==os.getuid(),'Unsafe path '+str(p));return p
def read(p):return json.loads(owned(p).read_text())
def free():return shutil.disk_usage(HOME).free
def ident(s):return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid]
def check_file(p,row):
 try:return p.parent.resolve()==p.parent and ident(p.lstat())==row['identity'] and p.lstat().st_uid==os.getuid()
 except OSError:return False
def path_ok(s):
 p=P(s);return bool(s) and not p.is_absolute() and all(x not in ('','..','.') for x in p.parts)
def is_image(p):return p.name.lower().endswith(IMG)
def protected_name(p):
 n=p.name.lower()
 return n in SKIP_DIR or n.startswith(('rootfs','xenial-amd64','ubuntu-amd64')) or is_image(p)
def hdi_images():
 data=plistlib.loads(subprocess.check_output(['/usr/bin/hdiutil','info','-plist'],timeout=20));return [P(x['image-path']).resolve() for x in data.get('images',[]) if x.get('image-path')]
def current():
 for p in (N,R,A,RC,Q):owned(p,True)
 need(ENTRY.is_symlink() and ENTRY.resolve()==A/'wsl','Active WSL is not the expected 0.40')
 proof=read(A/'promotion-proof.json');need(proof['engine_sha256']==ENGINE,'Unexpected production engine')
 for n in RUNTIME:need(sha(owned(A/n))==proof['runtime_files'][n],'Production manifest mismatch: '+n)
 need(sha(A/'seq-broker')==BROKER,'Broker is not the tested 256-channel binary')
 need(read(A/'runtime-profile.json')['broker']['DARWIN_WSL_BROKER_MAX_CLIENTS']=='256','Unexpected broker limit')
 need(owned(A/'candidate-path').read_text().strip()==str(Q),'Production state pointer mismatch')
 old=P(proof['rollback_entry']);oldq=P(proof['rollback_state']);need(old.is_absolute() and oldq.is_absolute() and old.is_relative_to(N) and oldq.is_relative_to(N),'Invalid rollback pointers')
 need(old.is_file() and oldq.is_dir(),'Rollback is missing; refuse prune')
 rc=read(RC/'manifest.json');need(rc['engine_sha256']=='a96d801bb72c6cf1e4e13a2f17c2ca068c76386d411661efc81273412dd793da','Wrong RC manifest')
 for n,h in rc['files'].items():need(path_ok(n) and sha(owned(RC/n))==h,'RC file mismatch '+n)
 return proof,rc,old,oldq
@contextlib.contextmanager
def idle(oldq):
 with contextlib.ExitStack() as stack:
  for p in (Q/'.wsl024.lock',oldq/'.wsl024.lock',BASE/'.unicorn-development.lock'):
   if not p.exists():
    if p==Q/'.wsl024.lock':raise RuntimeError('Missing production lock')
    continue
   f=stack.enter_context(owned(p).open('r+'));fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  need(not os.path.ismount(Q/'volume') and not os.path.ismount(oldq/'volume'),'Close WSL first')
  need(not any(x.is_relative_to(N) for x in hdi_images()),'A Noah disk image is still attached; close WSL/development')
  yield

def runtime_references(old,oldq):
 # Inspect executable dependencies and live launcher/profile/policy. A build
 # proof can name a historical input; it is not a runtime dependency.
 refs=[]
 for root,q in ((A,Q),(old.parent,oldq)):
  for n in ('launch.py','runtime-profile.json','candidate-path'):
   p=root/n
   if p.is_file():refs.append(p.read_text(errors='replace'))
  p=q/'sandbox-devfs2-literal.sb'
  if p.is_file():refs.append(p.read_text(errors='replace'))
  for n in ('wsl','wsl-engine','seq-broker','libunicorn.2.dylib','noah-hvf-036b.dylib'):
   p=root/n
   if p.is_file():
    for cmd in (['/usr/bin/otool','-L',str(p)],['/usr/bin/strings','-a',str(p)]):
     r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30);
     if cmd[0].endswith('/strings'):need(r.returncode==0,'Runtime dependency scan failed: '+str(p))
     refs.append(r.stdout.decode(errors='replace'))
    if p.is_symlink():refs.append(str(p.resolve()))
 return '\n'.join(refs)

def inventory(roots,deadline):
 # Roots are explicit, not the entire home or all .noah. We never traverse
 # symlink directories or guest state. Excluded files are left untouched.
 rows={};skips=[]
 for root,prune in roots:
  if not root.exists():continue
  owned(root,True)
  for d,dirs,files in os.walk(root,topdown=True,followlinks=False,onerror=lambda e:skips.append(str(e))):
   need(time.monotonic()<deadline,'Inventory budget reached')
   d=P(d)
   if d!=root and (os.path.ismount(d) or d.resolve()!=d):dirs[:]=[];continue
   for name in sorted(dirs+files):
    p=d/name
    if protected_name(p) or name.endswith('.lock') or name in ('.wsl024.lock','.unicorn-development.lock','.reopen.lock'):
     if name in dirs:dirs.remove(name)
     skips.append(str(p.relative_to(HOME)));continue
    try:s=p.lstat()
    except OSError as e:skips.append(str(e));continue
    rel=str(p.relative_to(HOME));need(path_ok(rel),'Unsafe path')
    if s.st_uid!=os.getuid():
     if name in dirs:dirs.remove(name)
     skips.append(rel+' (different owner)');continue
    if stat.S_ISLNK(s.st_mode):
     if name in dirs:dirs.remove(name)
     # Store the link text only. Never traverse it. Prune only links whose
     # original target is preserved in the archive or elsewhere on host.
     row=dict(type='symlink',target=os.readlink(p),mode=stat.S_IMODE(s.st_mode),identity=ident(s),prune=False)
    elif stat.S_ISDIR(s.st_mode):
     if os.path.ismount(p):dirs.remove(name);skips.append(rel+' (mount)');continue
     row=dict(type='directory',mode=stat.S_IMODE(s.st_mode),identity=ident(s),prune=prune)
    elif stat.S_ISREG(s.st_mode):
     if s.st_size>LIMIT:skips.append(rel+' (large file retained)');continue
     row=dict(type='file',size=s.st_size,mode=stat.S_IMODE(s.st_mode),identity=ident(s),prune=prune,mtime_ns=s.st_mtime_ns)
    else:skips.append(rel+' (special file)');continue
    rows[rel]=row
 return rows,skips

def archive_write(out,rows,deadline):
 seen=set();saved={};logical=0;unique=0
 # Store identical files only once, including sources in historical versions.
 with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=True) as z:
  for rel,row in rows.items():
   need(time.monotonic()<deadline,'Archive time budget reached; no files removed')
   p=HOME/rel
   if row['type']=='file':
    need(check_file(p,row),'Input changed during archive: '+rel)
    h=sha(p,deadline);row['sha256']=h
    if h not in seen:
     with z.open('blobs/'+h,'w',force_zip64=True) as dst,p.open('rb') as src:
      hs=hashlib.sha256()
      while True:
       need(time.monotonic()<deadline,'Archive time budget reached; no files removed');b=src.read(CHUNK)
       if not b:break
       hs.update(b);dst.write(b)
      need(hs.hexdigest()==h,'Source changed while copying '+rel)
     seen.add(h);unique+=row['size']
    need(check_file(p,row),'Input changed after copy: '+rel);logical+=row['size']
   saved[rel]=row
  z.writestr('manifest.json',json.dumps({'format':1,'version':'0.40','private':True,'entries':saved},sort_keys=True,separators=(',',':')))
  z.writestr('README.txt','WSL for Mac 0.40 PRIVATE development recovery archive. Do not publish this archive. File data are stored once by SHA-256. Use RESTORE.py --restore ARCHIVE --to DIRECTORY. Restores original paths relative to a new directory. No guest data or disk images are intended to be included. This is a recovery snapshot, not an independently verified clean source distribution.\n')
  z.write(P(__file__).resolve(),'RESTORE.py')
 return logical,unique

def verify(out,deadline=float('inf')):
 with zipfile.ZipFile(out) as z:
  m=json.loads(z.read('manifest.json'));need(m['format']==1 and m['private'] is True,'Unexpected archive format')
  hashes={row['sha256']:row['size'] for rel,row in m['entries'].items() if row['type']=='file'}
  for rel,row in m['entries'].items():need(path_ok(rel) and row['type'] in ('file','directory','symlink'),'Bad archive entry')
  need(set(z.namelist())=={'manifest.json','README.txt','RESTORE.py'}|{'blobs/'+h for h in hashes},'Archive inventory mismatch')
  for h,size in hashes.items():
   info=z.getinfo('blobs/'+h);need(info.file_size==size,'Wrong archive size')
   with z.open(info) as f:need(sha_stream(f,deadline)==h,'Archive data corruption: '+h)
  return m

def restore(out,to):
 need(not to.exists() and not to.is_symlink(),'Restore destination must not exist')
 m=verify(out);to.mkdir(mode=0o700,parents=True)
 with zipfile.ZipFile(out) as z:
  # Materialize regular files before symlinks; never restore through a symlink.
  for rel,r in sorted(m['entries'].items(),key=lambda x:(x[1]['type']!='directory',len(P(x[0]).parts))):
   if r['type']=='symlink':continue
   p=to/rel;need(p.resolve().is_relative_to(to.resolve()),'Restore traversal')
   if r['type']=='directory':p.mkdir(parents=True,exist_ok=True)
   else:
    p.parent.mkdir(parents=True,exist_ok=True)
    with z.open('blobs/'+r['sha256']) as f,p.open('xb') as g:shutil.copyfileobj(f,g,CHUNK)
    p.chmod(r['mode']&0o777);os.utime(p,ns=(r['mtime_ns'],r['mtime_ns']))
  for rel,r in m['entries'].items():
   if r['type']=='symlink':
    p=to/rel;p.parent.mkdir(parents=True,exist_ok=True);p.symlink_to(r['target'])
  for rel,r in sorted(m['entries'].items(),key=lambda x:len(P(x[0]).parts),reverse=True):
   if r['type']=='directory':(to/rel).chmod(r['mode']&0o777)
 msg('WSL040_RESTORED',to)

def prune_verified(m,roots,deadline):
 count=0;allocated=0;changed=[]
 for rel,row in sorted(m['entries'].items(),key=lambda x:len(P(x[0]).parts),reverse=True):
  if not row['prune']:continue
  if time.monotonic()>=deadline:changed.append('time budget reached; remaining files retained');break
  p=HOME/rel
  need(any(p.is_relative_to(r) and p!=r for r in roots),'Prune scope violation')
  if row['type']=='file':
   if not check_file(p,row):changed.append(rel);continue
   # Recheck original content immediately before unlink, not just timestamps.
   try:
    if sha(p,deadline)!=row['sha256']:changed.append(rel);continue
    if not check_file(p,row):changed.append(rel);continue
    s=p.lstat();p.unlink();count+=1;allocated+=s.st_blocks*512
   except OSError as e:changed.append(str(e))
   except RuntimeError as e:
    changed.append(rel+' ('+str(e)+')');break
  elif row['type']=='directory':
   # Directory timestamps change during pruning; require same inode and type.
   try:
    s=p.lstat();need(s.st_dev==row['identity'][0] and s.st_ino==row['identity'][1] and stat.S_ISDIR(s.st_mode) and p.resolve()==p,'Directory changed');p.rmdir()
   except (OSError,RuntimeError):pass
 return count,allocated,changed

def canary(rc,roots,deadline):
 # Only the exact historical lab image from the validated RC manifest is
 # eligible; unknown images or live guest state are never removed.
 p=P(rc['baseline'])/'xenial-case-sensitive.sparseimage'
 if not p.exists():return None
 need(p.is_relative_to(BASE) and p.parent.name=='abi-035e2b-nested-clone.adhk3s1o','Unexpected lab image path')
 if not any(p.is_relative_to(r) for r in roots):return None
 owned(p);need(sha(p,deadline)==rc['baseline_image_sha256'],'Lab image differs from pinned baseline; preserve it')
 return p,ident(p.lstat())

def main():
 start=time.monotonic();deadline=start+17*60;archive_deadline=start+10*60;verify_deadline=start+14*60
 before=free();msg('WSL040_ARCHIVE_FREE_BEFORE_GIB',round(before/2**30,3));need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Run as normal user on Intel macOS')
 proof,rc,old,oldq=current();out=None;tmp=None
 with idle(oldq):
  refs=runtime_references(old,oldq);roots=[];prunable=[]
  for d in (BASE,SCRIPT):
   if d.exists():
    # Absolute and basename checks cover both full path and relative locator.
    prune=str(d) not in refs and d.name not in refs and not old.is_relative_to(d) and not oldq.is_relative_to(d)
    roots.append((d,prune));msg('WSL040_ARCHIVE_TREE',d,'PRUNE_AFTER_VERIFY' if prune else 'KEEP_RUNTIME_DEPENDENCY')
    if prune:prunable.append(d)
  roots.extend([(RC,False),(A,False)])
  rows,skips=inventory(roots,archive_deadline)
  need(any(r.startswith(str(RC.relative_to(HOME))+'/source/') and v['type']=='file' for r,v in rows.items()),'Missing RC source files')
  need(str((A/'broker-reconstructed-source.zip').relative_to(HOME)) in rows,'Missing production broker source archive')
  need(str((A/'thread-lanes-candidate/source.zip').relative_to(HOME)) in rows,'Missing development broker source archive')
  # All RC link inputs are pinned copies, even if an old checkpoint vanished.
  for n,h in rc['files'].items():
   rel=str((RC/n).relative_to(HOME));need(rel in rows and rows[rel]['type']=='file','RC input omitted '+n)
  # Save user-side WSL build recipes, not unrelated Downloads or rootfs data.
  dl=HOME/'Downloads';owned(dl,True)
  for p in sorted(dl.iterdir()):
   if not p.name.startswith(('wsl-for-mac-','darwin-wsl-')) or p.suffix not in ('.py','.sh'):continue
   if p.is_symlink() or not p.is_file() or p.stat().st_uid!=os.getuid() or p.stat().st_size>LIMIT:continue
   s=p.stat();rows[str(p.relative_to(HOME))]=dict(type='file',size=s.st_size,mode=stat.S_IMODE(s.st_mode),identity=ident(s),prune=False,mtime_ns=s.st_mtime_ns)
  # Preserve the actual old lab image unless its exact RC digest matches.
  lab=None
  try:lab=canary(rc,prunable,archive_deadline)
  except RuntimeError as e:msg('WSL040_ARCHIVE_LAB_RETAINED',e)
  folder=HOME/'WSL-for-Mac-archives';folder.mkdir(mode=0o700,exist_ok=True);owned(folder,True);folder.chmod(0o700)
  out=folder/('WSL-for-Mac-0.40-'+time.strftime('%Y%m%d-%H%M%S')+'.zip');need(not out.exists(),'Archive already exists')
  fd,name=tempfile.mkstemp(prefix='.archive-',suffix='.zip',dir=folder);os.close(fd);tmp=P(name)
  try:
   msg('WSL040_ARCHIVE_INVENTORY',len(rows),'excluded',len(skips))
   logical,unique=archive_write(tmp,rows,archive_deadline);m=verify(tmp,verify_deadline)
   for n,h in rc['files'].items():need(m['entries'][str((RC/n).relative_to(HOME))]['sha256']==h,'Archived RC pin mismatch '+n)
   # Ensure production hasn't drifted during export and the archive is durable.
   current();need(not any(x.is_relative_to(N) for x in hdi_images()),'Disk image attached during archive')
   with tmp.open('rb') as f:os.fsync(f.fileno())
   archive_digest=sha(tmp,verify_deadline)
   os.replace(tmp,out);tmp=None
   msg('WSL040_ARCHIVE_VERIFIED',out,'bytes',out.stat().st_size,'logical',logical,'unique',unique)
   # Commit only after archive verification. Stop safely if budget expires.
   count,allocated,changed=prune_verified(m,prunable,deadline)
   if lab and time.monotonic()<deadline:
    p,identity=lab
    if p.exists() and ident(p.lstat())==identity and not any(x.is_relative_to(N) for x in hdi_images()):
     p.unlink();msg('WSL040_ARCHIVE_PINNED_LAB_IMAGE_REMOVED',p)
   current();after=free()
   report={'archive':str(out),'archive_sha256':archive_digest,'archived_files':sum(r['type']=='file' for r in rows.values()),'removed_files':count,'logical_allocated_removed_bytes':allocated,'free_before':before,'free_after':after,'freed_bytes':after-before,'retained_or_excluded':skips,'changed_retained':changed,'production_preserved':True,'rollback_preserved':True,'public_repository_published':False,'elapsed_seconds':round(time.monotonic()-start,1)}
   rp=out.with_suffix('.json');rp.write_text(json.dumps(report,indent=2)+'\n');rp.chmod(0o600)
   msg('WSL040_ARCHIVE_FREED_GIB',round((after-before)/2**30,3));msg('WSL040_ARCHIVE_REPORT',rp);msg('WSL040_ARCHIVE_VERDICT VERIFIED_ARCHIVE_AND_PRUNE_PASS')
  finally:
   if tmp is not None:tmp.unlink(missing_ok=True)
 return 0

def selftest():
 global HOME
 old=HOME
 with tempfile.TemporaryDirectory() as t:
  HOME=P(t).resolve();a=HOME/'dev';a.mkdir();(a/'source').mkdir();(a/'source/a.c').write_text('hello');(a/'source/b.c').write_text('hello');(a/'volume').mkdir();(a/'volume/private').write_text('secret');(a/'source/link').symlink_to('a.c');(a/'disk.sparseimage').write_bytes(b'guest');z=HOME/'a.zip'
  rows,skips=inventory([(a,True)],float('inf'));need('dev/volume/private' not in rows and 'dev/disk.sparseimage' not in rows,'Guest data included');l,u=archive_write(z,rows,float('inf'));need(l==10 and u==5,'Dedup failed');m=verify(z);restore(z,HOME/'restored');need((HOME/'restored/dev/source/a.c').read_text()=='hello','Restore failed');need((HOME/'restored/dev/source/link').is_symlink(),'Symlink failed');(a/'source/b.c').write_text('modified');n,_,changed=prune_verified(m,[a],float('inf'));need(n==1 and not (a/'source/a.c').exists() and (a/'source/b.c').exists() and (a/'volume/private').exists() and (a/'disk.sparseimage').exists(),'Prune guard failed')
 HOME=old;msg('WSL040_ARCHIVE_SELFTEST_OK (dedup, hash verification, restore, changed file and guest exclusion)')
if __name__=='__main__':
 p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group(required=True);g.add_argument('--run',action='store_true');g.add_argument('--selftest',action='store_true');g.add_argument('--restore',type=P);p.add_argument('--to',type=P);a=p.parse_args()
 try:
  if a.restore:need(a.to is not None,'--restore requires --to');restore(a.restore.resolve(),a.to.absolute());sys.exit(0)
  selftest();sys.exit(main() if a.run else 0)
 except (Exception,KeyboardInterrupt) as e:msg('WSL040_ARCHIVE_BLOCKED',repr(e));sys.exit(1)
