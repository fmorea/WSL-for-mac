"""Resolve only within the guest. Never dereference an absolute guest link on macOS."""
import os,posixpath as pp,json,stat,collections
from pathlib import Path
def norm(name,target):
 return pp.normpath('/'+pp.join(pp.dirname(name),target).lstrip('/')).lstrip('/')
def encoded(s):
 return ''.join('~%02x'%b if 65<=b<=90 or b==126 or b>=128 else chr(b) for b in os.fsencode(s))
def finish(root,t,seen,links,decode,walk,report):
 changes=[];dirs={''}
 def index():
  for n in seen:
   while '/' in n:
    n=n.rsplit('/',1)[0]
    if n in dirs:break
    dirs.add(n)
 index()
 def virtual(n):
  return n.split('/',1)[0] in ('dev','proc','sys','run')
 def allowed(n):
  return n in ('etc/python3.5','etc/python3.5/sitecustomize.py','etc/vim','etc/vim/vimrc','etc/vim/vimrc.tiny') or n=='etc' or (n+'/').startswith(('usr/','lib/','lib64/','bin/','sbin/','etc/alternatives/','etc/systemd/','etc/init.d/','etc/pam.d/','etc/terminfo/','etc/fonts/','etc/perl/','etc/dpkg/','etc/bash_completion.d/','etc/xml/','etc/sgml/','etc/ca-certificates/')) or n in ('etc/localtime','etc/timezone','etc/os-release','etc/debian_version','etc/bash.bashrc','etc/inputrc','etc/mime.types','etc/issue')
 def source(n):
  p=root
  for component in n.split('/'):
   if component in ('','.','..'):return None
   names={v for v in (encoded(component),component) if decode(v)==component}
   hits=[v for v in names if os.path.lexists(p/v) and v in os.listdir(p)]
   if len(hits)!=1:return None
   p=p/hits[0]
   if p.is_symlink() and p.relative_to(root).as_posix().count('/')+1<len(n.split('/')):return None
  return p
 def known(n):
  return n in seen or n in dirs or virtual(n) or (allowed(n) and source(n) is not None)
 def fix(name):
  x=links[name];old=x.linkname
  if known(norm(name,old)):return
  options=[decode(old)]
  if old.startswith(('/Users/','/private/','/Volumes/')) and '/ubuntu/' in old:
   tail='/'+old.rsplit('/ubuntu/',1)[1]
   options.extend([tail,decode(tail)])
  for alt in options:
   if alt!=old and known(norm(name,alt)):
    x.linkname=alt
    changes.append(['rewrite',name,old,alt]);return
 def resolve(name,extend):
  todo=name.split('/');cur=[];steps=0
  while todo:
   part=todo.pop(0);n='/'.join(cur+[part])
   if virtual(n):return 'virtual',n
   if n not in seen and n not in dirs:
    if not extend or not allowed(n):return 'missing',n
    p=source(n)
    if p is None:return 'missing',n
    mode=p.lstat().st_mode
    if n in ('etc','etc/python3.5','etc/vim') and not stat.S_ISDIR(mode):return 'missing',n
    if stat.S_ISDIR(mode):
     import tarfile
     x=tarfile.TarInfo(n);x.type=tarfile.DIRTYPE;x.mode=0o755;t.addfile(x);seen.add(n)
    elif stat.S_ISREG(mode) or stat.S_ISLNK(mode):walk(t,p,n)
    else:return 'special',n
    changes.append(['include',n])
   if n in links:
    steps+=1
    if steps>40:return 'loop',n
    if extend:fix(n)
    target=norm(n,links[n].linkname)
    todo=([v for v in target.split('/') if v]+todo);cur=[]
   else:cur.append(part)
  return 'resolved','/'.join(cur)
 # Only supplement the exact requested timezone, with a validated TZif file.
 if 'etc/localtime' in links:
  import io,tarfile
  name='etc/localtime'
  raw=norm(name,links[name].linkname)
  zone=decode(raw)
  prefix='usr/share/zoneinfo/'
  if raw not in seen and zone.startswith(prefix):
   if zone not in seen and resolve(name,True)[0]=='missing':
    for base in map(Path,('/usr/share/zoneinfo','/var/db/timezone/zoneinfo')):
     path=(base/zone[len(prefix):]).resolve()
     if not path.is_relative_to(base.resolve()) or not path.is_file():continue
     data=path.read_bytes()
     if not data.startswith(b'TZif') or len(data)>1048576:continue
     parents=Path(zone).parents
     if any(str(q) in links or (str(q) in seen and str(q) not in dirs and not (source(str(q)) and source(str(q)).is_dir())) for q in parents):continue
     x=tarfile.TarInfo(zone);x.size=len(data);x.mode=0o644
     t.addfile(x,io.BytesIO(data));seen.add(zone);index()
     changes.append(['host-zoneinfo',zone]);print('HOST_TZIF_INCLUDED',zone);break
   if zone in seen and zone!=raw:links[name].linkname='/'+zone
 for name in list(links):resolve(name,True)
 rows=[]
 for name in sorted(links):
  status,dest=resolve(name,False)
  rows.append([status,name,links[name].linkname,dest])
  t.addfile(links[name])
 counts=dict(collections.Counter(r[0] for r in rows))
 if report:Path(report).write_text(json.dumps(dict(counts=counts,changes=changes,links=rows),indent=2))
 print('LINK_AUDIT',counts,'changes',len(changes))
 for status,name,target,dest in rows:
  if status not in ('resolved','virtual'):print('LINK_REVIEW',status,name,'->',dest)
