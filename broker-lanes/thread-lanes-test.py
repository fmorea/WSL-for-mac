#!/usr/bin/env python3
"""Broker-only concurrent lanes tests. No guest engine integration."""
import array, errno, importlib.util, os, socket, struct, sys, threading, time
from pathlib import Path
spec=importlib.util.spec_from_file_location('wire',Path(__file__).with_name('wire-replay.py'));w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
B=Path(sys.argv[1]).resolve(); env={k:v for k,v in os.environ.items() if not k.startswith(('DARWIN_WSL_','DYLD_'))};on=dict(env,DARWIN_WSL_BROKER_THREAD_LANES='1')
checks=[]
def check(name,ok=True):
 if not ok:raise RuntimeError(name)
 checks.append(name);print('LANE_PASS',name,flush=True)
def lane(s,err=0):
 a,b=socket.socketpair();a.settimeout(4)
 try:
  s.sendall(w.REQ.pack(45,0,0,0,0,0,*([0]*8)))
  assert s.sendmsg([b'F'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[b.fileno()]))])==1
  r=w.REP.unpack(w.exact(s,w.REP.size));assert r[0]==err and r[2]==0,r
  if err:a.close();return None
  return a
 except BaseException:a.close();raise
 finally:b.close()
def pair(s,op=39):return w.rpc(s,op)[0][6:8]
def close(s,h):w.rpc(s,4,h)
def write(s,h,b):return w.rpc(s,41,h,n=len(b),body=b)[0][1]
def read(s,h,n):return w.rpc(s,40,h,n=n)[1]
with w.server(B,env,32) as a:lane(a,errno.EOPNOTSUPP);check('opt_in_disabled')
with w.server(B,on,32) as a:
 b=lane(a);c=lane(b)
 try:
  r,z=pair(a);check('shared_ownership',write(b,z,b'abc')==3 and read(c,r,3)==b'abc')
  r2,z2=pair(c);check('new_object_visible_to_existing_lanes',write(a,z2,b'xyz')==3 and read(b,r2,3)==b'xyz')
  # Separate process does not own all group descriptors; explicit fork inheritance only.
  child=w.child(b,(r,))
  try:
   w.rpc(child,41,z,n=1,body=b'x',err=errno.EBADF);check('fork_group_isolation')
   write(c,z,b'q');check('fork_explicit_inheritance',read(child,r,1)==b'q')
   close(child,r);write(b,z,b'r');check('child_close_preserves_parent',read(a,r,1)==b'r')
  finally:child.close()
  write(b,z,b'hold');q,data=w.rpc(c,42,r,n=4);check('peek_reservation',data==b'hold')
  w.rpc(b,43,r,q[6],flags=4,err=errno.EINVAL);check('reservation_lane_isolation')
  c.close();deadline=time.monotonic()+2
  while True:
   q=w.rpc(a,22,r)[0];assert q[1]==4
   # Retry peek on EAGAIN from the pending reservation, without changing bytes.
   try:p,data=w.rpc(b,42,r,n=4);break
   except RuntimeError as ex:
    if time.monotonic()>deadline or 'expected' not in str(ex):raise
    time.sleep(.005)
  w.rpc(b,43,r,p[6],flags=4);check('lane_exit_releases_reservation',data==b'hold')
  # Shared close is visible in all lanes.
  close(b,r2);w.rpc(a,40,r2,n=1,err=errno.EBADF);check('shared_close')
  close(a,z2)
  # A genuinely blocked seqpacket wait on one channel and send on another.
  x,y=pair(a,1);out=[];errors=[];ready=threading.Event()
  def wait():
   try:ready.set();out.append(w.rpc(b,28,x,timeout=2000)[0][1])
   except BaseException as e:errors.append(str(e))
  t=threading.Thread(target=wait);t.start();assert ready.wait(1);time.sleep(.03);assert t.is_alive();w.rpc(a,5,y,n=4,body=b'wake');t.join(3)
  check('blocked_lane_does_not_block_writer',not t.is_alive() and not errors and out and out[0]&1);check('seqpacket_payload',w.rpc(b,6,x,n=4)[1]==b'wake');close(a,x);close(b,y)
  # Four Python threads each own their own control. Writes must remain atomic.
  lanes=[lane(a) for _ in range(4)];errors=[]
  def writer(k,s):
   try:
    for i in range(200):assert write(s,z,struct.pack('<II',k,i))==8
   except BaseException as e:errors.append(str(e))
  ts=[threading.Thread(target=writer,args=(k,s)) for k,s in enumerate(lanes)]
  for t in ts:t.start()
  for t in ts:t.join(5)
  assert not errors and not any(t.is_alive() for t in ts),errors
  data=read(a,r,6400);check('800_concurrent_atomic_writes',len(data)==6400 and set(struct.iter_unpack('<II',data))=={(k,i) for k in range(4) for i in range(200)})
  for s in lanes:s.close()
  # Primary lane can exit; surviving lane retains ownership even if physical slot reused.
  a.close();check('primary_lane_exit_preserves_group',write(b,z,b'live')==4 and read(b,r,4)==b'live')
  child=w.child(b,())
  try:w.rpc(child,22,r,err=errno.EBADF);check('reused_physical_slot_has_no_stale_ownership')
  finally:child.close()
  close(b,r);close(b,z)
 finally:b.close();c.close()
with w.server(B,on,256) as a:
 held=[]
 try:
  r,z=pair(a)
  for _ in range(255):held.append(lane(a))
  lane(a,errno.EAGAIN);check('256_shared_lanes')
  check('io_at_capacity',write(held[-1],z,b'full')==4 and read(held[0],r,4)==b'full')
  held.pop().close();deadline=time.monotonic()+2
  while True:
   try:held.append(lane(a));break
   except AssertionError:
    if time.monotonic()>deadline:raise
    time.sleep(.005)
  check('lane_capacity_reclaim',len(held)==255)
  close(a,r);close(a,z)
 finally:
  for s in held:s.close()
print('LANE_TEST_PASS',len(checks),flush=True)
