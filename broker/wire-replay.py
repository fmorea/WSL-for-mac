#!/usr/bin/env python3
"""Independent wire client, no guest or patched engine. Tests reconstructed
029f699 family behavior and capacity; errno values are host-native."""
import array, errno, os, socket, struct, subprocess, sys, time, resource, json, contextlib
REQ=struct.Struct('<IIIiQQ8Q');REP=struct.Struct('<iiIIIIQQII8Q')
PAIR,READ,WRITE,PEEK,FINISH,XFER=range(39,45)
CLOSE,READY,INQ,EP_CREATE,EP_CTL,EP_WAIT=4,9,22,29,30,31
KEY='DARWIN_WSL_BROKER_MAX_CLIENTS'
VP='DARWIN_WSL_BROKER_VPIPE_029F699J'

def need(ok,msg):
 if not ok:raise RuntimeError(msg)

def exact(s,n):
 buf=bytearray()
 while len(buf)<n:
  x=s.recv(n-len(buf));need(x,'wire EOF');buf.extend(x)
 return bytes(buf)

def rpc(s,op,h=0,t=0,n=0,flags=0,rights=(),body=b'',err=0,timeout=0):
 vals=list(rights)+[0]*(8-len(rights));s.sendall(REQ.pack(op,n,flags,timeout,h,t,*vals)+body)
 a=REP.unpack(exact(s,REP.size));need(a[2]<=65536,'bad reply size');b=exact(s,a[2]);need(a[0]==err,('opcode',op,'actual',a[0],'expected',err,'reply',a[:10]));return a,b

def child(s,ids=(),err=0):
 a,b=socket.socketpair();a.settimeout(3)
 try:
  s.sendall(REQ.pack(21,8*len(ids),0,0,0,0,*([0]*8))+struct.pack('<'+'Q'*len(ids),*ids))
  need(s.sendmsg([b'F'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[b.fileno()]))])==1,'SCM_RIGHTS')
  r=REP.unpack(exact(s,REP.size));need(r[0]==err and r[2]==0,('fork',r[:10],err))
  if err:a.close();return None
  return a
 except BaseException:a.close();raise
 finally:b.close()

@contextlib.contextmanager
def server(binary,env,cap=32,enabled=True,prefix=()):
 a,b=socket.socketpair();a.settimeout(3)
 settings=dict(env);settings[KEY]=str(cap)
 if enabled:settings[VP]='1'
 else:settings.pop(VP,None)
 p=subprocess.Popen([*map(str,prefix),str(binary),'--dw-broker-serve',str(b.fileno())],env=settings,pass_fds=(b.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE);b.close()
 try:yield a
 finally:
  a.close()
  try:_,e=p.communicate(timeout=3)
  except subprocess.TimeoutExpired:p.kill();_,e=p.communicate()
  need(p.returncode==0,('broker exit',p.returncode,e[-1000:]))

def replay(binary,env,cap=32,prefix=(),extras=True):
 """Semantic replay inspired by the recorded 029f699t tests, not the lost original test file."""
 checks=[]
 def ck(name,v):need(v,name);checks.append(name)
 def op(s,h,code,**kw):return rpc(s,code,h,**kw)[0]
 def wr(s,h,data,err=0):return rpc(s,WRITE,h,n=len(data),body=data,err=err)[0][1]
 def rd(s,h,n,err=0):return rpc(s,READ,h,n=n,err=err)
 def xfer(s,h,z,n,move,err=0):return rpc(s,XFER,h,z,n,move,err=err)[0]
 def inq(s,h):return op(s,h,INQ)[1]
 def pair(s):r,_=rpc(s,PAIR);need(r[6] and r[7] and r[6]!=r[7],'pair IDs');return r[6:8]
 def epwait(s,ep,expect):
  r,p=rpc(s,EP_WAIT,ep,n=48,err=0 if expect else errno.EAGAIN)
  if not expect:return r[0]==errno.EAGAIN
  return r[1]==1 and p==struct.pack('<IQ',1,11)
 with server(binary,env,cap,False,prefix) as f:rpc(f,XFER,1,2,1,err=errno.EOPNOTSUPP);ck('disabled_default',True)
 with server(binary,env,cap,True,prefix) as f:
  r,w=pair(f);dr,dw=pair(f)
  xfer(f,r,dw,4,0,errno.EAGAIN);ck('empty',True)
  ck('zero',xfer(f,r,dw,0,0)[1]==0)
  xfer(f,r,w,1,0,errno.EINVAL);ck('same_pipe',True)
  xfer(f,w,dw,1,0,errno.EBADF);xfer(f,r,dr,1,0,errno.EBADF);ck('direction',True)
  xfer(f,r,2**64-1,1,0,errno.EBADF);ck('stale_target',True)
  ep=rpc(f,EP_CREATE)[0][6];rpc(f,EP_CTL,ep,dr,flags=1,rights=(11,0x80000001,11))
  ck('tee_count',wr(f,w,b'abcdef')==6 and xfer(f,r,dw,4,0)[1]==4)
  ck('tee_source_retained',inq(f,r)==6)
  ck('tee_edge',epwait(f,ep,True))
  ck('tee_payload',rd(f,dr,4)[1]==b'abcd')
  ck('tee_repeat',xfer(f,r,dw,2,0)[1]==2 and rd(f,dr,2)[1]==b'ab')
  ck('splice_count',xfer(f,r,dw,3,1)[1]==3)
  ck('splice_remaining',inq(f,r)==3)
  ck('splice_payload',rd(f,dr,3)[1]==b'abc')
  ck('splice_order',rd(f,r,3)[1]==b'def')
  wr(f,w,b'res');q,p=rpc(f,PEEK,r,n=3);need(q[6] and p==b'res','peek token')
  xfer(f,r,dw,3,0,errno.EAGAIN);xfer(f,r,dw,3,1,errno.EAGAIN);ck('reservation_excluded',inq(f,r)==3 and inq(f,dr)==0)
  rpc(f,FINISH,r,q[6],flags=0);ck('reservation_cancel',xfer(f,r,dw,3,1)[1]==3 and inq(f,r)==0);rd(f,dr,3)
  payload=bytes((j*31+(j>>8))&255 for j in range(65536))
  wr(f,dw,payload);wr(f,w,b'123456');xfer(f,r,dw,6,0,errno.EAGAIN);xfer(f,r,dw,6,1,errno.EAGAIN);ck('full_no_change',inq(f,r)==6 and inq(f,dr)==65536)
  ck('full_drain',rd(f,dr,3)[1]==payload[:3]);ck('bounded_short',xfer(f,r,dw,6,1)[1]==3 and inq(f,r)==3 and inq(f,dr)==65536)
  ck('full_integrity',rd(f,dr,65536)[1]==payload[3:]+b'123');ck('source_tail',rd(f,r,3)[1]==b'456')
  wr(f,w,payload);rd(f,r,65530);wr(f,w,payload[:100]);ck('wrap_tee',xfer(f,r,dw,106,0)[1]==106 and inq(f,r)==106)
  ck('wrap_payload',rd(f,dr,106)[1]==payload[-6:]+payload[:100]);ck('wrap_move',xfer(f,r,dw,106,1)[1]==106 and inq(f,r)==0);rd(f,dr,106)
  wr(f,w,b'xyz');other=child(f,(r,))
  try:xfer(other,r,dw,3,1,errno.EBADF);ck('ownership',inq(f,r)==3 and inq(f,dr)==0)
  finally:other.close()
  other=child(f,(r,dw))
  try:ck('shared_channel',xfer(other,r,dw,3,1)[1]==3 and inq(f,r)==0 and rd(f,dr,3)[1]==b'xyz')
  finally:other.close()
  wr(f,w,b'end');rpc(f,CLOSE,dr);xfer(f,r,dw,3,0,errno.EPIPE);xfer(f,r,dw,3,1,errno.EPIPE);ck('broken_retains',inq(f,r)==3)
  rd(f,r,3);rpc(f,CLOSE,w);q=xfer(f,r,dw,3,0);ck('source_eof',q[1]==0 and q[4])
  for h in (r,dw,ep):rpc(f,CLOSE,h)
 ck('broker_exit',True)
 if not extras:return checks
 # Additional transaction/atomicity tests, independent of the historical replay.
 with server(binary,env,cap,True,prefix) as f:
  r,w=pair(f);wr(f,w,b'z'*65535);wr(f,w,b'ab',errno.EAGAIN);ck('atomic_failure_unchanged',inq(f,r)==65535);rd(f,r,65535)
  wr(f,w,b'abcdef');other=child(f,(r,));q,p=rpc(other,PEEK,r,n=4);ck('peek_data',p==b'abcd' and q[6]);rpc(f,PEEK,r,n=2,err=errno.EAGAIN);rpc(other,FINISH,r,q[6],flags=5,err=errno.EINVAL);ck('overcommit_rejected',inq(f,r)==6)
  rpc(other,FINISH,r,q[6],flags=2);ck('partial_commit',rd(f,r,4)[1]==b'cdef');other.close()
  wr(f,w,b'drop');other=child(f,(r,));q,p=rpc(other,PEEK,r,n=4);other.close()
  end=time.monotonic()+2
  while True:
   # Use the explicit errno to detect reclaimed reservation without consuming bytes twice.
   f.sendall(REQ.pack(READ,4,0,0,r,0,*([0]*8)));a=REP.unpack(exact(f,REP.size));data=exact(f,a[2])
   if a[0]==0:break
   need(a[0]==errno.EAGAIN and time.monotonic()<end,'reservation not reclaimed');time.sleep(.005)
  ck('reservation_owner_exit',data==b'drop')
  rpc(f,CLOSE,w);q,p=rd(f,r,8);ck('read_eof',q[1]==0 and q[4] and not p);rpc(f,CLOSE,r)
 return checks

def capacity(binary,env,cap,prefix=()):
 held=[];start=time.monotonic()
 with server(binary,env,cap,True,prefix) as f:
  try:
   for _ in range(cap-1):held.append(child(f))
   child(f,err=errno.EAGAIN)
   held.pop().close();deadline=time.monotonic()+2
   while True:
    try:held.append(child(f));break
    except RuntimeError as e:
     need(time.monotonic()<deadline and "fork" in str(e),e);time.sleep(.01)
   need(len(held)==cap-1,'reclaim capacity')
   # Actual shared pipe transfer at full capacity, not just empty channels.
   r,w=rpc(f,PAIR)[0][6:8];rpc(f,WRITE,w,n=3,body=b'ipc');p=rpc(f,PEEK,r,n=3);need(p[1]==b'ipc','full-scale pipe');rpc(f,FINISH,r,p[0][6],flags=3);rpc(f,CLOSE,r);rpc(f,CLOSE,w)
  finally:
   for c in held:c.close()
 return {'capacity':cap,'reclaim':True,'pipe_at_capacity':True,'elapsed_s':round(time.monotonic()-start,6)}

if __name__=='__main__':
 import pathlib
 binary=pathlib.Path(sys.argv[1]).resolve();cap=int(sys.argv[2]) if len(sys.argv)>2 else 256;env={k:v for k,v in os.environ.items() if not k.startswith(('DARWIN_WSL_','DYLD_'))}
 soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE);want=1024 if hard==resource.RLIM_INFINITY else min(1024,hard)
 if soft!=resource.RLIM_INFINITY and soft<want:resource.setrlimit(resource.RLIMIT_NOFILE,(want,hard))
 print('WIRE_REPLAY_PASS',len(replay(binary,env,32)),flush=True);print('WIRE_SCALE_PASS',json.dumps(capacity(binary,env,cap)),flush=True)
