#!/usr/bin/env python3
"""Offline x86-64 differential replay: only the seven isolated production pipe
functions, with five inspected calls retargeted to host libc memcpy/bzero.
No Mach-O loader, no execution of production main or host-specific IPC.
"""
import ctypes as C, hashlib, mmap, os, platform, random, struct, subprocess, sys, tempfile
from pathlib import Path
D=Path(__file__).resolve().parent
ORIG='9dd390055d5045e794ef40da80fdbffc7eb8edcc359e6084b6258432da7a84d9'
SIZE=0x10028; START=0xab10; END=0xadfe
OPS={'init':(0xab10,None,[]),'write':(0xab40,C.c_int,[C.c_void_p,C.c_size_t]),'read':(0xac40,C.c_int,[C.c_void_p,C.c_size_t]),'close_read':(0xad30,None,[]),'close_write':(0xad60,None,[]),'read_ready':(0xad80,C.c_int,[]),'write_ready':(0xadc0,C.c_int,[])}

def main():
 assert platform.machine()=='x86_64'
 raw=Path(sys.argv[1]).read_bytes();assert hashlib.sha256(raw).hexdigest()==ORIG
 # The pinned Mach-O __TEXT has fileoff 0 and vmaddr 0x100000000.
 assert raw[START:START+4]==bytes.fromhex('554889e5')
 code=bytearray(raw[START:END]);libc=C.CDLL(None)
 code.extend(b'\x90'*(0x440-len(code)))
 for off,name in [(0x400,'bzero'),(0x420,'memcpy')]:
  addr=C.cast(getattr(libc,name),C.c_void_p).value
  code[off:off+12]=b'\x48\xb8'+struct.pack('<Q',addr)+b'\xff\xe0'
 for loc,expected,target in [(0xab1e,0x1b106,0x400),(0xabf7,0x1b1a8,0x420),(0xac10,0x1b1a8,0x420),(0xacb3,0x1b1a8,0x420),(0xaccc,0x1b1a8,0x420)]:
  o=loc-START;assert code[o]==0xe8 and loc+5+struct.unpack_from('<i',code,o+1)[0]==expected
  struct.pack_into('<i',code,o+1,target-o-5)
 # Write then mprotect RX, never RWX. No external branches except inspected libc calls.
 mm=mmap.mmap(-1,4096,prot=mmap.PROT_READ|mmap.PROT_WRITE);mm.write(code)
 base=C.addressof(C.c_char.from_buffer(mm));assert libc.mprotect(C.c_void_p(base),C.c_size_t(4096),mmap.PROT_READ|mmap.PROT_EXEC)==0
 old={k:C.CFUNCTYPE(r,C.c_void_p,*args)(base+off-START) for k,(off,r,args) in OPS.items()}
 with tempfile.TemporaryDirectory() as t:
  so=Path(t)/'core.so';subprocess.run(['cc','-shared','-fPIC','-O2',str(D/'src/net/pipe_atomic_core.c'),'-o',str(so)],check=True)
  lib=C.CDLL(str(so));new={}
  for k,(_,r,args) in OPS.items():
   f=getattr(lib,'dw_pipe_'+k);f.restype=r;f.argtypes=[C.c_void_p,*args];new[k]=f
  a=C.create_string_buffer(SIZE);b=C.create_string_buffer(SIZE);rng=random.Random(40699);n=0
  payload=C.create_string_buffer(rng.randbytes(65536));ra=C.create_string_buffer(65536);rb=C.create_string_buffer(65536)
  def check(k,*args):
   nonlocal n
   x=old[k](a,*args);y=new[k](b,*args)
   if x==-35:x=-11 # Darwin EAGAIN -> Linux EAGAIN
   assert x==y,(k,x,y,n)
   assert a.raw==b.raw,(k,'state mismatch',n)
   n+=1
  sizes=[0,1,2,63,4095,4096,4097,8192,32768,65535,65536]
  for cycle in range(100):
   check('init')
   for _ in range(40):
    z=rng.choice(sizes)
    if rng.random()<.54:check('write',payload,z)
    else:
     x=old['read'](a,ra,z);y=new['read'](b,rb,z);x=-11 if x==-35 else x
     assert x==y and a.raw==b.raw and (x<=0 or ra.raw[:x]==rb.raw[:x]),('read',x,y,n);n+=1
    check('read_ready');check('write_ready')
   check('close_write' if cycle%2 else 'close_read');check('write',payload,17);check('close_read');check('close_write');check('read_ready');check('write_ready')
  print('PIPE_CORE_DIFFERENTIAL_PASS',n,'operations; data, errno, epoch and complete state match')
if __name__=='__main__':main()
