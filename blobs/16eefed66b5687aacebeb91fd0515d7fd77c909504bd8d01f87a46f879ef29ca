import os, sys, subprocess, signal, json, plistlib, fcntl, pathlib, contextlib, socket
D=pathlib.Path(__file__).resolve().parent
Q=pathlib.Path((D/'candidate-path').read_text().strip())
M=Q/'volume'; R=M/'apt-root-WHMnhGwh'; I=Q/'rootfs.sparsebundle'
PROFILE=Q/'sandbox-devfs2-literal.sb'
HD='/usr/bin/hdiutil'; DU='/usr/sbin/diskutil'
def fail(msg):
    raise RuntimeError(msg)
def call(args, **kw):
    return subprocess.run(args,check=True,**kw)
def plist(args):
    return plistlib.loads(subprocess.check_output(args))
def main():
    if os.getuid()==0: fail('Run wsl without macOS sudo; use wsl --root for Linux virtual root')
    args=sys.argv[1:]; vr='0'; timeout=None; thread_profile=False
    if args==['--version']:
        print('WSL for Mac 0.40 (Linux x86_64 / Ubuntu 16.04; Intel; dual profile)'); return 0
    if args==['--help']:
        print('wsl [--threads] [--root] [--timeout seconds] [--] [command [args...]]\nNo command: interactive Bash. --root: Linux virtual root, not macOS root.\nOne active guest invocation at a time. --threads: no IPC broker or pidfd extensions; default preserves broker IPC.'); return 0
    while args:
        if args[0]=='--threads': thread_profile=True; args=args[1:]
        elif args[0]=='--root': vr='1'; args=args[1:]
        elif args[0]=='--timeout':
            if len(args)<2 or not args[1].isdigit() or not 1<=int(args[1])<=86400: fail('Invalid timeout')
            timeout=int(args[1]); args=args[2:]
        elif args[0]=='--': args=args[1:]; break
        else: break
    if not args: args=['/bin/bash','-i'] if os.isatty(0) else ['/bin/bash']
    elif not args[0].startswith('/'):
        args=['/bin/sh','-c','exec "$@"','wsl']+args
    if not all(json.dumps(str(p)) in PROFILE.read_text() for p in (R,Q/'owner-db',Q/'proc-reg')): fail('Sandbox paths changed')
    lock=Q/'.wsl024.lock'
    # Kernel releases this advisory lock on exit; do not unlink it.
    with lock.open('a') as lf:
        try: fcntl.flock(lf,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: fail('WSL image busy: close the other session first')
        if M.is_symlink() or not M.is_dir() or os.path.ismount(M) or any(M.iterdir()): fail('Mountpoint already in use')
        for item in plist([HD,'info','-plist']).get('images',[]):
            p=item.get('image-path')
            if p and os.path.realpath(p)==str(I.resolve()): fail('Candidate image already attached')
        attached=False; child=None; broker=None; tty=os.isatty(0); pending=[]; rc=1
        def on_signal(sig,frame):
            # Terminal SIGINT goes to the foreground process group; do not kill an interactive shell.
            if tty and sig==signal.SIGINT and child is not None: return
            pending.append(sig)
            if child is not None and child.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    if tty: child.send_signal(sig)
                    else: os.killpg(child.pid,sig)
        previous={s:signal.signal(s,on_signal) for s in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
        try:
            call([HD,'attach','-nobrowse','-owners','off','-mountpoint',str(M),str(I)],stdout=subprocess.DEVNULL)
            attached=True
            p=plist([DU,'info','-plist',str(M)])
            if p.get('MountPoint')!=str(M) or os.statvfs(M).f_flag & os.ST_RDONLY or R.is_symlink() or not (R/'var/lib/dpkg/status').is_file(): fail('Wrong guest volume')
            if pending: return 128+pending[-1]
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root' if vr=='1' else '/', 'LC_ALL':'C','LANG':'C','TMPDIR':'/tmp','DEBIAN_FRONTEND':'noninteractive',
                 'DARWIN_WSL_GUEST_ROOT':str(R),'DARWIN_WSL_PROC_DIR':str(Q/'proc-reg'),'DARWIN_WSL_OWNERSHIP':'1','DARWIN_WSL_DEVFS_023F1':'1','DARWIN_WSL_DEVFS_023F2':'1','DARWIN_WSL_OWNER_DB':str(Q/'owner-db'),'DARWIN_WSL_VROOT':vr,'DARWIN_WSL_THREAD_ABI_EXPERIMENTAL':'1','DARWIN_WSL_MEGA_ABI_EXPERIMENTAL':'1','DARWIN_WSL_LOCAL_ABI_EXPERIMENTAL':'1','DARWIN_WSL_MODERN_ABI_EXPERIMENTAL':'1','DARWIN_WSL_EXEC_LEASE_023E5':'1','DARWIN_WSL_SETID_EXEC_023E6':'1','DARWIN_WSL_CAP_ABI_023G2D':'1'}
            if tty:
                env['TERM']=os.environ.get('TERM','xterm')
                env.pop('DEBIAN_FRONTEND',None)
            profile=json.loads((D/'runtime-profile.json').read_text())
            env.update(profile['guest'])
            env.update({'DARWIN_WSL_034A_FULL': '1', 'DARWIN_WSL_034B_INTERACTIVE': '1', 'DARWIN_WSL_040_PRODUCTION': '1', 'DARWIN_WSL_034C_MOUNTS': '1', 'DARWIN_WSL_034D_SELECTIVE': '1', 'DARWIN_WSL_035E_THREADS': '1', 'DARWIN_WSL_THREAD_ABI_EXPERIMENTAL': '1', 'LD_LIBRARY_PATH': '/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu'})
            env.pop('DARWIN_WSL_034B1_HOST_SESSION',None)
            env.pop('DARWIN_WSL_035B_VROOT_TEST',None)
            env['DARWIN_WSL_033Y_UNICORN']=str(D/'libunicorn.2.dylib')
            if (D/'.promotion-trace').is_file():
                env['DARWIN_WSL_HOST_TRACE']=str(Q/'proc-reg'/'promotion.trace')
            prefix=['/usr/bin/sandbox-exec','-f',str(PROFILE)]
            env.pop('DARWIN_WSL_040_THREAD_PROFILE',None)
            if thread_profile:
                for key in list(env):
                    if key.startswith('DARWIN_WSL_') and ('BROKER' in key or key.startswith('DARWIN_WSL_PIDFD_')):
                        env.pop(key,None)
                env['DARWIN_WSL_040_THREAD_PROFILE']='1'
                child=subprocess.Popen(prefix+[str(D/'wsl-engine'),'-m',str(R),*args],cwd=R,env=env,start_new_session=not tty,close_fds=True)
            else:
                left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
                try:
                    broker=subprocess.Popen(prefix+[str(D/'seq-broker'),'--dw-broker-serve',str(right.fileno())],stdin=subprocess.DEVNULL,pass_fds=(right.fileno(),),close_fds=True,env=profile['broker'],start_new_session=True)
                    right.close()
                    if broker.poll() is not None: fail('Broker exited before engine launch')
                    env['DARWIN_WSL_BROKER_FDS']=str(left.fileno())
                    child=subprocess.Popen(prefix+[str(D/'wsl-engine'),'-m',str(R),*args],cwd=R,env=env,start_new_session=not tty,pass_fds=(left.fileno(),),close_fds=True)
                finally:
                    left.close(); right.close()
            if pending: on_signal(pending[-1],None)
            try: rc=child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if tty: child.terminate()
                else:
                    with contextlib.suppress(ProcessLookupError): os.killpg(child.pid,signal.SIGTERM)
                try: child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if tty: child.kill()
                    else:
                        with contextlib.suppress(ProcessLookupError): os.killpg(child.pid,signal.SIGKILL)
                    child.wait()
                rc=124
            if rc<0: rc=128-rc
        finally:
            # Never force-detach: a surviving guest process must not lose its filesystem.
            try:
                try:
                    if broker is not None:
                        try: brc=broker.wait(timeout=8)
                        except subprocess.TimeoutExpired:
                            broker.terminate()
                            try: broker.wait(timeout=3)
                            except subprocess.TimeoutExpired: broker.kill(); broker.wait()
                            fail('Broker did not exit after guest shutdown')
                        if brc!=0: fail('Broker exit status %d'%brc)
                finally:
                    if attached: call([HD,'detach',str(M)],stdout=subprocess.DEVNULL)
            finally:
                for s,h in previous.items(): signal.signal(s,h)
        return rc
if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError,subprocess.CalledProcessError) as e:
        print('wsl:',e,file=sys.stderr); sys.exit(1)
