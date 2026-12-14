#!/opt/local/bin/python3.13
"""Bounded online APT diagnostic on the active 0.40, no build, no mount cloning.
Only normal apt-get update and temporary guest files; no persistent policy change.
"""
import argparse, hashlib, json, os, pathlib, platform, re, subprocess, sys, tempfile
P=pathlib.Path
HOME=P.home(); ACTIVE=HOME/'.noah/releases/0.40.dual.a96d801bb72c6cf1'; ENTRY=P('/opt/local/bin/wsl')
PIN='d4370eae8e165c14c17cdcb4d13308e7b90903151c4e12490c71f09882a371a1'
WRAPPER=r'''#!/bin/sh
# Keep the original argument list, UID, environment, cwd and status descriptor.
p=${0%/*}/logs
log=$(mktemp "$p/aptkey.XXXXXXXX") || exit 111
{
 printf 'uid='; id -u
 printf 'groups='; id -G
 printf 'umask='; umask
 printf 'cwd='; pwd
 printf 'TMPDIR=%s\n' "${TMPDIR-}"
 if ( : >&3 ) 2>/dev/null; then echo STATUS_FD3_OPEN; else echo STATUS_FD3_CLOSED; fi
 for f in /tmp /etc/apt/trusted.gpg.d "${APT_CONFIG-}"; do
   [ -n "$f" ] || continue
   stat -c 'path=%n mode=%a uid=%u gid=%g size=%s' -- "$f" || :
   if [ -r "$f" ]; then echo READABLE; else echo NOT_READABLE; fi
 done
 for f in "$@"; do
   case "$f" in /tmp/apt.sig.*|/tmp/apt.data.*|/tmp/apt.conf.*)
     stat -c 'path=%n mode=%a uid=%u gid=%g size=%s' -- "$f" || :
     if [ -r "$f" ]; then echo READABLE; else echo NOT_READABLE; fi;;
   esac
 done
} > "$log" 2>&1
/usr/bin/apt-key "$@" 2>> "$log"
rc=$?
printf '\nAPTKEY_EXIT=%s\n' "$rc" >> "$log"
exit "$rc"
'''
# No permanent config or guest executable edits. Real apt-key performs all checks.
SCRIPT=r'''set -u
[ "$(id -u)" = 0 ] || exit 80
[ -x /usr/bin/apt-key ] || exit 81
original=$(umask)
printf 'WSL0401_ORIGINAL_UMASK=%s\n' "$original"
d=$(mktemp -d /tmp/wsl-online-key.XXXXXXXX) || exit 82
trap 'rm -rf -- "$d"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 755 "$d" || exit 83
mkdir "$d/logs" || exit 84
chmod 1777 "$d/logs" || exit 85
cat > "$d/key" <<'WSL_KEY_EOF'
@WRAPPER@
WSL_KEY_EOF
chmod 755 "$d/key" || exit 86
# The option exists in Xenial APT. Do not change sandbox user or trust policy.
run_update() {
 label=$1; mask=$2; wrapped=$3
 printf '\nWSL_CASE_BEGIN %s\n' "$label"
 (
   umask "$mask" || exit 87
   if [ "$wrapped" = yes ]; then set -- -o "Dir::Bin::apt-key=$d/key"; else set --; fi
   /usr/bin/apt-get -o Debug::Acquire::gpgv=true -o Acquire::Retries=0 \
     -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 \
     -o Acquire::AllowInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false \
     "$@" update
 ) > "$d/output" 2>&1
 rc=$?
 cat "$d/output"
 printf 'WSL_CASE_EXIT %s %s\n' "$label" "$rc"
 for log in "$d"/logs/aptkey.*; do
   [ -f "$log" ] || continue
   printf '\n=== APTKEY ONLINE STDERR ===\n'
   cat "$log"; rm -f -- "$log"
 done
 printf 'WSL_CASE_END %s\n' "$label"
 # APT 1.2 may exit zero when all index downloads failed. Require four
 # successful signature verification operations and no failure/warning.
 [ "$rc" = 0 ] && [ "$(grep -c '^gpgv exited with status 0[[:space:]]*$' "$d/output")" -ge 4 ] && ! grep -Ei '^(W:|E:|Err:)|Unknown error executing apt-key|NO_PUBKEY|BADSIG|ERRSIG|NODATA|EXPKEYSIG|REVKEYSIG|failed to fetch|some index files failed|gpgv exited with status [1-9]' "$d/output" >/dev/null
}
# Try the real online path with instrumented stderr, then verify the original
# path if it works. Otherwise test only alternative umask, not privileged _apt.
if run_update wrapped-original "$original" yes; then
 run_update plain-original "$original" no && echo WSL_ONLINE_PASS_ORIGINAL
else
 case "$original" in 0077|077) other=022;; *) other=077;; esac
 if run_update wrapped-alternate "$other" yes; then
   run_update plain-alternate "$other" no && printf 'WSL_ONLINE_PASS_UMASK=%s\n' "$other"
 fi
fi
exit 0
'''.replace('@WRAPPER@',WRAPPER.rstrip())
BAD=re.compile(r'(?im)^(?:W:|E:|Err:)|Unknown error executing apt-key|NO_PUBKEY|BADSIG|ERRSIG|NODATA|EXPKEYSIG|REVKEYSIG|failed to fetch|some index files failed|gpgv exited with status [1-9]')
def classify(s):
 out={}
 for m in re.finditer(r'(?ms)^WSL_CASE_BEGIN ([a-z-]+)\n(.*?)^WSL_CASE_END \1\s*$',s):
  label=m[1]; text=m[2]; update=text.split('=== APTKEY ONLINE STDERR ===',1)[0]
  status=re.search(r'(?m)^WSL_CASE_EXIT '+label+r' (\d+)$',update)
  signatures=len(re.findall(r'(?m)^gpgv exited with status 0\s*$',update))
  out[label]={'exit':int(status[1]) if status else None,'signature_successes':signatures,'wrapper_exits':[int(x) for x in re.findall(r'(?m)^APTKEY_EXIT=(\d+)$',text)],'verified':bool(status and status[1]=='0' and signatures>=4 and not BAD.search(update)),'output':text}
 return out

def need(ok,msg):
 if not ok: raise RuntimeError(msg)

def selftest():
 subprocess.run(['/bin/sh','-n'],input=WRAPPER.encode(),check=True)
 subprocess.run(['/bin/sh','-n'],input=SCRIPT.encode(),check=True)
 def mk(x,exit=0): return 'WSL_CASE_BEGIN plain-original\n'+x+'\nWSL_CASE_EXIT plain-original '+str(exit)+'\nWSL_CASE_END plain-original\n'
 good='gpgv exited with status 0\n'*4
 need(classify(mk(good))['plain-original']['verified'],'positive parser')
 need(not classify(mk(good+'W: Failed to fetch'))['plain-original']['verified'],'warning parser')
 need(not classify(mk(good,2))['plain-original']['verified'],'exit parser')
 need(not classify(mk('gpgv exited with status 0'))['plain-original']['verified'],'count parser')
 need(not classify(mk(good).replace('WSL_CASE_END plain-original','')),'partial parser')
 print('WSL0401_ONLINE_LOCAL_OK 7/7',flush=True)

def main():
 need(platform.system()=='Darwin' and platform.machine()=='x86_64' and os.getuid()!=0,'Run from Intel macOS as normal user')
 need(ENTRY.is_symlink() and os.readlink(ENTRY)==str(ACTIVE/'wsl'),'Expected active 0.40')
 engine=ACTIVE/'wsl-engine';need(engine.is_file() and not engine.is_symlink() and hashlib.sha256(engine.read_bytes()).hexdigest()==PIN,'Engine mismatch')
 report={'promotion':False,'engine':PIN,'cases':{},'status':'BLOCKED'}
 # Stream stdout to disk and terminal, retain evidence even if interrupted.
 fd,p=tempfile.mkstemp(prefix='wsl-for-mac-0401-online-',suffix='.log',dir=HOME/'Downloads')
 path=P(p); child=None
 try:
  with os.fdopen(fd,'wb') as log:
   child=subprocess.Popen([str(ENTRY),'--root','--timeout','240','--','/bin/bash','-c',SCRIPT],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
   for line in iter(child.stdout.readline,b''):
    log.write(line);log.flush();sys.stdout.buffer.write(line);sys.stdout.buffer.flush()
   report['guest_exit']=child.wait()
  report['cases']=classify(path.read_text(errors='replace'))
  verified=[k for k,v in report['cases'].items() if k.startswith('plain-') and v['verified']]
  report['status']='SIGNED_ONLINE_PASS' if verified and report['guest_exit']==0 else 'DIAGNOSTIC_COMPLETE'
  report['verified_plain_cases']=verified
 except KeyboardInterrupt:
  report['status']='INTERRUPTED'
  if child is not None and child.poll() is None:
   child.terminate()
   try:child.wait(timeout=45)
   except subprocess.TimeoutExpired:print('WSL0401_LAUNCHER_STILL_ACTIVE: do not force detach',flush=True)
  report['cases']=classify(path.read_text(errors='replace'))
 finally:
  j=path.with_suffix('.json')
  with j.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
  print('WSL0401_ONLINE_REPORT',j,flush=True)
  print('WSL0401_ONLINE_VERDICT',report['status'],flush=True)
 return 0 if report['status']=='SIGNED_ONLINE_PASS' else 2
if __name__=='__main__':
 ap=argparse.ArgumentParser();g=ap.add_mutually_exclusive_group(required=True);g.add_argument('--run',action='store_true');g.add_argument('--selftest',action='store_true');a=ap.parse_args();selftest()
 if a.run:sys.exit(main())
