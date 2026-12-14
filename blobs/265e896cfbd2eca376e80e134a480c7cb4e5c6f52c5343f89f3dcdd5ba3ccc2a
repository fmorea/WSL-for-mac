#!/usr/bin/env python3
"""WSL for Mac 0.40rc2: NABI futex port and tested Intel release kit.
Rebuilds the verified 039l1 backend in its existing isolated workspace.
No production edits, no synthesized futex results, no external timeout increase.
"""
import argparse
import hashlib
import os
from pathlib import Path
import sys

DONOR_NAME = 'wsl-for-mac-039l1-futex-watch.py'
DONOR_SHA = '239935c2202f40b843eed03bd4c8c0a60bad945a3a69b5c64d21dde5a9ba6147'
OLD_PATCHED_SHA = '75d606c0ae7d37618fb64bce3ef599b7ac3b456e15ecc6fa08b367624228301d'
GOLDEN_ASM = '735d7ff6881bc82115b0c16054b20eae2dc30df889a05cfde41ef4ddceca4380'
OLD_CALL = '  uc_err e=h_api->uc_emu_start(h_uc,rip,UINT64_MAX,dw034d_fast?100000:5000000,rv_slice?50000:(dw034d_fast?0:5000000));'
NEW_CALL = '''  /* 039l3: single-task fast CPU slices retire a bounded number of
   * instructions instead of arming an asynchronous Unicorn timer.
   * Multi-task, rendezvous and slow-path execution remain unchanged.
   * The original loop still handles traps, errors and signal delivery. */
  bool dw039l3_counted=dw034d_fast&&!rv_slice&&!dw033w_dynamic&&proc.nr_tasks==1;
  uint64_t dw039l3_timeout=dw039l3_counted?0:(dw034d_fast?100000:5000000);
  size_t dw039l3_budget=dw039l3_counted?50000:(rv_slice?50000:(dw034d_fast?0:5000000));
  if(dw039l3_counted){
   static _Thread_local pid_t dw039l3_last_pid;
   pid_t dw039l3_pid=getpid();
   if(dw039l3_last_pid!=dw039l3_pid){
    dw039l3_last_pid=dw039l3_pid;
    dw_host_trace("NOAH039L3_CPU_SLICE count=50000 timeout_us=0");
   }
  }
  uc_err e=h_api->uc_emu_start(h_uc,rip,UINT64_MAX,dw039l3_timeout,dw039l3_budget);'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise RuntimeError('039l3 source anchor mismatch: ' + old[:160])
    return text.replace(old, new, 1)


def patch_bridge(text):
    return replace_once(text, OLD_CALL, NEW_CALL)


def local_selftest():
    fixture = 'prefix\n' + OLD_CALL + '\nsuffix\n'
    expected = 'prefix\n' + NEW_CALL + '\nsuffix\n'
    if patch_bridge(fixture) != expected:
        raise RuntimeError('patch mismatch')
    for invalid in ('no anchor', OLD_CALL+'\n'+OLD_CALL, expected):
        try:
            patch_bridge(invalid)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('unsafe patch accepted')
    print('WSL039L3_PATCH_GUARDS_OK 4/4', flush=True)


def load_runner(path):
    raw = path.read_bytes()
    if digest(raw) != DONOR_SHA:
        raise RuntimeError('039l1 runner SHA-256 mismatch; no source changed')
    source = raw.decode('utf-8')
    # Candidate staged tests precede the unchanged reference, so an old
    # reference timeout cannot hide evidence of the candidate's result.
    source = replace_once(source,
        "for label,runtime in (('reference',previous_engine),('candidate',engine)):",
        "for label,runtime in (('candidate',engine),('reference',previous_engine)):")
    source = replace_once(source, "result={'version':'0.39l1',", "result={'version':'0.40rc2',")
    source = replace_once(source, "'scope':'Preserve 039l ALU; compare initial GCC runs and observe futex backing and stores; no promotion'",
        "'scope':'040rc2 NABI A/B with counted CPU on both engines; golden compiler outputs; application gates; no production promotion'")
    source = replace_once(source, "prefix='wsl-for-mac-039l1-report-'", "prefix='wsl-for-mac-040rc2-report-'")
    source = replace_once(source, "print('WSL039L1_REPORT',name,flush=True)", "print('WSL040RC2_REPORT',name,flush=True)")
    source = replace_once(source, "print('WSL039L1_VERDICT',result['verdict'],flush=True)", "print('WSL040RC2_NATIVE_VERDICT',result['verdict'],flush=True)")
    # All actual compiler controls use the rebuilt counted-CPU engine, with
    # the original futex object. The historic engine remains untouched and
    # is still used for the donor's original prior-smoke and integrity checks.
    source = patch_control_routes(source)
    ns = {'__name__': '_wsl039l3_donor', '__file__': str(path)}
    exec(compile(source, str(path), 'exec'), ns)
    return ns


def patch_control_routes(source):
    pairs=(
        ("            report['engine_path']=str(engine);report['previous_engine_path']=str(previous_engine);report['previous_engine_sha256']=previous_digest",
         "            compiler_control=work/'noah-counted-control-x86_64'\n            if sha(compiler_control)!=report['counted_control_040rc2']['engine_sha256']:raise RuntimeError('Counted control identity mismatch')\n            report['engine_path']=str(engine);report['previous_engine_path']=str(previous_engine);report['previous_engine_sha256']=previous_digest"),
        ("            initial_compiler_comparison(session,report,folder,previous_engine,engine,sha,exact)",
         "            initial_compiler_comparison(session,report,folder,compiler_control,engine,sha,exact)"),
        ("cr,co=session('039f-build-control',control_cmd,180,runtime=previous_engine)",
         "cr,co=session('039f-build-control',control_cmd,180,runtime=compiler_control)"),
        ("'control']={'ok':control_ok,'exit':cr,'engine_sha256':previous_digest,",
         "'control']={'ok':control_ok,'exit':cr,'engine_sha256':sha(compiler_control),"),
        ("                run_compiler_stages(session,report,folder,previous_engine,engine,sha,exact)",
         "                run_compiler_stages(session,report,folder,compiler_control,engine,sha,exact)"),
    )
    for a,b in pairs:source=replace_once(source,a,b)
    return source


def install_patch(ns):
    api=ns['embedded']('wsl-for-mac-034b2-checkpoint-fix.py')
    d=ns['embedded']('wsl-for-mac-034d-selective-syscall.py')
    b=ns['embedded']('wsl-for-mac-035b-package-install.py')
    c2=ns['embedded']('wsl-for-mac-035c2-clone-pty.py')
    bridge=ns['patch_nested'](ns['patch_multi'](ns['patch_threads'](c2['patch_clone'](b['patch_bridge'](d['patch_selective_bridge'](d['patch_bridge'](api['INTERACTIVE_BRIDGE'])))))))
    if digest(bridge.encode()) != ns['EXPECTED_BRIDGE']:
        raise RuntimeError('Original bridge mismatch')
    old_patch=ns['patch_rendezvous']
    previous=old_patch(ns['patch_quiescent'](bridge))
    if ns['PATCHED_BRIDGE'] != OLD_PATCHED_SHA or digest(previous.encode()) != OLD_PATCHED_SHA:
        raise RuntimeError('039l1 candidate bridge mismatch')
    new=patch_bridge(previous)
    new_sha=digest(new.encode())
    def apply(text):
        original=old_patch(text)
        if digest(original.encode()) != OLD_PATCHED_SHA:
            raise RuntimeError('Unexpected bridge at relink time')
        updated=patch_bridge(original)
        if digest(updated.encode()) != new_sha:
            raise RuntimeError('Nonrepeatable bridge patch')
        return updated
    ns['patch_rendezvous']=apply
    ns['PATCHED_BRIDGE']=new_sha
    print('WSL039L3_BACKEND_REFACTOR_READY',new_sha,flush=True)
    return new_sha


def install_compiler_gate(ns, source_sha):
    original=ns['run_compiler_stages']
    def run_stages(session, report, folder, previous_engine, engine, sha, exact):
        evidence={'source_sha256':source_sha,'golden_assembly_sha256':GOLDEN_ASM,
                  'reference_engine_sha256':sha(previous_engine),
                  'candidate_engine_sha256':sha(engine),'replays':[],'ok':False}
        report['cpu_slice_039l3']=evidence
        p=folder/'rv-stage-candidate.s'
        source=folder/'rendezvous.c'
        source_hash=digest(ns['RV_C'].encode())
        def observed(name):
            trace=ns['_CREATED']/'full-xenial'/(name+'.trace')
            if not trace.is_file() or trace.is_symlink():return False
            with trace.open(errors='replace') as stream:
                return any('NOAH039L3_CPU_SLICE count=50000 timeout_us=0' in line for line in stream)
        def record(name, rc, out, marker):
            actual=sha(p) if p.is_file() and not p.is_symlink() else None
            diag=report.get('compiler_diagnostics',{}).get(name,{})
            row={'name':name,'exit':rc,'marker':exact(out,marker),'assembly_sha256':actual,
                 'source_unchanged':source.is_file() and not source.is_symlink() and sha(source)==source_hash,
                 'counted_slice_observed':observed(name),'hardware_events':diag.get('hardware_events'),
                 'futex_waits':diag.get('futex_waits')}
            row['ok']=(rc==0 and row['marker'] and actual==GOLDEN_ASM and row['source_unchanged']
                       and row['counted_slice_observed'] and row['hardware_events']==0)
            evidence['replays'].append(row)
            print('WSL039L3_COMPILER_TRIAL',name,row,flush=True)
            if not row['ok']:raise RuntimeError('039l3 candidate compilation mismatch: '+name)
        def wrapped(name, commands, timeout=90, **kwargs):
            rc,out=session(name,commands,timeout,**kwargs)
            if name=='rv-stage-candidate-compile-build':
                if kwargs.get('runtime')!=engine or timeout!=180:
                    raise RuntimeError('039l3 candidate runtime/timeout mismatch')
                record(name,rc,out,'WSL039G_STAGE_OK candidate compile')
                for i in (2,3):
                    label=f'039l3-candidate-replay-{i}-build'
                    marker=f'WSL039L3_GCC_OK {i}'
                    command=(f"cd {ns['PROBE']} || exit 91\n"
                             '/bin/rm -f rv-stage-candidate.s || exit 92\n'
                             '/usr/bin/gcc -std=gnu11 -Wall -Wextra -Werror -O0 -pthread -S rendezvous.c -o rv-stage-candidate.s || exit 93\n'
                             f'printf "\\n{marker}\\n"; exit 0')
                    rr,oo=session(label,command,180,runtime=engine)
                    record(label,rr,oo,marker)
                evidence['ok']=len(evidence['replays'])==3 and all(x['ok'] for x in evidence['replays'])
                print('WSL039L3_CANDIDATE_GCC_OK 3/3',flush=True)
            return rc,out
        original(wrapped,report,folder,previous_engine,engine,sha,exact)
        if not evidence['ok']:
            raise RuntimeError('039l3 candidate repeatability gate not executed')
    ns['run_compiler_stages']=run_stages

# WSL for Mac 0.40rc2. NABI source donor: mslxnu/native_abi, src/ipc/futex.c.
# The upstream helper is deliberately small; the existing robust futex and
# queue lifecycle implementation is not replaced.
import base64
import fcntl
import json
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import plistlib
import zlib

VERSION='0.40rc2'
PASS='NOAH_HVF_ALU_FLAGS_PASS'
NABI_URL='https://github.com/mslxnu/native_abi/blob/master/src/ipc/futex.c'
NABI_ORIGINAL='''static int
futex_should_block(gaddr_t uaddr, uint32_t val)
{
  uint32_t uval;
  if (copy_from_user(&uval, uaddr, sizeof uval))
    return -LINUX_EFAULT;
  if (uval != val)
    return -LINUX_EAGAIN;
  return 0;
}'''
NABI_LICENSE='''DUAL MIT/GPL, for all files without explicit notation

Copyright 2016-2017 Takaya Saeki and Yuichi Nishiwaki
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
'''
NABI_HELPER=NABI_ORIGINAL.replace('futex_should_block','dw040_futex_should_block').replace('copy_from_user','dw_copy_from_user')
CHECK_RE=re.compile(r'uint32_t\s+uval\s*;\s*if\s*\(\s*dw_copy_from_user\s*\(\s*&uval\s*,\s*uaddr\s*,\s*sizeof\s+uval\s*\)\s*\)\s*return\s+-LINUX_EFAULT\s*;\s*if\s*\(\s*uval\s*!=\s*val\s*\)\s*return\s+-LINUX_EAGAIN\s*;')
FUTEX_OLD_OBJ='f3a7b9a75d5921f2ba3ab4788dc43f237d147aa33dc7756eee908c5f02f81c86'

def patch_futex(text):
    # Apply only on the identified Noah derivative, never on a generic C file.
    if 'dw040_futex_should_block' in text or 'dw9_prune' not in text or 'dw_copy_from_user' not in text:
        raise RuntimeError('040rc2 unexpected futex genealogy')
    anchor='static int\ndo_private_futex(gaddr_t uaddr, int op, uint32_t val, gaddr_t timeout_ptr, gaddr_t uaddr2, int val3)'
    if text.count(anchor)!=1:raise RuntimeError('040rc2 futex function anchor')
    # Both existing compare blocks are already under the private futex mutex.
    # Keep the original error order; repeat the compare after timeout parsing,
    # immediately before enqueue. Never synthesize successful wake or timeout.
    for op in ('WAIT','WAIT_BITSET'):
        start='  case LINUX_FUTEX_'+op+': {'
        if text.count(start)!=1:raise RuntimeError('040rc2 case anchor '+op)
        a=text.index(start); b=text.find('\n  case ',a+len(start))
        if b<0:raise RuntimeError('040rc2 case boundary '+op)
        piece=text[a:b]
        if len(CHECK_RE.findall(piece))!=1 or piece.count('return do_private_wait(')!=1:
            raise RuntimeError('040rc2 compare/queue anchor '+op)
        piece=CHECK_RE.sub('int dw040_cmp = dw040_futex_should_block(uaddr, val);\n    if (dw040_cmp < 0) return dw040_cmp;',piece,count=1)
        if re.search(r'\buval\b',piece):raise RuntimeError('040rc2 unexpected use of old value')
        piece=piece.replace('return do_private_wait(', 'dw040_cmp = dw040_futex_should_block(uaddr, val);\n    if (dw040_cmp < 0) return dw040_cmp;\n    return do_private_wait(',1)
        text=text[:a]+piece+text[b:]
    notice='/* Adapted from mSL/NABI src/ipc/futex.c; MIT option of upstream dual license.\n * Copyright 2016-2017 Takaya Saeki and Yuichi Nishiwaki.\n * See LICENSE.NABI-MIT in the release. Uses WSL checked guest-memory copy. */\n'
    return replace_once(text,anchor,notice+NABI_HELPER+'\n\n'+anchor)


def install_futex_relink(ns):
    def rebuild(api,d,work,prior,old,report):
        name='wsl-for-mac-035b-package-install.py'
        dg,payload=ns['BUNDLE'][name];raw=zlib.decompress(base64.b85decode(payload))
        if digest(raw)!=dg:raise RuntimeError('040rc2 relink donor digest')
        src=raw.decode()
        anchor='    inputs=[];libs=[];replaced=0\n'
        inject=r'''    parallel=src/'src/proc/parallel.c'
    parallel.write_text(patch_parallel(parallel.read_text()))
    pm=[(c,a) for f,c,a in entries if f==original/'src/proc/parallel.c' and api['target_of'](a)=='noah']
    if len(pm)!=1:raise RuntimeError('Missing parallel translation unit')
    pcwd,pa=pm[0];pobj=work/'parallel-x86_64.o'
    pflags=[x.replace(str(original),str(src)) for x in pa]+['-I'+str(headers[0].parent.parent),'-DDW_UNICORN_ONLY=1']
    prc,plog=api['run'](api['command'](pflags,'x86_64',pobj,cache),cwd=pcwd);(work/'compile-parallel.log').write_text(plog)
    if prc or not api['verify_object'](pobj,'x86_64'):raise RuntimeError('Compile parallel failed\n'+plog[-6000:])
    futex=src/'src/ipc/futex.c'
    oldf=base/rc_prior/'source/src/ipc/futex.c'
    if not futex.is_file() or futex.is_symlink() or not oldf.is_file() or oldf.is_symlink() or sha(futex)!=sha(oldf):raise RuntimeError('040rc2 futex source does not match pinned baseline')
    matches=[(c,a) for f,c,a in entries if f==original/'src/ipc/futex.c' and api['target_of'](a)=='noah']
    if len(matches)!=1:raise RuntimeError('040rc2 missing futex translation unit')
    oldobj=[(Path(n),h) for n,h in old['link_input_sha256'].items() if Path(n).name=='016-futex.o']
    if len(oldobj)!=1 or oldobj[0][1]!=rc_old_obj or sha(oldobj[0][0])!=rc_old_obj:raise RuntimeError('040rc2 old futex object mismatch')
    before=sha(futex);futex.write_text(patch_futex(futex.read_text()));after=sha(futex)
    (src/'LICENSE.NABI-MIT').write_text(rc_license)
    fcwd,fa=matches[0];fobj=work/'futex-040rc2-x86_64.o'
    fflags=[x.replace(str(original),str(src)) for x in fa]+['-I'+str(headers[0].parent.parent),'-DDW_UNICORN_ONLY=1']
    frc,flog=api['run'](api['command'](fflags,'x86_64',fobj,cache),cwd=fcwd);(work/'compile-futex-040rc2.log').write_text(flog)
    if frc or not api['verify_object'](fobj,'x86_64'):raise RuntimeError('040rc2 futex compile failed\n'+flog[-6000:])
    report['nabi_040rc2']={'upstream':rc_upstream,'helper_sha256':rc_helper_sha,'source_before_sha256':before,'source_after_sha256':after,'object_sha256':sha(fobj),'old_object_sha256':rc_old_obj,'linked':False}
    inputs=[];libs=[];replaced=0;parallel_replaced=0;futex_replaced=0
'''
        src=replace_once(src,anchor,inject)
        anchor="        else:inputs.append(p)\n    if len(inputs)!=27 or len(libs)!=1 or replaced!=1:"
        replacement="        elif p.name=='parallel-x86_64.o':inputs.append(pobj);parallel_replaced+=1\n        elif p.name=='016-futex.o':inputs.append(fobj);futex_replaced+=1\n        else:inputs.append(p)\n    if len(inputs)!=27 or len(libs)!=1 or replaced!=1 or parallel_replaced!=1 or futex_replaced!=1:"
        src=replace_once(src,anchor,replacement)
        # Link an independent A/B control using the identical compiled CPU
        # and parallel objects, replacing only the new futex translation unit
        # with its verified historical object. No fabricated comparison rows.
        link_anchor="    print('WSL035B_VROOT_ENGINE_LINK_OK',flush=True);return dst,lib"
        control_code=r'''    ctrl=work/'noah-counted-control-x86_64'
    control_inputs=[oldobj[0][0] if p==fobj else p for p in inputs]
    if len(control_inputs)!=len(inputs) or sum(a!=b for a,b in zip(control_inputs,inputs))!=1 or sha(oldobj[0][0])!=rc_old_obj:raise RuntimeError('040rc2 A/B input mismatch')
    crc,clog=api['run']([api['CLANG'],'-arch','x86_64']+(['-isysroot',sdk] if sdk else [])+control_inputs+['-pthread','-lsqlite3','-lproc']+libs+['-o',ctrl]);(work/'link-counted-control.log').write_text(clog)
    if crc:raise RuntimeError('040rc2 control link failed\n'+clog[-6000:])
    control_arch=api['verify_pure_engine'](ctrl,'x86_64')
    if sha(ctrl)==sha(dst):raise RuntimeError('040rc2 control and candidate unexpectedly identical')
    report['counted_control_040rc2']={'engine_sha256':sha(ctrl),'pure_intel':control_arch,'link_input_sha256':{str(x):sha(x) for x in control_inputs+libs},'only_changed_object':'futex','historical_engine_used_for_compiler':False}
    if report['link_input_sha256'].get(str(fobj))!=sha(fobj):raise RuntimeError('040rc2 candidate futex link manifest mismatch')
    report['nabi_040rc2']['linked']=True
    print('WSL040RC2_COUNTED_CONTROL_LINK_OK',sha(ctrl),flush=True)
    print('WSL035B_VROOT_ENGINE_LINK_OK',flush=True);return dst,lib
'''
        src=replace_once(src,link_anchor,control_code)
        env={'__name__':'_wsl040rc2_relink','__file__':str(Path(__file__).resolve()),'patch_parallel':ns['patch_parallel'],'patch_futex':patch_futex,'rc_prior':ns['PRIOR'],'rc_old_obj':FUTEX_OLD_OBJ,'rc_license':NABI_LICENSE,'rc_upstream':NABI_URL,'rc_helper_sha':digest(NABI_ORIGINAL.encode())}
        exec(compile(src,'<040rc2-relink>','exec'),env)
        relink=env['relink']
        # The caller sets patch_bridge and shutil on this function's globals.
        # Verify the link manifest after the original relink completes in main.
        return relink
    ns['rebuild_relink']=rebuild


GUEST_TEST=r'''#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/mman.h>
/* Literal Linux x86-64 ABI constants, independent from the engine headers. */
static int checks;
static void eq(const char *n,long r,int e){
 if((e && (r!=-1||errno!=e))||(!e&&r!=0)){fprintf(stderr,"FAIL %s ret=%ld errno=%d expected=%d\n",n,r,errno,e);exit(91);}
 ++checks;
}
static long f(void *p,int op,int v,const struct timespec *t,unsigned mask){errno=0;return syscall(202,p,op,v,t,0,mask);}
int main(void){
 uint32_t w=7;struct timespec rel={0,2000000},bad={0,1000000000},now;
 eq("wait-mismatch",f(&w,128,6,0,0),11);
 eq("bitset-mismatch",f(&w,137,6,0,1),11);
 eq("invalid-pointer",f((void*)0x1000,128,7,0,0),14);
 eq("invalid-bitset",f(&w,137,7,0,0),22);
 eq("invalid-timeout",f(&w,128,7,&bad,0),22);
 eq("relative-timeout",f(&w,128,7,&rel,0),110);
 if(syscall(228,1,&now)!=0)return 92;
 eq("absolute-expired",f(&w,137,7,&now,1),110);
 eq("empty-wake",f(&w,129,1,0,0),0);
 for(int i=0;i<16;i++){
  eq("timeout-reuse",f(&w,128,7,&rel,0),110);
  eq("wake-after-timeout",f(&w,129,1,0,0),0);
 }
 if(w!=7||checks!=40)return 93;
 puts("WSL040RC2_NABI_FUTEX_OK 40/40");return 0;
}
'''


def install_application_gate(ns):
    original=ns['run_compiler_stages']
    def gate(session,report,folder,previous_engine,engine,sha,exact):
        original(session,report,folder,previous_engine,engine,sha,exact)
        meta=report.get('nabi_040rc2',{})
        obj=Path(engine).parent/'futex-040rc2-x86_64.o'
        if report['link_input_sha256'].get(str(obj))!=meta.get('object_sha256') or sha(obj)!=meta.get('object_sha256'):
            raise RuntimeError('040rc2 futex object not linked')
        if any(Path(p).name=='016-futex.o' for p in report['link_input_sha256']):raise RuntimeError('040rc2 duplicate old futex object')
        meta['linked']=True
        marker='WSL040RC2_APPLICATIONS_OK'
        enc=base64.b64encode(GUEST_TEST.encode()).decode()
        # All files live in the already isolated private image. The inner
        # shell removes its scratch on every exit. No network or apt upgrade.
        inner='''set -e
scratch=$(/bin/mktemp -d /tmp/wsl040rc2.XXXXXX)
trap '/bin/rm -rf -- "$scratch"' EXIT
cd "$scratch"
/usr/bin/printf '%s' '''+shlex.quote(enc)+''' | /usr/bin/base64 -d > gate.c
/usr/bin/gcc -std=gnu11 -Wall -Wextra -Werror -O2 gate.c -o gate
./gate
[[ $(/usr/bin/dpkg --print-architecture) == amd64 ]]
/usr/bin/dpkg-query -W bash libc6 gcc >/dev/null
[[ $(/usr/bin/gcc -dumpmachine) == x86_64-linux-gnu ]]
printf 'all:\\n\\t@echo MAKE_OK\\n' > Makefile
if command -v make >/dev/null; then [[ $(make -s) == MAKE_OK ]]; echo WSL040RC2_MAKE_OK; else echo WSL040RC2_MAKE_ABSENT; fi
if command -v python3 >/dev/null; then [[ $(python3 -c 'print(sum(range(10)))') == 45 ]]; echo WSL040RC2_PYTHON_OK; else echo WSL040RC2_PYTHON_ABSENT; fi
if command -v git >/dev/null; then mkdir repo; git -C repo init -q; [[ -z $(git -C repo status --porcelain) ]]; echo WSL040RC2_GIT_OK; else echo WSL040RC2_GIT_ABSENT; fi
printf '\\nWSL040RC2_APPLICATIONS_OK\\n'
'''
        command='/bin/bash -c '+shlex.quote(inner)+' || exit 94\nexit 0'
        name='040rc2-nabi-futex-build'
        rc,out=session(name,command,180,runtime=engine)
        diag=report.get('compiler_diagnostics',{}).get(name,{})
        ev={'exit':rc,'futex_40':exact(out,'WSL040RC2_NABI_FUTEX_OK 40/40'),'marker':exact(out,marker),'hardware_events':diag.get('hardware_events'), 'optional':{x:('PASS' if exact(out,'WSL040RC2_'+x+'_OK') else 'ABSENT' if exact(out,'WSL040RC2_'+x+'_ABSENT') else 'UNKNOWN') for x in ('MAKE','PYTHON','GIT')}}
        ev['ok']=rc==0 and ev['futex_40'] and ev['marker'] and ev['hardware_events']==0 and all(x!='UNKNOWN' for x in ev['optional'].values())
        report['application_040rc2']=ev
        print('WSL040RC2_APPLICATION_GATE',ev,flush=True)
        if not ev['ok']:raise RuntimeError('040rc2 application gate failed')
    ns['run_compiler_stages']=gate


GOLDEN_PROBE='f973af6aed29803f2b6d0d0906b7907c733525e05365243e063409efebf5bdf4'
GOLDEN_OBJECT='8515c9923f8e19b4ed2c5b669778b399acfcb814586248cd40aacd77e3a580c5'
GOLDEN_RV='69afffe3823e6c415a3da630b917fea68bb981625c797348460bc80bfc35d813'


def check_ab(c):
    ctrl=c['counted_control_040rc2'];nabi=c['nabi_040rc2'];candidate=c['engine_sha256'];control=ctrl['engine_sha256']
    if ctrl.get('only_changed_object')!='futex' or ctrl.get('historical_engine_used_for_compiler') is not False or ctrl.get('pure_intel',{}).get('hypervisor_free') is not True or control in (candidate,c['previous_engine_sha256']):raise RuntimeError('040rc2 control not independent')
    a=dict(c['link_input_sha256']);b=dict(ctrl['link_input_sha256'])
    new=[p for p in a if Path(p).name=='futex-040rc2-x86_64.o'];old=[p for p in b if Path(p).name=='016-futex.o']
    if len(new)!=1 or len(old)!=1 or a.pop(new[0])!=nabi['object_sha256'] or b.pop(old[0])!=FUTEX_OLD_OBJ or a!=b:raise RuntimeError('040rc2 A/B link inputs differ outside futex')
    trials=c['initial_compiler_039l1']
    if set(trials)!={'probe-control-build','build','probe-watch-build'}:raise RuntimeError('040rc2 missing GCC trials')
    for label,row in trials.items():
        if row.get('ok') is not True or row.get('timeout') is not False or row.get('exit')!=0 or row.get('binary_sha256')!=GOLDEN_PROBE or row.get('engine_sha256')!=(control if label=='probe-control-build' else candidate):raise RuntimeError('040rc2 initial GCC mismatch '+label)
    for label,h in (('rv_build_control',control),('rv_build',candidate)):
        row=c[label]
        if row.get('ok') is not True or row.get('binary_sha256')!=GOLDEN_RV or row.get('engine_sha256')!=h:raise RuntimeError('040rc2 full RV mismatch '+label)
    stages=c['rv_staged_039f3']
    if set(stages)!={'reference','candidate'}:raise RuntimeError('040rc2 missing staged comparisons')
    for label,h in (('reference',control),('candidate',candidate)):
        row=stages[label]
        if row.get('ok') is not True or row.get('engine_sha256')!=h:raise RuntimeError('040rc2 staged engine mismatch')
        for phase,gold in (('compile',GOLDEN_ASM),('assemble',GOLDEN_OBJECT),('link',GOLDEN_RV)):
            if row['stages'][phase].get('ok') is not True or row['stages'][phase].get('output_sha256')!=gold:raise RuntimeError('040rc2 golden mismatch '+label+' '+phase)
    if c['rv_assembly_compare_039f3'].get('equal') is not True:raise RuntimeError('040rc2 assembly differential mismatch')
    for label,h in (('control',control),('candidate',candidate)):
        row=c['io_compiler_compare_039f2'][label]
        if row.get('ok') is not True or row.get('engine_sha256')!=h:raise RuntimeError('040rc2 I/O compilation mismatch')


def check_report(c):
    check_ab(c)
    if c.get('verdict')!=PASS or not all(c.get(k) is True for k in ('production_unchanged','prior_image_unchanged','engine_unchanged','candidate_engine_unchanged','source_unchanged','volume_detached','ordinary_ok','fixture_removed','policy_unchanged','status_unchanged','sudo_unchanged','initial_compiler_binaries_equal_039l1')):
        raise RuntimeError('040rc2 baseline or runtime verdict failed')
    if c.get('nabi_040rc2',{}).get('linked') is not True or c.get('application_040rc2',{}).get('ok') is not True:
        raise RuntimeError('040rc2 new gates not passed')
    cpu=c.get('cpu_slice_039l3',{})
    if cpu.get('ok') is not True or len(cpu.get('replays',[]))!=3 or not all(x.get('ok') is True for x in cpu['replays']):raise RuntimeError('040rc2 replay gate failed')
    if c.get('pure_intel',{}).get('hypervisor_free') is not True:raise RuntimeError('040rc2 software fallback not isolated')


def regular_copy(source,dest,expected=None):
    if not source.is_file() or source.is_symlink():raise RuntimeError('Non-regular input '+str(source))
    if expected is not None and file_sha(source)!=expected:raise RuntimeError('Source hash mismatch '+str(source))
    shutil.copy2(source,dest)
    if file_sha(source)!=file_sha(dest):raise RuntimeError('Copy hash mismatch '+str(source))


def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()


def write_json(path,value):
    with path.open('x') as f:
        json.dump(value,f,indent=2,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())


def capture_release(ns,stage,source_sha):
    original=ns['main']; captured={}
    def main_capture():
        rc=original()
        if rc!=0:return rc
        work=ns['_CREATED']; report=json.loads((work/'report.json').read_text());check_report(report)
        if file_sha(work/'source/include/cpu-bridge-033f.inc')!=source_sha or file_sha(work/'source/src/ipc/futex.c')!=report['nabi_040rc2']['source_after_sha256']:raise RuntimeError('040rc2 sources changed after test')
        for sub in ('bin','source','objects','proofs'):(stage/sub).mkdir(mode=0o700)
        eng=work/'noah-x86_64';module=work/'noah-hvf-036b.dylib'
        lib=ns['storage_base']()/'abi-034b2-checkpoint-fix.7lkb03mv/dependency/x86_64/unicorn/lib/libunicorn.2.dylib'
        regular_copy(eng,stage/'bin/noah-x86_64',report['engine_sha256'])
        regular_copy(module,stage/'bin/noah-hvf-036b.dylib',report['hvf_module_sha256'])
        lib=lib.resolve(strict=True)
        if not lib.is_relative_to(ns['storage_base']()/'abi-034b2-checkpoint-fix.7lkb03mv/dependency/x86_64'):raise RuntimeError('Unicorn dependency escaped its pinned tree')
        regular_copy(lib,stage/'bin/libunicorn.2.dylib',report['unicorn_sha256'])
        # Only modified source units + their exact link inputs. Keep all other
        # source dependencies in the existing valid checkpoint, not a second tree.
        for name in ('include/cpu-bridge-033f.inc','src/ipc/futex.c','src/proc/parallel.c'):
            dst=stage/'source'/name;dst.parent.mkdir(parents=True,exist_ok=True);regular_copy(work/'source'/name,dst)
        regular_copy(work/'noah-hvf-036b.c',stage/'source/noah-hvf-036b.c',report['hvf_module_source_sha256'])
        (stage/'source/nabi-futex-original.c').write_text(NABI_ORIGINAL+'\n');(stage/'LICENSE.NABI-MIT').write_text(NABI_LICENSE)
        for name,h in report['link_input_sha256'].items():
            p=Path(name);regular_copy(p,stage/'objects'/p.name,h)
        old_control=[(Path(n),h) for n,h in report['counted_control_040rc2']['link_input_sha256'].items() if Path(n).name=='016-futex.o']
        if len(old_control)!=1:raise RuntimeError('040rc2 old futex input missing')
        regular_copy(old_control[0][0],stage/'objects/016-futex.o',old_control[0][1])
        regular_copy(work/'report.json',stage/'proofs/native-report.json')
        regular_copy(Path(__file__).resolve(),stage/'build-040rc2.py')
        regular_copy(Path(ns['__file__']),stage/DONOR_NAME,DONOR_SHA)
        # The candidate owns only runtime/code, not a second permanent rootfs.
        # Its canary will use a fresh APFS clone of the pinned baseline image.
        data={'version':VERSION,'arch':'x86_64','guest_arch':'x86_64','production':False,'general_hvf_backend':False,'arm64_runtime_executed':False,'baseline':str(ns['storage_base']()/ns['PRIOR']),'baseline_image_sha256':ns['EXPECTED_IMAGE'],'profile':report['profile'],'status_sha256':report['status_after_sha256'],'engine_sha256':report['engine_sha256'],'upstream':report['nabi_040rc2'],'counted_control':report['counted_control_040rc2'],'application':report['application_040rc2'],'build_inputs':report['link_input_sha256'],'scope':'local Intel release candidate; no production data migration'}
        # Store a manifest of every regular file in this small immutable kit.
        data['files']={str(p.relative_to(stage)):file_sha(p) for p in sorted(stage.rglob('*')) if p.is_file() and not p.is_symlink()}
        write_json(stage/'manifest.json',data)
        captured['data']=data
        print('WSL040RC2_TESTED_ARTIFACTS_STAGED',len(data['files']),flush=True)
        return rc
    ns['main']=main_capture
    return captured


def verify_x86_64(path):
    # Apple cctools lipo requires the input before -verify_arch; otherwise
    # the path is parsed as another architecture name.
    subprocess.run(['/usr/bin/lipo',str(path),'-verify_arch','x86_64'],check=True,timeout=30)


def packaging_preflight():
    if platform.system()!='Darwin' or platform.machine()!='x86_64':
        raise RuntimeError('Run packaging on Intel macOS')
    verify_x86_64(Path(sys.executable).resolve(strict=True))
    print('WSL040RC2_LIPO_PREFLIGHT_OK',flush=True)


def verify_release(path):
    if not path.is_dir() or path.is_symlink() or path.resolve()!=path:raise RuntimeError('Invalid RC directory')
    manifest=path/'manifest.json'
    if manifest.is_symlink() or not manifest.is_file():raise RuntimeError('Invalid RC manifest file')
    data=json.loads(manifest.read_text())
    if path.name.startswith('0.40rc2.') and not all(data.get('canary',{}).get(k) is True for k in ('ok','workspace_removed','volume_detached','production_unchanged')):raise RuntimeError('Published RC lacks relocated canary proof')
    if data['version']!=VERSION or data['production'] is not False or data['arch']!='x86_64':raise RuntimeError('Unexpected RC manifest')
    files=data['files']
    if set(files)!=set(str(p.relative_to(path)) for p in path.rglob('*') if p.is_file() and p.name!='manifest.json'):raise RuntimeError('RC file inventory changed')
    for name,h in files.items():
        p=path/name
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(path) or file_sha(p)!=h:raise RuntimeError('RC integrity failure '+name)
    if files['bin/noah-x86_64']!=data['engine_sha256']:raise RuntimeError('RC engine mismatch')
    check_report(json.loads((path/'proofs/native-report.json').read_text()))
    if platform.system()=='Darwin':
        for name in ('bin/noah-x86_64','bin/noah-hvf-036b.dylib'):
            subprocess.run(['/usr/bin/codesign','--verify','--strict',str(path/name)],check=True,timeout=60)
        verify_x86_64(path/'bin/noah-x86_64')
    print('WSL040RC2_PACKAGE_VERIFIED',path,flush=True)
    return data


def canary(ns,release,data):
    """Test the relocated engine and bundled Unicorn on a new private APFS clone.

    This is not a migration or production switch. The production 0.31 image and
    the 035e2b checkpoint are never mounted writable.
    """
    if platform.system()!='Darwin' or platform.machine()!='x86_64' or os.getuid()==0 or os.geteuid()!=os.getuid():raise RuntimeError('Run canary as ordinary user on Intel macOS')
    base=ns['storage_base']();noah=Path.home()/'.noah';old=base/ns['PRIOR'];oldwd=old/'full-xenial'
    if str(old)!=data['baseline'] or noah.resolve(strict=True)!=noah:raise RuntimeError('Unexpected RC baseline')
    safe=ns['embedded']('wsl-for-mac-deep-cleanup-v5.py')
    api=ns['embedded']('wsl-for-mac-034b2-checkpoint-fix.py')
    prev=ns['embedded']('wsl-for-mac-035c3-sudo-resume.py')
    source=oldwd/'xenial-case-sensitive.sparseimage';pointer=base/'unicorn-current-path';devlock=base/'.unicorn-development.lock'
    if any(p.is_symlink() for p in (pointer,devlock,source,oldwd/'.reopen.lock')):raise RuntimeError('Unsafe canary baseline')
    engine=release/'bin/noah-x86_64';lib=release/'bin/libunicorn.2.dylib'
    if file_sha(engine)!=data['files']['bin/noah-x86_64'] or file_sha(lib)!=data['files']['bin/libunicorn.2.dylib']:raise RuntimeError('Canary input integrity')
    with devlock.open('a') as lock,(oldwd/'.reopen.lock').open('a') as root_lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(root_lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        safe['busy'](noah)
        if pointer.read_text().strip()!=str(old) or os.path.ismount(oldwd/'volume') or any((oldwd/'volume').iterdir()):raise RuntimeError('Baseline is active or mounted')
        if file_sha(source)!=data['baseline_image_sha256']:raise RuntimeError('Baseline image changed')
        before=api['snapshot'](oldwd/'owner-db');prod=safe['production'](noah,base,set())
        ns['storage_guard'](base,ns['HEADROOM'])
        ns['_CREATED']=None
        work=ns['new_workspace'](base);wd=work/'full-xenial';wd.mkdir(mode=0o700)
        mount=wd/'volume';mount.mkdir(mode=0o700);image=wd/source.name;db=wd/'owner-db'
        trace=wd/'rc-canary.trace';procdir=wd/'proc-rc-canary';procdir.mkdir(mode=0o700)
        marker='WSL040RC2_RELOCATED_CANARY_OK'
        rc=-1;out=b'';removed=False;detached=False
        try:
            ns['clone_copy'](source,image);image.chmod(0o600)
            if file_sha(image)!=data['baseline_image_sha256']:raise RuntimeError('Canary clone mismatch')
            ns['clone_tree'](oldwd/'owner-db',db,symlinks=True)
            raw=subprocess.check_output(['/usr/bin/hdiutil','attach','-nobrowse','-owners','off','-mountpoint',str(mount),'-plist',str(image)],timeout=180)
            if not os.path.ismount(mount) or not any(e.get('mount-point')==str(mount) and e.get('dev-entry','').startswith('/dev/disk') for e in plistlib.loads(raw).get('system-entities',[])):raise RuntimeError('Invalid RC volume')
            root=(mount/'full-root').resolve(strict=True);api['bind_full_root'](wd,root);api['require_case_sensitive'](root);key=api['native_inode_key'](wd);api['verify_inode_key'](root,key)
            if file_sha(root/'var/lib/dpkg/status')!=data['status_sha256']:raise RuntimeError('RC package status mismatch')
            env={'LC_ALL':'C','PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':'/','PWD':'/','LD_LIBRARY_PATH':'/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu','DARWIN_WSL_033Y_UNICORN':str(lib.resolve()),'DARWIN_WSL_034A_FULL':'1','DARWIN_WSL_034B_INTERACTIVE':'1','DARWIN_WSL_034B1_HOST_SESSION':'1','DARWIN_WSL_034C_MOUNTS':'1','DARWIN_WSL_034D_SELECTIVE':'1','DARWIN_WSL_GUEST_ROOT':str(root),'DARWIN_WSL_OWNER_DB':str(db.resolve()),'DARWIN_WSL_OWNERSHIP':'1','DARWIN_WSL_DEVFS_023F2':'1','DARWIN_WSL_VROOT':'0','TERM':'dumb','PS1':'WSL040RC2> ','HISTFILE':'/dev/null',**data['profile'],'DARWIN_WSL_PROC_DIR':str(procdir),'DARWIN_WSL_HOST_TRACE':str(trace)}
            # Keep the generic software route; no fixture-specific HVF flags.
            cmd=('/bin/true || exit 91\n'
                 '[[ $(/bin/uname -s) == Linux && $(/bin/uname -m) == x86_64 ]] || exit 92\n'
                 '[[ $(/usr/bin/dpkg --print-architecture) == amd64 && $(/usr/bin/gcc -dumpmachine) == x86_64-linux-gnu ]] || exit 93\n'
                 '[[ $(/usr/bin/id -u) == '+str(os.getuid())+' && $(printf "6*7\\n" | /usr/bin/bc) == 42 ]] || exit 94\n'
                 'printf "\\n'+marker+'\\n"; exit 0')
            rc,out=ns['pump_pty']([engine,'-m',root,'/bin/bash','-i'],wd,env,wd/'rc-canary.log',prev['compound'](os.getuid(),cmd).encode(),timeout=90)
            if rc!=0 or marker.encode() not in out.replace(b'\r',b'').splitlines():raise RuntimeError('Relocated RC smoke failed')
            if not trace.is_file() or 'NOAH039L3_CPU_SLICE count=50000 timeout_us=0' not in trace.read_text(errors='replace'):raise RuntimeError('RC counted CPU slice not observed')
            if file_sha(root/'var/lib/dpkg/status')!=data['status_sha256']:raise RuntimeError('RC changed package status')
        finally:
            # Never recursively remove a still-mounted volume.
            if image.exists():ns['detach_private_image'](image,mount)
            detached=not os.path.ismount(mount)
            if not detached:raise RuntimeError('RC canary mount remains; cleanup refused: '+str(work))
            safe['busy'](noah);ns['safe_workspace'](base,work);shutil.rmtree(work);removed=True
            if file_sha(source)!=data['baseline_image_sha256'] or api['snapshot'](oldwd/'owner-db')!=before or pointer.read_text().strip()!=str(old) or any(file_sha(Path(n))!=h for n,h in prod.items()):raise RuntimeError('RC canary baseline changed')
        result={'ok':rc==0,'engine_sha256':file_sha(engine),'unicorn_sha256':file_sha(lib),'workspace_removed':removed,'volume_detached':detached,'production_unchanged':True,'rootfs_persistent':False}
        print('WSL040RC2_RELOCATED_CANARY_PASS',result,flush=True)
        return result


def build_release(ns,source_sha):
    root=Path.home()/'.noah/releases'
    if root.resolve(strict=True)!=root or not root.is_dir():raise RuntimeError('Unexpected releases path')
    if platform.system()!='Darwin' or platform.machine()!='x86_64' or os.getuid()==0 or os.getuid()!=os.geteuid():raise RuntimeError('Run as ordinary user on Intel macOS')
    packaging_preflight()
    # New RC is private until the donor checks production and removes workspace.
    # No active production pointer or executable is touched.
    stage=Path(tempfile.mkdtemp(prefix='.040rc2-stage.',dir=root))
    final=None
    try:
        captured=capture_release(ns,stage,source_sha)
        rc=ns['run_quiescent']()
        if rc!=0 or 'data' not in captured:raise RuntimeError('040rc2 full native gate blocked; production preserved')
        data=verify_release(stage)
        # Locate this exact run's outer report, not any earlier PASS.
        hits=[]
        for p in (Path.home()/'Downloads').glob('wsl-for-mac-040rc2-report-*.json'):
            if p.is_symlink() or not p.is_file():continue
            try:r=json.loads(p.read_text())
            except (OSError,ValueError):continue
            if r.get('workspace')==str(ns['_CREATED']):hits.append((p,r))
        if len(hits)!=1:raise RuntimeError('040rc2 outer report missing or ambiguous')
        rp,r=hits[0]
        if r.get('verdict')!=PASS or r.get('baseline_unchanged') is not True or r.get('workspace_removed') is not True or r.get('promotion') is not False or r.get('candidate',{}).get('engine_sha256')!=data['engine_sha256']:raise RuntimeError('040rc2 outer integrity gate blocked')
        check_report(r['candidate'])
        # Copy compact outer proof into kit and rebuild immutable manifest.
        regular_copy(rp,stage/'proofs/outer-report.json')
        data['files']['proofs/outer-report.json']=file_sha(stage/'proofs/outer-report.json')
        data['canary']=canary(ns,stage,data)
        write_json(stage/'proofs/relocated-canary.json',data['canary'])
        data['files']['proofs/relocated-canary.json']=file_sha(stage/'proofs/relocated-canary.json')
        (stage/'manifest.json').unlink();write_json(stage/'manifest.json',data)
        verify_release(stage)
        final=root/('0.40rc2.'+data['engine_sha256'][:16])
        if os.path.lexists(final):raise RuntimeError('RC already exists; use --verify '+str(final))
        os.rename(stage,final)
        print('WSL040RC2_RELEASE',final,flush=True)
        print('WSL040RC2_VERDICT RELEASE_CANDIDATE_PASS',flush=True)
        return 0
    finally:
        if stage.exists() and not stage.is_symlink():shutil.rmtree(stage)


def extra_selftest():
    # The source guard is exercised against the observed structure, not against
    # a fabricated full Noah tree. Native compile is still gated on the Mac.
    case='''  case LINUX_FUTEX_%s: {
    uint32_t uval;
    if (dw_copy_from_user(&uval, uaddr, sizeof uval))
        return -LINUX_EFAULT;
    if (uval != val)
        return -LINUX_EAGAIN;
    return do_private_wait(uaddr, 0, 0, 0, 0, 0, 0, 0);
  }
'''
    s='/* dw9_prune */\nstatic int\ndo_private_futex(gaddr_t uaddr, int op, uint32_t val, gaddr_t timeout_ptr, gaddr_t uaddr2, int val3)\n{\n'+case%'WAIT'+case%'WAIT_BITSET'+'  case LINUX_FUTEX_WAKE: return 0;\n}\n'
    patched=patch_futex(s)
    assert patched.count('dw040_futex_should_block(uaddr, val)')==4 and 'case LINUX_FUTEX_WAKE: return 0;' in patched
    for bad in (patched,s.replace('dw9_prune',''),s.replace('uint32_t uval;','uint64_t uval;'),s.replace('LINUX_FUTEX_WAIT_BITSET','LINUX_FUTEX_WAIT')):
        try:patch_futex(bad)
        except RuntimeError:pass
        else:raise RuntimeError('040rc2 source guard accepted drift')
    print('WSL040RC2_NABI_SOURCE_GUARDS_OK 5/5',flush=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    group=ap.add_mutually_exclusive_group(required=True)
    group.add_argument('--run',action='store_true')
    group.add_argument('--selftest',action='store_true')
    group.add_argument('--local-selftest',action='store_true')
    group.add_argument('--verify',type=Path)
    group.add_argument('--canary',type=Path)
    a=ap.parse_args()
    local_selftest();extra_selftest()
    if a.local_selftest:return 0
    if a.verify:verify_release(a.verify.expanduser().absolute());return 0
    if a.canary:
        release=a.canary.expanduser().absolute();data=verify_release(release)
        ns=load_runner(release/DONOR_NAME);canary(ns,release,data);return 0
    path=Path.home()/'Downloads'/DONOR_NAME
    if not path.is_file() or path.is_symlink():raise RuntimeError('Missing regular donor: '+str(path))
    ns=load_runner(path);new_sha=install_patch(ns)
    if new_sha!='de5aa57e0a8ad36ce7929ee031691a6632337d306e64975cecd4690bf6caf8e7':raise RuntimeError('039l3 proven source digest mismatch')
    install_futex_relink(ns)
    if a.run:
        install_compiler_gate(ns,new_sha);install_application_gate(ns)
    sys.argv=[str(path),'--run' if a.run else '--selftest']
    return build_release(ns,new_sha) if a.run else ns['run_quiescent']()

if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as exc:
        print('WSL040RC2_BLOCKED',repr(exc),file=sys.stderr,flush=True)
        raise
