#!/bin/sh
# Private offline validation only. Never installs or accesses WSL state.
set -eu
cd "$(dirname "$0")"
build=$(mktemp -d "${TMPDIR:-/tmp}/wsl-lanes-build.XXXXXXXX")
trap 'rm -rf "$build"' EXIT HUP INT TERM
case $(uname -s) in Darwin) extra=-lproc;; Linux) extra=;; *) echo unsupported host >&2; exit 1;; esac
${CC:-cc} -O3 -pthread src/net/seqbroker.c src/net/seqcore.c src/net/seqbroker_main.c src/net/seqbroker_test.c src/net/seqbroker_dynamic_test.c src/net/pipe_atomic_core.c $extra -o "$build/broker"
# Clear relevant inherited switches for reproducible legacy behavior.
python3 - "$build/broker" <<'PY'
import os,subprocess,sys
clean={k:v for k,v in os.environ.items() if not k.startswith(('DARWIN_WSL_','DYLD_'))}
for arg in ('--dw-seq-broker-selftest-019f1','--dw-dynamic-fork-selftest'):
 subprocess.run([sys.argv[1],arg],env=clean,check=True,timeout=60)
PY
python3 thread-lanes-test.py "$build/broker"
python3 wire-replay.py "$build/broker"
