# WSL for Mac (0.40)

Layer di compatibilità per eseguire un ambiente Linux **x86_64** (rootfs Ubuntu/Debian con `dpkg`/`apt`, `bash`, ecc.) su **macOS Intel**, costruito come profonda evoluzione di [Noah](https://github.com/linux-noah/noah) (*Darwin Subsystem for Linux*).

> **Stato e provenienza**
> - Il codice è stato ricostruito e verificato a partire dall'archivio di sviluppo privato `WSL for Mac 0.40` (`0.40.dual.a96d801bb72c6cf1`).
> - `broker/` e `broker-lanes/` sono **ricostruzioni comportamentali** del broker storico `029f699t` (il sorgente originale byte-identico di `029f699t` non era presente nell'archivio). Consultare `broker/README.txt`, `broker-lanes/THREAD-LANES-README.txt` e `provenance/`.
> - Questo repository non include rootfs guest né immagini disco (`rootfs.sparsebundle`).

## Architettura

- **`wsl-engine`** (`src/`, `include/`, `core/`): intercetta e traduce le syscall Linux su macOS (filesystem guest con ownership virtuale su SQLite `owner-db`, `devfs`, `futex` con helper NABI, `fork`/`exec`, segnali, rete, `memfd`, `inotify`). La build di produzione compila con `-DDW_UNICORN_ONLY`: esegue le istruzioni CPU guest tramite `deps/lib/libunicorn.2.dylib` (`include/cpu-bridge-033f.inc`), senza dipendere da `Hypervisor.framework`.
- **`seq-broker`** (`broker/`): broker IPC separato (fino a 256 canali su Unix socket con `SCM_RIGHTS`) per `SOCK_SEQPACKET`, pipe atomiche, ereditarietà FD tra `fork`, `epoll` condiviso e `pidfd`.
- **`broker-lanes/`**: prototipo sperimentale successivo (opcode 45 `DW_B_THREAD_CHANNEL`) con lane RPC dedicate per singolo thread e client aggiornato in `broker-lanes/client-overlay/`. **Non integrato in produzione.**
- **`hvf/noah-hvf-036b.dylib`**: modulo helper opzionale per esecuzione parziale via `Hypervisor.framework`.
- **`runtime/`**: launcher attivo (`wsl`, `launch.py`), profilo runtime (`runtime-profile.json`), `entitlements.plist` e proof della release `0.40.dual`. Supporta due profili:
  - **default**: broker IPC attivo (blocca i thread condivisi prima dell'admission);
  - **`--threads`**: disattiva broker ed estensioni `pidfd` per abilitare il profilo pthread.

## Struttura del repository

| Percorso | Contenuto |
| --- | --- |
| `src/`, `include/`, `lib/`, `bin/`, `util/` | Sorgente principale di `wsl-engine` (incluso `include/compat/timerfd.h`) |
| `core/` | Header condivisi (`linux_time64.h`, `amd64.h`, `checked.h`, `cpu.h`, `script.h`) |
| `broker/` | Sorgente ricostruito del `seq-broker` di produzione (256 canali) e suite di test |
| `broker-lanes/` | Prototipo sperimentale per-thread RPC lane (`DW_B_THREAD_CHANNEL`) + `client-overlay/` |
| `hvf/` | Sorgente del modulo helper Hypervisor.framework (`noah-hvf-036b.c`) |
| `deps/` | Header Unicorn (`deps/unicorn/include/`) e librerie precompilate (`libinotify.a`, `libunicorn.2.dylib`) |
| `runtime/` | Script launcher, profilo runtime `0.40.dual`, entitlements e proof |
| `scripts/` | Script storici di build/patch/manutenzione (`0.40rc2`, `0.40.dual`, `0.40.1`) |
| `provenance/` | Diff tra le revisioni, snippet NABI originale, `033e-compile_commands.json` e [prebuilt-deps.md](provenance/prebuilt-deps.md) |
| `Makefile` | Build e suite di test unificata |

## Requisiti

- macOS **Intel (`x86_64`)**
- Apple Command Line Tools (`/usr/bin/clang`, `libsqlite3.dylib`, `libproc`, `Hypervisor.framework` per il modulo `hvf`)
- `python3` per i test wire/lane (`broker/wire-replay.py`, `broker-lanes/thread-lanes-test.py`)

## Build e test

```sh
# Compila tutti i target (wsl-engine, seq-broker, seq-broker-lanes, noah-hvf-036b.dylib)
make -j4 all

# Esegue selftest di motore e broker, test thread-lanes e wire replay (256 canali/lane)
make test

# Pulizia
make clean
```

Output generati in `build/`:

| Binario | Ruolo | Dipendenze |
| --- | --- | --- |
| `build/wsl-engine` | Motore di esecuzione (`-DDW_UNICORN_ONLY`) | `/usr/lib/libsqlite3.dylib`, `/usr/lib/libSystem.B.dylib` (+ `deps/lib/libunicorn.2.dylib` a runtime) |
| `build/seq-broker` | Broker IPC di produzione (256 canali) | `pthread`, `libproc` |
| `build/seq-broker-lanes` | Prototipo broker thread-lanes (opcode 45) | `pthread`, `libproc` |
| `build/noah-hvf-036b.dylib` | Helper opzionale Hypervisor.framework | `Hypervisor.framework` |

### Target verificati

Su macOS Intel (`x86_64`, Apple Clang):
- `make test`: `dw-seqcore-selftest-019b6c1`, `dw-seq-handoff-selftest-019f1`, `dw-seq-broker-selftest-019f1`, `dw-dynamic-fork-selftest`, `wire-replay.py` (36 check + scala 256 canali) e `thread-lanes-test.py` (18 check + scala 256 lane) superati.
- Esecuzione reale di ELF Linux `x86_64` tramite `build/wsl-engine` + `deps/lib/libunicorn.2.dylib`: superati i probe `033e` (dispatch), `033f`/`033g`/`033p` (CPU/memoria condivisa), `033h`/`033i`/`033j` (ELF, memoria dinamica, pipe I/O), `033l` (exec/PIE), `033r` (fork/wait), `033u` (segnali/altstack) e `033v`/`033w` (thread/TLS/futex).

## Dipendenze esterne / precompilate

Vedere [provenance/prebuilt-deps.md](provenance/prebuilt-deps.md) per `deps/lib/libunicorn.2.dylib`, `deps/lib/libinotify.a` e la nota su `epoll-shim` (`timerfd`).

## Licenze

Mantiene le licenze e gli avvisi di provenienza originali di **Noah** e delle componenti derivate:
- [LICENSE](LICENSE) (doppia licenza MIT/GPL, copyright 2016–2017 Takaya Saeki e Yuichi Nishiwaki)
- [LICENSE.NABI-MIT](LICENSE.NABI-MIT) (per il helper `futex` da `mslxnu/native_abi`)
- [ELFUSE-LICENSE.txt](ELFUSE-LICENSE.txt), [D7-NOTICES.txt](D7-NOTICES.txt), [E3-NOTICES.txt](E3-NOTICES.txt), [NOTICE-0201](NOTICE-0201)
