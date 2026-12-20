# Dipendenze precompilate ed esterne

Dopo la rimozione dei bundle di recovery, le dipendenze necessarie a build e runtime sono organizzate in `deps/`:

1. **`libunicorn.2.dylib`**
   - Posizione: `deps/lib/libunicorn.2.dylib` (Mach-O `x86_64`, 17.907.488 byte, solo binario; sorgente non incluso).
   - Header pubblici: `deps/unicorn/include/`.
   - Usata da: `src/main.c` -> `include/cpu-bridge-033f.inc` (e caricata a runtime tramite `DARWIN_WSL_033Y_UNICORN`).

2. **`libinotify.a` (`libinotify-20240724`)**
   - Posizione: `deps/lib/libinotify.a` (archivio statico, 42.416 byte, solo binario; sorgente non incluso).
   - Usata da: `Makefile` e `CMakeLists.txt` nel link finale di `wsl-engine`.

3. **`epoll-shim` (`epoll-shim-018e` / `epoll-shim-018f`)**
   - Sorgenti e libreria non inclusi nel repository.
   - Per la compilazione è fornito un header di compatibilità minimo in `include/compat/timerfd.h` (definisce solo `struct itimerspec` POSIX).
   - A runtime, `src/fs/fs.c` tenta il `dlopen` opzionale di `/Users/fernando/.noah/sequoia/backends/epoll-shim-018f/lib/libepoll-shim.dylib` per `epoll`/`timerfd`.
