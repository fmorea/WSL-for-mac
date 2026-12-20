# Dipendenze esterne o solo binarie

Questo archivio di recovery contiene tutto il sorgente di `WSL for Mac 0.40`, ma alcune dipendenze esterne o di sistema erano presenti solo come binari precompilati o percorsi assoluti sull'host originale:

1. **`libunicorn.2.dylib`**
   - Stato nell'archivio: binario Mach-O `x86_64` precompilato (17.907.488 byte), **sorgente non incluso**.
   - Header inclusi: estratti in `../deps/unicorn/include/` da `abi-034b2-checkpoint-fix.7lkb03mv/dependency/x86_64/unicorn/include/`.
   - Percorso nel bundle originale: `.noah/releases/0.40.dual.a96d801bb72c6cf1/libunicorn.2.dylib`.
   - Riferimento: `src/main.c` -> `include/cpu-bridge-033f.inc` (`#include <unicorn/unicorn.h>`, `#include <unicorn/x86.h>`).

2. **`libinotify.a` (`libinotify-20240724`)**
   - Stato nell'archivio: archivio statico precompilato (42.416 byte), **sorgente non incluso**.
   - Percorso nel bundle originale: `.noah/releases/0.24.nApHQHxO/abi-029f63.portable032e.dmnojyqx/libinotify-20240724/.libs/libinotify.a` (e copia identica in `0.40rc2.a96d801bb72c6cf1/objects/libinotify.a`).
   - Usato da: `engine/CMakeLists.txt` e dal link finale di `wsl-engine`.

3. **`epoll-shim` (`epoll-shim-018e` / `epoll-shim-018f`)**
   - Stato nell'archivio: **assente** (né sorgenti né binari inclusi).
   - Riferimenti hardcoded in `engine/src/fs/fs.c`:
     - Riga 9145: `#include "/Users/fernando/.noah/sequoia/backends/epoll-shim-018e/include/libepoll-shim/sys/timerfd.h"`
     - Riga 8653: `"/Users/fernando/.noah/sequoia/backends/epoll-shim-018f/lib/libepoll-shim.dylib"` (caricata via `dlopen`).
   - Impatto: unica unità di traduzione C di `engine/` che non compila standalone senza gli header `epoll-shim`.
