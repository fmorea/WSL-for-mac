WSL for Mac 0.40 — broker reconstruction candidate

This is NOT the missing byte-identical 029f699t source. The received Mach-O
broker was verified against SHA-256
9dd390055d5045e794ef40da80fdbffc7eb8edcc359e6084b6258432da7a84d9.
The surviving source tree was verified against its handoff manifest.
pipe_atomic_core.c/.h are behavioral reconstructions of the seven recovered
production core routines plus a non-mutating peek and a transfer helper.
seqbroker.c is the surviving b67fad... source with reconstructed virtual-pipe
lifetime, transactional read/finish, tee/splice, validation and readiness.
Only the channel limit increases to 256; the 32 object slots and wire layout
remain unchanged. The poll loop scans through the active high-water mark.
No change to the guest engine, pthread admission, sandbox or rootfs.

Linux x86_64 local evidence:
- seven isolated production machine-code routines, five inspected calls
  redirected to host libc memcpy/bzero, 12,700 differential operations;
  result, FIFO bytes, epochs and complete 65,576-byte state matched.
- 36 independent semantic wire checks; historical subset 30 follows the
  recorded 029f699t test descriptions, is not the lost original test file.
- 256 simultaneously open channels, expected EAGAIN, reclaim, actual pipe IO.
- surviving native seqpacket and dynamic-fork selftests both exited zero.
- the wire suite and both native suites also passed under ASan/UBSan on Linux.
- illustrative local median for 1,200 pairs of 16-byte write/read RPCs,
  one active channel: 32 limit 0.05715 s, 256 limit 0.05608 s (5 runs each).
  This is not a macOS performance claim or proof of a statistically significant gain.

The full macOS production broker has not been executed in this environment.
The native runner checks the actual original broker first, then the candidate,
then at most one signed APT update using the candidate. It never replaces the
production broker. The source archive is retained even if validation fails.

The original project source/license provenance must be retained for distribution.
The handoff does not include complete licensing files. This is a private
reconstruction and validation package, not a public release.
