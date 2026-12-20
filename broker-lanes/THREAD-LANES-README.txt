WSL for Mac 0.40 — broker per-thread RPC lane prototype

Base: broker reconstruction source archive SHA256
 e65d6cb1a88d66d36e0eb8714a6c2cbe8ecdf70d98aa261fef59817af112ca05
as reported by the successful macOS runner. Source lineage is a behavioral
reconstruction, not the lost byte-identical historical source. For distribution,
retain the original Noah and relevant project licensing/provenance.

New operation 45 DW_B_THREAD_CHANNEL opens a distinct socket via SCM_RIGHTS.
One outstanding request per lane remains the contract. The call is permitted
only with DARWIN_WSL_BROKER_THREAD_LANES=1, on a dynamic server. Existing
request/reply sizes and opcodes 1..44 remain unchanged. The ownership table
is keyed by group, not physical channel. Fork creates a new group with
explicitly inherited objects, whereas thread lane creation shares a group.
Dropping one lane cancels its own outstanding peek reservation, not the group's
references. Last lane drop releases group references. Each physical lane
can have its own pending wait. Allocation of group and lane slots is separate.

Local Linux x86-64 evidence: historical seqpacket and dynamic-fork selftests,
36 wire tests, 256 ordinary channels, 18 new shared-lane checks including
800 concurrent atomic writes by four threads and 256 shared lanes. The new
lane checks and wire replay also passed in a separate ASan/UBSan build.
Run sh build-thread-lanes.sh for an offline compile/check, if desired.

NOT a production patch. No engine changes, no APT test, no macOS test of
this new code. No performance gain has been measured on the Mac. The engine
still needs thread-local channel routing, descriptor lookup/lifetime and
locking, process-wide signal/PIDFD responder coordination, fork/exec cleanup,
and correct in-flight OFD semantics when another guest thread closes a file
descriptor. The broker still has a 32-object table; the 256-lane capacity
is not equivalent to 256 guest pthreads. Legacy owner table ref-counting
is retained; broker event processing remains serialized. In-flight close
and asynchronous cancellation semantics need further design before general
Linux ABI equivalence. Do not remove the engine thread admission guards or
replace the production broker with this prototype.
