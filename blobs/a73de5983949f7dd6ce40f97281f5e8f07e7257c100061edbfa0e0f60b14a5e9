#ifndef DW_SEQ_HANDOFF_H
#define DW_SEQ_HANDOFF_H
#include "seqcore.h"
/* Trusted, connected AF_UNIX datagram control socket only. One exclusive
 * owner, serialized sender/receiver; no guest descriptors or registry state.
 * Successful send enqueues rights, not an acknowledgement of import. */
int dw_seq_handoff_send(int control, const struct dw_seq *s);
/* out must not own descriptors. On failure it owns none. */
int dw_seq_handoff_recv(int control, struct dw_seq *out);
#endif
