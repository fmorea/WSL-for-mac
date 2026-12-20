#ifndef DW_SEQCORE_H
#define DW_SEQCORE_H
#include <stddef.h>
#include <sys/types.h>
#include <sys/socket.h>
#define DW_SEQ_MAX 65536u
#define DW_SEQ_CREDITS 2u
#define DW_SEQ_RIGHTS 16u
struct dw_seq {
    int data, life, tx, restore, give;
    int tx_closed;
};
struct dw_seq_result {
    size_t copied, length;
    int flags, eof, credit_error, credit_abandoned;
    int rights[DW_SEQ_RIGHTS];
    size_t nrights;
};
int dw_seq_pair(struct dw_seq *, struct dw_seq *);
int dw_seq_dup(const struct dw_seq *, struct dw_seq *);
void dw_seq_close(struct dw_seq *);
int dw_seq_shutdown_write(struct dw_seq *);
int dw_seq_credit_ready(const struct dw_seq *);
ssize_t dw_seq_send(struct dw_seq *, const void *, size_t, const int *, size_t);
int dw_seq_recv(struct dw_seq *, void *, size_t, int, int, struct dw_seq_result *);
#endif
