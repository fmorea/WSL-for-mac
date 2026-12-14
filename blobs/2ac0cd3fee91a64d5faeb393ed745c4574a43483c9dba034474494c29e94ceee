#ifndef DW_SEQBROKER_H
#define DW_SEQBROKER_H
#include "seqcore.h"
#include <stdint.h>
#define DW_BROKER_CLIENTS 8
#define DW_BROKER_MAX_CLIENTS 256
#define DW_BROKER_RIGHTS_MAX 8
#define DW_BROKER_SLOTS 32
#define DW_BROKER_MAX_WAIT_MS 30000
#define DW_B_RIGHT_CYCLES 1u
/* Trusted local control channels. One outstanding call per client.
 * Handles are generation-tagged; only the broker owns transport FDs. */
enum dw_broker_op { DW_B_PAIR=1, DW_B_GRANT, DW_B_DUP, DW_B_CLOSE,
    DW_B_SEND, DW_B_RECV, DW_B_SHUT_WR, DW_B_ERROR, DW_B_READY, DW_B_GETFL, DW_B_SETFL, DW_B_SOCKET, DW_B_BIND, DW_B_LISTEN, DW_B_CONNECT, DW_B_ACCEPT, DW_B_NAME, DW_B_ACCEPTCONN, DW_B_GETTIMEO, DW_B_SETTIMEO, DW_B_FORK_CHANNEL, DW_B_INQ, DW_B_SHUT_RDWR, DW_B_SEND_RIGHT, DW_B_RECV_RIGHT, DW_B_SEND_RIGHTS, DW_B_RECV_RIGHTS, DW_B_WAIT_READ, DW_B_EP_CREATE, DW_B_EP_CTL, DW_B_EP_WAIT, DW_B_WAIT_VECTOR, DW_B_EP_NATIVE_CTL, DW_B_NATIVE_OPEN, DW_B_PIDFD_OPEN, DW_B_PIDFD_LIFE, DW_B_PIPE_LINK, DW_B_PIPE_WRITE, DW_B_VPIPE_PAIR, DW_B_VPIPE_READ, DW_B_VPIPE_WRITE, DW_B_VPIPE_PEEK, DW_B_VPIPE_FINISH, DW_B_VPIPE_XFER, DW_B_THREAD_CHANNEL };
#define DW_B_EP_WATCH 16
#define DW_B_WAIT_VECTOR_MAX 16
struct dw_broker_interest {uint64_t id;uint32_t mask,reserved;};
#define DW_B_EP_MASK UINT32_C(0x215f)
#define DW_B_EP_ET UINT32_C(0x80000000)
#define DW_B_EP_ONESHOT UINT32_C(0x40000000)
struct __attribute__((packed)) dw_broker_event { uint32_t events; uint64_t data; };
struct dw_broker_request {
    uint32_t op, length, flags;
    int32_t timeout_ms;
    uint64_t handle, target;
    uint64_t rights[DW_BROKER_RIGHTS_MAX];
};
struct dw_broker_reply {
    int32_t error, result;
    uint32_t length, flags, eof, reserved;
    uint64_t first, second;
    uint32_t right_count, named_mask;
    uint64_t rights[DW_BROKER_RIGHTS_MAX];
};
/* flags: receive MSG_PEEK or 0; readiness flags are native POLL bits. */
int dw_broker_call(int control,const struct dw_broker_request *req,
    const void *input,struct dw_broker_reply *reply,void *output,size_t capacity);
/* Private broker-only registration. token is scoped to an epoll object.
 * Only ADD transfers an FD. Caller must explicitly DEL before last guest close. */
int dw_broker_ep_native_add(int control,uint64_t ep,uint64_t token,int fd,uint32_t events,uint64_t data);
/* Register one owned native OFD reference; EP_CTL watches it weakly.
 * Use DUP/CLOSE or fork grants for lifetime, not a second OPEN for aliases. */
int dw_broker_native_open(int control,int fd,uint64_t *id);
/* Trusted publisher only: unlinked four-byte state, fixed size, read-only FD.
 * 0 live, 1 confirmed exit, 2 reaped; never truncate or rewrite backwards. */
int dw_broker_pidfd_open(int control,int fd,uint64_t *id);
/* Trusted engine only: attach original read-side lifetime pipe and pinned identity. */
int dw_broker_pidfd_life(int control,uint64_t id,int fd,uint32_t pid,uint64_t unique);
/* Allocate a new control and atomically inherit one ref per unique OFD. */
int dw_broker_fork_channel(int control,const uint64_t *ids,size_t count);
/* New independent RPC lane, sharing the process descriptor ownership group.
 * Caller must exclusively own control during this request. */
int dw_broker_thread_channel(int control);
int dw_broker_lane_bind(int primary,int lane);
int dw_broker_lane_unbind(void);
/* Takes ownership of n stream control endpoints and serves until all close. */
int dw_broker_serve(const int *controls,size_t n);
#endif
