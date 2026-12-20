/* Reconstructed from the 0.40 production x86-64 pipe core; not original source. */
#ifndef WSL_RECONSTRUCTED_PIPE_CORE_H
#define WSL_RECONSTRUCTED_PIPE_CORE_H
#include <stddef.h>
#include <stdint.h>
#define DW_PIPE_CAPACITY 65536u
#define DW_PIPE_ATOMIC 4096u
struct dw_pipe {
    unsigned char data[DW_PIPE_CAPACITY];
    size_t head, used;
    int read_open, write_open;
    uint64_t read_epoch, write_epoch;
};
void dw_pipe_init(struct dw_pipe *);
int dw_pipe_write(struct dw_pipe *, const void *, size_t);
int dw_pipe_read(struct dw_pipe *, void *, size_t);
int dw_pipe_peek(const struct dw_pipe *, void *, size_t);
void dw_pipe_close_read(struct dw_pipe *);
void dw_pipe_close_write(struct dw_pipe *);
int dw_pipe_read_ready(const struct dw_pipe *);
int dw_pipe_write_ready(const struct dw_pipe *);
int dw_pipe_transfer(struct dw_pipe *, struct dw_pipe *, size_t, int, void *);
#endif
