#ifndef DW_SYSV_IPC_H
#define DW_SYSV_IPC_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/sem.h>
#include <sys/msg.h>
static inline int dw_sysv_enabled(void){const char *v=getenv("DARWIN_WSL_SYSV_IPC_EXPERIMENTAL");return v && !strcmp(v,"1");}
/* Linux x86-64 kernel wire ABI, independent of Darwin structure packing. */
struct dw_ipc_perm {int32_t key;uint32_t uid,gid,cuid,cgid,mode;uint16_t seq,pad;uint32_t pad2;uint64_t unused[2];};
struct dw_shmid {struct dw_ipc_perm perm;uint64_t size;int64_t atime,dtime,ctime;int32_t cpid,lpid;uint64_t nattch,unused[2];};
struct dw_semid {struct dw_ipc_perm perm;int64_t otime;uint64_t pad1;int64_t ctime;uint64_t pad2,nsems,unused[2];};
struct dw_msgid {struct dw_ipc_perm perm;int64_t stime,rtime,ctime;uint64_t cbytes,qnum,qbytes;int32_t lspid,lrpid;uint64_t unused[2];};
_Static_assert(sizeof(struct dw_ipc_perm)==48,"ipc_perm ABI");
_Static_assert(sizeof(struct dw_shmid)==112,"shmid ABI");
_Static_assert(sizeof(struct dw_semid)==104,"semid ABI");
_Static_assert(sizeof(struct dw_msgid)==120,"msgid ABI");
/* Macro deliberately accepts both Darwin ipc_perm variants. */
#ifdef __APPLE__
#define DW_IPC_KEY(p) ((p)._key)
#define DW_IPC_SEQ(p) ((p)._seq)
#define DW_MSG_CBYTES(p) ((p).msg_cbytes)
#else
#define DW_IPC_KEY(p) ((p).__key)
#define DW_IPC_SEQ(p) ((p).__seq)
#define DW_MSG_CBYTES(p) ((p).__msg_cbytes)
#endif
#define DW_IPC_EXPORT(dst,src) do { (dst).key=DW_IPC_KEY(src); (dst).seq=DW_IPC_SEQ(src); (dst).uid=(src).uid;(dst).gid=(src).gid;(dst).cuid=(src).cuid;(dst).cgid=(src).cgid;(dst).mode=(src).mode; } while(0)
#define DW_IPC_IMPORT(dst,src) do { (dst).uid=(src).uid;(dst).gid=(src).gid;(dst).mode=((dst).mode&~0777)|((src).mode&0777); } while(0)
static inline int dw_ipc_create_flags(int f){if(f&~(0777|01000|02000))return -1;return (f&0777)|((f&01000)?IPC_CREAT:0)|((f&02000)?IPC_EXCL:0);}
union dw_host_semun {int val;struct semid_ds *buf;unsigned short *array;};
#endif
