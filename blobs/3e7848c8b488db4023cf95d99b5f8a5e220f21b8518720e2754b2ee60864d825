#ifndef WSL028G6B1_ABI_H
#define WSL028G6B1_ABI_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <stddef.h>
#define G6_MAGIC UINT32_C(0x67366231)
/* Low 63 bits are guest pipe IDs. High-bit exact values tag native OFDs. */
#define G6_REGULAR UINT64_C(0x8000000000000000)
#define G6_INET UINT64_C(0x8000000000000001)
#define G6_UNIX_PAIR UINT64_C(0x8000000000000002)
#define G6_UNIX_DGRAM UINT64_C(0x8000000000000003)
static inline int g6_peer_tag(uint64_t tag){return tag==G6_UNIX_PAIR||tag==G6_UNIX_DGRAM;}
/* 029b: only explicitly opted-in, guest-created native IPv4 TCP/UDP.
 * No UNIX, synthetic, broker, raw or inherited host sockets. */
static inline int g6_inet_enabled(void){
 const char *s=getenv("DARWIN_WSL_PIDFD_INET_029B");return s&&!strcmp(s,"1");
}
static inline int g6_inet_socket(int fd,const struct stat *st){
 if(!g6_inet_enabled()||!S_ISSOCK(st->st_mode))return 0;
 struct sockaddr_storage sa={0};socklen_t n=sizeof sa;
 if(getsockname(fd,(struct sockaddr *)&sa,&n)<0||n<sizeof(struct sockaddr)||sa.ss_family!=AF_INET)return 0;
 int type=0;socklen_t len=sizeof type;
 if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len)<0||len!=sizeof type)return 0;
 return type==SOCK_STREAM||type==SOCK_DGRAM;
}
/* The immutable peer identity is trusted metadata from the target's
 * registered guest socketpair, not a credential supplied by guest memory.
 * Do not enable the separate cooperative SCM_CREDENTIALS protocol here. */
struct g6_meta {uint64_t tag;uint32_t cred[3],reserved;};
_Static_assert(sizeof(struct g6_meta)==24,"private G6 metadata ABI");
static inline int g6_meta_valid(const struct g6_meta *m){
 if(!m->tag||m->reserved)return 0;
 if(g6_peer_tag(m->tag))return m->cred[0]>0&&m->cred[0]<=INT32_MAX;
 return !(m->cred[0]||m->cred[1]||m->cred[2]);
}
static inline int g6_unix_enabled(void){
 const char *s=getenv("DARWIN_WSL_PIDFD_UNIX_029C");
 const char *c=getenv("DARWIN_WSL_MESSAGE_CREDENTIALS");
 return s&&!strcmp(s,"1")&&(!c||strcmp(c,"1"));
}
static inline int g6_unix_type(int fd,const struct stat *st,int wanted){
 if(!g6_unix_enabled()||!S_ISSOCK(st->st_mode))return 0;
 struct sockaddr_un sa={0};socklen_t n=sizeof sa;
 if(getsockname(fd,(struct sockaddr *)&sa,&n)<0||n<offsetof(struct sockaddr_un,sun_path)||
    n>sizeof sa||sa.sun_family!=AF_UNIX||sa.sun_path[0])return 0;
 int type=0;socklen_t len=sizeof type;
 return getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len)==0&&len==sizeof type&&type==wanted;
}
static inline int g6_unix_stream(int fd,const struct stat *st){
 return g6_unix_type(fd,st,SOCK_STREAM);
}
static inline int g6_unix_dgram(int fd,const struct stat *st){
 const char *s=getenv("DARWIN_WSL_PIDFD_UNIX_DGRAM_029D");
 return s&&!strcmp(s,"1")&&g6_unix_type(fd,st,SOCK_DGRAM);
}
static inline int g6_unix_tag_matches(int fd,const struct stat *st,uint64_t tag){
 return tag==G6_UNIX_PAIR?g6_unix_stream(fd,st):tag==G6_UNIX_DGRAM?g6_unix_dgram(fd,st):0;
}
struct g6_request {uint32_t magic,seq,uid,gid; uint64_t permitted; int32_t fd;uint32_t reserved;uint64_t nonce[2];};
struct g6_creds {uint32_t uid[3],gid[3],dumpable;uint64_t permitted;};
static inline int wsl028g6b1_enabled(void){
 const char *a=getenv("DARWIN_WSL_PIDFD_028G2"),*b=getenv("DARWIN_WSL_PIDFD_GETFD_028G6B1"),*c=getenv("DARWIN_WSL_EXEC_LEASE_023E5"),*d=getenv("DARWIN_WSL_CAP_ABI_023G2D");
 return a&&!strcmp(a,"1")&&b&&!strcmp(b,"1")&&c&&!strcmp(c,"1")&&d&&!strcmp(d,"1");
}
static inline int g6_allowed(const struct g6_request *q,const struct g6_creds *c){
 if(c->dumpable!=1||(c->permitted&~q->permitted))return 0;
 for(int i=0;i<3;i++)if(c->uid[i]!=q->uid||c->gid[i]!=q->gid)return 0;
 return 1;
}
#endif
