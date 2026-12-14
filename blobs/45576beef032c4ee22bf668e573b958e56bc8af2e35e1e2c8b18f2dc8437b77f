#include <stdint.h>
extern int dw_peer_get_snapshot(int fd, uint32_t cred[3]);
extern int dw_close_registered_locked(int fd);
#include "noah.h"
#include "common.h"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <stddef.h>
#include <time.h>
#include <assert.h>

/* DARWIN_WSL_ASSERT_HOOK_015F4 */

extern void dw_assert_rtn(
    const char *, const char *,
    int, const char *)
    __attribute__((noreturn));

extern void dw_host_trace(
    const char *, ...);

#define __assert_rtn dw_assert_rtn

#include <limits.h>
#include <fcntl.h>

#include "linux/common.h"
#include "linux/socket.h"
#include "linux/misc.h"

#include "mm.h"

/* DARWIN_WSL_HEADER_FIX_019B3C */

#include "peer_registry_019b3f.inc"
/* DARWIN_WSL_REGISTRY_019B3F */



/* DARWIN_WSL_ABSTRACT_LIFETIME_019B4C */

extern int dw_abs_bind_lease(
    int fd,
    const struct sockaddr *addr,
    socklen_t length,
    const char *path);

extern bool dw_abs_is_bound_locked(int fd);

#include "ancillary_discard_019b5a2.inc"
/* DARWIN_WSL_ANCILLARY_DISCARD_019B5A2 */

#include "message_credentials_019b5b.inc"
/* DARWIN_WSL_MESSAGE_CREDENTIALS_019B5B */

extern void wsl029b_tag_inet_locked(int fd,int listener);

/* Enroll before returning a new OFD: aliases made before connect/listen
 * must carry the same broker identity. IPv4 TCP is separately gated;
 * IPv4 UDP has a separate opt-in lifetime path. */
static bool dw_namedstream_029f684_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_NAMEDSTREAM_GUEST_029F684");
    const char *s=getenv("DARWIN_WSL_BROKER_STREAM_GUEST_029F682");
    return v&&!strcmp(v,"1")&&s&&!strcmp(s,"1");
}
static bool dw_tcp4_029f691_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_TCP4_GUEST_029F691");
    return v&&!strcmp(v,"1")&&dw_namedstream_029f684_enabled();
}
static bool dw_udp4_029f694_enabled(void){
    const char *v=getenv("DARWIN_WSL_BROKER_UDP4_GUEST_029F694");
    return v&&!strcmp(v,"1")&&dw_tcp4_029f691_enabled();
}
static int dw_namedstream_029f684_accept_locked(int listener,int fd){
    if(!dw_namedstream_029f684_enabled())return 0;
    /* The accepted socket inherits domain and type from the listener.
     * Do not depend on the accepted socket's peer or address lifetime.
     * The broker validates the transferred FD independently. */
    struct sockaddr_storage a={0};socklen_t n=sizeof a;
    if(getsockname(listener,(struct sockaddr*)&a,&n)<0){int err=errno;fprintf(stderr,"WSL029F684C_ACCEPT listener.name errno=%d\n",err);return -darwin_to_linux_errno(err);}
    if(a.ss_family!=AF_UNIX&&!(a.ss_family==AF_INET&&dw_tcp4_029f691_enabled()))return 0;
    int type=0;n=sizeof type;
    if(getsockopt(listener,SOL_SOCKET,SO_TYPE,&type,&n)<0){int err=errno;fprintf(stderr,"WSL029F684C_ACCEPT listener.type errno=%d\n",err);return -darwin_to_linux_errno(err);}
    if(type!=SOCK_STREAM)return 0;
    int rc=dw_bg_stream_track_029f682_locked(fd);
    if(rc<0)fprintf(stderr,"WSL029F684C_ACCEPT enroll rc=%d\n",rc);
    return rc;
}
DEFINE_SYSCALL(socket, int, family, int, type, int, protocol)
{
  if (family==1 && (type & LINUX_SOCK_TYPE_MASK)==LINUX_SOCK_SEQPACKET && dw_seq_named_enabled()) return dw_seq_named_socket(type,protocol);

  int ret;
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  int fd = syswrap(socket(linux_to_darwin_sa_family(family), type & ~(LINUX_SOCK_NONBLOCK | LINUX_SOCK_CLOEXEC), protocol));
  ret = fd;
  if (fd < 0) {
    goto err;
  }

  int e;
  if (type & LINUX_SOCK_NONBLOCK) {
    e = syswrap(fcntl(fd, F_SETFL, O_NONBLOCK));
    if (e < 0) {
      ret = e;
      goto err;
    }
  }
  if (type & LINUX_SOCK_CLOEXEC) {
    e = syswrap(fcntl(fd, F_SETFD, FD_CLOEXEC));
    if (e < 0) {
      ret = e;
      goto err;
    }
  }
  e = register_fd(fd, type & LINUX_SOCK_CLOEXEC);
  if (e < 0) {
    close(fd);
    ret = e;
  } else if(family==1&&(type&LINUX_SOCK_TYPE_MASK)==SOCK_STREAM&&dw_namedstream_029f684_enabled()){
    e=dw_bg_stream_track_029f682_locked(fd);
    if(e<0){dw_close_registered_locked(fd);ret=e;}
  } else if(family==2 &&
      (((type&LINUX_SOCK_TYPE_MASK)==SOCK_STREAM&&(protocol==0||protocol==IPPROTO_TCP))||
       ((type&LINUX_SOCK_TYPE_MASK)==SOCK_DGRAM&&(protocol==0||protocol==IPPROTO_UDP)))) {
    wsl029b_tag_inet_locked(fd,-1);
    if(((type&LINUX_SOCK_TYPE_MASK)==SOCK_STREAM&&dw_tcp4_029f691_enabled())||
       ((type&LINUX_SOCK_TYPE_MASK)==SOCK_DGRAM&&dw_udp4_029f694_enabled())){
      e=dw_bg_stream_track_029f682_locked(fd);
      if(e<0){dw_close_registered_locked(fd);ret=e;}
    }
  }
  
err:
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  
  return ret;
}

int
linux_to_darwin_sockaddr(struct sockaddr **sockaddr, const struct l_sockaddr *l_sockaddr, size_t l_sockaddr_len)
{
  if (l_sockaddr == NULL) {
    return -1;
  }

  
  if (l_sockaddr_len < 2 ||
      l_sockaddr_len > sizeof(struct sockaddr_storage))
    return -1;

  /*
   * Abstract addresses must use the new
   * length-aware translation path.
   */

  if (l_sockaddr->sa_family == 1 &&
      (l_sockaddr_len < 3 ||
       ((const unsigned char *)l_sockaddr)[2] == 0))
    return -1;

  *sockaddr = calloc(
      1, sizeof(struct sockaddr_storage));

  if (!*sockaddr)
    return -1;


  memcpy(*sockaddr, l_sockaddr, l_sockaddr_len);
  assert(offsetof(struct sockaddr, sa_data) == offsetof(struct l_sockaddr, sa_data));
  (*sockaddr)->sa_family = linux_to_darwin_sa_family(l_sockaddr->sa_family);


  switch (linux_to_darwin_sa_family(l_sockaddr->sa_family)) {
  case AF_UNIX: {
    int slen;
    struct sockaddr_un *sockaddr_un = (struct sockaddr_un*)*sockaddr;

    if (sockaddr_un->sun_path[0] == '\0') {
      // Linux abstract namespace starts with NULL, which we do not support yet
      printk("Abstract namespace: %20s\n", &sockaddr_un->sun_path[1]);
      slen = strnlen(&sockaddr_un->sun_path[1], l_sockaddr_len - offsetof(struct sockaddr_un, sun_path) - 1);
    } else {
      slen = strnlen(sockaddr_un->sun_path, l_sockaddr_len - offsetof(struct sockaddr_un, sun_path));
    }
    (*sockaddr)->sa_len = sizeof(struct sockaddr_un);
    if ((*sockaddr)->sa_len < offsetof(struct sockaddr_un, sun_path) + slen) {
      // Name too long
      goto err;
    }
    break;
  }

  case AF_INET:
    (*sockaddr)->sa_len = sizeof(struct sockaddr_in);
    break;

  case AF_INET6:
    assert(l_sockaddr_len != sizeof(struct sockaddr_in6) - sizeof(uint32_t));
    // Fall through

  default:
    (*sockaddr)->sa_len = l_sockaddr_len;
    break;

  case -1:
    warnk("Unimplemented sa_family: 0x%x(%s)\n", l_sockaddr->sa_family, linux_sa_family_str(l_sockaddr->sa_family));
    goto err;
  }

  return 0;

err:
  free(*sockaddr);
  return -1;
}

void
darwin_to_linux_sockaddr(struct l_sockaddr *l_sockaddr, const struct sockaddr *sockaddr)
{
  if (sockaddr == NULL || l_sockaddr == NULL) {
    return;
  }
  assert((void*)l_sockaddr != (void*)sockaddr);
  memcpy(l_sockaddr, sockaddr, sockaddr->sa_len);
  l_sockaddr->sa_family = darwin_to_linux_sa_family(sockaddr->sa_family);
}

#include "abstract_namespace_019b4b.inc"
/* DARWIN_WSL_ABSTRACT_019B4B */

DEFINE_SYSCALL(connect, int, sockfd, gaddr_t, addr_ptr, uint64_t, addrlen)
{
  if (dw_seq_guest_is(sockfd)) return dw_seq_named_connect(sockfd,addr_ptr,addrlen);

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(sockfd))
    return -LINUX_EBADF;

  struct sockaddr_storage storage;
  socklen_t n;
  bool abstract;

  int ret = dw_address_input(
      addr_ptr, addrlen, false,
      &storage, &n, &abstract);

  if (ret < 0)
    return ret;

  struct sockaddr *addr =
      (struct sockaddr *)&storage;

  bool published =
      dw_reg_before_connect(sockfd, addr);

  ret = syswrap(connect(sockfd, addr, n));

  if (published && ret < 0)
    dw_reg_connect_failed(sockfd);

  if (abstract && ret == -LINUX_ENOENT)
    ret = -LINUX_ECONNREFUSED;

  return ret;
}

int
linux_to_darwin_sockopt_level(int level)
{
  switch (level) {
  case LINUX_SOL_SOCKET: return SOL_SOCKET;
  default: return level; // Other values are the same as OSX as long as they exist.
  };
}

int
to_host_sockopt_name(int name)
{
  switch (name) {
  case LINUX_SO_DEBUG:
    return SO_DEBUG;
  case LINUX_SO_REUSEADDR:
    return SO_REUSEADDR;
  case LINUX_SO_TYPE:
    return SO_TYPE;
  case LINUX_SO_ERROR:
    return SO_ERROR;
  case LINUX_SO_DONTROUTE:
    return SO_DONTROUTE;
  case LINUX_SO_BROADCAST:
    return SO_BROADCAST;
  case LINUX_SO_SNDBUF:
    return SO_SNDBUF;
  case LINUX_SO_RCVBUF:
    return SO_RCVBUF;
  case LINUX_SO_KEEPALIVE:
    return SO_KEEPALIVE;
  case LINUX_SO_OOBINLINE:
    return SO_OOBINLINE;
  case LINUX_SO_LINGER:
    return SO_LINGER;
  case LINUX_SO_RCVLOWAT:
    return SO_RCVLOWAT;
  case LINUX_SO_SNDLOWAT:
    return SO_SNDLOWAT;
  case LINUX_SO_RCVTIMEO:
    return SO_RCVTIMEO;
  case LINUX_SO_SNDTIMEO:
    return SO_SNDTIMEO;
  case LINUX_SO_TIMESTAMP:
    return SO_TIMESTAMP;
  case LINUX_SO_ACCEPTCONN:
    return SO_ACCEPTCONN;
  default:
    warnk("Unsupported sockopt name: 0x%x\n", name);
    return -1;
  }
}

DEFINE_SYSCALL(setsockopt, int, fd, int, level, int, optname, gaddr_t, optval_ptr, uint, opt_len)
{
  if (dw_seq_guest_is(fd)) {
    if(level==1&&(optname==LINUX_SO_RCVTIMEO||optname==LINUX_SO_SNDTIMEO))return dw_seq_guest_timeout(fd,optname==LINUX_SO_SNDTIMEO,true,optval_ptr,opt_len);
    return -LINUX_EOPNOTSUPP;
  }

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(fd))
    return -LINUX_EBADF;


  if (level == 1 && optname == 16) {

    int state = dw_msgcred_state(fd);

    if (state < 0)
      return state;

    int32_t value;

    if (opt_len < sizeof value)
      return -LINUX_EINVAL;

    if (dw_copy_from_user(
          &value, optval_ptr, sizeof value))
      return -LINUX_EFAULT;

    return dw_msgcred_option(
        fd, value != 0);
  }


  int r;
  char *optval = malloc(opt_len);
  
  if (copy_from_user(optval, optval_ptr, opt_len)) {
    r = -LINUX_EFAULT;
    goto out;
  }
  // Darwin's optval is compatible with that of Linux
  r = syswrap(setsockopt(fd, linux_to_darwin_sockopt_level(level), to_host_sockopt_name(optname), optval, opt_len));
out:
  free(optval);
  return r;
}

DEFINE_SYSCALL(getsockopt, int, fd, int, level, int, optname, gaddr_t, optval_ptr, gaddr_t, optlen_ptr)
{
  if (dw_seq_guest_is(fd)) {
    if (level!=1) return -LINUX_EOPNOTSUPP;
    int pair_rc=dw_seq_pair_getsockopt_029e(fd,optname,optval_ptr,optlen_ptr);
    if(pair_rc!=-LINUX_ENOSYS)return pair_rc;
    int32_t cap,value;
    if (optname==LINUX_SO_ERROR) return dw_seq_guest_so_error(fd,optval_ptr,optlen_ptr);
    if(optname==LINUX_SO_RCVTIMEO||optname==LINUX_SO_SNDTIMEO)return dw_seq_guest_timeout(fd,optname==LINUX_SO_SNDTIMEO,false,optval_ptr,optlen_ptr);
    if (optname==LINUX_SO_TYPE) value=LINUX_SOCK_SEQPACKET;
    else if(dw_seq_guest_extended()&&optname==38) value=0; /* SO_PROTOCOL */
    else if(dw_seq_guest_extended()&&optname==39) value=1; /* SO_DOMAIN */
    else if (optname==LINUX_SO_ACCEPTCONN && (dw_seq_listener_enabled()||dw_seq_guest_extended())) {
        value=dw_seq_listener_acceptconn(fd);
        if (value<0) return value;
    } else return -LINUX_EOPNOTSUPP;
    if (dw_copy_from_user(&cap,optlen_ptr,sizeof cap)) return -LINUX_EFAULT;
    if (cap<0) return -LINUX_EINVAL;
    uint32_t used=cap<sizeof value?(uint32_t)cap:sizeof value;
    if (used && dw_copy_to_user(optval_ptr,&value,used)) return -LINUX_EFAULT;
    return dw_copy_to_user(optlen_ptr,&used,sizeof used)?-LINUX_EFAULT:0;
  }

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(fd))
    return -LINUX_EBADF;


  if (level == 1 && optname == 16) {

    int32_t value = dw_msgcred_state(fd);

    if (value < 0)
      return value;

    int32_t capacity;

    if (dw_copy_from_user(
          &capacity, optlen_ptr,
          sizeof capacity))
      return -LINUX_EFAULT;

    if (capacity < 0)
      return -LINUX_EINVAL;

    uint32_t used = capacity;

    if (used > sizeof value)
      used = sizeof value;

    if (used &&
        dw_copy_to_user(
          optval_ptr, &value, used))
      return -LINUX_EFAULT;

    if (dw_copy_to_user(
          optlen_ptr, &used, sizeof used))
      return -LINUX_EFAULT;

    return 0;
  }



  /*
   * Linux SOL_SOCKET = 1
   * Linux SO_PEERCRED = 17
   *
   * Return the saved Linux credentials,
   * not current Darwin credentials.
   */

  if (level == 1 && optname == 17) {

    int32_t requested;

    if (dw_copy_from_user(
            &requested, optlen_ptr,
            sizeof requested))
      return -LINUX_EFAULT;

    if (requested < 0)
      return -LINUX_EINVAL;

    uint32_t cred[3];

    _Static_assert(
        sizeof cred == 12,
        "Linux ucred ABI");

    int ret =
        dw_peer_get_snapshot(fd, cred);

    if (ret == -LINUX_ENOSYS)
      ret = dw_reg_resolve(fd, cred);

    if (ret < 0)
      return ret;

    uint32_t used = requested;

    if (used > sizeof cred)
      used = sizeof cred;

    if (used &&
        dw_copy_to_user(
            optval_ptr, cred, used))
      return -LINUX_EFAULT;

    if (dw_copy_to_user(
            optlen_ptr, &used,
            sizeof used))
      return -LINUX_EFAULT;

    return 0;
  }


  l_socklen_t l_optlen;
  if (copy_from_user(&l_optlen, optlen_ptr, sizeof l_optlen))
    return -LINUX_EFAULT;
  /* WSL029B3: XNU returns SO_REUSEADDR as a bit mask, Linux as 0/1.
   * Fetch the full native int before truncation, so short Linux optlen
   * also sees the normalized value. Preserve the existing guest FD guard. */
  if (level == LINUX_SOL_SOCKET && optname == LINUX_SO_REUSEADDR) {
    if ((int32_t)l_optlen < 0) return -LINUX_EINVAL;
    int native = 0;
    socklen_t size = sizeof native;
    int rc = syswrap(getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &native, &size));
    if (rc < 0) return rc;
    if (size != sizeof native) return -LINUX_EIO;
    int32_t value = native != 0;
    if (l_optlen > sizeof value) l_optlen = sizeof value;
    if (l_optlen && dw_copy_to_user(optval_ptr, &value, l_optlen))
      return -LINUX_EFAULT;
    return dw_copy_to_user(optlen_ptr, &l_optlen, sizeof l_optlen) ? -LINUX_EFAULT : 0;
  }
  /* WSL029F697: SO_ERROR contains a positive host errno, not a Linux
   * errno. Read the full native int exactly once, then translate before
   * truncation. Zero means no pending error, never feed zero to the mapper.
   * The kernel retains/clears the shared OFD error, not a per-FD cache. */
  const char *async697=getenv("DARWIN_WSL_BROKER_TCPASYNC_GUEST_029F697");
  if (level == LINUX_SOL_SOCKET && optname == LINUX_SO_ERROR &&
      async697 && !strcmp(async697,"1") && dw_tcp4_029f691_enabled()) {
    if ((int32_t)l_optlen < 0) return -LINUX_EINVAL;
    int native = 0;
    socklen_t size = sizeof native;
    int rc = syswrap(getsockopt(fd, SOL_SOCKET, SO_ERROR, &native, &size));
    if (rc < 0) return rc;
    if (size != sizeof native) return -LINUX_EIO;
    int32_t value = native ? darwin_to_linux_errno(native) : 0;
    if (l_optlen > sizeof value) l_optlen = sizeof value;
    if (l_optlen && dw_copy_to_user(optval_ptr, &value, l_optlen))
      return -LINUX_EFAULT;
    return dw_copy_to_user(optlen_ptr, &l_optlen, sizeof l_optlen) ? -LINUX_EFAULT : 0;
  }
  char *optval = malloc(l_optlen);
  unsigned int optlen = l_optlen;
  // Darwin's optval is compatible with that of Linux
  int r = syswrap(getsockopt(fd, linux_to_darwin_sockopt_level(level), to_host_sockopt_name(optname), optval, &optlen));
  if (r >= 0) {
    if (copy_to_user(optval_ptr, optval, optlen)) {
      r = -LINUX_EFAULT;
      goto out;
    }
    l_optlen = optlen;
    if (copy_to_user(optlen_ptr, &l_optlen, sizeof l_optlen)) {
      r = -LINUX_EFAULT;
      goto out;
    }
  }
out:
  free(optval);
  return r;
}

DEFINE_SYSCALL(shutdown, int, socket, int, how)
{
  if (dw_seq_guest_is(socket)) return dw_seq_guest_shutdown(socket,how);

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(socket))
    return -LINUX_EBADF;

  return syswrap(shutdown(socket, how));
}


/* DARWIN_WSL_SOCKETFLAGS_019B2A */

int linux_to_darwin_msg_flags(l_int flags);



/* DARWIN_WSL_XNU_SEND_019B2C */

/*
 * Verified on macOS Sequoia 15.8.3,
 * Darwin 24.6.0, Intel x86-64.
 *
 * XNU UNIX stream sends may block
 * despite MSG_DONTWAIT.
 *
 * MSG_NBIO provides per-call
 * nonblocking transmit semantics.
 *
 * Never modify O_NONBLOCK.
 */

#define DW_XNU_MSG_NBIO 0x20000

static int
dw_darwin_send_flags(int fd, int flags)
{
    if (!(flags & MSG_DONTWAIT))
        return flags;

    /*
     * Limit the workaround to the
     * experimentally validated family.
     */

    struct sockaddr_storage addr = {0};

    socklen_t len = sizeof addr;

    if (getsockname(
            fd,
            (struct sockaddr *)&addr,
            &len) != 0)

        return flags;

    if (addr.ss_family != AF_UNIX)
        return flags;

    int type = 0;

    len = sizeof type;

    if (getsockopt(
            fd, SOL_SOCKET, SO_TYPE,
            &type, &len) != 0)

        return flags;

    if (type == SOCK_STREAM)
        flags |= DW_XNU_MSG_NBIO;

    return flags;
}

#include "seq_guest_io_019b6c2b.inc"

DEFINE_SYSCALL(sendto, int, socket, gaddr_t, buf_ptr, int, length, int, flags, gaddr_t, addr_ptr, socklen_t, addrlen)
{
  if (dw_seq_guest_is(socket)) return dw_seq_sendto_guest(socket,buf_ptr,length,flags,addr_ptr,addrlen);

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(socket))
    return -LINUX_EBADF;

  flags = linux_to_darwin_msg_flags(flags);

  if (flags < 0)
    return flags;

  if (length < 0)
    return -LINUX_EINVAL;

  struct sockaddr_storage storage;
  struct sockaddr *addr = NULL;

  socklen_t n = 0;

  bool abstract = false;

  if (addr_ptr) {

    int ret = dw_address_input(
        addr_ptr, addrlen, false,
        &storage, &n, &abstract);

    if (ret < 0)
      return ret;

    addr = (struct sockaddr *)&storage;
  }

  char *buf = malloc(length ? length : 1);

  if (!buf)
    return -LINUX_ENOMEM;

  if (length &&
      dw_copy_from_user(buf, buf_ptr, length)) {

    free(buf);
    return -LINUX_EFAULT;
  }

  int ret = syswrap(dw_host_msgcred_sendto(
      socket, buf, length,
      dw_darwin_send_flags(socket, flags),
      addr, n));

  free(buf);

  if (abstract && ret == -LINUX_ENOENT)
    ret = -LINUX_ECONNREFUSED;

  return ret;
}

int
linux_to_darwin_msg_flags(l_int flags)
{
  int ret = 0;
  if (flags & LINUX_MSG_OOB) {
    ret |= MSG_OOB;
    flags &= ~LINUX_MSG_OOB;
  }
  if (flags & LINUX_MSG_PEEK) {
    ret |= MSG_PEEK;
    flags &= ~LINUX_MSG_PEEK;
  }
  if (flags & LINUX_MSG_DONTROUTE) {
    ret |= MSG_DONTROUTE;
    flags &= ~LINUX_MSG_DONTROUTE;
  }
  if (flags & LINUX_MSG_EOR) {
    ret |= MSG_EOR;
    flags &= ~LINUX_MSG_EOR;
  }
  if (flags & LINUX_MSG_TRUNC) {
    ret |= MSG_TRUNC;
    flags &= ~LINUX_MSG_TRUNC;
  }
  if (flags & LINUX_MSG_CTRUNC) {
    ret |= MSG_CTRUNC;
    flags &= ~LINUX_MSG_CTRUNC;
  }
  if (flags & LINUX_MSG_WAITALL) {
    ret |= MSG_WAITALL;
    flags &= ~LINUX_MSG_WAITALL;
  }
  
#ifdef MSG_NOSIGNAL
  if (flags & LINUX_MSG_NOSIGNAL) {
    ret |= MSG_NOSIGNAL;
    flags &= ~LINUX_MSG_NOSIGNAL;
  }
#endif

  if (flags & LINUX_MSG_DONTWAIT) {
    ret |= MSG_DONTWAIT;
    flags &= ~LINUX_MSG_DONTWAIT;
  }

  if (flags) {
    warnk("unsupported msg_flags: 0x%x", flags);
    return -LINUX_EOPNOTSUPP;
  }

  return ret;
}

DEFINE_SYSCALL(recvfrom, int, socket, gaddr_t, buf_ptr, int, length, int, flags, gaddr_t, addr_ptr, gaddr_t, addrlen_ptr)
{
  if (dw_seq_guest_is(socket)) return dw_seq_recvfrom_guest(socket,buf_ptr,length,flags,addr_ptr,addrlen_ptr);

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(socket))
    return -LINUX_EBADF;

  flags = linux_to_darwin_msg_flags(flags);

  if (flags < 0)
    return flags;

  if (length < 0)
    return -LINUX_EINVAL;

  struct sockaddr_storage storage = {0};

  socklen_t n = sizeof storage;

  int32_t capacity = 0;

  if (addr_ptr) {

    int ret = dw_address_capacity(
        addrlen_ptr, &capacity);

    if (ret < 0)
      return ret;
  }

  char *buf = malloc(length ? length : 1);

  if (!buf)
    return -LINUX_ENOMEM;

  int ret = syswrap(dw_host_recvfrom(
      socket, buf, length, flags,
      addr_ptr
        ? (struct sockaddr *)&storage
        : NULL,
      addr_ptr ? &n : NULL));

  if (ret < 0) {

    free(buf);
    return ret;
  }

  size_t copied = ret;

  if (copied > (size_t)length)
    copied = length;

  if (copied &&
      dw_copy_to_user(buf_ptr, buf, copied)) {

    free(buf);
    return -LINUX_EFAULT;
  }

  free(buf);

  if (addr_ptr) {

    int e = dw_address_output(
        &storage, n, addr_ptr,
        addrlen_ptr, capacity);

    if (e < 0)
      return e;
  }

  return ret;
}



/* DARWIN_WSL_RIGHTS_019B1 */

#include <stdint.h>
#include <unistd.h>

#define DW_RIGHTS_MAX 253
#define DW_CONTROL_MAX 65536
#define DW_IOV_MAX 1024
#define DW_MESSAGE_MAX (16U * 1024U * 1024U)

#define DW_MSG_CMSG_CLOEXEC 0x40000000

struct dw_linux_cmsg {
    uint64_t len;
    int32_t level;
    int32_t type;
};

_Static_assert(
    sizeof(struct dw_linux_cmsg) == 16,
    "Linux cmsghdr ABI"
);

static size_t
dw_cmsg_align(size_t n)
{
    return (n + 7) & ~(size_t)7;
}

static bool
dw_ipc_fd_valid_locked(int fd)
{
    struct fdtable *t =
        &proc.fileinfo.fdtable;

    if (fd < t->start ||
        fd - t->start >= t->size)
        return false;

    unsigned int i = fd - t->start;

    return (
        t->open_fds[i / 64] &
        (UINT64_C(1) << (i % 64))
    ) != 0;
}

static bool
dw_ipc_is_unix(int fd)
{
    struct sockaddr_storage addr = {0};

    socklen_t len = sizeof addr;

    if (getsockname(
            fd, (struct sockaddr *)&addr,
            &len) < 0)
        return false;

    return addr.ss_family == AF_UNIX;
}

/*
 * Bounded host buffers.
 *
 * Never expose guest pointers directly
 * to the native socket interface.
 */

struct dw_ipc_buffers {

    struct l_iovec *guest;
    struct iovec *host;

    unsigned char *data;

    size_t count;
    size_t total;
};

static void
dw_ipc_free_buffers(struct dw_ipc_buffers *b)
{
    free(b->guest);
    free(b->host);
    free(b->data);
}

static int
dw_ipc_prepare_buffers(
    struct dw_ipc_buffers *b,
    const struct l_msghdr *msg,
    bool sending)
{
    if (msg->msg_iovlen > DW_IOV_MAX)
        return -LINUX_EINVAL;

    b->count = msg->msg_iovlen;

    size_t n = b->count ? b->count : 1;

    b->guest = calloc(n, sizeof *b->guest);
    b->host = calloc(n, sizeof *b->host);

    if (!b->guest || !b->host)
        return -LINUX_ENOMEM;

    if (b->count &&
        dw_copy_from_user(
            b->guest,
            msg->msg_iov,
            b->count * sizeof *b->guest))
        return -LINUX_EFAULT;

    for (size_t i = 0; i < b->count; i++) {

        size_t len = b->guest[i].iov_len;

        if (len > DW_MESSAGE_MAX - b->total)
            return -LINUX_EMSGSIZE;

        b->total += len;
    }

    b->data = malloc(
        b->total ? b->total : 1);

    if (!b->data)
        return -LINUX_ENOMEM;

    size_t offset = 0;

    for (size_t i = 0; i < b->count; i++) {

        size_t len = b->guest[i].iov_len;

        b->host[i].iov_base =
            b->data + offset;

        b->host[i].iov_len = len;

        if (sending && len &&
            dw_copy_from_user(
                b->data + offset,
                b->guest[i].iov_base,
                len))
            return -LINUX_EFAULT;

        offset += len;
    }

    return 0;
}

static int
dw_ipc_send_rights(
    int fd,
    const struct l_msghdr *msg,
    int flags)
{
    if (!dw_ipc_is_unix(fd))
        return -LINUX_EOPNOTSUPP;

    /*
     * Initial implementation:
     * connected UNIX sockets.
     */

    if (msg->msg_namelen)
        return -LINUX_EOPNOTSUPP;

    if (msg->msg_controllen > DW_CONTROL_MAX)
        return -LINUX_ENOBUFS;

    if (msg->msg_controllen <
        sizeof(struct dw_linux_cmsg))
        return -LINUX_EINVAL;

    int host_flags =
        linux_to_darwin_msg_flags(flags);

    if (host_flags < 0)
        return host_flags;

    struct dw_ipc_buffers b = {0};

    unsigned char *control = NULL;

    int pinned[DW_RIGHTS_MAX];
    size_t npinned = 0;

    int source[DW_RIGHTS_MAX];
    size_t nsource = 0;
    bool explicit_seen = false;
    uint32_t explicit_cred[3];

    int ret = dw_ipc_prepare_buffers(
        &b, msg, true);

    if (ret < 0)
        goto done;

    control = malloc(msg->msg_controllen);

    if (!control) {
        ret = -LINUX_ENOMEM;
        goto done;
    }

    if (dw_copy_from_user(
            control, msg->msg_control,
            msg->msg_controllen)) {

        ret = -LINUX_EFAULT;
        goto done;
    }

    /*
     * Parse Linux control messages.
     */

    size_t offset = 0;

    while (msg->msg_controllen - offset >=
           sizeof(struct dw_linux_cmsg)) {

        struct dw_linux_cmsg c;

        memcpy(&c, control + offset,
               sizeof c);

        if (c.len < sizeof c ||
            c.len >
                msg->msg_controllen - offset) {

            ret = -LINUX_EINVAL;
            goto done;
        }

        
if (c.level == 1 && c.type == 2) {

            if (!dw_host_msgcred_managed(fd)) {
                ret = -LINUX_EOPNOTSUPP;
                goto done;
            }

            if (explicit_seen ||
                c.len != sizeof c + 12) {
                ret = -LINUX_EINVAL;
                goto done;
            }

            uint32_t current[3];

            wsl_cred_getreal(current);

            memcpy(explicit_cred,
                   control + offset + sizeof c,
                   sizeof explicit_cred);

            /*
             * Initial implementation accepts
             * only the sender's own real identity.
             */

            if (memcmp(explicit_cred, current,
                       sizeof current)) {

                ret = -LINUX_EPERM;
                goto done;
            }

            explicit_seen = true;

            size_t step = dw_cmsg_align(c.len);

            if (step > msg->msg_controllen - offset)
                break;

            offset += step;

            continue;
        }

        if (c.level != 1 || c.type != 1) {

            ret = -LINUX_EOPNOTSUPP;
            goto done;
        }

        size_t bytes = c.len - sizeof c;

        if (!bytes ||
            bytes % sizeof(int)) {

            ret = -LINUX_EINVAL;
            goto done;
        }

        size_t n = bytes / sizeof(int);

        if (n > DW_RIGHTS_MAX - nsource) {

            ret = -LINUX_EINVAL;
            goto done;
        }

        memcpy(source + nsource,
               control + offset + sizeof c,
               bytes);

        nsource += n;

        size_t step = dw_cmsg_align(c.len);

        if (step > msg->msg_controllen - offset)
            break;

        offset += step;
    }

    if (!nsource && !explicit_seen) {

        ret = -LINUX_EINVAL;
        goto done;
    }

    /*
     * Pin the source descriptors through
     * temporary native duplicates.
     *
     * Do not hold fdtable_lock while
     * sendmsg may block.
     */

    pthread_rwlock_rdlock(
        &proc.fileinfo.fdtable_lock);

    for (size_t i = 0; i < nsource; i++) {

        
if (dw_seq_ep_is(source[i]) || dw_seq_guest_is_locked(source[i]) || dw_abs_is_bound_locked(source[i]) || dw_bg_native_id_locked(source[i])) {

            ret = -LINUX_EOPNOTSUPP;
            break;
        }

        if (!dw_ipc_fd_valid_locked(source[i])) {

            ret = -LINUX_EBADF;
            break;
        }

        int duplicate = syswrap(
            fcntl(source[i], F_DUPFD_CLOEXEC, 0));

        if (duplicate < 0) {

            ret = duplicate;
            break;
        }

        pinned[npinned++] = duplicate;
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    if (ret < 0)
        goto done;

    /*
     * Construct the native Darwin cmsghdr.
     */

    union {
        struct cmsghdr align;
        unsigned char bytes[2048];
    } native = {0};

    size_t payload = npinned * sizeof(int);

    struct msghdr hdr = {0};

    hdr.msg_iov = b.host;
    hdr.msg_iovlen = b.count;
    hdr.msg_control = native.bytes;
    hdr.msg_controllen = npinned ? CMSG_SPACE(payload) : 0;

    if (hdr.msg_controllen >
        sizeof native.bytes) {

        ret = -LINUX_EINVAL;
        goto done;
    }

    if (npinned) {
        struct cmsghdr *c = CMSG_FIRSTHDR(&hdr);

        c->cmsg_len = CMSG_LEN(payload);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;

        memcpy(CMSG_DATA(c), pinned, payload);

    }

    ret = syswrap(
        dw_host_msgcred_sendmsg(fd, &hdr, dw_darwin_send_flags(fd, host_flags), explicit_seen ? explicit_cred : NULL));

done:

    for (size_t i = 0; i < npinned; i++)
        close(pinned[i]);

    free(control);

    dw_ipc_free_buffers(&b);

    return ret;
}

static int
dw_ipc_recv_rights(
    int fd,
    gaddr_t msg_ptr,
    struct l_msghdr *msg,
    int flags)
{
    bool cloexec =
        (flags & DW_MSG_CMSG_CLOEXEC) != 0;

    flags &= ~DW_MSG_CMSG_CLOEXEC;

    /*
     * MSG_PEEK and special ancillary
     * types require additional semantics.
     */

    if ((flags & LINUX_MSG_PEEK) &&
        msg->msg_controllen)
        return -LINUX_EOPNOTSUPP;

    if (msg->msg_controllen > DW_CONTROL_MAX)
        return -LINUX_ENOBUFS;

    int host_flags =
        linux_to_darwin_msg_flags(flags);

    if (host_flags < 0)
        return host_flags;

    struct dw_ipc_buffers b = {0};

    union {
        struct cmsghdr align;
        unsigned char bytes[4096];
    } native = {0};

    unsigned char control[4120] = {0};

    struct sockaddr_storage name = {0};

    int received[1024];
    size_t nreceived = 0;
    size_t registered = 0;

    int ret = dw_ipc_prepare_buffers(
        &b, msg, false);

    if (ret < 0)
        goto done;

    size_t cap = msg->msg_control ? msg->msg_controllen : 0;
    int passcred = dw_msgcred_state(fd);

    struct msghdr hdr = {0};

    hdr.msg_iov = b.host;
    hdr.msg_iovlen = b.count;

    if (msg->msg_name && msg->msg_namelen) {

        hdr.msg_name = &name;
        hdr.msg_namelen = sizeof name;
    }

    hdr.msg_control = native.bytes;
    hdr.msg_controllen = sizeof native.bytes;

    /*
     * Native receive can block.
     * No descriptor-table lock is held.
     */

    
if ((!msg->msg_control || !msg->msg_controllen) &&
        (passcred < 0 || (flags & LINUX_MSG_PEEK))) {

        hdr.msg_control = NULL;
        hdr.msg_controllen = 0;

        ret = syswrap(
            dw_host_recvmsg_discard(
                fd, &hdr, host_flags));

    } else {

        ret = syswrap(
            recvmsg(fd, &hdr, host_flags));
    }

    if (ret < 0)
        goto done;

    int payload_count = ret;

    bool truncated =
        (hdr.msg_flags & MSG_CTRUNC) != 0;

    for (struct cmsghdr *c =
             CMSG_FIRSTHDR(&hdr);
         c != NULL;
         c = CMSG_NXTHDR(&hdr, c)) {

        size_t offset =
            (unsigned char *)c - native.bytes;

        if (c->cmsg_len < CMSG_LEN(0) ||
            c->cmsg_len >
                hdr.msg_controllen - offset) {

            truncated = true;
            break;
        }

        if (c->cmsg_level != SOL_SOCKET ||
            c->cmsg_type != SCM_RIGHTS) {

            truncated = true;
            continue;
        }

        size_t bytes =
            c->cmsg_len - CMSG_LEN(0);

        size_t n = bytes / sizeof(int);

        if (n > 1024 - nreceived) {

            ret = -LINUX_EIO;
            goto done;
        }

        memcpy(received + nreceived,
               CMSG_DATA(c),
               n * sizeof(int));

        nreceived += n;

        if (bytes % sizeof(int))
            truncated = true;
    }

    /*
     * Only return descriptors that fit
     * in the guest control buffer.
     */

    
uint32_t credentials[3];

    bool have_cred = false;

    if (passcred >= 0 && nreceived &&
        dw_msgcred_decode(
            received[0], credentials)) {

        close(received[0]);

        nreceived--;

        memmove(received, received + 1,
                nreceived * sizeof(int));

        have_cred = true;
    }

    size_t cred_used = 0;

    if (passcred > 0) {

        if (have_cred &&
            cap >= sizeof(struct dw_linux_cmsg) + 12) {

            struct dw_linux_cmsg c = {
                .len = sizeof c + 12,
                .level = 1,
                .type = 2
            };

            memcpy(control, &c, sizeof c);

            memcpy(control + sizeof c,
                   credentials, 12);

            cred_used = dw_cmsg_align(c.len);

            if (cred_used > cap)
                cred_used = cap;

        } else {

            truncated = true;
        }
    }

    size_t rights_cap = cap - cred_used;

    size_t fit = 0;

    if (msg->msg_control &&
        rights_cap >= sizeof(struct dw_linux_cmsg)) {

        fit = (
            rights_cap - sizeof(struct dw_linux_cmsg)
        ) / sizeof(int);

        if (fit > nreceived)
            fit = nreceived;
    }

    if (fit < nreceived)
        truncated = true;

    /*
     * Close every descriptor that
     * cannot be returned to Linux.
     */

    for (size_t i = fit; i < nreceived; i++)
        close(received[i]);

    nreceived = fit;

    /*
     * Copy only bytes actually received.
     */

    size_t remaining = payload_count;

    for (size_t i = 0;
         i < b.count && remaining; i++) {

        size_t len = b.host[i].iov_len;

        if (len > remaining)
            len = remaining;

        if (len &&
            dw_copy_to_user(
                b.guest[i].iov_base,
                b.host[i].iov_base,
                len)) {

            ret = -LINUX_EFAULT;
            goto done;
        }

        remaining -= len;
    }

    if (hdr.msg_name && hdr.msg_namelen >= 2 &&
        hdr.msg_namelen <= sizeof name) {

        unsigned char linux_name[128] = {0};

        memcpy(linux_name, &name,
               hdr.msg_namelen);

        uint16_t family =
            darwin_to_linux_sa_family(
                name.ss_family);

        memcpy(linux_name, &family, 2);

        size_t len = hdr.msg_namelen;

        if (len > msg->msg_namelen)
            len = msg->msg_namelen;

        if (len && dw_copy_to_user(
                msg->msg_name,
                linux_name, len)) {

            ret = -LINUX_EFAULT;
            goto done;
        }

        msg->msg_namelen = hdr.msg_namelen;

    } else {

        msg->msg_namelen = 0;
    }

    /*
     * Integrate received native FDs
     * into Noah's guest descriptor table.
     */

    pthread_rwlock_wrlock(
        &proc.fileinfo.fdtable_lock);

    ret = 0;

    for (size_t i = 0; i < nreceived; i++) {

        ret = syswrap(
            fcntl(received[i], F_SETFD,
                  cloexec ? FD_CLOEXEC : 0));

        if (ret < 0)
            break;

        ret = register_fd(
            received[i], cloexec);

        if (ret < 0)
            break;

        registered++;
    }

    pthread_rwlock_unlock(
        &proc.fileinfo.fdtable_lock);

    if (ret < 0)
        goto done;

    size_t used = cred_used;


    if (nreceived) {

        struct dw_linux_cmsg c = {
            .len = sizeof c +
                   nreceived * sizeof(int),
            .level = 1,
            .type = 1
        };

        memcpy(control + cred_used,
               &c, sizeof c);

        memcpy(control + cred_used + sizeof c,
               received,
               nreceived * sizeof(int));

        used = cred_used + dw_cmsg_align(c.len);

        if (used > cap)
            used = cap;
    }

    if (used &&
        dw_copy_to_user(
            msg->msg_control, control, used)) {

        ret = -LINUX_EFAULT;
        goto done;
    }

    msg->msg_controllen = used;
    msg->msg_flags = 0;

    if (truncated)
        msg->msg_flags |= LINUX_MSG_CTRUNC;

    if (hdr.msg_flags & MSG_TRUNC)
        msg->msg_flags |= LINUX_MSG_TRUNC;

    if (hdr.msg_flags & MSG_EOR)
        msg->msg_flags |= LINUX_MSG_EOR;

    if (hdr.msg_flags & MSG_OOB)
        msg->msg_flags |= LINUX_MSG_OOB;

    if (dw_copy_to_user(
            msg_ptr, msg, sizeof *msg)) {

        ret = -LINUX_EFAULT;
        goto done;
    }

    /*
     * Ownership transferred successfully
     * to the Linux application.
     */

    nreceived = 0;
    registered = 0;

    ret = payload_count;

done:

    if (nreceived) {

        pthread_rwlock_wrlock(
            &proc.fileinfo.fdtable_lock);

        for (size_t i = 0;
             i < nreceived; i++) {

            if (i < registered)
                dw_close_registered_locked(received[i]);

            else
                close(received[i]);
        }

        pthread_rwlock_unlock(
            &proc.fileinfo.fdtable_lock);
    }

    dw_ipc_free_buffers(&b);

    return ret;
}

#include "seq_guest_msg_019b6c2b.inc"

static int
do_sendmsg(int sockfd, const struct l_msghdr *msg, int flags)
{

  if (dw_seq_guest_is(sockfd)) return dw_seq_sendmsg_guest(sockfd,msg,flags);
  if (msg->msg_controllen != 0)

    return dw_ipc_send_rights(
        sockfd, msg, flags);


  struct msghdr hdr;

  if (msg->msg_controllen > INT_MAX)
    return -LINUX_ENOBUFS;

  hdr.msg_namelen = msg->msg_namelen;
  hdr.msg_name = NULL;
  if (hdr.msg_namelen > 0) {
    hdr.msg_name = alloca(hdr.msg_namelen);
    if (strncpy_from_user(hdr.msg_name, msg->msg_name, hdr.msg_namelen) < 0)
      return -LINUX_EFAULT;
  }
  hdr.msg_iovlen = msg->msg_iovlen;
  hdr.msg_iov = alloca(sizeof(struct iovec) * hdr.msg_iovlen);
  struct l_iovec *liov = alloca(sizeof(struct l_iovec) * hdr.msg_iovlen);
  if (copy_from_user(liov, msg->msg_iov, sizeof(struct l_iovec) * hdr.msg_iovlen))
    return -LINUX_EFAULT;
  for (int i = 0; i < hdr.msg_iovlen; ++i) {
    hdr.msg_iov[i].iov_len = liov[i].iov_len;
    hdr.msg_iov[i].iov_base = alloca(liov[i].iov_len);
    if (copy_from_user(hdr.msg_iov[i].iov_base, liov[i].iov_base, hdr.msg_iov[i].iov_len))
      return -LINUX_EFAULT;
  }
  /* WSL_023G1C: sendmsg input msg_flags is not a flag argument.
   * glibc 2.23's dual DNS sendmmsg leaves this field uninitialized.
   * Never reject unknown bits in the header. The native send flags
   * come from the syscall argument below. Per-message MSG_EOR in
   * sendmmsg remains outside this native-provider profile. */
  if (LINUX_CMSG_FIRSTHDR(msg) != 0) {
    warnk("we do not support ancillary data yet\n");
    return -LINUX_EINVAL;
  }
  hdr.msg_control = NULL;
  hdr.msg_controllen = 0;

  /*
   * Per-call socket flags.
   * Do not change persistent socket options.
   */

  hdr.msg_flags = 0;

  int msg_flags =
      linux_to_darwin_msg_flags(flags);

  if (msg_flags < 0)
    return msg_flags;

  return syswrap(
      dw_host_msgcred_sendmsg(sockfd, &hdr, dw_darwin_send_flags(sockfd, msg_flags), NULL));
}

DEFINE_SYSCALL(sendmsg, int, sockfd, gaddr_t, msg_ptr, int, flags)
{
  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(sockfd))
    return -LINUX_EBADF;

  struct l_msghdr msg;
  if (copy_from_user(&msg, msg_ptr, sizeof msg))
    return -LINUX_EFAULT;
  return do_sendmsg(sockfd, &msg, flags);
}

static int dw_seq_batch(int fd,gaddr_t vec,unsigned int count,unsigned int flags,bool receiving){
    if(count>1024)count=1024;
    if(!count)return 0;
    if(vec>UINT64_MAX-(uint64_t)count*sizeof(struct l_mmsghdr))return -LINUX_EFAULT;
    if(!receiving&&(flags&LINUX_MSG_WAITFORONE))return -LINUX_EOPNOTSUPP;
    for(unsigned int i=0;i<count;i++){
        gaddr_t ptr=vec+(uint64_t)i*sizeof(struct l_mmsghdr);
        struct l_mmsghdr m;
        int rc;
        if(dw_copy_from_user(&m,ptr,sizeof m)||dw_check_user_write(ptr+offsetof(struct l_mmsghdr,msg_len),sizeof m.msg_len))rc=-LINUX_EFAULT;
        else if(receiving){
            if(dw_check_user_write(ptr,sizeof m.msg_hdr))rc=-LINUX_EFAULT;
            else rc=dw_seq_recvmsg_guest(fd,ptr,&m.msg_hdr,(flags&~LINUX_MSG_WAITFORONE)|((i&&(flags&LINUX_MSG_WAITFORONE))?LINUX_MSG_DONTWAIT:0));
        }else rc=dw_seq_sendmsg_guest(fd,&m.msg_hdr,flags);
        if(rc<0)return i?(int)i:rc;
        m.msg_len=(unsigned int)rc;
        if(dw_copy_to_user(ptr+offsetof(struct l_mmsghdr,msg_len),&m.msg_len,sizeof m.msg_len))return i?(int)i:-LINUX_EFAULT;
    }
    return (int)count;
}

/* Bounded batch deadline: deliberately do not reproduce Linux's historical
 * indefinite wait after a partial batch. Millisecond rounding at broker. */
struct dw_batch_timespec {int64_t sec,nsec;};
static int64_t dw_batch_clock(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)<0)return -1;return (int64_t)t.tv_sec*1000000000+t.tv_nsec;}
static int dw_seq_batch_timed(int fd,gaddr_t vec,unsigned count,unsigned flags,gaddr_t timeout){
    struct dw_batch_timespec t;if(dw_copy_from_user(&t,timeout,sizeof t)||dw_check_user_write(timeout,sizeof t))return -LINUX_EFAULT;
    if(t.sec<0||t.sec>30||t.nsec<0||t.nsec>=1000000000||(t.sec==30&&t.nsec))return -LINUX_EINVAL;
    if(count>1024)count=1024;if(!count)return 0;
    if(vec>UINT64_MAX-(uint64_t)count*sizeof(struct l_mmsghdr))return -LINUX_EFAULT;
    int64_t now=dw_batch_clock();if(now<0)return -LINUX_EIO;int64_t deadline=now+t.sec*1000000000+t.nsec;
    unsigned i=0;int rc=0;
    for(;i<count;i++){
        gaddr_t ptr=vec+(uint64_t)i*sizeof(struct l_mmsghdr);struct l_mmsghdr m;
        if(dw_copy_from_user(&m,ptr,sizeof m)||dw_check_user_write(ptr,sizeof m)){rc=-LINUX_EFAULT;break;}
        for(;;){
            rc=dw_seq_recvmsg_guest(fd,ptr,&m.msg_hdr,(flags&~LINUX_MSG_WAITFORONE)|LINUX_MSG_DONTWAIT);
            if(rc!=-LINUX_EAGAIN||(flags&LINUX_MSG_DONTWAIT)||(i&&(flags&LINUX_MSG_WAITFORONE)))break;
            now=dw_batch_clock();if(now<0){rc=-LINUX_EIO;break;}if(now>=deadline){rc=0;goto done;}
            int ms=(int)((deadline-now+999999)/1000000);int wait=dw_seq_guest_wait_read(fd,ms);
            if(wait<0){rc=wait;break;}if(!wait){now=dw_batch_clock();if(now<0){rc=-LINUX_EIO;break;}if(now>=deadline){rc=0;goto done;}}
        }
        if(rc<0)break;
        m.msg_len=(unsigned)rc;if(dw_copy_to_user(ptr+offsetof(struct l_mmsghdr,msg_len),&m.msg_len,sizeof m.msg_len)){rc=-LINUX_EFAULT;break;}
    }
done:
    now=dw_batch_clock();int64_t rem=now<0||now>=deadline?0:deadline-now;t.sec=rem/1000000000;t.nsec=rem%1000000000;
    if(dw_copy_to_user(timeout,&t,sizeof t)&&!i)return -LINUX_EFAULT;
    return i?(int)i:rc<0?rc:0;
}
DEFINE_SYSCALL(recvmmsg,int,sockfd,gaddr_t,msgvec_ptr,unsigned int,vlen,unsigned int,flags,gaddr_t,timeout_ptr)
{
    if(!dw_guest_fd_registered(sockfd))return -LINUX_EBADF;
    if(!dw_seq_guest_extended()||!dw_seq_guest_is(sockfd))return -LINUX_ENOSYS;
    if(timeout_ptr)return dw_seq_guest_batch_time()?dw_seq_batch_timed(sockfd,msgvec_ptr,vlen,flags,timeout_ptr):-LINUX_EOPNOTSUPP;
    return dw_seq_batch(sockfd,msgvec_ptr,vlen,flags,true);
}
DEFINE_SYSCALL(sendmmsg, int, sockfd, gaddr_t, msgvec_ptr, unsigned int, vlen, unsigned int, flags)
{
  if(dw_seq_guest_extended()&&dw_seq_guest_is(sockfd))return dw_seq_batch(sockfd,msgvec_ptr,vlen,flags,false);
  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(sockfd))
    return -LINUX_EBADF;

  /* WSL_023G1C: Linux bounds vlen and returns completed messages
   * on a later failure. Read each header only when reached. */
  if (vlen > 1024) vlen = 1024;
  for (unsigned int i = 0; i < vlen; ++i) {
    uint64_t off = (uint64_t)i * sizeof(struct l_mmsghdr);
    if (msgvec_ptr > UINT64_MAX - off ||
        msgvec_ptr + off > UINT64_MAX - sizeof(struct l_mmsghdr))
      return i ? (int)i : -LINUX_EFAULT;
    gaddr_t ptr = msgvec_ptr + off;
    struct l_mmsghdr msg;
    if (dw_copy_from_user(&msg, ptr, sizeof msg))
      return i ? (int)i : -LINUX_EFAULT;
    int err = do_sendmsg(sockfd, &msg.msg_hdr, flags);
    if (err < 0) return i ? (int)i : err;
    unsigned int sent = (unsigned int)err;
    if (dw_copy_to_user(ptr + offsetof(struct l_mmsghdr, msg_len),
                        &sent, sizeof sent))
      return i ? (int)i : -LINUX_EFAULT;
  }
  return (int)vlen;
}

DEFINE_SYSCALL(recvmsg, int, sockfd, gaddr_t, msg_ptr, int, flags)
{
  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(sockfd))
    return -LINUX_EBADF;

  int r;
  struct l_msghdr lmsg;
  if (copy_from_user(&lmsg, msg_ptr, sizeof lmsg)) {
    return -LINUX_EFAULT;
  }

  if (dw_seq_guest_is(sockfd)) return dw_seq_recvmsg_guest(sockfd,msg_ptr,&lmsg,flags);
  if (dw_ipc_is_unix(sockfd))

    return dw_ipc_recv_rights(
        sockfd, msg_ptr, &lmsg, flags);

  

  flags = linux_to_darwin_msg_flags(flags);

  if (flags < 0)
    return flags;

  char *msg_name = malloc(lmsg.msg_name == 0 ? 0 : lmsg.msg_namelen);
  struct l_iovec *liov = malloc(lmsg.msg_iovlen * sizeof(struct l_iovec));
  if (copy_from_user(liov, lmsg.msg_iov, lmsg.msg_iovlen * sizeof(struct l_iovec))) {
    free(msg_name);
    free(liov);
    return -LINUX_EFAULT;
  }
  struct iovec *msg_iov = malloc(lmsg.msg_iovlen * sizeof(struct iovec));
  size_t iov_total_len = 0;
  for (size_t i = 0; i < lmsg.msg_iovlen; ++i) {
    iov_total_len += liov[i].iov_len;
  }
  char *iov_buf = malloc(iov_total_len), *iov_buf_ptr = iov_buf;
  for (size_t i = 0; i < lmsg.msg_iovlen; ++i) {
    msg_iov[i].iov_base = iov_buf_ptr;
    msg_iov[i].iov_len = liov[i].iov_len;
    iov_buf_ptr += liov[i].iov_len;
  }
  char *msg_control = malloc(lmsg.msg_controllen);
  struct msghdr dmsg;
  dmsg.msg_namelen = lmsg.msg_namelen;
  dmsg.msg_name = lmsg.msg_name == 0 ? 0 : msg_name;
  dmsg.msg_iov = msg_iov;
  dmsg.msg_iovlen = lmsg.msg_iovlen;
  dmsg.msg_control = msg_control;
  dmsg.msg_controllen = lmsg.msg_controllen;
  dmsg.msg_flags = 0;
  r = syswrap(recvmsg(sockfd, &dmsg, flags));
  if (r < 0) {
    goto out;
  }
  if (lmsg.msg_name != 0) {
    if (copy_to_user(lmsg.msg_name, dmsg.msg_name, dmsg.msg_namelen)) {
      r = -LINUX_EFAULT;
      goto out;
    }
  }
  if (copy_to_user(msg_ptr + offsetof(struct l_msghdr, msg_namelen), &dmsg.msg_namelen, sizeof dmsg.msg_namelen)) {
    r = -LINUX_EFAULT;
    goto out;
  }
  for (size_t i = 0; i < lmsg.msg_iovlen; ++i) {
    if (copy_to_user(liov[i].iov_base, dmsg.msg_iov[i].iov_base, liov[i].iov_len)) {
      r = -LINUX_EFAULT;
      goto out;
    }
  }
  if (copy_to_user(lmsg.msg_control, dmsg.msg_control, lmsg.msg_controllen)) {
    r = -LINUX_EFAULT;
    goto out;
  }
  if (copy_to_user(msg_ptr + offsetof(struct l_msghdr, msg_controllen), &dmsg.msg_controllen, sizeof dmsg.msg_controllen)) {
    r = -LINUX_EFAULT;
    goto out;
  }
out:
  free(msg_name);
  free(liov);
  free(msg_iov);
  free(iov_buf);
  free(msg_control);
  return r;
}

DEFINE_SYSCALL(listen, int, socket, int, backlog)
{
  if (dw_seq_guest_is(socket)) return dw_seq_listener_listen(socket,backlog);

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(socket))
    return -LINUX_EBADF;

  return dw_reg_listen(socket, backlog);
}

DEFINE_SYSCALL(accept, int, sockfd, gaddr_t, addr_ptr, gaddr_t, addrlen_ptr)
{
  if (dw_seq_guest_is(sockfd)) {
    if(dw_bg_guest_enabled()) return dw_seq_named_accept4(sockfd,addr_ptr,addrlen_ptr,0);
    return dw_seq_listener_accept_empty(sockfd);
  }

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(sockfd))
    return -LINUX_EBADF;

  struct sockaddr_storage storage = {0};

  socklen_t n = sizeof storage;

  int32_t capacity = 0;

  if (addr_ptr) {

    int ret = dw_address_capacity(
        addrlen_ptr, &capacity);

    if (ret < 0)
      return ret;
  }

  pthread_rwlock_wrlock(
      &proc.fileinfo.fdtable_lock);

  int ret = syswrap(accept(
      sockfd,
      addr_ptr
        ? (struct sockaddr *)&storage
        : NULL,
      addr_ptr ? &n : NULL));

  if (ret < 0){
    if(dw_namedstream_029f684_enabled())fprintf(stderr,"WSL029F684C_ACCEPT host.accept rc=%d\n",ret);
    goto done;
  }

  int e = register_fd(ret, false);

  if (e < 0) {
    if(dw_namedstream_029f684_enabled())fprintf(stderr,"WSL029F684C_ACCEPT register rc=%d\n",e);
    close(ret);

    ret = e;
    goto done;
  }

  e=dw_namedstream_029f684_accept_locked(sockfd,ret);
  if(e<0){dw_close_registered_locked(ret);ret=e;goto done;}
  if (addr_ptr) {

    e = dw_address_output(
        &storage, n, addr_ptr,
        addrlen_ptr, capacity);

    if (e < 0) {

      dw_close_registered_locked(ret);

      ret = e;
      goto done;
    }
  }

  dw_reg_accepted_locked(sockfd, ret);
  wsl029b_tag_inet_locked(ret,sockfd);

done:

  pthread_rwlock_unlock(
      &proc.fileinfo.fdtable_lock);

  return ret;
}

/* Native accept4 experiment: optional blocking listener support.
 * Explicitly set the NEW socket flags; BSD may inherit listener flags.
 * Publication is locked; blocking host accept runs without the table lock.
 * The syscall dispatcher restricts this path to a single guest task.
 */
static int dw_native_accept4_setflags(int fd,int flags)
{
  int fl=syswrap(fcntl(fd,F_GETFL));
  if (fl<0) return fl;
  fl &= ~O_NONBLOCK;
#ifdef O_ASYNC
  fl &= ~O_ASYNC;
#endif
  if (flags & LINUX_SOCK_NONBLOCK) fl |= O_NONBLOCK;
  int e=syswrap(fcntl(fd,F_SETFL,fl));
  if (e<0) return e;
  return syswrap(fcntl(fd,F_SETFD,(flags & LINUX_SOCK_CLOEXEC)?FD_CLOEXEC:0));
}
static int dw_native_accept4(int sockfd,gaddr_t addr_ptr,gaddr_t addrlen_ptr,int flags)
{
  if (flags & ~(LINUX_SOCK_NONBLOCK|LINUX_SOCK_CLOEXEC)) return -LINUX_EINVAL;
  if (!dw_guest_fd_registered(sockfd)) return -LINUX_EBADF;
  if (dw_seq_ep_is(sockfd)) return -LINUX_ENOTSOCK;
  int32_t capacity=0;
  if (addr_ptr) {
    int e=dw_address_capacity(addrlen_ptr,&capacity);
    if (e<0) return e;
  }
  struct sockaddr_storage storage={0};
  socklen_t n=sizeof storage;
  int ret,accepted=-1;
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  int type=0;
  socklen_t typen=sizeof type;
  ret=syswrap(getsockopt(sockfd,SOL_SOCKET,SO_TYPE,&type,&typen));
  if (ret<0) goto done;
  if (type!=SOCK_STREAM) {ret=-LINUX_EOPNOTSUPP;goto done;}
  ret=syswrap(fcntl(sockfd,F_GETFL));
  if (ret<0) goto done;
  bool blocking=!(ret & O_NONBLOCK);
  if (blocking) {
    const char *opt=getenv("DARWIN_WSL_NATIVE_ACCEPT4_BLOCKING_EXPERIMENTAL");
    if (!opt || strcmp(opt,"1")) {ret=-LINUX_EOPNOTSUPP;goto done;}
    /* The only guest task owns the listener. Never toggle its OFD flags.
     * Drop the table lock while waiting for an external peer. */
    pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  }
  accepted=syswrap(accept(sockfd,addr_ptr?(struct sockaddr *)&storage:NULL,addr_ptr?&n:NULL));
  if (blocking) pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);
  if (accepted<0) {ret=accepted;if(dw_namedstream_029f684_enabled())fprintf(stderr,"WSL029F684C_ACCEPT host.accept4 rc=%d\n",ret);goto done;}
  ret=dw_native_accept4_setflags(accepted,flags);
  if (ret<0) goto done;
  ret=register_fd(accepted,!!(flags&LINUX_SOCK_CLOEXEC));
  if (ret<0){if(dw_namedstream_029f684_enabled())fprintf(stderr,"WSL029F684C_ACCEPT register4 rc=%d\n",ret);goto done;}
  ret=dw_namedstream_029f684_accept_locked(sockfd,accepted);
  if(ret<0){dw_close_registered_locked(accepted);accepted=-1;goto done;}
  if (addr_ptr) {
    ret=dw_address_output(&storage,n,addr_ptr,addrlen_ptr,capacity);
    if (ret<0) {dw_close_registered_locked(accepted);accepted=-1;goto done;}
  }
  dw_reg_accepted_locked(sockfd,accepted);
  wsl029b_tag_inet_locked(accepted,sockfd);
  ret=accepted;accepted=-1;
done:
  if (accepted>=0) close(accepted);
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return ret;
}
DEFINE_SYSCALL(accept4, int, sockfd, gaddr_t, addr_ptr, gaddr_t, addrlen_ptr, int, flags)
{
  if (dw_seq_guest_is(sockfd)) return dw_seq_named_accept4(sockfd,addr_ptr,addrlen_ptr,flags);
  const char *opt=getenv("DARWIN_WSL_NATIVE_ACCEPT4_EXPERIMENTAL");
  if (!opt || strcmp(opt,"1") || proc.nr_tasks!=1) return -LINUX_ENOSYS;
  return dw_native_accept4(sockfd,addr_ptr,addrlen_ptr,flags);
}

DEFINE_SYSCALL(bind, int, sockfd, gaddr_t, addr_ptr, int, addrlen)
{
  if (dw_seq_guest_is(sockfd)) return dw_seq_named_bind(sockfd,addr_ptr,addrlen);

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(sockfd))
    return -LINUX_EBADF;

  struct sockaddr_storage storage;
  socklen_t n;
  bool abstract;

  int ret = dw_address_input(
      addr_ptr, addrlen, true,
      &storage, &n, &abstract);

  if (ret < 0)
    return ret;


  if (abstract) {

    /*
     * Never reclaim paths from a namespace
     * created by a previous implementation.
     */

    const char *directory = dw_abs_directory();

    char version[256];

    struct stat st;

    if (!directory)
      return -LINUX_ENOSYS;

    int len = snprintf(
        version, sizeof version,
        "%s/lease-v1", directory);

    if (len < 0 ||
        (size_t)len >= sizeof version ||
        lstat(version, &st) < 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_uid != getuid() ||
        (st.st_mode & 077))
      return -LINUX_ENOSYS;

    const struct sockaddr_un *un =
        (const struct sockaddr_un *)&storage;

    return dw_abs_bind_lease(
        sockfd,
        (const struct sockaddr *)&storage,
        n, un->sun_path);
  }

  return syswrap(bind(
      sockfd,
      (struct sockaddr *)&storage, n));
}

DEFINE_SYSCALL(getsockname, int, sockfd, gaddr_t, addr_ptr, gaddr_t, addrlen_ptr)
{
  if (dw_seq_guest_is(sockfd)) return dw_seq_named_getname(sockfd,addr_ptr,addrlen_ptr,false);

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(sockfd))
    return -LINUX_EBADF;

  return dw_address_getname(
      sockfd, addr_ptr, addrlen_ptr, false);
}

DEFINE_SYSCALL(getpeername, int, sockfd, gaddr_t, addr_ptr, gaddr_t, addrlen_ptr)
{
  if (dw_seq_guest_is(sockfd)) return dw_seq_named_getname(sockfd,addr_ptr,addrlen_ptr,true);

  /* DARWIN_WSL_FD_BOUNDARY_019B6C2A */
  if (!dw_guest_fd_registered(sockfd))
    return -LINUX_EBADF;

  return dw_address_getname(
      sockfd, addr_ptr, addrlen_ptr, true);
}



/* DARWIN_WSL_PEERCRED_019B3B */

extern void wsl_cred_getowner(
    uint32_t *, uint32_t *);

extern int dw_peer_pair_locked(
    const int fds[2],
    const uint32_t cred[3]);





DEFINE_SYSCALL(socketpair, int, family, int, type, int, protocol, gaddr_t, usockvec_ptr)
{
  if (family==1 && (type & LINUX_SOCK_TYPE_MASK)==LINUX_SOCK_SEQPACKET) return dw_seq_guest_pair(type,protocol,usockvec_ptr);

  int fds[2];
  pthread_rwlock_wrlock(&proc.fileinfo.fdtable_lock);

  uint32_t snapshot[3];

  snapshot[0] = (uint32_t)getpid();

  wsl_cred_getowner(
      &snapshot[1], &snapshot[2]);

  int base_type = type &
      ~(LINUX_SOCK_NONBLOCK |
        LINUX_SOCK_CLOEXEC);

  bool capture =
      family == 1 &&
      (base_type == SOCK_STREAM ||
       base_type == SOCK_DGRAM);

  int ret = syswrap(socketpair(
        linux_to_darwin_sa_family(family),
        type & ~(LINUX_SOCK_NONBLOCK |
                 LINUX_SOCK_CLOEXEC),
        protocol,
        fds));
  if (ret < 0)
    goto err;
  
  /*
   * DARWIN_WSL_SOCKETPAIR_018C1
   *
   * Linux encodes creation flags in the
   * socket type. Darwin does not accept
   * those Linux-specific bit values.
   *
   * Configure both native sockets before
   * publishing them in the guest fdtable.
   */

  for (int i = 0; i < 2; i++) {

    if (type & LINUX_SOCK_NONBLOCK) {

      int flags = syswrap(
          fcntl(fds[i], F_GETFL));

      if (flags < 0) {

        ret = flags;
        goto setup_failed;
      }

      ret = syswrap(
          fcntl(
              fds[i], F_SETFL,
              flags | O_NONBLOCK));

      if (ret < 0)
        goto setup_failed;
    }

    if (type & LINUX_SOCK_CLOEXEC) {

      int flags = syswrap(
          fcntl(fds[i], F_GETFD));

      if (flags < 0) {

        ret = flags;
        goto setup_failed;
      }

      ret = syswrap(
          fcntl(
              fds[i], F_SETFD,
              flags | FD_CLOEXEC));

      if (ret < 0)
        goto setup_failed;
    }
  }

  ret = 0;

  int e = register_fd(fds[0], type & LINUX_SOCK_CLOEXEC);
  if (e < 0) {
    close(fds[0]);
    close(fds[1]);
    ret = e;
    goto err;
  }
  e = register_fd(fds[1], type & LINUX_SOCK_CLOEXEC);
  if (e < 0) {
    dw_close_registered_locked(fds[0]);
    close(fds[1]);
    ret = e;
    goto err;
  }

  if (capture) {

    ret = dw_peer_pair_locked(
        fds, snapshot);

    if (ret < 0) {

      dw_close_registered_locked(fds[0]);
      dw_close_registered_locked(fds[1]);

      goto err;
    }
  }

  if (family==1 && base_type==SOCK_STREAM) {
    ret=dw_bg_stream_track_029f682_locked(fds[0]);
    if(ret>=0)ret=dw_bg_stream_track_029f682_locked(fds[1]);
    if(ret<0){
      dw_close_registered_locked(fds[0]);
      dw_close_registered_locked(fds[1]);
      goto err;
    }
  }
  if (dw_copy_to_user(usockvec_ptr, fds, sizeof fds)) {
    dw_close_registered_locked(fds[0]);
    dw_close_registered_locked(fds[1]);
    ret = -LINUX_EFAULT;
    goto err;
  }


  goto err;

setup_failed:

  close(fds[0]);
  close(fds[1]);

err:
  pthread_rwlock_unlock(&proc.fileinfo.fdtable_lock);
  return ret;
}
