/* Layer 1: hook socket level. Blok koneksi ke port web (80/443/dst), selain itu lolos. */
#include "httpblock_config.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#if HB_LOG
#include <syslog.h>
#endif

#ifdef __APPLE__
#define DYLD_INTERPOSE(_replacement, _replacee) \
  __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
  _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = \
  { (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };
#endif

static int port_blocked(int p) {
  static const int ports[] = HB_BLOCKED_PORTS;
  for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++)
    if (ports[i] == p) return 1;
  return 0;
}

/* a = 4 byte IPv4 network order */
static int v4_allowed(const uint8_t *a) {
#if HB_ALLOW_LOOPBACK
  if (a[0] == 127) return 1;
#endif
#if HB_ALLOW_LAN
  if (a[0] == 10) return 1;
  if (a[0] == 172 && a[1] >= 16 && a[1] <= 31) return 1;
  if (a[0] == 192 && a[1] == 168) return 1;
  if (a[0] == 169 && a[1] == 254) return 1;
#endif
  return 0;
}

static int v6_allowed(const struct in6_addr *a) {
  const uint8_t *b = a->s6_addr;
  /* ::ffff:a.b.c.d */
  int mapped = 1;
  for (int i = 0; i < 10; i++) if (b[i]) mapped = 0;
  if (mapped && b[10] == 0xff && b[11] == 0xff) return v4_allowed(b + 12);
#if HB_ALLOW_LOOPBACK
  if (IN6_IS_ADDR_LOOPBACK(a)) return 1;
#endif
#if HB_ALLOW_LAN
  if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return 1; /* fe80::/10 */
  if ((b[0] & 0xfe) == 0xfc) return 1;                 /* fc00::/7  */
#endif
  return 0;
}

int hb_should_block(const struct sockaddr *sa, socklen_t len) {
  if (!sa) return 0;
  if (sa->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *s = (const struct sockaddr_in *)sa;
    if (!port_blocked(ntohs(s->sin_port))) return 0;
    return !v4_allowed((const uint8_t *)&s->sin_addr);
  }
  if (sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)sa;
    if (!port_blocked(ntohs(s->sin6_port))) return 0;
    return !v6_allowed(&s->sin6_addr);
  }
  return 0; /* AF_UNIX dll: lolos */
}

int hb_host_is_local(const char *host) {
  if (!host) return 0;
#if HB_ALLOW_LOOPBACK
  if (!strcasecmp(host, "localhost")) return 1;
#endif
  struct in_addr a4; struct in6_addr a6;
  if (inet_pton(AF_INET, host, &a4) == 1) return v4_allowed((const uint8_t *)&a4);
  if (inet_pton(AF_INET6, host, &a6) == 1) return v6_allowed(&a6);
  return 0;
}

#ifdef __APPLE__
static void hb_log(const char *what, const struct sockaddr *sa) {
#if HB_LOG
  char ip[64] = "?"; int port = 0;
  if (sa->sa_family == AF_INET) {
    const struct sockaddr_in *s = (const struct sockaddr_in *)sa;
    inet_ntop(AF_INET, &s->sin_addr, ip, sizeof ip); port = ntohs(s->sin_port);
  } else if (sa->sa_family == AF_INET6) {
    const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)sa;
    inet_ntop(AF_INET6, &s->sin6_addr, ip, sizeof ip); port = ntohs(s->sin6_port);
  }
  syslog(LOG_NOTICE, "[httpblock] %s diblok -> %s:%d", what, ip, port);
#endif
}

#define BLOCK_IF(sa, len, what) \
  if (hb_should_block((sa), (len))) { hb_log(what, (sa)); errno = ENETUNREACH; return -1; }

static int my_connect(int s, const struct sockaddr *a, socklen_t l) {
  BLOCK_IF(a, l, "connect");
  return connect(s, a, l);
}

static int my_connectx(int s, const sa_endpoints_t *ep, sae_associd_t aid, unsigned int fl,
                       const struct iovec *iov, unsigned int iovcnt, size_t *len, sae_connid_t *cid) {
  if (ep) BLOCK_IF(ep->sae_dstaddr, ep->sae_dstaddrlen, "connectx");
  return connectx(s, ep, aid, fl, iov, iovcnt, len, cid);
}

static ssize_t my_sendto(int s, const void *buf, size_t n, int fl, const struct sockaddr *to, socklen_t tl) {
  BLOCK_IF(to, tl, "sendto");
  return sendto(s, buf, n, fl, to, tl);
}

static ssize_t my_sendmsg(int s, const struct msghdr *m, int fl) {
  if (m && m->msg_name) BLOCK_IF((const struct sockaddr *)m->msg_name, m->msg_namelen, "sendmsg");
  return sendmsg(s, m, fl);
}

DYLD_INTERPOSE(my_connect, connect)
DYLD_INTERPOSE(my_connectx, connectx)
DYLD_INTERPOSE(my_sendto, sendto)
DYLD_INTERPOSE(my_sendmsg, sendmsg)
#endif
