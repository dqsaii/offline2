#ifndef HTTPBLOCK_CONFIG_H
#define HTTPBLOCK_CONFIG_H

/* ===== KONFIGURASI ===== */

/* Port yang dianggap "web" dan diblok di level socket (TCP & UDP, jadi QUIC/HTTP3 di UDP 443 ikut mati) */
#define HB_BLOCKED_PORTS { 80, 443, 8080, 8443, 8000, 8008, 8888 }

/* 1 = localhost (127.x / ::1) tetap boleh */
#define HB_ALLOW_LOOPBACK 1

/* 1 = jaringan lokal/LAN (10.x, 172.16-31.x, 192.168.x, 169.254.x, fe80::, fc00::/7) tetap boleh */
#define HB_ALLOW_LAN 1

/* 1 = tulis log tiap ada yang diblok (lihat di Console.app / idevicesyslog) */
#define HB_LOG 1

#ifdef __cplusplus
extern "C" {
#endif
#include <sys/socket.h>
/* return 1 kalau tujuan ini harus diblok */
int hb_should_block(const struct sockaddr *sa, socklen_t len);
/* return 1 kalau host (hostname/IP literal) dianggap lokal & boleh lewat */
int hb_host_is_local(const char *host);
#ifdef __cplusplus
}
#endif

#endif
