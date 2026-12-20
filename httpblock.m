/*
 * httpblock.dylib  (satu file, semua fitur di sini)
 *
 *  1. Blok koneksi web (port 80/443/dst, UDP 443/QUIC) di level socket
 *  2. Blok http(s)/ws(s) di NSURLSession/NSURLConnection dan WKWebView
 *  3. Popup watermark sekali pas app dibuka
 *
 * Koneksi non-web (DNS, TCP/UDP port lain, localhost, LAN) tetap jalan normal.
 */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <WebKit/WebKit.h>
#import <objc/runtime.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ======================= KONFIGURASI ======================= */

/* Port yang dianggap "web" (TCP & UDP) */
#define HB_BLOCKED_PORTS { 80, 443, 8080, 8443, 8000, 8008, 8888 }

#define HB_ALLOW_LOOPBACK 1   /* 1 = localhost tetap boleh */
#define HB_ALLOW_LAN      1   /* 1 = 10.x, 172.16-31.x, 192.168.x, 169.254.x, fe80::, fc00::/7 tetap boleh */
#define HB_LOG            1   /* 1 = log tiap yang diblok (Console.app / idevicesyslog) */

#define HB_WATERMARK                  1    /* 1 = popup watermark nyala */
#define HB_WATERMARK_ONCE_PER_INSTALL 0    /* 1 = cuma sekali per install, 0 = tiap app dibuka */
#define HB_WM_TITLE   "Activated by dqsai"
#define HB_WM_MESSAGE "Tiktok : @fkjealousee"
#define HB_WM_DELAY   2.0                  /* detik, tunggu UI app siap */

/* ================= LAYER 1: SOCKET (C) ================= */
/* ==== BEGIN C CORE ==== */

#define DYLD_INTERPOSE(_replacement, _replacee) \
  __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
  _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = \
  { (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };

static int hb_port_blocked(int p) {
  static const int ports[] = HB_BLOCKED_PORTS;
  for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++)
    if (ports[i] == p) return 1;
  return 0;
}

static int hb_v4_allowed(const uint8_t *a) {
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

static int hb_v6_allowed(const struct in6_addr *a) {
  const uint8_t *b = a->s6_addr;
  int mapped = 1;
  for (int i = 0; i < 10; i++) if (b[i]) mapped = 0;
  if (mapped && b[10] == 0xff && b[11] == 0xff) return hb_v4_allowed(b + 12);
#if HB_ALLOW_LOOPBACK
  if (IN6_IS_ADDR_LOOPBACK(a)) return 1;
#endif
#if HB_ALLOW_LAN
  if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return 1;
  if ((b[0] & 0xfe) == 0xfc) return 1;
#endif
  return 0;
}

int hb_should_block(const struct sockaddr *sa, socklen_t len) {
  if (!sa) return 0;
  if (sa->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *s = (const struct sockaddr_in *)sa;
    if (!hb_port_blocked(ntohs(s->sin_port))) return 0;
    return !hb_v4_allowed((const uint8_t *)&s->sin_addr);
  }
  if (sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)sa;
    if (!hb_port_blocked(ntohs(s->sin6_port))) return 0;
    return !hb_v6_allowed(&s->sin6_addr);
  }
  return 0;
}

int hb_host_is_local(const char *host) {
  if (!host) return 0;
#if HB_ALLOW_LOOPBACK
  if (!strcasecmp(host, "localhost")) return 1;
#endif
  struct in_addr a4; struct in6_addr a6;
  if (inet_pton(AF_INET, host, &a4) == 1) return hb_v4_allowed((const uint8_t *)&a4);
  if (inet_pton(AF_INET6, host, &a6) == 1) return hb_v6_allowed(&a6);
  return 0;
}
/* ==== END C CORE ==== */

static void hb_sock_log(const char *what, const struct sockaddr *sa) {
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

#define HB_BLOCK_IF(sa, len, what) \
  if (hb_should_block((sa), (len))) { hb_sock_log(what, (sa)); errno = ENETUNREACH; return -1; }

static int my_connect(int s, const struct sockaddr *a, socklen_t l) {
  HB_BLOCK_IF(a, l, "connect");
  return connect(s, a, l);
}

static int my_connectx(int s, const sa_endpoints_t *ep, sae_associd_t aid, unsigned int fl,
                       const struct iovec *iov, unsigned int iovcnt, size_t *len, sae_connid_t *cid) {
  if (ep) HB_BLOCK_IF(ep->sae_dstaddr, ep->sae_dstaddrlen, "connectx");
  return connectx(s, ep, aid, fl, iov, iovcnt, len, cid);
}

static ssize_t my_sendto(int s, const void *buf, size_t n, int fl, const struct sockaddr *to, socklen_t tl) {
  HB_BLOCK_IF(to, tl, "sendto");
  return sendto(s, buf, n, fl, to, tl);
}

static ssize_t my_sendmsg(int s, const struct msghdr *m, int fl) {
  if (m && m->msg_name) HB_BLOCK_IF((const struct sockaddr *)m->msg_name, m->msg_namelen, "sendmsg");
  return sendmsg(s, m, fl);
}

DYLD_INTERPOSE(my_connect, connect)
DYLD_INTERPOSE(my_connectx, connectx)
DYLD_INTERPOSE(my_sendto, sendto)
DYLD_INTERPOSE(my_sendmsg, sendmsg)

/* ============ LAYER 2: FOUNDATION + WEBKIT ============ */

static BOOL hb_url_blocked(NSURL *url) {
  NSString *scheme = url.scheme.lowercaseString;
  if (!scheme) return NO;
  if (![@[@"http", @"https", @"ws", @"wss"] containsObject:scheme]) return NO;
  NSString *host = url.host;
  if (host && hb_host_is_local(host.UTF8String)) return NO;
  return YES;
}

static void hb_log(NSString *what, NSURL *url) {
#if HB_LOG
  NSLog(@"[httpblock] %@ diblok -> %@", what, url.absoluteString);
#endif
}

@interface HBBlockProtocol : NSURLProtocol
@end

@implementation HBBlockProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request { return hb_url_blocked(request.URL); }
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)startLoading {
  hb_log(@"NSURLSession", self.request.URL);
  NSError *err = [NSError errorWithDomain:NSURLErrorDomain
                                     code:NSURLErrorNotConnectedToInternet
                                 userInfo:@{NSLocalizedDescriptionKey: @"The Internet connection appears to be offline.",
                                            NSURLErrorFailingURLErrorKey: self.request.URL}];
  [self.client URLProtocol:self didFailWithError:err];
}
- (void)stopLoading {}
@end

static NSURLSessionConfiguration *hb_patch(NSURLSessionConfiguration *cfg) {
  if (!cfg) return cfg;
  NSURLSessionConfiguration *c = [cfg copy];
  NSMutableArray *classes = [NSMutableArray arrayWithObject:[HBBlockProtocol class]];
  for (Class k in c.protocolClasses) if (k != [HBBlockProtocol class]) [classes addObject:k];
  c.protocolClasses = classes;
  return c;
}

static id (*orig_sess1)(id, SEL, NSURLSessionConfiguration *);
static id hb_sess1(id self, SEL _cmd, NSURLSessionConfiguration *c) {
  return orig_sess1(self, _cmd, hb_patch(c));
}
static id (*orig_sess3)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *);
static id hb_sess3(id self, SEL _cmd, NSURLSessionConfiguration *c, id d, NSOperationQueue *q) {
  return orig_sess3(self, _cmd, hb_patch(c), d, q);
}

static WKContentRuleList *gRules;
static NSHashTable<WKUserContentController *> *gPending;

static void hb_attach(WKUserContentController *ucc) {
  if (!ucc) return;
  if (gRules) [ucc addContentRuleList:gRules];
  else [gPending addObject:ucc];
}

static NSString *hb_rules_json(void) {
  NSMutableArray *r = [NSMutableArray array];
  for (NSString *p in @[@"^https?://", @"^wss?://"])
    [r addObject:@{@"trigger": @{@"url-filter": p}, @"action": @{@"type": @"block"}}];
#if HB_ALLOW_LOOPBACK
  for (NSString *p in @[@"^https?://localhost[:/]", @"^https?://127\\.0\\.0\\.1[:/]",
                        @"^wss?://localhost[:/]", @"^wss?://127\\.0\\.0\\.1[:/]"])
    [r addObject:@{@"trigger": @{@"url-filter": p}, @"action": @{@"type": @"ignore-previous-rules"}}];
#endif
  NSData *d = [NSJSONSerialization dataWithJSONObject:r options:0 error:nil];
  return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

static id (*orig_wkinit)(id, SEL, CGRect, WKWebViewConfiguration *);
static id hb_wkinit(id self, SEL _cmd, CGRect f, WKWebViewConfiguration *cfg) {
  hb_attach(cfg.userContentController);
  return orig_wkinit(self, _cmd, f, cfg);
}

static WKNavigation *(*orig_wkload)(id, SEL, NSURLRequest *);
static WKNavigation *hb_wkload(id self, SEL _cmd, NSURLRequest *req) {
  if (hb_url_blocked(req.URL)) { hb_log(@"WKWebView", req.URL); return nil; }
  return orig_wkload(self, _cmd, req);
}

static IMP hb_swap(Class c, SEL s, IMP n, BOOL meta) {
  Method m = meta ? class_getClassMethod(c, s) : class_getInstanceMethod(c, s);
  return m ? method_setImplementation(m, n) : NULL;
}

/* ================= LAYER 3: POPUP WATERMARK ================= */

#if HB_WATERMARK
static BOOL gShown = NO;

static UIWindow *hb_find_window(void) {
  UIApplication *app = [UIApplication sharedApplication];
  for (UIScene *s in app.connectedScenes) {
    if (![s isKindOfClass:[UIWindowScene class]]) continue;
    if (s.activationState != UISceneActivationStateForegroundActive) continue;
    UIWindowScene *ws = (UIWindowScene *)s;
    for (UIWindow *w in ws.windows) if (w.isKeyWindow) return w;
    if (ws.windows.firstObject) return ws.windows.firstObject;
  }
  return nil;
}

static UIViewController *hb_top(UIViewController *vc) {
  while (vc) {
    if (vc.presentedViewController) vc = vc.presentedViewController;
    else if ([vc isKindOfClass:[UINavigationController class]] && ((UINavigationController *)vc).visibleViewController)
      vc = ((UINavigationController *)vc).visibleViewController;
    else if ([vc isKindOfClass:[UITabBarController class]] && ((UITabBarController *)vc).selectedViewController)
      vc = ((UITabBarController *)vc).selectedViewController;
    else break;
  }
  return vc;
}

static void hb_try_show(int attempt) {
  if (gShown) return;
  UIViewController *root = hb_find_window().rootViewController;
  if (!root) {
    if (attempt < 15)
      dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                     dispatch_get_main_queue(), ^{ hb_try_show(attempt + 1); });
    return;
  }
  gShown = YES;
  UIAlertController *a = [UIAlertController alertControllerWithTitle:@HB_WM_TITLE
                                                             message:@HB_WM_MESSAGE
                                                      preferredStyle:UIAlertControllerStyleAlert];
  [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
  [hb_top(root) presentViewController:a animated:YES completion:nil];
#if HB_WATERMARK_ONCE_PER_INSTALL
  [[NSUserDefaults standardUserDefaults] setBool:YES forKey:@"httpblock.wm.shown"];
#endif
}

static void hb_watermark_init(void) {
#if HB_WATERMARK_ONCE_PER_INSTALL
  if ([[NSUserDefaults standardUserDefaults] boolForKey:@"httpblock.wm.shown"]) return;
#endif
  [[NSNotificationCenter defaultCenter]
      addObserverForName:UIApplicationDidBecomeActiveNotification
                  object:nil
                   queue:[NSOperationQueue mainQueue]
              usingBlock:^(NSNotification *n) {
    if (gShown) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(HB_WM_DELAY * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ hb_try_show(0); });
  }];
}
#else
static void hb_watermark_init(void) {}
#endif

/* ========================= INIT ========================= */

__attribute__((constructor))
static void hb_init(void) {
  @autoreleasepool {
    NSLog(@"[httpblock] aktif: HTTP/HTTPS diblok, koneksi lain jalan normal");
    hb_watermark_init();

    [NSURLProtocol registerClass:[HBBlockProtocol class]];
    orig_sess1 = (void *)hb_swap([NSURLSession class], @selector(sessionWithConfiguration:),
                                 (IMP)hb_sess1, YES);
    orig_sess3 = (void *)hb_swap([NSURLSession class], @selector(sessionWithConfiguration:delegate:delegateQueue:),
                                 (IMP)hb_sess3, YES);

    gPending = [NSHashTable weakObjectsHashTable];
    orig_wkinit = (void *)hb_swap([WKWebView class], @selector(initWithFrame:configuration:),
                                  (IMP)hb_wkinit, NO);
    orig_wkload = (void *)hb_swap([WKWebView class], @selector(loadRequest:),
                                  (IMP)hb_wkload, NO);

    dispatch_async(dispatch_get_main_queue(), ^{
      [[WKContentRuleListStore defaultStore]
          compileContentRuleListForIdentifier:@"httpblock"
                       encodedContentRuleList:hb_rules_json()
                            completionHandler:^(WKContentRuleList *list, NSError *err) {
        if (!list) { NSLog(@"[httpblock] gagal compile rules WKWebView: %@", err); return; }
        gRules = list;
        for (WKUserContentController *u in gPending.allObjects) [u addContentRuleList:list];
        [gPending removeAllObjects];
      }];
    });
  }
}
