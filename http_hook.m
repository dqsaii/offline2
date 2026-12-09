/* Layer 2: blok HTTP(S)/WS(S) di level Foundation + WebKit.
   - NSURLSession / NSURLConnection / Alamofire / AFNetworking -> NSURLProtocol
   - WKWebView (jalan di proses lain, nggak lewat connect() app) -> WKContentRuleList */
#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>
#import <objc/runtime.h>
#import "httpblock_config.h"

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

#pragma mark - NSURLProtocol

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

#pragma mark - WKWebView

static WKContentRuleList *gRules;
static NSHashTable<WKUserContentController *> *gPending;

static void hb_attach(WKUserContentController *ucc) {
  if (!ucc) return;
  if (gRules) [ucc addContentRuleList:gRules];
  else [gPending addObject:ucc];
}

static NSString *hb_rules_json(void) {
  /* block semua http(s)/ws(s), lalu pengecualian ignore-previous-rules buat localhost */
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

#pragma mark - init

static IMP hb_swap(Class c, SEL s, IMP n, BOOL meta) {
  Method m = meta ? class_getClassMethod(c, s) : class_getInstanceMethod(c, s);
  return m ? method_setImplementation(m, n) : NULL;
}

__attribute__((constructor))
static void hb_init(void) {
  @autoreleasepool {
    NSLog(@"[httpblock] aktif: HTTP/HTTPS diblok, koneksi lain jalan normal");

    [NSURLProtocol registerClass:[HBBlockProtocol class]]; /* sharedSession + NSURLConnection */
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
