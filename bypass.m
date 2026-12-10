#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <execinfo.h>

// ==========================================
// 1. Noise Filter & Caller Inspector
// ==========================================
static void *g_self_image_base = NULL;

static bool is_ignored_library(const char *fname) {
    if (!fname) return true;
    const char *ignored[] = {
        "libsystem", "CoreFoundation", "Foundation", "UIKit", "CFNetwork",
        "Security", "libobjc", "libdispatch", "dyld", "GraphicsServices",
        "QuartzCore", "CoreGraphics", "WebKit", "JavaScriptCore",
        "ShadowTrackerExtra", "anogs", "crosCurl", "AntiVPN",
        "AdjustSdk", "AdjustSigSdk", "Firebase", "GCloud", "CrashSight",
        "TDataMaster", "Midas", "APM", "Beacon", "Bugly"
    };
    size_t count = sizeof(ignored) / sizeof(ignored[0]);
    for (size_t i = 0; i < count; i++) {
        if (strcasestr(fname, ignored[i]) != NULL) return true;
    }
    return false;
}

static bool is_noise_url(NSString *urlStr) {
    if (!urlStr || urlStr.length == 0) return true;
    NSString *lower = urlStr.lowercaseString;
    const char *noiseDomains[] = {
        "127.0.0.1", "localhost", "adjust.com", "adjust.io", "adjust.net.in",
        "googleapis.com", "firebase", "crashlytics", "gcloud", "tencent",
        "qq.com", "apple.com", "facebook.com", "wetest.net", "myqcloud.com",
        "proximabeta.com", "onezapp.com", "igamecj.com", "gjacky.com", "listdl.com"
    };
    size_t count = sizeof(noiseDomains) / sizeof(noiseDomains[0]);
    for (size_t i = 0; i < count; i++) {
        NSString *dom = [NSString stringWithUTF8String:noiseDomains[i]];
        if ([lower containsString:dom]) return true;
    }
    return false;
}

static NSString *capture_mod_caller(void) {
    void *callstack[16];
    int frames = backtrace(callstack, 16);
    NSMutableString *trace = [NSMutableString string];
    for (int i = 2; i < frames; i++) {
        Dl_info info;
        if (dladdr(callstack[i], &info) && info.dli_fname) {
            if (g_self_image_base && info.dli_fbase == g_self_image_base) continue;
            const char *fname = strrchr(info.dli_fname, '/');
            fname = fname ? fname + 1 : info.dli_fname;
            if (is_ignored_library(fname)) continue;
            uintptr_t offset = (uintptr_t)callstack[i] - (uintptr_t)info.dli_fbase;
            [trace appendFormat:@"  -> %s + 0x%lx\n", fname, (unsigned long)offset];
        }
    }
    return trace;
}

// ==========================================
// 2. Top-Most Passthrough Console & File Logger
// ==========================================
@interface RadarPassthroughWindow : UIWindow
@end

@implementation RadarPassthroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hitView = [super hitTest:point withEvent:event];
    if (hitView == self || hitView == self.rootViewController.view) {
        return nil;
    }
    return hitView;
}
@end

@interface StealthConsoleManager : NSObject
@property (nonatomic, strong) RadarPassthroughWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, strong) NSTimer *topGuardTimer;
+ (instancetype)shared;
- (void)log:(NSString *)msg autoCopy:(BOOL)autoCopy;
@end

@implementation StealthConsoleManager

+ (instancetype)shared {
    static StealthConsoleManager *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[StealthConsoleManager alloc] init];
    });
    return inst;
}

- (NSString *)logFilePath {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    return [docsDir stringByAppendingPathComponent:@"passive_radar_log.txt"];
}

- (void)appendToFile:(NSString *)line {
    @try {
        NSString *path = [self logFilePath];
        NSData *data = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
        if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
            [data writeToFile:path atomically:YES];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
            [fh seekToEndOfFile];
            [fh writeData:data];
            [fh closeFile];
        }
    } @catch (NSException *e) {}
}

- (void)setupUI {
    if (self.consoleWindow) return;

    UIWindowScene *activeScene = nil;
    UIWindowScene *fallbackScene = nil;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            fallbackScene = (UIWindowScene *)scene;
            if (scene.activationState == UISceneActivationStateForegroundActive) {
                activeScene = (UIWindowScene *)scene;
                break;
            }
        }
    }
    UIWindowScene *targetScene = activeScene ?: fallbackScene;

    CGRect screenBounds = [UIScreen mainScreen].bounds;
    if (targetScene) {
        self.consoleWindow = [[RadarPassthroughWindow alloc] initWithWindowScene:targetScene];
        self.consoleWindow.frame = screenBounds;
    } else {
        self.consoleWindow = [[RadarPassthroughWindow alloc] initWithFrame:screenBounds];
    }

    self.consoleWindow.windowLevel = 10000000.0;
    self.consoleWindow.backgroundColor = [UIColor clearColor];
    self.consoleWindow.userInteractionEnabled = YES;

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.consoleWindow.rootViewController = vc;

    UIColor *accentCyan = [UIColor colorWithRed:0.0 green:0.95 blue:1.0 alpha:1.0];

    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.toggleBtn.frame = CGRectMake(16, 42, 115, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"PASSIVE [ON]" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    [self.toggleBtn addTarget:self action:@selector(toggleConsole) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    [self.toggleBtn addGestureRecognizer:pan];

    CGFloat w = MIN(screenBounds.size.width - 32, 460);
    CGFloat h = 210;
    self.containerView = [[UIView alloc] initWithFrame:CGRectMake(16, 78, w, h)];
    self.containerView.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.06 alpha:0.97];
    self.containerView.layer.cornerRadius = 10;
    self.containerView.layer.borderWidth = 1.5;
    self.containerView.layer.borderColor = accentCyan.CGColor;
    self.containerView.hidden = NO;
    self.isExpanded = YES;

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    copyBtn.frame = CGRectMake(w - 115, 6, 52, 24);
    copyBtn.backgroundColor = [UIColor systemGreenColor];
    copyBtn.layer.cornerRadius = 5;
    [copyBtn setTitle:@"Copy" forState:UIControlStateNormal];
    [copyBtn setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
    copyBtn.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
    [copyBtn addTarget:self action:@selector(copyLogs) forControlEvents:UIControlEventTouchUpInside];

    UIButton *clearBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    clearBtn.frame = CGRectMake(w - 58, 6, 50, 24);
    clearBtn.backgroundColor = [UIColor systemRedColor];
    clearBtn.layer.cornerRadius = 5;
    [clearBtn setTitle:@"Clear" forState:UIControlStateNormal];
    clearBtn.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
    [clearBtn addTarget:self action:@selector(clearLogs) forControlEvents:UIControlEventTouchUpInside];

    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 6, w - 130, 24)];
    titleLbl.text = @"ZERO-TOUCH MOD RADAR";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Zero-Touch Mode Active (Memory Untouched).\n";

    [self.containerView addSubview:titleLbl];
    [self.containerView addSubview:copyBtn];
    [self.containerView addSubview:clearBtn];
    [self.containerView addSubview:self.logView];

    [vc.view addSubview:self.toggleBtn];
    [vc.view addSubview:self.containerView];
    self.consoleWindow.hidden = NO;

    self.topGuardTimer = [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        if (self.consoleWindow) {
            self.consoleWindow.windowLevel = 10000000.0;
            self.consoleWindow.hidden = NO;
            [self.consoleWindow.rootViewController.view bringSubviewToFront:self.containerView];
            [self.consoleWindow.rootViewController.view bringSubviewToFront:self.toggleBtn];
        }
    }];
}

- (void)toggleConsole {
    self.isExpanded = !self.isExpanded;
    self.containerView.hidden = !self.isExpanded;
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    CGPoint translation = [pan translationInView:self.consoleWindow];
    self.toggleBtn.center = CGPointMake(self.toggleBtn.center.x + translation.x, self.toggleBtn.center.y + translation.y);
    self.containerView.frame = CGRectMake(self.toggleBtn.frame.origin.x, CGRectGetMaxY(self.toggleBtn.frame) + 5,
                                          self.containerView.frame.size.width, self.containerView.frame.size.height);
    [pan setTranslation:CGPointZero inView:self.consoleWindow];
}

- (void)copyLogs {
    [UIPasteboard generalPasteboard].string = self.logView.text ?: @"";
    [self log:@"[+] Copied to Clipboard!" autoCopy:NO];
}

- (void)clearLogs {
    self.logView.text = @"";
}

- (void)log:(NSString *)msg autoCopy:(BOOL)autoCopy {
    if (!msg) return;
    [self appendToFile:msg];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!self.consoleWindow) [self setupUI];
        NSString *current = self.logView.text ?: @"";
        if (current.length > 10000) {
            current = [current substringFromIndex:current.length - 5000];
        }
        self.logView.text = [current stringByAppendingFormat:@"%@\n", msg];
        if (autoCopy) {
            [UIPasteboard generalPasteboard].string = self.logView.text;
        }
        if (self.logView.text.length > 0) {
            NSRange bottom = NSMakeRange(self.logView.text.length - 1, 1);
            [self.logView scrollRangeToVisible:bottom];
        }
    });
}

@end

// ==========================================
// 3. Passive URLProtocol Sniffer (Zero Interference)
// ==========================================
@interface PassiveRadarURLProtocol : NSURLProtocol
@end

@implementation PassiveRadarURLProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    NSString *urlStr = request.URL.absoluteString ?: @"";
    if (!is_noise_url(urlStr)) {
        NSString *method = request.HTTPMethod ?: @"GET";
        NSString *bodyStr = request.HTTPBody ? [[NSString alloc] initWithData:request.HTTPBody encoding:NSUTF8StringEncoding] : @"";
        NSDictionary *headers = request.allHTTPHeaderFields ?: @{};
        NSString *trace = capture_mod_caller();
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[MOD REQ %@] %@\nHeaders: %@\nBody: %@\n%@",
                                             method, urlStr, headers, bodyStr ?: @"", trace] autoCopy:YES];
    }
    // Always return NO so iOS executes the request completely untouched
    return NO;
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

@end

// ==========================================
// 4. Objective-C Passive Observers (Links, WebView, JSON)
// ==========================================
@implementation UIApplication (PassiveLinkRadar)
+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class cls = [UIApplication class];
        Method m1 = class_getInstanceMethod(cls, @selector(openURL:options:completionHandler:));
        Method s1 = class_getInstanceMethod(cls, @selector(radar_openURL:options:completionHandler:));
        if (m1 && s1) method_exchangeImplementations(m1, s1);
    });
}

- (void)radar_openURL:(NSURL *)url options:(NSDictionary<UIApplicationOpenExternalURLOptionsKey,id> *)options completionHandler:(void (^)(BOOL))completion {
    NSString *urlStr = url.absoluteString ?: @"";
    if (urlStr.length > 0) {
        NSString *trace = capture_mod_caller();
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[OPEN EXTERNAL URL] %@\n%@", urlStr, trace] autoCopy:YES];
    }
    [self radar_openURL:url options:options completionHandler:completion];
}
@end

@implementation NSJSONSerialization (PassiveJSONRadar)
+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class cls = object_getClass([NSJSONSerialization class]);
        Method m1 = class_getClassMethod(cls, @selector(JSONObjectWithData:options:error:));
        Method s1 = class_getClassMethod(cls, @selector(radar_JSONObjectWithData:options:error:));
        if (m1 && s1) method_exchangeImplementations(m1, s1);
    });
}

+ (id)radar_JSONObjectWithData:(NSData *)data options:(NSJSONReadingOptions)opt error:(NSError **)error {
    id res = [self radar_JSONObjectWithData:data options:opt error:error];
    if (data && data.length > 0 && data.length < 4096) {
        NSString *trace = capture_mod_caller();
        if (trace.length > 0) {
            NSString *raw = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (raw && !is_noise_url(raw)) {
                [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[MOD JSON]\n%@\n%@", raw, trace] autoCopy:YES];
            }
        }
    }
    return res;
}
@end

static id (*orig_wk_loadRequest)(id self, SEL _cmd, NSURLRequest *request);
static id hooked_wk_loadRequest(id self, SEL _cmd, NSURLRequest *request) {
    NSString *urlStr = request.URL.absoluteString ?: @"";
    if (!is_noise_url(urlStr)) {
        NSString *trace = capture_mod_caller();
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[WEBVIEW URL] %@\n%@", urlStr, trace] autoCopy:YES];
    }
    return orig_wk_loadRequest ? orig_wk_loadRequest(self, _cmd, request) : nil;
}

// ==========================================
// 5. Entry Point
// ==========================================
__attribute__((constructor))
static void init_passive_radar(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Dl_info selfInfo;
        if (dladdr((void *)init_passive_radar, &selfInfo)) {
            g_self_image_base = selfInfo.dli_fbase;
        }

        [NSURLProtocol registerClass:[PassiveRadarURLProtocol class]];

        Class wkCls = NSClassFromString(@"WKWebView");
        if (wkCls) {
            Method m = class_getInstanceMethod(wkCls, NSSelectorFromString(@"loadRequest:"));
            if (m) {
                orig_wk_loadRequest = (id (*)(id, SEL, NSURLRequest *))method_getImplementation(m);
                method_setImplementation(m, (IMP)hooked_wk_loadRequest);
            }
        }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[StealthConsoleManager shared] setupUI];

            // List custom injected dylibs inside the app bundle
            NSMutableString *dylibsLog = [NSMutableString stringWithString:@"[*] Injected Frameworks:\n"];
            uint32_t count = _dyld_image_count();
            for (uint32_t i = 0; i < count; i++) {
                const char *name = _dyld_get_image_name(i);
                if (name && strstr(name, ".app/Frameworks/") != NULL) {
                    const char *shortName = strrchr(name, '/');
                    [dylibsLog appendFormat:@"  - %s\n", shortName ? shortName + 1 : name];
                }
            }
            [[StealthConsoleManager shared] log:dylibsLog autoCopy:YES];
        });
    });
}
