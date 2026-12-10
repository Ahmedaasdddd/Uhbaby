#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/getsect.h>
#import <dlfcn.h>

// ==========================================
// 1. Top-Most Passthrough Console & File Dumper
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

@interface PureScannerConsole : NSObject
@property (nonatomic, strong) RadarPassthroughWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, strong) NSTimer *topGuardTimer;
+ (instancetype)shared;
- (void)setupUI;
- (void)displayText:(NSString *)text;
@end

@implementation PureScannerConsole

+ (instancetype)shared {
    static PureScannerConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[PureScannerConsole alloc] init];
    });
    return inst;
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
    [self.toggleBtn setTitle:@"DUMP [CLEAN]" forState:UIControlStateNormal];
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
    [clearBtn setTitle:@"Hide" forState:UIControlStateNormal];
    [clearBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    clearBtn.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
    [clearBtn addTarget:self action:@selector(toggleConsole) forControlEvents:UIControlEventTouchUpInside];

    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 6, w - 130, 24)];
    titleLbl.text = @"CheckNewDylib EXTRACTOR (0 HOOKS)";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Scanning CheckNewDylib...\n";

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
}

- (void)displayText:(NSString *)text {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!self.consoleWindow) [self setupUI];
        self.logView.text = text;
        [UIPasteboard generalPasteboard].string = text;
    });
}

@end

// ==========================================
// 2. Read-Only Mach-O String Extractor
// ==========================================
static BOOL is_interesting_string(NSString *s) {
    if (s.length < 4 || s.length > 500) return NO;
    NSString *lower = s.lowercaseString;
    NSArray *keywords = @[
        @"http", @"://", @".php", @".json", @".html", @".mobileconfig",
        @"api", @"key", @"udid", @"uuid", @"hwid", @"token", @"auth",
        @"login", @"verify", @"check", @"vpn", @"proxy", @"utun",
        @"dylib", @"substrate", @"hook", @"fishhook", @"inject",
        @"admin", @"server", @"url", @"post", @"get", @"status",
        @"expire", @"device", @"serial", @"profile", @"cert", @"ssl"
    ];
    for (NSString *kw in keywords) {
        if ([lower containsString:kw]) return YES;
    }
    return NO;
}

static void scan_target_dylib(void) {
    NSMutableString *allStringsDump = [NSMutableString string];
    NSMutableString *filteredHighlights = [NSMutableString string];
    BOOL found = NO;

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (strcasestr(name, "CheckNewDylib") != NULL) {
            found = YES;
            const struct mach_header *hdr = _dyld_get_image_header(i);
            if (!hdr || hdr->magic != MH_MAGIC_64) continue;

            [allStringsDump appendFormat:@"=== Target: %s ===\n\n", name];
            [filteredHighlights appendFormat:@"[+] Found: CheckNewDylib\n"];

            unsigned long sectSize = 0;
            uint8_t *sectData = getsectiondata((const struct mach_header_64 *)hdr, "__TEXT", "__cstring", &sectSize);
            if (sectData && sectSize > 0) {
                const char *ptr = (const char *)sectData;
                const char *end = ptr + sectSize;
                while (ptr < end) {
                    size_t len = strnlen(ptr, end - ptr);
                    if (len > 0) {
                        NSString *str = [[NSString alloc] initWithBytes:ptr length:len encoding:NSUTF8StringEncoding];
                        if (str) {
                            [allStringsDump appendFormat:@"%@\n", str];
                            if (is_interesting_string(str)) {
                                [filteredHighlights appendFormat:@"  * %@\n", str];
                            }
                        }
                    }
                    ptr += len + 1;
                }
            }
            break;
        }
    }

    if (!found) {
        [filteredHighlights appendString:@"[-] CheckNewDylib not loaded yet.\n"];
    }

    // Save complete dump to Documents/checknew_dump.txt
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *dumpPath = [docsDir stringByAppendingPathComponent:@"checknew_dump.txt"];
    [allStringsDump writeToFile:dumpPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[PureScannerConsole shared] displayText:filteredHighlights];
}

// ==========================================
// 3. Entry Point (0 Function Hooks)
// ==========================================
__attribute__((constructor))
static void init_pure_scanner(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[PureScannerConsole shared] setupUI];
            scan_target_dylib();
        });
    });
}
