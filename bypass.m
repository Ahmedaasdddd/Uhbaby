#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/getsect.h>
#import <dlfcn.h>

// ==========================================
// 1. Top-Most Passthrough Console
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

@interface TargetLocatorConsole : NSObject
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

static void run_target_locator(void);

@implementation TargetLocatorConsole

+ (instancetype)shared {
    static TargetLocatorConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[TargetLocatorConsole alloc] init];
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
    self.toggleBtn.frame = CGRectMake(16, 42, 120, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"LOCATOR [0-HOOK]" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    [self.toggleBtn addTarget:self action:@selector(toggleConsole) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    [self.toggleBtn addGestureRecognizer:pan];

    CGFloat w = MIN(screenBounds.size.width - 32, 460);
    CGFloat h = 215;
    self.containerView = [[UIView alloc] initWithFrame:CGRectMake(16, 78, w, h)];
    self.containerView.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.06 alpha:0.97];
    self.containerView.layer.cornerRadius = 10;
    self.containerView.layer.borderWidth = 1.5;
    self.containerView.layer.borderColor = accentCyan.CGColor;
    self.containerView.hidden = NO;
    self.isExpanded = YES;

    UIButton *scanBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    scanBtn.frame = CGRectMake(w - 182, 6, 66, 24);
    scanBtn.backgroundColor = [UIColor systemOrangeColor];
    scanBtn.layer.cornerRadius = 5;
    [scanBtn setTitle:@"Scan Now" forState:UIControlStateNormal];
    [scanBtn setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
    scanBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [scanBtn addTarget:self action:@selector(triggerRescan) forControlEvents:UIControlEventTouchUpInside];

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    copyBtn.frame = CGRectMake(w - 110, 6, 50, 24);
    copyBtn.backgroundColor = [UIColor systemGreenColor];
    copyBtn.layer.cornerRadius = 5;
    [copyBtn setTitle:@"Copy" forState:UIControlStateNormal];
    [copyBtn setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
    copyBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [copyBtn addTarget:self action:@selector(copyLogs) forControlEvents:UIControlEventTouchUpInside];

    UIButton *hideBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    hideBtn.frame = CGRectMake(w - 54, 6, 46, 24);
    hideBtn.backgroundColor = [UIColor systemRedColor];
    hideBtn.layer.cornerRadius = 5;
    [hideBtn setTitle:@"Hide" forState:UIControlStateNormal];
    [hideBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    hideBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [hideBtn addTarget:self action:@selector(toggleConsole) forControlEvents:UIControlEventTouchUpInside];

    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 6, w - 196, 24)];
    titleLbl.text = @"TARGET LOCATOR";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Locating ADMIN UI Binary...\n";

    [self.containerView addSubview:titleLbl];
    [self.containerView addSubview:scanBtn];
    [self.containerView addSubview:copyBtn];
    [self.containerView addSubview:hideBtn];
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

- (void)triggerRescan {
    run_target_locator();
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
// 2. Read-Only Target Locator & Stub Dumper
// ==========================================
static NSString *describe_imp_owner(IMP imp) {
    if (!imp) return @"NULL IMP";
    Dl_info info;
    if (dladdr((void *)imp, &info) && info.dli_fname) {
        const char *shortName = strrchr(info.dli_fname, '/');
        shortName = shortName ? shortName + 1 : info.dli_fname;
        uintptr_t offset = (uintptr_t)imp - (uintptr_t)info.dli_fbase;
        return [NSString stringWithFormat:@"%s + 0x%lx", shortName, (unsigned long)offset];
    }
    return [NSString stringWithFormat:@"ANONYMOUS_MEM (0x%lx)", (unsigned long)imp];
}

static void run_target_locator(void) {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== TARGET LOCATOR REPORT (0 HOOKS) ===\n\n"];

    // 1. Inspect Active UIWindows & ViewControllers to find who owns ADMIN UI
    [report appendString:@"--- 1. UI WINDOWS & ADMIN UI OWNER ---\n"];
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *win in ws.windows) {
            if ([win isKindOfClass:[RadarPassthroughWindow class]]) continue;
            IMP winImp = class_getMethodImplementation([win class], @selector(layoutSubviews));
            [report appendFormat:@"Window: %@ (Level: %.0f) -> %@\n",
             NSStringFromClass([win class]), win.windowLevel, describe_imp_owner(winImp)];

            if (win.rootViewController) {
                IMP vcImp = class_getMethodImplementation([win.rootViewController class], @selector(viewDidLoad));
                [report appendFormat:@"  RootVC: %@ -> %@\n",
                 NSStringFromClass([win.rootViewController class]), describe_imp_owner(vcImp)];

                for (UIView *sub in win.rootViewController.view.subviews) {
                    IMP subImp = class_getMethodImplementation([sub class], @selector(drawRect:));
                    IMP layImp = class_getMethodImplementation([sub class], @selector(layoutSubviews));
                    [report appendFormat:@"    Subview: %@ | lay: %@ | draw: %@\n",
                     NSStringFromClass([sub class]), describe_imp_owner(layImp), describe_imp_owner(subImp)];
                }
            }
            for (UIView *wsub in win.subviews) {
                IMP layImp = class_getMethodImplementation([wsub class], @selector(layoutSubviews));
                [report appendFormat:@"  WinSubview: %@ -> %@\n",
                 NSStringFromClass([wsub class]), describe_imp_owner(layImp)];
            }
        }
    }

    // 2. Inspect Main Executable (ShadowTrackerExtra) Segments for Injected Sections
    [report appendString:@"\n--- 2. MAIN EXECUTABLE SEGMENTS ---\n"];
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        if (hdr->filetype == MH_EXECUTE) {
            const char *name = _dyld_get_image_name(i);
            [report appendFormat:@"Main Binary: %s\n", name ?: "unknown"];
            uintptr_t cur = (uintptr_t)hdr + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < hdr->ncmds; c++) {
                struct load_command *lc = (struct load_command *)cur;
                if (lc->cmd == LC_SEGMENT_64) {
                    struct segment_command_64 *seg = (struct segment_command_64 *)cur;
                    [report appendFormat:@"  SEG %s (vmaddr: 0x%llx, vmsize: 0x%llx)\n",
                     seg->segname, seg->vmaddr, seg->vmsize];
                    struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64));
                    for (uint32_t s = 0; s < seg->nsects; s++) {
                        if (strcmp(seg->segname, "__TEXT") != 0 && strcmp(seg->segname, "__DATA") != 0 && strcmp(seg->segname, "__DATA_CONST") != 0) {
                            [report appendFormat:@"    CUSTOM SECT %s,%s (size: 0x%llx)\n",
                             sect[s].segname, sect[s].sectname, sect[s].size];
                        }
                    }
                }
                cur += lc->cmdsize;
            }
            break;
        }
    }

    // 3. Dump the exact 148 bytes (0x94) of CheckNewDylib __text + 0x40 __const
    [report appendString:@"\n--- 3. CheckNewDylib RAW ARM64 BYTES ---\n"];
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || strcasestr(name, "CheckNewDylib") == NULL) continue;
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) break;

        unsigned long textSize = 0;
        uint8_t *textData = getsectiondata(hdr, "__TEXT", "__text", &textSize);
        if (textData && textSize > 0) {
            [report appendFormat:@"__text (%lu bytes):\n", textSize];
            for (unsigned long off = 0; off + 4 <= textSize; off += 4) {
                uint32_t word = *(uint32_t *)(textData + off);
                [report appendFormat:@"  +0x%02lx: %08x\n", off, word];
            }
        }

        unsigned long constSize = 0;
        uint8_t *constData = getsectiondata(hdr, "__TEXT", "__const", &constSize);
        if (constData && constSize > 0) {
            [report appendFormat:@"__const (%lu bytes):\n  ", constSize];
            for (unsigned long off = 0; off < constSize; off++) {
                [report appendFormat:@"%02x ", constData[off]];
            }
            [report appendString:@"\n"];
        }
        break;
    }

    // 4. List Files inside CheckNewDylib.framework & App Root
    [report appendString:@"\n--- 4. BUNDLE FILES ---\n"];
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    NSString *fwDir = [bundlePath stringByAppendingPathComponent:@"Frameworks/CheckNewDylib.framework"];
    NSArray *fwFiles = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:fwDir error:nil];
    [report appendFormat:@"CheckNewDylib.framework files: %@\n", fwFiles ?: @[]];

    NSArray *rootFiles = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:bundlePath error:nil];
    for (NSString *rf in rootFiles) {
        NSString *low = rf.lowercaseString;
        if ([low containsString:@"dylib"] || [low containsString:@"mod"] || [low containsString:@"admin"] ||
            [low containsString:@"check"] || [low containsString:@"dat"] || [low containsString:@"bin"]) {
            [report appendFormat:@"  Root candidate: %@\n", rf];
        }
    }

    // Save to Documents/target_locator_report.txt
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"target_locator_report.txt"];
    [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[TargetLocatorConsole shared] displayText:report];
}

// ==========================================
// 3. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_target_locator(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[TargetLocatorConsole shared] setupUI];
            run_target_locator();
        });
    });
}
