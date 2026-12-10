#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>

// ==========================================
// 1. Top-Most Passthrough Window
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

// ==========================================
// 2. Live 1-Second Auto-Scanner Console
// ==========================================
@interface AdminUIExtractorConsole : NSObject
@property (nonatomic, strong) RadarPassthroughWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, strong) UIButton *pauseBtn;
@property (nonatomic, strong) UILabel *statusLbl;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, assign) BOOL isPaused;
@property (nonatomic, assign) NSUInteger scanCount;
@property (nonatomic, strong) NSTimer *topGuardTimer;
@property (nonatomic, strong) NSTimer *autoScanTimer;
@property (nonatomic, strong) NSMutableSet<NSString *> *seenSignatures;
@property (nonatomic, strong) NSMutableArray<NSString *> *eventTimeline;
@property (nonatomic, copy) NSString *cachedSiblingClasses;
+ (instancetype)shared;
- (void)setupUI;
- (void)startAutoScanner;
- (void)performScanTick;
@end

@implementation AdminUIExtractorConsole

+ (instancetype)shared {
    static AdminUIExtractorConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[AdminUIExtractorConsole alloc] init];
        inst.seenSignatures = [NSMutableSet set];
        inst.eventTimeline = [NSMutableArray array];
    });
    return inst;
}

- (NSString *)currentTimeString {
    static NSDateFormatter *fmt = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        fmt = [[NSDateFormatter alloc] init];
        [fmt setDateFormat:@"HH:mm:ss"];
    });
    return [fmt stringFromDate:[NSDate date]];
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

    // Floating button showing live scan count & timestamp every second
    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.toggleBtn.frame = CGRectMake(16, 42, 165, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"SCAN #0 (INIT)" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    [self.toggleBtn addTarget:self action:@selector(toggleConsole) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    [self.toggleBtn addGestureRecognizer:pan];

    CGFloat w = MIN(screenBounds.size.width - 32, 460);
    CGFloat h = 230;
    self.containerView = [[UIView alloc] initWithFrame:CGRectMake(16, 78, w, h)];
    self.containerView.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.06 alpha:0.97];
    self.containerView.layer.cornerRadius = 10;
    self.containerView.layer.borderWidth = 1.5;
    self.containerView.layer.borderColor = accentCyan.CGColor;
    self.containerView.hidden = NO;
    self.isExpanded = YES;

    self.pauseBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.pauseBtn.frame = CGRectMake(w - 178, 6, 62, 24);
    self.pauseBtn.backgroundColor = [UIColor systemOrangeColor];
    self.pauseBtn.layer.cornerRadius = 5;
    [self.pauseBtn setTitle:@"Pause" forState:UIControlStateNormal];
    [self.pauseBtn setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
    self.pauseBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [self.pauseBtn addTarget:self action:@selector(togglePause) forControlEvents:UIControlEventTouchUpInside];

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

    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 6, w - 192, 24)];
    titleLbl.text = @"1.0s AUTO-SCANNER";
    titleLbl.textColor = accentCyan;
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    // Pinned Live Heartbeat Status Bar (Updates every 1.0 second)
    self.statusLbl = [[UILabel alloc] initWithFrame:CGRectMake(8, 33, w - 16, 20)];
    self.statusLbl.backgroundColor = [UIColor colorWithRed:0.06 green:0.16 blue:0.10 alpha:0.95];
    self.statusLbl.layer.cornerRadius = 4;
    self.statusLbl.layer.masksToBounds = YES;
    self.statusLbl.textColor = [UIColor systemGreenColor];
    self.statusLbl.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightBold];
    self.statusLbl.text = @" ● STARTING 1.0s LIVE SCANNER...";

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 56, w - 16, h - 64)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Waiting for first 1.0s scan tick...\n";

    [self.containerView addSubview:titleLbl];
    [self.containerView addSubview:self.pauseBtn];
    [self.containerView addSubview:copyBtn];
    [self.containerView addSubview:hideBtn];
    [self.containerView addSubview:self.statusLbl];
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

- (void)startAutoScanner {
    if (self.autoScanTimer) return;
    [self performScanTick];
    self.autoScanTimer = [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer * _Nonnull timer) {
        [self performScanTick];
    }];
}

- (void)toggleConsole {
    self.isExpanded = !self.isExpanded;
    self.containerView.hidden = !self.isExpanded;
}

- (void)togglePause {
    self.isPaused = !self.isPaused;
    if (self.isPaused) {
        [self.pauseBtn setTitle:@"Resume" forState:UIControlStateNormal];
        self.pauseBtn.backgroundColor = [UIColor systemYellowColor];
        self.statusLbl.textColor = [UIColor systemYellowColor];
        self.statusLbl.text = [NSString stringWithFormat:@" ❚❚ PAUSED | Total Scans: #%lu", (unsigned long)self.scanCount];
    } else {
        [self.pauseBtn setTitle:@"Pause" forState:UIControlStateNormal];
        self.pauseBtn.backgroundColor = [UIColor systemOrangeColor];
        [self performScanTick];
    }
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
    NSString *prev = self.statusLbl.text;
    self.statusLbl.text = @" ✓ COPIED FULL REPORT TO CLIPBOARD!";
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if ([self.statusLbl.text containsString:@"COPIED"]) {
            self.statusLbl.text = prev;
        }
    });
}

// ==========================================
// 3. Read-Only ObjC Class, View & Action Extractor
// ==========================================
static NSString *format_imp_location(IMP imp, uintptr_t *outOffset, const char **outImage) {
    if (!imp) return @"NULL";
    Dl_info info;
    if (dladdr((void *)imp, &info) && info.dli_fname) {
        const char *shortName = strrchr(info.dli_fname, '/');
        shortName = shortName ? shortName + 1 : info.dli_fname;
        uintptr_t offset = (uintptr_t)imp - (uintptr_t)info.dli_fbase;
        if (outOffset) *outOffset = offset;
        if (outImage) *outImage = shortName;
        return [NSString stringWithFormat:@"%s + 0x%lx", shortName, (unsigned long)offset];
    }
    return [NSString stringWithFormat:@"MEM(0x%lx)", (unsigned long)imp];
}

- (void)recordSignature:(NSString *)sig label:(NSString *)eventText time:(NSString *)timeStr changed:(BOOL *)hasNewChange {
    if (!sig || sig.length == 0) return;
    if (![self.seenSignatures containsObject:sig]) {
        [self.seenSignatures addObject:sig];
        [self.eventTimeline addObject:[NSString stringWithFormat:@"[%@] %@", timeStr, eventText]];
        if (hasNewChange) *hasNewChange = YES;
    }
}

- (void)dumpClassDetails:(Class)cls
                  into:(NSMutableString *)out
          anchorOffset:(uintptr_t *)anchorOffset {
    if (!cls) return;
    const char *img = class_getImageName(cls);
    const char *shortImg = img ? (strrchr(img, '/') ? strrchr(img, '/') + 1 : img) : "unknown";
    [out appendFormat:@"Class: %s (Image: %s)\n", class_getName(cls), shortImg];

    unsigned int mCount = 0;
    Method *methods = class_copyMethodList(cls, &mCount);
    for (unsigned int i = 0; i < mCount; i++) {
        SEL sel = method_getName(methods[i]);
        IMP imp = method_getImplementation(methods[i]);
        uintptr_t off = 0;
        const char *bin = NULL;
        NSString *loc = format_imp_location(imp, &off, &bin);
        [out appendFormat:@"  - [%s] -> %@\n", sel_getName(sel), loc];
        if (anchorOffset && *anchorOffset == 0 && off > 0 && bin && strcmp(bin, "ShadowTrackerExtra") == 0) {
            *anchorOffset = off;
        }
    }
    if (methods) free(methods);

    unsigned int iCount = 0;
    Ivar *ivars = class_copyIvarList(cls, &iCount);
    for (unsigned int i = 0; i < iCount; i++) {
        const char *iName = ivar_getName(ivars[i]);
        const char *iType = ivar_getTypeEncoding(ivars[i]);
        [out appendFormat:@"  ivar: %s (%s)\n", iName ?: "?", iType ?: "?"];
    }
    if (ivars) free(ivars);
}

- (void)dumpLiveObjectIvars:(id)obj
                       into:(NSMutableString *)out
                       time:(NSString *)timeStr
                    changed:(BOOL *)hasNewChange {
    if (!obj) return;
    Class cls = object_getClass(obj);
    NSString *clsName = NSStringFromClass(cls);
    [out appendFormat:@"Live Instance: %@\n", clsName];

    unsigned int iCount = 0;
    Ivar *ivars = class_copyIvarList(cls, &iCount);
    for (unsigned int i = 0; i < iCount; i++) {
        const char *iName = ivar_getName(ivars[i]);
        const char *iType = ivar_getTypeEncoding(ivars[i]);
        if (iType && iType[0] == '@') {
            @try {
                id val = object_getIvar(obj, ivars[i]);
                if (val) {
                    NSString *desc = [val description];
                    if (desc.length > 250) desc = [[desc substringToIndex:250] stringByAppendingString:@"..."];
                    [out appendFormat:@"  %s = %@\n", iName ?: "?", desc];
                    NSString *sig = [NSString stringWithFormat:@"IVAR:%@.%s=%@", clsName, iName ?: "?", desc];
                    [self recordSignature:sig
                                    label:[NSString stringWithFormat:@"Ivar %@.%s = %@", clsName, iName ?: "?", desc]
                                     time:timeStr
                                  changed:hasNewChange];
                }
            } @catch (NSException *e) {}
        }
    }
    if (ivars) free(ivars);
}

- (void)walkViewTree:(UIView *)view
               depth:(int)depth
                into:(NSMutableString *)out
                time:(NSString *)timeStr
             changed:(BOOL *)hasNewChange {
    if (!view || depth > 12) return;
    NSMutableString *pad = [NSMutableString string];
    for (int i = 0; i < depth; i++) [pad appendString:@"  "];

    NSString *clsName = NSStringFromClass([view class]);
    NSMutableString *extra = [NSMutableString string];

    if ([view isKindOfClass:[UILabel class]]) {
        NSString *t = ((UILabel *)view).text;
        if (t.length > 0) {
            [extra appendFormat:@" text=\"%@\"", t];
            [self recordSignature:[NSString stringWithFormat:@"LBL:%@", t]
                            label:[NSString stringWithFormat:@"Text: \"%@\"", t]
                             time:timeStr
                          changed:hasNewChange];
        }
    } else if ([view isKindOfClass:[UITextField class]]) {
        UITextField *tf = (UITextField *)view;
        [extra appendFormat:@" placeholder=\"%@\" text=\"%@\"", tf.placeholder ?: @"", tf.text ?: @""];
        if (tf.text.length > 0) {
            [self recordSignature:[NSString stringWithFormat:@"TF:%@", tf.text]
                            label:[NSString stringWithFormat:@"Input: \"%@\"", tf.text]
                             time:timeStr
                          changed:hasNewChange];
        }
    } else if ([view isKindOfClass:[UIButton class]]) {
        UIButton *btn = (UIButton *)view;
        NSString *title = [btn titleForState:UIControlStateNormal] ?: btn.titleLabel.text;
        if (title.length > 0) {
            [extra appendFormat:@" title=\"%@\"", title];
        }
    }

    if ([view isKindOfClass:[UIControl class]]) {
        UIControl *ctrl = (UIControl *)view;
        for (id target in ctrl.allTargets) {
            NSArray<NSString *> *actions = [ctrl actionsForTarget:target forControlEvent:UIControlEventTouchUpInside];
            for (NSString *act in actions) {
                SEL s = NSSelectorFromString(act);
                IMP imp = class_getMethodImplementation([target class], s);
                NSString *loc = format_imp_location(imp, NULL, NULL);
                NSString *actInfo = [NSString stringWithFormat:@"[%@ %@] -> %@", NSStringFromClass([target class]), act, loc];
                [extra appendFormat:@" ACTION=%@", actInfo];
                [self recordSignature:[NSString stringWithFormat:@"ACT:%@", actInfo]
                                label:[NSString stringWithFormat:@"Button Action: %@", actInfo]
                                 time:timeStr
                              changed:hasNewChange];
            }
        }
    }

    [out appendFormat:@"%@<%@>%@\n", pad, clsName, extra];
    for (UIView *sub in view.subviews) {
        [self walkViewTree:sub depth:depth + 1 into:out time:timeStr changed:hasNewChange];
    }
}

- (void)performScanTick {
    if (self.isPaused) return;
    if (!self.consoleWindow) [self setupUI];

    self.scanCount++;
    NSString *timeStr = [self currentTimeString];
    BOOL hasNewChange = (self.scanCount == 1);

    // Update floating button every single second so user sees live ticks
    NSString *pulseDot = (self.scanCount % 2 == 0) ? @"●" : @"○";
    [self.toggleBtn setTitle:[NSString stringWithFormat:@"%@ #%lu (%@)", pulseDot, (unsigned long)self.scanCount, timeStr]
                    forState:UIControlStateNormal];

    NSMutableString *body = [NSMutableString string];
    uintptr_t modAnchorOffset = 0;

    // 1. Inspect Target Mod Classes (w1P7zQ, r9N0c1, o8V9c1)
    [body appendString:@"--- 2. TARGET MOD CLASSES (w1P7zQ, r9N0c1, o8V9c1) ---\n"];
    NSArray *targetNames = @[@"w1P7zQ", @"r9N0c1", @"o8V9c1"];
    for (NSString *cName in targetNames) {
        Class cls = objc_getClass(cName.UTF8String);
        if (cls) {
            [self dumpClassDetails:cls into:body anchorOffset:&modAnchorOffset];
        } else {
            [body appendFormat:@"Class %@ not found\n", cName];
        }
    }

    // 2. Walk Live Windows, ViewControllers & Button Actions
    [body appendString:@"\n--- 3. LIVE VIEW TREE & BUTTON ACTIONS ---\n"];
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *win in ws.windows) {
            if ([win isKindOfClass:[RadarPassthroughWindow class]]) continue;
            NSString *winCls = NSStringFromClass([win class]);
            BOOL isCustomWin = ![winCls hasPrefix:@"UI"] && ![winCls hasPrefix:@"_UI"];
            if (win.windowLevel >= 1000 || isCustomWin) {
                [self recordSignature:[NSString stringWithFormat:@"WIN:%@(%.0f)", winCls, win.windowLevel]
                                label:[NSString stringWithFormat:@"Window: %@ (Level: %.0f)", winCls, win.windowLevel]
                                 time:timeStr
                              changed:&hasNewChange];
                [body appendFormat:@"Window: %@ (Level: %.0f)\n", winCls, win.windowLevel];
                [self dumpLiveObjectIvars:win into:body time:timeStr changed:&hasNewChange];
                if (win.rootViewController) {
                    [self dumpLiveObjectIvars:win.rootViewController into:body time:timeStr changed:&hasNewChange];
                    [self walkViewTree:win.rootViewController.view depth:1 into:body time:timeStr changed:&hasNewChange];
                }
                for (UIView *sub in win.subviews) {
                    [self walkViewTree:sub depth:1 into:body time:timeStr changed:&hasNewChange];
                }
            }
        }
    }

    // 3. Cache Sibling Mod Classes once discovered (keeps 1.0s scans lag-free)
    if (!self.cachedSiblingClasses && modAnchorOffset > 0) {
        NSMutableString *sib = [NSMutableString string];
        [sib appendFormat:@"\n--- 4. SIBLING MOD CLASSES NEAR 0x%lx ---\n", (unsigned long)modAnchorOffset];
        unsigned int numClasses = 0;
        Class *allClasses = objc_copyClassList(&numClasses);
        for (unsigned int i = 0; i < numClasses; i++) {
            Class c = allClasses[i];
            unsigned int mCount = 0;
            Method *methods = class_copyMethodList(c, &mCount);
            if (methods && mCount > 0) {
                IMP imp = method_getImplementation(methods[0]);
                uintptr_t off = 0;
                const char *bin = NULL;
                format_imp_location(imp, &off, &bin);
                if (bin && strcmp(bin, "ShadowTrackerExtra") == 0 && off > 0) {
                    uintptr_t diff = (off > modAnchorOffset) ? (off - modAnchorOffset) : (modAnchorOffset - off);
                    if (diff < 0x300000) {
                        [sib appendFormat:@"  %s (first method @ 0x%lx, methods: %u)\n",
                         class_getName(c), (unsigned long)off, mCount];
                    }
                }
            }
            if (methods) free(methods);
        }
        if (allClasses) free(allClasses);
        self.cachedSiblingClasses = sib;
        hasNewChange = YES;
    }

    // Update Pinned Live Heartbeat Status Bar every single second
    self.statusLbl.textColor = [UIColor systemGreenColor];
    self.statusLbl.text = [NSString stringWithFormat:@" %@ LIVE 1.0s | Scan #%lu | Last: %@ | Events: %lu",
                           pulseDot, (unsigned long)self.scanCount, timeStr, (unsigned long)self.eventTimeline.count];

    // Update full text view, file & clipboard whenever a new event/UI change is captured
    if (hasNewChange) {
        NSMutableString *fullReport = [NSMutableString string];
        [fullReport appendFormat:@"=== AUTO-SCANNER REPORT (1.0s LIVE | 0 HOOKS) ===\n"];
        [fullReport appendFormat:@"Last Check: %@ | Total Scans: #%lu | Events: %lu\n\n",
         timeStr, (unsigned long)self.scanCount, (unsigned long)self.eventTimeline.count];

        [fullReport appendString:@"--- 1. CAPTURED EVENTS TIMELINE ---\n"];
        for (NSString *ev in self.eventTimeline) {
            [fullReport appendFormat:@"  %@\n", ev];
        }
        [fullReport appendString:@"\n"];
        [fullReport appendString:body];
        if (self.cachedSiblingClasses) {
            [fullReport appendString:self.cachedSiblingClasses];
        }

        self.logView.text = fullReport;
        [UIPasteboard generalPasteboard].string = fullReport;

        NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
        NSString *outPath = [docsDir stringByAppendingPathComponent:@"admin_ui_internals.txt"];
        [fullReport writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
}

@end

// ==========================================
// 4. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_admin_ui_extractor(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[AdminUIExtractorConsole shared] setupUI];
            [[AdminUIExtractorConsole shared] startAutoScanner];
        });
    });
}
