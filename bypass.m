#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>

// ==========================================
// 1. Safe Memory & PAC Helpers (0 Hooks)
// ==========================================
static inline uintptr_t strip_pac(uint64_t ptr) {
    if ((ptr >> 40) != 0) {
        ptr &= 0x0000007FFFFFFFFFULL;
    }
    return (uintptr_t)ptr;
}

static BOOL safe_read_bytes(uintptr_t addr, void *buf, size_t size) {
    if (addr < 0x100000000ULL || !buf || size == 0) return NO;
    vm_size_t outSize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                       (vm_address_t)addr,
                                       (vm_size_t)size,
                                       (vm_address_t)buf,
                                       &outSize);
    return (kr == KERN_SUCCESS && outSize == size);
}

static NSString *safe_read_cstring(uintptr_t addr, size_t maxLen) {
    char buffer[512];
    if (maxLen >= sizeof(buffer)) maxLen = sizeof(buffer) - 1;
    memset(buffer, 0, sizeof(buffer));
    for (size_t i = 0; i < maxLen; i++) {
        char c = 0;
        if (!safe_read_bytes(addr + i, &c, 1)) return nil;
        if (c == '\0') {
            if (i == 0) return nil;
            return [NSString stringWithUTF8String:buffer];
        }
        if ((unsigned char)c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
            return nil;
        }
        buffer[i] = c;
    }
    return nil;
}

static NSString *resolve_pointer_string(uintptr_t rawPtr) {
    uintptr_t ptr = strip_pac(rawPtr);
    if (ptr < 0x100000000ULL) return nil;

    NSString *direct = safe_read_cstring(ptr, 300);
    if (direct.length >= 2) return direct;

    uint64_t cfDataPtr = 0;
    if (safe_read_bytes(ptr + 0x10, &cfDataPtr, sizeof(uint64_t))) {
        uintptr_t cleanCf = strip_pac(cfDataPtr);
        if (cleanCf >= 0x100000000ULL) {
            NSString *cfStr = safe_read_cstring(cleanCf, 300);
            if (cfStr.length >= 1) {
                return [NSString stringWithFormat:@"@\"%@\"", cfStr];
            }
        }
    }
    return nil;
}

// ==========================================
// 2. Top-Most Passthrough Console
// ==========================================
@interface MasterScanWindow : UIWindow
@end

@implementation MasterScanWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hitView = [super hitTest:point withEvent:event];
    if (hitView == self || hitView == self.rootViewController.view) {
        return nil;
    }
    return hitView;
}
@end

@interface MeemoMasterScanConsole : NSObject
@property (nonatomic, strong) MasterScanWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, strong) NSTimer *topGuardTimer;
+ (instancetype)shared;
- (void)setupUI;
- (void)displayText:(NSString *)text;
@end

static void run_master_blueprint_scan(NSString *uiWindowSnapshot);

@implementation MeemoMasterScanConsole

+ (instancetype)shared {
    static MeemoMasterScanConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MeemoMasterScanConsole alloc] init];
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
        self.consoleWindow = [[MasterScanWindow alloc] initWithWindowScene:targetScene];
        self.consoleWindow.frame = screenBounds;
    } else {
        self.consoleWindow = [[MasterScanWindow alloc] initWithFrame:screenBounds];
    }

    self.consoleWindow.windowLevel = 10000000.0;
    self.consoleWindow.backgroundColor = [UIColor clearColor];
    self.consoleWindow.userInteractionEnabled = YES;

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.consoleWindow.rootViewController = vc;

    UIColor *accentCyan = [UIColor colorWithRed:0.0 green:0.95 blue:1.0 alpha:1.0];

    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.toggleBtn.frame = CGRectMake(16, 42, 186, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"MASTER BLUEPRINT [0-HOOK]" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:9.2 weight:UIFontWeightBold];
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

    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 6, w - 126, 24)];
    titleLbl.text = @"Final Blueprint Scan";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Running full master blueprint scan (0 hooks)...\n";

    [self.containerView addSubview:titleLbl];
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
// 3. Live UIWindow Hierarchy Snapshot (Main Thread)
// ==========================================
static NSString *capture_live_windows_snapshot(void) {
    NSMutableString *snap = [NSMutableString string];
    [snap appendString:@"=== 1. LIVE UIWINDOWS & LOGIN VIEW HIERARCHY ===\n"];

    NSInteger sceneIdx = 0;
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            [snap appendFormat:@"Scene[%ld] state=%ld windows=%lu\n",
             (long)sceneIdx++, (long)ws.activationState, (unsigned long)ws.windows.count];
            for (UIWindow *win in ws.windows) {
                UIViewController *rvc = win.rootViewController;
                [snap appendFormat:@"  Window <%s: %p> level=%.1f key=%d hidden=%d alpha=%.2f frame=%@ rootVC=<%s: %p>\n",
                 class_getName([win class]), win, win.windowLevel, win.isKeyWindow, win.hidden, win.alpha,
                 NSStringFromCGRect(win.frame),
                 rvc ? class_getName([rvc class]) : "nil", rvc];
                for (UIView *sub in win.subviews) {
                    [snap appendFormat:@"    Subview <%s: %p> hidden=%d frame=%@ tag=%ld\n",
                     class_getName([sub class]), sub, sub.hidden, NSStringFromCGRect(sub.frame), (long)sub.tag];
                }
                if (rvc && rvc.view) {
                    for (UIView *sub in rvc.view.subviews) {
                        [snap appendFormat:@"    RootVC.view Subview <%s: %p> hidden=%d frame=%@\n",
                         class_getName([sub class]), sub, sub.hidden, NSStringFromCGRect(sub.frame)];
                    }
                }
            }
        }
    }
    return snap;
}

// ==========================================
// 4. Class, Ivar, Method & Deep Code Analyzer
// ==========================================
static void dump_class_full(const char *className, uintptr_t meemoBase, NSMutableString *out) {
    Class cls = objc_getClass(className);
    if (!cls) {
        [out appendFormat:@"\n--- Class %s: NOT FOUND ---\n", className];
        return;
    }
    Class superCls = class_getSuperclass(cls);
    [out appendFormat:@"\n--- Class %s : %s (instanceSize=0x%zx) ---\n",
     className, superCls ? class_getName(superCls) : "nil", class_getInstanceSize(cls)];

    unsigned int ivarCount = 0;
    Ivar *ivars = class_copyIvarList(cls, &ivarCount);
    for (unsigned int i = 0; i < ivarCount; i++) {
        [out appendFormat:@"  IVAR +0x%lx : %s (%s)\n",
         (unsigned long)ivar_getOffset(ivars[i]),
         ivar_getName(ivars[i]),
         ivar_getTypeEncoding(ivars[i])];
    }
    if (ivars) free(ivars);

    Class targets[2] = { object_getClass(cls), cls };
    for (int k = 0; k < 2; k++) {
        unsigned int mCount = 0;
        Method *methods = class_copyMethodList(targets[k], &mCount);
        for (unsigned int m = 0; m < mCount; m++) {
            IMP imp = method_getImplementation(methods[m]);
            uintptr_t cleanImp = strip_pac((uintptr_t)imp);
            uintptr_t off = (cleanImp > meemoBase) ? (cleanImp - meemoBase) : 0;
            [out appendFormat:@"  %s[%s %s] -> +0x%lx (%s)\n",
             (k == 0) ? @"+" : @"-",
             className,
             sel_getName(method_getName(methods[m])),
             (unsigned long)off,
             method_getTypeEncoding(methods[m])];
        }
        if (methods) free(methods);
    }
}

static void deep_scan_code_range(uintptr_t startAddr,
                                 uintptr_t endAddr,
                                 uintptr_t meemoBase,
                                 NSString *title,
                                 NSDictionary<NSNumber *, NSString *> *methodMap,
                                 NSMutableString *out) {
    [out appendFormat:@"\n=== %@ (@ MeemoApp + 0x%lx .. 0x%lx) ===\n",
     title, (unsigned long)(startAddr - meemoBase), (unsigned long)(endAddr - meemoBase)];

    uint64_t adrpPages[32] = {0};
    BOOL adrpValid[32] = {NO};

    for (uintptr_t pc = startAddr; pc < endAddr; pc += 4) {
        uint32_t insn = 0;
        if (!safe_read_bytes(pc, &insn, 4)) break;
        uintptr_t relOff = pc - meemoBase;

        if ((insn & 0x9F000000) == 0x90000000) {
            uint32_t rd = insn & 0x1F;
            if (rd < 31) {
                uint64_t immlo = (insn >> 29) & 0x3;
                uint64_t immhi = (insn >> 5) & 0x7FFFF;
                int64_t imm = (int64_t)((immhi << 2) | immlo);
                if (imm & 0x100000) imm |= ~0x1FFFFFULL;
                adrpPages[rd] = (pc & ~0xFFFULL) + (uint64_t)(imm << 12);
                adrpValid[rd] = YES;
            }
        } else if ((insn & 0xFF800000) == 0x91000000) {
            uint32_t rd = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            if ((insn >> 22) & 0x1) imm12 <<= 12;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t target = adrpPages[rn] + imm12;
                if (rd < 31) { adrpPages[rd] = target; adrpValid[rd] = YES; }
                uintptr_t gOff = target - meemoBase;
                NSString *str = resolve_pointer_string(target);
                if (str) {
                    [out appendFormat:@"  +0x%lx: STR %@ (MeemoApp + 0x%lx)\n",
                     (unsigned long)relOff, str, (unsigned long)gOff];
                } else if (target > meemoBase && gOff >= 0x5000000 && gOff < 0x6500000) {
                    uint64_t qv = 0;
                    safe_read_bytes(target, &qv, 8);
                    [out appendFormat:@"  +0x%lx: DATA_PTR MeemoApp + 0x%lx (qword=0x%llx)\n",
                     (unsigned long)relOff, (unsigned long)gOff, qv];
                }
            } else if (rd < 31) {
                adrpValid[rd] = NO;
            }
        } else if ((insn & 0x3FC00000) == 0x39400000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t sizeBits = (insn >> 30) & 0x3;
            uint64_t scale = 1ULL << sizeBits;
            uint64_t off = ((insn >> 10) & 0xFFF) * scale;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t ptrAddr = adrpPages[rn] + off;
                uintptr_t gOff = ptrAddr - meemoBase;
                uint64_t loadedVal = 0;
                if (safe_read_bytes(ptrAddr, &loadedVal, (size_t)scale)) {
                    uintptr_t cleanVal = strip_pac(loadedVal);
                    NSString *str = (scale == 8) ? resolve_pointer_string(cleanVal) : nil;
                    if (str) {
                        [out appendFormat:@"  +0x%lx: LDR_STR %@\n", (unsigned long)relOff, str];
                    } else if (ptrAddr > meemoBase && gOff >= 0x5000000 && gOff < 0x6500000) {
                        [out appendFormat:@"  +0x%lx: LDR_GLOBAL (%lluB) [MeemoApp + 0x%lx] = 0x%llx\n",
                         (unsigned long)relOff, scale, (unsigned long)gOff, loadedVal];
                    }
                }
            }
            if (rt < 31) adrpValid[rt] = NO;
        } else if ((insn & 0xFC000000) == 0x94000000) {
            int64_t off = (int64_t)(insn & 0x03FFFFFF);
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            uintptr_t tOff = target - meemoBase;
            NSString *mName = (target > meemoBase) ? methodMap[@(tOff)] : nil;
            if (mName) {
                [out appendFormat:@"  +0x%lx: BL %@ (+0x%lx)\n", (unsigned long)relOff, mName, (unsigned long)tOff];
            } else if (target > meemoBase && tOff < 0x5000000) {
                [out appendFormat:@"  +0x%lx: BL MeemoApp + 0x%lx\n", (unsigned long)relOff, (unsigned long)tOff];
            }
        }
    }
}

static void run_master_blueprint_scan(NSString *uiWindowSnapshot) {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== MeemoApp MASTER BLUEPRINT SCAN (0 HOOKS) ===\n\n"];
    if (uiWindowSnapshot) {
        [report appendString:uiWindowSnapshot];
    }

    uintptr_t meemoBase = 0;
    NSMutableDictionary<NSNumber *, NSString *> *methodMap = [NSMutableDictionary dictionary];
    NSMutableArray<NSString *> *meemoClasses = [NSMutableArray array];

    unsigned int numClasses = 0;
    Class *allClasses = objc_copyClassList(&numClasses);
    for (unsigned int i = 0; i < numClasses; i++) {
        Class c = allClasses[i];
        const char *img = class_getImageName(c);
        if (img && strstr(img, "MeemoApp")) {
            NSString *cName = [NSString stringWithUTF8String:class_getName(c)];
            [meemoClasses addObject:cName];
            Class classesToInspect[2] = { c, object_getClass(c) };
            for (int k = 0; k < 2; k++) {
                unsigned int mCount = 0;
                Method *methods = class_copyMethodList(classesToInspect[k], &mCount);
                for (unsigned int m = 0; m < mCount; m++) {
                    IMP imp = method_getImplementation(methods[m]);
                    Dl_info info;
                    if (dladdr((void *)imp, &info) && info.dli_fname && strstr(info.dli_fname, "MeemoApp")) {
                        if (meemoBase == 0) meemoBase = (uintptr_t)info.dli_fbase;
                        uintptr_t off = strip_pac((uintptr_t)imp) - meemoBase;
                        NSString *prefix = (k == 1) ? @"+" : @"-";
                        methodMap[@(off)] = [NSString stringWithFormat:@"%@[%@ %s]", prefix, cName, sel_getName(method_getName(methods[m]))];
                    }
                }
                if (methods) free(methods);
            }
        }
    }
    if (allClasses) free(allClasses);

    if (meemoBase == 0) {
        [report appendString:@"ERROR: MeemoApp base not found.\n"];
        [[MeemoMasterScanConsole shared] displayText:report];
        return;
    }

    [report appendFormat:@"\n=== 2. ALL MEEMOAPP OBJC CLASSES (%lu) ===\n", (unsigned long)meemoClasses.count];
    for (NSString *cn in [meemoClasses sortedArrayUsingSelector:@selector(compare:)]) {
        [report appendFormat:@"  %@\n", cn];
    }

    // 3. Full Class Dumps of Core Bootstrap, Slot Provider, and Auth/Login Classes
    [report appendString:@"\n=== 3. CORE BOOTSTRAP & PROVIDER CLASSES ==="];
    dump_class_full("NVX_8A41C0", meemoBase, report);
    dump_class_full("NVX_B809F4", meemoBase, report);
    dump_class_full("NVX_1A59E7", meemoBase, report);
    dump_class_full("NVX_2D60A4", meemoBase, report);
    for (NSString *cn in meemoClasses) {
        if ([cn hasPrefix:@"NVX_"] &&
            ![cn isEqualToString:@"NVX_8A41C0"] &&
            ![cn isEqualToString:@"NVX_B809F4"] &&
            ![cn isEqualToString:@"NVX_6E23C9"] &&
            ![cn isEqualToString:@"NVX_4B87F2"] &&
            ![cn isEqualToString:@"NVX_7C14B8"] &&
            ![cn isEqualToString:@"NVX_3F92E1"] &&
            ![cn isEqualToString:@"NVX_1A59E7"] &&
            ![cn isEqualToString:@"NVX_2D60A4"]) {
            dump_class_full(cn.UTF8String, meemoBase, report);
        }
    }

    // 4. Deep Code Scans of Post-Gate Slot Loader, startRuntime (with selectors!), and NVX_3F92E1 Renderer Init/Tick
    deep_scan_code_range(meemoBase + 0x124b108, meemoBase + 0x124b1d0, meemoBase,
                         @"PostGate_SlotLoader_With_Selectors (0x124b108..0x124b1d0)", methodMap, report);

    deep_scan_code_range(meemoBase + 0x124d1c4, meemoBase + 0x124d984, meemoBase,
                         @"NVX_8A41C0_startRuntime_With_Selectors (0x124d1c4..0x124d984)", methodMap, report);

    deep_scan_code_range(meemoBase + 0x1284af8, meemoBase + 0x1285394, meemoBase,
                         @"NVX_3F92E1_initWithView_device_permission (0x1284af8..0x1285394)", methodMap, report);

    deep_scan_code_range(meemoBase + 0x1287de4, meemoBase + 0x12881c4, meemoBase,
                         @"NVX_3F92E1_advanceInitialization (0x1287de4..0x12881c4)", methodMap, report);

    deep_scan_code_range(meemoBase + 0x1289c98, meemoBase + 0x128a500, meemoBase,
                         @"NVX_3F92E1_tick_Head (0x1289c98..0x128a500)", methodMap, report);

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"meemo_master_blueprint.txt"];
    [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[MeemoMasterScanConsole shared] displayText:report];
}

// ==========================================
// 5. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_master_scan(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSString *winSnap = capture_live_windows_snapshot();
            [[MeemoMasterScanConsole shared] setupUI];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                run_master_blueprint_scan(winSnap);
            });
        });
    });
}
