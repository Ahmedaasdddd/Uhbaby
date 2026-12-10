#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach-o/loader.h>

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

@interface MeemoXrefConsole : NSObject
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

static void run_xref_analysis(void);

@implementation MeemoXrefConsole

+ (instancetype)shared {
    static MeemoXrefConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MeemoXrefConsole alloc] init];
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
    self.toggleBtn.frame = CGRectMake(16, 42, 156, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"XREF SCANNER [0-HOOK]" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightBold];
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

    UIButton *scanBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    scanBtn.frame = CGRectMake(w - 182, 6, 66, 24);
    scanBtn.backgroundColor = [UIColor systemOrangeColor];
    scanBtn.layer.cornerRadius = 5;
    [scanBtn setTitle:@"Re-Scan" forState:UIControlStateNormal];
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
    titleLbl.text = @"MeemoApp XREFs & LOGIC";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Scanning MeemoApp __text & __cfstring XREFs...\n";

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
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        run_xref_analysis();
    });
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
// 3. ARM64 & Mach-O XREF Engine
// ==========================================
static NSString *describe_address(uintptr_t rawAddr, uintptr_t meemoBase, NSDictionary<NSNumber *, NSString *> *methodMap) {
    uintptr_t addr = strip_pac(rawAddr);
    if (meemoBase > 0 && addr > meemoBase) {
        NSString *mName = methodMap[@(addr - meemoBase)];
        if (mName) {
            return [NSString stringWithFormat:@"%@ (MeemoApp + 0x%lx)", mName, (unsigned long)(addr - meemoBase)];
        }
    }
    Dl_info info;
    if (dladdr((void *)addr, &info) && info.dli_fname) {
        const char *shortName = strrchr(info.dli_fname, '/');
        shortName = shortName ? shortName + 1 : info.dli_fname;
        uintptr_t off = addr - (uintptr_t)info.dli_fbase;
        if (info.dli_sname && info.dli_saddr == (void *)addr) {
            return [NSString stringWithFormat:@"%s (%s + 0x%lx)", info.dli_sname, shortName, (unsigned long)off];
        }
        return [NSString stringWithFormat:@"%s + 0x%lx", shortName, (unsigned long)off];
    }
    if (meemoBase > 0 && addr > meemoBase && (addr - meemoBase) < 0x3000000) {
        return [NSString stringWithFormat:@"MeemoApp + 0x%lx", (unsigned long)(addr - meemoBase)];
    }
    return [NSString stringWithFormat:@"0x%lx", (unsigned long)addr];
}

static uintptr_t find_function_start(uintptr_t pc, uintptr_t textStart, NSArray<NSNumber *> *sortedMethodStarts, uintptr_t meemoBase, NSString **outLabel) {
    uintptr_t relPc = pc - meemoBase;
    uintptr_t bestMethodOff = 0;

    // Binary search nearest Objective-C method <= relPc
    NSInteger lo = 0, hi = (NSInteger)sortedMethodStarts.count - 1;
    while (lo <= hi) {
        NSInteger mid = (lo + hi) / 2;
        uintptr_t val = sortedMethodStarts[mid].unsignedLongValue;
        if (val <= relPc) {
            bestMethodOff = val;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }

    uintptr_t candidate = (bestMethodOff > 0) ? (meemoBase + bestMethodOff) : textStart;
    if (pc - candidate > 0x4000) {
        candidate = (pc > 0x1000) ? (pc - 0x1000) : textStart;
    }

    // Scan backward from pc up to 0x1000 bytes for ARM64 prologue if closer than ObjC method
    uintptr_t scanLimit = (pc - candidate > 0x1000) ? (pc - 0x1000) : candidate;
    for (uintptr_t cur = pc; cur > scanLimit; cur -= 4) {
        uint32_t insn = 0;
        if (!safe_read_bytes(cur, &insn, 4)) break;
        // PACIBSP (0xD503237F) or STP X29, X30, [SP, #imm]! (0xA9807BFD / 0xA9B07BFD ..)
        if (insn == 0xD503237F || (insn & 0xFFC07FFF) == 0xA9807BFD) {
            if (cur > candidate) {
                candidate = cur;
            }
            break;
        }
    }

    if (outLabel) {
        if (candidate == meemoBase + bestMethodOff && bestMethodOff > 0) {
            *outLabel = [NSString stringWithFormat:@"ObjC_Method_0x%lx", (unsigned long)bestMethodOff];
        } else {
            *outLabel = [NSString stringWithFormat:@"Sub_0x%lx", (unsigned long)(candidate - meemoBase)];
        }
    }
    return candidate;
}

static void disassemble_function_full(uintptr_t funcStart,
                                      uintptr_t highlightPc,
                                      uintptr_t meemoBase,
                                      NSString *title,
                                      NSDictionary<NSNumber *, NSString *> *methodMap,
                                      NSMutableString *out) {
    [out appendFormat:@"\n=== DISASM: %@ (@ MeemoApp + 0x%lx, XREF @ +0x%lx) ===\n",
     title, (unsigned long)(funcStart - meemoBase), (unsigned long)(highlightPc - meemoBase)];

    uint64_t adrpPages[32] = {0};
    BOOL adrpValid[32] = {NO};
    uintptr_t maxForwardBranch = highlightPc + 0x80;

    for (uint32_t i = 0; i < 420; i++) {
        uintptr_t pc = funcStart + (i * 4);
        uint32_t insn = 0;
        if (!safe_read_bytes(pc, &insn, 4)) break;

        uintptr_t relOff = pc - meemoBase;
        NSString *mark = (pc == highlightPc) ? @" >>>" : @"    ";

        // ADRP Xd, #page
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
        }
        // ADD Xd, Xn, #imm12
        else if ((insn & 0xFF800000) == 0x91000000) {
            uint32_t rd = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            if ((insn >> 22) & 0x1) imm12 <<= 12;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t target = adrpPages[rn] + imm12;
                if (rd < 31) {
                    adrpPages[rd] = target;
                    adrpValid[rd] = YES;
                }
                NSString *str = resolve_pointer_string(target);
                if (str) {
                    [out appendFormat:@"%@ +0x%lx: ADD_STR %@ -> %@\n",
                     mark, (unsigned long)relOff, describe_address(target, meemoBase, methodMap), str];
                }
            } else if (rd < 31) {
                adrpValid[rd] = NO;
            }
        }
        // LDR Xt, [Xn, #uimm]
        else if ((insn & 0xFFC00000) == 0xF9400000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = ((insn >> 10) & 0xFFF) * 8;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t ptrAddr = adrpPages[rn] + imm12;
                uint64_t loadedVal = 0;
                if (safe_read_bytes(ptrAddr, &loadedVal, sizeof(uint64_t))) {
                    uintptr_t cleanVal = strip_pac(loadedVal);
                    NSString *str = resolve_pointer_string(cleanVal);
                    if (str) {
                        [out appendFormat:@"%@ +0x%lx: LDR_STR %@ -> %@\n",
                         mark, (unsigned long)relOff, describe_address(cleanVal, meemoBase, methodMap), str];
                    } else if (cleanVal >= 0x100000000ULL) {
                        NSString *desc = describe_address(cleanVal, meemoBase, methodMap);
                        if (![desc hasPrefix:@"0x"]) {
                            [out appendFormat:@"%@ +0x%lx: LDR_SYM -> %@\n", mark, (unsigned long)relOff, desc];
                        }
                    }
                }
            }
            if (rt < 31) adrpValid[rt] = NO;
        }
        // BL #imm26
        else if ((insn & 0xFC000000) == 0x94000000) {
            uint32_t imm26 = insn & 0x03FFFFFF;
            int64_t off = (int64_t)imm26;
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            [out appendFormat:@"%@ +0x%lx: BL %@\n",
             mark, (unsigned long)relOff, describe_address(target, meemoBase, methodMap)];
        }
        // B #imm26 (Unconditional branch / Tail-call)
        else if ((insn & 0xFC000000) == 0x14000000) {
            uint32_t imm26 = insn & 0x03FFFFFF;
            int64_t off = (int64_t)imm26;
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            if (target > pc && (target - pc) < 0x2000 && target > maxForwardBranch) {
                maxForwardBranch = target;
            }
            [out appendFormat:@"%@ +0x%lx: B -> %@\n",
             mark, (unsigned long)relOff, describe_address(target, meemoBase, methodMap)];
        }
        // B.cond #imm19
        else if ((insn & 0xFF000010) == 0x54000000) {
            uint32_t cond = insn & 0xF;
            const char *condNames[16] = {"EQ","NE","CS","CC","MI","PL","VS","VC","HI","LS","GE","LT","GT","LE","AL","NV"};
            int64_t imm19 = (int64_t)((insn >> 5) & 0x7FFFF);
            if (imm19 & 0x40000) imm19 |= ~0x7FFFFULL;
            uintptr_t target = pc + (uint64_t)(imm19 << 2);
            if (target > pc && (target - pc) < 0x2000 && target > maxForwardBranch) {
                maxForwardBranch = target;
            }
            [out appendFormat:@"%@ +0x%lx: B.%s -> +0x%lx\n",
             mark, (unsigned long)relOff, condNames[cond], (unsigned long)(target - meemoBase)];
        }
        // CBZ / CBNZ
        else if ((insn & 0x7E000000) == 0x34000000) {
            BOOL isNZ = (insn >> 24) & 0x1;
            uint32_t rt = insn & 0x1F;
            int64_t imm19 = (int64_t)((insn >> 5) & 0x7FFFF);
            if (imm19 & 0x40000) imm19 |= ~0x7FFFFULL;
            uintptr_t target = pc + (uint64_t)(imm19 << 2);
            if (target > pc && (target - pc) < 0x2000 && target > maxForwardBranch) {
                maxForwardBranch = target;
            }
            [out appendFormat:@"%@ +0x%lx: %s X%u -> +0x%lx\n",
             mark, (unsigned long)relOff, isNZ ? "CBNZ" : "CBZ", rt, (unsigned long)(target - meemoBase)];
        }
        // TBZ / TBNZ
        else if ((insn & 0x7E000000) == 0x36000000) {
            BOOL isNZ = (insn >> 24) & 0x1;
            uint32_t rt = insn & 0x1F;
            uint32_t bit = (((insn >> 31) & 0x1) << 5) | ((insn >> 19) & 0x1F);
            int64_t imm14 = (int64_t)((insn >> 5) & 0x3FFF);
            if (imm14 & 0x2000) imm14 |= ~0x3FFFULL;
            uintptr_t target = pc + (uint64_t)(imm14 << 2);
            if (target > pc && (target - pc) < 0x2000 && target > maxForwardBranch) {
                maxForwardBranch = target;
            }
            [out appendFormat:@"%@ +0x%lx: %s X%u,#%u -> +0x%lx\n",
             mark, (unsigned long)relOff, isNZ ? "TBNZ" : "TBZ", rt, bit, (unsigned long)(target - meemoBase)];
        }
        // RET / RETAA / RETAB
        else if (insn == 0xD65F03C0 || insn == 0xD65F0FFF || insn == 0xD65F0BFF) {
            [out appendFormat:@"%@ +0x%lx: RET\n", mark, (unsigned long)relOff];
            if (pc >= maxForwardBranch && i > 6) {
                break;
            }
        }
    }
}

static void run_xref_analysis(void) {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== MeemoApp XREF & SERVER RESPONSE DISASM (0 HOOKS) ===\n\n"];

    uintptr_t meemoBase = 0;
    NSMutableDictionary<NSNumber *, NSString *> *methodMap = [NSMutableDictionary dictionary];
    NSMutableSet<NSNumber *> *methodStartsSet = [NSMutableSet set];

    // 1. Dump key obfuscated classes & collect ALL MeemoApp ObjC method addresses
    NSArray *focusClasses = @[@"u4K2qL", @"t4M1wP", @"r9N0c1", @"w1P7zQ", @"g9N2sD",
                              @"_CRV_CoreGate", @"_CRV_TrustEvaluator",
                              @"NVX_8A41C0", @"NVX_6E23C9", @"NVX_3F92E1", @"NVX_D931B5", @"NVX_4B87F2", @"NVX_7C14B8"];
    NSSet *focusSet = [NSSet setWithArray:focusClasses];

    [report appendString:@"--- 1. KEY OBFUSCATED CLASSES & METHODS ---\n"];
    unsigned int numClasses = 0;
    Class *allClasses = objc_copyClassList(&numClasses);
    for (unsigned int i = 0; i < numClasses; i++) {
        Class c = allClasses[i];
        const char *img = class_getImageName(c);
        if (img && strstr(img, "MeemoApp")) {
            NSString *cName = [NSString stringWithUTF8String:class_getName(c)];
            BOOL isFocus = [focusSet containsObject:cName];
            if (isFocus) {
                [report appendFormat:@"Class: %@\n", cName];
            }
            Class classesToInspect[2] = { c, object_getClass(c) };
            for (int k = 0; k < 2; k++) {
                unsigned int mCount = 0;
                Method *methods = class_copyMethodList(classesToInspect[k], &mCount);
                for (unsigned int m = 0; m < mCount; m++) {
                    IMP imp = method_getImplementation(methods[m]);
                    Dl_info info;
                    if (dladdr((void *)imp, &info) && info.dli_fname && strstr(info.dli_fname, "MeemoApp")) {
                        if (meemoBase == 0) meemoBase = (uintptr_t)info.dli_fbase;
                        uintptr_t off = (uintptr_t)imp - meemoBase;
                        NSString *prefix = (k == 1) ? @"+" : @"-";
                        NSString *sig = [NSString stringWithFormat:@"%@[%@ %s]", prefix, cName, sel_getName(method_getName(methods[m]))];
                        methodMap[@(off)] = sig;
                        [methodStartsSet addObject:@(off)];
                        if (isFocus) {
                            [report appendFormat:@"  %@ [%s] -> MeemoApp + 0x%lx\n", prefix, sel_getName(method_getName(methods[m])), (unsigned long)off];
                        }
                    }
                }
                if (methods) free(methods);
            }
        }
    }
    if (allClasses) free(allClasses);

    if (meemoBase == 0) {
        [report appendString:@"ERROR: MeemoApp base not found.\n"];
        [[MeemoXrefConsole shared] displayText:report];
        return;
    }

    NSArray<NSNumber *> *sortedMethodStarts = [[methodStartsSet allObjects] sortedArrayUsingSelector:@selector(compare:)];

    // 2. Parse Mach-O segments to locate __TEXT.__text, __TEXT.__cstring, and __cfstring
    struct mach_header_64 hdr;
    if (!safe_read_bytes(meemoBase, &hdr, sizeof(hdr)) || hdr.magic != MH_MAGIC_64) return;

    uintptr_t slide = 0;
    BOOL slideFound = NO;
    uintptr_t textStart = 0, textSize = 0;
    uintptr_t cstrStart = 0, cstrSize = 0;
    NSMutableArray<NSValue *> *cfstringRanges = [NSMutableArray array];

    uintptr_t cmdAddr = meemoBase + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < hdr.ncmds; i++) {
        struct load_command lc;
        if (!safe_read_bytes(cmdAddr, &lc, sizeof(lc))) break;
        if (lc.cmd == LC_SEGMENT_64) {
            struct segment_command_64 seg;
            if (safe_read_bytes(cmdAddr, &seg, sizeof(seg))) {
                if (strcmp(seg.segname, "__TEXT") == 0 && !slideFound) {
                    slide = meemoBase - seg.vmaddr;
                    slideFound = YES;
                }
                uintptr_t sectAddr = cmdAddr + sizeof(struct segment_command_64);
                for (uint32_t s = 0; s < seg.nsects; s++) {
                    struct section_64 sect;
                    if (safe_read_bytes(sectAddr, &sect, sizeof(sect))) {
                        if (strcmp(seg.segname, "__TEXT") == 0 && strncmp(sect.sectname, "__text", 6) == 0) {
                            textStart = sect.addr + slide;
                            textSize = sect.size;
                        } else if (strcmp(seg.segname, "__TEXT") == 0 && strncmp(sect.sectname, "__cstring", 9) == 0) {
                            cstrStart = sect.addr + slide;
                            cstrSize = sect.size;
                        } else if (strncmp(sect.sectname, "__cfstring", 10) == 0) {
                            NSRange r = NSMakeRange((NSUInteger)(sect.addr + slide), (NSUInteger)sect.size);
                            [cfstringRanges addObject:[NSValue valueWithRange:r]];
                        }
                    }
                    sectAddr += sizeof(struct section_64);
                }
            }
        }
        cmdAddr += lc.cmdsize;
    }

    // 3. Collect target string addresses (C-strings & CFStrings)
    NSArray<NSString *> *needles = @[
        @"Invalid key",
        @"Network verification failed",
        @"server-vip.online",
        @"utun",
        @"HTTPSEnable",
        @"HTTP proxy",
        @"HTTPS proxy",
        @"vpn-proxy",
        @"admin_fs_probe",
        @"ecdh_p256",
        @"BEGIN PUBLIC KEY",
        @"remote-config",
        @"remote-offset-provider",
        @"GameLuaEnv",
        @"ADMIN##menu",
        @"crv.keychain",
        @"nv_guest_session_token",
        @"License activated",
        @"Invalid License",
        @"expires_at",
        @"admincore"
    ];

    NSMutableDictionary<NSNumber *, NSString *> *targetAddrToDesc = [NSMutableDictionary dictionary];
    NSMutableSet<NSNumber *> *matchedCstrAddrs = [NSMutableSet set];

    [report appendString:@"\n--- 2. MATCHED TARGET STRINGS IN __cstring ---\n"];
    if (cstrStart > 0 && cstrSize > 0) {
        uintptr_t cur = cstrStart;
        uintptr_t end = cstrStart + cstrSize;
        while (cur < end) {
            NSString *str = safe_read_cstring(cur, 300);
            if (str.length > 0) {
                for (NSString *needle in needles) {
                    if ([str rangeOfString:needle options:NSCaseInsensitiveSearch].location != NSNotFound) {
                        targetAddrToDesc[@(cur)] = [NSString stringWithFormat:@"CSTR(\"%@\")", str];
                        [matchedCstrAddrs addObject:@(cur)];
                        [report appendFormat:@"  +0x%lx: \"%@\"\n", (unsigned long)(cur - meemoBase), str];
                        break;
                    }
                }
                cur += str.length + 1;
            } else {
                cur++;
            }
        }
    }

    // Map __cfstring structs pointing to matched C-strings
    for (NSValue *rangeVal in cfstringRanges) {
        NSRange r = [rangeVal rangeValue];
        uintptr_t cur = r.location;
        uintptr_t end = r.location + r.length;
        while (cur + 32 <= end) {
            uint64_t cfStruct[4] = {0};
            if (safe_read_bytes(cur, cfStruct, sizeof(cfStruct))) {
                uintptr_t dataPtr = strip_pac(cfStruct[2]);
                if ([matchedCstrAddrs containsObject:@(dataPtr)]) {
                    NSString *orig = targetAddrToDesc[@(dataPtr)] ?: @"CFSTR";
                    targetAddrToDesc[@(cur)] = [NSString stringWithFormat:@"CFSTR->%@", orig];
                }
            }
            cur += 32;
        }
    }

    // 4. Sweep __TEXT.__text in fast 64KB chunks to find all XREFs
    [report appendString:@"\n--- 3. XREFS FOUND IN __TEXT.__text ---\n"];
    NSMutableArray<NSDictionary *> *xrefHits = [NSMutableArray array];

    if (textStart > 0 && textSize > 0 && targetAddrToDesc.count > 0) {
        const size_t chunkBytes = 65536;
        uint32_t *chunkBuf = (uint32_t *)malloc(chunkBytes);
        if (chunkBuf) {
            uint64_t regPage[32] = {0};
            uintptr_t regPc[32] = {0};

            for (uintptr_t offset = 0; offset < textSize; offset += chunkBytes) {
                size_t toRead = MIN(chunkBytes, (size_t)(textSize - offset));
                if (!safe_read_bytes(textStart + offset, chunkBuf, toRead)) continue;

                size_t insnCount = toRead / 4;
                for (size_t j = 0; j < insnCount; j++) {
                    uintptr_t pc = textStart + offset + (j * 4);
                    uint32_t insn = chunkBuf[j];

                    // ADRP
                    if ((insn & 0x9F000000) == 0x90000000) {
                        uint32_t rd = insn & 0x1F;
                        if (rd < 31) {
                            uint64_t immlo = (insn >> 29) & 0x3;
                            uint64_t immhi = (insn >> 5) & 0x7FFFF;
                            int64_t imm = (int64_t)((immhi << 2) | immlo);
                            if (imm & 0x100000) imm |= ~0x1FFFFFULL;
                            regPage[rd] = (pc & ~0xFFFULL) + (uint64_t)(imm << 12);
                            regPc[rd] = pc;
                        }
                    }
                    // ADD Xd, Xn, #imm12
                    else if ((insn & 0xFF800000) == 0x91000000) {
                        uint32_t rd = insn & 0x1F;
                        uint32_t rn = (insn >> 5) & 0x1F;
                        if (rn < 31 && regPage[rn] != 0 && (pc - regPc[rn]) <= 64) {
                            uint64_t imm12 = (insn >> 10) & 0xFFF;
                            if ((insn >> 22) & 0x1) imm12 <<= 12;
                            uintptr_t target = regPage[rn] + imm12;
                            NSString *hitDesc = targetAddrToDesc[@(target)];
                            if (hitDesc) {
                                [xrefHits addObject:@{ @"pc": @(pc), @"desc": hitDesc }];
                            }
                            if (rd < 31) {
                                regPage[rd] = target;
                                regPc[rd] = pc;
                            }
                        } else if (rd < 31) {
                            regPage[rd] = 0;
                        }
                    }
                    // LDR Xt, [Xn, #uimm]
                    else if ((insn & 0xFFC00000) == 0xF9400000) {
                        uint32_t rt = insn & 0x1F;
                        uint32_t rn = (insn >> 5) & 0x1F;
                        if (rn < 31 && regPage[rn] != 0 && (pc - regPc[rn]) <= 64) {
                            uint64_t imm12 = ((insn >> 10) & 0xFFF) * 8;
                            uintptr_t ptrAddr = regPage[rn] + imm12;
                            NSString *hitDesc = targetAddrToDesc[@(ptrAddr)];
                            if (!hitDesc) {
                                uint64_t val = 0;
                                if (safe_read_bytes(ptrAddr, &val, 8)) {
                                    hitDesc = targetAddrToDesc[@(strip_pac(val))];
                                }
                            }
                            if (hitDesc) {
                                [xrefHits addObject:@{ @"pc": @(pc), @"desc": hitDesc }];
                            }
                        }
                        if (rt < 31) regPage[rt] = 0;
                    }
                    // ADR
                    else if ((insn & 0x9F000000) == 0x10000000) {
                        uint32_t rd = insn & 0x1F;
                        uint64_t immlo = (insn >> 29) & 0x3;
                        uint64_t immhi = (insn >> 5) & 0x7FFFF;
                        int64_t imm = (int64_t)((immhi << 2) | immlo);
                        if (imm & 0x100000) imm |= ~0x1FFFFFULL;
                        uintptr_t target = pc + (uint64_t)imm;
                        NSString *hitDesc = targetAddrToDesc[@(target)];
                        if (hitDesc) {
                            [xrefHits addObject:@{ @"pc": @(pc), @"desc": hitDesc }];
                        }
                        if (rd < 31) regPage[rd] = 0;
                    }
                }
            }
            free(chunkBuf);
        }
    }

    // 5. Group XREFs by enclosing function & disassemble unique functions
    NSMutableSet<NSNumber *> *disassembledFuncs = [NSMutableSet set];
    for (NSDictionary *hit in xrefHits) {
        uintptr_t pc = [hit[@"pc"] unsignedLongValue];
        NSString *desc = hit[@"desc"];
        NSString *funcLabel = nil;
        uintptr_t funcStart = find_function_start(pc, textStart, sortedMethodStarts, meemoBase, &funcLabel);
        NSString *resolvedName = methodMap[@(funcStart - meemoBase)] ?: funcLabel;

        [report appendFormat:@"  XREF @ +0x%lx in %@ -> %@\n",
         (unsigned long)(pc - meemoBase), resolvedName, desc];

        if (![disassembledFuncs containsObject:@(funcStart)] && disassembledFuncs.count < 14) {
            [disassembledFuncs addObject:@(funcStart)];
            disassemble_function_full(funcStart, pc, meemoBase, resolvedName, methodMap, report);
        }
    }

    if (xrefHits.count == 0) {
        [report appendString:@"  [!] 0 direct XREFs matched (strings may be XOR/stack encoded or in a different segment).\n"];
    }

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"meemo_xrefs_report.txt"];
    [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[MeemoXrefConsole shared] displayText:report];
}

// ==========================================
// 4. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_xrefs(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[MeemoXrefConsole shared] setupUI];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                run_xref_analysis();
            });
        });
    });
}
