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
@interface HandlersPassthroughWindow : UIWindow
@end

@implementation HandlersPassthroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hitView = [super hitTest:point withEvent:event];
    if (hitView == self || hitView == self.rootViewController.view) {
        return nil;
    }
    return hitView;
}
@end

@interface MeemoHandlersConsole : NSObject
@property (nonatomic, strong) HandlersPassthroughWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, strong) NSTimer *topGuardTimer;
+ (instancetype)shared;
- (void)setupUI;
- (void)displayText:(NSString *)text;
@end

static void run_handlers_disasm(void);

@implementation MeemoHandlersConsole

+ (instancetype)shared {
    static MeemoHandlersConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MeemoHandlersConsole alloc] init];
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
        self.consoleWindow = [[HandlersPassthroughWindow alloc] initWithWindowScene:targetScene];
        self.consoleWindow.frame = screenBounds;
    } else {
        self.consoleWindow = [[HandlersPassthroughWindow alloc] initWithFrame:screenBounds];
    }

    self.consoleWindow.windowLevel = 10000000.0;
    self.consoleWindow.backgroundColor = [UIColor clearColor];
    self.consoleWindow.userInteractionEnabled = YES;

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.consoleWindow.rootViewController = vc;

    UIColor *accentCyan = [UIColor colorWithRed:0.0 green:0.95 blue:1.0 alpha:1.0];

    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.toggleBtn.frame = CGRectMake(16, 42, 176, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"HANDLERS DISASM [0-HOOK]" forState:UIControlStateNormal];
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
    [scanBtn setTitle:@"Re-Dump" forState:UIControlStateNormal];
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
    titleLbl.text = @"Response & Gate Disasm";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Disassembling 0x90f94, 0x88958, 0x124b080, 0x125c584...\n";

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
        run_handlers_disasm();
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
// 3. Deep ARM64 Disassembler (Globals, Branches, Returns)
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
    if (meemoBase > 0 && addr > meemoBase && (addr - meemoBase) < 0x8000000) {
        return [NSString stringWithFormat:@"MeemoApp + 0x%lx", (unsigned long)(addr - meemoBase)];
    }
    return [NSString stringWithFormat:@"0x%lx", (unsigned long)addr];
}

static void record_sub_target(uintptr_t target,
                              uintptr_t meemoBase,
                              uintptr_t textStart,
                              uintptr_t textSize,
                              NSMutableArray<NSNumber *> *subQueue,
                              NSMutableSet<NSNumber *> *seenSubs) {
    if (!subQueue || !seenSubs) return;
    uintptr_t clean = strip_pac(target);
    if (clean >= textStart && clean < (textStart + textSize) && (clean % 4 == 0)) {
        uintptr_t rel = clean - meemoBase;
        // Skip PLT/stub trampolines at the end of __text (> 0x12fa000)
        if (rel < 0x12fa000 && ![seenSubs containsObject:@(clean)]) {
            [seenSubs addObject:@(clean)];
            [subQueue addObject:@(clean)];
        }
    }
}

static void disassemble_detailed(uintptr_t startAddr,
                                 uintptr_t forcedEndAddr,
                                 uint32_t maxInsns,
                                 uintptr_t meemoBase,
                                 uintptr_t textStart,
                                 uintptr_t textSize,
                                 NSString *title,
                                 NSDictionary<NSNumber *, NSString *> *methodMap,
                                 NSMutableArray<NSNumber *> *subQueue,
                                 NSMutableSet<NSNumber *> *seenSubs,
                                 NSMutableString *out) {
    [out appendFormat:@"\n=== %@ (@ MeemoApp + 0x%lx) ===\n", title, (unsigned long)(startAddr - meemoBase)];

    uint64_t adrpPages[32] = {0};
    BOOL adrpValid[32] = {NO};
    uintptr_t maxForwardBranch = startAddr + 0x20;
    const char *condNames[16] = {"EQ","NE","CS","CC","MI","PL","VS","VC","HI","LS","GE","LT","GT","LE","AL","NV"};

    for (uint32_t i = 0; i < maxInsns; i++) {
        uintptr_t pc = startAddr + (i * 4);
        if (forcedEndAddr > 0 && pc >= forcedEndAddr) break;

        uint32_t insn = 0;
        if (!safe_read_bytes(pc, &insn, 4)) break;
        uintptr_t relOff = pc - meemoBase;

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
                    [out appendFormat:@"  +0x%lx: ADD_STR %@ -> %@\n",
                     (unsigned long)relOff, describe_address(target, meemoBase, methodMap), str];
                } else if (target >= textStart && target < (textStart + textSize) && (target % 4 == 0) && target != pc) {
                    [out appendFormat:@"  +0x%lx: CODE_PTR -> %@\n",
                     (unsigned long)relOff, describe_address(target, meemoBase, methodMap)];
                    record_sub_target(target, meemoBase, textStart, textSize, subQueue, seenSubs);
                } else if (target > meemoBase && (target - meemoBase) < 0x8000000) {
                    [out appendFormat:@"  +0x%lx: DATA_ADDR X%u -> MeemoApp + 0x%lx\n",
                     (unsigned long)relOff, rd, (unsigned long)(target - meemoBase)];
                }
            } else if (rd < 31) {
                adrpValid[rd] = NO;
            }
        }
        // LDR (64-bit / 32-bit / 8-bit) [Xn, #uimm]
        else if ((insn & 0xFFC00000) == 0xF9400000 ||
                 (insn & 0xFFC00000) == 0xB9400000 ||
                 (insn & 0xFFC00000) == 0x39400000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t sizeBits = (insn >> 30) & 0x3;
            uint64_t scale = (sizeBits == 3) ? 8 : ((sizeBits == 2) ? 4 : 1);
            uint64_t imm12 = ((insn >> 10) & 0xFFF) * scale;

            if (rn < 31 && adrpValid[rn]) {
                uintptr_t ptrAddr = adrpPages[rn] + imm12;
                if (sizeBits == 3) {
                    uint64_t loadedVal = 0;
                    if (safe_read_bytes(ptrAddr, &loadedVal, sizeof(uint64_t))) {
                        uintptr_t cleanVal = strip_pac(loadedVal);
                        NSString *str = resolve_pointer_string(cleanVal);
                        if (str) {
                            [out appendFormat:@"  +0x%lx: LDR_STR %@ -> %@\n",
                             (unsigned long)relOff, describe_address(cleanVal, meemoBase, methodMap), str];
                        } else if (cleanVal >= textStart && cleanVal < (textStart + textSize) && (cleanVal % 4 == 0)) {
                            [out appendFormat:@"  +0x%lx: LDR_FUNC -> %@\n",
                             (unsigned long)relOff, describe_address(cleanVal, meemoBase, methodMap)];
                            record_sub_target(cleanVal, meemoBase, textStart, textSize, subQueue, seenSubs);
                        } else if (cleanVal >= 0x100000000ULL) {
                            NSString *desc = describe_address(cleanVal, meemoBase, methodMap);
                            if (![desc hasPrefix:@"0x"]) {
                                [out appendFormat:@"  +0x%lx: LDR_SYM -> %@\n", (unsigned long)relOff, desc];
                            } else if (ptrAddr > meemoBase && (ptrAddr - meemoBase) < 0x8000000) {
                                [out appendFormat:@"  +0x%lx: LDR_GLOBAL X%u <- [MeemoApp + 0x%lx] (val=0x%llx)\n",
                                 (unsigned long)relOff, rt, (unsigned long)(ptrAddr - meemoBase), loadedVal];
                            }
                        } else if (ptrAddr > meemoBase && (ptrAddr - meemoBase) < 0x8000000) {
                            [out appendFormat:@"  +0x%lx: LDR_GLOBAL X%u <- [MeemoApp + 0x%lx] (val=0x%llx)\n",
                             (unsigned long)relOff, rt, (unsigned long)(ptrAddr - meemoBase), loadedVal];
                        }
                    }
                } else if (ptrAddr > meemoBase && (ptrAddr - meemoBase) < 0x8000000) {
                    uint32_t val32 = 0;
                    safe_read_bytes(ptrAddr, &val32, (size_t)scale);
                    if (scale == 1) val32 &= 0xFF;
                    [out appendFormat:@"  +0x%lx: LDR%s_GLOBAL W%u <- [MeemoApp + 0x%lx] (val=0x%x)\n",
                     (unsigned long)relOff, (scale == 1) ? "B" : "", rt, (unsigned long)(ptrAddr - meemoBase), val32];
                }
            }
            if (rt < 31) adrpValid[rt] = NO;
        }
        // STR (64-bit / 32-bit / 8-bit) [Xn, #uimm]
        else if ((insn & 0xFFC00000) == 0xF9000000 ||
                 (insn & 0xFFC00000) == 0xB9000000 ||
                 (insn & 0xFFC00000) == 0x39000000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t sizeBits = (insn >> 30) & 0x3;
            uint64_t scale = (sizeBits == 3) ? 8 : ((sizeBits == 2) ? 4 : 1);
            uint64_t imm12 = ((insn >> 10) & 0xFFF) * scale;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t ptrAddr = adrpPages[rn] + imm12;
                if (ptrAddr > meemoBase && (ptrAddr - meemoBase) < 0x8000000) {
                    [out appendFormat:@"  +0x%lx: STR%s_GLOBAL %s%u -> [MeemoApp + 0x%lx]\n",
                     (unsigned long)relOff, (scale == 1) ? "B" : ((scale == 8) ? "64" : ""),
                     (scale == 8) ? "X" : "W", rt, (unsigned long)(ptrAddr - meemoBase)];
                }
            }
        }
        // MOVZ W0/X0/W8/X8, #imm16
        else if ((insn & 0x7F800000) == 0x52800000) {
            uint32_t sf = (insn >> 31) & 1;
            uint32_t rd = insn & 0x1F;
            uint32_t hw = (insn >> 21) & 3;
            uint64_t imm16 = (insn >> 5) & 0xFFFF;
            uint64_t val = imm16 << (hw * 16);
            if (rd == 0 || rd == 8 || rd == 19 || rd == 20) {
                [out appendFormat:@"  +0x%lx: MOVZ %s%u, #0x%llx\n", (unsigned long)relOff, sf ? "X" : "W", rd, val];
            }
            if (rd < 31) adrpValid[rd] = NO;
        }
        // MOV W0, #1 (ORR W0, WZR, #1)
        else if (insn == 0x320003E0 || insn == 0xB24003E0) {
            [out appendFormat:@"  +0x%lx: MOV %s0, #1\n", (unsigned long)relOff, (insn == 0xB24003E0) ? "X" : "W"];
        }
        // CSET Rd, cond
        else if ((insn & 0x7FE0FC00) == 0x1A9F07E0) {
            uint32_t sf = (insn >> 31) & 1;
            uint32_t rd = insn & 0x1F;
            uint32_t cond = ((insn >> 12) & 0xF) ^ 1;
            [out appendFormat:@"  +0x%lx: CSET %s%u, %s\n", (unsigned long)relOff, sf ? "X" : "W", rd, condNames[cond]];
            if (rd < 31) adrpValid[rd] = NO;
        }
        // CMP Wn/Xn, #imm12
        else if ((insn & 0x7F80001F) == 0x7100001F) {
            uint32_t sf = (insn >> 31) & 1;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            if ((insn >> 22) & 0x1) imm12 <<= 12;
            [out appendFormat:@"  +0x%lx: CMP %s%u, #0x%llx\n", (unsigned long)relOff, sf ? "X" : "W", rn, imm12];
        }
        // BL #imm26
        else if ((insn & 0xFC000000) == 0x94000000) {
            uint32_t imm26 = insn & 0x03FFFFFF;
            int64_t off = (int64_t)imm26;
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            [out appendFormat:@"  +0x%lx: BL %@\n",
             (unsigned long)relOff, describe_address(target, meemoBase, methodMap)];
            record_sub_target(target, meemoBase, textStart, textSize, subQueue, seenSubs);
        }
        // BLR Xn
        else if ((insn & 0xFFFFFC1F) == 0xD63F0000) {
            uint32_t rn = (insn >> 5) & 0x1F;
            [out appendFormat:@"  +0x%lx: BLR X%u\n", (unsigned long)relOff, rn];
        }
        // B #imm26
        else if ((insn & 0xFC000000) == 0x14000000) {
            uint32_t imm26 = insn & 0x03FFFFFF;
            int64_t off = (int64_t)imm26;
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            if (target > pc && (target - pc) < 0x3000 && target > maxForwardBranch) {
                maxForwardBranch = target;
            }
            [out appendFormat:@"  +0x%lx: B -> %@\n",
             (unsigned long)relOff, describe_address(target, meemoBase, methodMap)];
        }
        // B.cond #imm19
        else if ((insn & 0xFF000010) == 0x54000000) {
            uint32_t cond = insn & 0xF;
            int64_t imm19 = (int64_t)((insn >> 5) & 0x7FFFF);
            if (imm19 & 0x40000) imm19 |= ~0x7FFFFULL;
            uintptr_t target = pc + (uint64_t)(imm19 << 2);
            if (target > pc && (target - pc) < 0x3000 && target > maxForwardBranch) {
                maxForwardBranch = target;
            }
            [out appendFormat:@"  +0x%lx: B.%s -> +0x%lx\n",
             (unsigned long)relOff, condNames[cond], (unsigned long)(target - meemoBase)];
        }
        // CBZ / CBNZ
        else if ((insn & 0x7E000000) == 0x34000000) {
            BOOL isNZ = (insn >> 24) & 0x1;
            uint32_t rt = insn & 0x1F;
            int64_t imm19 = (int64_t)((insn >> 5) & 0x7FFFF);
            if (imm19 & 0x40000) imm19 |= ~0x7FFFFULL;
            uintptr_t target = pc + (uint64_t)(imm19 << 2);
            if (target > pc && (target - pc) < 0x3000 && target > maxForwardBranch) {
                maxForwardBranch = target;
            }
            [out appendFormat:@"  +0x%lx: %s X%u -> +0x%lx\n",
             (unsigned long)relOff, isNZ ? "CBNZ" : "CBZ", rt, (unsigned long)(target - meemoBase)];
        }
        // TBZ / TBNZ
        else if ((insn & 0x7E000000) == 0x36000000) {
            BOOL isNZ = (insn >> 24) & 0x1;
            uint32_t rt = insn & 0x1F;
            uint32_t bit = (((insn >> 31) & 0x1) << 5) | ((insn >> 19) & 0x1F);
            int64_t imm14 = (int64_t)((insn >> 5) & 0x3FFF);
            if (imm14 & 0x2000) imm14 |= ~0x3FFFULL;
            uintptr_t target = pc + (uint64_t)(imm14 << 2);
            if (target > pc && (target - pc) < 0x3000 && target > maxForwardBranch) {
                maxForwardBranch = target;
            }
            [out appendFormat:@"  +0x%lx: %s X%u,#%u -> +0x%lx\n",
             (unsigned long)relOff, isNZ ? "TBNZ" : "TBZ", rt, bit, (unsigned long)(target - meemoBase)];
        }
        // RET / RETAA / RETAB
        else if (insn == 0xD65F03C0 || insn == 0xD65F0FFF || insn == 0xD65F0BFF) {
            [out appendFormat:@"  +0x%lx: RET\n", (unsigned long)relOff];
            if (forcedEndAddr == 0 && pc >= maxForwardBranch && i > 2) {
                break;
            }
        }
    }
}

static void run_handlers_disasm(void) {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== MeemoApp RESPONSE HANDLERS, AUTH GATE & GUARD REPORTER (0 HOOKS) ===\n"];

    uintptr_t meemoBase = 0;
    NSMutableDictionary<NSNumber *, NSString *> *methodMap = [NSMutableDictionary dictionary];

    unsigned int numClasses = 0;
    Class *allClasses = objc_copyClassList(&numClasses);
    for (unsigned int i = 0; i < numClasses; i++) {
        Class c = allClasses[i];
        const char *img = class_getImageName(c);
        if (img && strstr(img, "MeemoApp")) {
            NSString *cName = [NSString stringWithUTF8String:class_getName(c)];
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
                    }
                }
                if (methods) free(methods);
            }
        }
    }
    if (allClasses) free(allClasses);

    if (meemoBase == 0) {
        [report appendString:@"ERROR: MeemoApp base not found.\n"];
        [[MeemoHandlersConsole shared] displayText:report];
        return;
    }

    uintptr_t textStart = 0, textSize = 0, slide = 0;
    struct mach_header_64 hdr;
    if (safe_read_bytes(meemoBase, &hdr, sizeof(hdr)) && hdr.magic == MH_MAGIC_64) {
        uintptr_t cmdAddr = meemoBase + sizeof(struct mach_header_64);
        for (uint32_t i = 0; i < hdr.ncmds; i++) {
            struct load_command lc;
            if (!safe_read_bytes(cmdAddr, &lc, sizeof(lc))) break;
            if (lc.cmd == LC_SEGMENT_64) {
                struct segment_command_64 seg;
                if (safe_read_bytes(cmdAddr, &seg, sizeof(seg))) {
                    if (strcmp(seg.segname, "__TEXT") == 0) {
                        slide = meemoBase - seg.vmaddr;
                        uintptr_t sectAddr = cmdAddr + sizeof(struct segment_command_64);
                        for (uint32_t s = 0; s < seg.nsects; s++) {
                            struct section_64 sect;
                            if (safe_read_bytes(sectAddr, &sect, sizeof(sect)) && strncmp(sect.sectname, "__text", 6) == 0) {
                                textStart = sect.addr + slide;
                                textSize = sect.size;
                                break;
                            }
                            sectAddr += sizeof(struct section_64);
                        }
                    }
                }
            }
            cmdAddr += lc.cmdsize;
        }
    }

    NSMutableArray<NSNumber *> *subQueue = [NSMutableArray array];
    NSMutableSet<NSNumber *> *seenSubs = [NSMutableSet set];

    // 1. Auth Gate (0x124b080 .. 0x124b200) & its direct callees (0x1c572c, 0x1a7f68)
    [report appendString:@"\n==================== 1. AUTH GATE (0x124b080..0x124b200) ====================\n"];
    disassemble_detailed(meemoBase + 0x124b080,
                         meemoBase + 0x124b200,
                         150,
                         meemoBase,
                         textStart,
                         textSize,
                         @"AuthGate_0x124b080 (Full Range)",
                         methodMap,
                         subQueue,
                         seenSubs,
                         report);

    disassemble_detailed(meemoBase + 0x1c572c,
                         0,
                         150,
                         meemoBase,
                         textStart,
                         textSize,
                         @"AuthGate_Helper_0x1c572c",
                         methodMap,
                         nil,
                         nil,
                         report);

    disassemble_detailed(meemoBase + 0x1a7f68,
                         0,
                         150,
                         meemoBase,
                         textStart,
                         textSize,
                         @"AuthGate_Helper_0x1a7f68",
                         methodMap,
                         nil,
                         nil,
                         report);

    // 2. Server Response Handlers: 0x90f94 & 0x88958 (plus block invoke pointer check if struct)
    [report appendString:@"\n==================== 2. SERVER RESPONSE HANDLERS (0x90f94 & 0x88958) ====================\n"];
    uintptr_t handlerOffsets[2] = { 0x90f94, 0x88958 };
    for (int h = 0; h < 2; h++) {
        uintptr_t hAddr = meemoBase + handlerOffsets[h];
        // Also check if hAddr is a Block_literal_1 whose +0x10 is the invoke pointer
        uint64_t invokeCandidate = 0;
        if (safe_read_bytes(hAddr + 0x10, &invokeCandidate, sizeof(uint64_t))) {
            uintptr_t cleanInvoke = strip_pac(invokeCandidate);
            if (cleanInvoke >= textStart && cleanInvoke < (textStart + textSize) && (cleanInvoke % 4 == 0)) {
                [report appendFormat:@"[*] 0x%lx has Block invoke pointer -> MeemoApp + 0x%lx\n",
                 (unsigned long)handlerOffsets[h], (unsigned long)(cleanInvoke - meemoBase)];
                record_sub_target(cleanInvoke, meemoBase, textStart, textSize, subQueue, seenSubs);
            }
        }
        NSString *hTitle = [NSString stringWithFormat:@"ResponseHandler_0x%lx", (unsigned long)handlerOffsets[h]];
        disassemble_detailed(hAddr, 0, 1200, meemoBase, textStart, textSize, hTitle, methodMap, subQueue, seenSubs, report);
    }

    // 3. Central Guard Reporter (0x125c480 .. 0x125cdb0) & Network Guard Helpers (0x125ef58 .. 0x125f450)
    [report appendString:@"\n==================== 3. CENTRAL GUARD REPORTER (0x125c480..0x125cdb0) ====================\n"];
    disassemble_detailed(meemoBase + 0x125c480,
                         meemoBase + 0x125cdb0,
                         700,
                         meemoBase,
                         textStart,
                         textSize,
                         @"GuardReporter_0x125c480..0x125cdb0 (Includes 0x125c584)",
                         methodMap,
                         nil,
                         nil,
                         report);

    [report appendString:@"\n==================== 3B. NETGUARD HELPERS (0x125ef58..0x125f450) ====================\n"];
    disassemble_detailed(meemoBase + 0x125ef58,
                         meemoBase + 0x125f450,
                         400,
                         meemoBase,
                         textStart,
                         textSize,
                         @"NetGuardHelpers_0x125ef58..0x125f450",
                         methodMap,
                         nil,
                         nil,
                         report);

    // 4. Disassemble discovered sub-functions / inner blocks (up to 16)
    [report appendString:@"\n==================== 4. DISCOVERED SUB-FUNCTIONS & INNER BLOCKS ====================\n"];
    NSUInteger idx = 0;
    while (idx < subQueue.count && idx < 16) {
        uintptr_t subAddr = subQueue[idx].unsignedLongValue;
        idx++;
        NSString *subTitle = [NSString stringWithFormat:@"Sub_0x%lx", (unsigned long)(subAddr - meemoBase)];
        disassemble_detailed(subAddr, 0, 800, meemoBase, textStart, textSize, subTitle, methodMap, subQueue, seenSubs, report);
    }

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"meemo_handlers_disasm.txt"];
    [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[MeemoHandlersConsole shared] displayText:report];
}

// ==========================================
// 4. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_handlers_disasm(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[MeemoHandlersConsole shared] setupUI];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                run_handlers_disasm();
            });
        });
    });
}
