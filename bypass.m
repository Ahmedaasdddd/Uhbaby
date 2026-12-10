#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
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
@interface GateCryptoPassthroughWindow : UIWindow
@end

@implementation GateCryptoPassthroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hitView = [super hitTest:point withEvent:event];
    if (hitView == self || hitView == self.rootViewController.view) {
        return nil;
    }
    return hitView;
}
@end

@interface MeemoGateCryptoConsole : NSObject
@property (nonatomic, strong) GateCryptoPassthroughWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, strong) NSTimer *topGuardTimer;
+ (instancetype)shared;
- (void)setupUI;
- (void)displayText:(NSString *)text;
@end

static void run_gate_and_crypto_scan(void);

@implementation MeemoGateCryptoConsole

+ (instancetype)shared {
    static MeemoGateCryptoConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MeemoGateCryptoConsole alloc] init];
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
        self.consoleWindow = [[GateCryptoPassthroughWindow alloc] initWithWindowScene:targetScene];
        self.consoleWindow.frame = screenBounds;
    } else {
        self.consoleWindow = [[GateCryptoPassthroughWindow alloc] initWithFrame:screenBounds];
    }

    self.consoleWindow.windowLevel = 10000000.0;
    self.consoleWindow.backgroundColor = [UIColor clearColor];
    self.consoleWindow.userInteractionEnabled = YES;

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.consoleWindow.rootViewController = vc;

    UIColor *accentCyan = [UIColor colorWithRed:0.0 green:0.95 blue:1.0 alpha:1.0];

    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.toggleBtn.frame = CGRectMake(16, 42, 178, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"GATE & CRYPTO [0-HOOK]" forState:UIControlStateNormal];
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
    titleLbl.text = @"Exact Gate, Slots & Key Scan";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Scanning AuthGate exact insns, Slots & Key Crypto...\n";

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
        run_gate_and_crypto_scan();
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
// 3. Exact Instruction & High-Level Disassemblers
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

// Prints EVERY instruction in a small range (zero skipped instructions)
static void disassemble_every_insn(uintptr_t startAddr,
                                   uintptr_t endAddr,
                                   uintptr_t meemoBase,
                                   NSString *title,
                                   NSDictionary<NSNumber *, NSString *> *methodMap,
                                   NSMutableString *out) {
    [out appendFormat:@"\n=== %@ (@ MeemoApp + 0x%lx) ===\n", title, (unsigned long)(startAddr - meemoBase)];
    uint64_t adrpPages[32] = {0};
    BOOL adrpValid[32] = {NO};
    const char *condNames[16] = {"EQ","NE","CS","CC","MI","PL","VS","VC","HI","LS","GE","LT","GT","LE","AL","NV"};

    for (uintptr_t pc = startAddr; pc < endAddr; pc += 4) {
        uint32_t insn = 0;
        if (!safe_read_bytes(pc, &insn, 4)) break;
        uintptr_t relOff = pc - meemoBase;
        NSString *decoded = nil;

        if ((insn & 0x9F000000) == 0x90000000) {
            uint32_t rd = insn & 0x1F;
            uint64_t immlo = (insn >> 29) & 0x3;
            uint64_t immhi = (insn >> 5) & 0x7FFFF;
            int64_t imm = (int64_t)((immhi << 2) | immlo);
            if (imm & 0x100000) imm |= ~0x1FFFFFULL;
            adrpPages[rd] = (pc & ~0xFFFULL) + (uint64_t)(imm << 12);
            adrpValid[rd] = YES;
            decoded = [NSString stringWithFormat:@"ADRP X%u, #0x%llx", rd, adrpPages[rd] - meemoBase];
        } else if ((insn & 0xFF800000) == 0x91000000) {
            uint32_t rd = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            if ((insn >> 22) & 0x1) imm12 <<= 12;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t target = adrpPages[rn] + imm12;
                adrpPages[rd] = target;
                adrpValid[rd] = YES;
                decoded = [NSString stringWithFormat:@"ADD X%u, X%u, #0x%llx -> MeemoApp + 0x%lx",
                           rd, rn, imm12, (unsigned long)(target - meemoBase)];
            } else {
                decoded = [NSString stringWithFormat:@"ADD X%u, X%u, #0x%llx", rd, rn, imm12];
                if (rd < 31) adrpValid[rd] = NO;
            }
        } else if ((insn & 0x3FC00000) == 0x39400000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t sizeBits = (insn >> 30) & 0x3;
            uint64_t scale = 1ULL << sizeBits;
            uint64_t off = ((insn >> 10) & 0xFFF) * scale;
            const char *mnem = (sizeBits == 0) ? "LDRB" : ((sizeBits == 1) ? "LDRH" : "LDR");
            const char *regP = (sizeBits == 3) ? "X" : "W";
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t addr = adrpPages[rn] + off;
                uint64_t val = 0;
                safe_read_bytes(addr, &val, (size_t)scale);
                decoded = [NSString stringWithFormat:@"%s %s%u, [X%u, #0x%llx] -> [MeemoApp + 0x%lx] (cur=0x%llx)",
                           mnem, regP, rt, rn, off, (unsigned long)(addr - meemoBase), val];
            } else {
                decoded = [NSString stringWithFormat:@"%s %s%u, [X%u, #0x%llx]", mnem, regP, rt, rn, off];
            }
            if (rt < 31) adrpValid[rt] = NO;
        } else if ((insn & 0x3FC00000) == 0x39000000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t sizeBits = (insn >> 30) & 0x3;
            uint64_t scale = 1ULL << sizeBits;
            uint64_t off = ((insn >> 10) & 0xFFF) * scale;
            const char *mnem = (sizeBits == 0) ? "STRB" : ((sizeBits == 1) ? "STRH" : "STR");
            const char *regP = (sizeBits == 3) ? "X" : "W";
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t addr = adrpPages[rn] + off;
                decoded = [NSString stringWithFormat:@"%s %s%u, [X%u, #0x%llx] -> [MeemoApp + 0x%lx]",
                           mnem, regP, rt, rn, off, (unsigned long)(addr - meemoBase)];
            } else {
                decoded = [NSString stringWithFormat:@"%s %s%u, [X%u, #0x%llx]", mnem, regP, rt, rn, off];
            }
        } else if ((insn & 0x7E000000) == 0x36000000) {
            BOOL isNZ = (insn >> 24) & 0x1;
            uint32_t rt = insn & 0x1F;
            uint32_t bit = (((insn >> 31) & 0x1) << 5) | ((insn >> 19) & 0x1F);
            int64_t imm14 = (int64_t)((insn >> 5) & 0x3FFF);
            if (imm14 & 0x2000) imm14 |= ~0x3FFFULL;
            uintptr_t target = pc + (uint64_t)(imm14 << 2);
            decoded = [NSString stringWithFormat:@"%s X%u, #%u -> +0x%lx",
                       isNZ ? "TBNZ" : "TBZ", rt, bit, (unsigned long)(target - meemoBase)];
        } else if ((insn & 0x7E000000) == 0x34000000) {
            BOOL isNZ = (insn >> 24) & 0x1;
            uint32_t rt = insn & 0x1F;
            int64_t imm19 = (int64_t)((insn >> 5) & 0x7FFFF);
            if (imm19 & 0x40000) imm19 |= ~0x7FFFFULL;
            uintptr_t target = pc + (uint64_t)(imm19 << 2);
            decoded = [NSString stringWithFormat:@"%s X%u -> +0x%lx",
                       isNZ ? "CBNZ" : "CBZ", rt, (unsigned long)(target - meemoBase)];
        } else if ((insn & 0xFF000010) == 0x54000000) {
            uint32_t cond = insn & 0xF;
            int64_t imm19 = (int64_t)((insn >> 5) & 0x7FFFF);
            if (imm19 & 0x40000) imm19 |= ~0x7FFFFULL;
            uintptr_t target = pc + (uint64_t)(imm19 << 2);
            decoded = [NSString stringWithFormat:@"B.%s -> +0x%lx", condNames[cond], (unsigned long)(target - meemoBase)];
        } else if ((insn & 0xFC000000) == 0x14000000) {
            int64_t off = (int64_t)(insn & 0x03FFFFFF);
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            decoded = [NSString stringWithFormat:@"B -> +0x%lx", (unsigned long)(target - meemoBase)];
        } else if ((insn & 0xFC000000) == 0x94000000) {
            int64_t off = (int64_t)(insn & 0x03FFFFFF);
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            decoded = [NSString stringWithFormat:@"BL %@", describe_address(target, meemoBase, methodMap)];
        } else if ((insn & 0x7F800000) == 0x52800000) {
            uint32_t sf = (insn >> 31) & 1;
            uint32_t rd = insn & 0x1F;
            uint32_t hw = (insn >> 21) & 3;
            uint64_t imm16 = (insn >> 5) & 0xFFFF;
            decoded = [NSString stringWithFormat:@"MOVZ %s%u, #0x%llx", sf ? "X" : "W", rd, imm16 << (hw * 16)];
        } else if ((insn & 0x7F200000) == 0x2A000000) {
            uint32_t sf = (insn >> 31) & 1;
            uint32_t rd = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t rm = (insn >> 16) & 0x1F;
            decoded = (rn == 31)
                ? [NSString stringWithFormat:@"MOV %s%u, %s%u", sf ? "X" : "W", rd, sf ? "X" : "W", rm]
                : [NSString stringWithFormat:@"ORR %s%u, %s%u, %s%u", sf ? "X" : "W", rd, sf ? "X" : "W", rn, sf ? "X" : "W", rm];
        } else if ((insn & 0x7F80001F) == 0x7100001F) {
            uint32_t sf = (insn >> 31) & 1;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            decoded = [NSString stringWithFormat:@"CMP %s%u, #0x%llx", sf ? "X" : "W", rn, imm12];
        } else if ((insn & 0x7FE00000) == 0x1A800000) {
            uint32_t sf = (insn >> 31) & 1;
            uint32_t rd = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t rm = (insn >> 16) & 0x1F;
            uint32_t cond = (insn >> 12) & 0xF;
            decoded = [NSString stringWithFormat:@"CSEL/CSINC %s%u, %s%u, %s%u, %s",
                       sf ? "X" : "W", rd, sf ? "X" : "W", rn, sf ? "X" : "W", rm, condNames[cond]];
        } else if (insn == 0xD65F03C0 || insn == 0xD65F0FFF || insn == 0xD65F0BFF) {
            decoded = @"RET";
        } else {
            decoded = [NSString stringWithFormat:@"RAW 0x%08x", insn];
        }

        [out appendFormat:@"  +0x%lx: [%08x] %@\n", (unsigned long)relOff, insn, decoded];
    }
}

static void disassemble_summary_range(uintptr_t startAddr,
                                      uintptr_t endAddr,
                                      uintptr_t meemoBase,
                                      uintptr_t textStart,
                                      uintptr_t textSize,
                                      NSString *title,
                                      NSDictionary<NSNumber *, NSString *> *methodMap,
                                      NSMutableString *out) {
    [out appendFormat:@"\n=== %@ (@ MeemoApp + 0x%lx) ===\n", title, (unsigned long)(startAddr - meemoBase)];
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
                NSString *str = resolve_pointer_string(target);
                if (str) {
                    [out appendFormat:@"  +0x%lx: STR %@ -> %@\n", (unsigned long)relOff, describe_address(target, meemoBase, methodMap), str];
                } else if (target >= textStart && target < (textStart + textSize) && (target % 4 == 0) && target != pc) {
                    [out appendFormat:@"  +0x%lx: CODE_PTR -> %@\n", (unsigned long)relOff, describe_address(target, meemoBase, methodMap)];
                } else if (target > meemoBase && (target - meemoBase) < 0x8000000) {
                    [out appendFormat:@"  +0x%lx: DATA X%u -> MeemoApp + 0x%lx\n", (unsigned long)relOff, rd, (unsigned long)(target - meemoBase)];
                }
            } else if (rd < 31) { adrpValid[rd] = NO; }
        } else if ((insn & 0xFFC00000) == 0xF9400000 || (insn & 0xFFC00000) == 0xB9400000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t sizeBits = (insn >> 30) & 0x3;
            uint64_t scale = (sizeBits == 3) ? 8 : 4;
            uint64_t imm12 = ((insn >> 10) & 0xFFF) * scale;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t ptrAddr = adrpPages[rn] + imm12;
                if (sizeBits == 3) {
                    uint64_t loadedVal = 0;
                    if (safe_read_bytes(ptrAddr, &loadedVal, 8)) {
                        uintptr_t cleanVal = strip_pac(loadedVal);
                        NSString *str = resolve_pointer_string(cleanVal);
                        if (str) {
                            [out appendFormat:@"  +0x%lx: LDR_STR %@ -> %@\n", (unsigned long)relOff, describe_address(cleanVal, meemoBase, methodMap), str];
                        } else if (ptrAddr > meemoBase && (ptrAddr - meemoBase) < 0x8000000) {
                            [out appendFormat:@"  +0x%lx: LDR_GLOBAL X%u <- [MeemoApp + 0x%lx] (val=0x%llx)\n",
                             (unsigned long)relOff, rt, (unsigned long)(ptrAddr - meemoBase), loadedVal];
                        }
                    }
                }
            }
            if (rt < 31) adrpValid[rt] = NO;
        } else if ((insn & 0xFC000000) == 0x94000000) {
            int64_t off = (int64_t)(insn & 0x03FFFFFF);
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            [out appendFormat:@"  +0x%lx: BL %@\n", (unsigned long)relOff, describe_address(target, meemoBase, methodMap)];
        } else if (insn == 0xD65F03C0 || insn == 0xD65F0FFF || insn == 0xD65F0BFF) {
            [out appendFormat:@"  +0x%lx: RET\n", (unsigned long)relOff];
        }
    }
}

static void run_gate_and_crypto_scan(void) {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== MeemoApp EXACT GATE, SLOT STORAGE & KEY CRYPTO SCAN (0 HOOKS) ===\n"];

    uintptr_t meemoBase = 0;
    NSMutableDictionary<NSNumber *, NSString *> *methodMap = [NSMutableDictionary dictionary];
    NSMutableArray<NSString *> *interestingSelectors = [NSMutableArray array];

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
                    const char *selName = sel_getName(method_getName(methods[m]));
                    Dl_info info;
                    if (dladdr((void *)imp, &info) && info.dli_fname && strstr(info.dli_fname, "MeemoApp")) {
                        if (meemoBase == 0) meemoBase = (uintptr_t)info.dli_fbase;
                        uintptr_t off = (uintptr_t)imp - meemoBase;
                        NSString *prefix = (k == 1) ? @"+" : @"-";
                        NSString *sig = [NSString stringWithFormat:@"%@[%@ %s]", prefix, cName, selName];
                        methodMap[@(off)] = sig;

                        if (strstr(selName, "Slot") || strstr(selName, "slot") ||
                            strstr(selName, "Offset") || strstr(selName, "offset") ||
                            strstr(selName, "GName") || strstr(selName, "GUObject") ||
                            strstr(selName, "Provider") || strstr(selName, "provider") ||
                            strstr(selName, "crv_") || strstr(selName, "seal") ||
                            strstr(selName, "Authorized")) {
                            [interestingSelectors addObject:[NSString stringWithFormat:@"  %@ -> +0x%lx", sig, (unsigned long)off]];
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
        [[MeemoGateCryptoConsole shared] displayText:report];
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

    // 1. Exact Instruction Dump of AuthGate (0x124b080..0x124b108) & Helper Endings
    [report appendString:@"\n==================== 1. EXACT AUTHGATE INSTRUCTIONS ====================\n"];
    disassemble_every_insn(meemoBase + 0x124b080, meemoBase + 0x124b108, meemoBase, @"AuthGate_0x124b080_Exact", methodMap, report);
    disassemble_every_insn(meemoBase + 0x1c6340, meemoBase + 0x1c63b4, meemoBase, @"Helper_0x1c572c_Epilogue", methodMap, report);
    disassemble_every_insn(meemoBase + 0x1a8ba0, meemoBase + 0x1a8c18, meemoBase, @"Helper_0x1a7f68_Epilogue", methodMap, report);

    // 2. Live NVX_8A41C0 Singleton State
    [report appendString:@"\n==================== 2. LIVE NVX_8A41C0 SINGLETON STATE ====================\n"];
    Class nvxCls = objc_getClass("NVX_8A41C0");
    if (nvxCls && [nvxCls respondsToSelector:NSSelectorFromString(@"sharedBootstrap")]) {
        id bootstrap = ((id (*)(id, SEL))objc_msgSend)(nvxCls, NSSelectorFromString(@"sharedBootstrap"));
        uintptr_t instAddr = (uintptr_t)(__bridge void *)bootstrap;
        [report appendFormat:@"[*] sharedBootstrap instance = 0x%lx\n", (unsigned long)instAddr];
        if (instAddr > 0x100000000ULL) {
            uint8_t flags[8] = {0};
            safe_read_bytes(instAddr + 0x8, flags, 8);
            [report appendFormat:@"  +0x8 _runtimeStarted=%u, +0x9 _launchAuthorized=%u, +0xa _observers=%u, +0xb _menuVisible=%u\n",
             flags[0], flags[1], flags[2], flags[3]];

            uint8_t sdkFlags[4] = {0};
            uint64_t gnamesPtr = 0, guobjPtr = 0;
            int32_t gnamesCnt = 0, guobjCnt = 0;
            uint8_t sdkReady = 0;
            safe_read_bytes(instAddr + 0xd8, sdkFlags, 4);
            safe_read_bytes(instAddr + 0xe0, &gnamesPtr, 8);
            safe_read_bytes(instAddr + 0xe8, &guobjPtr, 8);
            safe_read_bytes(instAddr + 0xf0, &gnamesCnt, 4);
            safe_read_bytes(instAddr + 0xf4, &guobjCnt, 4);
            safe_read_bytes(instAddr + 0xf8, &sdkReady, 1);
            [report appendFormat:@"  _sdkInspectionState: gnamesPresent=%u (0x%llx, cnt=%d), guobjPresent=%u (0x%llx, cnt=%d), sdkReady=%u\n",
             sdkFlags[0], gnamesPtr, gnamesCnt, sdkFlags[1], guobjPtr, guobjCnt, sdkReady];
        }
    }

    // 3. Slot & Offset Methods + Provider Storage Disasm (0x1297fc0..0x1299100)
    [report appendString:@"\n==================== 3. SLOT & OFFSET METHODS + STORAGE ====================\n"];
    [report appendFormat:@"[*] Matched MeemoApp selectors (%lu):\n%@\n",
     (unsigned long)interestingSelectors.count, [interestingSelectors componentsJoinedByString:@"\n"]];

    disassemble_summary_range(meemoBase + 0x1297fc0, meemoBase + 0x1299100, meemoBase, textStart, textSize,
                              @"Provider_Slots_And_JSON_Parser (0x1297fc0..0x1299100)", methodMap, report);

    // 4. Lightweight Check: Key Crypto, Endpoints & Guards (for future Proxyman use)
    [report appendString:@"\n==================== 4. LIGHTWEIGHT KEY CRYPTO & ENDPOINT REFERENCE ====================\n"];
    disassemble_summary_range(meemoBase + 0x97184, meemoBase + 0x97600, meemoBase, textStart, textSize,
                              @"_CRV_CoreGate_Endpoints (0x97184..0x97600)", methodMap, report);
    disassemble_summary_range(meemoBase + 0x98214, meemoBase + 0x98900, meemoBase, textStart, textSize,
                              @"_CRV_CoreGate_SyncRequest (0x98214..0x98900)", methodMap, report);
    disassemble_every_insn(meemoBase + 0x91418, meemoBase + 0x91468, meemoBase,
                           @"ECDSA_PublicKey_Loader (0x91418..0x91468)", methodMap, report);

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"meemo_gate_and_crypto_scan.txt"];
    [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[MeemoGateCryptoConsole shared] displayText:report];
}

// ==========================================
// 4. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_gate_crypto_scan(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[MeemoGateCryptoConsole shared] setupUI];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                run_gate_and_crypto_scan();
            });
        });
    });
}
