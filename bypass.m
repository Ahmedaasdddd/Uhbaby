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

// ==========================================
// 2. Top-Most Passthrough Console
// ==========================================
@interface FinalCheckWindow : UIWindow
@end

@implementation FinalCheckWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hitView = [super hitTest:point withEvent:event];
    if (hitView == self || hitView == self.rootViewController.view) {
        return nil;
    }
    return hitView;
}
@end

@interface MeemoFinalCheckConsole : NSObject
@property (nonatomic, strong) FinalCheckWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, strong) NSTimer *topGuardTimer;
+ (instancetype)shared;
- (void)setupUI;
- (void)displayText:(NSString *)text;
@end

static void run_final_precheck(void);

@implementation MeemoFinalCheckConsole

+ (instancetype)shared {
    static MeemoFinalCheckConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MeemoFinalCheckConsole alloc] init];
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
        self.consoleWindow = [[FinalCheckWindow alloc] initWithWindowScene:targetScene];
        self.consoleWindow.frame = screenBounds;
    } else {
        self.consoleWindow = [[FinalCheckWindow alloc] initWithFrame:screenBounds];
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
    [self.toggleBtn setTitle:@"PRE-UNLOCK CHECK [0-HOOK]" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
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
    titleLbl.text = @"Helper Check & Slot Generator";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Checking 0x1c572c, 0x1a7f68, 0x1c799c & slots...\n";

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
// 3. Disassemble Helper & Read Live Values
// ==========================================
static void dump_raw_insns(uintptr_t startAddr, uint32_t count, uintptr_t meemoBase, NSString *title, NSMutableString *out) {
    [out appendFormat:@"\n=== %@ (@ MeemoApp + 0x%lx) ===\n", title, (unsigned long)(startAddr - meemoBase)];
    uint64_t adrpPages[32] = {0};
    BOOL adrpValid[32] = {NO};

    for (uint32_t i = 0; i < count; i++) {
        uintptr_t pc = startAddr + (i * 4);
        uint32_t insn = 0;
        if (!safe_read_bytes(pc, &insn, 4)) break;
        uintptr_t relOff = pc - meemoBase;
        NSString *note = @"";

        if ((insn & 0x9F000000) == 0x90000000) {
            uint32_t rd = insn & 0x1F;
            uint64_t immlo = (insn >> 29) & 0x3;
            uint64_t immhi = (insn >> 5) & 0x7FFFF;
            int64_t imm = (int64_t)((immhi << 2) | immlo);
            if (imm & 0x100000) imm |= ~0x1FFFFFULL;
            adrpPages[rd] = (pc & ~0xFFFULL) + (uint64_t)(imm << 12);
            adrpValid[rd] = YES;
            note = [NSString stringWithFormat:@"ADRP X%u -> 0x%llx", rd, adrpPages[rd] - meemoBase];
        } else if ((insn & 0xFF800000) == 0x91000000) {
            uint32_t rd = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            if ((insn >> 22) & 0x1) imm12 <<= 12;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t target = adrpPages[rn] + imm12;
                adrpPages[rd] = target;
                adrpValid[rd] = YES;
                note = [NSString stringWithFormat:@"ADD X%u -> MeemoApp + 0x%lx", rd, (unsigned long)(target - meemoBase)];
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
                uintptr_t addr = adrpPages[rn] + off;
                uint64_t val = 0;
                safe_read_bytes(addr, &val, (size_t)scale);
                note = [NSString stringWithFormat:@"LDR [MeemoApp + 0x%lx] (cur=0x%llx)", (unsigned long)(addr - meemoBase), val];
            }
            if (rt < 31) adrpValid[rt] = NO;
        } else if ((insn & 0xFC000000) == 0x94000000) {
            int64_t off = (int64_t)(insn & 0x03FFFFFF);
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            note = [NSString stringWithFormat:@"BL MeemoApp + 0x%lx", (unsigned long)(target - meemoBase)];
        } else if (insn == 0xD65F03C0 || insn == 0xD65F0FFF || insn == 0xD65F0BFF) {
            note = @"RET";
        }
        [out appendFormat:@"  +0x%lx: [%08x] %@\n", (unsigned long)relOff, insn, note];
    }
}

static void run_final_precheck(void) {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== MeemoApp FINAL PRE-UNLOCK CHECK (0 HOOKS) ===\n"];

    uintptr_t meemoBase = 0;
    Class nvxCls = objc_getClass("NVX_8A41C0");
    if (nvxCls) {
        Dl_info info;
        IMP imp = class_getMethodImplementation(object_getClass(nvxCls), NSSelectorFromString(@"sharedBootstrap"));
        if (dladdr((void *)imp, &info) && info.dli_fbase) {
            meemoBase = (uintptr_t)info.dli_fbase;
        }
    }

    if (meemoBase == 0) {
        [report appendString:@"ERROR: MeemoApp base not found.\n"];
        [[MeemoFinalCheckConsole shared] displayText:report];
        return;
    }

    [report appendFormat:@"[*] MeemoApp Base = 0x%lx\n", (unsigned long)meemoBase];

    // 1. Read XOR Key Pair & Compute Exact Required Value for 0x5e05f30
    uint64_t val_f28 = 0, val_f30 = 0;
    safe_read_bytes(meemoBase + 0x5e05f28, &val_f28, 8);
    safe_read_bytes(meemoBase + 0x5e05f30, &val_f30, 8);
    uintptr_t addr_f28 = meemoBase + 0x5e05f28;
    uint64_t targetXor = (uint64_t)addr_f28 ^ 0xa59c3e71d4826b0fULL;
    uint64_t required_f30 = val_f28 ^ targetXor;
    [report appendFormat:@"[*] 0x5e05f28 = 0x%016llx\n[*] 0x5e05f30 (cur) = 0x%016llx\n[*] 0x5e05f30 (req) = 0x%016llx\n",
     val_f28, val_f30, required_f30];

    // 2. Call Read-Only Gate Helpers 0x1c572c & 0x1a7f68 to verify their live return values
    float (*fn_1c572c)(void) = (float (*)(void))(meemoBase + 0x1c572c);
    uint32_t (*fn_1a7f68)(void) = (uint32_t (*)(void))(meemoBase + 0x1a7f68);

    float s0Val = fn_1c572c();
    uint32_t s0Bits = 0;
    memcpy(&s0Bits, &s0Val, sizeof(uint32_t));
    BOOL cond3Pass = (s0Bits > 0x3f77cb91U);

    uint32_t w0Val = fn_1a7f68();
    BOOL cond4Pass = ((w0Val & 1) != 0);

    [report appendFormat:@"[*] Helper 0x1c572c -> float=%.6f (bits=0x%08x, req > 0x3f77cb91) -> PASS=%d\n",
     s0Val, s0Bits, cond3Pass];
    [report appendFormat:@"[*] Helper 0x1a7f68 -> ret=0x%x -> PASS=%d\n", w0Val, cond4Pass];

    // 3. Inspect Live sharedProvider Slots
    Class providerCls = objc_getClass("NVX_B809F4");
    if (providerCls && [providerCls respondsToSelector:NSSelectorFromString(@"sharedProvider")]) {
        id provider = ((id (*)(id, SEL))objc_msgSend)(providerCls, NSSelectorFromString(@"sharedProvider"));
        if (provider) {
            NSUInteger count = ((NSUInteger (*)(id, SEL))objc_msgSend)(provider, NSSelectorFromString(@"populatedSlotCount"));
            id snapshot = ((id (*)(id, SEL))objc_msgSend)(provider, NSSelectorFromString(@"snapshotAllSlots"));
            [report appendFormat:@"[*] sharedProvider populatedSlotCount = %lu\n[*] snapshotAllSlots = %@\n",
             (unsigned long)count, snapshot];
        }
    }

    // 4. Disassemble 0x1c799c (GNames / GUObjectArray Slot Resolver) & 0x124b108..0x124b1c0
    dump_raw_insns(meemoBase + 0x124b108, 46, meemoBase, @"PostGate_SlotLoader_0x124b108", report);
    dump_raw_insns(meemoBase + 0x1c799c, 60, meemoBase, @"SlotResolver_0x1c799c", report);

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"meemo_final_precheck.txt"];
    [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[MeemoFinalCheckConsole shared] displayText:report];
}

// ==========================================
// 4. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_final_precheck(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[MeemoFinalCheckConsole shared] setupUI];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                run_final_precheck();
            });
        });
    });
}
