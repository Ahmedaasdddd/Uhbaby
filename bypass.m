#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach-o/loader.h>

// ==========================================
// 1. Safe Memory Reader (Crash-Free, 0 Hooks)
// ==========================================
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

static NSString *resolve_pointer_string(uintptr_t ptr) {
    if (ptr < 0x100000000ULL) return nil;
    // Direct C string check
    NSString *direct = safe_read_cstring(ptr, 300);
    if (direct.length >= 2) return direct;

    // Objective-C CFString literal struct check (+0x10 holds C string pointer)
    uint64_t cfDataPtr = 0;
    if (safe_read_bytes(ptr + 0x10, &cfDataPtr, sizeof(uint64_t))) {
        cfDataPtr &= 0x0000FFFFFFFFFFFFULL;
        if (cfDataPtr >= 0x100000000ULL) {
            NSString *cfStr = safe_read_cstring(cfDataPtr, 300);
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

@interface MeemoDisasmConsole : NSObject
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

static void inspect_meemo_internals(void);

@implementation MeemoDisasmConsole

+ (instancetype)shared {
    static MeemoDisasmConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MeemoDisasmConsole alloc] init];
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
    self.toggleBtn.frame = CGRectMake(16, 42, 150, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"MEEMO DUMP [0-HOOK]" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightBold];
    [self.toggleBtn addTarget:self action:@selector(toggleConsole) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    [self.toggleBtn addGestureRecognizer:pan];

    CGFloat w = MIN(screenBounds.size.width - 32, 460);
    CGFloat h = 225;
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
    titleLbl.text = @"MeemoApp INTERNALS";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Inspecting MeemoApp + 0x703b0...\n";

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
    inspect_meemo_internals();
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
// 3. ARM64 Function & String Analyzer
// ==========================================
static NSString *describe_address(uintptr_t addr, uintptr_t meemoBase) {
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
    if (meemoBase > 0 && addr > meemoBase && (addr - meemoBase) < 0x2000000) {
        return [NSString stringWithFormat:@"MeemoApp + 0x%lx", (unsigned long)(addr - meemoBase)];
    }
    return [NSString stringWithFormat:@"0x%lx", (unsigned long)addr];
}

static void disassemble_arm64_func(uintptr_t funcAddr,
                                   uintptr_t meemoBase,
                                   NSString *funcLabel,
                                   NSDictionary<NSNumber *, NSString *> *methodMap,
                                   NSMutableString *out) {
    [out appendFormat:@"\n=== FUNCTION DISASM: %@ (@ MeemoApp + 0x%lx) ===\n",
     funcLabel, (unsigned long)(funcAddr - meemoBase)];

    uint64_t adrpPages[32] = {0};
    BOOL adrpValid[32] = {NO};

    for (uint32_t i = 0; i < 450; i++) {
        uintptr_t pc = funcAddr + (i * 4);
        uint32_t insn = 0;
        if (!safe_read_bytes(pc, &insn, sizeof(uint32_t))) {
            [out appendString:@"  [Unreadable memory]\n"];
            break;
        }

        uintptr_t relOff = pc - meemoBase;

        // ADRP Xd, #page
        if ((insn & 0x9F000000) == 0x90000000) {
            uint32_t rd = insn & 0x1F;
            uint64_t immlo = (insn >> 29) & 0x3;
            uint64_t immhi = (insn >> 5) & 0x7FFFF;
            int64_t imm = (int64_t)((immhi << 2) | immlo);
            if (imm & 0x100000) imm |= ~0x1FFFFFULL;
            adrpPages[rd] = (pc & ~0xFFFULL) + (uint64_t)(imm << 12);
            adrpValid[rd] = YES;
        }
        // ADD Xd, Xn, #imm12
        else if ((insn & 0xFF800000) == 0x91000000) {
            uint32_t rd = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            if ((insn >> 22) & 0x1) imm12 <<= 12;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t target = adrpPages[rn] + imm12;
                adrpPages[rd] = target;
                adrpValid[rd] = YES;
                NSString *str = resolve_pointer_string(target);
                if (str) {
                    [out appendFormat:@"  +0x%lx: REF %@ -> %@\n",
                     (unsigned long)relOff, describe_address(target, meemoBase), str];
                }
            } else {
                adrpValid[rd] = NO;
            }
        }
        // LDR Xt, [Xn, #uimm] (64-bit unsigned offset)
        else if ((insn & 0xFFC00000) == 0xF9400000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = ((insn >> 10) & 0xFFF) * 8;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t ptrAddr = adrpPages[rn] + imm12;
                uint64_t loadedVal = 0;
                if (safe_read_bytes(ptrAddr, &loadedVal, sizeof(uint64_t))) {
                    loadedVal &= 0x0000FFFFFFFFFFFFULL;
                    NSString *str = resolve_pointer_string(loadedVal);
                    if (str) {
                        [out appendFormat:@"  +0x%lx: LDR %@ -> %@\n",
                         (unsigned long)relOff, describe_address(loadedVal, meemoBase), str];
                    } else if (loadedVal >= 0x100000000ULL) {
                        NSString *desc = describe_address(loadedVal, meemoBase);
                        if (![desc hasPrefix:@"0x"]) {
                            [out appendFormat:@"  +0x%lx: LDR_PTR -> %@\n", (unsigned long)relOff, desc];
                        }
                    }
                }
            }
            adrpValid[rt] = NO;
        }
        // BL #imm26
        else if ((insn & 0xFC000000) == 0x94000000) {
            uint32_t imm26 = insn & 0x03FFFFFF;
            int64_t off = (int64_t)imm26;
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            NSString *mName = methodMap[@(target - meemoBase)];
            if (mName) {
                [out appendFormat:@"  +0x%lx: BL %@ (MeemoApp + 0x%lx)\n",
                 (unsigned long)relOff, mName, (unsigned long)(target - meemoBase)];
            } else {
                [out appendFormat:@"  +0x%lx: BL %@\n",
                 (unsigned long)relOff, describe_address(target, meemoBase)];
            }
        }
        // RET / RETAA / RETAB
        else if (insn == 0xD65F03C0 || insn == 0xD65F0FFF || insn == 0xD65F0BFF) {
            [out appendFormat:@"  +0x%lx: RET\n", (unsigned long)relOff];
            if (i > 4) break;
        }
    }
}

static void scan_meemo_cstrings(uintptr_t meemoBase, NSMutableString *out) {
    struct mach_header_64 hdr;
    if (!safe_read_bytes(meemoBase, &hdr, sizeof(hdr))) return;
    if (hdr.magic != MH_MAGIC_64) return;

    uintptr_t cmdAddr = meemoBase + sizeof(struct mach_header_64);
    uintptr_t slide = 0;
    BOOL slideFound = NO;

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
                if (strcmp(seg.segname, "__TEXT") == 0) {
                    uintptr_t sectAddr = cmdAddr + sizeof(struct segment_command_64);
                    for (uint32_t s = 0; s < seg.nsects; s++) {
                        struct section_64 sect;
                        if (safe_read_bytes(sectAddr, &sect, sizeof(sect))) {
                            if (strncmp(sect.sectname, "__cstring", 9) == 0) {
                                uintptr_t start = sect.addr + slide;
                                uintptr_t end = start + sect.size;
                                [out appendFormat:@"\n--- 4. MeemoApp FILTERED CSTRINGS (size: 0x%llx) ---\n", sect.size];

                                NSArray *keywords = @[@"http", @"server-vip", @"vpn", @"proxy", @"utun", @"verify",
                                                      @"network", @"license", @"invalid", @"admin", @"token",
                                                      @"key", @"auth", @"udid", @"hwid", @"expire", @"status", @"success"];
                                uintptr_t cur = start;
                                int printed = 0;
                                while (cur < end && printed < 220) {
                                    NSString *str = safe_read_cstring(cur, 280);
                                    if (str.length > 0) {
                                        NSString *low = str.lowercaseString;
                                        BOOL match = NO;
                                        for (NSString *kw in keywords) {
                                            if ([low containsString:kw]) {
                                                match = YES;
                                                break;
                                            }
                                        }
                                        if (match) {
                                            [out appendFormat:@"  +0x%lx: \"%@\"\n",
                                             (unsigned long)(cur - meemoBase), str];
                                            printed++;
                                        }
                                        cur += str.length + 1;
                                    } else {
                                        cur++;
                                    }
                                }
                            }
                        }
                        sectAddr += sizeof(struct section_64);
                    }
                }
            }
        }
        cmdAddr += lc.cmdsize;
    }
}

static void inspect_meemo_internals(void) {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== MeemoApp INTERNALS & DISASM REPORT (0 HOOKS) ===\n\n"];

    uintptr_t meemoBase = 0;
    NSMutableDictionary<NSNumber *, NSString *> *methodMap = [NSMutableDictionary dictionary];

    // 1. Dump all methods & ivars of r8W4jQ, n3C4a5, s8W9jK, v1P2qR, k7V2m
    [report appendString:@"--- 1. ALL METHODS & IVARS OF r8W4jQ & n3C4a5 ---\n"];
    NSArray *targetClasses = @[@"r8W4jQ", @"n3C4a5", @"s8W9jK", @"v1P2qR", @"k7V2m"];
    for (NSString *cName in targetClasses) {
        Class cls = objc_getClass(cName.UTF8String);
        if (!cls) {
            [report appendFormat:@"Class %@ not found\n", cName];
            continue;
        }
        [report appendFormat:@"Class: %@\n", cName];
        unsigned int mCount = 0;
        Method *methods = class_copyMethodList(cls, &mCount);
        for (unsigned int i = 0; i < mCount; i++) {
            SEL sel = method_getName(methods[i]);
            IMP imp = method_getImplementation(methods[i]);
            Dl_info info;
            if (dladdr((void *)imp, &info) && info.dli_fname) {
                if (meemoBase == 0 && strstr(info.dli_fname, "MeemoApp")) {
                    meemoBase = (uintptr_t)info.dli_fbase;
                }
                uintptr_t off = (uintptr_t)imp - (uintptr_t)info.dli_fbase;
                NSString *mSig = [NSString stringWithFormat:@"[%@ %s]", cName, sel_getName(sel)];
                methodMap[@(off)] = mSig;
                [report appendFormat:@"  - [%s] -> MeemoApp + 0x%lx\n", sel_getName(sel), (unsigned long)off];
            }
        }
        if (methods) free(methods);
    }

    // 2. Collect all sibling classes in MeemoApp
    [report appendString:@"\n--- 2. ALL OBJC CLASSES INSIDE MeemoApp ---\n"];
    if (meemoBase > 0) {
        unsigned int numClasses = 0;
        Class *allClasses = objc_copyClassList(&numClasses);
        for (unsigned int i = 0; i < numClasses; i++) {
            Class c = allClasses[i];
            const char *img = class_getImageName(c);
            if (img && strstr(img, "MeemoApp")) {
                unsigned int mCount = 0;
                Method *methods = class_copyMethodList(c, &mCount);
                uintptr_t firstOff = 0;
                for (unsigned int m = 0; m < mCount; m++) {
                    IMP imp = method_getImplementation(methods[m]);
                    Dl_info info;
                    if (dladdr((void *)imp, &info) && (uintptr_t)info.dli_fbase == meemoBase) {
                        uintptr_t off = (uintptr_t)imp - meemoBase;
                        if (firstOff == 0) firstOff = off;
                        NSString *mSig = [NSString stringWithFormat:@"[%s %s]", class_getName(c), sel_getName(method_getName(methods[m]))];
                        methodMap[@(off)] = mSig;
                    }
                }
                [report appendFormat:@"  %s (methods: %u, first @ 0x%lx)\n", class_getName(c), mCount, (unsigned long)firstOff];
                if (methods) free(methods);
            }
        }
        if (allClasses) free(allClasses);

        // 3. Disassemble Log in button handler [r8W4jQ c5F2tP] @ 0x703b0 & Contact @ 0x73684
        disassemble_arm64_func(meemoBase + 0x703b0, meemoBase, @"[r8W4jQ c5F2tP] (Log in)", methodMap, report);
        disassemble_arm64_func(meemoBase + 0x73684, meemoBase, @"[r8W4jQ c6T3tP] (Contact)", methodMap, report);

        // 4. Scan MeemoApp __cstring section for URLs, VPN checks & auth keys
        scan_meemo_cstrings(meemoBase, report);
    } else {
        [report appendString:@"MeemoApp base address not found.\n"];
    }

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"meemo_internals.txt"];
    [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[MeemoDisasmConsole shared] displayText:report];
}

// ==========================================
// 4. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_disasm(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[MeemoDisasmConsole shared] setupUI];
            inspect_meemo_internals();
        });
    });
}
