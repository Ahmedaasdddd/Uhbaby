#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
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
@interface HelpersDetailWindow : UIWindow
@end

@implementation HelpersDetailWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hitView = [super hitTest:point withEvent:event];
    if (hitView == self || hitView == self.rootViewController.view) {
        return nil;
    }
    return hitView;
}
@end

@interface MeemoHelpersDetailConsole : NSObject
@property (nonatomic, strong) HelpersDetailWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, strong) NSTimer *topGuardTimer;
+ (instancetype)shared;
- (void)setupUI;
- (void)displayText:(NSString *)text;
@end

static void run_helpers_detail_scan(void);

@implementation MeemoHelpersDetailConsole

+ (instancetype)shared {
    static MeemoHelpersDetailConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MeemoHelpersDetailConsole alloc] init];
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
        self.consoleWindow = [[HelpersDetailWindow alloc] initWithWindowScene:targetScene];
        self.consoleWindow.frame = screenBounds;
    } else {
        self.consoleWindow = [[HelpersDetailWindow alloc] initWithFrame:screenBounds];
    }

    self.consoleWindow.windowLevel = 10000000.0;
    self.consoleWindow.backgroundColor = [UIColor clearColor];
    self.consoleWindow.userInteractionEnabled = YES;

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.consoleWindow.rootViewController = vc;

    UIColor *accentCyan = [UIColor colorWithRed:0.0 green:0.95 blue:1.0 alpha:1.0];

    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.toggleBtn.frame = CGRectMake(16, 42, 182, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"HELPERS DETAIL [0-HOOK]" forState:UIControlStateNormal];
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
    titleLbl.text = @"Helper Inputs & SDK Init";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Extracting symbols/strings inside 0x1c572c, 0x1a7f68, 0x5c1914 & 0x124cad0...\n";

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
// 3. Symbol & String Reference Extractor
// ==========================================
static NSString *describe_symbol(uintptr_t rawAddr, uintptr_t meemoBase) {
    uintptr_t addr = strip_pac(rawAddr);
    Dl_info info;
    if (dladdr((void *)addr, &info) && info.dli_fname) {
        const char *shortName = strrchr(info.dli_fname, '/');
        shortName = shortName ? shortName + 1 : info.dli_fname;
        uintptr_t off = addr - (uintptr_t)info.dli_fbase;
        if (info.dli_sname) {
            return [NSString stringWithFormat:@"%s (%s + 0x%lx)", info.dli_sname, shortName, (unsigned long)off];
        }
        return [NSString stringWithFormat:@"%s + 0x%lx", shortName, (unsigned long)off];
    }
    if (meemoBase > 0 && addr > meemoBase && (addr - meemoBase) < 0x8000000) {
        return [NSString stringWithFormat:@"MeemoApp + 0x%lx", (unsigned long)(addr - meemoBase)];
    }
    return nil;
}

static void extract_refs_in_range(uintptr_t startAddr,
                                  uintptr_t endAddr,
                                  uintptr_t meemoBase,
                                  NSString *title,
                                  NSMutableString *out) {
    [out appendFormat:@"\n=== %@ (@ MeemoApp + 0x%lx .. 0x%lx) ===\n",
     title, (unsigned long)(startAddr - meemoBase), (unsigned long)(endAddr - meemoBase)];

    uint64_t adrpPages[32] = {0};
    BOOL adrpValid[32] = {NO};
    NSMutableSet<NSString *> *seen = [NSMutableSet set];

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
                    NSString *line = [NSString stringWithFormat:@"STR %@", str];
                    if (![seen containsObject:line]) {
                        [seen addObject:line];
                        [out appendFormat:@"  +0x%lx: %@\n", (unsigned long)relOff, line];
                    }
                }
            } else if (rd < 31) {
                adrpValid[rd] = NO;
            }
        } else if ((insn & 0xFFC00000) == 0xF9400000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint64_t off = ((insn >> 10) & 0xFFF) * 8;
            if (rn < 31 && adrpValid[rn]) {
                uintptr_t ptrAddr = adrpPages[rn] + off;
                uint64_t loadedVal = 0;
                if (safe_read_bytes(ptrAddr, &loadedVal, 8) && loadedVal > 0x100000000ULL) {
                    uintptr_t cleanVal = strip_pac(loadedVal);
                    NSString *str = resolve_pointer_string(cleanVal);
                    if (str) {
                        NSString *line = [NSString stringWithFormat:@"LDR_STR %@", str];
                        if (![seen containsObject:line]) {
                            [seen addObject:line];
                            [out appendFormat:@"  +0x%lx: %@\n", (unsigned long)relOff, line];
                        }
                    } else {
                        NSString *sym = describe_symbol(cleanVal, meemoBase);
                        if (sym && ![sym hasPrefix:@"MeemoApp + 0x11"]) {
                            NSString *line = [NSString stringWithFormat:@"LDR_SYM %@", sym];
                            if (![seen containsObject:line]) {
                                [seen addObject:line];
                                [out appendFormat:@"  +0x%lx: %@\n", (unsigned long)relOff, line];
                            }
                        }
                    }
                }
            }
            if (rt < 31) adrpValid[rt] = NO;
        } else if ((insn & 0xFC000000) == 0x94000000) {
            int64_t off = (int64_t)(insn & 0x03FFFFFF);
            if (off & 0x02000000) off |= ~0x03FFFFFFULL;
            uintptr_t target = pc + (uint64_t)(off << 2);
            NSString *sym = describe_symbol(target, meemoBase);
            if (sym) {
                [out appendFormat:@"  +0x%lx: BL %@\n", (unsigned long)relOff, sym];
            }
        }
    }
}

static void run_helpers_detail_scan(void) {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== MeemoApp HELPERS & SDK INIT DETAIL SCAN (0 HOOKS) ===\n"];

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
        [[MeemoHelpersDetailConsole shared] displayText:report];
        return;
    }

    extract_refs_in_range(meemoBase + 0x1c572c, meemoBase + 0x1c63b4, meemoBase, @"Helper_0x1c572c", report);
    extract_refs_in_range(meemoBase + 0x5c1914, meemoBase + 0x5c2100, meemoBase, @"SubFunc_0x5c1914", report);
    extract_refs_in_range(meemoBase + 0x1a7f68, meemoBase + 0x1a8c18, meemoBase, @"Helper_0x1a7f68", report);
    extract_refs_in_range(meemoBase + 0x124cad0, meemoBase + 0x124d1c0, meemoBase, @"SDK_Init_0x124cad0", report);

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *outPath = [docsDir stringByAppendingPathComponent:@"meemo_helpers_detail.txt"];
    [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[MeemoHelpersDetailConsole shared] displayText:report];
}

// ==========================================
// 4. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_helpers_detail(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[MeemoHelpersDetailConsole shared] setupUI];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                run_helpers_detail_scan();
            });
        });
    });
}
