#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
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

@interface DeepInspectorConsole : NSObject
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

static void run_deep_inspection(void);

@implementation DeepInspectorConsole

+ (instancetype)shared {
    static DeepInspectorConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[DeepInspectorConsole alloc] init];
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
    [self.toggleBtn setTitle:@"INSPECT [0-HOOK]" forState:UIControlStateNormal];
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
    titleLbl.text = @"DEEP INSPECTOR";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Inspecting CheckNewDylib...\n";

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
    run_deep_inspection();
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
// 2. Read-Only Mach-O & Runtime Memory Dumper
// ==========================================
static void extract_strings_from_section(const struct mach_header_64 *hdr,
                                         const char *segname,
                                         const char *sectname,
                                         NSMutableArray<NSString *> *outList) {
    unsigned long sectSize = 0;
    uint8_t *sectData = getsectiondata(hdr, segname, sectname, &sectSize);
    if (!sectData || sectSize == 0) return;

    const char *ptr = (const char *)sectData;
    const char *end = ptr + sectSize;
    NSMutableString *current = [NSMutableString string];

    while (ptr < end) {
        unsigned char c = (unsigned char)(*ptr);
        if (c >= 32 && c <= 126) {
            [current appendFormat:@"%c", c];
        } else {
            if (current.length >= 4) {
                [outList addObject:[current copy]];
            }
            [current setString:@""];
        }
        ptr++;
    }
    if (current.length >= 4) {
        [outList addObject:[current copy]];
    }
}

static void run_deep_inspection(void) {
    NSMutableString *fullReport = [NSMutableString string];
    NSMutableString *summaryView = [NSMutableString string];

    uint32_t count = _dyld_image_count();
    BOOL found = NO;

    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || strcasestr(name, "CheckNewDylib") == NULL) continue;

        found = YES;
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) break;

        [fullReport appendFormat:@"=== CheckNewDylib Deep Report ===\nPath: %s\nBase: 0x%lx | Slide: 0x%lx\n\n",
         name, (unsigned long)hdr, (unsigned long)slide];
        [summaryView appendString:@"[+] CheckNewDylib Inspected (0 Hooks)\n"];

        // 1. Parse Segments & Symtab
        struct segment_command_64 *linkedit_seg = NULL;
        struct symtab_command *symtab_cmd = NULL;
        uintptr_t cur = (uintptr_t)hdr + sizeof(struct mach_header_64);

        [fullReport appendString:@"--- 1. MACHO SECTIONS ---\n"];
        for (uint32_t c = 0; c < hdr->ncmds; c++) {
            struct load_command *lc = (struct load_command *)cur;
            if (lc->cmd == LC_SEGMENT_64) {
                struct segment_command_64 *seg = (struct segment_command_64 *)cur;
                if (strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                    linkedit_seg = seg;
                }
                [fullReport appendFormat:@"SEG %s (vmsize: 0x%llx)\n", seg->segname, seg->vmsize];
                struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64));
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    [fullReport appendFormat:@"  SECT %s,%s (size: 0x%llx)\n",
                     sect[s].segname, sect[s].sectname, sect[s].size];
                }
            } else if (lc->cmd == LC_SYMTAB) {
                symtab_cmd = (struct symtab_command *)cur;
            }
            cur += lc->cmdsize;
        }

        // 2. Imported External APIs (Shows exact VPN, Network, Anti-Hook APIs used)
        [fullReport appendString:@"\n--- 2. IMPORTED EXTERNAL APIS ---\n"];
        [summaryView appendString:@"\n[Imported APIs]:\n"];
        if (linkedit_seg && symtab_cmd && symtab_cmd->nsyms > 0) {
            uintptr_t linkedit_base = (uintptr_t)slide + linkedit_seg->vmaddr - linkedit_seg->fileoff;
            struct nlist_64 *symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
            char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);

            for (uint32_t s = 0; s < symtab_cmd->nsyms; s++) {
                if ((symtab[s].n_type & N_TYPE) == N_UNDF &&
                    symtab[s].n_un.n_strx > 0 &&
                    symtab[s].n_un.n_strx < symtab_cmd->strsize) {
                    const char *sym = strtab + symtab[s].n_un.n_strx;
                    NSString *symStr = [NSString stringWithUTF8String:sym];
                    if (symStr) {
                        [fullReport appendFormat:@"  %@\n", symStr];
                        [summaryView appendFormat:@"  %@\n", symStr];
                    }
                }
            }
        }

        // 3. Objective-C Classes & Selectors inside CheckNewDylib
        NSMutableArray<NSString *> *objcItems = [NSMutableArray array];
        extract_strings_from_section(hdr, "__TEXT", "__objc_classname", objcItems);
        extract_strings_from_section(hdr, "__TEXT", "__objc_methname", objcItems);

        [fullReport appendString:@"\n--- 3. OBJC CLASSES & METHODS ---\n"];
        [summaryView appendString:@"\n[ObjC Methods]:\n"];
        for (NSString *item in objcItems) {
            [fullReport appendFormat:@"  %@\n", item];
            [summaryView appendFormat:@"  %@\n", item];
        }

        // 4. Runtime Decrypted Strings in __DATA & __DATA_CONST
        NSMutableArray<NSString *> *runtimeDataStrings = [NSMutableArray array];
        extract_strings_from_section(hdr, "__DATA", "__data", runtimeDataStrings);
        extract_strings_from_section(hdr, "__DATA", "__bss", runtimeDataStrings);
        extract_strings_from_section(hdr, "__DATA", "__common", runtimeDataStrings);
        extract_strings_from_section(hdr, "__DATA_CONST", "__const", runtimeDataStrings);

        [fullReport appendString:@"\n--- 4. RUNTIME __DATA STRINGS ---\n"];
        [summaryView appendString:@"\n[Runtime Data]:\n"];
        for (NSString *rs in runtimeDataStrings) {
            [fullReport appendFormat:@"  %@\n", rs];
            if (rs.length >= 5 && rs.length <= 200) {
                [summaryView appendFormat:@"  %@\n", rs];
            }
        }
        break;
    }

    if (!found) {
        [summaryView appendString:@"[-] CheckNewDylib not found in image list.\n"];
    }

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    NSString *reportPath = [docsDir stringByAppendingPathComponent:@"checknew_full_report.txt"];
    [fullReport writeToFile:reportPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[DeepInspectorConsole shared] displayText:summaryView];
}

// ==========================================
// 3. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_deep_inspector(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[DeepInspectorConsole shared] setupUI];
            run_deep_inspection();
        });
    });
}
