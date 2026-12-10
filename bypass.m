#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CFNetwork/CFNetwork.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <netdb.h>
#import <ifaddrs.h>
#import <execinfo.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <string.h>
#import <stdlib.h>

// ==========================================
// 1. Noise Filter Helpers
// ==========================================
static void *g_self_image_base = NULL;

static bool is_ignored_library(const char *fname) {
    if (!fname) return true;
    const char *ignored[] = {
        "libsystem", "CoreFoundation", "Foundation", "UIKit", "CFNetwork",
        "Security", "libobjc", "libdispatch", "dyld", "GraphicsServices",
        "QuartzCore", "CoreGraphics", "AntiVPN",
        "AdjustSdk", "AdjustSigSdk", "Firebase", "GCloud", "CrashSight",
        "TDataMaster", "Midas", "APM", "Beacon", "Bugly"
    };
    size_t count = sizeof(ignored) / sizeof(ignored[0]);
    for (size_t i = 0; i < count; i++) {
        if (strcasestr(fname, ignored[i]) != NULL) return true;
    }
    return false;
}

static bool is_caller_from_noise_sdk(void) {
    void *callstack[10];
    int frames = backtrace(callstack, 10);
    for (int i = 2; i < frames; i++) {
        Dl_info info;
        if (dladdr(callstack[i], &info) && info.dli_fname) {
            const char *fname = strrchr(info.dli_fname, '/');
            fname = fname ? fname + 1 : info.dli_fname;
            if (strcasestr(fname, "AdjustSdk") != NULL ||
                strcasestr(fname, "AdjustSigSdk") != NULL ||
                strcasestr(fname, "Firebase") != NULL ||
                strcasestr(fname, "GCloud") != NULL ||
                strcasestr(fname, "CrashSight") != NULL ||
                strcasestr(fname, "TDataMaster") != NULL) {
                return true;
            }
        }
    }
    return false;
}

static bool is_noise_url(NSString *urlStr) {
    if (!urlStr || urlStr.length == 0) return true;
    NSString *lower = urlStr.lowercaseString;
    if ([lower containsString:@"127.0.0.1"] ||
        [lower containsString:@"localhost"] ||
        [lower containsString:@"adjust.com"] ||
        [lower containsString:@"adjust.net.in"] ||
        [lower containsString:@"googleapis.com"] ||
        [lower containsString:@"firebase"] ||
        [lower containsString:@"crashlytics"] ||
        [lower containsString:@"gcloud"] ||
        [lower containsString:@"tencent"] ||
        [lower containsString:@"qq.com"] ||
        [lower containsString:@"apple.com"]) {
        return true;
    }
    return false;
}

static NSString *capture_caller_offsets(void) {
    void *callstack[14];
    int frames = backtrace(callstack, 14);
    NSMutableString *trace = [NSMutableString string];
    for (int i = 2; i < frames; i++) {
        Dl_info info;
        if (dladdr(callstack[i], &info) && info.dli_fname) {
            if (g_self_image_base && info.dli_fbase == g_self_image_base) continue;
            const char *fname = strrchr(info.dli_fname, '/');
            fname = fname ? fname + 1 : info.dli_fname;
            if (is_ignored_library(fname)) continue;
            uintptr_t offset = (uintptr_t)callstack[i] - (uintptr_t)info.dli_fbase;
            [trace appendFormat:@"  -> %s + 0x%lx\n", fname, (unsigned long)offset];
        }
    }
    return trace;
}

// ==========================================
// 2. Top-Most Passthrough Console & File Logger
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

@interface StealthConsoleManager : NSObject
@property (nonatomic, strong) RadarPassthroughWindow *consoleWindow;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIView *containerView;
@property (nonatomic, strong) UIButton *toggleBtn;
@property (nonatomic, assign) BOOL isExpanded;
@property (nonatomic, strong) NSTimer *topGuardTimer;
+ (instancetype)shared;
- (void)log:(NSString *)msg autoCopy:(BOOL)autoCopy;
@end

@implementation StealthConsoleManager

+ (instancetype)shared {
    static StealthConsoleManager *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[StealthConsoleManager alloc] init];
    });
    return inst;
}

- (NSString *)logFilePath {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = paths.firstObject ?: NSTemporaryDirectory();
    return [docsDir stringByAppendingPathComponent:@"radar_log.txt"];
}

- (void)appendToFile:(NSString *)line {
    @try {
        NSString *path = [self logFilePath];
        NSData *data = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
        if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
            [data writeToFile:path atomically:YES];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
            [fh seekToEndOfFile];
            [fh writeData:data];
            [fh closeFile];
        }
    } @catch (NSException *e) {}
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

    // Ultra-high windowLevel so it stays ABOVE all Mod Menu overlays
    self.consoleWindow.windowLevel = 10000000.0;
    self.consoleWindow.backgroundColor = [UIColor clearColor];
    self.consoleWindow.userInteractionEnabled = YES;

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.consoleWindow.rootViewController = vc;

    UIColor *accentCyan = [UIColor colorWithRed:0.0 green:0.95 blue:1.0 alpha:1.0];

    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.toggleBtn.frame = CGRectMake(16, 42, 105, 32);
    self.toggleBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.5;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"RADAR [TOP]" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    [self.toggleBtn addTarget:self action:@selector(toggleConsole) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    [self.toggleBtn addGestureRecognizer:pan];

    CGFloat w = MIN(screenBounds.size.width - 32, 460);
    CGFloat h = 210;
    self.containerView = [[UIView alloc] initWithFrame:CGRectMake(16, 78, w, h)];
    self.containerView.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.06 alpha:0.97];
    self.containerView.layer.cornerRadius = 10;
    self.containerView.layer.borderWidth = 1.5;
    self.containerView.layer.borderColor = accentCyan.CGColor;
    self.containerView.hidden = NO;
    self.isExpanded = YES;

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    copyBtn.frame = CGRectMake(w - 115, 6, 52, 24);
    copyBtn.backgroundColor = [UIColor systemGreenColor];
    copyBtn.layer.cornerRadius = 5;
    [copyBtn setTitle:@"Copy" forState:UIControlStateNormal];
    [copyBtn setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
    copyBtn.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
    [copyBtn addTarget:self action:@selector(copyLogs) forControlEvents:UIControlEventTouchUpInside];

    UIButton *clearBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    clearBtn.frame = CGRectMake(w - 58, 6, 50, 24);
    clearBtn.backgroundColor = [UIColor systemRedColor];
    clearBtn.layer.cornerRadius = 5;
    [clearBtn setTitle:@"Clear" forState:UIControlStateNormal];
    clearBtn.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBold];
    [clearBtn addTarget:self action:@selector(clearLogs) forControlEvents:UIControlEventTouchUpInside];

    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 6, w - 130, 24)];
    titleLbl.text = @"CLEAN RADAR (AUTO-COPY)";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightMedium];
    self.logView.editable = NO;
    self.logView.text = @"[*] Clean Radar Ready. Noise Filtered.\n";

    [self.containerView addSubview:titleLbl];
    [self.containerView addSubview:copyBtn];
    [self.containerView addSubview:clearBtn];
    [self.containerView addSubview:self.logView];

    [vc.view addSubview:self.toggleBtn];
    [vc.view addSubview:self.containerView];
    self.consoleWindow.hidden = NO;

    // Keep window above any newly created Mod Menu windows without stealing keyboard focus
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
    [self log:@"[+] Copied to Clipboard!" autoCopy:NO];
}

- (void)clearLogs {
    self.logView.text = @"";
}

- (void)log:(NSString *)msg autoCopy:(BOOL)autoCopy {
    if (!msg) return;
    [self appendToFile:msg];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!self.consoleWindow) [self setupUI];
        NSString *current = self.logView.text ?: @"";
        if (current.length > 10000) {
            current = [current substringFromIndex:current.length - 5000];
        }
        self.logView.text = [current stringByAppendingFormat:@"%@\n", msg];
        if (autoCopy) {
            [UIPasteboard generalPasteboard].string = self.logView.text;
        }
        if (self.logView.text.length > 0) {
            NSRange bottom = NSMakeRange(self.logView.text.length - 1, 1);
            [self.logView scrollRangeToVisible:bottom];
        }
    });
}

@end

// ==========================================
// 3. Mach-O Symbol Rebinder (fishhook core)
// ==========================================
struct rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

struct rebindings_entry {
    struct rebinding *rebindings;
    size_t rebindings_nel;
    struct rebindings_entry *next;
};

static struct rebindings_entry *_rebindings_head = NULL;

static int prepend_rebindings(struct rebindings_entry **head, struct rebinding rebindings[], size_t nel) {
    struct rebindings_entry *new_entry = (struct rebindings_entry *)malloc(sizeof(struct rebindings_entry));
    if (!new_entry) return -1;
    new_entry->rebindings = (struct rebinding *)malloc(sizeof(struct rebinding) * nel);
    if (!new_entry->rebindings) {
        free(new_entry);
        return -1;
    }
    memcpy(new_entry->rebindings, rebindings, sizeof(struct rebinding) * nel);
    new_entry->rebindings_nel = nel;
    new_entry->next = *head;
    *head = new_entry;
    return 0;
}

static bool should_skip_image(const struct mach_header *header, const char *path) {
    if (!header || !path) return true;
    if (g_self_image_base && (const void *)header == g_self_image_base) return true;
    if (header->filetype == MH_EXECUTE) return true;
    if (strncmp(path, "/System/", 8) == 0 || strncmp(path, "/usr/lib/", 9) == 0) return true;
    if (strcasestr(path, "anogs") != NULL ||
        strcasestr(path, "tersafe") != NULL ||
        strcasestr(path, "AntiVPN") != NULL ||
        strcasestr(path, "Adjust") != NULL) {
        return true;
    }
    return false;
}

static void perform_rebinding_with_section(struct rebindings_entry *rebindings,
                                           struct section_64 *section,
                                           intptr_t slide,
                                           struct nlist_64 *symtab,
                                           char *strtab,
                                           uint32_t *indirect_symtab) {
    if (!section || section->size == 0) return;
    uint32_t *indirect_symbol_indices = indirect_symtab + section->reserved1;
    void **indirect_symbol_bindings = (void **)((uintptr_t)slide + section->addr);

    vm_address_t region_addr = (vm_address_t)indirect_symbol_bindings;
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;

    if (vm_region_64(mach_task_self(), &region_addr, &region_size,
                     VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                     &info_count, &object_name) != KERN_SUCCESS) {
        return;
    }

    if (vm_protect(mach_task_self(), (vm_address_t)indirect_symbol_bindings,
                   (vm_size_t)section->size, false,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
        return;
    }

    for (uint i = 0; i < section->size / sizeof(void *); i++) {
        uint32_t symtab_index = indirect_symbol_indices[i];
        if (symtab_index == INDIRECT_SYMBOL_ABS || symtab_index == INDIRECT_SYMBOL_LOCAL ||
            symtab_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) {
            continue;
        }
        uint32_t strtab_offset = symtab[symtab_index].n_un.n_strx;
        char *symbol_name = strtab + strtab_offset;
        if (strnlen(symbol_name, 2) < 2) continue;

        struct rebindings_entry *cur = rebindings;
        while (cur) {
            for (size_t j = 0; j < cur->rebindings_nel; j++) {
                if (strcmp(&symbol_name[1], cur->rebindings[j].name) == 0) {
                    if (cur->rebindings[j].replaced != NULL &&
                        indirect_symbol_bindings[i] != cur->rebindings[j].replacement) {
                        *(cur->rebindings[j].replaced) = indirect_symbol_bindings[i];
                    }
                    indirect_symbol_bindings[i] = cur->rebindings[j].replacement;
                    goto symbol_loop;
                }
            }
            cur = cur->next;
        }
    symbol_loop:;
    }

    vm_protect(mach_task_self(), (vm_address_t)indirect_symbol_bindings,
               (vm_size_t)section->size, false, info.protection);
}

static void rebind_symbols_for_image(struct rebindings_entry *rebindings,
                                     const struct mach_header *header,
                                     intptr_t slide) {
    Dl_info info;
    if (dladdr(header, &info) == 0) return;
    if (should_skip_image(header, info.dli_fname)) return;

    struct segment_command_64 *cur_seg_cmd;
    struct segment_command_64 *linkedit_segment = NULL;
    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (struct segment_command_64 *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_64) {
            if (strcmp(cur_seg_cmd->segname, SEG_LINKEDIT) == 0) {
                linkedit_segment = cur_seg_cmd;
            }
        } else if (cur_seg_cmd->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)cur_seg_cmd;
        } else if (cur_seg_cmd->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)cur_seg_cmd;
        }
    }

    if (!symtab_cmd || !dysymtab_cmd || !linkedit_segment || !dysymtab_cmd->nindirectsyms) return;

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_segment->vmaddr - linkedit_segment->fileoff;
    struct nlist_64 *symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint i = 0; i < header->ncmds; i++, cur += cur_seg_cmd->cmdsize) {
        cur_seg_cmd = (struct segment_command_64 *)cur;
        if (cur_seg_cmd->cmd == LC_SEGMENT_64) {
            if (strcmp(cur_seg_cmd->segname, SEG_DATA) != 0 &&
                strcmp(cur_seg_cmd->segname, "__DATA_CONST") != 0) {
                continue;
            }
            for (uint j = 0; j < cur_seg_cmd->nsects; j++) {
                struct section_64 *sect = (struct section_64 *)(cur + sizeof(struct segment_command_64)) + j;
                if ((sect->flags & SECTION_TYPE) == S_LAZY_SYMBOL_POINTERS ||
                    (sect->flags & SECTION_TYPE) == S_NON_LAZY_SYMBOL_POINTERS) {
                    perform_rebinding_with_section(rebindings, sect, slide, symtab, strtab, indirect_symtab);
                }
            }
        }
    }
}

static void _rebind_symbols_for_image(const struct mach_header *header, intptr_t slide) {
    rebind_symbols_for_image(_rebindings_head, header, slide);
}

static int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel) {
    int retval = prepend_rebindings(&_rebindings_head, rebindings, rebindings_nel);
    if (retval < 0) return retval;
    if (!_rebindings_head->next) {
        _dyld_register_func_for_add_image(_rebind_symbols_for_image);
    } else {
        uint32_t c = _dyld_image_count();
        for (uint32_t i = 0; i < c; i++) {
            _rebind_symbols_for_image(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
        }
    }
    return retval;
}

// ==========================================
// 4. Clean Hooks (DNS, Sockets, SSL, VPN)
// ==========================================
static int (*orig_getaddrinfo)(const char *hostname, const char *servname, const struct addrinfo *hints, struct addrinfo **res);
static int (*orig_connect)(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static OSStatus (*orig_SSLWrite)(void *context, const void *data, size_t dataLength, size_t *processed);
static OSStatus (*orig_SSLRead)(void *context, void *data, size_t dataLength, size_t *processed);
static int (*orig_getifaddrs)(struct ifaddrs **ifap);
static CFDictionaryRef (*orig_CFNetworkCopySystemProxySettings)(void);
static CFArrayRef (*orig_CFNetworkCopyProxiesForURL)(CFURLRef url, CFDictionaryRef proxySettings);
static CFDictionaryRef (*orig_SCDynamicStoreCopyProxies)(SCDynamicStoreRef store);
static bool (*orig_SecTrustEvaluateWithError)(SecTrustRef trust, CFErrorRef *error);
static OSStatus (*orig_SecTrustEvaluate)(SecTrustRef trust, uint32_t *result);
static uint32_t (*orig_dyld_image_count)(void);
static const char *(*orig_dyld_get_image_name)(uint32_t image_index);

static uint32_t hooked_dyld_image_count(void) {
    uint32_t count = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    return (count > 1) ? (count - 1) : count;
}

static const char *hooked_dyld_get_image_name(uint32_t image_index) {
    const char *name = orig_dyld_get_image_name ? orig_dyld_get_image_name(image_index) : NULL;
    if (name && strstr(name, "AntiVPN") != NULL) {
        return "/usr/lib/libSystem.B.dylib";
    }
    return name;
}

static int hooked_getifaddrs(struct ifaddrs **ifap) {
    if (!orig_getifaddrs) return -1;
    int ret = orig_getifaddrs(ifap);
    if (ret != 0 || !ifap || !(*ifap)) return ret;

    struct ifaddrs *curr = *ifap;
    while (curr != NULL) {
        if (curr->ifa_name &&
            (strncmp(curr->ifa_name, "utun", 4) == 0 ||
             strncmp(curr->ifa_name, "ipsec", 5) == 0 ||
             strncmp(curr->ifa_name, "ppp", 3) == 0 ||
             strncmp(curr->ifa_name, "tun", 3) == 0 ||
             strncmp(curr->ifa_name, "tap", 3) == 0)) {
            if (strlen(curr->ifa_name) >= 3) {
                curr->ifa_name[0] = 'e';
                curr->ifa_name[1] = 'n';
                curr->ifa_name[2] = '9';
                curr->ifa_name[3] = '\0';
            }
        }
        curr = curr->ifa_next;
    }
    return ret;
}

static CFDictionaryRef sanitize_proxy_dict(CFDictionaryRef origDict) {
    CFMutableDictionaryRef clean = origDict
        ? CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, origDict)
        : CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (origDict) CFRelease(origDict);
    if (!clean) return NULL;

    CFDictionaryRemoveValue(clean, CFSTR("HTTPEnable"));
    CFDictionaryRemoveValue(clean, CFSTR("HTTPProxy"));
    CFDictionaryRemoveValue(clean, CFSTR("HTTPPort"));
    CFDictionaryRemoveValue(clean, CFSTR("HTTPSEnable"));
    CFDictionaryRemoveValue(clean, CFSTR("HTTPSProxy"));
    CFDictionaryRemoveValue(clean, CFSTR("HTTPSPort"));
    CFDictionaryRemoveValue(clean, CFSTR("SOCKSEnable"));
    CFDictionaryRemoveValue(clean, CFSTR("SOCKSProxy"));
    CFDictionaryRemoveValue(clean, CFSTR("SOCKSPort"));
    CFDictionaryRemoveValue(clean, CFSTR("ProxyAutoConfigEnable"));
    CFDictionaryRemoveValue(clean, CFSTR("ProxyAutoConfigURLString"));
    return clean;
}

static CFDictionaryRef hooked_CFNetworkCopySystemProxySettings(void) {
    CFDictionaryRef orig = orig_CFNetworkCopySystemProxySettings ? orig_CFNetworkCopySystemProxySettings() : NULL;
    return sanitize_proxy_dict(orig);
}

static CFArrayRef hooked_CFNetworkCopyProxiesForURL(CFURLRef url, CFDictionaryRef proxySettings) {
    const void *keys[] = { kCFProxyTypeKey };
    const void *values[] = { kCFProxyTypeNone };
    CFDictionaryRef directDict = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1,
                                                    &kCFTypeDictionaryKeyCallBacks,
                                                    &kCFTypeDictionaryValueCallBacks);
    CFArrayRef arr = CFArrayCreate(kCFAllocatorDefault, (const void **)&directDict, 1, &kCFTypeArrayCallBacks);
    if (directDict) CFRelease(directDict);
    return arr;
}

static CFDictionaryRef hooked_SCDynamicStoreCopyProxies(SCDynamicStoreRef store) {
    CFDictionaryRef orig = orig_SCDynamicStoreCopyProxies ? orig_SCDynamicStoreCopyProxies(store) : NULL;
    return sanitize_proxy_dict(orig);
}

static bool hooked_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
    if (error) *error = NULL;
    return true;
}

static OSStatus hooked_SecTrustEvaluate(SecTrustRef trust, uint32_t *result) {
    if (result) *result = 1;
    return errSecSuccess;
}

static int hooked_getaddrinfo(const char *hostname, const char *servname, const struct addrinfo *hints, struct addrinfo **res) {
    if (hostname && !is_caller_from_noise_sdk()) {
        NSString *host = [NSString stringWithUTF8String:hostname];
        if (!is_noise_url(host)) {
            NSString *trace = capture_caller_offsets();
            [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[DNS] %s:%s\n%@",
                                                 hostname, servname ? servname : "0", trace] autoCopy:YES];
        }
    }
    return orig_getaddrinfo ? orig_getaddrinfo(hostname, servname, hints, res) : -1;
}

static int hooked_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && addr->sa_family == AF_INET && !is_caller_from_noise_sdk()) {
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(sin->sin_addr), ip, INET_ADDRSTRLEN);
        // Skip local loopback (127.0.0.1) noise
        if (strncmp(ip, "127.", 4) != 0 && strcmp(ip, "0.0.0.0") != 0) {
            int port = ntohs(sin->sin_port);
            NSString *trace = capture_caller_offsets();
            [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[CONNECT] %s:%d\n%@", ip, port, trace] autoCopy:YES];
        }
    }
    return orig_connect ? orig_connect(sockfd, addr, addrlen) : -1;
}

static OSStatus hooked_SSLWrite(void *context, const void *data, size_t dataLength, size_t *processed) {
    if (data && dataLength > 0 && !is_caller_from_noise_sdk()) {
        NSString *str = [[NSString alloc] initWithBytes:data length:MIN(dataLength, 600) encoding:NSUTF8StringEncoding];
        if (str && !is_noise_url(str)) {
            [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[SSL WRITE]\n%@", str] autoCopy:YES];
        }
    }
    return orig_SSLWrite ? orig_SSLWrite(context, data, dataLength, processed) : -1;
}

static OSStatus hooked_SSLRead(void *context, void *data, size_t dataLength, size_t *processed) {
    if (!orig_SSLRead) return -1;
    OSStatus st = orig_SSLRead(context, data, dataLength, processed);
    if (processed && *processed > 0 && data && !is_caller_from_noise_sdk()) {
        NSString *str = [[NSString alloc] initWithBytes:data length:MIN(*processed, 600) encoding:NSUTF8StringEncoding];
        if (str && !is_noise_url(str)) {
            [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[SSL READ]\n%@", str] autoCopy:YES];
        }
    }
    return st;
}

// ==========================================
// 5. Decrypted HTTPS, JSON & Error String Swizzles
// ==========================================
@implementation NSURLSession (RadarNetCapture)
+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class cls = [NSURLSession class];
        Method m1 = class_getInstanceMethod(cls, @selector(dataTaskWithRequest:completionHandler:));
        Method s1 = class_getInstanceMethod(cls, @selector(radar_dataTaskWithRequest:completionHandler:));
        if (m1 && s1) method_exchangeImplementations(m1, s1);

        Method m2 = class_getInstanceMethod(cls, @selector(dataTaskWithURL:completionHandler:));
        Method s2 = class_getInstanceMethod(cls, @selector(radar_dataTaskWithURL:completionHandler:));
        if (m2 && s2) method_exchangeImplementations(m2, s2);
    });
}

- (NSURLSessionDataTask *)radar_dataTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSString *urlStr = request.URL.absoluteString ?: @"";
    if (!is_noise_url(urlStr) && !is_caller_from_noise_sdk()) {
        NSString *method = request.HTTPMethod ?: @"GET";
        NSString *bodyStr = request.HTTPBody ? [[NSString alloc] initWithData:request.HTTPBody encoding:NSUTF8StringEncoding] : @"";
        NSString *trace = capture_caller_offsets();
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[HTTPS %@] %@\nBody: %@\n%@",
                                             method, urlStr, bodyStr ?: @"", trace] autoCopy:YES];
    }
    if (!completionHandler) {
        return [self radar_dataTaskWithRequest:request completionHandler:nil];
    }
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
        if (!is_noise_url(urlStr)) {
            NSString *respStr = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
            [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[HTTPS RESP] %@\nErr: %@\nData: %@",
                                                 urlStr, error.localizedDescription ?: @"none", respStr ?: @""] autoCopy:YES];
        }
        completionHandler(data, response, error);
    };
    return [self radar_dataTaskWithRequest:request completionHandler:wrapped];
}

- (NSURLSessionDataTask *)radar_dataTaskWithURL:(NSURL *)url completionHandler:(void (^)(NSData *, NSURLResponse *, NSError *))completionHandler {
    NSString *urlStr = url.absoluteString ?: @"";
    if (!is_noise_url(urlStr) && !is_caller_from_noise_sdk()) {
        NSString *trace = capture_caller_offsets();
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[HTTPS GET] %@\n%@", urlStr, trace] autoCopy:YES];
    }
    if (!completionHandler) {
        return [self radar_dataTaskWithURL:url completionHandler:nil];
    }
    void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
        if (!is_noise_url(urlStr)) {
            NSString *respStr = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
            [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[HTTPS RESP] %@\nData: %@",
                                                 urlStr, respStr ?: @""] autoCopy:YES];
        }
        completionHandler(data, response, error);
    };
    return [self radar_dataTaskWithURL:url completionHandler:wrapped];
}
@end

@implementation NSString (RadarTrigger)
+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Method origM = class_getClassMethod([NSString class], @selector(stringWithUTF8String:));
        Method swizM = class_getClassMethod([NSString class], @selector(radar_stringWithUTF8String:));
        if (origM && swizM) {
            method_exchangeImplementations(origM, swizM);
        }
    });
}

+ (instancetype)radar_stringWithUTF8String:(const char *)nullTerminatedCString {
    if (nullTerminatedCString) {
        if (strstr(nullTerminatedCString, "Network verification") != NULL ||
            strstr(nullTerminatedCString, "Invalid key") != NULL ||
            strstr(nullTerminatedCString, "License required") != NULL ||
            strstr(nullTerminatedCString, "http://") != NULL ||
            strstr(nullTerminatedCString, "https://") != NULL) {
            NSString *s = [self radar_stringWithUTF8String:nullTerminatedCString];
            if (s && !is_noise_url(s) && !is_caller_from_noise_sdk()) {
                NSString *trace = capture_caller_offsets();
                [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[STR TRIGGER] \"%@\"\n%@", s, trace] autoCopy:YES];
            }
            return s;
        }
    }
    return [self radar_stringWithUTF8String:nullTerminatedCString];
}
@end

// ==========================================
// 6. Entry Point
// ==========================================
__attribute__((constructor))
static void init_radar_console(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Dl_info selfInfo;
        if (dladdr((void *)init_radar_console, &selfInfo)) {
            g_self_image_base = selfInfo.dli_fbase;
        }

        orig_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))dlsym(RTLD_DEFAULT, "getaddrinfo");
        orig_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_DEFAULT, "connect");
        orig_SSLWrite = (OSStatus (*)(void *, const void *, size_t, size_t *))dlsym(RTLD_DEFAULT, "SSLWrite");
        orig_SSLRead = (OSStatus (*)(void *, void *, size_t, size_t *))dlsym(RTLD_DEFAULT, "SSLRead");
        orig_getifaddrs = (int (*)(struct ifaddrs **))dlsym(RTLD_DEFAULT, "getifaddrs");
        orig_CFNetworkCopySystemProxySettings = (CFDictionaryRef (*)(void))dlsym(RTLD_DEFAULT, "CFNetworkCopySystemProxySettings");
        orig_CFNetworkCopyProxiesForURL = (CFArrayRef (*)(CFURLRef, CFDictionaryRef))dlsym(RTLD_DEFAULT, "CFNetworkCopyProxiesForURL");
        orig_SCDynamicStoreCopyProxies = (CFDictionaryRef (*)(SCDynamicStoreRef))dlsym(RTLD_DEFAULT, "SCDynamicStoreCopyProxies");
        orig_SecTrustEvaluateWithError = (bool (*)(SecTrustRef, CFErrorRef *))dlsym(RTLD_DEFAULT, "SecTrustEvaluateWithError");
        orig_SecTrustEvaluate = (OSStatus (*)(SecTrustRef, uint32_t *))dlsym(RTLD_DEFAULT, "SecTrustEvaluate");
        orig_dyld_image_count = (uint32_t (*)(void))dlsym(RTLD_DEFAULT, "_dyld_image_count");
        orig_dyld_get_image_name = (const char *(*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_name");

        struct rebinding rebindings[] = {
            {"getaddrinfo", (void *)hooked_getaddrinfo, (void **)&orig_getaddrinfo},
            {"connect", (void *)hooked_connect, (void **)&orig_connect},
            {"SSLWrite", (void *)hooked_SSLWrite, (void **)&orig_SSLWrite},
            {"SSLRead", (void *)hooked_SSLRead, (void **)&orig_SSLRead},
            {"getifaddrs", (void *)hooked_getifaddrs, (void **)&orig_getifaddrs},
            {"CFNetworkCopySystemProxySettings", (void *)hooked_CFNetworkCopySystemProxySettings, (void **)&orig_CFNetworkCopySystemProxySettings},
            {"CFNetworkCopyProxiesForURL", (void *)hooked_CFNetworkCopyProxiesForURL, (void **)&orig_CFNetworkCopyProxiesForURL},
            {"SCDynamicStoreCopyProxies", (void *)hooked_SCDynamicStoreCopyProxies, (void **)&orig_SCDynamicStoreCopyProxies},
            {"SecTrustEvaluateWithError", (void *)hooked_SecTrustEvaluateWithError, (void **)&orig_SecTrustEvaluateWithError},
            {"SecTrustEvaluate", (void *)hooked_SecTrustEvaluate, (void **)&orig_SecTrustEvaluate},
            {"_dyld_image_count", (void *)hooked_dyld_image_count, (void **)&orig_dyld_image_count},
            {"_dyld_get_image_name", (void *)hooked_dyld_get_image_name, (void **)&orig_dyld_get_image_name}
        };
        rebind_symbols(rebindings, 12);

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[StealthConsoleManager shared] setupUI];
        });
    });
}
