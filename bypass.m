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
// 1. Passthrough Window & Floating Console UI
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
+ (instancetype)shared;
- (void)log:(NSString *)msg;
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
    self.consoleWindow.windowLevel = UIWindowLevelAlert + 500;
    self.consoleWindow.backgroundColor = [UIColor clearColor];
    self.consoleWindow.userInteractionEnabled = YES;

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.consoleWindow.rootViewController = vc;

    UIColor *accentCyan = [UIColor colorWithRed:0.0 green:0.85 blue:1.0 alpha:1.0];

    self.toggleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.toggleBtn.frame = CGRectMake(20, 45, 95, 32);
    self.toggleBtn.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.85];
    self.toggleBtn.layer.cornerRadius = 8;
    self.toggleBtn.layer.borderWidth = 1.2;
    self.toggleBtn.layer.borderColor = accentCyan.CGColor;
    [self.toggleBtn setTitle:@"RADAR [ON]" forState:UIControlStateNormal];
    [self.toggleBtn setTitleColor:accentCyan forState:UIControlStateNormal];
    self.toggleBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    [self.toggleBtn addTarget:self action:@selector(toggleConsole) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    [self.toggleBtn addGestureRecognizer:pan];

    CGFloat w = MIN(screenBounds.size.width - 40, 460);
    CGFloat h = 230;
    self.containerView = [[UIView alloc] initWithFrame:CGRectMake(20, 82, w, h)];
    self.containerView.backgroundColor = [UIColor colorWithRed:0.05 green:0.07 blue:0.10 alpha:0.92];
    self.containerView.layer.cornerRadius = 10;
    self.containerView.layer.borderWidth = 1.0;
    self.containerView.layer.borderColor = accentCyan.CGColor;
    self.containerView.hidden = NO;
    self.isExpanded = YES;

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    copyBtn.frame = CGRectMake(w - 115, 6, 50, 24);
    copyBtn.backgroundColor = [UIColor systemBlueColor];
    copyBtn.layer.cornerRadius = 5;
    [copyBtn setTitle:@"Copy" forState:UIControlStateNormal];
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
    titleLbl.text = @"MEMORY & SOCKET RADAR";
    titleLbl.textColor = [UIColor systemGreenColor];
    titleLbl.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];

    self.logView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.logView.backgroundColor = [UIColor clearColor];
    self.logView.textColor = [UIColor whiteColor];
    self.logView.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightRegular];
    self.logView.editable = NO;
    self.logView.text = @"[*] Radar Armed. Waiting for calls...\n";

    [self.containerView addSubview:titleLbl];
    [self.containerView addSubview:copyBtn];
    [self.containerView addSubview:clearBtn];
    [self.containerView addSubview:self.logView];

    [vc.view addSubview:self.toggleBtn];
    [vc.view addSubview:self.containerView];
    self.consoleWindow.hidden = NO;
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
    [self log:@"[+] Copied logs to clipboard!"];
}

- (void)clearLogs {
    self.logView.text = @"";
}

- (void)log:(NSString *)msg {
    if (!msg) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!self.consoleWindow) [self setupUI];
        NSString *current = self.logView.text ?: @"";
        if (current.length > 12000) {
            current = [current substringFromIndex:current.length - 6000];
        }
        self.logView.text = [current stringByAppendingFormat:@"%@\n", msg];
        if (self.logView.text.length > 0) {
            NSRange bottom = NSMakeRange(self.logView.text.length - 1, 1);
            [self.logView scrollRangeToVisible:bottom];
        }
    });
}

@end

// ==========================================
// 2. Call-Stack & Memory Offset Tracer
// ==========================================
static void *g_self_image_base = NULL;

static NSString *capture_caller_offsets(void) {
    void *callstack[12];
    int frames = backtrace(callstack, 12);
    NSMutableString *trace = [NSMutableString string];
    for (int i = 2; i < frames; i++) {
        Dl_info info;
        if (dladdr(callstack[i], &info) && info.dli_fname) {
            if (g_self_image_base && info.dli_fbase == g_self_image_base) continue;
            const char *fname = strrchr(info.dli_fname, '/');
            fname = fname ? fname + 1 : info.dli_fname;
            if (strncmp(fname, "libsystem", 9) == 0 ||
                strncmp(fname, "CoreFoundation", 14) == 0 ||
                strncmp(fname, "Foundation", 10) == 0 ||
                strncmp(fname, "UIKit", 5) == 0 ||
                strstr(fname, "AntiVPN") != NULL) {
                continue;
            }
            uintptr_t offset = (uintptr_t)callstack[i] - (uintptr_t)info.dli_fbase;
            [trace appendFormat:@"  -> %s + 0x%lx\n", fname, (unsigned long)offset];
        }
    }
    return trace;
}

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
        strcasestr(path, "AntiVPN") != NULL) {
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
// 4. Socket, VPN, Proxy, SSL & Stealth Hooks
// ==========================================
static int (*orig_getaddrinfo)(const char *hostname, const char *servname, const struct addrinfo *hints, struct addrinfo **res);
static int (*orig_connect)(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static ssize_t (*orig_send)(int sockfd, const void *buf, size_t len, int flags);
static ssize_t (*orig_recv)(int sockfd, void *buf, size_t len, int flags);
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
    if (result) *result = 1; // kSecTrustResultProceed
    return errSecSuccess;
}

static int hooked_getaddrinfo(const char *hostname, const char *servname, const struct addrinfo *hints, struct addrinfo **res) {
    if (hostname) {
        NSString *trace = capture_caller_offsets();
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[DNS] %s:%s\n%@",
                                             hostname, servname ? servname : "0", trace]];
    }
    return orig_getaddrinfo ? orig_getaddrinfo(hostname, servname, hints, res) : -1;
}

static int hooked_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && addr->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(sin->sin_addr), ip, INET_ADDRSTRLEN);
        int port = ntohs(sin->sin_port);
        NSString *trace = capture_caller_offsets();
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[CONNECT] %s:%d\n%@", ip, port, trace]];
    }
    return orig_connect ? orig_connect(sockfd, addr, addrlen) : -1;
}

static NSString *extract_readable_preview(const void *buf, size_t len) {
    if (!buf || len == 0) return @"";
    size_t maxLen = MIN(len, 220);
    NSMutableString *out = [NSMutableString string];
    const uint8_t *bytes = (const uint8_t *)buf;
    for (size_t i = 0; i < maxLen; i++) {
        uint8_t c = bytes[i];
        if (c >= 32 && c <= 126) {
            [out appendFormat:@"%c", c];
        } else if (c == '\r' || c == '\n') {
            [out appendString:@" "];
        } else {
            [out appendString:@"."];
        }
    }
    return out;
}

static ssize_t hooked_send(int sockfd, const void *buf, size_t len, int flags) {
    if (buf && len > 0) {
        NSString *preview = extract_readable_preview(buf, len);
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[SEND %zuB] %@", len, preview]];
    }
    return orig_send ? orig_send(sockfd, buf, len, flags) : -1;
}

static ssize_t hooked_recv(int sockfd, void *buf, size_t len, int flags) {
    if (!orig_recv) return -1;
    ssize_t ret = orig_recv(sockfd, buf, len, flags);
    if (ret > 0 && buf) {
        NSString *preview = extract_readable_preview(buf, (size_t)ret);
        [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[RECV %zdB] %@", ret, preview]];
    }
    return ret;
}

// ==========================================
// 5. Text Trigger Hook (Catch Error String)
// ==========================================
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
            strstr(nullTerminatedCString, "License required") != NULL) {
            NSString *trace = capture_caller_offsets();
            [[StealthConsoleManager shared] log:[NSString stringWithFormat:@"[ALERT TRIGGER] \"%s\"\n%@",
                                                 nullTerminatedCString, trace]];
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
        orig_send = (ssize_t (*)(int, const void *, size_t, int))dlsym(RTLD_DEFAULT, "send");
        orig_recv = (ssize_t (*)(int, void *, size_t, int))dlsym(RTLD_DEFAULT, "recv");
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
            {"send", (void *)hooked_send, (void **)&orig_send},
            {"recv", (void *)hooked_recv, (void **)&orig_recv},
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

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[StealthConsoleManager shared] setupUI];
        });
    });
}
