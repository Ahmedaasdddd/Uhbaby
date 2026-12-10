#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

#if __has_feature(ptrauth_calls)
#import <ptrauth.h>
#endif

// ==========================================
// 1. PAC & Memory Helpers
// ==========================================
static inline uintptr_t strip_pac(uint64_t ptr) {
    if ((ptr >> 40) != 0) {
        ptr &= 0x0000007FFFFFFFFFULL;
    }
    return (uintptr_t)ptr;
}

static inline void *sign_ptr_like(void *newPtr, void *slotAddr) {
#if __has_feature(ptrauth_calls)
    return ptrauth_sign_unauthenticated(newPtr, ptrauth_key_asia, 0);
#else
    (void)slotAddr;
    return newPtr;
#endif
}

typedef id (*MTLCreateDeviceFn)(void);
static id get_metal_device(void) {
    MTLCreateDeviceFn fn = (MTLCreateDeviceFn)dlsym(RTLD_DEFAULT, "MTLCreateSystemDefaultDevice");
    if (!fn) {
        void *h = dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_LAZY);
        if (h) fn = (MTLCreateDeviceFn)dlsym(h, "MTLCreateSystemDefaultDevice");
    }
    return fn ? fn() : nil;
}

// ==========================================
// 2. Mach-O __DATA / __DATA_CONST Symbol Rebinder (Jailed ESign Safe)
// ==========================================
static int hook_csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize) {
    (void)pid;
    if (ops == 0 && useraddr && usersize >= sizeof(uint32_t)) {
        // CS_VALID | CS_SIGNED | CS_HARD | CS_KILL | CS_PLATFORM_BINARY
        *(uint32_t *)useraddr = 0x26000001;
    }
    return 0;
}

static const char *(*orig_dyld_get_image_name)(uint32_t image_index) = NULL;
static const char *hook_dyld_get_image_name(uint32_t image_index) {
    const char *name = orig_dyld_get_image_name ? orig_dyld_get_image_name(image_index) : NULL;
    if (name && (strstr(name, "bypass") || strstr(name, "Substrate") || strstr(name, "substitute") || strstr(name, "ellekit"))) {
        return "/usr/lib/libSystem.B.dylib";
    }
    return name;
}

static CFTypeRef hook_SecTaskCopyValueForEntitlement(void *task, CFStringRef entitlement, CFErrorRef *error) {
    (void)task;
    if (error) *error = NULL;
    if (entitlement) {
        NSString *ent = (__bridge NSString *)entitlement;
        if ([ent isEqualToString:@"application-identifier"]) {
            return CFBridgingRetain(@"9327524658.com.tencent.ig");
        }
        if ([ent isEqualToString:@"com.apple.developer.team-identifier"]) {
            return CFBridgingRetain(@"9327524658");
        }
        if ([ent isEqualToString:@"get-task-allow"]) {
            return kCFBooleanFalse;
        }
    }
    return NULL;
}

static OSStatus hook_SecCodeCopySigningInformation(void *code, uint32_t flags, CFDictionaryRef *information) {
    (void)code; (void)flags;
    if (information) {
        NSDictionary *info = @{
            @"teamid": @"9327524658",
            @"identifier": @"com.tencent.ig",
            @"flags": @(0x10000)
        };
        *information = (CFDictionaryRef)CFBridgingRetain(info);
    }
    return 0; // errSecSuccess
}

static void rebind_meemo_imports(const struct mach_header_64 *header, intptr_t slide) {
    if (!header || header->magic != MH_MAGIC_64) return;

    const struct segment_command_64 *linkedit_cmd = NULL;
    const struct symtab_command *symtab_cmd = NULL;
    const struct dysymtab_command *dysymtab_cmd = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) {
                linkedit_cmd = seg;
            }
        } else if (lc->cmd == LC_SYMTAB) {
            symtab_cmd = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (const struct dysymtab_command *)lc;
        }
        cur += lc->cmdsize;
    }

    if (!linkedit_cmd || !symtab_cmd || !dysymtab_cmd) return;

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_cmd->vmaddr - linkedit_cmd->fileoff;
    const struct nlist_64 *symtab = (const struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
    const char *strtab = (const char *)(linkedit_base + symtab_cmd->stroff);
    const uint32_t *indirect_symtab = (const uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__DATA") == 0 || strcmp(seg->segname, "__DATA_CONST") == 0) {
                const struct section_64 *secs = (const struct section_64 *)((uintptr_t)seg + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    uint32_t type = secs[j].flags & SECTION_TYPE;
                    if (type != S_LAZY_SYMBOL_POINTERS && type != S_NON_LAZY_SYMBOL_POINTERS) continue;

                    uint32_t indirect_offset = secs[j].reserved1;
                    size_t count = (size_t)(secs[j].size / sizeof(void *));
                    void **bindings = (void **)((uintptr_t)slide + secs[j].addr);

                    vm_protect(mach_task_self(), (vm_address_t)bindings, (vm_size_t)secs[j].size, FALSE, VM_PROT_READ | VM_PROT_WRITE);

                    for (size_t k = 0; k < count; k++) {
                        uint32_t symtab_idx = indirect_symtab[indirect_offset + k];
                        if (symtab_idx == INDIRECT_SYMBOL_ABS || symtab_idx == INDIRECT_SYMBOL_LOCAL ||
                            symtab_idx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) {
                            continue;
                        }
                        uint32_t strx = symtab[symtab_idx].n_un.n_strx;
                        if (strx == 0) continue;
                        const char *sym_name = strtab + strx;

                        if (strcmp(sym_name, "_csops") == 0) {
                            bindings[k] = sign_ptr_like((void *)hook_csops, &bindings[k]);
                        } else if (strcmp(sym_name, "__dyld_get_image_name") == 0) {
                            if (!orig_dyld_get_image_name) {
                                orig_dyld_get_image_name = (const char *(*)(uint32_t))strip_pac((uint64_t)(uintptr_t)bindings[k]);
                            }
                            bindings[k] = sign_ptr_like((void *)hook_dyld_get_image_name, &bindings[k]);
                        } else if (strcmp(sym_name, "_SecTaskCopyValueForEntitlement") == 0) {
                            bindings[k] = sign_ptr_like((void *)hook_SecTaskCopyValueForEntitlement, &bindings[k]);
                        } else if (strcmp(sym_name, "_SecCodeCopySigningInformation") == 0) {
                            bindings[k] = sign_ptr_like((void *)hook_SecCodeCopySigningInformation, &bindings[k]);
                        }
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
}

// ==========================================
// 3. Solve Gate1 ASLR Math & Patch Text If Permitted
// ==========================================
static void unlock_binary_gates(uintptr_t base) {
    if (!base) return;

    // 1. Solve Gate1_LicenseCheck (0x124b080) ASLR-bound XOR seal in writable __DATA
    // Assembly at +0x124b0a4..0xd4:
    //   (*(uint64_t*)(base + 0x5e05f28) ^ *(uint64_t*)(base + 0x5e05f30)) == ((base + 0x5e05f28) ^ 0xa59c3e71d4826b0fULL)
    uint8_t  *gate1Enable = (uint8_t  *)(base + 0x5e0a218);
    uint64_t *sealKeyA    = (uint64_t *)(base + 0x5e05f28);
    uint64_t *sealKeyB    = (uint64_t *)(base + 0x5e05f30);

    uint64_t expectedXor = ((uintptr_t)sealKeyA) ^ 0xa59c3e71d4826b0fULL;
    *sealKeyB = (*sealKeyA) ^ expectedXor;
    *gate1Enable = 1;

    // 2. Enable PostAuth_Helper host flag (+0x125ce1c: [0x5e05f78]) so "disabled by host" never fires
    uint8_t *hostAllowed = (uint8_t *)(base + 0x5e05f78);
    *hostAllowed = 1;

    // 3. If TrollStore / Jailbreak / JIT allows __TEXT write, patch Gate1 & Gate3 directly to:
    //    MOV W0, #1 (0x52800020) ; RET (0xd65f03c0)
    //    On jailed ESign without JIT, vm_protect returns non-zero cleanly without crashing.
    uintptr_t textTargets[2] = { base + 0x124b080, base + 0x1a7f68 };
    for (int i = 0; i < 2; i++) {
        uintptr_t page = textTargets[i] & ~0xFFFULL;
        if (vm_protect(mach_task_self(), (vm_address_t)page, 0x1000, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS) {
            uint32_t *code = (uint32_t *)textTargets[i];
            code[0] = 0x52800020; // MOV W0, #1
            code[1] = 0xd65f03c0; // RET
            vm_protect(mach_task_self(), (vm_address_t)page, 0x1000, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
        }
    }
}

// ==========================================
// 4. Objective-C Method Swizzling (100% Jailed Safe)
// ==========================================
static void swizzle_instance_method(Class cls, SEL sel, IMP newImp, IMP *outOrig) {
    if (!cls || !sel || !newImp) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    IMP old = method_setImplementation(m, newImp);
    if (outOrig) *outOrig = old;
}

static long long bypass_entitlement_state(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return 2; // Authorized state
}

static void bypass_noop_void(id self, SEL _cmd) {
    (void)self; (void)_cmd;
}

static BOOL bypass_return_yes(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return YES;
}

static BOOL bypass_crv_step_lease(id self, SEL _cmd, id tk, uint32_t seq, uint64_t *outToken) {
    (void)self; (void)_cmd; (void)tk; (void)seq;
    if (outToken) *outToken = 0x1ULL;
    return YES;
}

// Prevent NVX_6E23C9 refresh from hiding floatingWindow on gate check
static void bypass_launcher_refresh(id self, SEL _cmd) {
    (void)_cmd;
    if ([self respondsToSelector:@selector(floatingWindow)]) {
        UIWindow *fw = ((id (*)(id, SEL))objc_msgSend)(self, @selector(floatingWindow));
        if (fw) {
            fw.hidden = NO;
            fw.alpha = 1.0;
            fw.userInteractionEnabled = YES;
        }
    }
}

// Start NVX_3F92E1 Metal render thread directly without hitting the gate branch at +0x1286154
static void bypass_renderer_start(id self, SEL _cmd) {
    (void)_cmd;
    uint8_t *raw = (uint8_t *)(__bridge void *)self;
    // +0xc = _running, +0xd = _stopRequested
    if (raw[0xc] != 0) return;
    raw[0xc] = 1;
    raw[0xd] = 0;

    NSThread *renderThread = [[NSThread alloc] initWithTarget:self
                                                     selector:@selector(renderThreadEntry:)
                                                       object:nil];
    renderThread.name = @"com.admin.overlay.render";
    renderThread.qualityOfService = NSQualityOfServiceUserInteractive;

    if ([self respondsToSelector:@selector(setThread:)]) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setThread:), renderThread);
    }
    [renderThread start];
}

static void apply_objc_bypasses(void) {
    // Disarm runtime observers/guards
    Class guardCls = objc_getClass("NVX_54A8B1");
    if (guardCls && [guardCls respondsToSelector:@selector(disarm)]) {
        ((void (*)(id, SEL))objc_msgSend)(guardCls, @selector(disarm));
    }

    Class entCls = objc_getClass("NVXEntitlementCoordinator");
    if (entCls) {
        swizzle_instance_method(entCls, @selector(currentState), (IMP)bypass_entitlement_state, NULL);
        swizzle_instance_method(entCls, @selector(presentActivationSheetIfRequired), (IMP)bypass_noop_void, NULL);
        swizzle_instance_method(entCls, @selector(handoffSealedEnvelopeToNativeCore:epoch:), (IMP)bypass_return_yes, NULL);
    }

    Class vipCls = objc_getClass("VIPSecurityAuthorizationPipeline");
    if (vipCls) {
        swizzle_instance_method(vipCls, @selector(validateHandshakeWithChallenge:signature:), (IMP)bypass_return_yes, NULL);
    }

    Class crvCls = objc_getClass("_CRV_CoreGate");
    if (crvCls) {
        swizzle_instance_method(crvCls, @selector(_crv_step_lease:seq:outToken:), (IMP)bypass_crv_step_lease, NULL);
    }

    Class crvGuardCls = objc_getClass("_CRV_FrameGuard");
    if (crvGuardCls) {
        swizzle_instance_method(crvGuardCls, @selector(_crv_verify_spki_sig:overFrame:), (IMP)bypass_return_yes, NULL);
    }

    Class shieldCls = objc_getClass("DynamicKernelShieldCoordinator");
    if (shieldCls) {
        swizzle_instance_method(shieldCls, @selector(verifyCodeSigningIntegrity), (IMP)bypass_return_yes, NULL);
        swizzle_instance_method(shieldCls, @selector(armPageFaultGuard), (IMP)bypass_noop_void, NULL);
    }

    Class tamperCls = objc_getClass("CoreAntiTamperMemoryGuard");
    if (tamperCls) {
        swizzle_instance_method(tamperCls, @selector(verifyTextSectionChecksumAgainstCodeSigningSignature:), (IMP)bypass_return_yes, NULL);
    }

    Class launcherCls = objc_getClass("NVX_6E23C9");
    if (launcherCls) {
        swizzle_instance_method(launcherCls, @selector(refresh), (IMP)bypass_launcher_refresh, NULL);
    }

    Class rendererCls = objc_getClass("NVX_3F92E1");
    if (rendererCls) {
        swizzle_instance_method(rendererCls, @selector(start), (IMP)bypass_renderer_start, NULL);
    }
}

// ==========================================
// 5. Status Toast Pill (Auto-Dismisses in 4s)
// ==========================================
static void show_status_toast(NSString *msg) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindowScene *activeScene = nil;
        for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]] &&
                s.activationState == UISceneActivationStateForegroundActive) {
                activeScene = (UIWindowScene *)s;
                break;
            }
        }
        if (!activeScene) return;

        UIWindow *toastWin = [[UIWindow alloc] initWithWindowScene:activeScene];
        toastWin.frame = CGRectMake(16, 14, 330, 28);
        toastWin.windowLevel = 9999999.0;
        toastWin.backgroundColor = [UIColor clearColor];
        toastWin.userInteractionEnabled = NO;

        UILabel *lbl = [[UILabel alloc] initWithFrame:toastWin.bounds];
        lbl.backgroundColor = [UIColor colorWithRed:0.04 green:0.07 blue:0.10 alpha:0.92];
        lbl.textColor = [UIColor colorWithRed:0.15 green:0.98 blue:0.55 alpha:1.0];
        lbl.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightBold];
        lbl.textAlignment = NSTextAlignmentCenter;
        lbl.layer.cornerRadius = 7.0;
        lbl.layer.masksToBounds = YES;
        lbl.layer.borderWidth = 1.0;
        lbl.layer.borderColor = [UIColor colorWithRed:0.15 green:0.98 blue:0.55 alpha:0.65].CGColor;
        lbl.text = msg;

        [toastWin addSubview:lbl];
        toastWin.hidden = NO;

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:0.35 animations:^{
                toastWin.alpha = 0.0;
            } completion:^(BOOL finished) {
                toastWin.hidden = YES;
            }];
        });
    });
}

// ==========================================
// 6. Window Manager & Direct Runtime Mount
// ==========================================
static UIWindow *suppress_login_and_get_game_window(UIWindowScene **outScene) {
    Class floatingWinCls = objc_getClass("NVX_1A59E7");
    UIWindow *gameWindow = nil;
    UIWindowScene *activeScene = nil;

    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        if (ws.activationState == UISceneActivationStateForegroundActive || !activeScene) {
            activeScene = ws;
        }
        for (UIWindow *win in ws.windows) {
            if (floatingWinCls && [win isKindOfClass:floatingWinCls]) {
                win.hidden = NO;
                continue;
            }
            // Suppress MeemoApp login window at windowLevel = 2080.0
            if (win.windowLevel >= 2000.0 && win.windowLevel < 9000000.0) {
                win.hidden = YES;
                win.alpha = 0.0;
                win.userInteractionEnabled = NO;
                continue;
            }
            if (win.windowLevel == 0.0 && win.rootViewController != nil) {
                gameWindow = win;
            }
        }
    }

    if (outScene) *outScene = activeScene;
    if (gameWindow) {
        gameWindow.hidden = NO;
        gameWindow.userInteractionEnabled = YES;
        [gameWindow makeKeyAndVisible];
    }
    return gameWindow;
}

static void launch_mod_runtime(uintptr_t base) {
    UIWindowScene *activeScene = nil;
    UIWindow *gameWindow = suppress_login_and_get_game_window(&activeScene);
    if (!gameWindow) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            launch_mod_runtime(base);
        });
        return;
    }

    // Load config store & enable overlay master toggle (+0xfc)
    Class storeCls = objc_getClass("NVX_D931B5");
    id configStore = nil;
    const void *configPtr = NULL;
    if (storeCls && [storeCls respondsToSelector:@selector(sharedStore)]) {
        configStore = ((id (*)(id, SEL))objc_msgSend)(storeCls, @selector(sharedStore));
        if (configStore) {
            if ([configStore respondsToSelector:@selector(loadFromDefaults)]) {
                ((void (*)(id, SEL))objc_msgSend)(configStore, @selector(loadFromDefaults));
            }
            uint8_t *rawStore = (uint8_t *)(__bridge void *)configStore;
            rawStore[0xfc] = 1; // enableOverlay = YES
            configPtr = (const void *)(rawStore + 0xc);
        }
    }

    // Try official bootstrap start first
    Class bootCls = objc_getClass("NVX_8A41C0");
    id bootstrap = nil;
    BOOL runtimeStarted = NO;
    if (bootCls && [bootCls respondsToSelector:@selector(sharedBootstrap)]) {
        bootstrap = ((id (*)(id, SEL))objc_msgSend)(bootCls, @selector(sharedBootstrap));
        if (bootstrap) {
            if ([bootstrap respondsToSelector:@selector(setLaunchAuthorized:)]) {
                ((void (*)(id, SEL, BOOL))objc_msgSend)(bootstrap, @selector(setLaunchAuthorized:), YES);
            }
            if ([bootstrap respondsToSelector:@selector(startRuntime)]) {
                ((void (*)(id, SEL))objc_msgSend)(bootstrap, @selector(startRuntime));
            }
            if ([bootstrap respondsToSelector:@selector(isRuntimeStarted)]) {
                runtimeStarted = ((BOOL (*)(id, SEL))objc_msgSend)(bootstrap, @selector(isRuntimeStarted));
            }
        }
    }

    // Mount native views, Metal renderer & floating launcher directly
    if (!runtimeStarted) {
        Class secureViewCls = objc_getClass("NVX_4B87F2");
        Class metalViewCls  = objc_getClass("NVX_7C14B8");
        Class rendererCls   = objc_getClass("NVX_3F92E1");
        Class launcherCls   = objc_getClass("NVX_6E23C9");
        Class hudCls        = objc_getClass("NVX_C274A1");

        CGRect bounds = gameWindow.bounds;
        if (CGRectIsEmpty(bounds)) bounds = [UIScreen mainScreen].bounds;

        // 1. Anti-screenshot secure container
        UIView *secureView = nil;
        if (secureViewCls) {
            secureView = ((id (*)(id, SEL, CGRect))objc_msgSend)([secureViewCls alloc], @selector(initWithFrame:), bounds);
            secureView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            secureView.userInteractionEnabled = YES;
            if ([secureView respondsToSelector:@selector(setSecure:)]) {
                ((void (*)(id, SEL, BOOL))objc_msgSend)(secureView, @selector(setSecure:), YES);
            }
            [gameWindow addSubview:secureView];
            [gameWindow bringSubviewToFront:secureView];
        }

        // 2. Transparent Metal overlay canvas
        UIView *metalView = nil;
        if (metalViewCls) {
            metalView = ((id (*)(id, SEL, CGRect))objc_msgSend)([metalViewCls alloc], @selector(initWithFrame:), bounds);
            metalView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            metalView.backgroundColor = [UIColor clearColor];
            metalView.opaque = NO;

            UIView *host = secureView;
            if (secureView && [secureView respondsToSelector:@selector(clearView)]) {
                UIView *cv = ((id (*)(id, SEL))objc_msgSend)(secureView, @selector(clearView));
                if (cv) host = cv;
            }
            [host ?: gameWindow addSubview:metalView];
        }

        // 3. Metal + ImGui renderer (uses our swizzled -start to launch render thread cleanly)
        id renderer = nil;
        id mtlDevice = get_metal_device();
        if (rendererCls && metalView && mtlDevice) {
            renderer = ((id (*)(id, SEL, id, id, BOOL))objc_msgSend)(
                [rendererCls alloc],
                @selector(initWithView:device:permission:),
                metalView,
                mtlDevice,
                YES
            );
            if (renderer) {
                if (secureView && [renderer respondsToSelector:@selector(setPrivacyHostView:)]) {
                    ((void (*)(id, SEL, id))objc_msgSend)(renderer, @selector(setPrivacyHostView:), secureView);
                }
                if ([renderer respondsToSelector:@selector(bindPermission:)]) {
                    ((void (*)(id, SEL, BOOL))objc_msgSend)(renderer, @selector(bindPermission:), YES);
                }
                if ([renderer respondsToSelector:@selector(setMenuVisible:)]) {
                    ((void (*)(id, SEL, BOOL))objc_msgSend)(renderer, @selector(setMenuVisible:), NO);
                }
                if ([renderer respondsToSelector:@selector(start)]) {
                    ((void (*)(id, SEL))objc_msgSend)(renderer, @selector(start));
                }
            }
        }

        // 4. Floating icon launcher (calls buildFloatingHierarchyInScene: directly -> 0 gate checks!)
        id launcher = nil;
        if (launcherCls) {
            launcher = [[launcherCls alloc] init];
            if (launcher) {
                if ([launcher respondsToSelector:@selector(setSecure:)]) {
                    ((void (*)(id, SEL, BOOL))objc_msgSend)(launcher, @selector(setSecure:), YES);
                }
                __weak id weakRenderer = renderer;
                __weak UIView *weakMetalView = metalView;
                if ([launcher respondsToSelector:@selector(setOnToggleMenu:)]) {
                    void (^toggleBlock)(void) = ^{
                        id r = weakRenderer;
                        UIView *mv = weakMetalView;
                        if (r && [r respondsToSelector:@selector(toggleMenuVisible)]) {
                            ((void (*)(id, SEL))objc_msgSend)(r, @selector(toggleMenuVisible));
                            BOOL vis = ((BOOL (*)(id, SEL))objc_msgSend)(r, @selector(isMenuVisible));
                            if (mv && [mv respondsToSelector:@selector(setMenuVisible:)]) {
                                ((void (*)(id, SEL, BOOL))objc_msgSend)(mv, @selector(setMenuVisible:), vis);
                            }
                        }
                    };
                    ((void (*)(id, SEL, id))objc_msgSend)(launcher, @selector(setOnToggleMenu:), toggleBlock);
                }
                if ([launcher respondsToSelector:@selector(setMenuVisibilityProvider:)]) {
                    BOOL (^visBlock)(void) = ^BOOL{
                        id r = weakRenderer;
                        if (r && [r respondsToSelector:@selector(isMenuVisible)]) {
                            return ((BOOL (*)(id, SEL))objc_msgSend)(r, @selector(isMenuVisible));
                        }
                        return NO;
                    };
                    ((void (*)(id, SEL, id))objc_msgSend)(launcher, @selector(setMenuVisibilityProvider:), visBlock);
                }
                if ([launcher respondsToSelector:@selector(setLauncherVisible:)]) {
                    ((void (*)(id, SEL, BOOL))objc_msgSend)(launcher, @selector(setLauncherVisible:), YES);
                }
                if (activeScene && [launcher respondsToSelector:@selector(buildFloatingHierarchyInScene:)]) {
                    ((void (*)(id, SEL, id))objc_msgSend)(launcher, @selector(buildFloatingHierarchyInScene:), activeScene);
                } else if ([launcher respondsToSelector:@selector(start)]) {
                    ((void (*)(id, SEL))objc_msgSend)(launcher, @selector(start));
                }
                if ([launcher respondsToSelector:@selector(floatingWindow)]) {
                    UIWindow *fw = ((id (*)(id, SEL))objc_msgSend)(launcher, @selector(floatingWindow));
                    if (fw) {
                        fw.hidden = NO;
                        fw.alpha = 1.0;
                    }
                }
            }
        }

        // 5. Bind instances to bootstrap singleton
        if (bootstrap) {
            if (secureView && [bootstrap respondsToSelector:@selector(setOverlaySecureView:)]) {
                ((void (*)(id, SEL, id))objc_msgSend)(bootstrap, @selector(setOverlaySecureView:), secureView);
            }
            if (metalView && [bootstrap respondsToSelector:@selector(setMetalOverlayView:)]) {
                ((void (*)(id, SEL, id))objc_msgSend)(bootstrap, @selector(setMetalOverlayView:), metalView);
            }
            if (renderer && [bootstrap respondsToSelector:@selector(setOverlayRenderer:)]) {
                ((void (*)(id, SEL, id))objc_msgSend)(bootstrap, @selector(setOverlayRenderer:), renderer);
            }
            if (launcher && [bootstrap respondsToSelector:@selector(setLauncherController:)]) {
                ((void (*)(id, SEL, id))objc_msgSend)(bootstrap, @selector(setLauncherController:), launcher);
            }
            if ([bootstrap respondsToSelector:@selector(setAttachedWindow:)]) {
                ((void (*)(id, SEL, id))objc_msgSend)(bootstrap, @selector(setAttachedWindow:), gameWindow);
            }
            if ([bootstrap respondsToSelector:@selector(setRuntimeStarted:)]) {
                ((void (*)(id, SEL, BOOL))objc_msgSend)(bootstrap, @selector(setRuntimeStarted:), YES);
            }
        }

        // 6. Initialize top HUD pill
        if (hudCls) {
            if ([hudCls respondsToSelector:@selector(setSecure:)]) {
                ((void (*)(id, SEL, BOOL))objc_msgSend)(hudCls, @selector(setSecure:), YES);
            }
            if ([hudCls respondsToSelector:@selector(injectCounterLogo)]) {
                ((void (*)(id, SEL))objc_msgSend)(hudCls, @selector(injectCounterLogo));
            }
            if ([hudCls respondsToSelector:@selector(layoutHUDInWindow:)]) {
                ((void (*)(id, SEL, id))objc_msgSend)(hudCls, @selector(layoutHUDInWindow:), gameWindow);
            }
            if ([hudCls respondsToSelector:@selector(bringToFront)]) {
                ((void (*)(id, SEL))objc_msgSend)(hudCls, @selector(bringToFront));
            }
        }
        (void)configPtr;
    }

    // Check live Gate1 & Gate3 results to confirm unlock status on toast
    uint32_t g1 = 0, g3 = 0;
    if (base) {
        typedef uint32_t (*GateFn)(void);
        g1 = ((GateFn)(base + 0x124b080))();
        g3 = ((GateFn)(base + 0x1a7f68))();
    }
    show_status_toast([NSString stringWithFormat:@"Meemo Full Bypass Active [G1:%u G3:%u]", g1, g3]);

    // Keep login blocker suppressed & floating icon visible
    [NSTimer scheduledTimerWithTimeInterval:1.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        suppress_login_and_get_game_window(NULL);
    }];
}

// ==========================================
// 7. Entry Point
// ==========================================
__attribute__((constructor))
static void init_meemo_complete_bypass(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        uintptr_t meemoBase = 0;
        const struct mach_header_64 *meemoHeader = NULL;
        intptr_t meemoSlide = 0;

        uint32_t imgCount = _dyld_image_count();
        for (uint32_t i = 0; i < imgCount; i++) {
            const char *name = _dyld_get_image_name(i);
            if (name && strstr(name, "MeemoApp")) {
                meemoHeader = (const struct mach_header_64 *)_dyld_get_image_header(i);
                meemoSlide = _dyld_get_image_vmaddr_slide(i);
                meemoBase = (uintptr_t)meemoHeader;
                break;
            }
        }

        if (meemoHeader) {
            rebind_meemo_imports(meemoHeader, meemoSlide);
            unlock_binary_gates(meemoBase);
        }
        apply_objc_bypasses();

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            launch_mod_runtime(meemoBase);
        });
    });
}
