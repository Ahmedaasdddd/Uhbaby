#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>

// ==========================================
// 1. Dynamic Metal Device Loader (No Extra Link Flags Needed)
// ==========================================
typedef id (*MTLCreateDeviceFn)(void);

static id get_metal_device(void) {
    MTLCreateDeviceFn fn = (MTLCreateDeviceFn)dlsym(RTLD_DEFAULT, "MTLCreateSystemDefaultDevice");
    if (!fn) {
        void *metalHandle = dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_LAZY);
        if (metalHandle) {
            fn = (MTLCreateDeviceFn)dlsym(metalHandle, "MTLCreateSystemDefaultDevice");
        }
    }
    return fn ? fn() : nil;
}

// ==========================================
// 2. Clean 4-Second Auto-Dismissing Status Pill
// ==========================================
static void show_brief_status_toast(NSString *message) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindowScene *activeScene = nil;
        for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if ([scene isKindOfClass:[UIWindowScene class]] &&
                scene.activationState == UISceneActivationStateForegroundActive) {
                activeScene = (UIWindowScene *)scene;
                break;
            }
        }
        if (!activeScene) return;

        UIWindow *toastWin = [[UIWindow alloc] initWithWindowScene:activeScene];
        toastWin.frame = CGRectMake(16, 14, 310, 28);
        toastWin.windowLevel = 9999999.0;
        toastWin.backgroundColor = [UIColor clearColor];
        toastWin.userInteractionEnabled = NO;

        UILabel *lbl = [[UILabel alloc] initWithFrame:toastWin.bounds];
        lbl.backgroundColor = [UIColor colorWithRed:0.04 green:0.07 blue:0.10 alpha:0.90];
        lbl.textColor = [UIColor colorWithRed:0.15 green:0.98 blue:0.55 alpha:1.0];
        lbl.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
        lbl.textAlignment = NSTextAlignmentCenter;
        lbl.layer.cornerRadius = 7.0;
        lbl.layer.masksToBounds = YES;
        lbl.layer.borderWidth = 1.0;
        lbl.layer.borderColor = [UIColor colorWithRed:0.15 green:0.98 blue:0.55 alpha:0.65].CGColor;
        lbl.text = message;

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
// 3. Find Game Window & Suppress Login Overlay Window
// ==========================================
static UIWindow *find_game_primary_window(void) {
    Class floatingWinCls = objc_getClass("NVX_1A59E7");
    UIWindow *gameWindow = nil;

    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *win in ws.windows) {
            if (floatingWinCls && [win isKindOfClass:floatingWinCls]) {
                continue;
            }
            // MeemoApp login window sits at windowLevel = 2080.0
            if (win.windowLevel >= 2000.0) {
                win.hidden = YES;
                win.alpha = 0.0;
                win.userInteractionEnabled = NO;
                continue;
            }
            // Game's primary Unreal Engine window (IOSViewController) sits at level 0.0
            if (win.windowLevel == 0.0 && win.rootViewController != nil) {
                gameWindow = win;
            }
        }
    }

    if (gameWindow) {
        gameWindow.hidden = NO;
        gameWindow.userInteractionEnabled = YES;
        [gameWindow makeKeyAndVisible];
    }
    return gameWindow;
}

// ==========================================
// 4. Direct Native Runtime & Overlay Mount (0 Hooks)
// ==========================================
static void activate_meemo_runtime(void) {
    UIWindow *gameWindow = find_game_primary_window();
    if (!gameWindow) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            activate_meemo_runtime();
        });
        return;
    }

    // Step A: Disarm runtime swizzle/integrity observer if present
    Class guardCls = objc_getClass("NVX_54A8B1");
    if (guardCls && [guardCls respondsToSelector:@selector(disarm)]) {
        ((void (*)(id, SEL))objc_msgSend)(guardCls, @selector(disarm));
    }

    // Step B: Load configuration store (NVX_D931B5) and ensure overlay master toggle is ON
    Class storeCls = objc_getClass("NVX_D931B5");
    id configStore = nil;
    const void *configPtr = NULL;
    if (storeCls && [storeCls respondsToSelector:@selector(sharedStore)]) {
        configStore = ((id (*)(id, SEL))objc_msgSend)(storeCls, @selector(sharedStore));
        if (configStore) {
            if ([configStore respondsToSelector:@selector(loadFromDefaults)]) {
                ((void (*)(id, SEL))objc_msgSend)(configStore, @selector(loadFromDefaults));
            }
            // _state starts at IVAR +0xc; enableOverlay is at +0xf0 inside _state (+0xfc total)
            uint8_t *rawStore = (uint8_t *)(__bridge void *)configStore;
            rawStore[0xfc] = 1;
            configPtr = (const void *)(rawStore + 0xc);
        }
    }

    // Step C: Obtain NVX_8A41C0 sharedBootstrap and try official authorized start first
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

    // Step D: If signature gates (0x1c572c / 0x1a7f68) blocked startRuntime, mount native classes directly
    if (!runtimeStarted) {
        Class secureViewCls = objc_getClass("NVX_4B87F2");
        Class metalViewCls  = objc_getClass("NVX_7C14B8");
        Class rendererCls   = objc_getClass("NVX_3F92E1");
        Class launcherCls   = objc_getClass("NVX_6E23C9");
        Class hudCls        = objc_getClass("NVX_C274A1");

        CGRect bounds = gameWindow.bounds;
        if (CGRectIsEmpty(bounds)) {
            bounds = [UIScreen mainScreen].bounds;
        }

        // 1. Create anti-screenshot secure container view (NVX_4B87F2)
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

        // 2. Create transparent Metal overlay canvas (NVX_7C14B8)
        UIView *metalView = nil;
        if (metalViewCls) {
            metalView = ((id (*)(id, SEL, CGRect))objc_msgSend)([metalViewCls alloc], @selector(initWithFrame:), bounds);
            metalView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            metalView.backgroundColor = [UIColor clearColor];
            metalView.opaque = NO;

            UIView *hostContainer = secureView;
            if (secureView && [secureView respondsToSelector:@selector(clearView)]) {
                UIView *cv = ((id (*)(id, SEL))objc_msgSend)(secureView, @selector(clearView));
                if (cv) hostContainer = cv;
            }
            if (hostContainer) {
                [hostContainer addSubview:metalView];
            } else {
                [gameWindow addSubview:metalView];
            }
        }

        // 3. Initialize and start Metal + ImGui renderer (NVX_3F92E1) with permission:YES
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

        // 4. Bind instantiated views & renderer to bootstrap singleton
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
            if ([bootstrap respondsToSelector:@selector(setAttachedWindow:)]) {
                ((void (*)(id, SEL, id))objc_msgSend)(bootstrap, @selector(setAttachedWindow:), gameWindow);
            }
            if ([bootstrap respondsToSelector:@selector(setRuntimeStarted:)]) {
                ((void (*)(id, SEL, BOOL))objc_msgSend)(bootstrap, @selector(setRuntimeStarted:), YES);
            }
        }

        // 5. Launch floating logo button (NVX_6E23C9) and connect toggle callbacks
        id launcher = nil;
        if (bootstrap && configPtr && [bootstrap respondsToSelector:@selector(ensureLauncherControllerWithConfig:visible:)]) {
            ((void (*)(id, SEL, const void *, BOOL))objc_msgSend)(
                bootstrap,
                @selector(ensureLauncherControllerWithConfig:visible:),
                configPtr,
                YES
            );
            if ([bootstrap respondsToSelector:@selector(launcherController)]) {
                launcher = ((id (*)(id, SEL))objc_msgSend)(bootstrap, @selector(launcherController));
            }
        }

        if (!launcher && launcherCls) {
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
                if ([launcher respondsToSelector:@selector(start)]) {
                    ((void (*)(id, SEL))objc_msgSend)(launcher, @selector(start));
                }
                if (bootstrap && [bootstrap respondsToSelector:@selector(setLauncherController:)]) {
                    ((void (*)(id, SEL, id))objc_msgSend)(bootstrap, @selector(setLauncherController:), launcher);
                }
            }
        }

        // 6. Initialize top enemy/bot counter pill HUD (NVX_C274A1)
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

        show_brief_status_toast(@"Meemo Bypass Active [Direct Mount]");
    } else {
        show_brief_status_toast(@"Meemo Bypass Active [Native Start]");
    }

    // Keep login blocker window suppressed if MeemoApp tries to re-present it
    [NSTimer scheduledTimerWithTimeInterval:1.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        find_game_primary_window();
    }];
}

// ==========================================
// 5. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_final_bypass(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            activate_meemo_runtime();
        });
    });
}
