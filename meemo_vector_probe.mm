#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <libkern/OSCacheControl.h>
#import <signal.h>
#import <setjmp.h>

// ============================================================================
// Offsets المعمارية المستخرجة من الدامب
// ============================================================================
static const uintptr_t OFF_GATE1            = 0x124b080;
static const uintptr_t OFF_MID_GATE         = 0x1c572c;
static const uintptr_t OFF_GATE3            = 0x1a7f68;
static const uintptr_t OFF_START_RUNTIME    = 0x124d1c4;
static const uintptr_t OFF_RENDERER_START   = 0x1286140;
static const uintptr_t OFF_RENDERER_TICK    = 0x1289c98;
static const uintptr_t OFF_LAUNCHER_START   = 0x126004c;
static const uintptr_t OFF_LAUNCHER_TOGGLE  = 0x1262b1c;
static const uintptr_t OFF_STREAM_SECURE    = 0x12658b8;

static const uintptr_t OFF_DATA_G3_A        = 0x5a4cd28;
static const uintptr_t OFF_DATA_G3_B        = 0x5a68660;
static const uintptr_t OFF_DATA_TABLE_START = 0x5aee000;

static const ptrdiff_t IVAR_RUNTIME_STARTED = 0x8;
static const ptrdiff_t IVAR_LAUNCH_AUTH     = 0x9;
static const ptrdiff_t IVAR_SDK_STATE       = 0xd8;

// ============================================================================
// نظام التسجيل المزدوج (Console + Documents/meemo_vector_report.txt)
// ============================================================================
static NSMutableString *gReportBuffer = nil;
static NSString *gReportPath = nil;

static void MLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *msg = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);

    NSLog(@"[MEEMO-PROBE] %@", msg);
    if (gReportBuffer) {
        [gReportBuffer appendFormat:@"%@\n", msg];
        if (gReportPath) {
            [gReportBuffer writeToFile:gReportPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
    }
}

// ============================================================================
// درع منع الكراش (Signal Guard لالتقاط أي قراءة ذاكرة غير صالحة أثناء التجارب)
// ============================================================================
static sigjmp_buf gJmpEnv;
static volatile sig_atomic_t gGuardActive = 0;
static volatile uintptr_t gLastFaultAddr = 0;
static volatile uintptr_t gLastFaultPC = 0;

static void ProbeSignalHandler(int sig, siginfo_t *info, void *uap) {
    if (gGuardActive) {
        gLastFaultAddr = (uintptr_t)info->si_addr;
        #if defined(__arm64__)
        ucontext_t *uc = (ucontext_t *)uap;
        gLastFaultPC = (uintptr_t)uc->uc_mcontext->__ss.__pc;
        #endif
        siglongjmp(gJmpEnv, sig);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void InstallSignalGuard(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = ProbeSignalHandler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}

// ============================================================================
// أدوات فحص وتعديل الذاكرة وقراءة تعليمات ARM64
// ============================================================================
static uintptr_t FindNVXBaseAddress(NSString **outImagePath) {
    Class cls = objc_getClass("NVX_8A41C0");
    if (!cls) return 0;
    IMP imp = class_getMethodImplementation(cls, sel_registerName("startRuntime"));
    Dl_info info;
    if (dladdr((void *)imp, &info) && info.dli_fbase) {
        if (outImagePath && info.dli_fname) {
            *outImagePath = [NSString stringWithUTF8String:info.dli_fname];
        }
        return (uintptr_t)info.dli_fbase;
    }
    return 0;
}

static void DumpARM64Words(NSString *label, uintptr_t base, uintptr_t offset, int count) {
    uintptr_t addr = base + offset;
    NSMutableString *hexLine = [NSMutableString stringWithFormat:@"[DUMP] %@ (+0x%lx): ", label, offset];
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        uint32_t *insns = (uint32_t *)addr;
        for (int i = 0; i < count; i++) {
            [hexLine appendFormat:@"%08X ", insns[i]];
        }
    } else {
        [hexLine appendFormat:@"<FAULT at +0x%lx>", gLastFaultAddr - base];
    }
    gGuardActive = 0;
    MLog(@"%@", hexLine);
}

// البحث عن التعليمات التي تقارن مع 0xcb92 أو تشير لعناوين بيانات Gate 3
static void ScanCodeIntelligence(uintptr_t base) {
    MLog(@"--- [Phase 1: Static & Code Intelligence Extraction] ---");
    DumpARM64Words(@"Gate1", base, OFF_GATE1, 16);
    DumpARM64Words(@"MidGate", base, OFF_MID_GATE, 16);
    DumpARM64Words(@"Gate3_Entry", base, OFF_GATE3, 16);
    DumpARM64Words(@"StartRuntime_Head", base, OFF_START_RUNTIME, 20);
    DumpARM64Words(@"LauncherStart_Head", base, OFF_LAUNCHER_START, 20);

    // فحص قيم البيانات الثابتة التي يقرأها Gate 3 حالياً
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        uint64_t valA = *(uint64_t *)(base + OFF_DATA_G3_A);
        uint64_t valB = *(uint64_t *)(base + OFF_DATA_G3_B);
        uint64_t tbl0 = *(uint64_t *)(base + OFF_DATA_TABLE_START);
        MLog(@"[DATA] G3_A (+0x%lx) = 0x%llx | G3_B (+0x%lx) = 0x%llx | Table0 (+0x%lx) = 0x%llx",
             OFF_DATA_G3_A, valA, OFF_DATA_G3_B, valB, OFF_DATA_TABLE_START, tbl0);
    } else {
        MLog(@"[DATA] Fault reading G3 globals at +0x%lx", gLastFaultAddr - base);
    }
    gGuardActive = 0;

    // مسح نطاق الكود للبحث عن مقارنة 0xcb92 (CMP Wx, #0xcb92 -> الفوري 0xcb92 مشفر داخل تعليمة SUBS)
    // في ARM64: CMP Wn, #imm12 غير موجود كـ imm12 مباشر لأن 0xcb92 > 0xfff، لذا يُحمّل في سجل عبر MOVZ Wx, #0xcb92 (0x52997240 | reg)
    uint32_t movzMask = 0xFFE00000;
    uint32_t movzVal  = 0x52800000 | (0xcb92 << 5); // 0x52997240

    uintptr_t scanStart = base + 0x100000;
    uintptr_t scanEnd   = base + 0x1300000;
    int foundCount = 0;

    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        for (uintptr_t p = scanStart; p < scanEnd; p += 4) {
            uint32_t insn = *(uint32_t *)p;
            if ((insn & movzMask) == movzVal) {
                uint32_t next1 = *(uint32_t *)(p + 4);
                uint32_t next2 = *(uint32_t *)(p + 8);
                MLog(@"[INTEL] Found 0xcb92 load at +0x%lx (insn=0x%08X, next1=0x%08X, next2=0x%08X)",
                     p - base, insn, next1, next2);
                foundCount++;
                if (foundCount >= 12) break;
            }
        }
    }
    gGuardActive = 0;
    MLog(@"[INTEL] Total 0xcb92 check locations found: %d", foundCount);
}

// ============================================================================
// البحث عن الكائنات الحية في الذاكرة (Live ObjC Instance Hunter)
// ============================================================================
static id FindLiveInstanceOfClass(NSString *className) {
    Class cls = objc_getClass(className.UTF8String);
    if (!cls) return nil;

    // 1. تجربة الدوال الشائعة للـ Singleton
    NSArray *singletons = @[@"sharedInstance", @"shared", @"instance", @"defaultManager", @"current", @"coordinator"];
    for (NSString *selName in singletons) {
        SEL s = sel_registerName(selName.UTF8String);
        if ([cls respondsToSelector:s]) {
            id obj = ((id (*)(id, SEL))objc_msgSend)(cls, s);
            if (obj) return obj;
        }
    }

    // 2. فحص نوافذ التطبيق (UIWindows) و الـ Subviews والـ RootViewController
    for (UIWindow *win in [UIApplication sharedApplication].windows) {
        if ([win isKindOfClass:cls]) return win;
        for (UIView *v in win.subviews) {
            if ([v isKindOfClass:cls]) return v;
        }
        if (win.rootViewController && [win.rootViewController isKindOfClass:cls]) {
            return win.rootViewController;
        }
    }
    return nil;
}

static void DumpAllIvars(id obj, NSString *tag) {
    if (!obj) {
        MLog(@"[IVAR] %@ -> Instance is NIL", tag);
        return;
    }
    Class cls = object_getClass(obj);
    unsigned int count = 0;
    Ivar *ivars = class_copyIvarList(cls, &count);
    MLog(@"[IVAR] %@ (%p) has %u ivars:", tag, obj, count);
    for (unsigned int i = 0; i < count; i++) {
        const char *name = ivar_getName(ivars[i]);
        const char *type = ivar_getTypeEncoding(ivars[i]);
        ptrdiff_t offset = ivar_getOffset(ivars[i]);
        uintptr_t rawPtr = (uintptr_t)(__bridge void *)obj + offset;

        gGuardActive = 1;
        if (sigsetjmp(gJmpEnv, 1) == 0) {
            if (type[0] == 'B' || type[0] == 'c' || type[0] == 'C') {
                uint8_t val = *(uint8_t *)rawPtr;
                MLog(@"   +0x%03tx | %-26s (%s) = %u", offset, name, type, val);
            } else if (type[0] == 'i' || type[0] == 'I') {
                uint32_t val = *(uint32_t *)rawPtr;
                MLog(@"   +0x%03tx | %-26s (%s) = 0x%x (%u)", offset, name, type, val, val);
            } else {
                uintptr_t val = *(uintptr_t *)rawPtr;
                MLog(@"   +0x%03tx | %-26s (%s) = 0x%lx", offset, name, type, val);
            }
        }
        gGuardActive = 0;
    }
    if (ivars) free(ivars);
}

// استدعاء Gate 1 و Gate 3 بأمان لقراءة حالتهم الحالية
static int CallGateSafe(uintptr_t base, uintptr_t offset, id selfObj) {
    int res = -1;
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        typedef int (*GateFn)(id, SEL);
        GateFn fn = (GateFn)(base + offset);
        res = fn(selfObj, nil);
    } else {
        res = -999; // Fault
    }
    gGuardActive = 0;
    return res;
}

// ============================================================================
// تطبيق باتش الذاكرة الآمن (RW -> Write -> RX + Cache Flush)
// ============================================================================
static BOOL PatchARM64ReturnOne(uintptr_t addr, uint32_t backup[2]) {
    vm_size_t pageSize = vm_page_size;
    uintptr_t pageStart = addr & ~(pageSize - 1);

    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) != 0) {
        gGuardActive = 0;
        return NO;
    }
    uint32_t *target = (uint32_t *)addr;
    backup[0] = target[0];
    backup[1] = target[1];
    gGuardActive = 0;

    kern_return_t kr = mach_vm_protect(mach_task_self(), pageStart, pageSize, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        MLog(@"[PATCH] mach_vm_protect RW failed at 0x%lx: %s (kr=%d)", addr, mach_error_string(kr), kr);
        return NO;
    }

    target[0] = 0x52800020; // MOV W0, #1
    target[1] = 0xD65F03C0; // RET

    mach_vm_protect(mach_task_self(), pageStart, pageSize, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate((void *)addr, 8);
    return YES;
}

// ============================================================================
// مختبر الـ 5 متجهات الإبداعية (Vector Sandbox Runner)
// ============================================================================
static void RunCreativeVectorLab(void) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    gReportPath = [docs.firstObject stringByAppendingPathComponent:@"meemo_vector_report.txt"];
    gReportBuffer = [NSMutableString string];

    InstallSignalGuard();

    NSString *imgPath = nil;
    uintptr_t base = FindNVXBaseAddress(&imgPath);
    MLog(@"=================================================================");
    MLog(@"MEEMO CREATIVE RUNTIME PROBE STARTED (Login Screen Preserved)");
    MLog(@"Base Address: 0x%lx | Image: %@", base, imgPath ?: @"Unknown");
    MLog(@"Report File : %@", gReportPath);
    MLog(@"=================================================================");

    if (!base) {
        MLog(@"[ERROR] NVX_8A41C0 not loaded yet. Will retry in 3 seconds...");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            RunCreativeVectorLab();
        });
        return;
    }

    // المرحلة 1: استخراج المعلومات الثابتة والبايتات
    ScanCodeIntelligence(base);

    // ------------------------------------------------------------------------
    // VECTOR 1: اصطياد الكائنات الحية وفحص حالتها الأولية
    // ------------------------------------------------------------------------
    MLog(@"\n--- [VECTOR 1: Live Instance & Initial Gate State] ---");
    id coord    = FindLiveInstanceOfClass(@"NVX_8A41C0");
    id renderer = FindLiveInstanceOfClass(@"NVX_3F92E1");
    id launcher = FindLiveInstanceOfClass(@"NVX_6E23C9");
    id overlayW = FindLiveInstanceOfClass(@"NVX_1A59E7");

    // إذا لم يُعثر على المنسق عبر Singleton، ننشئ نسخة اختبار معزولة أو نبحث عبر الـ MetaClass
    if (!coord && objc_getClass("NVX_8A41C0")) {
        MLog(@"[V1] Coordinator not found via standard singletons; inspecting class methods...");
        unsigned int mCount = 0;
        Method *methods = class_copyMethodList(object_getClass(objc_getClass("NVX_8A41C0")), &mCount);
        for (unsigned int i = 0; i < mCount; i++) {
            MLog(@"   + [NVX_8A41C0 %s]", sel_getName(method_getName(methods[i])));
        }
        if (methods) free(methods);
    }

    DumpAllIvars(coord, @"Coordinator (NVX_8A41C0)");
    DumpAllIvars(renderer, @"Renderer (NVX_3F92E1)");
    DumpAllIvars(launcher, @"Launcher (NVX_6E23C9)");

    int g1Init = CallGateSafe(base, OFF_GATE1, coord);
    int g3Init = CallGateSafe(base, OFF_GATE3, coord);
    MLog(@"[V1 RESULT] Initial Gates -> G1 = %d | G3 = %d | OverlayWindow = %p", g1Init, g3Init, overlayW);

    // ------------------------------------------------------------------------
    // VECTOR 2: محاكاة بيئة لعبة شغالة (Fake SDK State) وأنت في شاشة الدخول
    // ------------------------------------------------------------------------
    MLog(@"\n--- [VECTOR 2: Simulated Live Game Engine Context (Dummy SDK)] ---");
    static uint8_t *dummyGNames = NULL;
    static uint8_t *dummyGUObj  = NULL;
    if (!dummyGNames) {
        dummyGNames = (uint8_t *)calloc(1, 64 * 1024);
        dummyGUObj  = (uint8_t *)calloc(1, 64 * 1024);
        // ملء ترويسة وهمية صالحة للقراءة حتى لا يحدث Dereference على 0x0
        *(uint64_t *)(dummyGNames + 0x0) = (uint64_t)(dummyGNames + 0x100);
        *(uint64_t *)(dummyGUObj  + 0x0) = (uint64_t)(dummyGUObj + 0x100);
    }

    if (coord) {
        uintptr_t cPtr = (uintptr_t)(__bridge void *)coord;
        gGuardActive = 1;
        if (sigsetjmp(gJmpEnv, 1) == 0) {
            *(uint8_t *)(cPtr + IVAR_LAUNCH_AUTH) = 1;
            // حقن مؤشرات SDK الوهمية داخل _sdkInspectionState (+0xd8)
            uintptr_t *sdkState = (uintptr_t *)(cPtr + IVAR_SDK_STATE);
            sdkState[0] = (uintptr_t)dummyGNames; // gnamesAddress
            sdkState[1] = (uintptr_t)dummyGUObj;  // guobjectArrayAddress
            sdkState[2] = 1;                      // sdkReady = YES
            MLog(@"[V2] Injected _launchAuthorized=1 + Dummy GNames(%p) & GUObject(%p)", dummyGNames, dummyGUObj);
        } else {
            MLog(@"[V2] Fault writing Coordinator ivars at +0x%lx", gLastFaultAddr - base);
        }
        gGuardActive = 0;
    }
    int g1AfterV2 = CallGateSafe(base, OFF_GATE1, coord);
    int g3AfterV2 = CallGateSafe(base, OFF_GATE3, coord);
    MLog(@"[V2 RESULT] Reaction after Ivar/SDK injection -> G1 = %d | G3 = %d", g1AfterV2, g3AfterV2);

    // ------------------------------------------------------------------------
    // VECTOR 3: الاستدعاء المباشر لدوال التشغيل والمنيو مع الإبقاء على شاشة الدخول
    // ------------------------------------------------------------------------
    MLog(@"\n--- [VECTOR 3: Direct ObjC Selector Execution (Login UI Untouched)] ---");
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        if (coord && [coord respondsToSelector:sel_registerName("startRuntime")]) {
            ((void (*)(id, SEL))objc_msgSend)(coord, sel_registerName("startRuntime"));
            MLog(@"[V3] Called -[NVX_8A41C0 startRuntime] cleanly.");
        }
        if (launcher && [launcher respondsToSelector:sel_registerName("start")]) {
            ((void (*)(id, SEL))objc_msgSend)(launcher, sel_registerName("start"));
            MLog(@"[V3] Called -[NVX_6E23C9 start] cleanly.");
        }
        if (launcher && [launcher respondsToSelector:sel_registerName("toggleMenu:")]) {
            ((void (*)(id, SEL, id))objc_msgSend)(launcher, sel_registerName("toggleMenu:"), nil);
            MLog(@"[V3] Called -[NVX_6E23C9 toggleMenu:] cleanly.");
        }
    } else {
        MLog(@"[V3 FAULT] Caught crash at PC +0x%lx accessing 0x%lx", gLastFaultPC - base, gLastFaultAddr);
    }
    gGuardActive = 0;

    // ------------------------------------------------------------------------
    // VECTOR 4: اختبار فتح البوابات في الذاكرة (In-Memory Gate Patch Test)
    // ------------------------------------------------------------------------
    MLog(@"\n--- [VECTOR 4: Dynamic Memory Gate Override Test (G1 & G3 -> 1)] ---");
    uint32_t bakG1[2] = {0}, bakG3[2] = {0};
    BOOL p1 = PatchARM64ReturnOne(base + OFF_GATE1, bakG1);
    BOOL p3 = PatchARM64ReturnOne(base + OFF_GATE3, bakG3);
    MLog(@"[V4] Patch Status -> Gate1: %@ (orig: %08X %08X) | Gate3: %@ (orig: %08X %08X)",
         p1 ? @"SUCCESS" : @"BLOCKED_BY_CODESIGN", bakG1[0], bakG1[1],
         p3 ? @"SUCCESS" : @"BLOCKED_BY_CODESIGN", bakG3[0], bakG3[1]);

    if (p1 || p3) {
        int g1Patched = CallGateSafe(base, OFF_GATE1, coord);
        int g3Patched = CallGateSafe(base, OFF_GATE3, coord);
        MLog(@"[V4] Post-Patch Gate Values -> G1 = %d | G3 = %d", g1Patched, g3Patched);

        gGuardActive = 1;
        if (sigsetjmp(gJmpEnv, 1) == 0) {
            if (coord) ((void (*)(id, SEL))objc_msgSend)(coord, sel_registerName("startRuntime"));
            if (launcher) {
                ((void (*)(id, SEL))objc_msgSend)(launcher, sel_registerName("start"));
                ((void (*)(id, SEL, id))objc_msgSend)(launcher, sel_registerName("toggleMenu:"), nil);
            }
            MLog(@"[V4 RESULT] Executed Start + ToggleMenu after Gate Patch!");
        } else {
            MLog(@"[V4 FAULT] Blocked/Crashed after Gate Patch at PC +0x%lx (likely 0xcb92 check!)", gLastFaultPC - base);
        }
        gGuardActive = 0;
    }

    // ------------------------------------------------------------------------
    // VECTOR 5: فحص ظهور النافذة والأيقونة وحالة الحماية من التصوير (Stream-Proof)
    // ------------------------------------------------------------------------
    MLog(@"\n--- [VECTOR 5: UI Window Hierarchy & Stream-Proof Audit] ---");
    NSArray<UIWindow *> *windows = [UIApplication sharedApplication].windows;
    MLog(@"[V5] Active UIWindows count: %lu", (unsigned long)windows.count);
    for (UIWindow *w in windows) {
        MLog(@"   Window: %@ (%p) | Level: %.1f | Hidden: %d | Alpha: %.2f | Frame: %@",
             NSStringFromClass([w class]), w, w.windowLevel, w.hidden, w.alpha, NSStringFromCGRect(w.frame));
    }

    id streamContainer = FindLiveInstanceOfClass(@"NVX_4B87F2");
    if (streamContainer && [streamContainer respondsToSelector:sel_registerName("setSecure:")]) {
        // تعطيل الحماية مؤقتاً لتتأكد بعينك لو القائمة اترسمت فوق شاشة الدخول
        ((void (*)(id, SEL, BOOL))objc_msgSend)(streamContainer, sel_registerName("setSecure:"), NO);
        MLog(@"[V5] Disabled Stream-Proof (setSecure:NO) on %p so any active overlay becomes visible.", streamContainer);
    }

    MLog(@"=================================================================");
    MLog(@"PROBE COMPLETE. Check above results or Documents/meemo_vector_report.txt");
    MLog(@"=================================================================");
}

// نقطة الانطلاق التلقائية بعد تحميل التطبيق بـ 6 ثوانٍ (أثناء وقوفك في شاشة الدخول)
__attribute__((constructor))
static void MeemoProbeInit(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        RunCreativeVectorLab();
    });
}
