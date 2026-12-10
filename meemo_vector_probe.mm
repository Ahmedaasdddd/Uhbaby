#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <signal.h>
#import <setjmp.h>

// ============================================================================
// Offsets المعمارية لـ MeemoApp.framework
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

    NSLog(@"[MEEMO-P2] %@", msg);
    if (gReportBuffer) {
        [gReportBuffer appendFormat:@"%@\n", msg];
        if (gReportPath) {
            [gReportBuffer writeToFile:gReportPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
    }
}

// ============================================================================
// درع منع الكراش لقراءة الذاكرة واستدعاء الدوال بأمان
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

// فك عنوان ADRP + ADD/LDR من تعليمتين ARM64
static uintptr_t DecodeADRPTarget(uintptr_t pc, uint32_t adrpInsn, uint32_t nextInsn) {
    if ((adrpInsn & 0x9F000000) != 0x90000000) return 0;
    uint64_t immlo = (adrpInsn >> 29) & 0x3;
    uint64_t immhi = (adrpInsn >> 5) & 0x7FFFF;
    int64_t imm = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1); // Sign extend 21-bit
    uintptr_t page = (pc & ~0xFFFULL) + (imm << 12);

    // ADD (immediate): 0x91000000
    if ((nextInsn & 0xFF800000) == 0x91000000) {
        uint32_t imm12 = (nextInsn >> 10) & 0xFFF;
        uint32_t shift = (nextInsn >> 22) & 0x1;
        return page + (shift ? (imm12 << 12) : imm12);
    }
    // LDR (unsigned offset 64-bit): 0xF9400000
    if ((nextInsn & 0xFFC00000) == 0xF9400000) {
        uint32_t imm12 = (nextInsn >> 10) & 0xFFF;
        return page + (imm12 * 8);
    }
    // LDR (unsigned offset 32-bit): 0xB9400000
    if ((nextInsn & 0xFFC00000) == 0xB9400000) {
        uint32_t imm12 = (nextInsn >> 10) & 0xFFF;
        return page + (imm12 * 4);
    }
    return page;
}

static void InspectGateDataAndCode(uintptr_t base) {
    MLog(@"--- [Phase 1: Full Gate Disassembly & __DATA Globals] ---");
    DumpARM64Words(@"Gate1_Full", base, OFF_GATE1, 36);
    DumpARM64Words(@"MidGate_Head", base, OFF_MID_GATE, 48);
    DumpARM64Words(@"Gate3_Head", base, OFF_GATE3, 48);

    // استخراج العناوين في قسم __DATA التي يقرأها Gate 1 و MidGate تلقائياً
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        uint32_t *g1 = (uint32_t *)(base + OFF_GATE1);
        for (int i = 0; i < 32; i++) {
            if ((g1[i] & 0x9F000000) == 0x90000000) {
                uintptr_t pc = (uintptr_t)&g1[i];
                uintptr_t target = DecodeADRPTarget(pc, g1[i], g1[i + 1]);
                if (target > base) {
                    uint64_t q0 = *(uint64_t *)target;
                    uint64_t q1 = *(uint64_t *)(target + 8);
                    MLog(@"[G1-DATA] ADRP at +0x%lx -> offset +0x%lx | [0]=0x%llx | [8]=0x%llx",
                         pc - base, target - base, q0, q1);
                }
            }
        }

        uint32_t *mg = (uint32_t *)(base + OFF_MID_GATE);
        for (int i = 0; i < 44; i++) {
            if ((mg[i] & 0x9F000000) == 0x90000000) {
                uintptr_t pc = (uintptr_t)&mg[i];
                uintptr_t target = DecodeADRPTarget(pc, mg[i], mg[i + 1]);
                if (target > base) {
                    uint64_t q0 = *(uint64_t *)target;
                    uint64_t q1 = *(uint64_t *)(target + 8);
                    MLog(@"[MG-DATA] ADRP at +0x%lx -> offset +0x%lx | [0]=0x%llx | [8]=0x%llx",
                         pc - base, target - base, q0, q1);
                }
            }
        }
    } else {
        MLog(@"[DATA-SCAN] Fault at +0x%lx", gLastFaultAddr - base);
    }
    gGuardActive = 0;
}

static void DumpAllIvars(id obj, NSString *tag, NSMutableDictionary *outSubObjects) {
    if (!obj) {
        MLog(@"[IVAR] %@ -> Instance is NIL", tag);
        return;
    }
    Class cls = object_getClass(obj);
    unsigned int count = 0;
    Ivar *ivars = class_copyIvarList(cls, &count);
    MLog(@"[IVAR] %@ (%p | class=%s) has %u ivars:", tag, obj, class_getName(cls), count);
    for (unsigned int i = 0; i < count; i++) {
        const char *name = ivar_getName(ivars[i]);
        const char *type = ivar_getTypeEncoding(ivars[i]);
        ptrdiff_t offset = ivar_getOffset(ivars[i]);
        uintptr_t rawPtr = (uintptr_t)(__bridge void *)obj + offset;

        gGuardActive = 1;
        if (sigsetjmp(gJmpEnv, 1) == 0) {
            if (type[0] == '@') {
                id subObj = object_getIvar(obj, ivars[i]);
                MLog(@"   +0x%03tx | %-26s (%s) = %p (%@)", offset, name, type, subObj,
                     subObj ? NSStringFromClass([subObj class]) : @"nil");
                if (subObj && outSubObjects) {
                    outSubObjects[NSStringFromClass([subObj class])] = subObj;
                }
            } else if (type[0] == 'B' || type[0] == 'c' || type[0] == 'C') {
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

static int CallGateSafe(uintptr_t base, uintptr_t offset) {
    int res = -1;
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        typedef int (*GateFn)(void);
        GateFn fn = (GateFn)(base + offset);
        res = fn();
    } else {
        res = -999;
    }
    gGuardActive = 0;
    return res;
}

static double CallMidGateSafe(uintptr_t base) {
    double res = -1.0;
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        typedef double (*MidFn)(void);
        MidFn fn = (MidFn)(base + OFF_MID_GATE);
        res = fn();
    } else {
        res = -999.0;
    }
    gGuardActive = 0;
    return res;
}

// ============================================================================
// مختبر المرحلة الثانية (بدون تعديل __TEXT نهائياً = صفر SIGKILL)
// ============================================================================
static void RunPhase2Lab(void) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    gReportPath = [docs.firstObject stringByAppendingPathComponent:@"meemo_vector_report.txt"];
    gReportBuffer = [NSMutableString string];

    InstallSignalGuard();

    NSString *imgPath = nil;
    uintptr_t base = FindNVXBaseAddress(&imgPath);
    MLog(@"=================================================================");
    MLog(@"MEEMO PHASE 2 SAFE PROBE (Zero __TEXT Patching - No SIGKILL)");
    MLog(@"Base Address: 0x%lx", base);
    MLog(@"=================================================================");

    if (!base) return;

    // 1. فحص تعليمات البوابات وبيانات __DATA
    InspectGateDataAndCode(base);

    // 2. اصطياد الكائن الحي الحقيقي عبر +[NVX_8A41C0 sharedBootstrap]
    MLog(@"\n--- [STEP 1: Fetching Live Coordinator via sharedBootstrap] ---");
    id coord = nil;
    Class coordCls = objc_getClass("NVX_8A41C0");
    SEL bootSel = sel_registerName("sharedBootstrap");
    if (coordCls && [coordCls respondsToSelector:bootSel]) {
        gGuardActive = 1;
        if (sigsetjmp(gJmpEnv, 1) == 0) {
            coord = ((id (*)(id, SEL))objc_msgSend)(coordCls, bootSel);
        }
        gGuardActive = 0;
    }

    NSMutableDictionary *subObjects = [NSMutableDictionary dictionary];
    DumpAllIvars(coord, @"Coordinator (sharedBootstrap)", subObjects);

    id renderer = subObjects[@"NVX_3F92E1"];
    id launcher = subObjects[@"NVX_6E23C9"];
    id overlayW = subObjects[@"NVX_1A59E7"];

    DumpAllIvars(renderer, @"Renderer (NVX_3F92E1)", subObjects);
    DumpAllIvars(launcher, @"Launcher (NVX_6E23C9)", subObjects);

    int g1 = CallGateSafe(base, OFF_GATE1);
    double mg = CallMidGateSafe(base);
    int g3 = CallGateSafe(base, OFF_GATE3);
    MLog(@"[GATES] G1 = %d | MidGate = %.2f (int=0x%x vs 0x3f7fcb92) | G3 = %d",
         g1, mg, (uint32_t)(int64_t)mg, g3);

    // 3. قراءة حالة _sdkInspectionState الحقيقية قبل أي تعديل
    if (coord) {
        uintptr_t cPtr = (uintptr_t)(__bridge void *)coord;
        gGuardActive = 1;
        if (sigsetjmp(gJmpEnv, 1) == 0) {
            uintptr_t *sdkState = (uintptr_t *)(cPtr + IVAR_SDK_STATE);
            MLog(@"[SDK-RAW] _sdkInspectionState (+0xd8): [0]=0x%lx | [1]=0x%lx | [2]=0x%lx | [3]=0x%lx",
                 sdkState[0], sdkState[1], sdkState[2], sdkState[3]);
        }
        gGuardActive = 0;
    }

    // 4. فحص كل دوال NVX_6E23C9 (Launcher) و NVX_3F92E1 (Renderer) لمعرفة الدوال الداخلية التي لا تفحص البوابات
    MLog(@"\n--- [STEP 2: Listing Internal Methods of Launcher & Renderer] ---");
    for (NSString *cName in @[@"NVX_8A41C0", @"NVX_6E23C9", @"NVX_3F92E1", @"NVX_4B87F2"]) {
        Class c = objc_getClass(cName.UTF8String);
        if (!c) continue;
        unsigned int mc = 0;
        Method *ms = class_copyMethodList(c, &mc);
        MLog(@"Class %@ (%u methods):", cName, mc);
        for (unsigned int i = 0; i < mc; i++) {
            IMP imp = method_getImplementation(ms[i]);
            MLog(@"   - %-38s (+0x%lx)", sel_getName(method_getName(ms[i])), (uintptr_t)imp - base);
        }
        if (ms) free(ms);
    }

    // 5. تفعيل _launchAuthorized + حقن SDK وهمي + محاولة تشغيل الواجهة
    MLog(@"\n--- [STEP 3: Activating Live Instances & Testing UI Trigger] ---");
    if (coord) {
        uintptr_t cPtr = (uintptr_t)(__bridge void *)coord;
        gGuardActive = 1;
        if (sigsetjmp(gJmpEnv, 1) == 0) {
            *(uint8_t *)(cPtr + IVAR_LAUNCH_AUTH) = 1;
            if ([coord respondsToSelector:sel_registerName("startRuntime")]) {
                ((void (*)(id, SEL))objc_msgSend)(coord, sel_registerName("startRuntime"));
            }
            if (launcher && [launcher respondsToSelector:sel_registerName("start")]) {
                ((void (*)(id, SEL))objc_msgSend)(launcher, sel_registerName("start"));
            }
            if (launcher && [launcher respondsToSelector:sel_registerName("toggleMenu:")]) {
                ((void (*)(id, SEL, id))objc_msgSend)(launcher, sel_registerName("toggleMenu:"), nil);
            }
            MLog(@"[STEP 3] Completed ObjC calls on live sharedBootstrap objects safely!");
        } else {
            MLog(@"[STEP 3] Caught fault at PC +0x%lx", gLastFaultPC - base);
        }
        gGuardActive = 0;
    }

    MLog(@"=================================================================");
    MLog(@"PHASE 2 PROBE FINISHED CLEANLY (NO CRASH).");
    MLog(@"=================================================================");
}

__attribute__((constructor))
static void MeemoPhase2Init(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        RunPhase2Lab();
    });
}
