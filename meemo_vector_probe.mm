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
static const uintptr_t OFF_MOUNT_OVERLAY    = 0x124d984;
static const uintptr_t OFF_ENSURE_LAUNCHER  = 0x124b4f0;
static const uintptr_t OFF_LAUNCHER_START   = 0x126004c;
static const uintptr_t OFF_LAUNCHER_TOGGLE  = 0x1262b1c;

// متغيرات Gate 1 في قسم __DATA القابل للكتابة
static const uintptr_t DATA_G1_FLAG         = 0x5e0a218;
static const uintptr_t DATA_G1_XOR_A        = 0x5e05f28;
static const uintptr_t DATA_G1_XOR_B        = 0x5e05f30;
static const uint64_t  G1_MAGIC_CONST       = 0xa59c3e71d4826b0fULL;

static const ptrdiff_t IVAR_LAUNCH_AUTH     = 0x9;

// ============================================================================
// التسجيل المزدوج (Console + Documents/meemo_vector_report.txt)
// ============================================================================
static NSMutableString *gReportBuffer = nil;
static NSString *gReportPath = nil;

static void MLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *msg = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);

    NSLog(@"[MEEMO-P3] %@", msg);
    if (gReportBuffer) {
        [gReportBuffer appendFormat:@"%@\n", msg];
        if (gReportPath) {
            [gReportBuffer writeToFile:gReportPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
    }
}

// ============================================================================
// درع الحماية من الكراش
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

static uintptr_t FindNVXBaseAddress(void) {
    Class cls = objc_getClass("NVX_8A41C0");
    if (!cls) return 0;
    IMP imp = class_getMethodImplementation(cls, sel_registerName("startRuntime"));
    Dl_info info;
    if (dladdr((void *)imp, &info) && info.dli_fbase) {
        return (uintptr_t)info.dli_fbase;
    }
    return 0;
}

static uintptr_t DecodeADRPTarget(uintptr_t pc, uint32_t adrpInsn, uint32_t nextInsn) {
    if ((adrpInsn & 0x9F000000) != 0x90000000) return 0;
    uint64_t immlo = (adrpInsn >> 29) & 0x3;
    uint64_t immhi = (adrpInsn >> 5) & 0x7FFFF;
    int64_t imm = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1);
    uintptr_t page = (pc & ~0xFFFULL) + (imm << 12);

    if ((nextInsn & 0xFF800000) == 0x91000000) {
        uint32_t imm12 = (nextInsn >> 10) & 0xFFF;
        uint32_t shift = (nextInsn >> 22) & 0x1;
        return page + (shift ? (imm12 << 12) : imm12);
    }
    if ((nextInsn & 0xFFC00000) == 0xF9400000) {
        return page + (((nextInsn >> 10) & 0xFFF) * 8);
    }
    if ((nextInsn & 0xFFC00000) == 0xB9400000) {
        return page + (((nextInsn >> 10) & 0xFFF) * 4);
    }
    return page;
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

// ============================================================================
// البحث عن الدوال التي تكتب في متغيرات Gate 1 (صيد دالة تفعيل الدخول)
// ============================================================================
static void HuntAuthWriters(uintptr_t base) {
    MLog(@"--- [STEP 1: Hunting XREFs Writing to Gate 1 __DATA Globals] ---");
    uintptr_t scanStart = base + 0x4000;
    uintptr_t scanEnd   = base + 0x1300000;
    int hits = 0;

    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        for (uintptr_t p = scanStart; p < scanEnd; p += 4) {
            uint32_t insn = *(uint32_t *)p;
            if ((insn & 0x9F000000) == 0x90000000) {
                uint32_t next = *(uint32_t *)(p + 4);
                uintptr_t target = DecodeADRPTarget(p, insn, next);
                uintptr_t relTarget = target - base;
                if (relTarget == DATA_G1_FLAG || relTarget == DATA_G1_XOR_A ||
                    (target & ~0xFFFULL) == ((base + DATA_G1_FLAG) & ~0xFFFULL) ||
                    (target & ~0xFFFULL) == ((base + DATA_G1_XOR_A) & ~0xFFFULL)) {
                    uintptr_t off = p - base;
                    if (off != (OFF_GATE1 + 0xc) && off != (OFF_GATE1 + 0x24)) {
                        MLog(@"[XREF-HIT] Code at +0x%lx references page 0x%lx (target +0x%lx)",
                             off, (target & ~0xFFFULL) - base, relTarget);
                        // طباعة 16 تعليمة حول موقع الكتابة لكشف الدالة المحيطة
                        uintptr_t dumpStart = (off > 0x20) ? (off - 0x20) : off;
                        gGuardActive = 0;
                        DumpARM64Words([NSString stringWithFormat:@"WriterCtx_0x%lx", off], base, dumpStart, 24);
                        gGuardActive = 1;
                        if (++hits >= 10) break;
                    }
                }
            }
        }
    }
    gGuardActive = 0;
    MLog(@"[XREF-DONE] Total external writer references found: %d", hits);
}

// ============================================================================
// مسح متغيرات __DATA داخل Gate 3 (+0x1a7f68 .. +0x1a8b50)
// ============================================================================
static void ScanGate3DataGlobals(uintptr_t base) {
    MLog(@"\n--- [STEP 2: Scanning Gate 3 __DATA References] ---");
    NSMutableSet<NSNumber *> *seenOffsets = [NSMutableSet set];
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        for (uintptr_t off = OFF_GATE3; off < OFF_GATE3 + 0xC00; off += 4) {
            uintptr_t p = base + off;
            uint32_t insn = *(uint32_t *)p;
            if ((insn & 0x9F000000) == 0x90000000) {
                uintptr_t target = DecodeADRPTarget(p, insn, *(uint32_t *)(p + 4));
                uintptr_t rel = target - base;
                if (rel >= 0x5a00000 && rel < 0x6200000 && ![seenOffsets containsObject:@(rel)]) {
                    [seenOffsets addObject:@(rel)];
                    uint64_t val = *(uint64_t *)target;
                    MLog(@"[G3-DATA] at +0x%lx -> __DATA +0x%lx = 0x%llx", off, rel, val);
                }
            }
        }
    }
    gGuardActive = 0;
}

// ============================================================================
// فك تفعيل Gate 1 من __DATA واختبار تركيب الواجهة فوق شاشة الدخول
// ============================================================================
static void RunPhase3Lab(void) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    gReportPath = [docs.firstObject stringByAppendingPathComponent:@"meemo_vector_report.txt"];
    gReportBuffer = [NSMutableString string];

    InstallSignalGuard();

    uintptr_t base = FindNVXBaseAddress();
    MLog(@"=================================================================");
    MLog(@"MEEMO PHASE 3 PROBE (__DATA Key Unlock + Auth XREF + UI Mount)");
    MLog(@"Base Address: 0x%lx", base);
    MLog(@"=================================================================");

    if (!base) return;

    // 1. صيد الدوال التي تكتب في متغيرات Gate 1 (دالة نجاح تسجيل الدخول)
    HuntAuthWriters(base);

    // 2. استخراج متغيرات Gate 3 في __DATA
    ScanGate3DataGlobals(base);

    // 3. فحص رأس دوال تركيب الواجهة في NVX_8A41C0
    MLog(@"\n--- [STEP 3: Inspecting UI Mount & Launcher Methods] ---");
    DumpARM64Words(@"MountOverlay", base, OFF_MOUNT_OVERLAY, 24);
    DumpARM64Words(@"EnsureLauncher", base, OFF_ENSURE_LAUNCHER, 24);

    // 4. تفعيل Gate 1 عبر قسم __DATA فقط (بدون أي تعديل في __TEXT)
    MLog(@"\n--- [STEP 4: Unlocking Gate 1 via Writable __DATA] ---");
    int g1Before = CallGateSafe(base, OFF_GATE1);
    int g3Before = CallGateSafe(base, OFF_GATE3);

    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        uint32_t *flagPtr = (uint32_t *)(base + DATA_G1_FLAG);
        uint64_t *xorAPtr = (uint64_t *)(base + DATA_G1_XOR_A);
        uint64_t *xorBPtr = (uint64_t *)(base + DATA_G1_XOR_B);

        *flagPtr = 1;
        uint64_t targetXor = ((uintptr_t)xorAPtr) ^ G1_MAGIC_CONST;
        uint64_t origB = *xorBPtr;
        *xorAPtr = targetXor ^ origB; // يجعل xorAPtr ^ xorBPtr == targetXor بدقة!

        MLog(@"[G1-UNLOCK] Wrote flag=1 at +0x%lx | XOR_A=0x%llx | XOR_B=0x%llx",
             DATA_G1_FLAG, *xorAPtr, *xorBPtr);
    } else {
        MLog(@"[G1-UNLOCK] Fault writing __DATA at +0x%lx", gLastFaultAddr - base);
    }
    gGuardActive = 0;

    int g1After = CallGateSafe(base, OFF_GATE1);
    int g3After = CallGateSafe(base, OFF_GATE3);
    MLog(@"[GATES] Before: G1=%d, G3=%d  --->  After __DATA Unlock: G1=%d, G3=%d",
         g1Before, g3Before, g1After, g3After);

    // 5. اختبار استدعاء mountOverlayInWindow:withConfig: و ensureLauncherControllerWithConfig:visible:
    MLog(@"\n--- [STEP 5: Testing Direct Overlay & Launcher Mount on Login Window] ---");
    Class coordCls = objc_getClass("NVX_8A41C0");
    id coord = ((id (*)(id, SEL))objc_msgSend)(coordCls, sel_registerName("sharedBootstrap"));
    UIWindow *keyWin = nil;
    for (UIWindow *w in [UIApplication sharedApplication].windows) {
        if (w.isKeyWindow || !w.hidden) { keyWin = w; break; }
    }

    if (coord && keyWin) {
        uintptr_t cPtr = (uintptr_t)(__bridge void *)coord;
        gGuardActive = 1;
        if (sigsetjmp(gJmpEnv, 1) == 0) {
            *(uint8_t *)(cPtr + IVAR_LAUNCH_AUTH) = 1;

            SEL mountSel = sel_registerName("mountOverlayInWindow:withConfig:");
            if ([coord respondsToSelector:mountSel]) {
                ((void (*)(id, SEL, id, id))objc_msgSend)(coord, mountSel, keyWin, nil);
                MLog(@"[MOUNT] Called mountOverlayInWindow:%p withConfig:nil", keyWin);
            }

            SEL ensureSel = sel_registerName("ensureLauncherControllerWithConfig:visible:");
            if ([coord respondsToSelector:ensureSel]) {
                ((void (*)(id, SEL, id, BOOL))objc_msgSend)(coord, ensureSel, nil, YES);
                MLog(@"[MOUNT] Called ensureLauncherControllerWithConfig:nil visible:YES");
            }

            id launcher = ((id (*)(id, SEL))objc_msgSend)(coord, sel_registerName("launcherController"));
            id renderer = ((id (*)(id, SEL))objc_msgSend)(coord, sel_registerName("overlayRenderer"));
            MLog(@"[POST-MOUNT] launcherController = %p | overlayRenderer = %p", launcher, renderer);

            if (launcher) {
                ((void (*)(id, SEL))objc_msgSend)(launcher, sel_registerName("start"));
                ((void (*)(id, SEL, id))objc_msgSend)(launcher, sel_registerName("toggleMenu:"), nil);
                MLog(@"[POST-MOUNT] Triggered launcher start & toggleMenu: !");
            }
        } else {
            MLog(@"[MOUNT FAULT] Caught at PC +0x%lx accessing 0x%lx", gLastFaultPC - base, gLastFaultAddr);
        }
        gGuardActive = 0;
    }

    MLog(@"=================================================================");
    MLog(@"PHASE 3 PROBE COMPLETE.");
    MLog(@"=================================================================");
}

__attribute__((constructor))
static void MeemoPhase3Init(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        RunPhase3Lab();
    });
}
