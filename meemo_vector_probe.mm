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
static const uintptr_t OFF_GATE3            = 0x1a7f68;
static const uintptr_t OFF_AUTH_MACHINE     = 0xb1b100;
static const uintptr_t OFF_MOUNT_OVERLAY    = 0x124d984;
static const uintptr_t OFF_ENSURE_LAUNCHER  = 0x124b4f0;

// متغيرات صفحة التفعيل __DATA (0x5e0a000)
static const uintptr_t DATA_AUTH_STATE_0    = 0x5e0a000;
static const uintptr_t DATA_AUTH_STATE_8    = 0x5e0a008;
static const uintptr_t DATA_AUTH_STATE_20   = 0x5e0a020;
static const uintptr_t DATA_AUTH_STATE_48   = 0x5e0a048;
static const uintptr_t DATA_AUTH_STATE_FE0  = 0x5e0afe0;
static const uintptr_t DATA_G1_FLAG         = 0x5e0a218;
static const uintptr_t DATA_G1_XOR_A        = 0x5e05f28;
static const uintptr_t DATA_G1_XOR_B        = 0x5e05f30;
static const uint64_t  G1_MAGIC_CONST       = 0xa59c3e71d4826b0fULL;

static const ptrdiff_t IVAR_LAUNCH_AUTH     = 0x9;

// ============================================================================
// نظام التسجيل المزدوج
// ============================================================================
static NSMutableString *gReportBuffer = nil;
static NSString *gReportPath = nil;

static void MLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *msg = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);

    NSLog(@"[MEEMO-P4] %@", msg);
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

static void DumpARM64Block(NSString *label, uintptr_t base, uintptr_t offset, int wordCount) {
    MLog(@"--- [DUMP %@ (+0x%lx .. +0x%lx)] ---", label, offset, offset + wordCount * 4);
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        uint32_t *insns = (uint32_t *)(base + offset);
        for (int i = 0; i < wordCount; i += 16) {
            NSMutableString *line = [NSMutableString stringWithFormat:@"+0x%06lx: ", offset + i * 4];
            int limit = (i + 16 < wordCount) ? (i + 16) : wordCount;
            for (int j = i; j < limit; j++) {
                [line appendFormat:@"%08X ", insns[j]];
            }
            MLog(@"%@", line);
        }
    } else {
        MLog(@"<FAULT at +0x%lx>", gLastFaultAddr - base);
    }
    gGuardActive = 0;
}

// تتبع كل مراجع __DATA داخل Gate 3 حتى لو فصل بين ADRP و LDR عدة تعليمات
static void ScanAllGate3Globals(uintptr_t base) {
    MLog(@"--- [STEP 1: Deep Register-Tracking Scan of Gate 3 __DATA Globals] ---");
    NSMutableSet<NSNumber *> *seen = [NSMutableSet set];
    uintptr_t regPage[32] = {0};

    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        for (uintptr_t off = OFF_GATE3; off < OFF_GATE3 + 0xC00; off += 4) {
            uintptr_t pc = base + off;
            uint32_t insn = *(uint32_t *)pc;

            // ADRP Xd, #imm
            if ((insn & 0x9F000000) == 0x90000000) {
                uint32_t rd = insn & 0x1F;
                uint64_t immlo = (insn >> 29) & 0x3;
                uint64_t immhi = (insn >> 5) & 0x7FFFF;
                int64_t imm = (int64_t)((immhi << 2) | immlo);
                if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1);
                regPage[rd] = (pc & ~0xFFFULL) + (imm << 12);
                continue;
            }

            uintptr_t target = 0;
            uint32_t rn = (insn >> 5) & 0x1F;
            if (regPage[rn] != 0) {
                if ((insn & 0xFF800000) == 0x91000000) { // ADD imm
                    uint32_t imm12 = (insn >> 10) & 0xFFF;
                    uint32_t shift = (insn >> 22) & 0x1;
                    target = regPage[rn] + (shift ? (imm12 << 12) : imm12);
                } else if ((insn & 0xFFC00000) == 0xF9400000) { // LDR 64
                    target = regPage[rn] + (((insn >> 10) & 0xFFF) * 8);
                } else if ((insn & 0xFFC00000) == 0xB9400000) { // LDR 32
                    target = regPage[rn] + (((insn >> 10) & 0xFFF) * 4);
                } else if ((insn & 0xFFC00000) == 0x39400000) { // LDRB
                    target = regPage[rn] + ((insn >> 10) & 0xFFF);
                }
            }

            if (target > base) {
                uintptr_t rel = target - base;
                // تجاهل جدول القفزات المعروف (0x5aeeea8 .. 0x5aef868) لعرض المتغيرات الحقيقية فقط
                if (rel >= 0x5a00000 && !(rel >= 0x5aeeea8 && rel <= 0x5aef880)) {
                    if (![seen containsObject:@(rel)]) {
                        [seen addObject:@(rel)];
                        uint64_t val = *(uint64_t *)target;
                        MLog(@"[G3-VAR] at +0x%lx -> __DATA +0x%lx = 0x%llx", off, rel, val);
                    }
                }
            }
        }
    }
    gGuardActive = 0;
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

static void RunPhase4DecisiveLab(void) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    gReportPath = [docs.firstObject stringByAppendingPathComponent:@"meemo_vector_report.txt"];
    gReportBuffer = [NSMutableString string];

    InstallSignalGuard();

    uintptr_t base = FindNVXBaseAddress();
    MLog(@"=================================================================");
    MLog(@"MEEMO PHASE 4 DECISIVE PROBE (Gate 3 & Auth State Machine)");
    MLog(@"Base Address: 0x%lx", base);
    MLog(@"=================================================================");

    if (!base) return;

    // 1. استخراج كل متغيرات __DATA الحقيقية داخل Gate 3
    ScanAllGate3Globals(base);

    // 2. قراءة الحالة الحالية لصفحة التفعيل 0x5e0a000
    MLog(@"\n--- [STEP 2: Reading Auth State Page (0x5e0a000) Before Modification] ---");
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        MLog(@"[STATE-RAW] +0x5e0a000 = 0x%llx | +0x5e0a008 = 0x%llx | +0x5e0a020 = 0x%llx | +0x5e0a048 = 0x%llx | +0x5e0afe0 = 0x%llx",
             *(uint64_t *)(base + DATA_AUTH_STATE_0),
             *(uint64_t *)(base + DATA_AUTH_STATE_8),
             *(uint64_t *)(base + DATA_AUTH_STATE_20),
             *(uint64_t *)(base + DATA_AUTH_STATE_48),
             *(uint64_t *)(base + DATA_AUTH_STATE_FE0));
    }
    gGuardActive = 0;

    // 3. تفعيل فلاجات التفعيل في __DATA واختبار Gate 3 و Gate 1 فوراً
    MLog(@"\n--- [STEP 3: Injecting Auth State Flags in __DATA & Testing G3/G1] ---");
    gGuardActive = 1;
    if (sigsetjmp(gJmpEnv, 1) == 0) {
        // تفعيل مفاتيح Gate 1
        *(uint32_t *)(base + DATA_G1_FLAG) = 1;
        uint64_t *xorAPtr = (uint64_t *)(base + DATA_G1_XOR_A);
        uint64_t *xorBPtr = (uint64_t *)(base + DATA_G1_XOR_B);
        *xorAPtr = (((uintptr_t)xorAPtr) ^ G1_MAGIC_CONST) ^ (*xorBPtr);

        // تفعيل فلاجات ماكينة التفعيل 0x5e0a000
        *(uint32_t *)(base + DATA_AUTH_STATE_0)   = 1;
        *(uint32_t *)(base + DATA_AUTH_STATE_8)   = 1;
        *(uint32_t *)(base + DATA_AUTH_STATE_20)  = 1;
        *(uint32_t *)(base + DATA_AUTH_STATE_48)  = 1;
        *(uint32_t *)(base + DATA_AUTH_STATE_FE0) = 1;
    } else {
        MLog(@"[STATE-WRITE] Fault at +0x%lx", gLastFaultAddr - base);
    }
    gGuardActive = 0;

    int g3Now = CallGateSafe(base, OFF_GATE3);
    int g1Now = CallGateSafe(base, OFF_GATE1);
    MLog(@"[DECISIVE RESULT] Post-Auth-State Gates -> G3 = %d | G1 = %d", g3Now, g1Now);

    // 4. إذا فتح Gate 3، نركّب المنيو فوراً على الشاشة!
    if (g3Now == 1 || g1Now == 1) {
        MLog(@"[VICTORY] Gates UNLOCKED! Mounting Overlay & Launcher now...");
        Class coordCls = objc_getClass("NVX_8A41C0");
        id coord = ((id (*)(id, SEL))objc_msgSend)(coordCls, sel_registerName("sharedBootstrap"));
        UIWindow *keyWin = nil;
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            if (w.isKeyWindow || !w.hidden) { keyWin = w; break; }
        }
        if (coord && keyWin) {
            *(uint8_t *)((uintptr_t)(__bridge void *)coord + IVAR_LAUNCH_AUTH) = 1;
            ((void (*)(id, SEL, id, id))objc_msgSend)(coord, sel_registerName("mountOverlayInWindow:withConfig:"), keyWin, nil);
            ((void (*)(id, SEL, id, BOOL))objc_msgSend)(coord, sel_registerName("ensureLauncherControllerWithConfig:visible:"), nil, YES);
            id launcher = ((id (*)(id, SEL))objc_msgSend)(coord, sel_registerName("launcherController"));
            MLog(@"[UI-STATUS] launcherController = %p", launcher);
            if (launcher) {
                ((void (*)(id, SEL))objc_msgSend)(launcher, sel_registerName("start"));
                ((void (*)(id, SEL, id))objc_msgSend)(launcher, sel_registerName("toggleMenu:"), nil);
            }
        }
    } else {
        // 5. إذا ظل Gate 3 = 0، نطبع تفكيك Gate 3 ودالة التفعيل 0xb1b100 لحسم القرار نهائياً
        MLog(@"[LOCKED] Gate 3 is still 0. Dumping Gate 3 & Auth Machine for final verdict...");
        DumpARM64Block(@"Gate3_Full", base, OFF_GATE3, 768);
        DumpARM64Block(@"AuthMachine", base, OFF_AUTH_MACHINE, 256);
    }

    MLog(@"=================================================================");
    MLog(@"PHASE 4 PROBE FINISHED.");
    MLog(@"=================================================================");
}

__attribute__((constructor))
static void MeemoPhase4Init(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        RunPhase4DecisiveLab();
    });
}
