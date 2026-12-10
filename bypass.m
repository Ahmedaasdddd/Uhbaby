#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach/mach.h>

static inline uintptr_t strip_pac(uint64_t ptr) {
    if ((ptr >> 40) != 0) ptr &= 0x0000007FFFFFFFFFULL;
    return (uintptr_t)ptr;
}

static BOOL safe_read_bytes(uintptr_t addr, void *buf, size_t size) {
    if (addr < 0x100000000ULL || !buf || size == 0) return NO;
    vm_size_t outSize = 0;
    return (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)size, (vm_address_t)buf, &outSize) == KERN_SUCCESS && outSize == size);
}

static NSString *safe_read_cstring(uintptr_t addr, size_t maxLen) {
    char buf[256] = {0};
    if (maxLen >= sizeof(buf)) maxLen = sizeof(buf) - 1;
    for (size_t i = 0; i < maxLen; i++) {
        char c = 0;
        if (!safe_read_bytes(addr + i, &c, 1)) return nil;
        if (c == '\0') return (i > 0) ? [NSString stringWithUTF8String:buf] : nil;
        if ((unsigned char)c < 0x20 && c != '\n' && c != '\t') return nil;
        buf[i] = c;
    }
    return nil;
}

static void dump_class_info(const char *name, uintptr_t base, NSMutableString *out) {
    Class cls = objc_getClass(name);
    if (!cls) return;
    [out appendFormat:@"\n--- Class %s (size=0x%zx) ---\n", name, class_getInstanceSize(cls)];
    unsigned int ic = 0;
    Ivar *ivars = class_copyIvarList(cls, &ic);
    for (unsigned int i = 0; i < ic; i++) {
        [out appendFormat:@"  IVAR +0x%lx : %s (%s)\n", (unsigned long)ivar_getOffset(ivars[i]), ivar_getName(ivars[i]), ivar_getTypeEncoding(ivars[i])];
    }
    if (ivars) free(ivars);

    Class targets[2] = { object_getClass(cls), cls };
    for (int k = 0; k < 2; k++) {
        unsigned int mc = 0;
        Method *ms = class_copyMethodList(targets[k], &mc);
        for (unsigned int m = 0; m < mc; m++) {
            uintptr_t imp = strip_pac((uintptr_t)method_getImplementation(ms[m]));
            [out appendFormat:@"  %s[%s %s] -> +0x%lx (%s)\n", (k == 0) ? @"+" : @"-", name, sel_getName(method_getName(ms[m])), (imp > base) ? (imp - base) : 0, method_getTypeEncoding(ms[m])];
        }
        if (ms) free(ms);
    }
}

static void scan_gate_fn(uintptr_t startOff, uintptr_t maxBytes, uintptr_t base, NSString *label, NSDictionary<NSNumber *, NSString *> *mMap, NSMutableString *out) {
    [out appendFormat:@"\n=== %@ (MeemoApp + 0x%lx) ===\n", label, (unsigned long)startOff];
    uint64_t pages[32] = {0};
    BOOL valid[32] = {NO};

    for (uintptr_t off = startOff; off < startOff + maxBytes; off += 4) {
        uint32_t insn = 0;
        if (!safe_read_bytes(base + off, &insn, 4)) break;

        if ((insn & 0x9F000000) == 0x90000000) {
            uint32_t rd = insn & 0x1F;
            if (rd < 31) {
                int64_t imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3);
                if (imm & 0x100000) imm |= ~0x1FFFFFULL;
                pages[rd] = ((base + off) & ~0xFFFULL) + (uint64_t)(imm << 12);
                valid[rd] = YES;
            }
        } else if ((insn & 0xFF800000) == 0x91000000) {
            uint32_t rd = insn & 0x1F, rn = (insn >> 5) & 0x1F;
            uint64_t imm12 = ((insn >> 10) & 0xFFF) << (((insn >> 22) & 1) ? 12 : 0);
            if (rn < 31 && valid[rn]) {
                uintptr_t tgt = pages[rn] + imm12;
                if (rd < 31) { pages[rd] = tgt; valid[rd] = YES; }
                uintptr_t gOff = tgt - base;
                NSString *s = safe_read_cstring(tgt, 120);
                if (s) [out appendFormat:@"  +0x%lx: STR \"%@\" (0x%lx)\n", (unsigned long)off, s, (unsigned long)gOff];
                else if (tgt > base && gOff >= 0x5000000 && gOff < 0x6500000) {
                    uint64_t q = 0; safe_read_bytes(tgt, &q, 8);
                    [out appendFormat:@"  +0x%lx: GLOBAL_ADDR 0x%lx (val=0x%llx)\n", (unsigned long)off, (unsigned long)gOff, q];
                }
            } else if (rd < 31) valid[rd] = NO;
        } else if ((insn & 0x3FC00000) == 0x39400000) {
            uint32_t rt = insn & 0x1F, rn = (insn >> 5) & 0x1F;
            uint64_t scale = 1ULL << ((insn >> 30) & 3);
            uint64_t disp = ((insn >> 10) & 0xFFF) * scale;
            if (rn < 31 && valid[rn]) {
                uintptr_t ptr = pages[rn] + disp;
                uintptr_t gOff = ptr - base;
                uint64_t val = 0;
                if (safe_read_bytes(ptr, &val, (size_t)scale) && ptr > base && gOff >= 0x5000000 && gOff < 0x6500000) {
                    [out appendFormat:@"  +0x%lx: LDR_GLOBAL (%lluB) [0x%lx] = 0x%llx\n", (unsigned long)off, scale, (unsigned long)gOff, val];
                }
            }
            if (rt < 31) valid[rt] = NO;
        } else if ((insn & 0xFC000000) == 0x94000000) {
            int64_t imm26 = insn & 0x03FFFFFF;
            if (imm26 & 0x02000000) imm26 |= ~0x03FFFFFFULL;
            uintptr_t tgt = base + off + (uint64_t)(imm26 << 2);
            uintptr_t tOff = tgt - base;
            NSString *mn = (tgt > base) ? mMap[@(tOff)] : nil;
            if (mn) [out appendFormat:@"  +0x%lx: BL %@ (+0x%lx)\n", (unsigned long)off, mn, (unsigned long)tOff];
            else if (tgt > base && tOff < 0x5000000) [out appendFormat:@"  +0x%lx: BL 0x%lx\n", (unsigned long)off, (unsigned long)tOff];
        } else if (insn == 0xD65F03C0) {
            [out appendFormat:@"  +0x%lx: RET\n", (unsigned long)off];
            break;
        }
    }
}

__attribute__((constructor))
static void run_gates_detail_scan(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_global_queue(0, 0), ^{
        uintptr_t base = 0;
        NSMutableDictionary<NSNumber *, NSString *> *mMap = [NSMutableDictionary dictionary];
        unsigned int nc = 0;
        Class *all = objc_copyClassList(&nc);
        for (unsigned int i = 0; i < nc; i++) {
            const char *img = class_getImageName(all[i]);
            if (img && strstr(img, "MeemoApp")) {
                Class t[2] = { all[i], object_getClass(all[i]) };
                for (int k = 0; k < 2; k++) {
                    unsigned int mc = 0;
                    Method *ms = class_copyMethodList(t[k], &mc);
                    for (unsigned int m = 0; m < mc; m++) {
                        IMP imp = method_getImplementation(ms[m]);
                        Dl_info info;
                        if (dladdr((void *)imp, &info) && info.dli_fname && strstr(info.dli_fname, "MeemoApp")) {
                            if (!base) base = (uintptr_t)info.dli_fbase;
                            mMap[@(strip_pac((uintptr_t)imp) - base)] = [NSString stringWithFormat:@"%s[%s %s]", k ? "+" : "-", class_getName(all[i]), sel_getName(method_getName(ms[m]))];
                        }
                    }
                    if (ms) free(ms);
                }
            }
        }
        if (all) free(all);
        if (!base) return;

        NSMutableString *rep = [NSMutableString stringWithString:@"=== GATES & AUTH MEMORY BLUEPRINT ===\n"];

        typedef uint32_t (*GateFn)(void);
        uint32_t r1 = ((GateFn)(base + 0x124b080))();
        uint32_t r2 = ((GateFn)(base + 0x1c572c))();
        uint32_t r3 = ((GateFn)(base + 0x1a7f68))();
        [rep appendFormat:@"LIVE GATE RESULTS: 0x124b080=%u | 0x1c572c=%u | 0x1a7f68=%u\n", r1, r2, r3];

        scan_gate_fn(0x124b080, 0x100, base, @"Gate1_LicenseCheck", mMap, rep);
        scan_gate_fn(0x1c572c,  0x260, base, @"Gate2_SignCheckA",   mMap, rep);
        scan_gate_fn(0x1a7f68,  0x260, base, @"Gate3_SignCheckB",   mMap, rep);
        scan_gate_fn(0x124b4f0, 0x300, base, @"LauncherEnsure",     mMap, rep);

        const char *authClasses[] = {
            "NVXEntitlementCoordinator", "NVXKeychainTicketVault", "NVXSeatReceiptRecord",
            "VIPSecurityAuthorizationPipeline", "_CRV_CoreGate", "_CRV_FrameGuard", "_CRV_TrustEvaluator"
        };
        for (size_t i = 0; i < sizeof(authClasses)/sizeof(authClasses[0]); i++) {
            dump_class_info(authClasses[i], base, rep);
        }

        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        [rep writeToFile:[docs stringByAppendingPathComponent:@"meemo_gates_detail.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];

        dispatch_async(dispatch_get_main_queue(), ^{
            [UIPasteboard generalPasteboard].string = rep;
            UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Gates Scan Copied"
                                                                        message:[NSString stringWithFormat:@"0x124b080=%u | 0x1c572c=%u | 0x1a7f68=%u\nSaved to meemo_gates_detail.txt", r1, r2, r3]
                                                                 preferredStyle:UIAlertControllerStyleAlert];
            [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
            UIViewController *root = [UIApplication sharedApplication].keyWindow.rootViewController;
            [root presentViewController:ac animated:YES completion:nil];
        });
    });
}
