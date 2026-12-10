#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>

// ==========================================
// 1. Safe Memory & PAC Helpers (0 Hooks)
// ==========================================
static inline uintptr_t strip_pac(uint64_t ptr) {
    if ((ptr >> 40) != 0) {
        ptr &= 0x0000007FFFFFFFFFULL;
    }
    return (uintptr_t)ptr;
}

static BOOL safe_read_bytes(uintptr_t addr, void *buf, size_t size) {
    if (addr < 0x100000000ULL || !buf || size == 0) return NO;
    vm_size_t outSize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                       (vm_address_t)addr,
                                       (vm_size_t)size,
                                       (vm_address_t)buf,
                                       &outSize);
    return (kr == KERN_SUCCESS && outSize == size);
}

static NSString *safe_read_cstring(uintptr_t addr, size_t maxLen) {
    char buffer[512];
    if (maxLen >= sizeof(buffer)) maxLen = sizeof(buffer) - 1;
    memset(buffer, 0, sizeof(buffer));
    for (size_t i = 0; i < maxLen; i++) {
        char c = 0;
        if (!safe_read_bytes(addr + i, &c, 1)) return nil;
        if (c == '\0') {
            return (i > 0) ? [NSString stringWithUTF8String:buffer] : nil;
        }
        if ((unsigned char)c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
            return nil;
        }
        buffer[i] = c;
    }
    return nil;
}

static NSString *resolve_pointer_string(uintptr_t rawPtr) {
    uintptr_t ptr = strip_pac(rawPtr);
    if (ptr < 0x100000000ULL) return nil;

    NSString *direct = safe_read_cstring(ptr, 260);
    if (direct.length >= 2) return direct;

    uint64_t cfDataPtr = 0;
    if (safe_read_bytes(ptr + 0x10, &cfDataPtr, sizeof(uint64_t))) {
        uintptr_t cleanCf = strip_pac(cfDataPtr);
        if (cleanCf >= 0x100000000ULL) {
            NSString *cfStr = safe_read_cstring(cleanCf, 260);
            if (cfStr.length >= 1) {
                return [NSString stringWithFormat:@"@\"%@\"", cfStr];
            }
        }
    }
    return nil;
}

// ==========================================
// 2. Full ARM64 Disassembler with Live Address & Value Resolution
// ==========================================
static NSString *decode_arm64_detailed(uint32_t insn,
                                       uintptr_t pc,
                                       uintptr_t base,
                                       uint64_t pages[32],
                                       BOOL valid[32],
                                       NSDictionary<NSNumber *, NSString *> *methodMap) {
    uintptr_t off = pc - base;

    // RET
    if (insn == 0xD65F03C0) {
        return @"RET";
    }
    // NOP
    if (insn == 0xD503201F) {
        return @"NOP";
    }
    // BL imm26
    if ((insn & 0xFC000000) == 0x94000000) {
        int64_t imm = insn & 0x03FFFFFF;
        if (imm & 0x02000000) imm |= ~0x03FFFFFFULL;
        uintptr_t tgt = pc + (uint64_t)(imm << 2);
        uintptr_t tOff = tgt - base;
        NSString *sym = (tgt > base) ? methodMap[@(tOff)] : nil;
        if (sym) {
            return [NSString stringWithFormat:@"BL %@ (+0x%lx)", sym, (unsigned long)tOff];
        }
        return [NSString stringWithFormat:@"BL 0x%lx", (unsigned long)tOff];
    }
    // B imm26
    if ((insn & 0xFC000000) == 0x14000000) {
        int64_t imm = insn & 0x03FFFFFF;
        if (imm & 0x02000000) imm |= ~0x03FFFFFFULL;
        uintptr_t tOff = off + (uint64_t)(imm << 2);
        return [NSString stringWithFormat:@"B 0x%lx", (unsigned long)tOff];
    }
    // B.cond
    if ((insn & 0xFF000010) == 0x54000000) {
        const char *conds[16] = {"EQ","NE","CS","CC","MI","PL","VS","VC","HI","LS","GE","LT","GT","LE","AL","NV"};
        int64_t imm = (insn >> 5) & 0x7FFFF;
        if (imm & 0x40000) imm |= ~0x7FFFFULL;
        uintptr_t tOff = off + (uint64_t)(imm << 2);
        return [NSString stringWithFormat:@"B.%s 0x%lx", conds[insn & 0xF], (unsigned long)tOff];
    }
    // CBZ / CBNZ
    if ((insn & 0x7E000000) == 0x34000000) {
        BOOL is64 = (insn >> 31) & 1;
        BOOL isNZ = (insn >> 24) & 1;
        int64_t imm = (insn >> 5) & 0x7FFFF;
        if (imm & 0x40000) imm |= ~0x7FFFFULL;
        uintptr_t tOff = off + (uint64_t)(imm << 2);
        return [NSString stringWithFormat:@"%s %c%u, 0x%lx", isNZ ? "CBNZ" : "CBZ", is64 ? 'X' : 'W', insn & 0x1F, (unsigned long)tOff];
    }
    // TBZ / TBNZ
    if ((insn & 0x7E000000) == 0x36000000) {
        BOOL isNZ = (insn >> 24) & 1;
        uint32_t bit = (((insn >> 31) & 1) << 5) | ((insn >> 19) & 0x1F);
        int64_t imm = (insn >> 5) & 0x3FFF;
        if (imm & 0x2000) imm |= ~0x3FFFULL;
        uintptr_t tOff = off + (uint64_t)(imm << 2);
        return [NSString stringWithFormat:@"%s X%u, #%u, 0x%lx", isNZ ? "TBNZ" : "TBZ", insn & 0x1F, bit, (unsigned long)tOff];
    }
    // ADRP
    if ((insn & 0x9F000000) == 0x90000000) {
        uint32_t rd = insn & 0x1F;
        int64_t imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3);
        if (imm & 0x100000) imm |= ~0x1FFFFFULL;
        uintptr_t page = (pc & ~0xFFFULL) + (uint64_t)(imm << 12);
        if (rd < 31) {
            pages[rd] = page;
            valid[rd] = YES;
        }
        return [NSString stringWithFormat:@"ADRP X%u, 0x%lx", rd, (unsigned long)(page - base)];
    }
    // ADD / SUB immediate
    if ((insn & 0x1F800000) == 0x11000000) {
        BOOL is64 = (insn >> 31) & 1;
        BOOL isSub = (insn >> 30) & 1;
        uint32_t rd = insn & 0x1F;
        uint32_t rn = (insn >> 5) & 0x1F;
        uint64_t imm12 = ((insn >> 10) & 0xFFF) << (((insn >> 22) & 1) ? 12 : 0);
        if (!isSub && is64 && rn < 31 && valid[rn]) {
            uintptr_t tgt = pages[rn] + imm12;
            if (rd < 31) {
                pages[rd] = tgt;
                valid[rd] = YES;
            }
            NSString *str = resolve_pointer_string(tgt);
            uintptr_t gOff = tgt - base;
            if (str) {
                return [NSString stringWithFormat:@"ADD X%u, X%u, #0x%llx  ; -> 0x%lx (%@)", rd, rn, imm12, (unsigned long)gOff, str];
            } else if (tgt > base && gOff < 0x7000000) {
                uint64_t qv = 0;
                safe_read_bytes(tgt, &qv, 8);
                return [NSString stringWithFormat:@"ADD X%u, X%u, #0x%llx  ; -> 0x%lx [val=0x%llx]", rd, rn, imm12, (unsigned long)gOff, qv];
            }
        } else if (rd < 31) {
            valid[rd] = NO;
        }
        return [NSString stringWithFormat:@"%s %c%u, %c%u, #0x%llx", isSub ? "SUB" : "ADD", is64 ? 'X' : 'W', rd, is64 ? 'X' : 'W', rn, imm12];
    }
    // MOVZ / MOVN / MOVK
    if ((insn & 0x1F800000) == 0x12800000) {
        BOOL is64 = (insn >> 31) & 1;
        uint32_t opc = (insn >> 29) & 3;
        uint32_t hw = (insn >> 21) & 3;
        uint32_t imm16 = (insn >> 5) & 0xFFFF;
        uint32_t rd = insn & 0x1F;
        if (rd < 31) valid[rd] = NO;
        const char *opName = (opc == 0) ? "MOVN" : ((opc == 2) ? "MOVZ" : "MOVK");
        return [NSString stringWithFormat:@"%s %c%u, #0x%x, LSL #%u", opName, is64 ? 'X' : 'W', rd, imm16, hw * 16];
    }
    // LDR / STR unsigned offset
    if ((insn & 0x3B200C00) == 0x39000000) {
        uint32_t sz = (insn >> 30) & 3;
        BOOL isLdr = (insn >> 22) & 1;
        uint32_t rt = insn & 0x1F;
        uint32_t rn = (insn >> 5) & 0x1F;
        uint64_t scale = 1ULL << sz;
        uint64_t disp = ((insn >> 10) & 0xFFF) * scale;
        NSString *extra = @"";
        if (rn < 31 && valid[rn]) {
            uintptr_t ptr = pages[rn] + disp;
            uintptr_t gOff = ptr - base;
            if (ptr > base && gOff < 0x7000000) {
                uint64_t val = 0;
                if (safe_read_bytes(ptr, &val, (size_t)scale)) {
                    NSString *str = (scale == 8) ? resolve_pointer_string(val) : nil;
                    if (str) {
                        extra = [NSString stringWithFormat:@"  ; [0x%lx] = %@", (unsigned long)gOff, str];
                    } else {
                        extra = [NSString stringWithFormat:@"  ; [0x%lx] = 0x%llx", (unsigned long)gOff, val];
                    }
                }
            }
        }
        if (isLdr && rt < 31) valid[rt] = NO;
        return [NSString stringWithFormat:@"%s %c%u, [X%u, #0x%llx]%@", isLdr ? "LDR" : "STR", (sz == 3) ? 'X' : 'W', rt, rn, disp, extra];
    }
    // EOR shifted register (important for crypto/gate XOR checks)
    if ((insn & 0x7F200000) == 0x4A000000) {
        BOOL is64 = (insn >> 31) & 1;
        uint32_t rd = insn & 0x1F, rn = (insn >> 5) & 0x1F, rm = (insn >> 16) & 0x1F;
        uint32_t shift = (insn >> 22) & 3, imm6 = (insn >> 10) & 0x3F;
        const char *sh[4] = {"LSL","LSR","ASR","ROR"};
        if (rd < 31) valid[rd] = NO;
        return [NSString stringWithFormat:@"EOR %c%u, %c%u, %c%u, %s #%u", is64?'X':'W', rd, is64?'X':'W', rn, is64?'X':'W', rm, sh[shift], imm6];
    }
    // ORR shifted register (includes MOV Xd, Xm)
    if ((insn & 0x7F200000) == 0x2A000000) {
        BOOL is64 = (insn >> 31) & 1;
        uint32_t rd = insn & 0x1F, rn = (insn >> 5) & 0x1F, rm = (insn >> 16) & 0x1F;
        uint32_t imm6 = (insn >> 10) & 0x3F;
        if (rd < 31) valid[rd] = NO;
        if (rn == 31 && imm6 == 0) {
            return [NSString stringWithFormat:@"MOV %c%u, %c%u", is64?'X':'W', rd, is64?'X':'W', rm];
        }
        return [NSString stringWithFormat:@"ORR %c%u, %c%u, %c%u (#%u)", is64?'X':'W', rd, is64?'X':'W', rn, is64?'X':'W', rm, imm6];
    }
    // SUBS / CMP shifted register
    if ((insn & 0x7F200000) == 0x6B000000) {
        BOOL is64 = (insn >> 31) & 1;
        uint32_t rd = insn & 0x1F, rn = (insn >> 5) & 0x1F, rm = (insn >> 16) & 0x1F;
        if (rd == 31) {
            return [NSString stringWithFormat:@"CMP %c%u, %c%u", is64?'X':'W', rn, is64?'X':'W', rm];
        }
        if (rd < 31) valid[rd] = NO;
        return [NSString stringWithFormat:@"SUBS %c%u, %c%u, %c%u", is64?'X':'W', rd, is64?'X':'W', rn, is64?'X':'W', rm];
    }
    // SUBS / CMP immediate
    if ((insn & 0x7F800000) == 0x71000000) {
        BOOL is64 = (insn >> 31) & 1;
        uint32_t rd = insn & 0x1F, rn = (insn >> 5) & 0x1F;
        uint32_t imm12 = ((insn >> 10) & 0xFFF) << (((insn >> 22) & 1) ? 12 : 0);
        if (rd == 31) {
            return [NSString stringWithFormat:@"CMP %c%u, #0x%x", is64?'X':'W', rn, imm12];
        }
        if (rd < 31) valid[rd] = NO;
        return [NSString stringWithFormat:@"SUBS %c%u, %c%u, #0x%x", is64?'X':'W', rd, is64?'X':'W', rn, imm12];
    }
    // CSEL / CSINC
    if ((insn & 0x7FE00000) == 0x1A800000) {
        const char *conds[16] = {"EQ","NE","CS","CC","MI","PL","VS","VC","HI","LS","GE","LT","GT","LE","AL","NV"};
        BOOL is64 = (insn >> 31) & 1;
        uint32_t rd = insn & 0x1F, rn = (insn >> 5) & 0x1F, cond = (insn >> 12) & 0xF, rm = (insn >> 16) & 0x1F;
        uint32_t op2 = (insn >> 10) & 3;
        if (rd < 31) valid[rd] = NO;
        return [NSString stringWithFormat:@"%s %c%u, %c%u, %c%u, %s", (op2 == 0) ? "CSEL" : "CSINC", is64?'X':'W', rd, is64?'X':'W', rn, is64?'X':'W', rm, conds[cond]];
    }
    // BR / BLR
    if ((insn & 0xFFFFFC1F) == 0xD61F0000 || (insn & 0xFFFFFC1F) == 0xD63F0000) {
        BOOL isLink = (insn >> 21) & 1;
        return [NSString stringWithFormat:@"%s X%u", isLink ? "BLR" : "BR", (insn >> 5) & 0x1F];
    }

    return [NSString stringWithFormat:@"RAW 0x%08x", insn];
}

static void disassemble_range(uintptr_t startOff,
                              uintptr_t maxLen,
                              BOOL stopAtFirstRet,
                              uintptr_t base,
                              NSString *title,
                              NSDictionary<NSNumber *, NSString *> *methodMap,
                              NSMutableString *out) {
    [out appendFormat:@"\n=== %@ (MeemoApp + 0x%lx .. 0x%lx) ===\n",
     title, (unsigned long)startOff, (unsigned long)(startOff + maxLen)];
    uint64_t pages[32] = {0};
    BOOL valid[32] = {NO};

    for (uintptr_t off = startOff; off < startOff + maxLen; off += 4) {
        uint32_t insn = 0;
        if (!safe_read_bytes(base + off, &insn, 4)) break;
        NSString *line = decode_arm64_detailed(insn, base + off, base, pages, valid, methodMap);
        [out appendFormat:@"  +0x%lx: %@\n", (unsigned long)off, line];
        if (stopAtFirstRet && insn == 0xD65F03C0) {
            break;
        }
    }
}

// ==========================================
// 3. Live Object & Class Inspector
// ==========================================
static void dump_live_object_ivars(id obj, NSString *label, NSMutableString *out) {
    if (!obj) {
        [out appendFormat:@"\n--- LIVE %@: nil ---\n", label];
        return;
    }
    Class cls = object_getClass(obj);
    uint8_t *raw = (uint8_t *)(__bridge void *)obj;
    [out appendFormat:@"\n--- LIVE %@ (<%s: %p>, size=0x%zx) ---\n",
     label, class_getName(cls), obj, class_getInstanceSize(cls)];

    unsigned int ic = 0;
    Ivar *ivars = class_copyIvarList(cls, &ic);
    for (unsigned int i = 0; i < ic; i++) {
        ptrdiff_t off = ivar_getOffset(ivars[i]);
        const char *name = ivar_getName(ivars[i]);
        const char *enc = ivar_getTypeEncoding(ivars[i]);
        if (enc[0] == 'B' || enc[0] == 'c' || enc[0] == 'C') {
            [out appendFormat:@"  +0x%lx %s (%s) = %u (0x%02x)\n", (unsigned long)off, name, enc, raw[off], raw[off]];
        } else if (enc[0] == 'i' || enc[0] == 'I') {
            uint32_t v = *(uint32_t *)(raw + off);
            [out appendFormat:@"  +0x%lx %s (%s) = %u (0x%x)\n", (unsigned long)off, name, enc, v, v];
        } else if (enc[0] == 'q' || enc[0] == 'Q') {
            uint64_t v = *(uint64_t *)(raw + off);
            [out appendFormat:@"  +0x%lx %s (%s) = %llu (0x%llx)\n", (unsigned long)off, name, enc, v, v];
        } else if (enc[0] == 'd') {
            double v = *(double *)(raw + off);
            [out appendFormat:@"  +0x%lx %s (%s) = %.3f\n", (unsigned long)off, name, enc, v];
        } else if (enc[0] == '@') {
            uint64_t ptrVal = *(uint64_t *)(raw + off);
            if (ptrVal == 0) {
                [out appendFormat:@"  +0x%lx %s (%s) = nil\n", (unsigned long)off, name, enc];
            } else {
                id subObj = (__bridge id)(void *)strip_pac(ptrVal);
                [out appendFormat:@"  +0x%lx %s (%s) = <%s: %p> (%@)\n",
                 (unsigned long)off, name, enc, object_getClassName(subObj), subObj, [subObj description]];
            }
        } else {
            uint64_t qv = 0;
            safe_read_bytes((uintptr_t)(raw + off), &qv, 8);
            [out appendFormat:@"  +0x%lx %s (%s) [first8B=0x%llx]\n", (unsigned long)off, name, enc, qv];
        }
    }
    if (ivars) free(ivars);
}

static void dump_class_schema(const char *name, uintptr_t base, NSMutableString *out) {
    Class cls = objc_getClass(name);
    if (!cls) return;
    [out appendFormat:@"\n--- CLASS %s : %s (size=0x%zx) ---\n",
     name, class_getSuperclass(cls) ? class_getName(class_getSuperclass(cls)) : "nil", class_getInstanceSize(cls)];

    unsigned int ic = 0;
    Ivar *ivars = class_copyIvarList(cls, &ic);
    for (unsigned int i = 0; i < ic; i++) {
        [out appendFormat:@"  IVAR +0x%lx : %s (%s)\n",
         (unsigned long)ivar_getOffset(ivars[i]), ivar_getName(ivars[i]), ivar_getTypeEncoding(ivars[i])];
    }
    if (ivars) free(ivars);

    Class t[2] = { object_getClass(cls), cls };
    for (int k = 0; k < 2; k++) {
        unsigned int mc = 0;
        Method *ms = class_copyMethodList(t[k], &mc);
        for (unsigned int m = 0; m < mc; m++) {
            uintptr_t imp = strip_pac((uintptr_t)method_getImplementation(ms[m]));
            [out appendFormat:@"  %s[%s %s] -> +0x%lx (%s)\n",
             k ? @"+" : @"-", name, sel_getName(method_getName(ms[m])),
             (imp > base) ? (imp - base) : 0, method_getTypeEncoding(ms[m])];
        }
        if (ms) free(ms);
    }
}

// ==========================================
// 4. Top-Most Interactive Console UI (Copy + Export + Hide)
// ==========================================
@interface UltimateScanWindow : UIWindow
@end

@implementation UltimateScanWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *v = [super hitTest:point withEvent:event];
    if (v == self || v == self.rootViewController.view) return nil;
    return v;
}
@end

@interface MeemoUltimateConsole : NSObject
@property (nonatomic, strong) UltimateScanWindow *win;
@property (nonatomic, strong) UIView *panel;
@property (nonatomic, strong) UITextView *textView;
@property (nonatomic, strong) UIButton *pillBtn;
@property (nonatomic, strong) UILabel *statusLbl;
@property (nonatomic, copy) NSString *savedFilePath;
@property (nonatomic, assign) BOOL expanded;
@property (nonatomic, strong) NSTimer *guardTimer;
+ (instancetype)shared;
- (void)showConsole;
- (void)finishWithReport:(NSString *)report filePath:(NSString *)path;
@end

@implementation MeemoUltimateConsole

+ (instancetype)shared {
    static MeemoUltimateConsole *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MeemoUltimateConsole alloc] init];
    });
    return inst;
}

- (void)showConsole {
    if (self.win) return;

    UIWindowScene *targetScene = nil;
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]]) {
            targetScene = (UIWindowScene *)s;
            if (s.activationState == UISceneActivationStateForegroundActive) break;
        }
    }

    CGRect bounds = [UIScreen mainScreen].bounds;
    self.win = targetScene ? [[UltimateScanWindow alloc] initWithWindowScene:targetScene]
                           : [[UltimateScanWindow alloc] initWithFrame:bounds];
    self.win.frame = bounds;
    self.win.windowLevel = 10000000.0;
    self.win.backgroundColor = [UIColor clearColor];

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.win.rootViewController = vc;

    UIColor *cyan = [UIColor colorWithRed:0.0 green:0.95 blue:1.0 alpha:1.0];

    self.pillBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    self.pillBtn.frame = CGRectMake(16, 40, 195, 32);
    self.pillBtn.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.09 alpha:0.98];
    self.pillBtn.layer.cornerRadius = 8;
    self.pillBtn.layer.borderWidth = 1.5;
    self.pillBtn.layer.borderColor = cyan.CGColor;
    [self.pillBtn setTitle:@"ULTIMATE SCAN [0-HOOK]" forState:UIControlStateNormal];
    [self.pillBtn setTitleColor:cyan forState:UIControlStateNormal];
    self.pillBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    [self.pillBtn addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPan:)];
    [self.pillBtn addGestureRecognizer:pan];

    CGFloat w = MIN(bounds.size.width - 32, 480);
    CGFloat h = 250;
    self.panel = [[UIView alloc] initWithFrame:CGRectMake(16, 76, w, h)];
    self.panel.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.06 alpha:0.97];
    self.panel.layer.cornerRadius = 10;
    self.panel.layer.borderWidth = 1.5;
    self.panel.layer.borderColor = cyan.CGColor;
    self.expanded = YES;

    self.statusLbl = [[UILabel alloc] initWithFrame:CGRectMake(10, 6, w - 178, 24)];
    self.statusLbl.text = @"Scanning Full Mod...";
    self.statusLbl.textColor = [UIColor systemYellowColor];
    self.statusLbl.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightBold];

    UIButton *copyBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    copyBtn.frame = CGRectMake(w - 164, 6, 50, 24);
    copyBtn.backgroundColor = [UIColor systemGreenColor];
    copyBtn.layer.cornerRadius = 5;
    [copyBtn setTitle:@"Copy" forState:UIControlStateNormal];
    [copyBtn setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
    copyBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [copyBtn addTarget:self action:@selector(onCopy) forControlEvents:UIControlEventTouchUpInside];

    UIButton *exportBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    exportBtn.frame = CGRectMake(w - 110, 6, 54, 24);
    exportBtn.backgroundColor = [UIColor systemBlueColor];
    exportBtn.layer.cornerRadius = 5;
    [exportBtn setTitle:@"Export" forState:UIControlStateNormal];
    [exportBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    exportBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [exportBtn addTarget:self action:@selector(onExport) forControlEvents:UIControlEventTouchUpInside];

    UIButton *hideBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    hideBtn.frame = CGRectMake(w - 52, 6, 44, 24);
    hideBtn.backgroundColor = [UIColor systemRedColor];
    hideBtn.layer.cornerRadius = 5;
    [hideBtn setTitle:@"Hide" forState:UIControlStateNormal];
    [hideBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    hideBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [hideBtn addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];

    self.textView = [[UITextView alloc] initWithFrame:CGRectMake(8, 34, w - 16, h - 42)];
    self.textView.backgroundColor = [UIColor clearColor];
    self.textView.textColor = [UIColor whiteColor];
    self.textView.font = [UIFont monospacedSystemFontOfSize:9.8 weight:UIFontWeightMedium];
    self.textView.editable = NO;
    self.textView.text = @"[*] Reading gates, launcher, renderer, live objects & classes (0 hooks)...\n";

    [self.panel addSubview:self.statusLbl];
    [self.panel addSubview:copyBtn];
    [self.panel addSubview:exportBtn];
    [self.panel addSubview:hideBtn];
    [self.panel addSubview:self.textView];

    [vc.view addSubview:self.pillBtn];
    [vc.view addSubview:self.panel];
    self.win.hidden = NO;

    self.guardTimer = [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        if (self.win) {
            self.win.windowLevel = 10000000.0;
            self.win.hidden = NO;
            [self.win.rootViewController.view bringSubviewToFront:self.panel];
            [self.win.rootViewController.view bringSubviewToFront:self.pillBtn];
        }
    }];
}

- (void)togglePanel {
    self.expanded = !self.expanded;
    self.panel.hidden = !self.expanded;
}

- (void)onPan:(UIPanGestureRecognizer *)pan {
    CGPoint t = [pan translationInView:self.win];
    self.pillBtn.center = CGPointMake(self.pillBtn.center.x + t.x, self.pillBtn.center.y + t.y);
    self.panel.frame = CGRectMake(self.pillBtn.frame.origin.x, CGRectGetMaxY(self.pillBtn.frame) + 4,
                                  self.panel.frame.size.width, self.panel.frame.size.height);
    [pan setTranslation:CGPointZero inView:self.win];
}

- (void)onCopy {
    [UIPasteboard generalPasteboard].string = self.textView.text ?: @"";
    self.statusLbl.text = @"Copied to Clipboard!";
}

- (void)onExport {
    if (!self.savedFilePath) return;
    NSURL *url = [NSURL fileURLWithPath:self.savedFilePath];
    UIActivityViewController *avc = [[UIActivityViewController alloc] initWithActivityItems:@[url] applicationActivities:nil];
    avc.popoverPresentationController.sourceView = self.panel;
    avc.popoverPresentationController.sourceRect = CGRectMake(self.panel.bounds.size.width - 110, 6, 54, 24);
    [self.win.rootViewController presentViewController:avc animated:YES completion:nil];
}

- (void)finishWithReport:(NSString *)report filePath:(NSString *)path {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!self.win) [self showConsole];
        self.savedFilePath = path;
        self.textView.text = report;
        self.statusLbl.text = @"Done! Ready to Export";
        self.statusLbl.textColor = [UIColor systemGreenColor];
        [UIPasteboard generalPasteboard].string = report;
    });
}

@end

// ==========================================
// 5. Master Ultimate Scan Routine (0 Hooks)
// ==========================================
static void execute_ultimate_scan(void) {
    uintptr_t base = 0;
    NSMutableDictionary<NSNumber *, NSString *> *methodMap = [NSMutableDictionary dictionary];
    NSMutableArray<NSString *> *allMeemoClasses = [NSMutableArray array];

    unsigned int nc = 0;
    Class *all = objc_copyClassList(&nc);
    for (unsigned int i = 0; i < nc; i++) {
        Class c = all[i];
        const char *img = class_getImageName(c);
        if (img && strstr(img, "MeemoApp")) {
            NSString *cn = [NSString stringWithUTF8String:class_getName(c)];
            [allMeemoClasses addObject:cn];
            Class t[2] = { c, object_getClass(c) };
            for (int k = 0; k < 2; k++) {
                unsigned int mc = 0;
                Method *ms = class_copyMethodList(t[k], &mc);
                for (unsigned int m = 0; m < mc; m++) {
                    IMP imp = method_getImplementation(ms[m]);
                    Dl_info info;
                    if (dladdr((void *)imp, &info) && info.dli_fname && strstr(info.dli_fname, "MeemoApp")) {
                        if (!base) base = (uintptr_t)info.dli_fbase;
                        uintptr_t off = strip_pac((uintptr_t)imp) - base;
                        methodMap[@(off)] = [NSString stringWithFormat:@"%s[%@ %s]", k ? @"+" : @"-", cn, sel_getName(method_getName(ms[m]))];
                    }
                }
                if (ms) free(ms);
            }
        }
    }
    if (all) free(all);

    NSMutableString *rep = [NSMutableString string];
    [rep appendFormat:@"=== MEEMOAPP ULTIMATE COMPLETE DUMP (0 HOOKS) ===\nBase = 0x%lx | Total Classes = %lu\n",
     (unsigned long)base, (unsigned long)allMeemoClasses.count];

    if (!base) {
        [rep appendString:@"ERROR: MeemoApp image base not found.\n"];
        [[MeemoUltimateConsole shared] finishWithReport:rep filePath:nil];
        return;
    }

    // PART A: Live Gate Return Values & Guard Counters
    [rep appendString:@"\n==================================================\n"];
    [rep appendString:@"PART A: LIVE GATE VALUES & SECURITY GUARDS\n"];
    [rep appendString:@"==================================================\n"];
    typedef uint64_t (*Gate64Fn)(void);
    uint64_t g1 = ((Gate64Fn)(base + 0x124b080))();
    uint64_t g2 = ((Gate64Fn)(base + 0x1c572c))();
    uint64_t g3 = ((Gate64Fn)(base + 0x1a7f68))();
    [rep appendFormat:@"Gate1 (0x124b080) = 0x%llx (%llu)\n", g1, g1];
    [rep appendFormat:@"Gate2 (0x1c572c)  = 0x%llx (%llu)\n", g2, g2];
    [rep appendFormat:@"Gate3 (0x1a7f68)  = 0x%llx (%llu)\n", g3, g3];

    // PART B: Live Singletons & SDK Inspection State
    [rep appendString:@"\n==================================================\n"];
    [rep appendString:@"PART B: LIVE SINGLETONS, SLOTS, CONFIG & SDK STATE\n"];
    [rep appendString:@"==================================================\n"];

    Class bootCls = objc_getClass("NVX_8A41C0");
    if (bootCls && [bootCls respondsToSelector:@selector(sharedBootstrap)]) {
        id boot = ((id (*)(id, SEL))objc_msgSend)(bootCls, @selector(sharedBootstrap));
        dump_live_object_ivars(boot, @"NVX_8A41C0.sharedBootstrap", rep);
    }

    Class provCls = objc_getClass("NVX_B809F4");
    if (provCls && [provCls respondsToSelector:@selector(sharedProvider)]) {
        id prov = ((id (*)(id, SEL))objc_msgSend)(provCls, @selector(sharedProvider));
        dump_live_object_ivars(prov, @"NVX_B809F4.sharedProvider", rep);
        if (prov && [prov respondsToSelector:@selector(snapshotAllSlots)]) {
            id snap = ((id (*)(id, SEL))objc_msgSend)(prov, @selector(snapshotAllSlots));
            [rep appendFormat:@"  snapshotAllSlots = %@\n", snap];
        }
    }

    Class storeCls = objc_getClass("NVX_D931B5");
    if (storeCls && [storeCls respondsToSelector:@selector(sharedStore)]) {
        id store = ((id (*)(id, SEL))objc_msgSend)(storeCls, @selector(sharedStore));
        if (store && [store respondsToSelector:@selector(loadFromDefaults)]) {
            ((void (*)(id, SEL))objc_msgSend)(store, @selector(loadFromDefaults));
        }
        dump_live_object_ivars(store, @"NVX_D931B5.sharedStore", rep);
        if (store) {
            uint8_t *rawS = (uint8_t *)(__bridge void *)store;
            [rep appendString:@"  Config _state bytes (+0x0c .. +0x170):\n  "];
            for (int b = 0x0c; b < 0x170; b++) {
                [rep appendFormat:@"%02x ", rawS[b]];
                if (((b - 0x0c + 1) % 32) == 0) [rep appendString:@"\n  "];
            }
            [rep appendString:@"\n"];
        }
    }

    Class entCls = objc_getClass("NVXEntitlementCoordinator");
    if (entCls && [entCls respondsToSelector:@selector(sharedCoordinator)]) {
        id ent = ((id (*)(id, SEL))objc_msgSend)(entCls, @selector(sharedCoordinator));
        dump_live_object_ivars(ent, @"NVXEntitlementCoordinator.sharedCoordinator", rep);
        if (ent && [ent respondsToSelector:@selector(diagnosticPortalStateReport)]) {
            id diag = ((id (*)(id, SEL))objc_msgSend)(ent, @selector(diagnosticPortalStateReport));
            [rep appendFormat:@"  diagnosticPortalStateReport:\n%@\n", diag];
        }
    }

    Class vipCls = objc_getClass("VIPSecurityAuthorizationPipeline");
    if (vipCls && [vipCls respondsToSelector:@selector(sharedPipeline)]) {
        id vip = ((id (*)(id, SEL))objc_msgSend)(vipCls, @selector(sharedPipeline));
        dump_live_object_ivars(vip, @"VIPSecurityAuthorizationPipeline.sharedPipeline", rep);
    }

    Class crvCls = objc_getClass("_CRV_CoreGate");
    if (crvCls && [crvCls respondsToSelector:@selector(sharedGate)]) {
        id crv = ((id (*)(id, SEL))objc_msgSend)(crvCls, @selector(sharedGate));
        dump_live_object_ivars(crv, @"_CRV_CoreGate.sharedGate", rep);
    }

    Class vaultCls = objc_getClass("NVXKeychainTicketVault");
    if (vaultCls && [vaultCls respondsToSelector:@selector(sharedVault)]) {
        id vault = ((id (*)(id, SEL))objc_msgSend)(vaultCls, @selector(sharedVault));
        if (vault && [vault respondsToSelector:@selector(loadStoredSeatReceipt)]) {
            id rec = ((id (*)(id, SEL))objc_msgSend)(vault, @selector(loadStoredSeatReceipt));
            dump_live_object_ivars(rec, @"StoredSeatReceipt", rep);
        }
    }

    // PART C: Full ARM64 Disassembly of Every Critical Gate, Launcher & Renderer Function
    [rep appendString:@"\n==================================================\n"];
    [rep appendString:@"PART C: FULL ARM64 DISASSEMBLY OF GATES & ENGINE\n"];
    [rep appendString:@"==================================================\n"];

    disassemble_range(0x124b080, 0x120, YES, base, @"1. Gate1_LicenseCheck (0x124b080)", methodMap, rep);
    disassemble_range(0x124b108, 0x100, YES, base, @"2. PostGate_SlotLoader (0x124b108)", methodMap, rep);
    disassemble_range(0x1a7f68,  0x480, NO,  base, @"3. Gate3_SignCheckB_Full (0x1a7f68)", methodMap, rep);
    disassemble_range(0x1c572c,  0x480, NO,  base, @"4. Gate2_SignCheckA_Full (0x1c572c)", methodMap, rep);
    disassemble_range(0x125ce00, 0x180, YES, base, @"5. PostAuth_Helper (0x125ce00)", methodMap, rep);
    disassemble_range(0x126004c, 0x260, YES, base, @"6. NVX_6E23C9_start (0x126004c)", methodMap, rep);
    disassemble_range(0x1260708, 0x380, YES, base, @"7. NVX_6E23C9_buildFloatingHierarchyInScene (0x1260708)", methodMap, rep);
    disassemble_range(0x1261e50, 0x420, YES, base, @"8. NVX_6E23C9_refresh (0x1261e50)", methodMap, rep);
    disassemble_range(0x1286140, 0x140, YES, base, @"9. NVX_3F92E1_start (0x1286140)", methodMap, rep);
    disassemble_range(0x1289c98, 0x460, NO,  base, @"10. NVX_3F92E1_tick_GateAndHud (0x1289c98)", methodMap, rep);
    disassemble_range(0x6e3864,  0x300, YES, base, @"11. handoffSealedEnvelopeToNativeCore (0x6e3864)", methodMap, rep);
    disassemble_range(0x9d5a8,   0x280, YES, base, @"12. _crv_step_lease (0x9d5a8)", methodMap, rep);

    // PART D: Remaining Uninspected Classes in MeemoApp
    [rep appendString:@"\n==================================================\n"];
    [rep appendString:@"PART D: REMAINING MOD CLASSES & METHODS\n"];
    [rep appendString:@"==================================================\n"];
    const char *extraClasses[] = {
        "NVXKeyActivationSheetController",
        "NVXSubscriptionBannerOverlay",
        "NVXHeartbeatScheduler",
        "NVXDeviceFingerprintCollector",
        "PUBGTelemetryFirewallManager",
        "ESPOverlayRenderingCoordinator",
        "DynamicKernelShieldCoordinator",
        "NeuralAnticheatTelemetryCollector",
        "CoreDRMLicenseAcquisitionEngine",
        "CoreAntiTamperMemoryGuard",
        "PublicAccountPreviewService",
        "PublicAccountPreviewPanelViewController"
    };
    for (size_t i = 0; i < sizeof(extraClasses)/sizeof(extraClasses[0]); i++) {
        dump_class_schema(extraClasses[i], base, rep);
    }

    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject ?: NSTemporaryDirectory();
    NSString *filePath = [docs stringByAppendingPathComponent:@"meemo_ultimate_dump.txt"];
    [rep writeToFile:filePath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [[MeemoUltimateConsole shared] finishWithReport:rep filePath:filePath];
}

// ==========================================
// 6. Entry Point (0 Hooks)
// ==========================================
__attribute__((constructor))
static void init_meemo_ultimate_dump(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[MeemoUltimateConsole shared] showConsole];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                execute_ultimate_scan();
            });
        });
    });
}
