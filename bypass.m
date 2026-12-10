#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

// ==========================================
// 1. Safe Memory & Metal Helpers
// ==========================================
static inline uintptr_t strip_pac(uint64_t ptr) {
    if ((ptr >> 40) != 0) {
        ptr &= 0x0000007FFFFFFFFFULL;
    }
    return (uintptr_t)ptr;
}

static BOOL is_address_writable(uintptr_t addr) {
    if (addr < 0x100000000ULL) return NO;
    vm_address_t region = (vm_address_t)addr;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(),
                                    &region,
                                    &size,
                                    VM_REGION_BASIC_INFO_COUNT_64,
                                    (vm_region_info_t)&info,
                                    &count,
                                    &object_name);
    if (kr != KERN_SUCCESS) return NO;
    return ((info.protection & VM_PROT_WRITE) != 0);
}

static BOOL safe_read_bytes(uintptr_t addr, void *buf, size_t size) {
    if (addr < 0x100000000ULL || !buf || size == 0) return NO;
    vm_size_t outSize = 0;
    return (vm_read_overwrite(mach_task_self(),
                              (vm_address_t)addr,
                              (vm_size_t)size,
                              (vm_address_t)buf,
                              &outSize) == KERN_SUCCESS && outSize == size);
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
// 2. Safe Writable __DATA Lazy Symbol Rebinder
// ==========================================
static int hook_csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize) {
    (void)pid;
    if (ops == 0 && useraddr && usersize >= sizeof(uint32_t)) {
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

static void rebind_writable_lazy_symbols(const struct mach_header_64 *header, intptr_t slide) {
    if (!header || header->magic != MH_MAGIC_64) return;

    const struct segment_command_64 *linkedit_cmd = NULL;
    const struct symtab_command *symtab_cmd = NULL;
    const struct dysymtab_command *dysymtab_cmd = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) linkedit_cmd = seg;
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
            if (strcmp(seg->segname, "__DATA") == 0) {
                const struct section_64 *secs = (const struct section_64 *)((uintptr_t)seg + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    if ((secs[j].flags & SECTION_TYPE) != S_LAZY_SYMBOL_POINTERS) continue;

                    uintptr_t tableAddr = (uintptr_t)slide + secs[j].addr;
                    if (!is_address_writable(tableAddr)) continue;

                    uint32_t indirect_offset = secs[j].reserved1;
                    size_t count = (size_t)(secs[j].size / sizeof(void *));
                    void **bindings = (void **)tableAddr;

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
                            bindings[k] = (void *)hook_csops;
                        } else if (strcmp(sym_name, "__dyld_get_image_name") == 0) {
                            if (!orig_dyld_get_image_name) {
                                orig_dyld_get_image_name = (const char *(*)(uint32_t))strip_pac((uint64_t)(uintptr_t)bindings[k]);
                            }
                            bindings[k] = (void *)hook_dyld_get_image_name;
                        }
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
}

// ==========================================
// 3. Solve Gate1 ASLR Math & Host Flag in Writable __DATA
// ==========================================
static void unlock_writable_data_gates(uintptr_t base) {
    if (!base) return;

    uintptr_t addrEnable = base + 0x5e0a218;
    uintptr_t addrKeyA   = base + 0x5e05f28;
    uintptr_t addrKeyB   = base + 0x5e05f30;
    uintptr_t addrHost   = base + 0x5e05f78;

    if (is_address_writable(addrKeyA) && is_address_writable(addrKeyB)) {
        uint64_t keyA = *(uint64_t *)addrKeyA;
        uint64_t expectedXor = addrKeyA ^ 0xa59c3e71d4826b0fULL;
        *(uint64_t *)addrKeyB = keyA ^ expectedXor;
    }
    if (is_address_writable(addrEnable)) {
        *(uint8_t *)addrEnable = 1;
    }
    if (is_address_writable(addrHost)) {
        *(uint8_t *)addrHost = 1;
    }
}

// ==========================================
// 4. Status Toast Pill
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
        toastWin.frame = CGRectMake(16, 14, 340, 28);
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

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:0.35 animations:^{
                toastWin.alpha = 0.0;
            } completion:^(BOOL finished) {
                toastWin.hidden = YES;
            }];
        });
    });
}

// ==========================================
// 5. Objective-C Method Swizzling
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
    return 2;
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

static void bypass_launcher_refresh(id self, SEL _cmd) {
    (void)_cmd;
    if ([self respondsToSelector:@selector(floatingWindow)]) {
        UIWindow *fw = ((id (*)(id, SEL))objc_msgSend)(self, @selector(floatingWindow));
        if (fw) {
            fw.hidden = NO;
            fw.alpha = 1.0;
            fw.userInteractionEnabled = YES;
            if (fw.windowLevel < 5000.0) {
                fw.windowLevel = 5000.0;
            }
        }
    }
}

static void apply_objc_bypasses(void) {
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
}

// ==========================================
// 6. Full ARM64/arm64e Diagnostic Dumper
// ==========================================
static NSString *disasm_arm64_range(uintptr_t base, uintptr_t startOff, size_t maxBytes) {
    NSMutableString *out = [NSMutableString string];
    uint64_t pageBase[32] = {0};

    for (size_t i = 0; i < maxBytes; i += 4) {
        uintptr_t off = startOff + i;
        uintptr_t pc = base + off;
        uint32_t insn = 0;
        if (!safe_read_bytes(pc, &insn, 4)) break;

        if ((insn & 0x9F000000) == 0x90000000) {
            uint32_t rd = insn & 0x1F;
            int64_t immlo = (insn >> 29) & 0x3;
            int64_t immhi = (insn >> 5) & 0x7FFFF;
            int64_t imm = (immhi << 2) | immlo;
            if (imm & 0x100000) imm |= ~0x1FFFFFULL;
            uint64_t targetPage = (pc & ~0xFFFULL) + (uint64_t)(imm << 12);
            pageBase[rd] = targetPage;
            [out appendFormat:@"  +0x%lx: ADRP X%u, 0x%llx\n", (unsigned long)off, rd, targetPage - base];
        } else if ((insn & 0xFFC00000) == 0x91000000) {
            uint32_t rd = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t imm12 = (insn >> 10) & 0xFFF;
            uint32_t shift = (insn >> 22) & 0x1;
            uint64_t addVal = (uint64_t)imm12 << (shift ? 12 : 0);
            if (pageBase[rn] != 0) {
                uint64_t full = pageBase[rn] + addVal;
                pageBase[rd] = full;
                char sbuf[80] = {0};
                if (safe_read_bytes(full, sbuf, 79) && sbuf[0] >= 0x20 && sbuf[0] < 0x7F) {
                    for (int c = 0; c < 79; c++) {
                        if (sbuf[c] == '\n' || sbuf[c] == '\r') sbuf[c] = ' ';
                        if (sbuf[c] < 0x20 || sbuf[c] > 0x7E) { sbuf[c] = 0; break; }
                    }
                    [out appendFormat:@"  +0x%lx: ADD X%u, X%u, #0x%llx -> \"%s\" (0x%llx)\n",
                     (unsigned long)off, rd, rn, addVal, sbuf, full - base];
                } else {
                    [out appendFormat:@"  +0x%lx: ADD X%u, X%u, #0x%llx -> 0x%llx\n",
                     (unsigned long)off, rd, rn, addVal, full - base];
                }
            }
        } else if ((insn & 0xFFC00000) == 0xF9400000 || (insn & 0xFFC00000) == 0xB9400000 || (insn & 0xFFC00000) == 0x39400000) {
            uint32_t rt = insn & 0x1F;
            uint32_t rn = (insn >> 5) & 0x1F;
            uint32_t imm12 = (insn >> 10) & 0xFFF;
            uint32_t sz = (insn >> 30) & 0x3;
            uint64_t byteOff = (uint64_t)imm12 << sz;
            if (pageBase[rn] != 0) {
                uint64_t full = pageBase[rn] + byteOff;
                uint64_t ptrVal = 0;
                safe_read_bytes(full, &ptrVal, 8);
                Dl_info info;
                uintptr_t stripped = strip_pac(ptrVal);
                if (stripped > 0x100000000ULL && dladdr((void *)stripped, &info) && info.dli_sname) {
                    [out appendFormat:@"  +0x%lx: LDR X%u, [0x%llx] -> %s\n",
                     (unsigned long)off, rt, full - base, info.dli_sname];
                } else {
                    [out appendFormat:@"  +0x%lx: LDR X%u, [0x%llx] (val=0x%llx)\n",
                     (unsigned long)off, rt, full - base, ptrVal];
                }
            } else {
                [out appendFormat:@"  +0x%lx: LDR X%u, [X%u, #0x%llx]\n",
                 (unsigned long)off, rt, rn, byteOff];
            }
        } else if ((insn & 0xFC000000) == 0x94000000) {
            int64_t imm = insn & 0x03FFFFFF;
            if (imm & 0x02000000) imm |= ~0x03FFFFFFULL;
            uintptr_t tgt = pc + (uint64_t)(imm << 2);
            Dl_info info;
            if (dladdr((void *)tgt, &info) && info.dli_sname) {
                [out appendFormat:@"  +0x%lx: BL %s\n", (unsigned long)off, info.dli_sname];
            } else {
                [out appendFormat:@"  +0x%lx: BL 0x%lx\n", (unsigned long)off, (unsigned long)(tgt - base)];
            }
        } else if ((insn & 0xFFFFFC1F) == 0xD63F0000) {
            uint32_t rn = (insn >> 5) & 0x1F;
            [out appendFormat:@"  +0x%lx: BLR X%u\n", (unsigned long)off, rn];
        } else if ((insn & 0xFC000000) == 0x14000000) {
            int64_t imm = insn & 0x03FFFFFF;
            if (imm & 0x02000000) imm |= ~0x03FFFFFFULL;
            uintptr_t tgt = pc + (uint64_t)(imm << 2);
            [out appendFormat:@"  +0x%lx: B 0x%lx\n", (unsigned long)off, (unsigned long)(tgt - base)];
        } else if ((insn & 0xFF000010) == 0x54000000) {
            int64_t imm = (insn >> 5) & 0x7FFFF;
            if (imm & 0x40000) imm |= ~0x7FFFFULL;
            uintptr_t tgt = pc + (uint64_t)(imm << 2);
            const char *conds[16] = {"EQ","NE","CS","CC","MI","PL","VS","VC","HI","LS","GE","LT","GT","LE","AL","NV"};
            [out appendFormat:@"  +0x%lx: B.%s 0x%lx\n", (unsigned long)off, conds[insn & 0xF], (unsigned long)(tgt - base)];
        } else if ((insn & 0x7E000000) == 0x34000000) {
            BOOL is64 = (insn >> 31) & 1;
            BOOL nz = (insn >> 24) & 1;
            uint32_t rt = insn & 0x1F;
            int64_t imm = (insn >> 5) & 0x7FFFF;
            if (imm & 0x40000) imm |= ~0x7FFFFULL;
            uintptr_t tgt = pc + (uint64_t)(imm << 2);
            [out appendFormat:@"  +0x%lx: %s %c%u, 0x%lx\n",
             (unsigned long)off, nz ? "CBNZ" : "CBZ", is64 ? 'X' : 'W', rt, (unsigned long)(tgt - base)];
        } else if ((insn & 0x7E000000) == 0x36000000) {
            BOOL nz = (insn >> 24) & 1;
            uint32_t rt = insn & 0x1F;
            uint32_t bit = ((insn >> 31) << 5) | ((insn >> 19) & 0x1F);
            int64_t imm = (insn >> 5) & 0x3FFF;
            if (imm & 0x2000) imm |= ~0x3FFFULL;
            uintptr_t tgt = pc + (uint64_t)(imm << 2);
            [out appendFormat:@"  +0x%lx: %s W%u, #%u, 0x%lx\n",
             (unsigned long)off, nz ? "TBNZ" : "TBZ", rt, bit, (unsigned long)(tgt - base)];
        } else if ((insn & 0x7F800000) == 0x52800000) {
            BOOL is64 = (insn >> 31) & 1;
            uint32_t rd = insn & 0x1F;
            uint32_t imm16 = (insn >> 5) & 0xFFFF;
            uint32_t hw = (insn >> 21) & 0x3;
            uint64_t val = (uint64_t)imm16 << (hw * 16);
            [out appendFormat:@"  +0x%lx: MOVZ %c%u, #0x%llx\n",
             (unsigned long)off, is64 ? 'X' : 'W', rd, val];
        } else if (insn == 0xD65F03C0 || insn == 0xD65F0FFF || insn == 0xD65F0BFF) {
            [out appendFormat:@"  +0x%lx: RET\n", (unsigned long)off];
            if (i > 0x40) break;
        }
    }
    return out;
}

static void write_full_diagnostic_dump(uintptr_t base, uint32_t g1, uint32_t g3, id renderer, id launcher) {
    if (!base) return;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
        NSMutableString *dump = [NSMutableString string];
        [dump appendFormat:@"=== MEEMO FULL DIAGNOSTIC DUMP ===\nBase: 0x%lx | G1=%u | G3=%u | Renderer=%@ | Launcher=%@\n\n",
         (unsigned long)base, g1, g3, renderer, launcher];

        NSArray *classes = @[
            @"NVX_8A41C0", @"NVX_3F92E1", @"NVX_6E23C9", @"NVX_1A59E7",
            @"NVX_7C14B8", @"NVX_4B87F2", @"NVX_D931B5", @"NVX_C274A1"
        ];

        for (NSString *clsName in classes) {
            Class cls = objc_getClass(clsName.UTF8String);
            if (!cls) continue;
            [dump appendFormat:@"--- Class: %@ ---\n", clsName];
            unsigned int ic = 0;
            Ivar *ivars = class_copyIvarList(cls, &ic);
            for (unsigned int i = 0; i < ic; i++) {
                [dump appendFormat:@"  ivar +0x%tx: %s (%s)\n", ivar_getOffset(ivars[i]), ivar_getName(ivars[i]), ivar_getTypeEncoding(ivars[i])];
            }
            if (ivars) free(ivars);

            unsigned int mc = 0;
            Method *ms = class_copyMethodList(cls, &mc);
            for (unsigned int i = 0; i < mc; i++) {
                SEL s = method_getName(ms[i]);
                uintptr_t imp = strip_pac((uint64_t)(uintptr_t)method_getImplementation(ms[i]));
                uintptr_t off = (imp > base) ? (imp - base) : 0;
                [dump appendFormat:@"  - %s [%s] -> +0x%lx\n", sel_getName(s), method_getTypeEncoding(ms[i]), (unsigned long)off];
            }
            if (ms) free(ms);
            [dump appendString:@"\n"];
        }

        [dump appendString:@"=== DISASM: Gate3 (0x1a7f68 .. 0x1a8b50) ===\n"];
        [dump appendString:disasm_arm64_range(base, 0x1a7f68, 0xBE8)];

        // Disassemble NVX_8A41C0 startRuntime
        Class bCls = objc_getClass("NVX_8A41C0");
        if (bCls) {
            Method m = class_getInstanceMethod(bCls, @selector(startRuntime));
            if (m) {
                uintptr_t imp = strip_pac((uint64_t)(uintptr_t)method_getImplementation(m));
                if (imp > base && imp < base + 0x5000000) {
                    [dump appendFormat:@"\n=== DISASM: -[NVX_8A41C0 startRuntime] (+0x%lx) ===\n", (unsigned long)(imp - base)];
                    [dump appendString:disasm_arm64_range(base, imp - base, 0x500)];
                }
            }
        }

        // Disassemble NVX_3F92E1 methods
        Class rCls = objc_getClass("NVX_3F92E1");
        if (rCls) {
            unsigned int mc = 0;
            Method *ms = class_copyMethodList(rCls, &mc);
            for (unsigned int i = 0; i < mc; i++) {
                const char *sname = sel_getName(method_getName(ms[i]));
                uintptr_t imp = strip_pac((uint64_t)(uintptr_t)method_getImplementation(ms[i]));
                if (imp > base && imp < base + 0x5000000) {
                    [dump appendFormat:@"\n=== DISASM: -[NVX_3F92E1 %s] (+0x%lx) ===\n", sname, (unsigned long)(imp - base)];
                    [dump appendString:disasm_arm64_range(base, imp - base, 0x350)];
                }
            }
            if (ms) free(ms);
        }

        // Disassemble NVX_6E23C9 methods
        Class lCls = objc_getClass("NVX_6E23C9");
        if (lCls) {
            unsigned int mc = 0;
            Method *ms = class_copyMethodList(lCls, &mc);
            for (unsigned int i = 0; i < mc; i++) {
                const char *sname = sel_getName(method_getName(ms[i]));
                uintptr_t imp = strip_pac((uint64_t)(uintptr_t)method_getImplementation(ms[i]));
                if (imp > base && imp < base + 0x5000000) {
                    [dump appendFormat:@"\n=== DISASM: -[NVX_6E23C9 %s] (+0x%lx) ===\n", sname, (unsigned long)(imp - base)];
                    [dump appendString:disasm_arm64_range(base, imp - base, 0x280)];
                }
            }
            if (ms) free(ms);
        }

        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (docs) {
            [dump writeToFile:[docs stringByAppendingPathComponent:@"meemo_full_diag.txt"]
                   atomically:YES
                     encoding:NSUTF8StringEncoding
                        error:nil];
        }
    });
}

// ==========================================
// 7. Window Manager & Direct Runtime Mount
// ==========================================
static id g_renderer = nil;
static UIView *g_metalView = nil;
static id g_launcher = nil;

static void manual_toggle_menu(void) {
    if (!g_renderer) {
        show_status_toast(@"ADMIN Tap: Renderer is NIL (Send Diag)");
        return;
    }
    BOOL newVis = YES;
    if ([g_renderer respondsToSelector:@selector(toggleMenuVisible)]) {
        ((void (*)(id, SEL))objc_msgSend)(g_renderer, @selector(toggleMenuVisible));
    }
    if ([g_renderer respondsToSelector:@selector(isMenuVisible)]) {
        newVis = ((BOOL (*)(id, SEL))objc_msgSend)(g_renderer, @selector(isMenuVisible));
    } else if ([g_renderer respondsToSelector:@selector(setMenuVisible:)]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(g_renderer, @selector(setMenuVisible:), YES);
    }
    if (g_metalView) {
        g_metalView.userInteractionEnabled = newVis;
        if ([g_metalView respondsToSelector:@selector(setMenuVisible:)]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(g_metalView, @selector(setMenuVisible:), newVis);
        }
    }
    show_status_toast([NSString stringWithFormat:@"ADMIN Tap -> MenuVisible: %d", newVis]);
}

@interface MeemoTapProxy : NSObject
+ (instancetype)shared;
- (void)onFloatingTapped:(UITapGestureRecognizer *)gr;
@end

@implementation MeemoTapProxy
+ (instancetype)shared {
    static MeemoTapProxy *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ inst = [[MeemoTapProxy alloc] init]; });
    return inst;
}
- (void)onFloatingTapped:(UITapGestureRecognizer *)gr {
    (void)gr;
    manual_toggle_menu();
}
@end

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
                win.alpha = 1.0;
                win.userInteractionEnabled = YES;
                if (win.windowLevel < 5000.0) {
                    win.windowLevel = 5000.0;
                }
                continue;
            }
            if (win.windowLevel >= 2000.0 && win.windowLevel < 4500.0) {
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

static void launch_mod_runtime(void) {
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
        rebind_writable_lazy_symbols(meemoHeader, meemoSlide);
        unlock_writable_data_gates(meemoBase);
    }
    apply_objc_bypasses();

    UIWindowScene *activeScene = nil;
    UIWindow *gameWindow = suppress_login_and_get_game_window(&activeScene);
    if (!gameWindow) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            launch_mod_runtime();
        });
        return;
    }

    Class storeCls = objc_getClass("NVX_D931B5");
    if (storeCls && [storeCls respondsToSelector:@selector(sharedStore)]) {
        id configStore = ((id (*)(id, SEL))objc_msgSend)(storeCls, @selector(sharedStore));
        if (configStore) {
            if ([configStore respondsToSelector:@selector(loadFromDefaults)]) {
                ((void (*)(id, SEL))objc_msgSend)(configStore, @selector(loadFromDefaults));
            }
            uint8_t *rawStore = (uint8_t *)(__bridge void *)configStore;
            rawStore[0xfc] = 1;
        }
    }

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

    if (!runtimeStarted) {
        Class secureViewCls = objc_getClass("NVX_4B87F2");
        Class metalViewCls  = objc_getClass("NVX_7C14B8");
        Class rendererCls   = objc_getClass("NVX_3F92E1");
        Class launcherCls   = objc_getClass("NVX_6E23C9");
        Class hudCls        = objc_getClass("NVX_C274A1");

        CGRect bounds = gameWindow.bounds;
        if (CGRectIsEmpty(bounds)) bounds = [UIScreen mainScreen].bounds;

        UIView *secureView = nil;
        if (secureViewCls) {
            secureView = ((id (*)(id, SEL, CGRect))objc_msgSend)([secureViewCls alloc], @selector(initWithFrame:), bounds);
            secureView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            secureView.userInteractionEnabled = NO;
            if ([secureView respondsToSelector:@selector(setSecure:)]) {
                ((void (*)(id, SEL, BOOL))objc_msgSend)(secureView, @selector(setSecure:), YES);
            }
            [gameWindow addSubview:secureView];
            [gameWindow bringSubviewToFront:secureView];
        }

        UIView *metalView = nil;
        if (metalViewCls) {
            metalView = ((id (*)(id, SEL, CGRect))objc_msgSend)([metalViewCls alloc], @selector(initWithFrame:), bounds);
            metalView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            metalView.backgroundColor = [UIColor clearColor];
            metalView.opaque = NO;
            metalView.userInteractionEnabled = NO;

            UIView *host = secureView;
            if (secureView && [secureView respondsToSelector:@selector(clearView)]) {
                UIView *cv = ((id (*)(id, SEL))objc_msgSend)(secureView, @selector(clearView));
                if (cv) {
                    cv.userInteractionEnabled = NO;
                    host = cv;
                }
            }
            [host ?: gameWindow addSubview:metalView];
        }
        g_metalView = metalView;

        id renderer = nil;
        id mtlDevice = get_metal_device();
        if (rendererCls && metalView && mtlDevice) {
            id allocR = [rendererCls alloc];
            if ([allocR respondsToSelector:@selector(initWithView:device:permission:)]) {
                renderer = ((id (*)(id, SEL, id, id, BOOL))objc_msgSend)(
                    allocR, @selector(initWithView:device:permission:), metalView, mtlDevice, YES
                );
            } else if ([allocR respondsToSelector:@selector(initWithView:device:)]) {
                renderer = ((id (*)(id, SEL, id, id))objc_msgSend)(
                    allocR, @selector(initWithView:device:), metalView, mtlDevice
                );
            } else {
                renderer = [allocR init];
            }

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
        g_renderer = renderer;

        id launcher = nil;
        if (launcherCls) {
            launcher = [[launcherCls alloc] init];
            if (launcher) {
                if ([launcher respondsToSelector:@selector(setSecure:)]) {
                    ((void (*)(id, SEL, BOOL))objc_msgSend)(launcher, @selector(setSecure:), YES);
                }
                if ([launcher respondsToSelector:@selector(setOnToggleMenu:)]) {
                    void (^toggleBlock)(void) = ^{
                        manual_toggle_menu();
                    };
                    ((void (*)(id, SEL, id))objc_msgSend)(launcher, @selector(setOnToggleMenu:), toggleBlock);
                }
                if ([launcher respondsToSelector:@selector(setMenuVisibilityProvider:)]) {
                    BOOL (^visBlock)(void) = ^BOOL{
                        if (g_renderer && [g_renderer respondsToSelector:@selector(isMenuVisible)]) {
                            return ((BOOL (*)(id, SEL))objc_msgSend)(g_renderer, @selector(isMenuVisible));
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
                        fw.windowLevel = 5000.0;
                        fw.userInteractionEnabled = YES;
                        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:[MeemoTapProxy shared]
                                                                                              action:@selector(onFloatingTapped:)];
                        tap.cancelsTouchesInView = NO;
                        [fw addGestureRecognizer:tap];
                    }
                }
            }
        }
        g_launcher = launcher;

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
    }

    uint32_t g1 = 0, g3 = 0;
    if (meemoBase) {
        typedef uint32_t (*GateFn)(void);
        g1 = ((GateFn)(meemoBase + 0x124b080))();
        g3 = ((GateFn)(meemoBase + 0x1a7f68))();
    }
    show_status_toast([NSString stringWithFormat:@"Meemo [G1:%u G3:%u R:%d]", g1, g3, (g_renderer != nil)]);
    write_full_diagnostic_dump(meemoBase, g1, g3, g_renderer, g_launcher);

    [NSTimer scheduledTimerWithTimeInterval:1.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        suppress_login_and_get_game_window(NULL);
    }];
}

// ==========================================
// 8. Entry Point
// ==========================================
__attribute__((constructor))
static void init_meemo_diag_bypass(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            launch_mod_runtime();
        });
    });
}
