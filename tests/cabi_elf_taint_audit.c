/*
 * cabi_elf_taint_audit.c
 *
 * Pure ISO C11 intra-procedural forward dataflow taint analyzer over
 * llvm-objdump AT&T-syntax x86-64 disassembly.
 *
 * Tracks per-register and per-stack-slot taint (including Clef dynamic
 * alloca slots, %rbp/%rsp spills, and spilled slot-pointer aliases).
 * Distinguishes Clef's runtime PHG handle chunk-table lookups
 * (<__phg_*chunks>) from cryptographic data/table indexing.
 *
 * Flags non-nop, non-lea memory operands whose index register is derived
 * from loaded data / call return values (T_DATA | T_COMPUTED), or whose
 * non-stack, non-RIP base register is computed from loaded data (T_COMPUTED).
 *
 * Zero external dependencies. Zero Python.
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define T_NONE     0u
#define T_DATA     1u
#define T_COMPUTED 2u

#define NUM_REGS   16
#define MAX_SLOTS  1024
#define MAX_INSNS  65536
#define MAX_LINE   512
#define MAX_SYM    256
#define MAX_ITERS  32

enum {
    R_RAX = 0, R_RCX, R_RDX, R_RBX, R_RSP, R_RBP, R_RSI, R_RDI,
    R_R8, R_R9, R_R10, R_R11, R_R12, R_R13, R_R14, R_R15
};

#define PHG_NONE  0u
#define PHG_TBL   1u
#define PHG_CHUNK 2u

typedef struct {
    uint8_t reg[NUM_REGS];
    int     alias_slot[NUM_REGS];      /* >= 0 if reg holds &stack_slot[id], else -1 */
    uint8_t is_phg_tbl[NUM_REGS];      /* PHG_TBL (&__phg_*chunks) or PHG_CHUNK */
    uint8_t is_frame_ptr[NUM_REGS];    /* 1 if reg is a saved copy of %rsp/%rbp */
    uint8_t slot_taint[MAX_SLOTS];
    int     slot_alias[MAX_SLOTS];     /* >= 0 if stack_slot holds &other_slot[id], else -1 */
    uint8_t slot_phg_tbl[MAX_SLOTS];   /* PHG_TBL or PHG_CHUNK */
} State;

typedef struct {
    uint64_t addr;
    char mnemonic[32];
    char op_text[256];
    char raw[MAX_LINE];
    uint64_t target;
    int has_target;
    int is_uncond_jmp;
    int is_ret;
    int is_call;
    int is_cond_jmp;
    int is_phg_ref; /* inline comment mentions __phg_.*chunks */
} Insn;

typedef struct {
    int present;
    int base;    /* -1 none, 0..15 GPR, -2 RIP */
    int idx;     /* -1 none, 0..15 GPR */
    int64_t disp;
    int has_disp;
} MemOp;

typedef struct {
    char name[MAX_SYM];
    Insn *insns;
    int count;
    int cap;
} Func;

typedef struct {
    uint64_t keys[MAX_SLOTS];
    int count;
} SlotMap;

static int slot_map_get_or_add(SlotMap *sm, uint64_t key) {
    for (int i = 0; i < sm->count; i++) {
        if (sm->keys[i] == key) return i;
    }
    if (sm->count >= MAX_SLOTS) return -1;
    int id = sm->count++;
    sm->keys[id] = key;
    return id;
}

static uint64_t stack_key_rbp(int64_t disp) {
    return (1ULL << 62) ^ (uint64_t)(disp & 0x0000FFFFFFFFFFFFLL);
}

static uint64_t stack_key_rsp(int64_t disp) {
    return (2ULL << 62) ^ (uint64_t)(disp & 0x0000FFFFFFFFFFFFLL);
}

static uint64_t stack_key_alloca(uint64_t addr) {
    return (3ULL << 62) ^ (addr & 0x0000FFFFFFFFFFFFLL);
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

static int parse_reg(const char *s, size_t len) {
    if (len == 0) return -1;
    char buf[16];
    if (len >= sizeof(buf)) return -1;
    for (size_t i = 0; i < len; i++) buf[i] = (char)tolower((unsigned char)s[i]);
    buf[len] = '\0';

    if (strcmp(buf, "rax") == 0 || strcmp(buf, "eax") == 0 || strcmp(buf, "ax") == 0 || strcmp(buf, "al") == 0 || strcmp(buf, "ah") == 0) return R_RAX;
    if (strcmp(buf, "rcx") == 0 || strcmp(buf, "ecx") == 0 || strcmp(buf, "cx") == 0 || strcmp(buf, "cl") == 0 || strcmp(buf, "ch") == 0) return R_RCX;
    if (strcmp(buf, "rdx") == 0 || strcmp(buf, "edx") == 0 || strcmp(buf, "dx") == 0 || strcmp(buf, "dl") == 0 || strcmp(buf, "dh") == 0) return R_RDX;
    if (strcmp(buf, "rbx") == 0 || strcmp(buf, "ebx") == 0 || strcmp(buf, "bx") == 0 || strcmp(buf, "bl") == 0 || strcmp(buf, "bh") == 0) return R_RBX;
    if (strcmp(buf, "rsp") == 0 || strcmp(buf, "esp") == 0 || strcmp(buf, "sp") == 0 || strcmp(buf, "spl") == 0) return R_RSP;
    if (strcmp(buf, "rbp") == 0 || strcmp(buf, "ebp") == 0 || strcmp(buf, "bp") == 0 || strcmp(buf, "bpl") == 0) return R_RBP;
    if (strcmp(buf, "rsi") == 0 || strcmp(buf, "esi") == 0 || strcmp(buf, "si") == 0 || strcmp(buf, "sil") == 0) return R_RSI;
    if (strcmp(buf, "rdi") == 0 || strcmp(buf, "edi") == 0 || strcmp(buf, "di") == 0 || strcmp(buf, "dil") == 0) return R_RDI;
    if (strcmp(buf, "r8") == 0 || strcmp(buf, "r8d") == 0 || strcmp(buf, "r8w") == 0 || strcmp(buf, "r8b") == 0) return R_R8;
    if (strcmp(buf, "r9") == 0 || strcmp(buf, "r9d") == 0 || strcmp(buf, "r9w") == 0 || strcmp(buf, "r9b") == 0) return R_R9;
    if (strcmp(buf, "r10") == 0 || strcmp(buf, "r10d") == 0 || strcmp(buf, "r10w") == 0 || strcmp(buf, "r10b") == 0) return R_R10;
    if (strcmp(buf, "r11") == 0 || strcmp(buf, "r11d") == 0 || strcmp(buf, "r11w") == 0 || strcmp(buf, "r11b") == 0) return R_R11;
    if (strcmp(buf, "r12") == 0 || strcmp(buf, "r12d") == 0 || strcmp(buf, "r12w") == 0 || strcmp(buf, "r12b") == 0) return R_R12;
    if (strcmp(buf, "r13") == 0 || strcmp(buf, "r13d") == 0 || strcmp(buf, "r13w") == 0 || strcmp(buf, "r13b") == 0) return R_R13;
    if (strcmp(buf, "r14") == 0 || strcmp(buf, "r14d") == 0 || strcmp(buf, "r14w") == 0 || strcmp(buf, "r14b") == 0) return R_R14;
    if (strcmp(buf, "r15") == 0 || strcmp(buf, "r15d") == 0 || strcmp(buf, "r15w") == 0 || strcmp(buf, "r15b") == 0) return R_R15;
    if (strcmp(buf, "rip") == 0 || strcmp(buf, "eip") == 0) return -2;
    return -1;
}

static int parse_single_reg_operand(const char *op) {
    while (*op && isspace((unsigned char)*op)) op++;
    if (*op != '%') return -1;
    op++;
    const char *end = op;
    while (*end && isalnum((unsigned char)*end)) end++;
    const char *rest = end;
    while (*rest && isspace((unsigned char)*rest)) rest++;
    if (*rest != '\0') return -1;
    return parse_reg(op, (size_t)(end - op));
}

static int is_imm_operand(const char *op) {
    while (*op && isspace((unsigned char)*op)) op++;
    return *op == '$';
}

static int is_xmm_reg(const char *op) {
    while (*op && isspace((unsigned char)*op)) op++;
    return (op[0] == '%' && (op[1] == 'x' || op[1] == 'y' || op[1] == 'z') && op[2] == 'm' && op[3] == 'm');
}

static int parse_disp(const char *s, size_t len, int64_t *out) {
    char buf[64];
    while (len > 0 && isspace((unsigned char)*s)) { s++; len--; }
    while (len > 0 && isspace((unsigned char)s[len - 1])) len--;
    if (len == 0 || len >= sizeof(buf)) return 0;
    memcpy(buf, s, len);
    buf[len] = '\0';
    if (strchr(buf, ':') != NULL) return 0;
    char *endp = NULL;
    int64_t val = strtoll(buf, &endp, 0);
    if (endp != NULL && *endp == '\0') {
        *out = val;
        return 1;
    }
    return 0;
}

static void parse_mem_operand(const char *op, MemOp *mo) {
    memset(mo, 0, sizeof(*mo));
    mo->base = -1;
    mo->idx = -1;

    while (*op && isspace((unsigned char)*op)) op++;
    if (*op == '$' || *op == '*') return;

    const char *lp = strchr(op, '(');
    const char *rp = lp ? strchr(lp, ')') : NULL;
    if (!lp || !rp || rp <= lp) return;

    mo->present = 1;
    const char *disp_start = op;
    const char *colon = strchr(op, ':');
    if (colon && colon < lp) disp_start = colon + 1;
    if (lp > disp_start) {
        if (parse_disp(disp_start, (size_t)(lp - disp_start), &mo->disp)) {
            mo->has_disp = 1;
        }
    } else {
        mo->disp = 0;
        mo->has_disp = 1;
    }

    char inner[128];
    size_t ilen = (size_t)(rp - lp - 1);
    if (ilen >= sizeof(inner)) ilen = sizeof(inner) - 1;
    memcpy(inner, lp + 1, ilen);
    inner[ilen] = '\0';

    char *c1 = strchr(inner, ',');
    if (!c1) {
        char *b = trim(inner);
        if (b[0] == '%') mo->base = parse_reg(b + 1, strlen(b + 1));
    } else {
        *c1 = '\0';
        char *b = trim(inner);
        if (b[0] == '%') mo->base = parse_reg(b + 1, strlen(b + 1));
        char *rest = c1 + 1;
        char *c2 = strchr(rest, ',');
        if (c2) *c2 = '\0';
        char *ix = trim(rest);
        if (ix[0] == '%') mo->idx = parse_reg(ix + 1, strlen(ix + 1));
    }
}

static int split_operands(const char *op_text, char ops[3][128]) {
    int n = 0;
    int depth = 0;
    const char *start = op_text;
    for (const char *p = op_text; ; p++) {
        if (*p == '(') depth++;
        else if (*p == ')' && depth > 0) depth--;
        else if ((*p == ',' && depth == 0) || *p == '\0') {
            if (n < 3) {
                size_t len = (size_t)(p - start);
                if (len >= 128) len = 127;
                memcpy(ops[n], start, len);
                ops[n][len] = '\0';
                char *t = trim(ops[n]);
                if (t != ops[n]) memmove(ops[n], t, strlen(t) + 1);
                if (ops[n][0] != '\0') n++;
            }
            if (*p == '\0') break;
            start = p + 1;
        }
    }
    return n;
}

static int is_nop_mnem(const char *m) {
    return strncmp(m, "nop", 3) == 0 || strcmp(m, "endbr64") == 0;
}

static int is_lea_mnem(const char *m) {
    return strncmp(m, "lea", 3) == 0;
}

static int is_mov_mnem(const char *m) {
    return strncmp(m, "mov", 3) == 0 || strncmp(m, "cmov", 4) == 0;
}

static int is_shift_or_arith_mnem(const char *m) {
    return strncmp(m, "add", 3) == 0 || strncmp(m, "sub", 3) == 0 ||
           strncmp(m, "adc", 3) == 0 || strncmp(m, "sbb", 3) == 0 ||
           strncmp(m, "and", 3) == 0 || strncmp(m, "or", 2) == 0 ||
           strncmp(m, "xor", 3) == 0 || strncmp(m, "shl", 3) == 0 ||
           strncmp(m, "shr", 3) == 0 || strncmp(m, "sar", 3) == 0 ||
           strncmp(m, "sal", 3) == 0 || strncmp(m, "rol", 3) == 0 ||
           strncmp(m, "ror", 3) == 0 || strncmp(m, "imul", 4) == 0 ||
           strncmp(m, "neg", 3) == 0 || strncmp(m, "not", 3) == 0 ||
           strncmp(m, "inc", 3) == 0 || strncmp(m, "dec", 3) == 0 ||
           strncmp(m, "bswap", 5) == 0 || strncmp(m, "popcnt", 6) == 0 ||
           strncmp(m, "tzcnt", 5) == 0 || strncmp(m, "lzcnt", 5) == 0 ||
           strncmp(m, "set", 3) == 0;
}

static int is_cmp_or_test(const char *m) {
    return strncmp(m, "cmp", 3) == 0 || strncmp(m, "test", 4) == 0;
}

static int is_zeroing_self_op(const char *m, int rsrc, int rdst) {
    if (rsrc < 0 || rsrc != rdst) return 0;
    return strncmp(m, "xor", 3) == 0 || strncmp(m, "sub", 3) == 0;
}

static void state_init_entry(State *st) {
    memset(st->reg, 0, sizeof(st->reg));
    memset(st->is_phg_tbl, 0, sizeof(st->is_phg_tbl));
    memset(st->is_frame_ptr, 0, sizeof(st->is_frame_ptr));
    memset(st->slot_taint, 0, sizeof(st->slot_taint));
    memset(st->slot_phg_tbl, 0, sizeof(st->slot_phg_tbl));
    for (int i = 0; i < NUM_REGS; i++) st->alias_slot[i] = -1;
    for (int i = 0; i < MAX_SLOTS; i++) st->slot_alias[i] = -1;
}

static int state_join(State *dst, const State *src) {
    int changed = 0;
    for (int i = 0; i < NUM_REGS; i++) {
        if (i == R_RSP || i == R_RBP) continue;
        uint8_t nr = (uint8_t)(dst->reg[i] | src->reg[i]);
        if (nr != dst->reg[i]) { dst->reg[i] = nr; changed = 1; }
        if (dst->alias_slot[i] != src->alias_slot[i]) {
            if (dst->alias_slot[i] != -1) { dst->alias_slot[i] = -1; changed = 1; }
        }
        uint8_t np = (dst->is_phg_tbl[i] == src->is_phg_tbl[i]) ? dst->is_phg_tbl[i] : PHG_NONE;
        if (np != dst->is_phg_tbl[i]) { dst->is_phg_tbl[i] = np; changed = 1; }
        uint8_t nf = (uint8_t)(dst->is_frame_ptr[i] & src->is_frame_ptr[i]);
        if (nf != dst->is_frame_ptr[i]) { dst->is_frame_ptr[i] = nf; changed = 1; }
    }
    for (int s = 0; s < MAX_SLOTS; s++) {
        uint8_t ns = (uint8_t)(dst->slot_taint[s] | src->slot_taint[s]);
        if (ns != dst->slot_taint[s]) { dst->slot_taint[s] = ns; changed = 1; }
        if (dst->slot_alias[s] != src->slot_alias[s]) {
            if (dst->slot_alias[s] != -1) { dst->slot_alias[s] = -1; changed = 1; }
        }
        uint8_t sp = (dst->slot_phg_tbl[s] == src->slot_phg_tbl[s]) ? dst->slot_phg_tbl[s] : PHG_NONE;
        if (sp != dst->slot_phg_tbl[s]) { dst->slot_phg_tbl[s] = sp; changed = 1; }
    }
    return changed;
}

static int mem_is_stack_or_rip(const MemOp *mo, const State *st, int *out_slot, SlotMap *sm) {
    *out_slot = -1;
    if (mo->base == -2 && mo->idx == -1) return 1;
    if (mo->base == R_RBP && mo->idx == -1) {
        if (mo->has_disp && sm != NULL) *out_slot = slot_map_get_or_add(sm, stack_key_rbp(mo->disp));
        return 1;
    }
    if (mo->base == R_RSP && mo->idx == -1) {
        if (mo->has_disp && sm != NULL) *out_slot = slot_map_get_or_add(sm, stack_key_rsp(mo->disp));
        return 1;
    }
    if (mo->base >= 0 && mo->idx == -1 && st->is_frame_ptr[mo->base]) {
        if (mo->has_disp && sm != NULL) {
            uint64_t fkey = (4ULL << 62) ^ ((uint64_t)mo->base << 48) ^ (uint64_t)(mo->disp & 0x0000FFFFFFFFFFFFLL);
            *out_slot = slot_map_get_or_add(sm, fkey);
        }
        return 1;
    }
    if (mo->base >= 0 && mo->idx == -1 && st->alias_slot[mo->base] >= 0 && mo->has_disp && mo->disp == 0) {
        *out_slot = st->alias_slot[mo->base];
        return 1;
    }
    return 0;
}

static int is_phg_chunk_lookup(const MemOp *mo, const State *st) {
    return mo->present && mo->base >= 0 && st->is_phg_tbl[mo->base] != PHG_NONE;
}

static int should_flag_mem_op(const MemOp *mo, const State *st) {
    if (!mo->present) return 0;
    if (is_phg_chunk_lookup(mo, st)) return 0;
    if (mo->idx >= 0) {
        if (st->reg[mo->idx] != T_NONE) return 1;
    }
    if (mo->base >= 0 && mo->base != R_RBP && mo->base != R_RSP && mo->idx == -1) {
        if (st->alias_slot[mo->base] >= 0) return 0;
        if ((st->reg[mo->base] & T_COMPUTED) != 0) return 1;
    }
    if (mo->base >= 0 && mo->base != R_RBP && mo->base != R_RSP && mo->idx >= 0) {
        if ((st->reg[mo->base] & T_COMPUTED) != 0 && mo->idx != R_RSP && mo->idx != R_RBP) return 1;
    }
    return 0;
}

static void transfer_insn(const Insn *in, State *st, SlotMap *sm, int *mem_ops, int *phg_ops,
                          int *tainted_loads, int *tainted_stores, const char *func_name, int report_findings) {
    if (is_nop_mnem(in->mnemonic) || in->is_ret || in->is_cond_jmp || in->is_uncond_jmp) {
        return;
    }

    if (in->is_call) {
        st->reg[R_RAX] = T_DATA;
        st->alias_slot[R_RAX] = -1;
        st->is_phg_tbl[R_RAX] = 0;
        int csaved[] = { R_RCX, R_RDX, R_RSI, R_RDI, R_R8, R_R9, R_R10, R_R11 };
        st->is_frame_ptr[R_RAX] = 0;
        for (int i = 0; i < 8; i++) {
            st->alias_slot[csaved[i]] = -1;
            st->is_phg_tbl[csaved[i]] = 0;
            st->is_frame_ptr[csaved[i]] = 0;
        }
        return;
    }

    char ops[3][128];
    int nops = split_operands(in->op_text, ops);
    if (nops == 0) return;

    const char *src_op = ops[0];
    const char *dst_op = (nops >= 2) ? ops[nops - 1] : NULL;

    MemOp src_m, dst_m;
    parse_mem_operand(src_op, &src_m);
    if (dst_op) parse_mem_operand(dst_op, &dst_m);
    else { memset(&dst_m, 0, sizeof(dst_m)); dst_m.base = -1; dst_m.idx = -1; }

    int src_r = parse_single_reg_operand(src_op);
    int dst_r = dst_op ? parse_single_reg_operand(dst_op) : -1;

    if (!is_lea_mnem(in->mnemonic)) {
        if (src_m.present) {
            (*mem_ops)++;
            if (is_phg_chunk_lookup(&src_m, st)) {
                (*phg_ops)++;
            } else if (should_flag_mem_op(&src_m, st)) {
                /* Wait: in AT&T syntax, single-operand inc/dec/neg/not or cmp/test src is a load; 2-op src_m is a load. */
                if (report_findings) {
                    (*tainted_loads)++;
                    printf("SECRET_INDEXED_LOAD_DETECTED sym=%s addr=0x%lx insn=%s\n",
                           func_name, (unsigned long)in->addr, in->raw);
                }
            }
        }
        if (dst_m.present) {
            (*mem_ops)++;
            if (is_phg_chunk_lookup(&dst_m, st)) {
                (*phg_ops)++;
            } else if (should_flag_mem_op(&dst_m, st)) {
                if (is_cmp_or_test(in->mnemonic)) {
                    if (report_findings) {
                        (*tainted_loads)++;
                        printf("SECRET_INDEXED_LOAD_DETECTED sym=%s addr=0x%lx insn=%s\n",
                               func_name, (unsigned long)in->addr, in->raw);
                    }
                } else {
                    (*tainted_stores)++;
                }
            }
        }
    }

    if (is_cmp_or_test(in->mnemonic)) return;
    if (strncmp(in->mnemonic, "push", 4) == 0 || strncmp(in->mnemonic, "pop", 3) == 0) {
        if (strncmp(in->mnemonic, "pop", 3) == 0 && src_r >= 0 && src_r != R_RSP && src_r != R_RBP) {
            st->reg[src_r] = T_NONE;
            st->alias_slot[src_r] = -1;
            st->is_phg_tbl[src_r] = 0;
            st->is_frame_ptr[src_r] = 0;
        }
        return;
    }

    if (is_lea_mnem(in->mnemonic) && dst_r >= 0 && dst_r != R_RSP && dst_r != R_RBP) {
        st->is_phg_tbl[dst_r] = 0;
        st->is_frame_ptr[dst_r] = 0;
        if (src_m.present && src_m.base == R_RBP && src_m.idx == -1 && src_m.has_disp) {
            st->reg[dst_r] = T_NONE;
            st->alias_slot[dst_r] = slot_map_get_or_add(sm, stack_key_rbp(src_m.disp));
        } else if (src_m.present && src_m.base == R_RSP && src_m.idx == -1 && src_m.has_disp) {
            st->reg[dst_r] = T_NONE;
            st->alias_slot[dst_r] = slot_map_get_or_add(sm, stack_key_rsp(src_m.disp));
        } else if (src_m.present && src_m.base == -2 && src_m.idx == -1) {
            st->reg[dst_r] = T_NONE;
            st->alias_slot[dst_r] = -1;
            if (in->is_phg_ref) st->is_phg_tbl[dst_r] = PHG_TBL;
        } else if (src_m.present) {
            uint8_t bt = (src_m.base >= 0) ? st->reg[src_m.base] : T_NONE;
            uint8_t it = (src_m.idx >= 0) ? st->reg[src_m.idx] : T_NONE;
            uint8_t combined = (uint8_t)(bt | it);
            st->reg[dst_r] = (combined != T_NONE) ? T_COMPUTED : T_NONE;
            st->alias_slot[dst_r] = -1;
        }
        return;
    }

    if (is_zeroing_self_op(in->mnemonic, src_r, dst_r) && dst_r != R_RSP && dst_r != R_RBP) {
        st->reg[dst_r] = T_NONE;
        st->alias_slot[dst_r] = -1;
        st->is_phg_tbl[dst_r] = 0;
        st->is_frame_ptr[dst_r] = 0;
        return;
    }

    if (is_mov_mnem(in->mnemonic) && dst_op != NULL) {
        int is_cmov = (strncmp(in->mnemonic, "cmov", 4) == 0);
        /* Track PHG_CHUNK even when LLVM repurposes %rbp (-fomit-frame-pointer). */
        if (dst_r == R_RBP) {
            uint8_t rbp_phg = PHG_NONE;
            if (src_m.present && is_phg_chunk_lookup(&src_m, st) && st->is_phg_tbl[src_m.base] == PHG_TBL) {
                rbp_phg = PHG_CHUNK;
            } else if (src_r >= 0) {
                rbp_phg = st->is_phg_tbl[src_r];
            } else if (src_m.present) {
                int slot = -1;
                if (mem_is_stack_or_rip(&src_m, st, &slot, sm) && slot >= 0) {
                    rbp_phg = st->slot_phg_tbl[slot];
                }
            }
            if (is_cmov) {
                if (st->is_phg_tbl[R_RBP] != rbp_phg) st->is_phg_tbl[R_RBP] = PHG_NONE;
            } else {
                st->is_phg_tbl[R_RBP] = rbp_phg;
            }
            return;
        }
        if (dst_r >= 0 && dst_r != R_RSP && dst_r != R_RBP) {
            uint8_t new_t = T_NONE;
            int new_alias = -1;
            uint8_t new_phg = 0;
            uint8_t new_fp = 0;
            if (is_imm_operand(src_op)) {
                new_t = T_NONE;
            } else if (is_xmm_reg(src_op)) {
                new_t = T_DATA;
            } else if (src_r == R_RSP) {
                /* Dynamic alloca base or saved stack-frame pointer: movq %rsp, %reg */
                new_t = T_NONE;
                new_alias = slot_map_get_or_add(sm, stack_key_alloca(in->addr));
                new_fp = 1;
            } else if (src_r == R_RBP) {
                new_t = T_NONE;
                new_fp = 1;
            } else if (src_r >= 0) {
                new_t = st->reg[src_r];
                new_alias = st->alias_slot[src_r];
                new_phg = st->is_phg_tbl[src_r];
                new_fp = st->is_frame_ptr[src_r];
            } else if (src_m.present) {
                int slot = -1;
                if (is_phg_chunk_lookup(&src_m, st)) {
                    if (st->is_phg_tbl[src_m.base] == PHG_TBL) {
                        new_t = T_NONE;
                        new_phg = PHG_CHUNK;
                    } else {
                        /* Reading array descriptor field from PHG chunk slot */
                        new_t = T_NONE;
                        new_phg = PHG_NONE;
                    }
                } else if (mem_is_stack_or_rip(&src_m, st, &slot, sm)) {
                    if (slot >= 0) {
                        new_t = st->slot_taint[slot];
                        new_alias = st->slot_alias[slot];
                        new_phg = st->slot_phg_tbl[slot];
                    }
                } else {
                    new_t = T_DATA;
                }
            }
            if (is_cmov) {
                st->reg[dst_r] |= new_t;
                if (st->alias_slot[dst_r] != new_alias) st->alias_slot[dst_r] = -1;
                if (st->is_phg_tbl[dst_r] != new_phg) st->is_phg_tbl[dst_r] = PHG_NONE;
                st->is_frame_ptr[dst_r] &= new_fp;
            } else {
                st->reg[dst_r] = new_t;
                st->alias_slot[dst_r] = new_alias;
                st->is_phg_tbl[dst_r] = new_phg;
                st->is_frame_ptr[dst_r] = new_fp;
            }
        } else if (dst_m.present) {
            int slot = -1;
            if (mem_is_stack_or_rip(&dst_m, st, &slot, sm) && slot >= 0) {
                uint8_t val_t = T_NONE;
                int val_alias = -1;
                uint8_t val_phg = 0;
                if (is_imm_operand(src_op)) {
                    val_t = T_NONE;
                } else if (src_r >= 0) {
                    val_t = st->reg[src_r];
                    val_alias = st->alias_slot[src_r];
                    val_phg = st->is_phg_tbl[src_r];
                } else if (is_xmm_reg(src_op)) {
                    val_t = T_DATA;
                }
                st->slot_taint[slot] = val_t;
                st->slot_alias[slot] = val_alias;
                st->slot_phg_tbl[slot] = val_phg;
            }
        }
        return;
    }

    if (is_shift_or_arith_mnem(in->mnemonic)) {
        if (nops == 1) {
            if (src_r >= 0 && src_r != R_RSP && src_r != R_RBP) {
                if (strncmp(in->mnemonic, "set", 3) == 0) st->reg[src_r] = T_NONE;
                else if (st->reg[src_r] != T_NONE) st->reg[src_r] = T_COMPUTED;
                st->alias_slot[src_r] = -1;
                st->is_phg_tbl[src_r] = 0;
            } else if (src_m.present) {
                int slot = -1;
                if (mem_is_stack_or_rip(&src_m, st, &slot, sm) && slot >= 0) {
                    if (st->slot_taint[slot] != T_NONE) st->slot_taint[slot] = T_COMPUTED;
                    st->slot_alias[slot] = -1;
                    st->slot_phg_tbl[slot] = 0;
                }
            }
            return;
        }
        if (dst_r >= 0 && dst_r != R_RSP && dst_r != R_RBP) {
            /* Preserve dynamic alloca alias on addq $-imm, %alloca_reg / subq $imm, %alloca_reg */
            if ((strncmp(in->mnemonic, "add", 3) == 0 || strncmp(in->mnemonic, "sub", 3) == 0) &&
                is_imm_operand(src_op) && st->alias_slot[dst_r] >= 0) {
                st->reg[dst_r] = T_NONE;
                st->is_phg_tbl[dst_r] = 0;
                return;
            }
            uint8_t src_t = T_NONE;
            if (is_imm_operand(src_op)) src_t = T_NONE;
            else if (src_r >= 0) src_t = st->reg[src_r];
            else if (src_m.present) {
                int slot = -1;
                if (mem_is_stack_or_rip(&src_m, st, &slot, sm)) {
                    src_t = (slot >= 0) ? st->slot_taint[slot] : T_NONE;
                } else {
                    src_t = T_DATA;
                }
            }
            uint8_t dst_t = st->reg[dst_r];
            if (nops == 3) {
                int mid_r = parse_single_reg_operand(ops[1]);
                uint8_t mid_t = (mid_r >= 0) ? st->reg[mid_r] : T_NONE;
                st->reg[dst_r] = ((mid_t | src_t) != T_NONE) ? T_COMPUTED : T_NONE;
            } else if ((src_t | dst_t) != T_NONE) {
                st->reg[dst_r] = T_COMPUTED;
            } else {
                st->reg[dst_r] = T_NONE;
            }
            st->alias_slot[dst_r] = -1;
            st->is_phg_tbl[dst_r] = 0;
            st->is_frame_ptr[dst_r] = 0;
        } else if (dst_m.present) {
            int slot = -1;
            if (mem_is_stack_or_rip(&dst_m, st, &slot, sm) && slot >= 0) {
                uint8_t src_t = (src_r >= 0) ? st->reg[src_r] : T_NONE;
                if ((src_t | st->slot_taint[slot]) != T_NONE) st->slot_taint[slot] = T_COMPUTED;
                st->slot_alias[slot] = -1;
                st->slot_phg_tbl[slot] = 0;
            }
        }
    }
}

static int find_addr_idx(const Func *f, uint64_t addr) {
    for (int i = 0; i < f->count; i++) {
        if (f->insns[i].addr == addr) return i;
    }
    return -1;
}

static int analyze_func(const Func *f, int *total_mem_ops, int *total_phg_ops, int *total_loads, int *total_stores) {
    if (f->count == 0) return 0;
    SlotMap sm;
    sm.count = 0;

    State *in_states = (State *)calloc((size_t)f->count, sizeof(State));
    uint8_t *reachable = (uint8_t *)calloc((size_t)f->count, sizeof(uint8_t));
    int *targets = (int *)malloc((size_t)f->count * sizeof(int));
    if (!in_states || !reachable || !targets) {
        free(in_states);
        free(reachable);
        free(targets);
        return -1;
    }
    for (int i = 0; i < f->count; i++) {
        state_init_entry(&in_states[i]);
        targets[i] = f->insns[i].has_target ? find_addr_idx(f, f->insns[i].target) : -1;
    }
    reachable[0] = 1;

    for (int iter = 0; iter < MAX_ITERS; iter++) {
        int any_change = 0;
        for (int i = 0; i < f->count; i++) {
            if (!reachable[i]) continue;
            State cur = in_states[i];
            int dm = 0, dp = 0, dl = 0, ds = 0;
            transfer_insn(&f->insns[i], &cur, &sm, &dm, &dp, &dl, &ds, f->name, 0);

            if (!f->insns[i].is_ret && !f->insns[i].is_uncond_jmp && i + 1 < f->count) {
                if (!reachable[i + 1]) {
                    reachable[i + 1] = 1;
                    in_states[i + 1] = cur;
                    any_change = 1;
                } else if (state_join(&in_states[i + 1], &cur)) {
                    any_change = 1;
                }
            }
            if (targets[i] >= 0 && targets[i] < f->count) {
                int t = targets[i];
                if (!reachable[t]) {
                    reachable[t] = 1;
                    in_states[t] = cur;
                    any_change = 1;
                } else if (state_join(&in_states[t], &cur)) {
                    any_change = 1;
                }
            }
        }
        if (!any_change) break;
    }

    for (int i = 0; i < f->count; i++) {
        if (!reachable[i]) continue;
        State cur = in_states[i];
        transfer_insn(&f->insns[i], &cur, &sm, total_mem_ops, total_phg_ops, total_loads, total_stores, f->name, 1);
    }

    free(targets);
    free(reachable);
    free(in_states);
    return 0;
}

static int parse_func_header(const char *line, char *name_out, size_t cap) {
    const char *p = line;
    while (*p && isxdigit((unsigned char)*p)) p++;
    if (p == line) return 0;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '<') return 0;
    p++;
    const char *gt = strstr(p, ">:");
    if (!gt || gt <= p) return 0;
    size_t len = (size_t)(gt - p);
    if (len >= cap) len = cap - 1;
    memcpy(name_out, p, len);
    name_out[len] = '\0';
    return 1;
}

static int parse_insn_line(const char *line, Insn *in) {
    memset(in, 0, sizeof(*in));
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!isxdigit((unsigned char)*p)) return 0;
    char *endp = NULL;
    in->addr = strtoull(p, &endp, 16);
    if (!endp || *endp != ':') return 0;

    const char *tab = strchr(endp + 1, '\t');
    if (!tab) return 0;
    const char *mstart = tab + 1;
    while (*mstart == ' ' || *mstart == '\t') mstart++;
    if (*mstart == '\0' || *mstart == '\n') return 0;

    const char *mend = mstart;
    while (*mend && !isspace((unsigned char)*mend)) mend++;
    size_t mlen = (size_t)(mend - mstart);
    if (mlen >= sizeof(in->mnemonic)) mlen = sizeof(in->mnemonic) - 1;
    memcpy(in->mnemonic, mstart, mlen);
    in->mnemonic[mlen] = '\0';

    const char *ostart = mend;
    while (*ostart == ' ' || *ostart == '\t') ostart++;
    const char *hash = strchr(ostart, '#');
    if (hash && strstr(hash, "__phg_") && strstr(hash, "chunks")) {
        in->is_phg_ref = 1;
    }
    size_t olen = hash ? (size_t)(hash - ostart) : strlen(ostart);
    if (olen >= sizeof(in->op_text)) olen = sizeof(in->op_text) - 1;
    memcpy(in->op_text, ostart, olen);
    in->op_text[olen] = '\0';
    char *ot = trim(in->op_text);
    if (ot != in->op_text) memmove(in->op_text, ot, strlen(ot) + 1);

    const char *rstart = line;
    while (*rstart == ' ' || *rstart == '\t') rstart++;
    size_t rlen = strlen(rstart);
    if (rlen >= sizeof(in->raw)) rlen = sizeof(in->raw) - 1;
    memcpy(in->raw, rstart, rlen);
    in->raw[rlen] = '\0';
    char *rt = trim(in->raw);
    if (rt != in->raw) memmove(in->raw, rt, strlen(rt) + 1);

    if (strncmp(in->mnemonic, "ret", 3) == 0) in->is_ret = 1;
    else if (strncmp(in->mnemonic, "call", 4) == 0) in->is_call = 1;
    else if (strcmp(in->mnemonic, "jmp") == 0 || strcmp(in->mnemonic, "jmpq") == 0) {
        in->is_uncond_jmp = 1;
        if (in->op_text[0] != '*') {
            char *tend = NULL;
            uint64_t t = strtoull(in->op_text, &tend, 16);
            if (tend != in->op_text) { in->target = t; in->has_target = 1; }
        }
    } else if (in->mnemonic[0] == 'j') {
        in->is_cond_jmp = 1;
        if (in->op_text[0] != '*') {
            char *tend = NULL;
            uint64_t t = strtoull(in->op_text, &tend, 16);
            if (tend != in->op_text) { in->target = t; in->has_target = 1; }
        }
    }
    return 1;
}

static int sym_matches_filter(const char *sym, const char *mode, const char *exact_sym) {
    if (exact_sym != NULL) return strcmp(sym, exact_sym) == 0;
    if (strcmp(mode, "all") == 0 || strcmp(mode, "synthetic") == 0) return 1;
    if (strncmp(sym, "clef_m", 6) == 0 && isdigit((unsigned char)sym[6])) {
        int mod = atoi(sym + 6);
        if (mod >= 0 && mod <= 49) return 1;
        if (strstr(sym, "chacha") || strstr(sym, "poly1305") || strstr(sym, "aes256") ||
            strstr(sym, "ghash") || strstr(sym, "bitslice") || strstr(sym, "hkdf") ||
            strstr(sym, "hmac") || strstr(sym, "deriveTraffic") || strstr(sym, "ctEqual") ||
            strstr(sym, "constantTime") || strstr(sym, "zeroize")) return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *label = "stdin";
    const char *mode = "all";
    const char *exact_sym = NULL;
    const char *path = NULL;
    int min_funcs = 0;

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--label=", 8) == 0) label = argv[i] + 8;
        else if (strncmp(argv[i], "--mode=", 7) == 0) mode = argv[i] + 7;
        else if (strncmp(argv[i], "--sym=", 6) == 0) exact_sym = argv[i] + 6;
        else if (strncmp(argv[i], "--min-funcs=", 12) == 0) min_funcs = atoi(argv[i] + 12);
        else if (path == NULL) path = argv[i];
        else {
            fprintf(stderr, "Usage: %s [--label=NAME] [--mode=crypto|all|synthetic] [--sym=SYM] [--min-funcs=N] [disasm_file]\n", argv[0]);
            return 2;
        }
    }

    FILE *fp = path ? fopen(path, "r") : stdin;
    if (!fp) { perror("fopen"); return 2; }

    char line[MAX_LINE];
    Func cur;
    memset(&cur, 0, sizeof(cur));
    int in_target_func = 0;

    int funcs_scanned = 0;
    int total_mem_ops = 0;
    int total_phg_ops = 0;
    int total_loads = 0;
    int total_stores = 0;

    while (fgets(line, sizeof(line), fp)) {
        char hname[MAX_SYM];
        if (parse_func_header(line, hname, sizeof(hname))) {
            if (in_target_func && cur.count > 0) {
                funcs_scanned++;
                if (analyze_func(&cur, &total_mem_ops, &total_phg_ops, &total_loads, &total_stores) != 0) {
                    fprintf(stderr, "OOM analyzing %s\n", cur.name);
                    free(cur.insns);
                    if (path) fclose(fp);
                    return 2;
                }
            }
            cur.count = 0;
            strncpy(cur.name, hname, sizeof(cur.name) - 1);
            cur.name[sizeof(cur.name) - 1] = '\0';
            in_target_func = sym_matches_filter(cur.name, mode, exact_sym);
            continue;
        }
        if (!in_target_func) continue;
        Insn in;
        if (parse_insn_line(line, &in)) {
            if (cur.count >= MAX_INSNS) continue;
            if (cur.count == cur.cap) {
                int ncap = cur.cap ? cur.cap * 2 : 128;
                Insn *ni = (Insn *)realloc(cur.insns, (size_t)ncap * sizeof(Insn));
                if (!ni) {
                    fprintf(stderr, "OOM reading %s\n", cur.name);
                    free(cur.insns);
                    if (path) fclose(fp);
                    return 2;
                }
                cur.insns = ni;
                cur.cap = ncap;
            }
            cur.insns[cur.count++] = in;
        }
    }
    if (in_target_func && cur.count > 0) {
        funcs_scanned++;
        if (analyze_func(&cur, &total_mem_ops, &total_phg_ops, &total_loads, &total_stores) != 0) {
            fprintf(stderr, "OOM analyzing %s\n", cur.name);
            free(cur.insns);
            if (path) fclose(fp);
            return 2;
        }
    }

    free(cur.insns);
    if (path) fclose(fp);

    printf("ELF_TAINT_AUDIT_SUMMARY elf=%s funcs_scanned=%d mem_ops=%d phg_table_ops=%d tainted_loads=%d tainted_stores=%d\n",
           label, funcs_scanned, total_mem_ops, total_phg_ops, total_loads, total_stores);
    if (funcs_scanned < min_funcs) {
        fprintf(stderr, "FAIL: incomplete analysis for %s (funcs_scanned=%d < min_funcs=%d)\n",
                label, funcs_scanned, min_funcs);
        return 2;
    }
    return (total_loads == 0) ? 0 : 1;
}
