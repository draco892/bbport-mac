/* Checked guest instructions outside the LLVM entry registry. Code is data:
 * Capstone decodes it and bounded native handlers update the guest state. */
#include "aot_cpu.h"
#include "aot_alu.h"
#include "arm64_counter.h"
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

typedef struct {
    uint64_t address;
    cs_x86 x;
    unsigned id;
    uint8_t bytes[15], size, vex;
} Decoded;

enum { CACHE_SIZE = 65536 };
struct BbDecoder {
    csh handle;
    cs_insn *insn;
    Decoded cache[CACHE_SIZE];
};

BbDecoder *bb_decoder_create(void) {
    BbDecoder *d = calloc(1, sizeof *d);
    if (!d) return NULL;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &d->handle) ||
        cs_option(d->handle, CS_OPT_DETAIL, CS_OPT_ON) || !(d->insn = cs_malloc(d->handle))) {
        bb_decoder_destroy(d);
        return NULL;
    }
    return d;
}

void bb_decoder_destroy(BbDecoder *d) {
    if (!d) return;
    if (d->insn) cs_free(d->insn, 1);
    if (d->handle) cs_close(&d->handle);
    free(d);
}

const char *bb_step_error(BbStep result) {
    static const char *const names[] = {"success", "guest read fault", "guest write fault",
        "unmapped guest code", "unsupported instruction", "guest exception", "execution limit"};
    return (unsigned)result < sizeof names / sizeof *names ? names[result] : "execution error";
}

typedef struct { uint8_t index, width, shift; } Register;
#define GPR(index, q, d, w, b) [X86_REG_##q]={index,64,0}, [X86_REG_##d]={index,32,0}, \
    [X86_REG_##w]={index,16,0}, [X86_REG_##b]={index,8,0}
static const Register registers[X86_REG_ENDING] = {
    GPR(0,RAX,EAX,AX,AL), GPR(1,RCX,ECX,CX,CL), GPR(2,RDX,EDX,DX,DL), GPR(3,RBX,EBX,BX,BL),
    GPR(4,RSP,ESP,SP,SPL), GPR(5,RBP,EBP,BP,BPL), GPR(6,RSI,ESI,SI,SIL), GPR(7,RDI,EDI,DI,DIL),
    GPR(8,R8,R8D,R8W,R8B), GPR(9,R9,R9D,R9W,R9B), GPR(10,R10,R10D,R10W,R10B),
    GPR(11,R11,R11D,R11W,R11B), GPR(12,R12,R12D,R12W,R12B), GPR(13,R13,R13D,R13W,R13B),
    GPR(14,R14,R14D,R14W,R14B), GPR(15,R15,R15D,R15W,R15B),
    [X86_REG_AH]={0,8,8}, [X86_REG_CH]={1,8,8}, [X86_REG_DH]={2,8,8}, [X86_REG_BH]={3,8,8},
};
#undef GPR

uint64_t bb_aot_get(const BbAotCpu *cpu, x86_reg reg) {
    if ((unsigned)reg >= X86_REG_ENDING || !registers[reg].width) return 0;
    const Register r = registers[reg];
    return (cpu->state.gpr[r.index] >> r.shift) & (UINT64_MAX >> (64 - r.width));
}

void bb_aot_set(BbAotCpu *cpu, x86_reg reg, uint64_t value) {
    if ((unsigned)reg >= X86_REG_ENDING || !registers[reg].width) return;
    const Register r = registers[reg];
    uint64_t *slot = cpu->state.gpr + r.index;
    const uint64_t mask = (UINT64_MAX >> (64 - r.width)) << r.shift;
    *slot = (r.width < 32 ? *slot & ~mask : 0) | ((value << r.shift) & mask);
}

static uint64_t operand(const BbAotCpu *cpu, const cs_x86_op *op, const unsigned char *mem) {
    if (op->type == X86_OP_IMM) return (uint64_t)op->imm;
    if (op->type == X86_OP_REG) return bb_aot_get(cpu, op->reg);
    uint64_t value = 0;
    if (mem && op->size <= 8) memcpy(&value, mem, op->size);
    return value;
}

static BbStep fault(BbAotCpu *cpu, uint64_t address, int size, int access) {
    cpu->fault_address = address;
    cpu->fault_size = size;
    return access & CS_AC_WRITE ? BB_STEP_WRITE : BB_STEP_READ;
}

static uint64_t address_of(const BbAotCpu *cpu, const cs_x86 *x, x86_op_mem m, uint64_t next, int lea) {
    uint64_t addr = m.base == X86_REG_RIP || m.base == X86_REG_EIP ? next : bb_aot_get(cpu, m.base);
    addr += (uint64_t)m.disp + bb_aot_get(cpu, m.index) * m.scale;
    if (x->addr_size == 4) addr = (uint32_t)addr;
    if (!lea && (m.segment == X86_REG_FS || m.segment == X86_REG_GS)) addr += cpu->tls;
    return addr;
}

/* Batch forward REP STOS up to the caller's next scheduling or budget
 * boundary. A failed span goes back to single stepping so the first bad
 * element faults only after the valid prefix has executed. */
uint64_t bb_aot_batch_stos(BbAotCpu *cpu, const unsigned char *code, size_t available,
                           BbAotSpan span, void *ctx, uint64_t max_steps) {
    if (available < 2 || code[0] != 0xf3 || (cpu->state.rflags & 0x400)) return 0;
    unsigned width, length = 2;
    if (code[1] == 0xaa) width = 1;
    else if (code[1] == 0xab) width = 4;
    else if (available >= 3 && code[2] == 0xab && (code[1] == 0x66 || code[1] == 0x48)) {
        width = code[1] == 0x66 ? 2 : 8;
        length = 3;
    } else return 0;

    uint64_t *g = cpu->state.gpr;
    const uint64_t count = g[1] < max_steps ? g[1] : max_steps;
    if (!count || count > (UINT64_MAX - g[7]) / width) return 0;
    const uint64_t bytes = count * width;
    /* A store covering this instruction could change the next iteration. */
    if (cpu->state.rip - g[7] < bytes || g[7] - cpu->state.rip < length) return 0;
    unsigned char *dst = span(ctx, g[7], bytes, CS_AC_WRITE);
    if (!dst || (uintptr_t)code - (uintptr_t)dst < bytes ||
        (uintptr_t)dst - (uintptr_t)code < length) return 0;

    const uint64_t value = g[0];
    if (width == 1 || value == UINT64_C(0x0101010101010101) * (uint8_t)value) {
        memset(dst, (uint8_t)value, bytes);
    } else {
        for (uint64_t offset = 0; offset < bytes; offset += width)
            memcpy(dst + offset, &value, width);
    }
    g[7] += bytes;
    g[1] -= count;
    if (!g[1]) cpu->state.rip += length;
    return count;
}

/* The linked libc compares individual bytes until RDI is aligned. Only when
 * RSI is then also aligned does it read entire words. Reproduce its actual
 * reads and branch costs, committing registers only if the whole body fits. */
uint64_t bb_aot_strcmp_body(BbAotCpu *cpu, BbAotSpan span, void *ctx, uint64_t max_steps) {
    const uint64_t ones = UINT64_C(0x0101010101010101), high = UINT64_C(0x8080808080808080);
    uint64_t *g = cpu->state.gpr;
    uint64_t left = g[7], right = g[6], steps = 0;
    int prefix = 1, wide = 0;
    unsigned char a, b;
    for (;;) {
        if (prefix) steps += 2; /* TEST DIL, JE */
        if (prefix && !(left & 7)) {
            prefix = 0;
            steps += 2; /* TEST SIL, JNE */
            wide = !(right & 7);
            if (wide) steps += 4; /* set R8/R9 and bias both pointers */
            while (wide) {
                steps += 6; /* two loads and pointer increments, CMP, JNE */
                if (steps > max_steps) return 0;
                uint64_t x, y;
                const unsigned char *p = span(ctx, left, 8, CS_AC_READ);
                if (!p) return 0;
                memcpy(&x, p, 8);
                p = span(ctx, right, 8, CS_AC_READ);
                if (!p) return 0;
                memcpy(&y, p, 8);
                if (x != y) break;
                steps += 5; /* SUB, NOT, AND, TEST, JE */
                if ((x - ones) & ~x & high) {
                    ++steps; /* NOP before the byte loop */
                    break;
                }
                left += 8;
                right += 8;
            }
        }
        /* Once the word loop exits, both a mismatch and a potential NUL
         * restart byte comparisons at the beginning of that word. */
        steps += 6; /* two loads and pointer increments, TEST AL, JE */
        if (steps > max_steps) return 0;
        const unsigned char *p = span(ctx, left, 1, CS_AC_READ);
        if (!p) return 0;
        a = *p;
        p = span(ctx, right, 1, CS_AC_READ);
        if (!p) return 0;
        b = *p;
        ++left;
        ++right;
        if (!a) break;
        steps += 2; /* CMP DL,AL and JE */
        if (a != b) {
            if (prefix) ++steps; /* JMP from the alignment loop */
            break;
        }
    }
    steps += 3; /* MOVZX RAX,AL; MOVZX RDX,DL; SUB RAX,RDX */
    if (steps > max_steps) return 0;
    if (wide) {
        g[8] = ones;
        g[9] = high;
    }
    g[7] = left;
    g[6] = right;
    g[0] = (uint64_t)a - b;
    g[2] = b;
    bb_aot_compare(cpu, 64, a, b);
    cpu->state.rip += 0x7d;
    return steps;
}

/* One element per step lets REP obey the same deadline and instruction
 * budget as a guest loop. Validate both spans before committing anything. */
static BbStep string_step(BbAotCpu *cpu, const cs_x86 *x, uint64_t next, BbAotSpan span, void *ctx) {
    const unsigned kind = x->opcode[0] & ~1u;
    const int source = kind == 0xa4 || kind == 0xa6 || kind == 0xac;
    const int compare = kind == 0xa6 || kind == 0xae;
    const int repeat = x->prefix[0] == X86_PREFIX_REP || x->prefix[0] == X86_PREFIX_REPNE;
    const unsigned size = x->operands[0].size;
    uint64_t *g = cpu->state.gpr;
    if (!size || size > 8 || x->addr_size != 8 || x->prefix[1]) return BB_STEP_INVALID;
    if (!repeat || g[1]) {
        uint64_t value = 0;
        if (source) {
            unsigned char *src = span(ctx, g[6], size, CS_AC_READ);
            if (!src) return fault(cpu, g[6], size, CS_AC_READ);
            memcpy(&value, src, size);
        } else value = g[0] & (UINT64_MAX >> (64 - size * 8));
        if (kind == 0xac) {
            bb_aot_set(cpu, x->operands[0].reg, value);
        } else {
            const int access = compare ? CS_AC_READ : CS_AC_WRITE;
            unsigned char *dst = span(ctx, g[7], size, access);
            if (!dst) return fault(cpu, g[7], size, access);
            if (compare) {
                uint64_t rhs = 0;
                memcpy(&rhs, dst, size);
                bb_aot_compare(cpu, size * 8, value, rhs);
            } else memcpy(dst, &value, size);
        }
        const uint64_t delta = (cpu->state.rflags & 0x400) ? -(uint64_t)size : size;
        if (kind != 0xac) g[7] += delta;
        if (source) g[6] += delta;
        if (repeat && --g[1] && (!compare ||
                !!(cpu->state.rflags & 0x40) == (x->prefix[0] == X86_PREFIX_REP))) return BB_STEP_OK;
    }
    cpu->state.rip = next;
    return BB_STEP_OK;
}

/* Capstone's operand access metadata omits writes on some memory forms. */
static unsigned memory_access(unsigned id, unsigned index, const cs_x86 *x) {
    if (id == X86_INS_CMPXCHG || id == X86_INS_CMPXCHG8B || id == X86_INS_CMPXCHG16B ||
        id == X86_INS_XADD || id == X86_INS_XCHG || id == X86_INS_BTS ||
        id == X86_INS_BTR || id == X86_INS_BTC) return 3;
    if (index) return 1;
    if (id == X86_INS_ROL || id == X86_INS_ROR || id == X86_INS_RCL || id == X86_INS_RCR) return 3;
    if (id == X86_INS_MOV || id == X86_INS_MOVABS || id == X86_INS_MOVNTI || id == X86_INS_MOVBE || id == X86_INS_POP ||
        (id >= X86_INS_SETAE && id <= X86_INS_SETS && bb_aot_condition(id, 0) >= 0) ||
        id == X86_INS_FST || id == X86_INS_FSTP || id == X86_INS_FNSTCW || id == X86_INS_STMXCSR ||
        id == X86_INS_VSTMXCSR || (x->op_count > 1 && x->operands[1].type == X86_OP_REG &&
        x->operands[1].reg >= X86_REG_XMM0 && x->operands[1].reg <= X86_REG_YMM31)) return 2;
    return x->operands[index].access ? x->operands[index].access : 1;
}

static int scalar_register(x86_reg reg) {
    return (unsigned)reg < X86_REG_ENDING && registers[reg].width;
}

uint64_t bb_aot_read_tsc(void) { return bb_arm64_counter(); }
uint64_t bb_aot_tsc_frequency(void) { return bb_arm64_counter_frequency(); }

/* Capstone 5's iterator can add the comparison predicate to the instruction
 * ID, colliding with unrelated instructions. Identify 0F C2 by its encoding
 * and cache the actual operand form independently of the predicate. */
static void normalize_comparison(Decoded *ins) {
    cs_x86 *x = &ins->x;
    const unsigned modrm = x->encoding.modrm_offset;
    if (modrm < 2 || modrm >= ins->size - 1u || ins->bytes[modrm - 1] != 0xc2) return;
    if (ins->vex) {
        if (x->opcode[0] == 0xc4 && (x->opcode[1] & 31) != 1) return;
        static const unsigned forms[] = {X86_INS_VCMPPS, X86_INS_VCMPPD, X86_INS_VCMPSS, X86_INS_VCMPSD};
        ins->id = forms[x->opcode[x->opcode[0] == 0xc4 ? 2 : 1] & 3];
    } else {
        if (x->opcode[0] != 0x0f || x->opcode[1] != 0xc2) return;
        ins->id = X86_INS_CMPPS;
        for (unsigned i = 0; i < modrm - 2; ++i) {
            if (ins->bytes[i] == 0x66) ins->id = X86_INS_CMPPD;
            if (ins->bytes[i] == 0xf3) ins->id = X86_INS_CMPSS;
            if (ins->bytes[i] == 0xf2) ins->id = X86_INS_CMPSD;
        }
    }
    x->avx_cc = 1 + (ins->bytes[ins->size - 1] & (ins->vex ? 31 : 7));
}

BbStep bb_aot_step(BbDecoder *d, BbAotCpu *cpu, const unsigned char *code, size_t available,
                   BbAotSpan span, void *ctx) {
    const uint64_t pc = cpu->state.rip;
    Decoded *ins = &d->cache[((pc * UINT64_C(0x9e3779b97f4a7c15)) >> 48)];
    if (!ins->size || ins->address != pc || available < ins->size || memcmp(ins->bytes, code, ins->size)) {
        uint64_t at = pc;
        const unsigned char *p = code;
        if (!cs_disasm_iter(d->handle, &p, &available, &at, d->insn) ||
            !d->insn->size || d->insn->size > 15) return BB_STEP_INVALID;
        ins->address = pc;
        ins->id = d->insn->id;
        ins->size = d->insn->size;
        ins->x = d->insn->detail->x86;
        ins->vex = ins->x.opcode[0] == 0xc4 || ins->x.opcode[0] == 0xc5;
        memcpy(ins->bytes, code, ins->size);
        normalize_comparison(ins);
    }
    const cs_x86 *x = &ins->x;
    const cs_x86_op *op = x->operands;
    const unsigned id = ins->id;
    uint64_t next = pc + ins->size;
    uint64_t *g = cpu->state.gpr;
    unsigned char *mem = NULL;
    int vector = (x->opcode[0] >= 0xd8 && x->opcode[0] <= 0xdf) ||
                 id == X86_INS_STMXCSR || id == X86_INS_VSTMXCSR;
    if (id == X86_INS_NOP || id == X86_INS_PAUSE || id == X86_INS_ENDBR64 ||
        (id >= X86_INS_PREFETCH && id <= X86_INS_PREFETCHWT1)) goto done;
    if (id == X86_INS_LEA) {
        if (op[1].type != X86_OP_MEM || !scalar_register(op[0].reg)) return BB_STEP_INVALID;
        bb_aot_set(cpu, op[0].reg, address_of(cpu, x, op[1].mem, next, 1));
        goto done;
    }
    if ((x->opcode[0] >= 0xa4 && x->opcode[0] <= 0xa7) ||
        (x->opcode[0] >= 0xaa && x->opcode[0] <= 0xaf))
        return string_step(cpu, x, next, span, ctx);
    for (unsigned i = 0; i < x->op_count; ++i) {
        if (op[i].type == X86_OP_REG && !scalar_register(op[i].reg)) vector = 1;
        if (op[i].type != X86_OP_MEM) continue;
        if (mem || !op[i].size) return BB_STEP_INVALID;
        uint64_t address = address_of(cpu, x, op[i].mem, next, 0);
        if (id == X86_INS_POP && op[i].mem.base == X86_REG_RSP) address += op[0].size;
        if ((id == X86_INS_BT || id == X86_INS_BTS || id == X86_INS_BTR || id == X86_INS_BTC) &&
            op[1].type == X86_OP_REG) {
            const unsigned shift = 64 - op[1].size * 8;
            const int64_t bit = (int64_t)(bb_aot_get(cpu, op[1].reg) << shift) >> shift;
            address += (uint64_t)(bit >> 3) & -(uint64_t)op[i].size;
        }
        const unsigned access = memory_access(id, i, x);
        mem = span(ctx, address, op[i].size, access);
        if (!mem) return fault(cpu, address, op[i].size, access);
    }
    switch (id) {
    case X86_INS_MOV: case X86_INS_MOVABS: case X86_INS_MOVZX: case X86_INS_MOVSX:
    case X86_INS_MOVSXD: case X86_INS_MOVNTI: case X86_INS_MOVBE: {
        if (vector || op[0].size > 8 || op[1].size > 8 || !op[1].size) return BB_STEP_INVALID;
        uint64_t value = operand(cpu, op+1, mem);
        if (id == X86_INS_MOVBE) {
            value = __builtin_bswap64(value) >> (64 - op[1].size * 8);
        } else if (id == X86_INS_MOVSX || id == X86_INS_MOVSXD) {
            const unsigned shift = 64 - op[1].size * 8;
            value = (uint64_t)((int64_t)(value << shift) >> shift);
        }
        if (op[0].type == X86_OP_MEM) memcpy(mem, &value, op[0].size);
        else bb_aot_set(cpu, op[0].reg, value);
        break;
    }
    case X86_INS_JMP: next = operand(cpu, op, mem); break;
    case X86_INS_CALL: case X86_INS_PUSH: case X86_INS_PUSHFQ: {
        const unsigned size = id == X86_INS_PUSH && op[0].size == 2 ? 2 : 8;
        if (vector) return BB_STEP_INVALID;
        uint64_t value = id == X86_INS_PUSHFQ ? cpu->state.rflags : operand(cpu, op, mem);
        unsigned char *slot = span(ctx, g[4] - size, size, 2);
        if (!slot) return fault(cpu, g[4] - size, size, 2);
        if (id == X86_INS_CALL) {
            memcpy(slot, &next, size);
            next = value;
        } else memcpy(slot, &value, size);
        g[4] -= size;
        break;
    }
    case X86_INS_RET: case X86_INS_POP: case X86_INS_LEAVE: case X86_INS_POPFQ: {
        const unsigned size = id == X86_INS_POP && op[0].size == 2 ? 2 : 8;
        uint64_t sp = id == X86_INS_LEAVE ? g[5] : g[4];
        unsigned char *slot = span(ctx, sp, size, 1);
        if (!slot) return fault(cpu, sp, size, 1);
        uint64_t value = 0;
        memcpy(&value, slot, size);
        g[4] = sp + size;
        if (id == X86_INS_RET) {
            next = value;
            if (x->op_count) g[4] += (uint16_t)op->imm;
        } else if (id == X86_INS_LEAVE) g[5] = value;
        else if (id == X86_INS_POPFQ) cpu->state.rflags = (value & 0xcd5) | 0x202;
        else if (op->type == X86_OP_MEM) memcpy(mem, &value, size);
        else bb_aot_set(cpu, op->reg, value);
        break;
    }
    case X86_INS_LFENCE: case X86_INS_MFENCE: case X86_INS_SFENCE:
        atomic_thread_fence(memory_order_seq_cst);
        break;
    case X86_INS_CPUID: {
        /* A stable guest profile for library dispatch. Do not select optional
         * AVX/XSAVE paths based on the capabilities of the host machine. */
        const uint32_t leaf = (uint32_t)g[0];
        g[0] = g[1] = g[2] = g[3] = 0;
        if (leaf == 0) {
            g[0] = 1;
            g[3] = 0x68747541; g[2] = 0x69746e65; g[1] = 0x444d4163; /* AuthenticAMD */
        } else if (leaf == 1) {
            g[3] = (1u << 16) | (8u << 8);
            g[2] = (1u << 0) | (1u << 4) | (1u << 8) | (1u << 15) | (1u << 25) | (1u << 26);
        } else if (leaf == 0x80000000u) g[0] = 0x80000001u;
        else if (leaf == 0x80000001u) g[2] = 1u << 29;
        break;
    }
    case X86_INS_RDTSC: case X86_INS_RDTSCP: {
        const uint64_t ticks = bb_aot_read_tsc();
        g[0] = (uint32_t)ticks;
        g[2] = ticks >> 32;
        if (id == X86_INS_RDTSCP) g[1] = 0;
        break;
    }
    default:
        if (id >= X86_INS_JAE && id <= X86_INS_JS) {
            int take = bb_aot_condition(id, cpu->state.rflags);
            if (id == X86_INS_JRCXZ) take = g[1] == 0;
            if (id == X86_INS_JECXZ) take = (uint32_t)g[1] == 0;
            if (take < 0) return BB_STEP_INVALID;
            if (take) next = (uint64_t)op->imm;
        } else {
            BbStep result = vector ? BB_STEP_INVALID : bb_aot_alu(cpu, id, x, mem);
            if (result == BB_STEP_INVALID && bb_aot_vector(cpu, id, x, mem, ins->vex)) result = BB_STEP_OK;
            if (result != BB_STEP_OK) return result;
        }
    }
done:
    cpu->state.rip = next;
    return BB_STEP_OK;
}
