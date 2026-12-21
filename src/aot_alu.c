/* Integer execution for decoded x86-64 instructions. */
#include "aot_alu.h"
#include <stdatomic.h>
#include <string.h>

enum {
    CF = 1, PF = 4, AF = 16, ZF = 64, SF = 128, DF = 1024, OF = 2048,
    STATUS = CF | PF | AF | ZF | SF | OF
};

int bb_aot_condition(unsigned id, uint64_t flags) {
    const int c = !!(flags & CF), z = !!(flags & ZF), s = !!(flags & SF);
    const int p = !!(flags & PF), o = !!(flags & OF);
#define WHEN(cc, test) case X86_INS_J##cc: case X86_INS_CMOV##cc: case X86_INS_SET##cc: return (test)
    switch (id) {
        WHEN(O, o);         WHEN(NO, !o);
        WHEN(B, c);         WHEN(AE, !c);
        WHEN(E, z);         WHEN(NE, !z);
        WHEN(BE, c || z);   WHEN(A, !c && !z);
        WHEN(S, s);         WHEN(NS, !s);
        WHEN(P, p);         WHEN(NP, !p);
        WHEN(L, s != o);    WHEN(GE, s == o);
        WHEN(LE, z || s != o); WHEN(G, !z && s == o);
        default: return -1;
    }
#undef WHEN
}

static uint64_t mask_for(unsigned bits) { return UINT64_MAX >> (64 - bits); }
static uint64_t sign_bit(unsigned bits) { return UINT64_C(1) << (bits - 1); }

static int64_t signed_value(uint64_t value, unsigned bits) {
    const uint64_t sign = sign_bit(bits);
    return (int64_t)(((value & mask_for(bits)) ^ sign) - sign);
}

static uint64_t read_op(const BbAotCpu *cpu, const cs_x86_op *op, const unsigned char *mem) {
    if (op->type == X86_OP_REG) return bb_aot_get(cpu, op->reg);
    if (op->type == X86_OP_IMM) return (uint64_t)op->imm;
    uint64_t value = 0;
    memcpy(&value, mem, op->size);
    return value;
}

static void write_op(BbAotCpu *cpu, const cs_x86_op *op, unsigned char *mem, uint64_t value) {
    if (op->type == X86_OP_REG) bb_aot_set(cpu, op->reg, value);
    else memcpy(mem, &value, op->size);
}

static void flags(BbAotCpu *cpu, unsigned mask, unsigned value) {
    cpu->state.rflags = (cpu->state.rflags & ~(uint64_t)mask) | (value & mask);
}

static unsigned result_flags(uint64_t result, unsigned bits) {
    return (result & sign_bit(bits) ? SF : 0) | (result ? 0 : ZF) |
           (__builtin_parity((unsigned char)result) ? 0 : PF);
}

static uint64_t arithmetic(BbAotCpu *cpu, unsigned bits, uint64_t a, uint64_t b,
                           unsigned carry, int subtract, unsigned changed) {
    const uint64_t mask = mask_for(bits);
    const uint64_t result = (subtract ? a - b - carry : a + b + carry) & mask;
    const int cf = subtract ? a < b || (carry && a == b) : (__uint128_t)a + b + carry > mask;
    const uint64_t overflow = (subtract ? a ^ b : ~(a ^ b)) & (a ^ result) & sign_bit(bits);
    flags(cpu, changed, result_flags(result, bits) | (cf ? CF : 0) | (overflow ? OF : 0) |
          ((a ^ b ^ result) & AF));
    return result;
}

void bb_aot_compare(BbAotCpu *cpu, unsigned bits, uint64_t a, uint64_t b) {
    const uint64_t mask = mask_for(bits);
    arithmetic(cpu, bits, a & mask, b & mask, 0, 1, STATUS);
}

/* Byte products and quotients share AX. Wider pairs use DX:AX, EDX:EAX
 * or RDX:RAX, including x86's zero extension on 32-bit writes. */
static void write_pair(BbAotCpu *cpu, unsigned bits, uint64_t low, uint64_t high) {
    if (bits == 8) {
        bb_aot_set(cpu, X86_REG_AX, (low & 255) | ((high & 255) << 8));
    } else {
        bb_aot_set(cpu, bits == 16 ? X86_REG_AX : bits == 32 ? X86_REG_EAX : X86_REG_RAX, low);
        bb_aot_set(cpu, bits == 16 ? X86_REG_DX : bits == 32 ? X86_REG_EDX : X86_REG_RDX, high);
    }
}

static BbStep divide(BbAotCpu *cpu, unsigned bits, uint64_t divisor, int is_signed) {
    if (!divisor) return BB_STEP_EXCEPTION;
    const uint64_t mask = mask_for(bits), sign = sign_bit(bits);
    const __uint128_t wide_mask = ((__uint128_t)mask << bits) | mask;
    __uint128_t dividend = bits == 8 ? cpu->state.gpr[0] & 65535 :
        ((__uint128_t)(cpu->state.gpr[2] & mask) << bits) | (cpu->state.gpr[0] & mask);
    /* Divide magnitudes to avoid signed overflow for INT128_MIN / -1. */
    const int neg_a = is_signed && (dividend & ((__uint128_t)sign << bits));
    const int neg_b = is_signed && (divisor & sign);
    if (neg_a) dividend = -dividend & wide_mask;
    if (neg_b) divisor = -divisor & mask;
    const __uint128_t q = dividend / divisor;
    const uint64_t limit = is_signed ? (neg_a != neg_b ? sign : sign - 1) : mask;
    if (q > limit) return BB_STEP_EXCEPTION;
    const uint64_t r = dividend % divisor;
    write_pair(cpu, bits, neg_a != neg_b ? -(uint64_t)q : (uint64_t)q, neg_a ? -r : r);
    return BB_STEP_OK;
}

static uint64_t rotate(BbAotCpu *cpu, unsigned id, unsigned bits, uint64_t value, unsigned count) {
    if (!count) return value;
    const int right = id == X86_INS_ROR || id == X86_INS_RCR || id == X86_INS_RORX;
    const int through = id == X86_INS_RCL || id == X86_INS_RCR;
    const unsigned width = bits + through, amount = count % width;
    if (through && !amount) return value;
    __uint128_t wide = value;
    if (through) wide |= (__uint128_t)(cpu->state.rflags & CF) << bits;
    wide = right ? (wide >> amount) | (wide << (width - amount))
                 : (wide << amount) | (wide >> (width - amount));
    const uint64_t result = (uint64_t)wide & mask_for(bits);
    if (id != X86_INS_RORX) {
        const unsigned sign = result >> (bits - 1);
        const unsigned carry = through ? (wide >> bits) & 1 : right ? sign : result & 1;
        const unsigned overflow = sign ^ (right ? (result >> (bits - 2)) & 1 : carry);
        flags(cpu, CF | (count == 1 ? OF : 0), carry | (overflow ? OF : 0));
    }
    return result;
}

static uint64_t shift(BbAotCpu *cpu, unsigned id, unsigned bits, uint64_t a, uint64_t b, unsigned count) {
    if (!count) return a;
    const uint64_t mask = mask_for(bits), sign = sign_bit(bits);
    const int left = id == X86_INS_SHL || id == X86_INS_SAL || id == X86_INS_SHLD;
    const int arithmetic_right = id == X86_INS_SAR;
    const int pair = id == X86_INS_SHLD || id == X86_INS_SHRD;
    /* A 16-bit double shift with count > 16 has undefined results. */
    if (pair && count > bits) {
        const uint64_t old = a;
        a = b;
        b = old;
        count -= bits;
    }
    uint64_t result;
    unsigned carry;
    if (left) {
        result = a << count;
        if (pair) result |= b >> (bits - count);
        carry = count <= bits && ((a >> (bits - count)) & 1);
    } else {
        result = arithmetic_right ? (uint64_t)(signed_value(a, bits) >> count) : a >> count;
        if (pair) result |= b << (bits - count);
        carry = count > bits && arithmetic_right ? !!(a & sign) : (a >> (count - 1)) & 1;
    }
    result &= mask;
    flags(cpu, SF | PF | ZF | CF | (count == 1 ? OF : 0),
          result_flags(result, bits) | carry | (((a ^ result) & sign) ? OF : 0));
    return result;
}

static BbStep compare_pair(BbAotCpu *cpu, unsigned char *mem, unsigned bytes) {
    if (!mem || (bytes == 16 && ((uintptr_t)mem & 15))) return BB_STEP_EXCEPTION;
    const unsigned bits = bytes * 4;
    const uint64_t mask = mask_for(bits);
    __uint128_t old = 0;
    memcpy(&old, mem, bytes);
    const __uint128_t expected = ((__uint128_t)(cpu->state.gpr[2] & mask) << bits) |
                                 (cpu->state.gpr[0] & mask);
    flags(cpu, ZF, old == expected ? ZF : 0);
    if (old == expected) {
        const __uint128_t desired = ((__uint128_t)(cpu->state.gpr[1] & mask) << bits) |
                                     (cpu->state.gpr[3] & mask);
        memcpy(mem, &desired, bytes);
    } else write_pair(cpu, bits, old & mask, (uint64_t)(old >> bits));
    return BB_STEP_OK;
}

static BbStep integer_op(BbAotCpu *cpu, unsigned id, const cs_x86 *x, unsigned char *mem) {
    const cs_x86_op *op = x->operands;
    const uint64_t old_flags = cpu->state.rflags;
    const uint64_t ax = cpu->state.gpr[0];
    switch (id) {
    case X86_INS_CLC: flags(cpu, CF, 0); return BB_STEP_OK;
    case X86_INS_STC: flags(cpu, CF, CF); return BB_STEP_OK;
    case X86_INS_CMC: flags(cpu, CF, ~old_flags); return BB_STEP_OK;
    case X86_INS_CLD: flags(cpu, DF, 0); return BB_STEP_OK;
    case X86_INS_STD: flags(cpu, DF, DF); return BB_STEP_OK;
    case X86_INS_LAHF: bb_aot_set(cpu, X86_REG_AH, (old_flags & 0xd5) | 2); return BB_STEP_OK;
    case X86_INS_SAHF: flags(cpu, 0xd5, ax >> 8); return BB_STEP_OK;
    case X86_INS_CBW: bb_aot_set(cpu, X86_REG_AX, signed_value(ax, 8)); return BB_STEP_OK;
    case X86_INS_CWDE: bb_aot_set(cpu, X86_REG_EAX, signed_value(ax, 16)); return BB_STEP_OK;
    case X86_INS_CDQE: bb_aot_set(cpu, X86_REG_RAX, signed_value(ax, 32)); return BB_STEP_OK;
    case X86_INS_CWD: bb_aot_set(cpu, X86_REG_DX, signed_value(ax, 16) >> 15); return BB_STEP_OK;
    case X86_INS_CDQ: bb_aot_set(cpu, X86_REG_EDX, signed_value(ax, 32) >> 31); return BB_STEP_OK;
    case X86_INS_CQO: bb_aot_set(cpu, X86_REG_RDX, -(ax >> 63)); return BB_STEP_OK;
    case X86_INS_CMPXCHG8B: return compare_pair(cpu, mem, 8);
    case X86_INS_CMPXCHG16B: return compare_pair(cpu, mem, 16);
    }
    if (!x->op_count || x->op_count > 3 || op->type == X86_OP_IMM) return BB_STEP_INVALID;
    for (unsigned i = 0; i < x->op_count; ++i) {
        /* Capstone 5 reports a zero size for the implicit 1 in RCL [mem].
         * Immediates are already decoded and are masked to the destination. */
        if (op[i].type == X86_OP_IMM) continue;
        const unsigned size = op[i].size;
        if ((size != 1 && size != 2 && size != 4 && size != 8) ||
            (op[i].type != X86_OP_REG && (op[i].type != X86_OP_MEM || !mem)))
            return BB_STEP_INVALID;
    }
    const unsigned bits = op->size * 8;
    const uint64_t mask = mask_for(bits);
    const int condition = bb_aot_condition(id, old_flags);
    if (condition >= 0) {
        /* SETcc has a write-only operand. A false 32-bit CMOV still clears
         * the upper half of the destination register. */
        if (x->op_count == 1 && bits == 8) write_op(cpu, op, mem, condition);
        else if (x->op_count == 2 && op->type == X86_OP_REG)
            write_op(cpu, op, mem, read_op(cpu, &op[condition], mem));
        else return BB_STEP_INVALID;
        return BB_STEP_OK;
    }
    const uint64_t a = read_op(cpu, op, mem) & mask;
    const uint64_t b = x->op_count >= 2 ? read_op(cpu, op + 1, mem) & mask : 0;
    const uint64_t c = x->op_count >= 3 ? read_op(cpu, op + 2, mem) & mask : 0;
    const unsigned count_mask = bits == 64 ? 63 : 31;
    uint64_t result;
    switch (id) {
    case X86_INS_ADD: case X86_INS_ADC: case X86_INS_XADD:
        result = arithmetic(cpu, bits, a, b, id == X86_INS_ADC && (old_flags & CF), 0, STATUS);
        if (id == X86_INS_XADD) write_op(cpu, op + 1, mem, a);
        break;
    case X86_INS_ADCX: case X86_INS_ADOX: {
        const unsigned bit = id == X86_INS_ADCX ? CF : OF;
        const __uint128_t sum = (__uint128_t)a + b + !!(old_flags & bit);
        result = (uint64_t)sum;
        flags(cpu, bit, sum > mask ? bit : 0);
        break;
    }
    case X86_INS_SUB: case X86_INS_SBB: case X86_INS_CMP:
        result = arithmetic(cpu, bits, a, b, id == X86_INS_SBB && (old_flags & CF), 1, STATUS);
        if (id == X86_INS_CMP) return BB_STEP_OK;
        break;
    case X86_INS_INC: case X86_INS_DEC:
        result = arithmetic(cpu, bits, a, 1, 0, id == X86_INS_DEC, STATUS & ~CF);
        break;
    case X86_INS_NEG: result = arithmetic(cpu, bits, 0, a, 0, 1, STATUS); break;
    case X86_INS_NOT: result = ~a; break;
    case X86_INS_XCHG:
        write_op(cpu, op + 1, mem, a);
        result = b;
        break;
    case X86_INS_CMPXCHG:
        if (arithmetic(cpu, bits, ax & mask, a, 0, 1, STATUS)) {
            bb_aot_set(cpu, bits == 8 ? X86_REG_AL : bits == 16 ? X86_REG_AX :
                       bits == 32 ? X86_REG_EAX : X86_REG_RAX, a);
            return BB_STEP_OK;
        }
        result = b;
        break;
    case X86_INS_XOR: case X86_INS_OR: case X86_INS_AND: case X86_INS_TEST:
        result = id == X86_INS_XOR ? a ^ b : id == X86_INS_OR ? a | b : a & b;
        flags(cpu, STATUS & ~AF, result_flags(result, bits));
        if (id == X86_INS_TEST) return BB_STEP_OK;
        break;
    case X86_INS_SHL: case X86_INS_SAL: case X86_INS_SHR: case X86_INS_SAR:
        result = shift(cpu, id, bits, a, 0, b & count_mask);
        break;
    case X86_INS_SHLD: case X86_INS_SHRD:
        result = shift(cpu, id, bits, a, b, c & count_mask);
        break;
    case X86_INS_ROL: case X86_INS_ROR: case X86_INS_RCL: case X86_INS_RCR:
        result = rotate(cpu, id, bits, a, b & count_mask);
        break;
    case X86_INS_MUL: case X86_INS_IMUL: {
        const uint64_t lhs = x->op_count == 1 ? ax & mask : x->op_count == 2 ? a : b;
        const uint64_t rhs = x->op_count == 1 ? a : x->op_count == 2 ? b : c;
        const int is_signed = id == X86_INS_IMUL;
        const __uint128_t product = is_signed ?
            (__uint128_t)((__int128)signed_value(lhs, bits) * signed_value(rhs, bits)) : (__uint128_t)lhs * rhs;
        result = (uint64_t)product & mask;
        const int overflow = is_signed ? product != (__uint128_t)signed_value(result, bits) : product > mask;
        flags(cpu, CF | OF, overflow ? CF | OF : 0);
        if (x->op_count == 1) {
            write_pair(cpu, bits, result, (uint64_t)(product >> bits));
            return BB_STEP_OK;
        }
        break;
    }
    case X86_INS_DIV: case X86_INS_IDIV:
        return divide(cpu, bits, a, id == X86_INS_IDIV);
    case X86_INS_BSWAP:
        if (bits != 32 && bits != 64) return BB_STEP_INVALID;
        result = bits == 64 ? __builtin_bswap64(a) : __builtin_bswap32((uint32_t)a);
        break;
    case X86_INS_BT: case X86_INS_BTC: case X86_INS_BTR: case X86_INS_BTS: {
        const uint64_t bit = UINT64_C(1) << (b & (bits - 1));
        flags(cpu, CF, a & bit ? CF : 0);
        if (id == X86_INS_BT) return BB_STEP_OK;
        result = id == X86_INS_BTC ? a ^ bit : id == X86_INS_BTS ? a | bit : a & ~bit;
        break;
    }
    case X86_INS_BSF: case X86_INS_BSR:
        flags(cpu, ZF, b ? 0 : ZF);
        if (!b) return BB_STEP_OK;
        result = id == X86_INS_BSF ? __builtin_ctzll(b) : 63 - __builtin_clzll(b);
        break;
    case X86_INS_POPCNT:
        result = __builtin_popcountll(b);
        flags(cpu, STATUS, b ? 0 : ZF);
        break;
    case X86_INS_TZCNT: case X86_INS_LZCNT:
        result = !b ? bits : id == X86_INS_TZCNT ? (unsigned)__builtin_ctzll(b) :
                 (unsigned)__builtin_clzll(b) - (64 - bits);
        flags(cpu, CF | ZF, (b ? 0 : CF) | (result ? 0 : ZF));
        break;
    case X86_INS_SHLX: result = b << (c & count_mask); break;
    case X86_INS_SHRX: result = b >> (c & count_mask); break;
    case X86_INS_SARX: result = signed_value(b, bits) >> (c & count_mask); break;
    case X86_INS_RORX: result = rotate(cpu, id, bits, b, c & count_mask); break;
    case X86_INS_MULX: {
        const __uint128_t product = (__uint128_t)(cpu->state.gpr[2] & mask) * c;
        write_op(cpu, op + 1, mem, (uint64_t)product & mask);
        result = (uint64_t)(product >> bits);
        break;
    }
    case X86_INS_ANDN:
        result = ~b & c;
        flags(cpu, CF | OF | SF | ZF, result_flags(result, bits));
        break;
    case X86_INS_BLSI: case X86_INS_BLSR: case X86_INS_BLSMSK:
        result = (id == X86_INS_BLSI ? b & -b : id == X86_INS_BLSR ? b & (b - 1) : b ^ (b - 1)) & mask;
        flags(cpu, CF | OF | SF | ZF, result_flags(result, bits) | (id == X86_INS_BLSI ? !!b : !b));
        break;
    case X86_INS_BEXTR: {
        const unsigned start = c & 255, length = (c >> 8) & 255;
        result = start < bits && length ? (b >> start) & mask_for(length < bits ? length : bits) : 0;
        flags(cpu, CF | OF | ZF, result ? 0 : ZF);
        break;
    }
    case X86_INS_BZHI: {
        const unsigned index = c & 255;
        result = index >= bits ? b : b & ((UINT64_C(1) << index) - 1);
        flags(cpu, CF | OF | SF | ZF, result_flags(result, bits) | (index >= bits));
        break;
    }
    case X86_INS_PEXT: case X86_INS_PDEP: {
        result = 0;
        uint64_t packed = 1;
        for (uint64_t set = c; set; set &= set - 1, packed <<= 1) {
            const uint64_t bit = set & -set;
            if (id == X86_INS_PEXT) { if (b & bit) result |= packed; }
            else if (b & packed) result |= bit;
        }
        break;
    }
    default: return BB_STEP_INVALID;
    }
    write_op(cpu, op, mem, result & mask);
    return BB_STEP_OK;
}

BbStep bb_aot_alu(BbAotCpu *cpu, unsigned id, const cs_x86 *x, unsigned char *mem) {
    /* The guest execution gate serializes these read/modify/write operations.
     * LOCK and memory XCHG additionally order accesses to shared mappings. */
    const int locked = x->prefix[0] == X86_PREFIX_LOCK || (id == X86_INS_XCHG && mem);
    if (locked) atomic_thread_fence(memory_order_seq_cst);
    const BbStep status = integer_op(cpu, id, x, mem);
    if (locked) atomic_thread_fence(memory_order_seq_cst);
    return status;
}
