/* Vector operations for decoded guest instructions outside the translated registry.
 * The caller resolves the guest memory operand and validates its access width.
 * Snapshot sources before writing, including when a VEX destination aliases a source. */
#include "aot_cpu.h"
#include <math.h>
#include <string.h>

uint32_t bb_fp32(uint32_t, uint32_t, int, uint32_t *);
uint64_t bb_fp64(uint64_t, uint64_t, int, uint32_t *);
uint64_t bb_avx_compare(uint64_t, uint64_t, uint32_t, uint32_t, uint32_t *);
uint64_t bb_avx_predicate(uint64_t, uint64_t, uint32_t, uint32_t, uint32_t *);

typedef union {
    uint8_t u8[32];
    uint16_t u16[16];
    uint32_t u32[8];
    uint64_t u64[4];
    int8_t i8[32];
    int16_t i16[16];
    int32_t i32[8];
    int64_t i64[4];
    float f32[8];
    double f64[4];
} Vector;

static int vector_index(x86_reg reg) {
    if (reg >= X86_REG_XMM0 && reg <= X86_REG_XMM15) return reg - X86_REG_XMM0;
    if (reg >= X86_REG_YMM0 && reg <= X86_REG_YMM15) return reg - X86_REG_YMM0;
    return -1;
}

static int read_operand(const BbAotCpu *cpu, const cs_x86_op *op, const unsigned char *mem, Vector *v) {
    if (op->type == X86_OP_MEM) {
        if (!mem || !op->size || op->size > sizeof *v) return 0;
        memcpy(v, mem, op->size);
        return 1;
    }
    if (op->type != X86_OP_REG) return 0;
    const int reg = vector_index(op->reg);
    if (reg >= 0) {
        memcpy(v, cpu->state.xmm[reg], 16);
        if (op->size == 32) memcpy(v->u8 + 16, cpu->ymm_high[reg], 16);
    } else {
        if (op->size > 8 || (op->reg >= X86_REG_MM0 && op->reg <= X86_REG_MM7)) return 0;
        v->u64[0] = bb_aot_get(cpu, op->reg);
    }
    return 1;
}

static int write_operand(BbAotCpu *cpu, const cs_x86_op *op, unsigned char *mem, const Vector *v, int vex) {
    if (op->type == X86_OP_MEM) {
        if (!mem || !op->size || op->size > sizeof *v) return 0;
        memcpy(mem, v, op->size);
        return 1;
    }
    if (op->type != X86_OP_REG) return 0;
    const int reg = vector_index(op->reg);
    if (reg >= 0) {
        memcpy(cpu->state.xmm[reg], v, 16);
        if (op->size == 32) memcpy(cpu->ymm_high[reg], v->u8 + 16, 16);
        else if (vex) memset(cpu->ymm_high[reg], 0, 16);
    } else {
        if (op->size > 8 || (op->reg >= X86_REG_MM0 && op->reg <= X86_REG_MM7)) return 0;
        bb_aot_set(cpu, op->reg, v->u64[0]);
    }
    return 1;
}

/* Startup uses a binary64 stack and saves/restores the guest control word.
 * Extended precision and non-default arithmetic control modes are not modeled. */
static int x87(BbAotCpu *cpu, unsigned id, const cs_x86 *x, unsigned char *mem) {
    const cs_x86_op *op = x->operands;
    const unsigned depth = cpu->fp_depth;
    if (id == X86_INS_FNINIT) {
        cpu->fp_depth = 0;
        cpu->fp_control = 0x37f;
        return 1;
    }
    if (id == X86_INS_FNSTCW || id == X86_INS_FLDCW) {
        if (!mem || op->size != sizeof cpu->fp_control) return 0;
        if (id == X86_INS_FNSTCW) memcpy(mem, &cpu->fp_control, sizeof cpu->fp_control);
        else memcpy(&cpu->fp_control, mem, sizeof cpu->fp_control);
        return 1;
    }
    if (depth > 8) return 0;
    if (id == X86_INS_FILD) {
        if (!mem || depth == 8 || (op->size != 2 && op->size != 4 && op->size != 8)) return 0;
        uint64_t bits = 0;
        memcpy(&bits, mem, op->size);
        const unsigned shift = 64 - 8 * op->size;
        cpu->fp[cpu->fp_depth++] = (double)((int64_t)(bits << shift) >> shift);
        return 1;
    }
    double rhs = 0;
    unsigned index = 0;
    if (x->op_count && op->type == X86_OP_REG) {
        if (op->reg < X86_REG_ST0 || op->reg > X86_REG_ST7) return 0;
        index = op->reg - X86_REG_ST0;
        if (index >= depth) return 0;
        rhs = cpu->fp[depth - 1 - index];
    } else if (x->op_count && op->type == X86_OP_MEM) {
        if (!mem || (op->size != 4 && op->size != 8)) return 0;
        if (id != X86_INS_FSTP && id != X86_INS_FST) {
            Vector v = {0};
            memcpy(&v, mem, op->size);
            rhs = op->size == 4 ? v.f32[0] : v.f64[0];
        }
    }
    if (id == X86_INS_FLD || id == X86_INS_FLD1 || id == X86_INS_FLDZ) {
        if (depth == 8) return 0;
        cpu->fp[cpu->fp_depth++] = id == X86_INS_FLD1 ? 1 : rhs;
        return 1;
    }
    if (!depth) return 0;
    double *top = cpu->fp + depth - 1;
    if (id == X86_INS_FST || id == X86_INS_FSTP) {
        if (op->type == X86_OP_REG) top[-(int)index] = *top;
        else if (op->type != X86_OP_MEM) return 0;
        else if (op->size == 4) {
            const float value = (float)*top;
            memcpy(mem, &value, 4);
        } else memcpy(mem, top, 8);
        if (id == X86_INS_FSTP) --cpu->fp_depth;
        return 1;
    }
    if (id == X86_INS_FXCH) {
        if (!x->op_count) {
            if (depth < 2) return 0;
            index = 1;
            rhs = top[-1];
        }
        top[-(int)index] = *top;
        *top = rhs;
        return 1;
    }
    /* Capstone 5 also reports FADDP as FADD. Opcode DE selects the pop form. */
    const int pop = x->opcode[0] == 0xde && op->type == X86_OP_REG;
    double *dest = top;
    if (pop || x->op_count == 2) {
        dest -= index;
        rhs = *top;
    }
    switch (id) {
    case X86_INS_FADD: *dest += rhs; break;
    case X86_INS_FSUB: case X86_INS_FSUBP: *dest -= rhs; break;
    case X86_INS_FSUBR: case X86_INS_FSUBRP: *dest = rhs - *dest; break;
    case X86_INS_FMUL: case X86_INS_FMULP: *dest *= rhs; break;
    case X86_INS_FDIV: case X86_INS_FDIVP: *dest /= rhs; break;
    case X86_INS_FDIVR: case X86_INS_FDIVRP: *dest = rhs / *dest; break;
    case X86_INS_FCHS: *top = -*top; break;
    case X86_INS_FABS: *top = fabs(*top); break;
    case X86_INS_FSQRT: *top = sqrt(*top); break;
    case X86_INS_FSCALE:
        if (depth < 2 || !isfinite(top[-1])) return 0;
        /* Any larger exponent already overflows or underflows binary64. */
        *top = scalbn(*top, (int)fmax(-4096.0, fmin(4096.0, top[-1])));
        break;
    default: return 0;
    }
    if (pop) --cpu->fp_depth;
    return 1;
}

static double rounded(double value, unsigned mode) {
    switch (mode & 3) {
    case 1: return floor(value);
    case 2: return ceil(value);
    case 3: return trunc(value);
    default: return __builtin_roundeven(value);
    }
}

static uint64_t to_integer(double value, unsigned bytes, int truncate, uint32_t *mxcsr) {
    const double limit = bytes == 4 ? 0x1p31 : 0x1p63;
    const double v = rounded(value, truncate ? 3 : *mxcsr >> 13);
    if (!(v >= -limit && v < limit)) {
        *mxcsr |= 1;
        return bytes == 4 ? 0x80000000u : UINT64_C(0x8000000000000000);
    }
    if (v != value) *mxcsr |= 32;
    return (uint64_t)(int64_t)v;
}

#define SIMD(op) case X86_INS_##op: case X86_INS_V##op
#define FP_CASES(op, number) \
    SIMD(op##PS): fp = number; break; \
    SIMD(op##SS): fp = number; scalar = 1; break; \
    SIMD(op##PD): fp = number; wide = 1; break; \
    SIMD(op##SD): fp = number; scalar = wide = 1; break

/* SoftFloat handles basic arithmetic with the same guest MXCSR as LLVM
 * fragments. Scalar VEX instructions retain the rest of the first source. */
static int floating(unsigned id, const cs_x86 *x, const Vector *a, const Vector *b,
                    Vector *r, unsigned n, unsigned imm, uint32_t *mxcsr) {
    enum { MINIMUM = 5, MAXIMUM, COMPARE, ROUND };
    int fp, scalar = 0, wide = 0;
    switch (id) {
    FP_CASES(ADD, 0);
    FP_CASES(SUB, 1);
    FP_CASES(MUL, 2);
    FP_CASES(DIV, 3);
    FP_CASES(SQRT, 4);
    FP_CASES(MIN, MINIMUM);
    FP_CASES(MAX, MAXIMUM);
    FP_CASES(ROUND, ROUND);
    FP_CASES(CMP, COMPARE);
    default: return 0;
    }
    if ((*mxcsr & 0x1f80) != 0x1f80) return 0;
    if (scalar) *r = *a;
    const unsigned pred = x->avx_cc ? x->avx_cc - 1 : x->sse_cc ? x->sse_cc - 1 : imm & 31;
    const unsigned mode = imm & 4 ? *mxcsr >> 13 : imm;
    const unsigned lanes = scalar ? 1 : n / (wide ? 8 : 4);
    for (unsigned i = 0; i < lanes; ++i) {
        const uint64_t lhs = wide ? a->u64[i] : a->u32[i];
        const uint64_t rhs = wide ? b->u64[i] : b->u32[i];
        uint64_t value;
        if (fp == COMPARE) {
            value = bb_avx_predicate(lhs, rhs, wide ? 64 : 32, pred, mxcsr);
        } else if (fp == MINIMUM || fp == MAXIMUM) {
            const uint64_t flags = bb_avx_compare(lhs, rhs, wide ? 64 : 32, 1, mxcsr);
            value = flags == (fp == MINIMUM ? 1u : 0u) ? lhs : rhs;
        } else if (fp == ROUND) {
            const double src = wide ? b->f64[i] : b->f32[i];
            const double dst = rounded(src, mode);
            if (!(imm & 8) && isfinite(src) && dst != src) *mxcsr |= 32;
            if (wide) r->f64[i] = dst;
            else r->f32[i] = (float)dst;
            continue;
        } else {
            value = wide ? bb_fp64(lhs, rhs, fp, mxcsr) : bb_fp32(lhs, rhs, fp, mxcsr);
        }
        if (wide) r->u64[i] = value;
        else r->u32[i] = (uint32_t)value;
    }
    return 1;
}

int bb_aot_vector(BbAotCpu *cpu, unsigned id, const cs_x86 *x, unsigned char *mem, int vex) {
    const cs_x86_op *op = x->operands;
    uint32_t *mxcsr = &cpu->state.mxcsr;
    if (x->opcode[0] >= 0xd8 && x->opcode[0] <= 0xdf)
        return x87(cpu, id, x, mem);
    if (id == X86_INS_VZEROUPPER || id == X86_INS_VZEROALL) {
        memset(cpu->ymm_high, 0, sizeof cpu->ymm_high);
        if (id == X86_INS_VZEROALL) memset(cpu->state.xmm, 0, sizeof cpu->state.xmm);
        return 1;
    }
    if (id == X86_INS_LDMXCSR || id == X86_INS_VLDMXCSR ||
        id == X86_INS_STMXCSR || id == X86_INS_VSTMXCSR) {
        if (!mem || op->size != 4) return 0;
        if (id == X86_INS_STMXCSR || id == X86_INS_VSTMXCSR) memcpy(mem, mxcsr, 4);
        else {
            uint32_t value;
            memcpy(&value, mem, 4);
            if (value > UINT16_MAX) return 0;
            *mxcsr = value;
        }
        return 1;
    }
    if (x->op_count < 2 || x->op_count > 4 || op->size > 32) return 0;
    unsigned src = x->op_count - 1;
    const int immediate = op[src].type == X86_OP_IMM;
    const unsigned imm = immediate ? op[src--].imm & 255 : 0;
    Vector a = {0}, b = {0}, r = {0}, mask = {0};
    if (src == 3) {
        if (!read_operand(cpu, &op[3], mem, &mask)) return 0;
        --src;
    } else if (id == X86_INS_BLENDVPS || id == X86_INS_BLENDVPD || id == X86_INS_PBLENDVB) {
        memcpy(&mask, cpu->state.xmm[0], 16);
    }
    if (!src || !read_operand(cpu, &op[src], mem, &b)) return 0;
    if (op[src - 1].type != X86_OP_MEM && !read_operand(cpu, &op[src - 1], mem, &a)) return 0;
    const unsigned n = op->size;
    unsigned lane = 0, high = 0;
    switch (id) {
    SIMD(MOVUPS): SIMD(MOVAPS): SIMD(MOVUPD): SIMD(MOVAPD):
    SIMD(MOVDQA): SIMD(MOVDQU): SIMD(LDDQU): SIMD(MOVNTDQ): SIMD(MOVNTDQA):
    SIMD(MOVNTPS): SIMD(MOVNTPD):
        r = b;
        break;
    SIMD(MOVD): r.u32[0] = b.u32[0]; break;
    SIMD(MOVQ): r.u64[0] = b.u64[0]; break;
    SIMD(MOVSS): SIMD(MOVSD):
        if (op[0].type == X86_OP_MEM && op[src].type == X86_OP_MEM) return 0;
        if (src == 2 || op[src].type == X86_OP_REG) r = a;
        if (id == X86_INS_MOVSS || id == X86_INS_VMOVSS) r.u32[0] = b.u32[0];
        else r.u64[0] = b.u64[0];
        break;
    SIMD(MOVHLPS): r.u64[0] = b.u64[1]; r.u64[1] = a.u64[1]; break;
    SIMD(MOVLHPS): r.u64[0] = a.u64[0]; r.u64[1] = b.u64[0]; break;
    SIMD(MOVLPS): SIMD(MOVLPD): r.u64[0] = b.u64[0]; r.u64[1] = a.u64[1]; break;
    SIMD(MOVHPS): SIMD(MOVHPD):
        if (op->type == X86_OP_MEM) r.u64[0] = b.u64[1];
        else { r.u64[0] = a.u64[0]; r.u64[1] = b.u64[0]; }
        break;
    SIMD(MOVDDUP):
        for (unsigned i = 0; i < n/8; ++i) r.u64[i] = b.u64[i & ~1u];
        break;
    SIMD(MOVSLDUP): SIMD(MOVSHDUP):
        high = id == X86_INS_MOVSHDUP || id == X86_INS_VMOVSHDUP;
        for (unsigned i = 0; i < n/4; ++i) r.u32[i] = b.u32[(i & ~1u) + high];
        break;
    case X86_INS_VBROADCASTSS: case X86_INS_VPBROADCASTD:
        for (unsigned i = 0; i < n/4; ++i) r.u32[i] = b.u32[0];
        break;
    case X86_INS_VBROADCASTSD: case X86_INS_VPBROADCASTQ:
        for (unsigned i = 0; i < n/8; ++i) r.u64[i] = b.u64[0];
        break;
    case X86_INS_VINSERTF128: case X86_INS_VINSERTI128:
        r = a;
        memcpy(r.u8 + (imm & 1)*16, b.u8, 16);
        break;
    case X86_INS_VEXTRACTF128: case X86_INS_VEXTRACTI128:
        memcpy(r.u8, b.u8 + (imm & 1)*16, 16);
        break;
    SIMD(INSERTPS):
        r = a;
        r.u32[(imm >> 4) & 3] = b.u32[op[src].type == X86_OP_MEM ? 0 : imm >> 6];
        for (unsigned i = 0; i < 4; ++i) if (imm & (1u << i)) r.u32[i] = 0;
        break;
    SIMD(PINSRB): r = a; r.u8[imm & 15] = b.u8[0]; break;
    SIMD(PINSRW): r = a; r.u16[imm & 7] = b.u16[0]; break;
    SIMD(PINSRD): r = a; r.u32[imm & 3] = b.u32[0]; break;
    SIMD(PINSRQ): r = a; r.u64[imm & 1] = b.u64[0]; break;
    SIMD(PEXTRB): r.u32[0] = b.u8[imm & 15]; break;
    SIMD(PEXTRW): r.u32[0] = b.u16[imm & 7]; break;
    SIMD(PEXTRD): SIMD(EXTRACTPS): r.u32[0] = b.u32[imm & 3]; break;
    SIMD(PEXTRQ): r.u64[0] = b.u64[imm & 1]; break;
    SIMD(MOVMSKPS): SIMD(MOVMSKPD): SIMD(PMOVMSKB):
        lane = (id == X86_INS_MOVMSKPS || id == X86_INS_VMOVMSKPS) ? 4 :
               (id == X86_INS_MOVMSKPD || id == X86_INS_VMOVMSKPD) ? 8 : 1;
        for (unsigned i = 0; i < op[src].size/lane; ++i)
            r.u32[0] |= (uint32_t)(b.u8[(i+1)*lane-1] >> 7) << i;
        break;
    SIMD(PXOR): SIMD(XORPS): SIMD(XORPD):
        for (unsigned i = 0; i < n/8; ++i) r.u64[i] = a.u64[i] ^ b.u64[i];
        break;
    SIMD(PAND): SIMD(ANDPS): SIMD(ANDPD):
        for (unsigned i = 0; i < n/8; ++i) r.u64[i] = a.u64[i] & b.u64[i];
        break;
    SIMD(PANDN): SIMD(ANDNPS): SIMD(ANDNPD):
        for (unsigned i = 0; i < n/8; ++i) r.u64[i] = ~a.u64[i] & b.u64[i];
        break;
    SIMD(POR): SIMD(ORPS): SIMD(ORPD):
        for (unsigned i = 0; i < n/8; ++i) r.u64[i] = a.u64[i] | b.u64[i];
        break;
    SIMD(PTEST): {
        uint64_t both = 0, extra = 0;
        for (unsigned i = 0; i < n/8; ++i) {
            both |= a.u64[i] & b.u64[i];
            extra |= ~a.u64[i] & b.u64[i];
        }
        cpu->state.rflags = (cpu->state.rflags & ~UINT64_C(0x8d5)) | (both ? 0 : 0x40) | !extra;
        return 1;
    }
    SIMD(COMISS): SIMD(UCOMISS): SIMD(COMISD): SIMD(UCOMISD): {
        const int wide = id == X86_INS_COMISD || id == X86_INS_VCOMISD ||
                         id == X86_INS_UCOMISD || id == X86_INS_VUCOMISD;
        const int signaling = id == X86_INS_COMISD || id == X86_INS_VCOMISD ||
                              id == X86_INS_COMISS || id == X86_INS_VCOMISS;
        const uint64_t flags = bb_avx_compare(wide ? a.u64[0] : a.u32[0], wide ? b.u64[0] : b.u32[0],
                                              wide ? 64 : 32, signaling, mxcsr);
        cpu->state.rflags = (cpu->state.rflags & ~UINT64_C(0x8d5)) | flags;
        return 1;
    }
    SIMD(CVTSI2SS): r = a; r.f32[0] = op[src].size == 4 ? (float)b.i32[0] : (float)b.i64[0]; break;
    SIMD(CVTSI2SD): r = a; r.f64[0] = op[src].size == 4 ? (double)b.i32[0] : (double)b.i64[0]; break;
    SIMD(CVTSS2SD): r = a; r.f64[0] = b.f32[0]; break;
    SIMD(CVTSD2SS): r = a; r.f32[0] = (float)b.f64[0]; break;
    SIMD(CVTTSS2SI): SIMD(CVTSS2SI):
        r.u64[0] = to_integer(b.f32[0], n, id == X86_INS_CVTTSS2SI || id == X86_INS_VCVTTSS2SI, mxcsr);
        break;
    SIMD(CVTTSD2SI): SIMD(CVTSD2SI):
        r.u64[0] = to_integer(b.f64[0], n, id == X86_INS_CVTTSD2SI || id == X86_INS_VCVTTSD2SI, mxcsr);
        break;
    SIMD(CVTDQ2PS):
        for (unsigned i = 0; i < n/4; ++i) r.f32[i] = (float)b.i32[i];
        break;
    SIMD(CVTDQ2PD):
        for (unsigned i = 0; i < n/8; ++i) r.f64[i] = b.i32[i];
        break;
    SIMD(CVTPS2PD):
        for (unsigned i = 0; i < n/8; ++i) r.f64[i] = b.f32[i];
        break;
    SIMD(CVTPD2PS):
        for (unsigned i = 0; i < op[src].size/8; ++i) r.f32[i] = (float)b.f64[i];
        break;
    SIMD(CVTPS2DQ): SIMD(CVTTPS2DQ):
        for (unsigned i = 0; i < n/4; ++i)
            r.u32[i] = to_integer(b.f32[i], 4, id == X86_INS_CVTTPS2DQ || id == X86_INS_VCVTTPS2DQ, mxcsr);
        break;
    SIMD(CVTPD2DQ): SIMD(CVTTPD2DQ):
        for (unsigned i = 0; i < op[src].size/8; ++i)
            r.u32[i] = to_integer(b.f64[i], 4, id == X86_INS_CVTTPD2DQ || id == X86_INS_VCVTTPD2DQ, mxcsr);
        break;
    SIMD(PSHUFD): SIMD(SHUFPS):
        for (unsigned i = 0; i < n/4; ++i) {
            const unsigned j = (i & ~3u) + ((imm >> (2*(i & 3))) & 3);
            r.u32[i] = (id == X86_INS_PSHUFD || id == X86_INS_VPSHUFD || (i & 2)) ? b.u32[j] : a.u32[j];
        }
        break;
    SIMD(SHUFPD):
        for (unsigned i = 0; i < n/8; ++i) {
            const unsigned j = (i & ~1u) + ((imm >> i) & 1);
            r.u64[i] = (i & 1) ? b.u64[j] : a.u64[j];
        }
        break;
    case X86_INS_VPERMILPD:
        for (unsigned i = 0; i < n/8; ++i)
            r.u64[i] = immediate ? b.u64[(i & ~1u) + ((imm >> i) & 1)] :
                                   a.u64[(i & ~1u) + ((b.u64[i] >> 1) & 1)];
        break;
    SIMD(PSHUFB):
        for (unsigned i = 0; i < n; ++i)
            if (!(b.u8[i] & 128)) r.u8[i] = a.u8[(i & ~15u) + (b.u8[i] & 15)];
        break;
    SIMD(PSHUFLW): SIMD(PSHUFHW):
        high = id == X86_INS_PSHUFHW || id == X86_INS_VPSHUFHW;
        r = b;
        for (unsigned j = high*4; j < n/2; j += 8)
            for (unsigned i = 0; i < 4; ++i) r.u16[j+i] = b.u16[j + ((imm >> (i*2)) & 3)];
        break;
    SIMD(PALIGNR):
        for (unsigned j = 0; j < n; j += 16) for (unsigned i = 0; i < 16; ++i) {
            const unsigned k = i + imm;
            if (k < 16) r.u8[j+i] = b.u8[j+k];
            else if (k < 32) r.u8[j+i] = a.u8[j+k-16];
        }
        break;
    SIMD(PSLLDQ): SIMD(PSRLDQ):
        if (imm < 16) for (unsigned j = 0; j < n; j += 16) {
            const int left = id == X86_INS_PSLLDQ || id == X86_INS_VPSLLDQ;
            memcpy(r.u8 + j + (left ? imm : 0), b.u8 + j + (left ? 0 : imm), 16 - imm);
        }
        break;
    SIMD(BLENDPS): SIMD(BLENDPD): SIMD(PBLENDW):
        lane = (id == X86_INS_BLENDPS || id == X86_INS_VBLENDPS) ? 4 :
               (id == X86_INS_BLENDPD || id == X86_INS_VBLENDPD) ? 8 : 2;
        for (unsigned i = 0; i < n; ++i) r.u8[i] = imm & (1u << (i/lane % 8)) ? b.u8[i] : a.u8[i];
        break;
    SIMD(BLENDVPS): SIMD(BLENDVPD): SIMD(PBLENDVB):
        lane = (id == X86_INS_BLENDVPS || id == X86_INS_VBLENDVPS) ? 4 :
               (id == X86_INS_BLENDVPD || id == X86_INS_VBLENDVPD) ? 8 : 1;
        for (unsigned i = 0; i < n; ++i)
            r.u8[i] = mask.u8[i | (lane-1)] & 0x80 ? b.u8[i] : a.u8[i];
        break;
    SIMD(PACKSSWB): SIMD(PACKUSWB): SIMD(PACKSSDW): SIMD(PACKUSDW): {
        /* PACKUS also takes signed input. Each 128-bit half of a YMM
         * result contains the narrowed lanes of A followed by those of B. */
        const int to_bytes = id == X86_INS_PACKSSWB || id == X86_INS_VPACKSSWB ||
                             id == X86_INS_PACKUSWB || id == X86_INS_VPACKUSWB;
        const int to_unsigned = id == X86_INS_PACKUSWB || id == X86_INS_VPACKUSWB ||
                                id == X86_INS_PACKUSDW || id == X86_INS_VPACKUSDW;
        const int32_t lo = to_unsigned ? 0 : (to_bytes ? INT8_MIN : INT16_MIN);
        const int32_t hi = to_unsigned ? (to_bytes ? UINT8_MAX : UINT16_MAX)
                                       : (to_bytes ? INT8_MAX : INT16_MAX);
        const unsigned lanes = to_bytes ? 8 : 4;
        for (unsigned j = 0; j < n / 16; ++j) {
            for (unsigned i = 0; i < 2 * lanes; ++i) {
                const Vector *v = i < lanes ? &a : &b;
                const unsigned src_idx = j * lanes + i % lanes;
                const unsigned dst_idx = j * 2 * lanes + i;
                const int32_t value = to_bytes ? v->i16[src_idx] : v->i32[src_idx];
                const int32_t packed = value < lo ? lo : value > hi ? hi : value;
                if (to_bytes) r.u8[dst_idx] = (uint8_t)packed;
                else r.u16[dst_idx] = (uint16_t)packed;
            }
        }
        break;
    }
    SIMD(PUNPCKLBW): lane = 1; goto unpack;
    SIMD(PUNPCKHBW): lane = 1; high = 1; goto unpack;
    SIMD(PUNPCKLWD): lane = 2; goto unpack;
    SIMD(PUNPCKHWD): lane = 2; high = 1; goto unpack;
    SIMD(PUNPCKLDQ): SIMD(UNPCKLPS): lane = 4; goto unpack;
    SIMD(PUNPCKHDQ): SIMD(UNPCKHPS): lane = 4; high = 1; goto unpack;
    SIMD(PUNPCKLQDQ): SIMD(UNPCKLPD): lane = 8; goto unpack;
    SIMD(PUNPCKHQDQ): SIMD(UNPCKHPD): lane = 8; high = 1;
    unpack:
        for (unsigned j = 0; j < n; j += 16) for (unsigned i = 0; i < 8; i += lane) {
            memcpy(r.u8 + j + i*2, a.u8 + j + high*8 + i, lane);
            memcpy(r.u8 + j + i*2 + lane, b.u8 + j + high*8 + i, lane);
        }
        break;
    SIMD(HADDPS): SIMD(PHADDD):
        for (unsigned i = 0; i < n/4; ++i) {
            const Vector *v = i & 2 ? &b : &a;
            const unsigned j = (i & ~3u) + 2*(i & 1);
            r.u32[i] = (id == X86_INS_PHADDD || id == X86_INS_VPHADDD) ?
                v->u32[j] + v->u32[j+1] : bb_fp32(v->u32[j], v->u32[j+1], 0, mxcsr);
        }
        break;
    SIMD(HADDPD):
        for (unsigned i = 0; i < n/8; i += 2) {
            r.u64[i] = bb_fp64(a.u64[i], a.u64[i+1], 0, mxcsr);
            r.u64[i+1] = bb_fp64(b.u64[i], b.u64[i+1], 0, mxcsr);
        }
        break;
    SIMD(DPPS):
        for (unsigned j = 0; j < n/4; j += 4) {
            uint32_t products[4] = {0};
            for (unsigned i = 0; i < 4; ++i)
                if (imm & (16u << i)) products[i] = bb_fp32(a.u32[j+i], b.u32[j+i], 2, mxcsr);
            const uint32_t lo = bb_fp32(products[0], products[1], 0, mxcsr);
            const uint32_t hi = bb_fp32(products[2], products[3], 0, mxcsr);
            const uint32_t sum = bb_fp32(lo, hi, 0, mxcsr);
            for (unsigned i = 0; i < 4; ++i) if (imm & (1u << i)) r.u32[j+i] = sum;
        }
        break;
    SIMD(DPPD): {
        const uint64_t lo = imm & 16 ? bb_fp64(a.u64[0], b.u64[0], 2, mxcsr) : 0;
        const uint64_t hi = imm & 32 ? bb_fp64(a.u64[1], b.u64[1], 2, mxcsr) : 0;
        const uint64_t sum = bb_fp64(lo, hi, 0, mxcsr);
        if (imm & 1) r.u64[0] = sum;
        if (imm & 2) r.u64[1] = sum;
        break;
    }
    SIMD(RCPPS): SIMD(RSQRTPS):
        for (unsigned i = 0; i < n/4; ++i)
            r.f32[i] = 1.0f / ((id == X86_INS_RCPPS || id == X86_INS_VRCPPS) ? b.f32[i] : sqrtf(b.f32[i]));
        break;
#define PACKED(op, field, expression) SIMD(op): \
        for (unsigned i = 0; i < n / sizeof(r.field[0]); ++i) r.field[i] = (expression); \
        break
    PACKED(PADDB, u8, a.u8[i] + b.u8[i]);
    PACKED(PADDW, u16, a.u16[i] + b.u16[i]);
    PACKED(PADDD, u32, a.u32[i] + b.u32[i]);
    PACKED(PADDQ, u64, a.u64[i] + b.u64[i]);
    PACKED(PSUBB, u8, a.u8[i] - b.u8[i]);
    PACKED(PSUBW, u16, a.u16[i] - b.u16[i]);
    PACKED(PSUBD, u32, a.u32[i] - b.u32[i]);
    PACKED(PSUBQ, u64, a.u64[i] - b.u64[i]);
    PACKED(PMULLD, u32, a.u32[i] * b.u32[i]);
    PACKED(PMULUDQ, u64, (uint64_t)a.u32[i*2] * b.u32[i*2]);
    PACKED(PCMPEQB, u8, -(a.u8[i] == b.u8[i]));
    PACKED(PCMPEQW, u16, -(a.u16[i] == b.u16[i]));
    PACKED(PCMPEQD, u32, -(a.u32[i] == b.u32[i]));
    PACKED(PCMPEQQ, u64, -(a.u64[i] == b.u64[i]));
    PACKED(PCMPGTB, u8, -(a.i8[i] > b.i8[i]));
    PACKED(PCMPGTW, u16, -(a.i16[i] > b.i16[i]));
    PACKED(PCMPGTD, u32, -(a.i32[i] > b.i32[i]));
    PACKED(PCMPGTQ, u64, -(a.i64[i] > b.i64[i]));
    PACKED(PMINSD, i32, a.i32[i] < b.i32[i] ? a.i32[i] : b.i32[i]);
    PACKED(PMAXSD, i32, a.i32[i] > b.i32[i] ? a.i32[i] : b.i32[i]);
    PACKED(PMINUD, u32, a.u32[i] < b.u32[i] ? a.u32[i] : b.u32[i]);
    PACKED(PMAXUD, u32, a.u32[i] > b.u32[i] ? a.u32[i] : b.u32[i]);
    PACKED(PMOVZXBW, u16, b.u8[i]);
    PACKED(PMOVZXBD, u32, b.u8[i]);
    PACKED(PMOVZXBQ, u64, b.u8[i]);
    PACKED(PMOVZXWD, u32, b.u16[i]);
    PACKED(PMOVZXWQ, u64, b.u16[i]);
    PACKED(PMOVZXDQ, u64, b.u32[i]);
    PACKED(PMOVSXBW, i16, b.i8[i]);
    PACKED(PMOVSXBD, i32, b.i8[i]);
    PACKED(PMOVSXBQ, i64, b.i8[i]);
    PACKED(PMOVSXWD, i32, b.i16[i]);
    PACKED(PMOVSXWQ, i64, b.i16[i]);
    PACKED(PMOVSXDQ, i64, b.i32[i]);
#undef PACKED
#define SHIFT(op, field, bits, expr) SIMD(op): { \
        const uint64_t shift = immediate ? imm : b.u64[0]; \
        const Vector *input = immediate ? &b : &a; \
        for (unsigned i = 0; i < n / (bits / 8); ++i) r.field[i] = (expr); \
        break; \
    }
    SHIFT(PSLLW, u16, 16, shift < 16 ? (unsigned)input->u16[i] << shift : 0);
    SHIFT(PSLLD, u32, 32, shift < 32 ? input->u32[i] << shift : 0);
    SHIFT(PSLLQ, u64, 64, shift < 64 ? input->u64[i] << shift : 0);
    SHIFT(PSRLW, u16, 16, shift < 16 ? input->u16[i] >> shift : 0);
    SHIFT(PSRLD, u32, 32, shift < 32 ? input->u32[i] >> shift : 0);
    SHIFT(PSRLQ, u64, 64, shift < 64 ? input->u64[i] >> shift : 0);
    SHIFT(PSRAW, i16, 16, input->i16[i] >> (shift < 16 ? shift : 15));
    SHIFT(PSRAD, i32, 32, input->i32[i] >> (shift < 32 ? shift : 31));
#undef SHIFT
    default:
        if (!floating(id, x, &a, &b, &r, n, imm, mxcsr)) return 0;
        break;
    }
    return write_operand(cpu, op, mem, &r, vex);
}
