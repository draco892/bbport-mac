/* Decoded instruction tests with a small, permission-checked guest mapping. */
#include "aot_cpu.h"
#include <assert.h>
#include <string.h>

enum { CF = 1, PF = 4, AF = 16, ZF = 64, SF = 128, OF = 2048, BASE = 0x4000 };
static BbDecoder *decoder;
static BbAotCpu cpu;
static _Alignas(16) uint64_t words[8];
static unsigned permissions = 3;

static unsigned char *span(void *ctx, uint64_t address, uint64_t size, uint64_t access) {
    uint64_t offset = address - BASE;
    if ((access & permissions) != access || size > sizeof words || offset > sizeof words - size) return NULL;
    return (unsigned char *)ctx + offset;
}

#define RUN(code) bb_aot_step(decoder, &cpu, (const unsigned char *)(code), sizeof(code)-1, span, words)
#define STEP(code) assert(RUN(code) == BB_STEP_OK)

/* Cover every carry, borrow and overflow boundary, including the interaction
 * between a carry-in and two operands of opposite sign. */
static void check_carry(void) {
    uint64_t *g = cpu.state.gpr;
    for (int sub = 0; sub <= 1; ++sub)
    for (int carry = 0; carry <= 1; ++carry)
    for (int a = 0; a <= 255; ++a)
    for (int b = 0; b <= 255; ++b) {
        cpu.state.rip = 0x1000;
        cpu.state.rflags = 0x202 | carry;
        g[0] = 0xaa00 | a;
        g[3] = b;
        if (sub) STEP("\x18\xd8"); /* sbb al, bl */
        else STEP("\x10\xd8");     /* adc al, bl */
        const int sign = sub ? -1 : 1;
        const int full = a + sign * (b + carry);
        const int s = (int8_t)a + sign * ((int8_t)b + carry);
        const int nibble = (a & 15) + sign * ((b & 15) + carry);
        const unsigned byte = (uint8_t)full;
        const unsigned expected = 0x202 | (full < 0 || full > 255 ? CF : 0) |
            (s < -128 || s > 127 ? OF : 0) | (nibble < 0 || nibble > 15 ? AF : 0) |
            (byte & SF) | (byte == 0 ? ZF : 0) | (__builtin_popcount(byte) % 2 ? 0 : PF);
        assert(g[0] == (0xaa00 | byte) && cpu.state.rflags == expected && cpu.state.rip == 0x1002);
    }
}

static void check_scalar(void) {
    uint64_t *g = cpu.state.gpr;
    g[0] = INT64_MAX;
    cpu.state.rflags = CF;
    STEP("\x48\xff\xc0"); /* inc rax */
    assert(g[0] == (UINT64_C(1) << 63) && cpu.state.rflags == (CF | PF | AF | SF | OF));
    g[1] = UINT64_MAX;
    g[3] = 42;
    STEP("\x0f\x48\xcb"); /* cmovs ecx, ebx */
    assert(g[1] == 42);
    STEP("\x0f\x9d\xc4"); /* setge ah, SF == OF */
    assert(g[0] == (UINT64_C(1) << 63) + 256);
    const uint64_t next = cpu.state.rip + 2;
    STEP("\x7d\x04"); /* jge +4 */
    assert(cpu.state.rip == next + 4);
    g[0] = UINT64_MAX - 2;
    g[1] = 65;
    STEP("\x48\xd3\xf8"); /* sar rax, cl */
    assert(g[0] == UINT64_MAX - 1 && (cpu.state.rflags & (CF | OF)) == CF);
    STEP("\x66\xc1\xd8\x01"); /* rcr ax, 1 */
    assert(g[0] == UINT64_MAX && !(cpu.state.rflags & CF));
    g[1] = 4;
    g[3] = 2;
    STEP("\x48\x0f\xa5\xc3"); /* shld rbx, rax, cl */
    assert(g[3] == 47);
    g[2] = 0;
    STEP("\xf3\x48\x0f\xbd\xc2"); /* lzcnt rax, rdx */
    assert(g[0] == 64 && (cpu.state.rflags & CF));
    g[1] = 5;
    g[2] = 0x2a;
    STEP("\xc4\xe2\xf3\xf5\xc2"); /* pdep rax, rcx, rdx */
    assert(g[0] == 0x22);
    g[1] = g[0];
    STEP("\xc4\xe2\xf2\xf5\xc2"); /* pext rax, rcx, rdx */
    assert(g[0] == 5);
}

static void check_product_and_division(void) {
    uint64_t *g = cpu.state.gpr;
    g[0] = g[1] = UINT64_MAX;
    STEP("\x48\xf7\xe1"); /* mul rcx */
    assert(g[0] == 1 && g[2] == UINT64_MAX - 1 && (cpu.state.rflags & (CF | OF)) == (CF | OF));
    STEP("\x48\xf7\xf1"); /* div rcx */
    assert(g[0] == UINT64_MAX && !g[2]);
    g[1] = 11;
    STEP("\x48\x6b\xc1\xfd"); /* imul rax, rcx, -3 */
    assert(g[0] == (uint64_t)-33 && !(cpu.state.rflags & (CF | OF)));
    STEP("\x48\x99"); /* cqo */
    g[1] = 5;
    STEP("\x48\xf7\xf9"); /* idiv rcx */
    assert(g[0] == (uint64_t)-6 && g[2] == (uint64_t)-3);
    g[0] = 0x1234fffa;
    g[1] = 4;
    STEP("\xf6\xf9"); /* idiv cl */
    assert(g[0] == 0x1234feff);
    g[0] = 0;
    g[1] = UINT64_MAX;
    g[2] = UINT64_C(1) << 63;
    BbCpuState before = cpu.state;
    assert(RUN("\x48\xf7\xf9") == BB_STEP_EXCEPTION); /* INT128_MIN / -1 */
    assert(!memcmp(&cpu.state, &before, sizeof before));
    g[1] = 0;
    assert(RUN("\x48\xf7\xf1") == BB_STEP_EXCEPTION && cpu.state.rip == before.rip);
}

static void check_rotates(void) {
    uint64_t *g = cpu.state.gpr;
    g[7] = BASE;
    words[0] = UINT64_C(1) << 63;
    cpu.state.rflags = CF | PF;
    STEP("\x48\xd1\x17"); /* rcl qword [rdi], 1 (implicit count) */
    assert(words[0] == 1 && cpu.state.rflags == (CF | PF | OF));
    STEP("\x48\xd1\x1f"); /* rcr qword [rdi], 1 */
    assert(words[0] == (UINT64_C(1) << 63) && cpu.state.rflags == (CF | PF | OF));
    g[0] = 0xff81;
    g[1] = 9;
    STEP("\xd2\xd0"); /* rcl al, cl with a full turn through CF */
    assert(g[0] == 0xff81 && cpu.state.rflags == (CF | PF | OF));
    g[1] = 64;
    STEP("\x48\xd3\x07"); /* rol qword [rdi], cl with masked count 0 */
    assert(words[0] == (UINT64_C(1) << 63) && cpu.state.rflags == (CF | PF | OF));
}

static void check_memory(void) {
    uint64_t *g = cpu.state.gpr;
    g[7] = BASE;
    words[0] = 10;
    g[0] = 5;
    STEP("\xf0\x48\x0f\xc1\x07"); /* lock xadd [rdi], rax */
    assert(words[0] == 15 && g[0] == 10);
    g[1] = 99;
    STEP("\xf0\x48\x0f\xb1\x0f"); /* lock cmpxchg [rdi], rcx */
    assert(words[0] == 15 && g[0] == 15 && !(cpu.state.rflags & ZF));
    permissions = 1;
    assert(RUN("\xf0\x48\x0f\xb1\x0f") == BB_STEP_WRITE);
    assert(cpu.fault_address == BASE && cpu.fault_size == 8 && words[0] == 15);
    assert(RUN("\x48\xd3\x07") == BB_STEP_WRITE); /* rol qword [rdi], cl */
    assert(RUN("\x0f\x97\x07") == BB_STEP_WRITE); /* seta byte [rdi] */
    assert(RUN("\x48\x0f\xc3\x07") == BB_STEP_WRITE); /* movnti [rdi], rax */
    assert(words[0] == 15);
    permissions = 3;
    STEP("\xf0\x48\x0f\xb1\x0f");
    assert(words[0] == 99 && (cpu.state.rflags & ZF));
    g[0] = 99;
    g[2] = 0;
    g[3] = 7;
    STEP("\x48\x0f\xc7\x0f"); /* cmpxchg16b [rdi] */
    assert(words[0] == 7 && words[1] == 99 && (cpu.state.rflags & ZF));
    g[0] = BASE + 8;
    g[3] = UINT32_MAX;
    STEP("\x0f\xab\x18"); /* bts dword [rax], ebx, signed index -1 */
    assert(words[0] == ((UINT64_C(1) << 63) | 7) && !(cpu.state.rflags & CF));
    STEP("\x0f\xb3\x18"); /* btr dword [rax], ebx */
    assert(words[0] == 7 && (cpu.state.rflags & CF));
    g[4] = BASE + sizeof words;
    const uint64_t ret = cpu.state.rip + 5;
    STEP("\xe8\x04\x00\x00\x00"); /* call +4 */
    assert(cpu.state.rip == ret + 4 && words[7] == ret);
    STEP("\xc3");
    assert(cpu.state.rip == ret && g[4] == BASE + sizeof words);
}

static void check_strings(void) {
    uint64_t *g = cpu.state.gpr;
    const uint64_t pc = cpu.state.rip;
    cpu.state.rflags = 0x202;
    permissions = 1;
    g[1] = 3;
    g[6] = BASE;
    g[7] = BASE + 24;
    words[0] = words[3] = 1;
    words[1] = 0;
    words[4] = 1;
    STEP("\xf3\x48\xa7"); /* repe cmpsq, first pair matches */
    assert(cpu.state.rip == pc && g[1] == 2 && (cpu.state.rflags & ZF));
    STEP("\xf3\x48\xa7");
    assert(cpu.state.rip == pc + 3 && g[1] == 1 && g[6] == BASE + 16 && g[7] == BASE + 40);
    assert(cpu.state.rflags == (0x202 | CF | SF | PF | AF));
    g[7] = BASE + sizeof words;
    const BbCpuState before = cpu.state;
    assert(RUN("\xf3\xa6") == BB_STEP_READ && cpu.fault_address == g[7]);
    assert(!memcmp(&cpu.state, &before, sizeof before));
    g[1] = 0;
    STEP("\xf3\xa6"); /* no load when RCX is zero */
    assert(g[7] == BASE + sizeof words && cpu.state.rflags == before.rflags);
    cpu.state.rflags = 0x602;
    g[0] = 0x123401;
    g[1] = 4;
    g[7] = BASE + 1;
    STEP("\xf2\xae"); /* repne scasb with DF */
    STEP("\xf2\xae");
    assert(g[7] == BASE - 1 && g[1] == 2 && (cpu.state.rflags & ZF));
    g[6] = BASE;
    STEP("\xad"); /* lodsd */
    assert(g[0] == 1 && g[6] == BASE - 4);
    permissions = 3;
}

static void check_stos_batches(void) {
    static const unsigned char code[][3] = {
        {0xf3, 0xaa}, {0xf3, 0xab}, {0xf3, 0x66, 0xab}, {0xf3, 0x48, 0xab},
    };
    const uint64_t values[] = {0, UINT64_C(0xabababababababab), UINT64_C(0x123456789abcdef0)};
    for (unsigned i = 0; i < sizeof code / sizeof *code; ++i)
    for (unsigned j = 0; j < sizeof values / sizeof *values; ++j) {
        /* Compare both a partial slice and its remainder, with unaligned RDI. */
        const unsigned length = i < 2 ? 2 : 3;
        BbAotCpu batched = {.state = {.rip = 0x1000, .rflags = 0xad7}};
        batched.state.gpr[0] = values[j];
        batched.state.gpr[1] = 7;
        batched.state.gpr[7] = BASE + 1;
        BbAotCpu single = batched;
        unsigned char reference[sizeof words];
        memset(words, 0x55, sizeof words);
        memset(reference, 0x55, sizeof reference);
        for (unsigned slice = 0; slice < 2; ++slice) {
            const uint64_t steps = bb_aot_batch_stos(&batched, code[i], length, span, words, slice ? 10 : 3);
            assert(steps == (slice ? 4 : 3));
            for (uint64_t k = 0; k < steps; ++k)
                assert(bb_aot_step(decoder, &single, code[i], length, span, reference) == BB_STEP_OK);
            assert(!memcmp(&batched.state, &single.state, sizeof single.state));
            assert(!memcmp(words, reference, sizeof words));
        }
        assert(batched.state.rip == 0x1000 + length);
    }

    BbAotCpu trial = {.state = {.rip = 0x1000, .rflags = 0x202}};
    uint64_t *g = trial.state.gpr;
    g[1] = 2;
    g[7] = BASE + sizeof words - 8;
    const BbAotCpu before = trial;
    memset(words, 0x44, sizeof words);
    assert(!bb_aot_batch_stos(&trial, code[3], 3, span, words, 2)); /* crosses mapping */
    assert(!memcmp(&trial.state, &before.state, sizeof trial.state));
    assert(words[7] == UINT64_C(0x4444444444444444));
    assert(bb_aot_step(decoder, &trial, code[3], 3, span, words) == BB_STEP_OK);
    assert(bb_aot_step(decoder, &trial, code[3], 3, span, words) == BB_STEP_WRITE);
    assert(trial.state.rip == 0x1000 && !words[7] && g[1] == 1 && g[7] == BASE + sizeof words);

    g[7] = BASE;
    g[1] = 2;
    assert(!bb_aot_batch_stos(&trial, code[3], 2, span, words, 2)); /* truncated */
    assert(!bb_aot_batch_stos(&trial, code[3], 3, span, words, 0));
    permissions = 1;
    assert(!bb_aot_batch_stos(&trial, code[3], 3, span, words, 2));
    permissions = 3;
    trial.state.rflags |= 0x400;
    assert(!bb_aot_batch_stos(&trial, code[3], 3, span, words, 2));
    trial.state.rflags &= ~0x400;
    trial.state.rip = BASE + 10;
    assert(!bb_aot_batch_stos(&trial, code[3], 3, span, words, 2));
    trial.state.rip = 0x1000;
    memcpy(words + 1, code[3], 3);
    assert(!bb_aot_batch_stos(&trial, (const unsigned char *)(words + 1), 3, span, words, 2));
    assert(g[1] == 2 && g[7] == BASE && words[0] == UINT64_C(0x4444444444444444));
    g[1] = 0;
    assert(!bb_aot_batch_stos(&trial, code[3], 3, span, words, 2));
    assert(trial.state.rip == 0x1000 && g[7] == BASE);
}

typedef struct {
    unsigned char data[2][32];
    unsigned limit[2], faults;
} StringPair;

static unsigned char *string_span(void *ctx, uint64_t address, uint64_t size, uint64_t access) {
    StringPair *pair = ctx;
    const uint64_t side = (address - BASE) / 32, offset = (address - BASE) % 32;
    assert(access == 1 && (size == 1 || size == 8));
    if (side >= 2 || offset + size > pair->limit[side]) {
        ++pair->faults;
        return NULL;
    }
    return pair->data[side] + offset;
}

static void check_strcmp_body(void) {
    /* Independent step counts through the final subtraction. Equal wide
     * words containing a NUL take a different path from unequal words
     * whose first difference comes after the same NUL. */
    static const struct {
        unsigned left, right, prefix, a, b, after_nul, wide, steps;
    } cases[] = {
        {0, 0,  0,    0,    0, 0, 1, 29},
        {0, 0,  0,    0,    0, 1, 1, 23},
        {0, 0,  0, 0xff,    0, 0, 1, 25},
        {0, 0, 16,    0,    0, 0, 1, 51},
        {0, 0, 15, 0x7f, 0x80, 0, 1, 92},
        {5, 5, 12,    0,    0, 0, 1, 78},
        {3, 6,  3, 0x80, 0x7f, 0, 0, 44},
        {3, 6,  3,    0, 0xff, 0, 0, 41},
        {0, 1,  9, 0xff,    1, 0, 0, 87},
        {3, 1, 11,    0,    0, 0, 0, 111},
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; ++i) {
        const unsigned l = cases[i].left, r = cases[i].right, n = cases[i].prefix;
        StringPair pair = {0};
        memset(pair.data, 'z', sizeof pair.data);
        pair.data[0][l+n] = cases[i].a;
        pair.data[1][r+n] = cases[i].b;
        if (cases[i].after_nul) pair.data[1][r+n+1] = 'a';
        /* Permit exactly the last byte or the aligned word containing it. */
        pair.limit[0] = cases[i].wide ? (l+n+8) & ~7u : l+n+1;
        pair.limit[1] = cases[i].wide ? (r+n+8) & ~7u : r+n+1;
        BbAotCpu start = {.state = {.rip = 0x2000, .rflags = 0xed7, .mxcsr = 0x1fbb}};
        for (unsigned j = 0; j < 16; ++j) start.state.gpr[j] = UINT64_MAX - j;
        start.state.gpr[7] = BASE + l;
        start.state.gpr[6] = BASE + 32 + r;
        BbAotCpu trial = start, expected = start;
        assert(!bb_aot_strcmp_body(&trial, string_span, &pair, cases[i].steps - 1));
        assert(!memcmp(&trial.state, &start.state, sizeof start.state));
        assert(bb_aot_strcmp_body(&trial, string_span, &pair, cases[i].steps) == cases[i].steps);
        assert(!pair.faults);

        expected.state.gpr[7] += n + 1;
        expected.state.gpr[6] += n + 1;
        expected.state.gpr[0] = cases[i].a;
        expected.state.gpr[2] = cases[i].b;
        if (cases[i].wide) {
            expected.state.gpr[8] = UINT64_C(0x0101010101010101);
            expected.state.gpr[9] = UINT64_C(0x8080808080808080);
        }
        /* Use an independent scalar SUB RAX,RDX for the result and all flags. */
        const unsigned char sub[] = {0x48, 0x2b, 0xc2};
        expected.state.rip += 125 - sizeof sub;
        assert(bb_aot_step(decoder, &expected, sub, sizeof sub, string_span, &pair) == BB_STEP_OK);
        assert(!memcmp(&expected.state, &trial.state, sizeof trial.state));

        /* Unreadable final byte or word, on either side, must leave every
         * register intact so single stepping can report the precise fault. */
        for (unsigned side = 0; side < 2; ++side) {
            --pair.limit[side];
            pair.faults = 0;
            trial = start;
            assert(!bb_aot_strcmp_body(&trial, string_span, &pair, 4096));
            assert(pair.faults && !memcmp(&trial, &start, sizeof start));
            ++pair.limit[side];
        }
    }
}

static void check_dispatch(void) {
    uint64_t *g = cpu.state.gpr;
    const uint64_t flags = cpu.state.rflags;
    g[7] = BASE;
    words[0] = 0x11223344;
    permissions = 1;
    STEP("\x0f\x38\xf0\x07"); /* movbe eax,[rdi] */
    assert(g[0] == 0x44332211 && cpu.state.rflags == flags);
    assert(RUN("\x0f\x38\xf1\x07") == BB_STEP_WRITE);
    permissions = 2;
    STEP("\x48\x0f\x38\xf1\x07");
    assert(words[0] == UINT64_C(0x1122334400000000));
    permissions = 3;
    g[0] = 0;
    STEP("\x0f\xa2");
    assert(g[0] == 1 && g[3] == 0x68747541);
    STEP("\x0f\xa2");
    assert((g[2] & (1u << 26)) && !g[1] && cpu.state.rflags == flags);

    assert(bb_aot_tsc_frequency() > 0);
    uint64_t before = bb_aot_read_tsc();
    STEP("\x0f\x31"); /* rdtsc */
    const uint64_t stamp = (g[2] << 32) | g[0];
    assert(g[2] <= UINT32_MAX && g[0] <= UINT32_MAX && stamp >= before);
    g[1] = UINT64_MAX;
    STEP("\x0f\x01\xf9"); /* rdtscp */
    const uint64_t ordered = (g[2] << 32) | g[0];
    assert(ordered >= stamp && ordered <= bb_aot_read_tsc());
    assert(!g[1] && cpu.state.rflags == flags);
}

int main(void) {
    decoder = bb_decoder_create();
    assert(decoder);
    check_carry();
    check_scalar();
    check_product_and_division();
    check_rotates();
    check_memory();
    check_strings();
    check_stos_batches();
    check_strcmp_body();
    check_dispatch();
    bb_decoder_destroy(decoder);
    return 0;
}
