/* Exercise the native decoder with original encodings and known guest results. */
#include "aot_cpu.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t address;
    size_t size;
    unsigned permissions;
    unsigned char bytes[32];
} Mapping;

static unsigned char *checked_span(void *ctx, uint64_t address, uint64_t size, uint64_t access) {
    Mapping *m = ctx;
    return address == m->address && size == m->size && access == m->permissions ? m->bytes : NULL;
}

static void step(BbDecoder *decoder, BbAotCpu *cpu, Mapping *map,
                 const unsigned char *code, size_t size, BbStep expected) {
    const uint64_t old_rip = cpu->state.rip;
    BbStep result = bb_aot_step(decoder, cpu, code, size, checked_span, map);
    if (result != expected)
        fprintf(stderr, "Unexpected step at %#llx (%s)\n", (unsigned long long)old_rip, bb_step_error(result));
    assert(result == expected);
    assert(cpu->state.rip == old_rip + (expected == BB_STEP_OK ? size : 0));
}

#define RUN(expect, ...) step(decoder, &cpu, &map, (const unsigned char[]){__VA_ARGS__}, \
                              sizeof((unsigned char[]){__VA_ARGS__}), expect)

static void check_comparisons(BbDecoder *decoder) {
    BbAotCpu cpu = {.state = {.rip = 0x3000, .rflags = 0xad7, .mxcsr = 0x1f80}};
    Mapping map = {.address = 0x4000, .size = 32, .permissions = 1};
    cpu.state.gpr[7] = map.address;
    /* Equal, less, greater, unordered, then the reverse order in the high half.
     * The upper sixteen predicates invert signaling without changing the masks. */
    const uint8_t expected[] = {0x81,0x42,0xc3,0x18,0x7e,0xbd,0x3c,0xe7,
                                0x99,0x5a,0xdb,0x00,0x66,0xa5,0x24,0xff};
    memcpy(map.bytes, (float[]){1,3,2,0,NAN,1,4,-0.0f}, 32);
    for (unsigned pred = 0; pred < 32; ++pred) {
        memcpy(cpu.state.xmm[1], (float[]){1,2,3,NAN}, 16);
        memcpy(cpu.ymm_high[1], (float[]){1,2,3,0}, 16);
        cpu.state.mxcsr = 0x1f80;
        RUN(BB_STEP_OK, 0xc5,0xf4,0xc2,0x0f,pred); /* vcmpps ymm1,ymm1,[rdi],imm8 */
        uint32_t lanes[8];
        memcpy(lanes, cpu.state.xmm[1], 16);
        memcpy(lanes + 4, cpu.ymm_high[1], 16);
        for (unsigned i = 0; i < 8; ++i)
            assert(lanes[i] == ((expected[pred % 16] >> i) & 1 ? UINT32_MAX : 0));
        assert(cpu.state.mxcsr == (0x1f80u | ((0x99996666u >> pred) & 1)));
    }

    cpu.state.mxcsr = 0x1f80;
    cpu.ymm_high[0][0] = 42;
    memcpy(cpu.state.xmm[0], (float[]){2,3,4,5}, 16);
    RUN(BB_STEP_READ, 0xf3,0x0f,0xc2,0x07,0x04); /* cmpneqss reads exactly four bytes */
    map.size = 4;
    RUN(BB_STEP_OK, 0xf3,0x0f,0xc2,0x07,0x04);
    assert(!memcmp(cpu.state.xmm[0], (uint32_t[]){UINT32_MAX,0x40400000,0x40800000,0x40a00000}, 16));
    map.size = 16;
    memcpy(cpu.state.xmm[0], (double[]){2,7}, 16);
    memcpy(map.bytes, (double[]){3,5}, 16);
    RUN(BB_STEP_OK, 0x66,0x0f,0xc2,0x07,0x01); /* cmpltpd xmm0,[rdi] */
    assert(cpu.state.xmm[0][0] == UINT64_MAX && !cpu.state.xmm[0][1] && cpu.ymm_high[0][0] == 42);
    map.size = 8;
    memcpy(cpu.state.xmm[2], (double[]){4,7}, 16);
    RUN(BB_STEP_OK, 0xc4,0xe1,0x6b,0xc2,0x07,0x0d); /* vcmpgesd xmm0,xmm2,[rdi] */
    assert(cpu.state.xmm[0][0] == UINT64_MAX && cpu.state.xmm[0][1] == cpu.state.xmm[2][1]);
    RUN(BB_STEP_OK, 0xf2,0x0f,0xc2,0x17,0xfe); /* cmpsd xmm2,[rdi],6 ignores bits 7:3 */
    assert(cpu.state.xmm[2][0] == UINT64_MAX && cpu.state.xmm[2][1] == cpu.state.xmm[0][1]);
    assert(!cpu.ymm_high[0][0] && cpu.state.rflags == 0xad7);
}

static void check_packing(BbDecoder *decoder) {
    BbAotCpu cpu = {.state = {.rip = 0x5000, .rflags = 0xad7, .mxcsr = 0x1fbb}};
    Mapping map = {.address = 0x6000, .size = 16, .permissions = 1};
    cpu.state.gpr[7] = map.address;

    /* Legacy PACKSSWB preserves the high half of the destination. */
    memcpy(cpu.state.xmm[0], (int16_t[]){INT16_MIN,-129,-128,-127,0,126,127,128}, 16);
    memcpy(cpu.state.xmm[1], (int16_t[]){1,2,3,4,5,6,7,INT16_MAX}, 16);
    memset(cpu.ymm_high[0], 0xff, 16);
    RUN(BB_STEP_OK, 0x66,0x0f,0x63,0xc1);
    assert(!memcmp(cpu.state.xmm[0], (int8_t[]){-128,-128,-128,-127,0,126,127,127,1,2,3,4,5,6,7,127}, 16));
    assert(cpu.ymm_high[0][0] == UINT64_MAX && cpu.ymm_high[0][1] == UINT64_MAX);

    /* Real startup sequence at image offset 0xb75731. Both inputs alias the destination. */
    memcpy(cpu.state.xmm[0], (int32_t[]){INT32_MIN,42,255,INT32_MAX}, 16);
    RUN(BB_STEP_OK, 0xc5,0xf9,0x6b,0xc0); /* vpackssdw xmm0,xmm0,xmm0 */
    assert(!memcmp(cpu.state.xmm[0], (int16_t[]){-32768,42,255,32767,-32768,42,255,32767}, 16));
    assert(!cpu.ymm_high[0][0] && !cpu.ymm_high[0][1]);
    RUN(BB_STEP_OK, 0xc5,0xf9,0x67,0xc0); /* vpackuswb xmm0,xmm0,xmm0 */
    assert(!memcmp(cpu.state.xmm[0], (uint8_t[]){0,42,255,255,0,42,255,255,0,42,255,255,0,42,255,255}, 16));

    /* VPACKUSDW combines each 128-bit lane separately, with signed inputs. */
    memcpy(cpu.state.xmm[1], (int32_t[]){-1,0,65535,65536}, 16);
    memcpy(cpu.ymm_high[1], (int32_t[]){100,200,300,400}, 16);
    memcpy(map.bytes, (int32_t[]){1,2,3,4,INT32_MIN,32768,65534,INT32_MAX}, 32);
    RUN(BB_STEP_READ, 0xc4,0xe2,0x75,0x2b,0x0f); /* vpackusdw ymm1,ymm1,[rdi] */
    assert(!memcmp(cpu.state.xmm[1], (int32_t[]){-1,0,65535,65536}, 16));
    assert(!memcmp(cpu.ymm_high[1], (int32_t[]){100,200,300,400}, 16));
    map.size = 32;
    RUN(BB_STEP_OK, 0xc4,0xe2,0x75,0x2b,0x0f);
    assert(!memcmp(cpu.state.xmm[1], (uint16_t[]){0,0,65535,65535,1,2,3,4}, 16));
    assert(!memcmp(cpu.ymm_high[1], (uint16_t[]){100,200,300,400,0,32768,65534,65535}, 16));
    assert(cpu.state.rflags == 0xad7 && cpu.state.mxcsr == 0x1fbb);
}

int main(void) {
    BbDecoder *decoder = bb_decoder_create();
    assert(decoder);
    BbAotCpu cpu = {.state = {.rip = 0x1000, .rflags = 0x202, .mxcsr = 0x1f80}};
    Mapping map = {.address = 0x2000, .size = 8, .permissions = 2};
    cpu.state.gpr[7] = map.address;
    RUN(BB_STEP_OK, 0xdb,0xe3); /* fninit */
    map.size = 2;
    RUN(BB_STEP_OK, 0xd9,0x3f); /* fnstcw [rdi] */
    assert(!memcmp(map.bytes, &(uint16_t){0x37f}, 2));
    map.permissions = 1;
    RUN(BB_STEP_WRITE, 0xd9,0x3f);
    memcpy(map.bytes, &(uint16_t){0x27f}, 2);
    RUN(BB_STEP_OK, 0xd9,0x2f); /* fldcw [rdi] */
    assert(cpu.fp_control == 0x27f);
    RUN(BB_STEP_OK, 0xdb,0xe3);
    assert(cpu.fp_control == 0x37f);
    map.permissions = 2;
    map.size = 8;
    RUN(BB_STEP_OK, 0xd9,0xe8);
    RUN(BB_STEP_OK, 0xd9,0xe8);
    RUN(BB_STEP_OK, 0xde,0xc1); /* faddp st(1) */
    assert(cpu.fp_depth == 1);
    RUN(BB_STEP_OK, 0xdd,0x1f);
    assert(!cpu.fp_depth && !memcmp(map.bytes, &(double){2}, 8));
    map.size = 4;
    map.permissions = 1;
    memcpy(map.bytes, &(int32_t){-3}, 4);
    RUN(BB_STEP_OK, 0xdb,0x07); /* fild dword [rdi] */
    memcpy(map.bytes, &(float){12}, 4);
    RUN(BB_STEP_OK, 0xd9,0x07); /* fld dword [rdi] */
    RUN(BB_STEP_OK, 0xd9,0xfd); /* fscale */
    RUN(BB_STEP_OK, 0xdd,0xd9); /* fstp st(1) */
    map.permissions = 2;
    RUN(BB_STEP_OK, 0xd9,0x1f);
    assert(!cpu.fp_depth && !memcmp(map.bytes, &(float){1.5f}, 4));
    map.size = 8;

    /* Broadcast an indexed 4-byte memory source, then store just the low qword. */
    cpu.state.gpr[5] = map.address + 0x60;
    cpu.state.gpr[0] = 12;
    cpu.ymm_high[2][1] = UINT64_MAX;
    map.permissions = 1;
    RUN(BB_STEP_READ, 0xc4,0xe2,0x79,0x18,0x54,0x05,0x94);
    assert(cpu.ymm_high[2][1] == UINT64_MAX);
    map.size = 4;
    memcpy(map.bytes, &(float){3}, 4);
    RUN(BB_STEP_OK, 0xc4,0xe2,0x79,0x18,0x54,0x05,0x94);
    assert(!memcmp(cpu.state.xmm[2], (float[]){3,3,3,3}, 16));
    assert(!cpu.ymm_high[2][0] && !cpu.ymm_high[2][1]);
    map.size = 8;
    RUN(BB_STEP_WRITE, 0xc5,0xf9,0xd6,0x17);
    map.permissions = 2;
    RUN(BB_STEP_OK, 0xc5,0xf9,0xd6,0x17);
    assert(!memcmp(map.bytes, (float[]){3,3}, 8));

    memcpy(cpu.state.xmm[1], (float[]){1,2,3,4}, 16);
    cpu.ymm_high[0][0] = 12;
    RUN(BB_STEP_OK, 0xf3,0x0f,0x10,0xc1); /* movss xmm0, xmm1 preserves the other lanes */
    assert(cpu.ymm_high[0][0] == 12 && !memcmp(cpu.state.xmm[0], (float[]){1,0,0,0}, 16));
    RUN(BB_STEP_OK, 0xc5,0xf2,0x58,0xc2); /* vaddss xmm0, xmm1, xmm2 */
    assert(!memcmp(cpu.state.xmm[0], (float[]){4,2,3,4}, 16) && !cpu.ymm_high[0][0]);
    RUN(BB_STEP_OK, 0xc5,0xf0,0x59,0xd2); /* vmulps xmm2, xmm1, xmm2 */
    assert(!memcmp(cpu.state.xmm[2], (float[]){3,6,9,12}, 16));
    RUN(BB_STEP_OK, 0xc5,0xf8,0x2e,0xc2); /* vucomiss xmm0, xmm2 */
    assert(cpu.state.rflags == 0x202);
    RUN(BB_STEP_OK, 0xc5,0xf8,0xc2,0xe2,0x01); /* vcmpltps xmm4, xmm0, xmm2 */
    assert(!memcmp(cpu.state.xmm[4], (int[]){0,-1,-1,-1}, 16));
    RUN(BB_STEP_OK, 0xc5,0xfa,0x2c,0xc2); /* vcvttss2si eax, xmm2 */
    assert(cpu.state.gpr[0] == 3);
    memcpy(cpu.state.xmm[3], (float[]){2,3,4,5}, 16);
    memcpy(cpu.state.xmm[4], (float[]){1,2,3,4}, 16);
    RUN(BB_STEP_OK, 0xc5,0xe2,0xc2,0xe4,0x06); /* vcmpnless xmm4,xmm3,xmm4 */
    assert(!memcmp(cpu.state.xmm[4], (uint32_t[]){UINT32_MAX,0x40400000,0x40800000,0x40a00000}, 16));

    memcpy(cpu.state.xmm[0], (unsigned[]){1,2,3,4}, 16);
    memcpy(cpu.ymm_high[0], (unsigned[]){5,6,7,8}, 16);
    RUN(BB_STEP_OK, 0xc5,0xfd,0x70,0xc0,0x1b); /* vpshufd ymm0, ymm0, reverse */
    assert(!memcmp(cpu.state.xmm[0], (unsigned[]){4,3,2,1}, 16));
    assert(!memcmp(cpu.ymm_high[0], (unsigned[]){8,7,6,5}, 16));
    RUN(BB_STEP_OK, 0xc5,0xf5,0x72,0xf0,0x20); /* vpslld ymm1, ymm0, 32 */
    assert(!memcmp(cpu.state.xmm[1], (unsigned[]){0,0,0,0}, 16));
    assert(!memcmp(cpu.ymm_high[1], (unsigned[]){0,0,0,0}, 16));
    RUN(BB_STEP_OK, 0xc5,0xf8,0x77);
    assert(!cpu.ymm_high[0][0] && !cpu.ymm_high[0][1]);
    assert(!memcmp(cpu.state.xmm[0], (unsigned[]){4,3,2,1}, 16));
    check_comparisons(decoder);
    check_packing(decoder);
    bb_decoder_destroy(decoder);
    puts("AOT vector instruction checks passed");
}
