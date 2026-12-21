/* Exercise the native decoder with original encodings and known guest results. */
#include "aot_cpu.h"
#include <assert.h>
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
    bb_decoder_destroy(decoder);
    puts("AOT vector instruction checks passed");
}
