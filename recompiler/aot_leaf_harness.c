/* Replay the register-only leaf corpus through the same decoder as startup.
 * The x86 oracle and LLVM harness omit the trailing RET and preserve guest RIP. */
#include "aot_cpu.h"
#include "cpu_state_layout.h"
#include <stdio.h>

static const struct {
    unsigned size, defined_flags;
    unsigned char body[31];
} leaves[] = {
#include "aot_leaves.h"
};

static unsigned char *no_memory(void *ctx, uint64_t address, uint64_t size, uint64_t access) {
    (void)ctx; (void)address; (void)size; (void)access;
    return NULL;
}

static int replay(BbDecoder *decoder) {
    BbCpuState input;
    size_t bytes;
    while ((bytes = fread(&input, 1, sizeof input, stdin))) {
        if (bytes != sizeof input) return 3;
        for (size_t j = 0; j < sizeof leaves / sizeof *leaves; ++j) {
            BbAotCpu cpu = {.state = input};
            cpu.state.status = 0;
            size_t offset = 0;
            while (offset < leaves[j].size) {
                const BbStep result = bb_aot_step(decoder, &cpu, leaves[j].body + offset,
                                                  leaves[j].size - offset, no_memory, NULL);
                const uint64_t next = cpu.state.rip - input.rip;
                if (result != BB_STEP_OK || next <= offset || next > leaves[j].size) {
                    fprintf(stderr, "Leaf %zu at byte %zu failed (%s)\n", j, offset, bb_step_error(result));
                    return 4;
                }
                offset = next;
            }
            cpu.state.rip = input.rip;
            cpu.state.rflags &= ~UINT64_C(0x8d5) | leaves[j].defined_flags;
            if (fwrite(&cpu.state, sizeof cpu.state, 1, stdout) != 1) return 5;
        }
    }
    return ferror(stdin) || ferror(stdout);
}

int main(void) {
    BbDecoder *decoder = bb_decoder_create();
    if (!decoder) return 2;
    const int status = replay(decoder);
    bb_decoder_destroy(decoder);
    return status;
}
