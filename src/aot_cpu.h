#ifndef BB_AOT_CPU_H
#define BB_AOT_CPU_H
#include "cpu_state.h"
#include <capstone/capstone.h>

typedef struct {
    BbCpuState state;
    uint64_t ymm_high[16][2];
    uint64_t tls;
    double fp[8];
    unsigned fp_depth;
    uint16_t fp_control;
    uint64_t fault_address;
    int fault_size;
} BbAotCpu;

uint64_t bb_aot_get(const BbAotCpu *, x86_reg reg);
uint64_t bb_aot_read_tsc(void);
uint64_t bb_aot_tsc_frequency(void);
void bb_aot_set(BbAotCpu *, x86_reg reg, uint64_t value);
int bb_aot_vector(BbAotCpu *, unsigned id, const cs_x86 *, unsigned char *mem, int vex);

typedef enum {
    BB_STEP_OK, BB_STEP_READ, BB_STEP_WRITE, BB_STEP_FETCH, BB_STEP_INVALID,
    BB_STEP_EXCEPTION, BB_STEP_LIMIT
} BbStep;

typedef unsigned char *(*BbAotSpan)(void *, uint64_t, uint64_t, uint64_t);
typedef struct BbDecoder BbDecoder;
BbDecoder *bb_decoder_create(void);
void bb_decoder_destroy(BbDecoder *);
BbStep bb_aot_step(BbDecoder *, BbAotCpu *, const unsigned char *code, size_t available, BbAotSpan, void *ctx);
/* For linked guest code. Returns the number of REP iterations executed, or
 * zero with no changes when the caller should fall back to bb_aot_step. */
uint64_t bb_aot_batch_stos(BbAotCpu *cpu, const unsigned char *code, size_t available,
                           BbAotSpan span, void *ctx, uint64_t max_steps);
/* Caller verifies the linked strcmp body at RIP. Zero requests single stepping
 * with the original CPU state. A successful call stops before the epilogue. */
uint64_t bb_aot_strcmp_body(BbAotCpu *cpu, BbAotSpan span, void *ctx, uint64_t max_steps);
const char *bb_step_error(BbStep result);
#endif
