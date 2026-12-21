#ifndef BB_AOT_ALU_H
#define BB_AOT_ALU_H
#include "aot_cpu.h"

/* The caller checks the guest memory operand and advances RIP on success. */
BbStep bb_aot_alu(BbAotCpu *cpu, unsigned id, const cs_x86 *x, unsigned char *mem);
int bb_aot_condition(unsigned id, uint64_t flags);
void bb_aot_compare(BbAotCpu *cpu, unsigned bits, uint64_t a, uint64_t b);

#endif
