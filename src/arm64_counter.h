#ifndef BB_ARM64_COUNTER_H
#define BB_ARM64_COUNTER_H

#include <stdint.h>

/* RDTSC, kernel timer imports and GPU timestamps share the virtual counter. */
static inline uint64_t bb_arm64_counter(void) {
    uint64_t ticks;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(ticks));
    return ticks;
}

static inline uint64_t bb_arm64_counter_frequency(void) {
    uint64_t frequency;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    return frequency;
}

#endif
