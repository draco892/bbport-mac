#ifndef BB_AOT_GPU_FAULT_H
#define BB_AOT_GPU_FAULT_H
#include <stdint.h>

int bb_aot_gpu_fault_install(void);
void bb_aot_gpu_fault_restore(void);
uint64_t bb_aot_gpu_fault_count(void);

#endif
