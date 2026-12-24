/* Host and remote GPU allocations must leave a whole contiguous AOT arena. */
#include "aot_memory.h"
#include "runtime.h"
#include <assert.h>

int32_t *runtime_errno(void) { static int32_t error; return &error; }
void runtime_guest_call_sites(uint64_t sites[3]) { memset(sites, 0, 3 * sizeof *sites); }

int main(void) {
    const uint64_t page = 16384, size = UINT64_C(16) << 30;
    /* A host page blocks the first candidate. If mmap advances the hint
     * by one page, that mapping now ends inside the GPU's 24 GiB range. */
    unsigned char *host = mmap((void *)UINT64_C(0x9000000000), page, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(host != MAP_FAILED);
    *host = 42;
    const uintptr_t start = (uintptr_t)host, gpu = start + size, end = gpu + (UINT64_C(24) << 30);
    assert(start >= BB_USER_MIN && end <= UINT64_C(0xfc00000000) - size);
    assert(!runtime_memory_exclude(BB_USER_MIN, start));
    assert(!runtime_memory_exclude(gpu, end));
    assert(bb_aot_memory_attach());
    assert(!bb_aot_memory_attach());

    /* A virtual reservation exercises the full arena without a shared pool. */
    void *base = NULL;
    int32_t (ABI *reserve)(void **, uint64_t, int, uint64_t) =
        (void *)runtime_memory_resolve("7oxv3PPCumo#p#J");
    assert(reserve && !reserve(&base, size, 0, 0));
    assert((uintptr_t)base >= end && (uintptr_t)base <= UINT64_C(0xfc00000000) - size);
    int32_t (ABI *unmap)(void *, uint64_t) = (void *)runtime_memory_resolve("cQke9UuBQOk#p#J");
    assert(unmap && !unmap(base, size));
    assert(bb_map_noreplace(base, page, PROT_NONE) == MAP_FAILED);
    assert(runtime_memory_exclude((uintptr_t)base, (uintptr_t)base + page) != 0);
    void *fixed = host;
    assert(reserve(&fixed, page, 0x10, 0) != 0);
    fixed = (void *)gpu;
    assert(reserve(&fixed, page, 0x10, 0) != 0);
    assert(!bb_aot_memory_failed());
    bb_aot_memory_detach();
    assert(*host == 42);
    assert(!munmap(host, page));
    return 0;
}
