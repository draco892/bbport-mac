/* Direct and flexible memory share the runtime's reserved guest address range. */
#include "aot_memory.h"
#include "direct_memory_limits.h"
#include "runtime.h"
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>

enum { GUEST_PAGE = 16384 };
#define ARENA_SIZE (UINT64_C(16) << 30)
#define INVALID UINT32_C(0x80020016)

static void *arena;
static _Atomic int mirror_error;
static _Atomic uint64_t mapping_generation;

BbMemoryImport bb_aot_memory_import(const char *name) {
    static const struct { const char *symbol; BbMemoryImport op; } exports[] = {
        {"sceKernelGetDirectMemorySize", BB_DIRECT_SIZE},
        {"sceKernelAllocateDirectMemory", BB_DIRECT_ALLOC},
        {"sceKernelMapDirectMemory", BB_DIRECT_MAP}, {"sceKernelMapNamedDirectMemory", BB_DIRECT_MAP_NAMED},
        {"sceKernelReleaseDirectMemory", BB_DIRECT_RELEASE},
        {"sceKernelMunmap", BB_MEMORY_UNMAP}, {"munmap", BB_MEMORY_UNMAP},
        {"sceKernelMprotect", BB_MEMORY_PROTECT},
        {"sceKernelQueryMemoryProtection", BB_MEMORY_QUERY_PROTECTION},
        {"sceKernelReserveVirtualRange", BB_MEMORY_RESERVE},
        {"sceKernelMapFlexibleMemory", BB_FLEXIBLE_MAP},
        {"sceKernelMapNamedFlexibleMemory", BB_FLEXIBLE_MAP_NAMED},
        {"sceKernelReleaseFlexibleMemory", BB_MEMORY_UNMAP},
    };
    const char *symbol = runtime_symbol(name);
    if (!symbol) return BB_MEMORY_NONE;
    for (size_t i = 0; i < sizeof exports / sizeof *exports; ++i)
        if (!strcmp(symbol, exports[i].symbol)) return exports[i].op;
    return BB_MEMORY_NONE;
}

static int in_arena(uint64_t address, uint64_t size) {
    const uint64_t offset = address - (uintptr_t)arena;
    return arena && offset < ARENA_SIZE && size <= ARENA_SIZE - offset;
}

/* Runs under the mapping lock. Invalidate cached spans before guest execution
 * resumes, leaving the GPU's separate mapping listener intact. */
static void on_mapping(int op, uintptr_t address, uint64_t size, uint64_t phys,
                       int kind, int prot, int type, int shared) {
    (void)op; (void)phys; (void)kind; (void)prot; (void)type; (void)shared;
    if (!in_arena(address, size)) {
        fprintf(stderr, "ARM64 memory mapping outside guest arena at %#" PRIxPTR "\n", address);
        atomic_store(&mirror_error, 1);
    }
    atomic_fetch_add_explicit(&mapping_generation, 1, memory_order_release);
}

int bb_aot_memory_attach(void) {
    if (arena) return 0;
    void *region = mmap((void *)(uintptr_t)BB_USER_MIN, ARENA_SIZE, PROT_NONE,
                        MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (region == MAP_FAILED) return 0;
    if (runtime_memory_set_guest_arena((uintptr_t)region, ARENA_SIZE)) {
        munmap(region, ARENA_SIZE);
        return 0;
    }
    arena = region;
    runtime_memory_set_cpu_mirror_hook(on_mapping);
    return !bb_aot_memory_failed();
}

void bb_aot_memory_detach(void) {
    if (!arena) return;
    runtime_memory_set_cpu_mirror_hook(NULL);
    munmap(arena, ARENA_SIZE);
    arena = NULL;
}

int bb_aot_memory_failed(void) { return atomic_load_explicit(&mirror_error, memory_order_relaxed); }

unsigned char *bb_aot_memory_span(uint64_t address, uint64_t size, uint64_t access) {
    /* Host mappings can be more permissive for the GPU. Use guest CPU rights
     * from the runtime, including for accesses crossing adjacent mappings. */
    static _Thread_local struct {
        uint64_t generation, first, end, rights;
    } cached;
    const uint64_t cpu_rights = BB_AOT_MEM_READ | BB_AOT_MEM_WRITE | BB_AOT_MEM_EXEC;
    if (!access || (access & ~cpu_rights) || !in_arena(address, size) || bb_aot_memory_failed()) return NULL;
    const uint64_t generation = atomic_load_explicit(&mapping_generation, memory_order_acquire);
    uint64_t at = address;
    do {
        if (cached.generation != generation || at < cached.first || at >= cached.end) {
            int prot, type;
            uintptr_t end;
            if (!runtime_memory_vma_info(at, &prot, &type, &end) || end <= at) return NULL;
            cached.first = at;
            cached.end = end;
            cached.rights = (uint64_t)prot & cpu_rights;
            cached.generation = generation;
        }
        if ((cached.rights & access) != access) return NULL;
        at = cached.end;
    } while (at < address + size);
    return (unsigned char *)(uintptr_t)address;
}

uint64_t bb_aot_memory_call(BbMemoryImport op, const char *name, const uint64_t a[6],
                            BbMemorySpan translate, void *ctx) {
    uintptr_t fn = runtime_memory_resolve(name);
    if (!fn) return INVALID;
    if (op == BB_DIRECT_SIZE) return ((uint64_t (ABI *)(void))fn)();
    if (op == BB_MEMORY_QUERY_PROTECTION) {
        unsigned char *start = a[1] ? translate(ctx, a[1], sizeof(uint64_t), 2) : NULL;
        unsigned char *end = a[2] ? translate(ctx, a[2], sizeof(uint64_t), 2) : NULL;
        unsigned char *prot = a[3] ? translate(ctx, a[3], sizeof(uint32_t), 2) : NULL;
        if ((a[1] && !start) || (a[2] && !end) || (a[3] && !prot)) return INVALID;
        void *first = NULL, *last = NULL;
        uint32_t protection = 0;
        const uint32_t error = (uint32_t)((int32_t (ABI *)(void *, void **, void **, uint32_t *))fn)
            ((void *)(uintptr_t)a[0], start ? &first : NULL, end ? &last : NULL, prot ? &protection : NULL);
        if (!error) {
            if (start) memcpy(start, &first, sizeof first);
            if (end) memcpy(end, &last, sizeof last);
            if (prot) memcpy(prot, &protection, sizeof protection);
        }
        return error;
    }
    if (op == BB_DIRECT_RELEASE) {
        const uint64_t size = bb_configured_direct_memory_size();
        if (a[0] > size || a[1] > size - a[0]) return INVALID;
        return (uint32_t)((int32_t (ABI *)(uint64_t, uint64_t))fn)(a[0], a[1]);
    }
    if ((op == BB_MEMORY_UNMAP || op == BB_MEMORY_PROTECT) && !in_arena(a[0], a[1])) return INVALID;
    if (op == BB_MEMORY_UNMAP) return (uint32_t)((int32_t (ABI *)(void *, uint64_t))fn)((void *)a[0], a[1]);
    if (op == BB_MEMORY_PROTECT)
        return (uint32_t)((int32_t (ABI *)(const void *, uint64_t, int))fn)((void *)a[0], a[1], (int)a[2]);

    unsigned char *slot = translate(ctx, op == BB_DIRECT_ALLOC ? a[5] : a[0], 8,
                                    op == BB_DIRECT_ALLOC ? 2 : 3);
    if (!slot) return INVALID;
    if (op == BB_DIRECT_ALLOC) {
        int64_t phys = 0;
        uint32_t error = (uint32_t)((int32_t (ABI *)(int64_t, int64_t, uint64_t, uint64_t, int, int64_t *))fn)
            ((int64_t)a[0], (int64_t)a[1], a[2], a[3], (int)a[4], &phys);
        if (!error) memcpy(slot, &phys, sizeof phys);
        return error;
    }
    void *address;
    memcpy(&address, slot, sizeof address);
    if ((op == BB_DIRECT_MAP || op == BB_DIRECT_MAP_NAMED) &&
        (a[4] > bb_configured_direct_memory_size() || a[1] > bb_configured_direct_memory_size() - a[4]))
        return INVALID;
    uint32_t error;
    if (op == BB_DIRECT_MAP) {
        error = (uint32_t)((int32_t (ABI *)(void **, uint64_t, int, int, int64_t, uint64_t))fn)
            (&address, a[1], (int)a[2], (int)a[3], (int64_t)a[4], a[5]);
    } else if (op == BB_DIRECT_MAP_NAMED) {
        error = (uint32_t)((int32_t (ABI *)(void **, uint64_t, int, int, int64_t, uint64_t, const char *))fn)
            (&address, a[1], (int)a[2], (int)a[3], (int64_t)a[4], a[5], NULL);
    } else if (op == BB_MEMORY_RESERVE) {
        error = (uint32_t)((int32_t (ABI *)(void **, uint64_t, int, uint64_t))fn)
            (&address, a[1], (int)a[2], a[3]);
    } else if (op == BB_FLEXIBLE_MAP_NAMED) {
        error = (uint32_t)((int32_t (ABI *)(void **, uint64_t, int, int, const char *))fn)
            (&address, a[1], (int)a[2], (int)a[3], NULL);
    } else {
        error = (uint32_t)((int32_t (ABI *)(void **, uint64_t, int, int))fn)
            (&address, a[1], (int)a[2], (int)a[3]);
    }
    if (!error) {
        slot = translate(ctx, a[0], 8, 2);
        if (!slot) return INVALID;
        memcpy(slot, &address, sizeof address);
    }
    return error;
}

static unsigned char *fixture_span(void *ctx, uint64_t address, uint64_t size, uint64_t access) {
    (void)access;
    return address < 4 && (size == 4 || size == 8) ? (unsigned char *)ctx + address * 8 : NULL;
}

static int verify_aliases(void) {
    uint64_t slots[4] = {0};
    const uint64_t alloc[] = {0, UINT64_C(1) << 30, GUEST_PAGE, 0, 0, 0};
    if (bb_aot_memory_call(BB_DIRECT_ALLOC, "rTXw65xmLIA#p#J", alloc, fixture_span, slots)) return 0;
    const uint64_t phys = slots[0];
    uint64_t mapping[] = {1, GUEST_PAGE, 3, 0, phys, 0};
    if (bb_aot_memory_call(BB_DIRECT_MAP, "L-Q3LEjIbgA#p#J", mapping, fixture_span, slots)) return 0;
    mapping[0] = 2;
    if (bb_aot_memory_call(BB_DIRECT_MAP, "L-Q3LEjIbgA#p#J", mapping, fixture_span, slots)) return 0;
    const uint64_t marker = UINT64_C(0xa87364ca1234f9bc);
    unsigned char *first = bb_aot_memory_span(slots[1], sizeof marker, BB_AOT_MEM_WRITE);
    uint64_t value = 0;
    if (!first || slots[1] == slots[2] || bb_aot_memory_span(slots[1], sizeof marker, BB_AOT_MEM_EXEC) ||
        bb_aot_memory_span(slots[1], UINT64_MAX, BB_AOT_MEM_READ)) return 0;
    memcpy(first, &marker, sizeof marker);
    const unsigned char *second = bb_aot_memory_span(slots[2], sizeof value, BB_AOT_MEM_READ);
    if (!second) return 0;
    memcpy(&value, second, sizeof value);
    if (value != marker) return 0;
    const uint64_t protect[6] = {slots[2], GUEST_PAGE, 1};
    if (bb_aot_memory_call(BB_MEMORY_PROTECT, "vSMAm3cxYTY#p#J", protect, fixture_span, slots) ||
        bb_aot_memory_span(slots[2], sizeof marker, BB_AOT_MEM_WRITE) ||
        !bb_aot_memory_span(slots[2], sizeof marker, BB_AOT_MEM_READ))
        return 0;
    if (slots[1] + GUEST_PAGE == slots[2] &&
        (!bb_aot_memory_span(slots[2] - 1, 2, BB_AOT_MEM_READ) ||
         bb_aot_memory_span(slots[2] - 1, 2, BB_AOT_MEM_WRITE))) return 0;
    const uint64_t query[6] = {slots[2], 1, 2, 3};
    uint64_t bounds[4] = {0};
    if (bb_aot_memory_call(BB_MEMORY_QUERY_PROTECTION, "WFcfL2lzido#p#J", query, fixture_span, bounds) ||
        bounds[1] != slots[2] || bounds[2] != slots[2] + GUEST_PAGE || bounds[3] != 1)
        return 0;
    const uint64_t unmap[6] = {slots[1], GUEST_PAGE};
    if (bb_aot_memory_call(BB_MEMORY_UNMAP, "cQke9UuBQOk#p#J", unmap, fixture_span, slots) ||
        bb_aot_memory_span(slots[1], sizeof value, BB_AOT_MEM_READ) ||
        !bb_aot_memory_span(slots[2], sizeof value, BB_AOT_MEM_READ))
        return 0;
    const uint64_t release[6] = {phys, GUEST_PAGE};
    if (bb_aot_memory_call(BB_DIRECT_RELEASE, "MBuItvba6z8#p#J", release, fixture_span, slots) ||
        bb_aot_memory_span(slots[2], sizeof value, BB_AOT_MEM_READ))
        return 0;
    return !bb_aot_memory_failed();
}

static unsigned gpu_probe_events[3];
static void verify_gpu_event(int op, uintptr_t address, uint64_t size, uint64_t phys,
                             int kind, int prot, int type, int shared) {
    (void)address; (void)size; (void)phys; (void)kind; (void)prot; (void)type; (void)shared;
    ++gpu_probe_events[op];
}

int bb_aot_memory_verify(int gpu_active) {
    if (gpu_active) {
        if (!verify_aliases()) return 0;
        puts("Direct-memory probe verified aliases, protection, unmap and release with GPU connected");
        return 1;
    }
    memset(gpu_probe_events, 0, sizeof gpu_probe_events);
    runtime_memory_set_mirror_hook(verify_gpu_event);
    const int ok = verify_aliases();
    runtime_memory_set_mirror_hook(NULL);
    if (!ok || gpu_probe_events[MIRROR_MAP] != 2 || gpu_probe_events[MIRROR_PROTECT] != 1 ||
        gpu_probe_events[MIRROR_UNMAP] != 2) return 0;
    puts("Direct-memory probe verified aliases, protection, unmap and release");
    puts("CPU and GPU memory mirrors received the same mapping changes");
    return 1;
}
