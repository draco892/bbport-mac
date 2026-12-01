/* Bounded startup on ARM64, with an x86 guest engine and typed host imports. */
#include "aot_startup.h"
#include "aot_entries.h"
#include "aot_memory.h"
#include "runtime.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unicorn/unicorn.h>

enum { STACK_SIZE = 8 * 1024 * 1024, MAX_HANDLES = 65536, MAX_FINALIZERS = 1024, MAX_ONCE_DEPTH = 32 };
#define GUEST_FINALIZER (BB_AOT_SCRATCH_BASE + 0x1000)
#define GUEST_ONCE_RETURN (GUEST_FINALIZER + 0x100)
#define GUEST_ONCE_FIXTURE (GUEST_FINALIZER + 0x180)
#define GUEST_ONCE_FIXTURE_CALLBACK (GUEST_FINALIZER + 0x1a0)
#define OPAQUE_BASE UINT64_C(0x690000000)

typedef struct GuestAttr GuestAttr;
typedef struct GuestCond GuestCond;
typedef struct GuestMutex GuestMutex;
typedef struct ThreadAttr ThreadAttr;
typedef struct Rwlock Rwlock;
typedef struct GuestTime GuestTime;
typedef enum { MUTEX, MUTEX_ATTR, THREAD_ATTR, COND, MAIN_THREAD, RWLOCK } HandleKind;
typedef struct { void *pointer; HandleKind kind; uint64_t generation; } HostHandle;
typedef struct { uint64_t control, caller_sp; } OnceFrame;
typedef struct {
    const BbBootImage *boot;
    BbGuestRegions *regions;
    uc_engine *engine;
    unsigned char *stack;
    unsigned char scratch[4096];
    uint64_t heap_api, finalizers[MAX_FINALIZERS];
    size_t finalizer_count, handle_count, handle_capacity, aot_calls, avx_calls;
    HostHandle *handles;
    OnceFrame once_frames[MAX_ONCE_DEPTH];
    size_t once_depth;
    uint64_t callback_entry;
    int verifying_once;
    int invalid_import, pending_aot, pending_avx, exit_requested;
    int booting_eboot;
    uint32_t exit_code;
    uint64_t fault_address;
    int fault_size;
} Startup;

static const int gpr[] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
};

typedef enum {
    UNSUPPORTED, PROC_PARAM, HEAP_API, INIT_ENV, ATEXIT, LIBC_EXIT, TLS_ADDR,
    MUTEX_INIT, MUTEX_LOCK, MUTEX_UNLOCK, MUTEX_TRYLOCK, MUTEX_DESTROY,
    MUTEX_ATTR_INIT, MUTEX_ATTR_TYPE, MUTEX_ATTR_DESTROY,
    COND_INIT, COND_DESTROY, COND_SIGNAL, COND_BROADCAST,
    SELF, ATTR_INIT, ATTR_GET, ATTR_AFFINITY, ATTR_DESTROY, ATTR_SET_WORD, ATTR_SET_INT, ATTR_SET_PARAM,
    RW_INIT, RW_DESTROY, RW_READ, RW_WRITE, RW_TRY_READ, RW_TRY_WRITE, RW_UNLOCK, RW_TIMED_READ, RW_TIMED_WRITE,
    SEMA_CREATE, SEMA_WAIT, SEMA_SIGNAL, SEMA_POLL, SEMA_CANCEL, SEMA_DELETE,
    GETTIMEOFDAY, SYSMODULE, CONTENT_INIT, CONTENT_PARAM, PTHREAD_ONCE,
    STACK_CANARY, NEED_LIBC,
} Import;

static Import import_kind(const char *name) {
    static const struct { const char *name; Import kind; } imports[] = {
        {"959qrazPIrg#p#J", PROC_PARAM}, {"p5EcQeEeJAE#p#J", HEAP_API},
        {"bzQExy189ZI#q#q", INIT_ENV}, {"8G2LB+A3rzg#q#q", ATEXIT}, {"uMei1W9uyNo#q#q", LIBC_EXIT},
        {"vNe1w4diLCs#p#J", TLS_ADDR}, {"cmo1RIYva9o#p#J", MUTEX_INIT},
        {"9UK1vLZQft4#p#J", MUTEX_LOCK}, {"tn3VlD0hG60#p#J", MUTEX_UNLOCK},
        {"K-jXhbt2gn4#I#J", MUTEX_TRYLOCK}, {"2Of0f+3mhhE#p#J", MUTEX_DESTROY},
        {"ttHNfU+qDBU#I#J", MUTEX_INIT}, {"7H0iTOciTLo#I#J", MUTEX_LOCK},
        {"2Z+PpY6CaJg#I#J", MUTEX_UNLOCK}, {"ltCfaGr2JGE#I#J", MUTEX_DESTROY},
        {"dQHWEsJtoE4#I#J", MUTEX_ATTR_INIT}, {"mDmgMOGVUqg#I#J", MUTEX_ATTR_TYPE},
        {"HF7lK46xzjY#I#J", MUTEX_ATTR_DESTROY},
        {"F8bUHwAG284#p#J", MUTEX_ATTR_INIT}, {"iMp8QpE+XO4#p#J", MUTEX_ATTR_TYPE},
        {"smWEktiyyG0#p#J", MUTEX_ATTR_DESTROY}, {"2Tb92quprl0#p#J", COND_INIT},
        {"0TyVk4MSLt0#I#J", COND_INIT}, {"RXXqi4CtF8w#I#J", COND_DESTROY},
        {"2MOy+rUfuhQ#I#J", COND_SIGNAL}, {"mkx2fVhNMsg#I#J", COND_BROADCAST},
        {"g+PZd2hiacg#p#J", COND_DESTROY}, {"kDh-NfxgMtE#p#J", COND_SIGNAL},
        {"JGgj7Uvrl+A#p#J", COND_BROADCAST},
        {"aI+OeCz8xrQ#p#J", SELF}, {"nsYoNRywwNg#p#J", ATTR_INIT},
        {"x1X76arYMxU#p#J", ATTR_GET}, {"8+s5BzZjxSg#p#J", ATTR_AFFINITY},
        {"62KCwEMmzcM#p#J", ATTR_DESTROY},
        {"UTXzJbWhhTE#p#J", ATTR_SET_WORD}, {"3qxgM4ezETA#p#J", ATTR_SET_WORD},
        {"El+cQ20DynU#p#J", ATTR_SET_WORD}, {"-Wreprtu0Qs#p#J", ATTR_SET_INT},
        {"4+h9EzwKF4I#p#J", ATTR_SET_INT}, {"eXbUSpEaTsA#p#J", ATTR_SET_INT},
        {"DzES9hQF4f4#p#J", ATTR_SET_PARAM},
        {"6ULAa0fq4jA#p#J", RW_INIT}, {"BB+kb08Tl9A#p#J", RW_DESTROY},
        {"Ox9i0c7L5w0#p#J", RW_READ}, {"mqdNorrB+gI#p#J", RW_WRITE},
        {"XD3mDeybCnk#p#J", RW_TRY_READ}, {"bIHoZCTomsI#p#J", RW_TRY_WRITE},
        {"+L98PIbGttk#p#J", RW_UNLOCK}, {"iPtZRWICjrM#p#J", RW_TIMED_READ},
        {"adh--6nIqTk#p#J", RW_TIMED_WRITE},
        {"188x57JYp0g#p#J", SEMA_CREATE}, {"Zxa0VhQVTsk#p#J", SEMA_WAIT},
        {"4czppHBiriw#p#J", SEMA_SIGNAL}, {"12wOHk8ywb0#p#J", SEMA_POLL},
        {"4DM06U2BNEY#p#J", SEMA_CANCEL}, {"R1Jvn8bSCW8#p#J", SEMA_DELETE},
        {"n88vx3C5nW8#I#J", GETTIMEOFDAY},
        {"g8cM39EUZ6o#M#N", SYSMODULE}, {"fMP5NHUOaMk#M#N", SYSMODULE},
        {"eR2bZFAAU0Q#M#N", SYSMODULE},
        {"R9lA82OraNs#c#d", CONTENT_INIT}, {"99b82IKXpH4#c#d", CONTENT_PARAM},
        {"14bOACANTBo#p#J", PTHREAD_ONCE},
    };
    for (size_t i = 0; i < sizeof imports / sizeof *imports; ++i)
        if (!strcmp(name, imports[i].name)) return imports[i].kind;
    if (runtime_nid_is(name, "f7uOxY9mM1U")) return STACK_CANARY;
    if (runtime_nid_is(name, "ZT4ODD2Ts9o")) return NEED_LIBC;
    return UNSUPPORTED;
}

int bb_aot_startup_import(const char *name, uint64_t kind) {
    Import import = import_kind(name);
    return kind == 1 ? (import > UNSUPPORTED && import < STACK_CANARY) || bb_aot_memory_import(name)
                     : import >= STACK_CANARY;
}

static uint64_t read_reg(uc_engine *u, int reg) {
    uint64_t value = 0;
    uc_reg_read(u, reg, &value);
    return value;
}

static void write_reg(uc_engine *u, int reg, uint64_t value) { uc_reg_write(u, reg, &value); }

static int inside(uint64_t base, uint64_t size, uint64_t at, uint64_t length) {
    return at >= base && length <= size && at - base <= size - length;
}

static unsigned char *span(const Startup *s, uint64_t address, uint64_t size, uint64_t permission) {
    if (inside(BB_AOT_STACK_BASE, STACK_SIZE, address, size))
        return s->stack + (address - BB_AOT_STACK_BASE);
    if (inside(BB_AOT_SCRATCH_BASE, sizeof s->scratch, address, size))
        return (unsigned char *)s->scratch + (address - BB_AOT_SCRATCH_BASE);
    for (uint64_t i = 0; i < s->regions->count; ++i) {
        const BbGuestMemory *r = &s->regions->regions[i];
        if ((r->permissions & permission) == permission && inside(r->guest_base, r->byte_size, address, size))
            return r->bytes + (address - r->guest_base);
    }
    return bb_aot_memory_span(address, size, permission);
}

static unsigned char *memory_span(void *context, uint64_t address, uint64_t size, uint64_t permission) {
    return span(context, address, size, permission);
}

static int executable(const Startup *s, uint64_t address) {
    for (uint64_t i = 0; i < s->boot->segment_count; ++i) {
        const BbBootSegment *r = &s->boot->segments[i];
        if ((r->flags & 1) && inside(AOT_BASE + r->address, r->size, address, 1)) return 1;
    }
    return address == GUEST_FINALIZER;
}

static uint64_t load64(const unsigned char *p) {
    uint64_t value;
    memcpy(&value, p, sizeof value);
    return value;
}
static void store64(unsigned char *p, uint64_t value) { memcpy(p, &value, sizeof value); }

static uint64_t save_handle(Startup *s, void *ptr, HandleKind kind) {
    if (!ptr) return 0;
    size_t empty = MAX_HANDLES;
    for (size_t i = 0; i < s->handle_count; ++i) {
        const HostHandle *h = &s->handles[i];
        if (h->pointer == ptr && h->kind == kind)
            return OPAQUE_BASE + (h->generation * MAX_HANDLES + i) * 8;
        if (!h->pointer && empty == MAX_HANDLES) empty = i;
    }
    if (empty == MAX_HANDLES) {
        if (s->handle_count == s->handle_capacity) {
            if (s->handle_capacity == MAX_HANDLES) {
                fputs("Guest handle registry is full\n", stderr);
                s->invalid_import = 1;
                return 0;
            }
            const size_t capacity = s->handle_capacity ? s->handle_capacity * 2 : 128;
            HostHandle *next = realloc(s->handles, capacity * sizeof *next);
            if (!next) return 0;
            memset(next + s->handle_capacity, 0, (capacity - s->handle_capacity) * sizeof *next);
            s->handles = next;
            s->handle_capacity = capacity;
        }
        empty = s->handle_count++;
    }
    HostHandle *h = &s->handles[empty];
    const uint64_t generation = h->generation + 1;
    const uint64_t token = OPAQUE_BASE + (generation * MAX_HANDLES + empty) * 8;
    if (token >= UINT64_C(1) << 40) return 0;
    *h = (HostHandle){ptr, kind, generation};
    return token;
}

static HostHandle *handle(Startup *s, uint64_t token, HandleKind kind) {
    if (token < OPAQUE_BASE || (token - OPAQUE_BASE) % 8) return NULL;
    const uint64_t tagged = (token - OPAQUE_BASE) / 8;
    const size_t i = tagged % MAX_HANDLES;
    if (i >= s->handle_count) return NULL;
    HostHandle *h = &s->handles[i];
    return h->pointer && h->kind == kind && h->generation == tagged / MAX_HANDLES ? h : NULL;
}

#define ORBIS_EINVAL UINT32_C(0x80020016)
#define ORBIS_ENOMEM UINT32_C(0x8002000c)
#define ORBIS_EBUSY UINT32_C(0x80020010)

static int copy_guest_string(const Startup *s, uint64_t address, char *out, size_t size) {
    if (!address || address > UINT64_MAX - size) return 0;
    for (size_t i = 0; i < size; ++i) {
        const unsigned char *p = span(s, address + i, 1, 1);
        if (!p) return 0;
        out[i] = (char)*p;
        if (!out[i]) return 1;
    }
    return 0;
}

static uint32_t dispatch_sema(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    const uintptr_t fn = runtime_sema_resolve(name);
    if (!fn) return ORBIS_EINVAL;
    if (op == SEMA_CREATE) {
        unsigned char *out = span(s, a[0], sizeof(uint32_t), 2);
        char label[32];
        if (!out || a[5] || !copy_guest_string(s, a[1], label, sizeof label)) return ORBIS_EINVAL;
        uint32_t id;
        const uint32_t result = (uint32_t)((int32_t (ABI *)(uint32_t *, const char *, uint32_t,
                int32_t, int32_t, const void *))fn)(&id, label, (uint32_t)a[2], (int32_t)a[3], (int32_t)a[4], NULL);
        if (!result) memcpy(out, &id, sizeof id);
        return result;
    }
    if (op == SEMA_DELETE) return (uint32_t)((int32_t (ABI *)(uint32_t))fn)((uint32_t)a[0]);
    if (op == SEMA_CANCEL) {
        unsigned char *out = a[2] ? span(s, a[2], sizeof(int32_t), 2) : NULL;
        if (a[2] && !out) return ORBIS_EINVAL;
        int32_t waiters;
        const uint32_t result = (uint32_t)((int32_t (ABI *)(uint32_t, int32_t, int32_t *))fn)
            ((uint32_t)a[0], (int32_t)a[1], out ? &waiters : NULL);
        if (!result && out) memcpy(out, &waiters, sizeof waiters);
        return result;
    }
    if (op == SEMA_WAIT) {
        unsigned char *slot = a[2] ? span(s, a[2], sizeof(uint32_t), 3) : NULL;
        if (a[2] && !slot) return ORBIS_EINVAL;
        const uintptr_t poll = runtime_sema_resolve("12wOHk8ywb0");
        const uint32_t result = (uint32_t)((int32_t (ABI *)(uint32_t, int32_t))poll)((uint32_t)a[0], (int32_t)a[1]);
        if (result != ORBIS_EBUSY) return result;
        uint32_t timeout = 0;
        if (slot) memcpy(&timeout, slot, sizeof timeout);
        if (slot && !timeout)
            return (uint32_t)((int32_t (ABI *)(uint32_t, int32_t, uint32_t *))fn)
                ((uint32_t)a[0], (int32_t)a[1], &timeout);
        fprintf(stderr, "Guest semaphore %u needs a runnable guest thread\n", (uint32_t)a[0]);
        s->invalid_import = 1;
        return result;
    }
    return (uint32_t)((int32_t (ABI *)(uint32_t, int32_t))fn)((uint32_t)a[0], (int32_t)a[1]);
}

typedef struct GuestTime { int64_t seconds, nanoseconds; } GuestTime;
typedef struct GuestTimeval { int64_t seconds, microseconds; } GuestTimeval;
typedef struct GuestTimezone { int32_t minuteswest, dsttime; } GuestTimezone;

static uint32_t dispatch_rwlock(Startup *s, Import op, const char *name, uint64_t address, uint64_t argument) {
    unsigned char *slot = span(s, address, 8, 3);
    const uintptr_t fn = runtime_rwlock_resolve(name);
    if (!slot || !fn) return ORBIS_EINVAL;
    if (op == RW_INIT && argument) return ORBIS_EINVAL;

    const uint64_t token = op == RW_INIT ? 0 : load64(slot);
    HostHandle *saved = handle(s, token, RWLOCK);
    if (token && !saved) return ORBIS_EINVAL;
    Rwlock *native = saved ? saved->pointer : NULL;
    uint32_t status;
    if (op == RW_INIT) {
        status = (uint32_t)((int32_t (ABI *)(Rwlock **, void *const *, const char *))fn)(&native, NULL, NULL);
    } else if (op == RW_TIMED_READ || op == RW_TIMED_WRITE) {
        const unsigned char *bytes = argument ? span(s, argument, sizeof(GuestTime), 1) : NULL;
        if (argument && !bytes) return ORBIS_EINVAL;
        GuestTime deadline;
        if (bytes) memcpy(&deadline, bytes, sizeof deadline);
        status = (uint32_t)((int32_t (ABI *)(Rwlock **, const GuestTime *))fn)(&native, bytes ? &deadline : NULL);
    } else {
        status = (uint32_t)((int32_t (ABI *)(Rwlock **))fn)(&native);
    }
    if (op == RW_DESTROY && !status && saved) {
        saved->pointer = NULL;
        store64(slot, 1);
    } else if (!saved && native && op != RW_DESTROY) {
        const uint64_t published = save_handle(s, native, RWLOCK);
        if (!published) return ORBIS_ENOMEM;
        store64(slot, published);
    }
    return status;
}

static uint32_t start_once(Startup *s, uint64_t address, uint64_t routine) {
    unsigned char *control = span(s, address, sizeof(uint32_t), 3);
    if (!control || (!executable(s, routine) &&
                     !(s->verifying_once && routine == GUEST_ONCE_FIXTURE_CALLBACK)))
        return ORBIS_EINVAL;
    uint32_t state;
    memcpy(&state, control, sizeof state);
    if (state == 1) return 0;
    if (state != 0 || s->once_depth == MAX_ONCE_DEPTH) return ORBIS_EINVAL;

    const uint64_t sp = read_reg(s->engine, UC_X86_REG_RSP);
    if (sp < 16 || sp % 16 != 8 || !inside(BB_AOT_STACK_BASE, STACK_SIZE, sp - 16, 24))
        return ORBIS_EINVAL;
    unsigned char *saved = span(s, sp - 16, 8, 2);
    if (!saved) return ORBIS_EINVAL;
    store64(saved, GUEST_ONCE_RETURN);
    state = 2;
    memcpy(control, &state, sizeof state);
    s->once_frames[s->once_depth++] = (OnceFrame){address, sp};
    s->callback_entry = routine;
    write_reg(s->engine, UC_X86_REG_RSP, sp - 16);
    return 0;
}

static void on_once_return(uc_engine *u, uint64_t address, uint32_t size, void *context) {
    (void)address; (void)size;
    Startup *s = context;
    const OnceFrame frame = s->once_depth ? s->once_frames[s->once_depth - 1] : (OnceFrame){0};
    unsigned char *control = s->once_depth ? span(s, frame.control, sizeof(uint32_t), 3) : NULL;
    if (!control || read_reg(u, UC_X86_REG_RSP) != frame.caller_sp - 8) {
        s->invalid_import = 1;
        uc_emu_stop(u);
        return;
    }
    const uint32_t complete = 1;
    memcpy(control, &complete, sizeof complete);
    --s->once_depth;
    write_reg(u, UC_X86_REG_RSP, frame.caller_sp);
    write_reg(u, UC_X86_REG_RAX, 0);
}

/* Guest addresses are checked through the shared mappings. Host handles never enter guest RAM. */
static uint64_t dispatch(Startup *s, Import op, const char *name, uint64_t a, uint64_t b, uint64_t c) {
    if (op >= RW_INIT && op <= RW_TIMED_WRITE) return dispatch_rwlock(s, op, name, a, b);
    if (op == GETTIMEOFDAY) {
        unsigned char *time_out = a ? span(s, a, sizeof(GuestTimeval), 2) : NULL;
        unsigned char *zone_out = b ? span(s, b, sizeof(GuestTimezone), 2) : NULL;
        if ((a && !time_out) || (b && !zone_out)) {
            *runtime_errno() = 14; /* PS4 EFAULT */
            return UINT32_MAX;
        }
        GuestTimeval value;
        GuestTimezone zone;
        int (ABI *fn)(GuestTimeval *, GuestTimezone *) = (void *)runtime_time_resolve(name);
        const int result = fn(time_out ? &value : NULL, zone_out ? &zone : NULL);
        if (!result && time_out) memcpy(time_out, &value, sizeof value);
        if (!result && zone_out) memcpy(zone_out, &zone, sizeof zone);
        return (uint32_t)result;
    }
    if (op == SYSMODULE) {
        int32_t (ABI *fn)(uint16_t) = (void *)runtime_content_resolve(name);
        return (uint32_t)fn((uint16_t)a);
    }
    if (op == CONTENT_INIT) {
        const unsigned char *init = span(s, a, 32, 1);
        unsigned char *boot = span(s, b, 40, 2);
        if (!init || !boot) return UINT32_C(0x80d90002);
        int32_t (ABI *fn)(const unsigned char *, unsigned char *) = (void *)runtime_content_resolve(name);
        return (uint32_t)fn(init, boot);
    }
    if (op == CONTENT_PARAM) {
        unsigned char *slot = span(s, b, sizeof(int32_t), 2);
        if (!slot) return UINT32_C(0x80d90002);
        int32_t value;
        int32_t (ABI *fn)(uint32_t, int32_t *) = (void *)runtime_content_resolve(name);
        const uint32_t status = (uint32_t)fn((uint32_t)a, &value);
        if (!status) memcpy(slot, &value, sizeof value);
        return status;
    }
    if (op == PROC_PARAM) return AOT_BASE + s->boot->procparam;
    if (op == PTHREAD_ONCE) return start_once(s, a, b);
    if (op == HEAP_API) {
        if (!span(s, a, 8, 1)) { s->invalid_import = 1; return 0; }
        s->heap_api = a;
        return 0;
    }
    if (op == INIT_ENV) return 0; /* The standard prepare step verifies the libc RET. */
    if (op == ATEXIT) {
        if (!executable(s, a) || s->finalizer_count == MAX_FINALIZERS) return UINT32_MAX;
        s->finalizers[s->finalizer_count++] = a;
        return 0;
    }
    if (op == LIBC_EXIT) {
        s->exit_requested = 1;
        s->exit_code = (uint32_t)a;
        return 0;
    }
    if (op == TLS_ADDR) {
        const unsigned char *index = span(s, a, 16, 1);
        if (index) {
            for (uint64_t i = 0; i < s->boot->module_count; ++i) {
                const BbBootModule *m = &s->boot->modules[i];
                if (m->tls_module && m->tls_module == load64(index) && load64(index + 8) < m->tls_memsz)
                    return UINT64_C(0x670000000) + m->tls_module * 0x200000 + load64(index + 8);
            }
        }
        s->invalid_import = 1;
        return 0;
    }
    if (op == SELF) {
        void *(ABI *self)(void) = (void *)runtime_thread_resolve(name);
        return save_handle(s, self(), MAIN_THREAD);
    }

    unsigned char *slot = span(s, op == ATTR_GET ? b : a, 8, 3);
    if (!slot) return ORBIS_EINVAL;
    uintptr_t fn = op >= ATTR_INIT ? runtime_thread_resolve(name) : runtime_mutex_resolve(name);
    if (!fn) { s->invalid_import = 1; return 0; }

    void *created = NULL;
    HandleKind kind = MUTEX;
    uint32_t status;
    switch (op) {
    case MUTEX_ATTR_INIT: {
        GuestAttr *attr = NULL;
        status = ((int32_t (ABI *)(GuestAttr **))fn)(&attr);
        created = attr;
        kind = MUTEX_ATTR;
        break;
    }
    case ATTR_INIT: {
        ThreadAttr *attr = NULL;
        status = ((int32_t (ABI *)(ThreadAttr **))fn)(&attr);
        created = attr;
        kind = THREAD_ATTR;
        break;
    }
    case MUTEX_INIT: {
        const unsigned char *attr_slot = b ? span(s, b, 8, 1) : NULL;
        HostHandle *attr = attr_slot ? handle(s, load64(attr_slot), MUTEX_ATTR) : NULL;
        if (b && !attr) return ORBIS_EINVAL;
        GuestAttr *native_attr = attr ? attr->pointer : NULL;
        GuestMutex *mutex = NULL;
        status = ((int32_t (ABI *)(GuestMutex **, GuestAttr **, const char *))fn)
            (&mutex, b ? &native_attr : NULL, NULL);
        created = mutex;
        break;
    }
    case COND_INIT: {
        if (b) return ORBIS_EINVAL;
        GuestCond *cond = NULL;
        (void)c; /* runtime_mutex ignores the name. */
        status = ((int32_t (ABI *)(GuestCond **, void **, const char *))fn)(&cond, NULL, NULL);
        created = cond;
        kind = COND;
        break;
    }
    case COND_DESTROY:
    case COND_SIGNAL:
    case COND_BROADCAST: {
        const uint64_t token = load64(slot);
        HostHandle *h = handle(s, token, COND);
        if (!h && token > 1) return ORBIS_EINVAL;
        GuestCond *cond = h ? h->pointer : (GuestCond *)(uintptr_t)token;
        status = (uint32_t)((int32_t (ABI *)(GuestCond **))fn)(&cond);
        if (op == COND_DESTROY) {
            if (!status && h) {
                h->pointer = NULL;
                store64(slot, 0);
            }
            return status;
        }
        if (h || status) return status;
        created = cond;
        kind = COND;
        break;
    }
    case MUTEX_LOCK:
    case MUTEX_TRYLOCK:
    case MUTEX_UNLOCK:
    case MUTEX_DESTROY: {
        const uint64_t token = load64(slot);
        HostHandle *h = handle(s, token, MUTEX);
        if (!h && (op == MUTEX_UNLOCK || token > 1)) return ORBIS_EINVAL;
        GuestMutex *mutex = h ? h->pointer : (GuestMutex *)(uintptr_t)token;
        status = ((int32_t (ABI *)(GuestMutex **))fn)(&mutex);
        if (!status && op == MUTEX_DESTROY && h) {
            h->pointer = NULL;
            store64(slot, 2);
        }
        if (h || status || op == MUTEX_DESTROY) return status;
        created = mutex;
        break;
    }
    case MUTEX_ATTR_TYPE:
    case MUTEX_ATTR_DESTROY: {
        HostHandle *h = handle(s, load64(slot), MUTEX_ATTR);
        if (!h) return ORBIS_EINVAL;
        GuestAttr *attr = h->pointer;
        if (op == MUTEX_ATTR_TYPE) return (uint32_t)((int32_t (ABI *)(GuestAttr **, int))fn)(&attr, (int)b);
        status = ((int32_t (ABI *)(GuestAttr **))fn)(&attr);
        if (!status) { h->pointer = NULL; store64(slot, 0); }
        return status;
    }
    case ATTR_GET:
    case ATTR_AFFINITY:
    case ATTR_DESTROY:
    case ATTR_SET_WORD:
    case ATTR_SET_INT:
    case ATTR_SET_PARAM: {
        HostHandle *h = handle(s, load64(slot), THREAD_ATTR);
        if (!h) return ORBIS_EINVAL;
        ThreadAttr *attr = h->pointer;
        if (op == ATTR_SET_WORD) return (uint32_t)((int32_t (ABI *)(ThreadAttr **, uint64_t))fn)(&attr, b);
        if (op == ATTR_SET_INT) return (uint32_t)((int32_t (ABI *)(ThreadAttr **, int))fn)(&attr, (int)b);
        if (op == ATTR_SET_PARAM) {
            const unsigned char *in = span(s, b, sizeof(int), 1);
            int param;
            if (!in) return ORBIS_EINVAL;
            memcpy(&param, in, sizeof param);
            return (uint32_t)((int32_t (ABI *)(ThreadAttr **, const int *))fn)(&attr, &param);
        }
        if (op == ATTR_GET) {
            HostHandle *thread = handle(s, a, MAIN_THREAD);
            if (!thread) return ORBIS_EINVAL;
            return (uint32_t)((int32_t (ABI *)(void *, ThreadAttr **))fn)(thread->pointer, &attr);
        }
        if (op == ATTR_AFFINITY) {
            unsigned char *out = span(s, b, 8, 2);
            uint64_t mask;
            if (!out) return ORBIS_EINVAL;
            status = ((int32_t (ABI *)(ThreadAttr **, uint64_t *))fn)(&attr, &mask);
            if (!status) store64(out, mask);
            return status;
        }
        status = ((int32_t (ABI *)(ThreadAttr **))fn)(&attr);
        if (!status) { h->pointer = NULL; store64(slot, 0); }
        return status;
    }
    default:
        s->invalid_import = 1;
        return 0;
    }
    if (!status) {
        const uint64_t token = save_handle(s, created, kind);
        if (!token) return ORBIS_ENOMEM;
        store64(slot, token);
    }
    return status;
}

static void on_import(uc_engine *u, uint64_t address, uint32_t size, void *context) {
    (void)size;
    Startup *s = context;
    const uint64_t delta = address - BB_AOT_IMPORT_BASE;
    const uint64_t idx = delta / BB_AOT_IMPORT_STRIDE;
    if (delta % BB_AOT_IMPORT_STRIDE || idx >= s->boot->import_count) {
        s->invalid_import = 1;
        uc_emu_stop(u);
        return;
    }
    const char *name = s->boot->names[idx];
    const uint64_t args[] = {read_reg(u, UC_X86_REG_RDI), read_reg(u, UC_X86_REG_RSI),
        read_reg(u, UC_X86_REG_RDX), read_reg(u, UC_X86_REG_RCX),
        read_reg(u, UC_X86_REG_R8), read_reg(u, UC_X86_REG_R9)};
    const BbMemoryImport mem = bb_aot_memory_import(name);
    const Import op = import_kind(name);
    const int posix_sync = op >= MUTEX_INIT && op <= COND_BROADCAST && strstr(name, "#I#J");
    const char *native_name = name;
    if (posix_sync && op == MUTEX_INIT) native_name = "cmo1RIYva9o";
    if (posix_sync && op == COND_INIT) native_name = "2Tb92quprl0";
    uint64_t value = mem ? bb_aot_memory_call(mem, name, args, memory_span, s)
        : op >= SEMA_CREATE && op <= SEMA_DELETE ? dispatch_sema(s, op, name, args)
        : dispatch(s, op, native_name, args[0], args[1], args[2]);
    if (posix_sync) value &= UINT16_MAX;
    if (bb_aot_memory_failed()) s->invalid_import = 1;
    if (s->invalid_import || s->exit_requested || s->callback_entry) uc_emu_stop(u);
    else write_reg(u, UC_X86_REG_RAX, value);
}

static void on_translated_leaf(uc_engine *u, uint64_t address, uint32_t size, void *context) {
    (void)address;
    (void)size;
    Startup *s = context;
    const uint64_t sp = read_reg(u, UC_X86_REG_RSP);
    unsigned char *ret = span(s, sp, 8, 1);
    if (ret && load64(ret) == AOT_RETURN &&
        inside(BB_AOT_STACK_BASE, STACK_SIZE, sp, 8)) {
        s->pending_aot = 1;
        uc_emu_stop(u);
    }
}

static uc_err resume_translated_leaf(Startup *s) {
    uc_engine *u = s->engine;
    BbCpuState cpu = {.rip = read_reg(u, UC_X86_REG_RIP), .rflags = read_reg(u, UC_X86_REG_RFLAGS)};
    for (size_t i = 0; i < sizeof gpr / sizeof *gpr; ++i) cpu.gpr[i] = read_reg(u, gpr[i]);
    BbGuestMemory window = {.bytes = s->stack + (cpu.gpr[4] - BB_AOT_STACK_BASE),
                            .guest_base = cpu.gpr[4], .byte_size = 8, .permissions = 3};
    entry_libc_finish(&cpu, s->regions, &window);
    if (cpu.status || cpu.rip != AOT_RETURN) return UC_ERR_EXCEPTION;
    for (size_t i = 0; i < sizeof gpr / sizeof *gpr; ++i) write_reg(u, gpr[i], cpu.gpr[i]);
    const uint64_t defined = UINT64_C(0x8c5);
    const uint64_t previous = read_reg(u, UC_X86_REG_RFLAGS);
    write_reg(u, UC_X86_REG_RFLAGS, (previous & ~defined) | (cpu.rflags & defined));
    write_reg(u, UC_X86_REG_RIP, cpu.rip);
    ++s->aot_calls;
    return UC_ERR_OK;
}

static int resume_avx(Startup *s, uint64_t rip) {
    for (size_t i = 0; i < sizeof aot_avx_entries / sizeof *aot_avx_entries; ++i) {
        if (rip != AOT_BASE + aot_avx_entries[i].offset) continue;
        const size_t size = aot_avx_entries[i].size;
        unsigned char code[15];
        if (uc_mem_read(s->engine, rip, code, size) || memcmp(code, aot_avx_entries[i].bytes, size))
            return 0;
        if (!inside(AOT_BASE + AOT_AVX_PROBE, sizeof aot_avx_probe, rip, size)) {
            if (!executable(s, rip) || !executable(s, rip + size - 1))
                return 0;
        }

        const uint64_t flags = read_reg(s->engine, UC_X86_REG_RFLAGS);
        BbCpuState cpu = {.rip = rip, .rflags = flags, .mxcsr = (uint32_t)read_reg(s->engine, UC_X86_REG_MXCSR)};
        BbGuestRegions bridge = {.region_limit = s->regions->region_limit};
        BbGuestMemory operand = {0};
        if (aot_avx_entries[i].memory_size) {
            for (size_t reg = 0; reg < sizeof gpr / sizeof *gpr; ++reg)
                cpu.gpr[reg] = read_reg(s->engine, gpr[reg]);
            uint64_t address = (uint64_t)aot_avx_entries[i].displacement;
            if (aot_avx_entries[i].rip_relative) address += rip + size;
            if (aot_avx_entries[i].base >= 0) address += cpu.gpr[aot_avx_entries[i].base];
            if (aot_avx_entries[i].index >= 0)
                address += cpu.gpr[aot_avx_entries[i].index] * aot_avx_entries[i].scale;
            const uint64_t bytes = aot_avx_entries[i].memory_size;
            unsigned char *backing = span(s, address, bytes, 1);
            if (!backing) {
                fprintf(stderr, "AVX operand outside readable guest memory at %#" PRIx64 "\n", address);
                return 0;
            }
            operand = (BbGuestMemory){.bytes = backing, .guest_base = address, .byte_size = bytes, .permissions = 1};
            bridge.regions = &operand;
            bridge.count = 1;
        }
        for (int reg = 0; reg < 16; ++reg) {
            uint64_t lanes[4];
            if (uc_reg_read(s->engine, UC_X86_REG_YMM0 + reg, lanes)) return 0;
            memcpy(cpu.xmm[reg], lanes, sizeof cpu.xmm[reg]);
            memcpy(bridge.ymm_high[reg], lanes + 2, sizeof bridge.ymm_high[reg]);
        }
        BbGuestMemory unused_stack = {0};
        aot_avx_entries[i].entry(&cpu, &bridge, &unused_stack);
        if (cpu.status || cpu.rip != rip + size) return 0;
        for (int reg = 0; reg < 16; ++reg) {
            uint64_t lanes[4];
            memcpy(lanes, cpu.xmm[reg], sizeof cpu.xmm[reg]);
            memcpy(lanes + 2, bridge.ymm_high[reg], sizeof bridge.ymm_high[reg]);
            if (uc_reg_write(s->engine, UC_X86_REG_YMM0 + reg, lanes)) return 0;
        }
        write_reg(s->engine, UC_X86_REG_MXCSR, cpu.mxcsr);
        if (cpu.rflags != flags) write_reg(s->engine, UC_X86_REG_RFLAGS, cpu.rflags);
        write_reg(s->engine, UC_X86_REG_RIP, cpu.rip);
        ++s->avx_calls;
        return 1;
    }
    return 0;
}

static void on_avx(uc_engine *u, uint64_t address, uint32_t size, void *context) {
    (void)address; (void)size;
    Startup *s = context;
    s->pending_avx = 1;
    uc_emu_stop(u);
}

static bool on_invalid_memory(uc_engine *u, uc_mem_type type, uint64_t address, int size,
                              int64_t value, void *context) {
    (void)u; (void)type; (void)value;
    Startup *s = context;
    s->fault_address = address;
    s->fault_size = size;
    return false;
}

static uint64_t round_guest_page(uint64_t n) { return (n + 4095) & ~UINT64_C(4095); }

static int map_guest(Startup *s) {
    uc_engine *u = s->engine;
    for (uint64_t i = 0; i < s->boot->segment_count; ++i) {
        const BbBootSegment *r = &s->boot->segments[i];
        if (!r->size) continue;
        unsigned rights = (r->flags & 1 ? UC_PROT_EXEC : 0) |
                          (r->flags & 2 ? UC_PROT_WRITE : 0) | (r->flags & 4 ? UC_PROT_READ : 0);
        if (uc_mem_map_ptr(u, AOT_BASE + r->address, round_guest_page(r->size), rights,
                           s->boot->image + r->address)) return 0;
    }
    for (uint64_t i = 0; i < s->regions->count; ++i) {
        const BbGuestMemory *r = &s->regions->regions[i];
        if (r->guest_base < AOT_RETURN || r->guest_base >= BB_AOT_SCRATCH_BASE) continue;
        if (uc_mem_map_ptr(u, r->guest_base, round_guest_page(r->byte_size),
                           UC_PROT_READ | UC_PROT_WRITE, r->bytes)) return 0;
    }
    if (uc_mem_map_ptr(u, BB_AOT_STACK_BASE, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE, s->stack))
        return 0;

    const unsigned char ret = 0xc3;
    for (uint64_t i = 0; i < s->boot->import_count; ++i) {
        const uint64_t at = BB_AOT_IMPORT_BASE + i * BB_AOT_IMPORT_STRIDE;
        Import op = import_kind(s->boot->names[i]);
        if (op == UNSUPPORTED && !bb_aot_memory_import(s->boot->names[i])) continue;
        if (op == INIT_ENV) {
            const uint64_t bound = AOT_BASE + s->boot->bindings[i];
            const unsigned char *entry = span(s, bound, 1, 1);
            if (s->boot->binding_kinds[i] != 1 || !entry || !executable(s, bound) || *entry != ret)
                return 0;
        }
        if (op < STACK_CANARY) {
            if (uc_mem_map(u, at, 4096, UC_PROT_EXEC | UC_PROT_READ) ||
                uc_mem_write(u, at, &ret, sizeof ret)) return 0;
        } else {
            /* The native runtime uses a process-wide canary and an SDK marker. */
            const uint64_t value = op == NEED_LIBC ? 1 : UINT64_C(0xd47dc4bd57234b00);
            if (uc_mem_map(u, at, 4096, UC_PROT_READ) || uc_mem_write(u, at, &value, sizeof value))
                return 0;
        }
    }
    const char path[] = "/app0/eboot.bin";
    const uint64_t params[] = {1, BB_AOT_SCRATCH_BASE + 64, 0};
    return !uc_mem_map_ptr(u, BB_AOT_SCRATCH_BASE, sizeof s->scratch,
                           UC_PROT_READ | UC_PROT_WRITE, s->scratch) &&
           !uc_mem_write(u, BB_AOT_SCRATCH_BASE, params, sizeof params) &&
           !uc_mem_write(u, BB_AOT_SCRATCH_BASE + 64, path, sizeof path) &&
           !uc_mem_map(u, GUEST_FINALIZER, 4096, UC_PROT_READ | UC_PROT_EXEC) &&
           !uc_mem_write(u, GUEST_FINALIZER, &ret, sizeof ret) &&
           !uc_mem_write(u, GUEST_ONCE_RETURN, &ret, sizeof ret) &&
           !uc_mem_map(u, AOT_BASE + AOT_AVX_PROBE, 4096, UC_PROT_READ | UC_PROT_EXEC) &&
           !uc_mem_write(u, AOT_BASE + AOT_AVX_PROBE, aot_avx_probe, sizeof aot_avx_probe);
}

static uc_err execute_guest(Startup *s, uint64_t pc, uint64_t end) {
    s->pending_aot = 0;
    s->fault_size = 0;
    const uint64_t deadline = runtime_wait_clock() +
        (s->booting_eboot ? UINT64_C(25000000000) : UINT64_C(5000000000));
    const size_t instruction_budget = s->booting_eboot ? 500000000 : 3000000;
    const size_t initial_avx = s->avx_calls;
    for (;;) {
        const uint64_t now = runtime_wait_clock();
        if (now >= deadline) return UC_ERR_RESOURCE;
        s->pending_avx = 0;
        if (pc == end) return UC_ERR_OK;
        const uc_err error = uc_emu_start(s->engine, pc, end, (deadline - now) / 1000 + 1, instruction_budget);
        if (!error && s->callback_entry) {
            pc = s->callback_entry;
            s->callback_entry = 0;
            continue;
        }
        if (!error && s->pending_aot) return resume_translated_leaf(s);
        if (!s->pending_avx && error != UC_ERR_INSN_INVALID) {
            if (!error && !s->exit_requested && !s->invalid_import &&
                read_reg(s->engine, UC_X86_REG_RIP) != end) {
                size_t timed_out = 0;
                uc_query(s->engine, UC_QUERY_TIMEOUT, &timed_out);
                fprintf(stderr, "Guest execution exhausted its %s budget\n", timed_out ? "time" : "instruction");
                return UC_ERR_RESOURCE;
            }
            return error;
        }
        if (s->avx_calls - initial_avx >= 128) return UC_ERR_RESOURCE;
        const uint64_t rip = read_reg(s->engine, UC_X86_REG_RIP);
        if (!resume_avx(s, rip)) return error ? error : UC_ERR_INSN_INVALID;
        pc = read_reg(s->engine, UC_X86_REG_RIP);
    }
}

static uc_err call_guest(Startup *s, uint64_t pc, uint64_t arg0, uint64_t arg1) {
    const uint64_t sp = BB_AOT_STACK_BASE + STACK_SIZE - 8;
    store64(s->stack + STACK_SIZE - 8, AOT_RETURN);
    write_reg(s->engine, UC_X86_REG_RSP, sp);
    write_reg(s->engine, UC_X86_REG_RDI, arg0);
    write_reg(s->engine, UC_X86_REG_RSI, arg1);
    write_reg(s->engine, UC_X86_REG_RDX, 0);
    return execute_guest(s, pc, AOT_RETURN);
}

static int reached_return(const Startup *s) {
    return read_reg(s->engine, UC_X86_REG_RIP) == AOT_RETURN &&
           read_reg(s->engine, UC_X86_REG_RSP) == BB_AOT_STACK_BASE + STACK_SIZE;
}

static int run_finalizers(Startup *s) {
    unsigned remaining = MAX_FINALIZERS;
    while (s->finalizer_count && remaining--) {
        const uint64_t callback = s->finalizers[--s->finalizer_count];
        if (call_guest(s, callback, 0, 0) || !reached_return(s) ||
            s->invalid_import || s->exit_requested) return 0;
    }
    return !s->finalizer_count;
}

static int verify_x87(Startup *s) {
    /* fninit; fld1; fld1; faddp; fstp qword [rdi]; ret */
    const unsigned char check[] = {0xdb,0xe3,0xd9,0xe8,0xd9,0xe8,0xde,0xc1,0xdd,0x1f,0xc3};
    const uint64_t code = GUEST_FINALIZER + 16;
    const uint64_t data = BB_AOT_SCRATCH_BASE + 256;
    uint64_t bits = 0;
    if (uc_mem_write(s->engine, code, check, sizeof check) || call_guest(s, code, data, 0) ||
        !reached_return(s) || uc_mem_read(s->engine, data, &bits, sizeof bits) ||
        bits != UINT64_C(0x4000000000000000)) return 0;
    printf("Compatibility x87 probe returned 2.0\n");
    return 1;
}

static int verify_finalizers(Startup *s) {
    const uint64_t word = BB_AOT_SCRATCH_BASE + 264;
    const uint64_t entry = GUEST_FINALIZER + 64;
    /* movabs rax, word; shl qword [rax], 4; add byte [rax], n; ret */
    unsigned char code[] = {0x48,0xb8,0,0,0,0,0,0,0,0,0x48,0xc1,0x20,4,0x80,0x00,1,0xc3};
    store64(code + 2, word);
    if (uc_mem_write(s->engine, entry, code, sizeof code)) return 0;
    code[16] = 2;
    if (uc_mem_write(s->engine, entry + 32, code, sizeof code)) return 0;
    s->finalizers[s->finalizer_count++] = entry;
    s->finalizers[s->finalizer_count++] = entry + 32;
    uint64_t value = 0;
    if (!run_finalizers(s) || uc_mem_read(s->engine, word, &value, sizeof value) || value != 0x21)
        return 0;
    puts("Compatibility finalizer probe returned callbacks in LIFO order");
    return 1;
}

static int verify_sync(Startup *s) {
    const uint64_t slot = BB_AOT_SCRATCH_BASE + 288;
    if (dispatch_rwlock(s, RW_INIT, "6ULAa0fq4jA", slot, 0) ||
        dispatch_rwlock(s, RW_READ, "Ox9i0c7L5w0", slot, 0) ||
        dispatch_rwlock(s, RW_TRY_WRITE, "bIHoZCTomsI", slot, 0) != ORBIS_EBUSY ||
        dispatch_rwlock(s, RW_DESTROY, "BB+kb08Tl9A", slot, 0) != ORBIS_EBUSY ||
        dispatch_rwlock(s, RW_UNLOCK, "+L98PIbGttk", slot, 0) ||
        dispatch_rwlock(s, RW_WRITE, "mqdNorrB+gI", slot, 0) ||
        dispatch_rwlock(s, RW_UNLOCK, "+L98PIbGttk", slot, 0) ||
        dispatch_rwlock(s, RW_DESTROY, "BB+kb08Tl9A", slot, 0) ||
        load64(s->scratch + 288) != 1)
        return 0;

    memcpy(s->scratch + 320, "startup probe", sizeof "startup probe");
    const uint64_t create[6] = {slot, BB_AOT_SCRATCH_BASE + 320, 0, 0, 1, 0};
    if (dispatch_sema(s, SEMA_CREATE, "188x57JYp0g", create)) return 0;
    uint32_t id;
    memcpy(&id, s->scratch + 288, sizeof id);
    uint64_t args[6] = {id, 1, BB_AOT_SCRATCH_BASE + 296};
    if (dispatch_sema(s, SEMA_WAIT, "Zxa0VhQVTsk", args) != UINT32_C(0x8002003c) ||
        dispatch_sema(s, SEMA_SIGNAL, "4czppHBiriw", args) ||
        dispatch_sema(s, SEMA_WAIT, "Zxa0VhQVTsk", args) ||
        dispatch_sema(s, SEMA_DELETE, "R1Jvn8bSCW8", args))
        return 0;
    puts("Startup synchronization probe verified read-write locks and semaphores");
    return 1;
}

static int verify_once(Startup *s) {
    uint64_t import = 0;
    for (uint64_t i = 0; i < s->boot->import_count; ++i)
        if (import_kind(s->boot->names[i]) == PTHREAD_ONCE) {
            import = BB_AOT_IMPORT_BASE + i * BB_AOT_IMPORT_STRIDE;
            break;
        }
    if (!import) return 1;
    const uint64_t control = BB_AOT_SCRATCH_BASE + 352;
    const uint64_t counter = BB_AOT_SCRATCH_BASE + 360;
    /* movabs rax, import; jmp rax. The callback increments a guest word. */
    unsigned char caller[] = {0x48,0xb8,0,0,0,0,0,0,0,0,0xff,0xe0};
    unsigned char callback[] = {0x48,0xb8,0,0,0,0,0,0,0,0,0x48,0xff,0x00,0xc3};
    store64(caller + 2, import);
    store64(callback + 2, counter);
    if (uc_mem_write(s->engine, GUEST_ONCE_FIXTURE, caller, sizeof caller) ||
        uc_mem_write(s->engine, GUEST_ONCE_FIXTURE_CALLBACK, callback, sizeof callback))
        return 0;
    s->verifying_once = 1;
    for (unsigned attempt = 0; attempt < 2; ++attempt)
        if (call_guest(s, GUEST_ONCE_FIXTURE, control, GUEST_ONCE_FIXTURE_CALLBACK) ||
            !reached_return(s) || read_reg(s->engine, UC_X86_REG_RAX) || s->once_depth)
            return 0;
    s->verifying_once = 0;
    if (load64(s->scratch + 352) != 1 || load64(s->scratch + 360) != 1) return 0;
    puts("Pthread once probe verified a guest callback ran exactly once");
    return 1;
}

static int verify_avx_handoff(Startup *s) {
    const uint64_t a[] = {1, 2, 3, 4};
    const uint64_t b[] = {7, 4, 5, 6};
    uint64_t result[4];
    const size_t before = s->avx_calls;
    const uint64_t broadcast = UINT64_C(0x3f800000);
    store64(s->scratch + 272, broadcast);
    if (uc_reg_write(s->engine, UC_X86_REG_YMM2, a) || uc_reg_write(s->engine, UC_X86_REG_YMM3, b) ||
        call_guest(s, AOT_BASE + AOT_AVX_PROBE, BB_AOT_SCRATCH_BASE + 272, 0) || !reached_return(s) ||
        uc_reg_read(s->engine, UC_X86_REG_YMM2, result) ||
        result[0] != (a[0] ^ b[0]) || result[1] != (a[1] ^ b[1]) || result[2] || result[3])
        return 0;
    if (uc_reg_read(s->engine, UC_X86_REG_YMM3, result) ||
        result[0] != b[0] || result[1] != b[1] || result[2] || result[3])
        return 0;
    const uint64_t pair = broadcast | (broadcast << 32);
    if (uc_reg_read(s->engine, UC_X86_REG_YMM4, result) ||
        result[0] != pair || result[1] != pair || result[2] || result[3]) return 0;
    const uint64_t zero[] = {0, 0, 0, 0};
    if (s->avx_calls != before + AOT_AVX_PROBE_SITES ||
        uc_reg_write(s->engine, UC_X86_REG_YMM2, zero) || uc_reg_write(s->engine, UC_X86_REG_YMM3, zero) ||
        uc_reg_write(s->engine, UC_X86_REG_YMM4, zero))
        return 0;
    printf("AVX handoff verified: %zu translated instructions, %zu registered game sites\n",
           s->avx_calls - before, sizeof aot_avx_entries / sizeof *aot_avx_entries - (size_t)AOT_AVX_PROBE_SITES);
    /* If the image contains the audited VXORPS xmm0,xmm0,xmm0 form, execute
     * its original site as a single instruction against seeded YMM state. */
    const unsigned char xor_self[] = {0xc5, 0xf8, 0x57, 0xc0};
    for (size_t i = AOT_AVX_PROBE_SITES; i < sizeof aot_avx_entries / sizeof *aot_avx_entries; ++i) {
        if (aot_avx_entries[i].size != sizeof xor_self ||
            memcmp(aot_avx_entries[i].bytes, xor_self, sizeof xor_self))
            continue;
        const uint64_t pc = AOT_BASE + aot_avx_entries[i].offset;
        const size_t count = s->avx_calls;
        if (uc_reg_write(s->engine, UC_X86_REG_YMM0, a) || execute_guest(s, pc, pc + sizeof xor_self) ||
            read_reg(s->engine, UC_X86_REG_RIP) != pc + sizeof xor_self ||
            s->avx_calls != count + 1 || uc_reg_read(s->engine, UC_X86_REG_YMM0, result) ||
            memcmp(result, zero, sizeof result))
            return 0;
        printf("Game AVX site verified at image offset %#" PRIx64 "\n", aot_avx_entries[i].offset);
        break;
    }
    return 1;
}

static void report_stop(const Startup *s, const char *phase, uc_err error) {
    const uint64_t rip = read_reg(s->engine, UC_X86_REG_RIP);
    const uint64_t index = (rip - BB_AOT_IMPORT_BASE) / BB_AOT_IMPORT_STRIDE;
    printf("%s stopped at guest RIP %#" PRIx64 " (%s)", phase, rip, uc_strerror(error));
    if (index < s->boot->import_count)
        printf(", import %s (%s)", s->boot->names[index], runtime_import_name(s->boot->names[index]));
    if (s->fault_size)
        printf(", fault address %#" PRIx64 " size %d, rsp %#" PRIx64,
               s->fault_address, s->fault_size, read_reg(s->engine, UC_X86_REG_RSP));
    puts("");
    if (error == UC_ERR_WRITE_UNMAPPED || error == UC_ERR_READ_UNMAPPED) {
        uint64_t frame = read_reg(s->engine, UC_X86_REG_RBP);
        for (unsigned depth = 0; depth < 8 && inside(BB_AOT_STACK_BASE, STACK_SIZE, frame, 16); ++depth) {
            const unsigned char *slot = span(s, frame, 16, 1);
            if (!slot) break;
            printf("  guest return %#" PRIx64 "\n", load64(slot + 8));
            const uint64_t parent = load64(slot);
            if (parent <= frame) break;
            frame = parent;
        }
    }
}

int bb_aot_startup(const BbBootImage *boot, BbGuestRegions *regions) {
    Startup s = {.boot = boot, .regions = regions};
    uc_err err = uc_open(UC_ARCH_X86, UC_MODE_64, &s.engine);
    if (err) return 1;
    s.stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    int result = 1;
    uc_hook import_hook, leaf_hook, fault_hook, once_hook;
    if (s.stack == MAP_FAILED || uc_ctl_set_cpu_model(s.engine, UC_CPU_X86_HASWELL) ||
        !map_guest(&s) || !bb_aot_memory_attach(s.engine) ||
        uc_hook_add(s.engine, &fault_hook, UC_HOOK_MEM_INVALID, on_invalid_memory, &s, 1, 0) ||
        uc_hook_add(s.engine, &once_hook, UC_HOOK_CODE, on_once_return, &s, GUEST_ONCE_RETURN, GUEST_ONCE_RETURN) ||
        uc_hook_add(s.engine, &import_hook, UC_HOOK_CODE, on_import, &s,
                                     BB_AOT_IMPORT_BASE, BB_AOT_IMPORT_BASE + boot->import_count * BB_AOT_IMPORT_STRIDE - 1)) {
        fputs("ARM64 compatibility engine setup failed\n", stderr);
        goto done;
    }
    const uint64_t leaf = AOT_BASE + AOT_LIBC_FINISH;
    const unsigned char *leaf_bytes = span(&s, leaf, sizeof aot_libc_finish, 1);
    if (!leaf_bytes || !executable(&s, leaf) ||
        memcmp(leaf_bytes, aot_libc_finish, sizeof aot_libc_finish) ||
        uc_hook_add(s.engine, &leaf_hook, UC_HOOK_CODE, on_translated_leaf, &s, leaf, leaf)) {
        fputs("ARM64 translated libc leaf does not match the image\n", stderr);
        goto done;
    }
    for (size_t i = 0; i < sizeof aot_avx_entries / sizeof *aot_avx_entries; ++i) {
        const uint64_t address = AOT_BASE + aot_avx_entries[i].offset;
        uc_hook avx_hook;
        if (uc_hook_add(s.engine, &avx_hook, UC_HOOK_CODE, on_avx, &s, address, address)) {
            fputs("ARM64 AVX hook setup failed\n", stderr);
            goto done;
        }
    }
    write_reg(s.engine, UC_X86_REG_FS_BASE, regions->thread_pointer);
    write_reg(s.engine, UC_X86_REG_GS_BASE, regions->thread_pointer);
    write_reg(s.engine, UC_X86_REG_MXCSR, 0x1f80);
    if (!verify_x87(&s) || !verify_finalizers(&s) || !bb_aot_memory_verify() ||
        !verify_sync(&s) || !verify_once(&s) || !verify_avx_handoff(&s)) {
        fputs("ARM64 compatibility instruction, callback or memory probe failed\n", stderr);
        goto done;
    }

    for (uint64_t i = 0; i < boot->module_count; ++i) {
        const uint64_t entry = AOT_BASE + boot->modules[i].init;
        printf("Starting linked module %" PRIu64 " at %#" PRIx64 "\n", i, entry);
        err = call_guest(&s, entry, 0, 0);
        if (err || s.invalid_import || !reached_return(&s) || (uint32_t)read_reg(s.engine, UC_X86_REG_RAX)) {
            report_stop(&s, "Module initializer", err);
            goto done;
        }
        printf("Module %" PRIu64 " initializer returned 0\n", i);
    }
    printf("Translated module tail calls: %zu\n", s.aot_calls);
    printf("Entering eboot on ARM64 at guest RIP %#" PRIx64 "\n", AOT_BASE + boot->entry);
    s.booting_eboot = 1;
    const size_t avx_before_eboot = s.avx_calls;
    err = call_guest(&s, AOT_BASE + boot->entry, BB_AOT_SCRATCH_BASE, GUEST_FINALIZER);
    report_stop(&s, "eboot", err);
    printf("eboot AVX handoffs: %zu\n", s.avx_calls - avx_before_eboot);
    printf("Guest finalizers registered: %zu\n", s.finalizer_count);
    if (!err && s.exit_requested) {
        s.exit_requested = 0;
        if (run_finalizers(&s)) result = (int)(s.exit_code & 0xff);
    } else if (err == UC_ERR_FETCH_UNMAPPED) {
        const uint64_t rip = read_reg(s.engine, UC_X86_REG_RIP);
        if (inside(BB_AOT_IMPORT_BASE, boot->import_count * BB_AOT_IMPORT_STRIDE, rip, 1))
            result = 2; /* Reached an unmapped guest import after entering eboot. */
    }
done:
    uc_close(s.engine);
    bb_aot_memory_detach();
    if (s.stack != MAP_FAILED) munmap(s.stack, STACK_SIZE);
    free(s.handles);
    return result;
}

/* The compatibility engine holds guest TLS and its own addressed mappings. */
void runtime_guest_call_sites(uint64_t sites[3]) { sites[0] = sites[1] = sites[2] = 0; }
void runtime_thread_keys_cleanup(void) {}
void runtime_re_watch_now(uint64_t address) { (void)address; }
