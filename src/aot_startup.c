/* Bounded startup on ARM64, with an x86 guest engine and typed host imports. */
#include "aot_startup.h"
#include "aot_entries.h"
#include "aot_memory.h"
#include "pad_abi.h"
#include "rtc_abi.h"
#include "gpu/platform/gnm/guest_abi.h"
#include "gpu/platform/kernel/guest_abi.h"
#include "gpu/platform/videoout/guest_abi.h"
#include "runtime.h"
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include "aot_cpu.h"
#ifdef BB_AOT_GPU
#include "aot_gpu_fault.h"
#endif

enum { STACK_SIZE = 8 * 1024 * 1024, MAX_HANDLES = 65536, MAX_FINALIZERS = 1024, MAX_ONCE_DEPTH = 32 };
#define GUEST_FINALIZER (BB_AOT_SCRATCH_BASE + 0x1000)
#define GUEST_ONCE_RETURN (GUEST_FINALIZER + 0x100)
#define GUEST_ONCE_FIXTURE (GUEST_FINALIZER + 0x180)
#define GUEST_ONCE_FIXTURE_CALLBACK (GUEST_FINALIZER + 0x1a0)
#define GUEST_THREAD_FIXTURE (GUEST_FINALIZER + 0x200)
#define THREAD_BASE UINT64_C(0x6a0000000)
#define THREAD_STRIDE UINT64_C(0x2000000)
#define THREAD_TLS_OFFSET (THREAD_STRIDE / 2)
#define TLS_BASE UINT64_C(0x670000000)
#define TLS_STRIDE UINT64_C(0x200000)
#define MAX_WORKERS 64
#define ERRNO_OFFSET 2048
#define OPAQUE_BASE UINT64_C(0x690000000)
#define ORBIS_EINVAL UINT32_C(0x80020016)

typedef struct GuestAttr GuestAttr;
typedef struct GuestCond GuestCond;
typedef struct GuestMutex GuestMutex;
typedef struct ThreadAttr ThreadAttr;
typedef struct Rwlock Rwlock;
typedef struct GuestTime GuestTime;
typedef struct GuestImport GuestImport;
typedef enum { MUTEX, MUTEX_ATTR, THREAD_ATTR, COND, MAIN_THREAD, RWLOCK, WORKER_THREAD } HandleKind;
typedef struct {
    void *pointer;
    HandleKind kind;
    uint64_t generation, mutex_owner;
    unsigned mutex_depth;
    int mutex_type;
} HostHandle;
typedef struct { uint64_t control, caller_sp; } OnceFrame;
typedef struct CondWaiter {
    struct CondWaiter *next;
    uint64_t token;
    int signaled;
} CondWaiter;
typedef struct Startup Startup;
typedef struct Worker Worker;
typedef struct {
    OnceFrame once_frames[MAX_ONCE_DEPTH];
    size_t once_depth;
    uint64_t callback_entry;
    int invalid_import, exit_requested;
    uint32_t exit_code;
    BbAotCpu cpu;
    Worker *worker;
    uint64_t stack_base, stack_size, tls_base;
    size_t errno_offset;
    uint64_t pending_import;
    uint64_t instructions;
    uint64_t args[6];
    int explicit_thread_exit;
    uint64_t thread_result;
} Execution;

typedef struct {
    unsigned char *bytes;
    uint64_t base, size;
} ThreadMapping;

struct Worker {
    Startup *startup;
    Execution exec;
    pthread_t host;
    uint64_t entry, argument, token, thread_pointer;
    BbThreadOptions options;
    ThreadMapping mappings[9];
    size_t mapping_count;
    int detached, joining, finished;
    char name[32];
};

struct Startup {
    const BbBootImage *boot;
    BbGuestRegions *regions;
    BbDecoder *decoder;
    unsigned char fixtures[4096];
    unsigned char *stack;
    unsigned char scratch[4096];
    uint64_t heap_api, finalizers[MAX_FINALIZERS];
    size_t finalizer_count, handle_count, handle_capacity, aot_calls, avx_calls;
    uint64_t strcmp_calls, strcmp_steps;
    HostHandle *handles;
    GuestImport *imports;
    Execution main, *active;
    pthread_mutex_t gate;
    CondWaiter *cond_waiters;
    Worker *workers[MAX_WORKERS];
    size_t running_workers, workers_started, workers_finished;
    uint64_t boot_deadline, boot_instructions;
    int stopping, worker_failed, worker_frontier, verifying_thread;
    int verifying_once, booting_eboot, announced_local_clock, announced_nat;
#ifdef BB_AOT_GPU
    int gpu_active;
    int announced_compute_submit;
    int32_t video_handle;
    uint64_t gfx_submissions, submitted_frames, requested_flips, queue_events;
    struct {
        uint64_t ring, read_ptr;
        uint32_t dwords, signalled;
    } compute_queues[BB_GPU_GNM_MAX_COMPUTE_QUEUES];
#endif
};

typedef enum {
    UNSUPPORTED, PROC_PARAM, HEAP_API, INIT_ENV, ATEXIT, LIBC_EXIT, TLS_ADDR,
    MUTEX_INIT, MUTEX_LOCK, MUTEX_UNLOCK, MUTEX_TRYLOCK, MUTEX_DESTROY,
    MUTEX_ATTR_INIT, MUTEX_ATTR_TYPE, MUTEX_ATTR_DESTROY,
    COND_INIT, COND_DESTROY, COND_SIGNAL, COND_BROADCAST,
    SELF, ATTR_INIT, ATTR_GET, ATTR_AFFINITY, ATTR_DESTROY, ATTR_SET_WORD, ATTR_SET_INT, ATTR_SET_PARAM,
    RW_INIT, RW_DESTROY, RW_READ, RW_WRITE, RW_TRY_READ, RW_TRY_WRITE, RW_UNLOCK, RW_TIMED_READ, RW_TIMED_WRITE,
    SEMA_CREATE, SEMA_WAIT, SEMA_SIGNAL, SEMA_POLL, SEMA_CANCEL, SEMA_DELETE,
    GETTIMEOFDAY, SYSMODULE, CONTENT_INIT, CONTENT_PARAM, USER_INIT, USER_INITIAL, USER_LIST,
    USER_NAME, USER_EVENT, USER_TERMINATE, SYSTEM_STATUS, SYSTEM_EVENT, HIDE_SPLASH, COMMON_DIALOG_INIT,
    PLAYGO_INIT, PLAYGO_OPEN, PLAYGO_CHUNK_IDS, PLAYGO_LOCUS, PLAYGO_SPEED,
    SYSTEM_PARAM, NP_RESTRICTION, NET_INIT, NET_POOL_CREATE, SSL_INIT, HTTP_INIT, HTTP_TEMPLATE, HTTP_NONBLOCK,
    NETCTL_NAT, NETCTL_STATE, NETCTL_INFO, NETCTL_REGISTER, NETCTL_UNREGISTER, NETCTL_CHECK,
    NP_STATE, NP_ID, NP_REGISTER_STATE, NP_REGISTER_PRESENCE, NP_REGISTER_PLUS, NP_UNREGISTER,
    NP_CHECK, NP_TITLE, NP_MATCHING_INIT, NP_SIGNALING_INIT, NP_WEB_API_INIT,
    HTTP_EPOLL_CREATE, HTTP_ADD_HEADER, HTTP_OPTION, HTTP_WAIT, SIGPROCMASK, CLOCK_GETTIME, KERNEL_CLOCK_GETTIME,
    ERRNO_LOCATION, PROCESS_TIME, READ_TSC, TSC_FREQUENCY, KERNEL_USLEEP,
    RTC_LOCAL_CLOCK, RTC_NETWORK_TICK, RTC_SET_TIME, RTC_GET_TICK, RTC_RESOLUTION,
    RTC_TO_LOCAL, RTC_TO_UTC, RTC_FORMAT_LOCAL, RTC_SET_TICK, RTC_WEEKDAY,
    AJM_INIT, AJM_REGISTER, AUDIO_INIT, AUDIO_OPEN, AUDIO_VOLUME, AUDIO_OUTPUT, AUDIO_STATE,
    FILE_OPEN, FILE_CLOSE, FILE_STAT, FILE_FSTAT, FILE_READ, FILE_PREAD, FILE_LSEEK,
    FILE_MKDIR, FILE_GETDENTS, PTHREAD_ONCE,
    THREAD_CREATE, THREAD_JOIN, THREAD_DETACH, THREAD_YIELD, THREAD_EXIT,
    THREAD_AFFINITY_SET, THREAD_AFFINITY_GET, THREAD_PRIO_SET, THREAD_PRIO_GET,
    COND_WAIT, COND_TIMED_WAIT,
    GNM_TESS_FACTOR_RING_BASE, GNM_VALIDATE_BUFFERS, GNM_MAP_COMPUTE, GNM_INIT_COMMANDS,
    GNM_CS_SHADER, GNM_PS_SHADER, GNM_VS_SHADER, GNM_ES_SHADER, GNM_GS_SHADER, GNM_HS_SHADER, GNM_LS_SHADER,
    GNM_DING_DONG, GNM_UNMAP_COMPUTE, GNM_USER_PA_ENABLED,
    GNM_MARKER, GNM_COLOR_MARKER, GNM_POP_MARKER,
    GNM_SUBMIT, GNM_SUBMIT_FLIP, GNM_SUBMIT_DONE, GNM_SUBMITS_ALLOWED, GNM_WAIT_FLIP,
    PAD_INIT, PAD_OPEN, PAD_CLOSE, PAD_RESET, PAD_FLAG, PAD_VIBRATION, PAD_INFO, PAD_STATE,
    GPU_EQ_CREATE, GPU_EQ_DELETE, GPU_EQ_WAIT, GPU_VIDEO_OPEN, GPU_VIDEO_RATE, GPU_VIDEO_ADD_FLIP,
    GPU_VIDEO_ATTR, GPU_VIDEO_REGISTER, GPU_VIDEO_FLIP_STATUS, GPU_VIDEO_SUBMIT_FLIP,
    STACK_CANARY, NEED_LIBC,
} Import;

struct GuestImport {
    Import kind;
    BbMemoryImport memory;
    uint64_t data;
};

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
        {"EotR8a3ASf4#I#J", SELF}, {"wtkt-teR1so#I#J", ATTR_INIT},
        {"zHchY8ft5pk#I#J", ATTR_DESTROY}, {"2Q0z6rnBrTE#I#J", ATTR_SET_WORD},
        {"E+tyo3lp5Lw#I#J", ATTR_SET_INT}, {"euKRgm0Vn2M#I#J", ATTR_SET_PARAM},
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
        {"j3YMu1MVNNo#D#E", USER_INIT},
        {"CdWp0oHWGr0#D#E", USER_INITIAL}, {"fPhymKNvK-A#D#E", USER_LIST},
        {"1xxcMiGu2fo#D#E", USER_NAME}, {"yH17Q6NWtVg#D#E", USER_EVENT},
        {"bwFjS+bX9mA#D#E", USER_TERMINATE}, {"rPo6tV8D9bM#V#W", SYSTEM_STATUS},
        {"656LMQSrg6U#V#W", SYSTEM_EVENT}, {"Vo5V8KAwCmk#V#W", HIDE_SPLASH},
        {"ts6GlZOKRrE#n#o", PLAYGO_INIT}, {"M1Gma1ocrGE#n#o", PLAYGO_OPEN},
        {"73fF1MFU8hA#n#o", PLAYGO_CHUNK_IDS}, {"uWIYLFkkwqk#n#o", PLAYGO_LOCUS},
        {"4AAcTU9R3XM#n#o", PLAYGO_SPEED},
        {"uoUpLGNkygk#Z#a", COMMON_DIALOG_INIT}, {"fZo48un7LK4#V#W", SYSTEM_PARAM},
        {"A2CQ3kgSopQ#R#S", NP_RESTRICTION},
        {"JO4yuTuMoKI#J#K", NETCTL_NAT}, {"uBPlr0lbuiI#J#K", NETCTL_STATE},
        {"obuxdTiwkF8#J#K", NETCTL_INFO}, {"UJ+Z7Q+4ck0#J#K", NETCTL_REGISTER},
        {"Rqm2OnZMCz0#J#K", NETCTL_UNREGISTER}, {"iQw3iQPhvUQ#J#K", NETCTL_CHECK},
        {"eQH7nWPcAgc#R#S", NP_STATE}, {"XDncXQIJUSk#R#S", NP_ID}, {"p-o74CnoNzY#R#S", NP_ID},
        {"VfRSmPmj8Q8#R#S", NP_REGISTER_STATE}, {"uFJpaKNBAj4#R#S", NP_REGISTER_PRESENCE},
        {"GImICnh+boA#R#S", NP_REGISTER_PLUS}, {"mjjTXh+NHWY#R#S", NP_UNREGISTER},
        {"xViqJdDgKl0#R#S", NP_UNREGISTER}, {"3Zl8BePTh9Y#R#S", NP_CHECK},
        {"Ec63y59l9tw#R#S", NP_TITLE}, {"10t3e5+JPnU#P#Q", NP_MATCHING_INIT},
        {"3KOuC4RmZZU#T#U", NP_SIGNALING_INIT}, {"G3AnLNdRBjE#W#X", NP_WEB_API_INIT},
        {"Nlev7Lg8k3A#E#F", NET_INIT}, {"dgJBaeJnGpo#E#F", NET_POOL_CREATE},
        {"hdpVEUDFW3s#L#M", SSL_INIT}, {"A9cVMUtEp4Y#K#L", HTTP_INIT},
        {"0gYjPTR-6cY#K#L", HTTP_TEMPLATE}, {"s2-NPIvz+iA#K#L", HTTP_NONBLOCK},
        {"6381dWF+xsQ#K#L", HTTP_EPOLL_CREATE}, {"EY28T2bkN7k#K#L", HTTP_ADD_HEADER},
        {"f42K37mm5RM#K#L", HTTP_OPTION}, {"mSQCxzWTwVI#K#L", HTTP_OPTION},
        {"0S9tTH0uqTU#K#L", HTTP_OPTION},
        {"qISjDHrxONc#K#L", HTTP_WAIT},
        {"6xVpy0Fdq+I#p#J", SIGPROCMASK}, {"aPcyptbOiZs#p#J", SIGPROCMASK},
        {"lLMT9vJAck0#p#J", CLOCK_GETTIME}, {"4J2sUJmuHZQ#p#J", PROCESS_TIME},
        {"-2IRUCO--PM#p#J", READ_TSC}, {"1j3S3n-tTW4#p#J", TSC_FREQUENCY},
        {"QBi7HCK03hw#p#J", KERNEL_CLOCK_GETTIME}, {"9BcDykPmo1I#p#J", ERRNO_LOCATION},
        {"1jfXLRVzisc#p#J", KERNEL_USLEEP}, {"QcteRwbsnV0#I#J", KERNEL_USLEEP},
        {"ZPD1YOKI+Kw#H#I", RTC_LOCAL_CLOCK}, {"zO9UL3qIINQ#H#I", RTC_NETWORK_TICK},
        {"bDEVVP4bTjQ#H#I", RTC_SET_TIME}, {"8w-H19ip48I#H#I", RTC_GET_TICK},
        {"jMNwqYr4R-k#H#I", RTC_RESOLUTION}, {"M1TvFst-jrM#H#I", RTC_TO_LOCAL},
        {"8Yr143yEnRo#H#I", RTC_TO_UTC}, {"AxHBk3eat04#H#I", RTC_FORMAT_LOCAL},
        {"ueega6v3GUw#H#I", RTC_SET_TICK}, {"CyIK-i4XdgQ#H#I", RTC_WEEKDAY},
        {"dl+4eHSzUu4#N#O", AJM_INIT}, {"Q3dyFuwGn64#N#O", AJM_REGISTER},
        {"JfEPXVxhFqA#G#H", AUDIO_INIT}, {"ekNvsT22rsY#G#H", AUDIO_OPEN}, {"b+uAV89IlxE#G#H", AUDIO_VOLUME},
        {"QOQtbeDqsT4#G#H", AUDIO_OUTPUT},
        {"GrQ9s4IrNaQ#G#H", AUDIO_STATE},
        {"ln33zjBrfjk#B#C", GNM_TESS_FACTOR_RING_BASE},
        {"iCO804ZgzdA#B#C", GNM_VALIDATE_BUFFERS},
#ifdef BB_AOT_GPU
        {"29oKvKXzEZo#B#C", GNM_MAP_COMPUTE},
        {"A+uGq+3KFtQ#B#C", GNM_MAP_COMPUTE},
        {"nF6bFRUBRAU#B#C", GNM_INIT_COMMANDS},
        {"0H2vBYbTLHI#B#C", GNM_INIT_COMMANDS},
        {"KXltnCwEJHQ#B#C", GNM_CS_SHADER},
        {"bQVd5YzCal0#B#C", GNM_PS_SHADER}, {"4MgRw-bVNQU#B#C", GNM_PS_SHADER},
        {"gAhCn6UiU4Y#B#C", GNM_VS_SHADER}, {"V31V01UiScY#B#C", GNM_VS_SHADER},
        {"FUHG8sQ3R58#B#C", GNM_ES_SHADER}, {"vckdzbQ46SI#B#C", GNM_LS_SHADER},
        {"UJwNuMBcUAk#B#C", GNM_GS_SHADER}, {"nLM2i2+65hA#B#C", GNM_GS_SHADER},
        {"VJNjFtqiF5w#B#C", GNM_HS_SHADER}, {"GNlx+y7xPdE#B#C", GNM_HS_SHADER},
        {"bX5IbRvECXk#B#C", GNM_DING_DONG}, {"ArSg-TGinhk#B#C", GNM_UNMAP_COMPUTE},
        {"jg33rEKLfVs#B#C", GNM_USER_PA_ENABLED},
        {"W1Etj-jlW7Y#B#C", GNM_MARKER}, {"jiItzS6+22g#B#C", GNM_MARKER},
        {"aPIZJTXC+cU#B#C", GNM_COLOR_MARKER}, {"7qZVNgEu+SY#B#C", GNM_POP_MARKER},
        {"zwY0YV91TTI#B#C", GNM_SUBMIT}, {"yvZ73uQUqrk#B#C", GNM_SUBMIT_DONE},
        {"xbxNatawohc#B#C", GNM_SUBMIT_FLIP},
        {"b08AgtPlHPg#B#C", GNM_SUBMITS_ALLOWED}, {"1qXLHIpROPE#B#C", GNM_WAIT_FLIP},
        {"hv1luiJrqQM#A#B", PAD_INIT}, {"xk0AcarP3V4#A#B", PAD_OPEN},
        {"6ncge5+l5Qs#A#B", PAD_CLOSE}, {"rIZnR6eSpvk#A#B", PAD_RESET},
        {"r44mAxdSG+U#A#B", PAD_FLAG}, {"vDLMoJLde8I#A#B", PAD_FLAG},
        {"yFVnOdGxvZY#A#B", PAD_VIBRATION}, {"gjP9-KQzoUk#A#B", PAD_INFO},
        {"YndgXqQVV7c#A#B", PAD_STATE},
        {"Up36PTk687E#C#D", GPU_VIDEO_OPEN},
        {"D0OdFMjp46I#p#J", GPU_EQ_CREATE}, {"jpFjmgAC5AE#p#J", GPU_EQ_DELETE},
        {"fzyMKs9kim0#p#J", GPU_EQ_WAIT},
        {"HXzjK9yI30k#C#D", GPU_VIDEO_ADD_FLIP},
        {"CBiu4mCE1DA#C#D", GPU_VIDEO_RATE},
        {"i6-sR91Wt-4#C#D", GPU_VIDEO_ATTR},
        {"w3BY+tAEiQY#C#D", GPU_VIDEO_REGISTER},
        {"SbU3dwp80lQ#C#D", GPU_VIDEO_FLIP_STATUS},
        {"U46NwOiJpys#C#D", GPU_VIDEO_SUBMIT_FLIP},
#endif
        {"eV9wAD2riIA#p#J", FILE_STAT},
        {"E6ao34wPw+U#I#J", FILE_STAT}, {"mqQMh1zPPT8#p#J", FILE_FSTAT},
        {"DRuBt2pvICk#p#J", FILE_READ}, {"taRWhTJFTgE#p#J", FILE_GETDENTS},
        {"JGMio+21L4c#I#J", FILE_MKDIR}, {"1-LFLmRFxxM#p#J", FILE_MKDIR},
        {"1G3lF1Gg1k8#p#J", FILE_OPEN}, {"UK2Tl2DWUns#p#J", FILE_CLOSE},
        {"kBwCPsYX-m4#p#J", FILE_FSTAT}, {"Cg4srZ6TKbU#p#J", FILE_READ},
        {"+r3rMFwItV4#p#J", FILE_PREAD}, {"oib76F-12fk#p#J", FILE_LSEEK},
        {"14bOACANTBo#p#J", PTHREAD_ONCE},
        {"6UgtwV+0zb4#p#J", THREAD_CREATE}, {"onNY9Byn-W8#p#J", THREAD_JOIN},
        {"4qGrR6eoP9Y#p#J", THREAD_DETACH}, {"T72hz6ffq08#p#J", THREAD_YIELD},
        {"3kg7rT0NQIs#p#J", THREAD_EXIT},
        {"bt3CTBKmGyI#p#J", THREAD_AFFINITY_SET}, {"rcrVFJsQWRY#p#J", THREAD_AFFINITY_GET},
        {"W0Hpm2X0uPE#p#J", THREAD_PRIO_SET}, {"1tKyG7RlMJo#p#J", THREAD_PRIO_GET},
        {"WKAXJ4XBPQ4#p#J", COND_WAIT}, {"BmMjYxmew1w#p#J", COND_TIMED_WAIT},
        {"Op8TBGY5KHg#I#J", COND_WAIT}, {"27bAgiJmOh0#I#J", COND_TIMED_WAIT},
        {"OxhIB8LB-PQ#I#J", THREAD_CREATE}, {"Jmi+9w9u0E4#I#J", THREAD_CREATE},
        {"h9CcP3J0oVM#I#J", THREAD_JOIN}, {"FJrT5LuUBAU#I#J", THREAD_EXIT},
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

static int inside(uint64_t base, uint64_t size, uint64_t at, uint64_t length) {
    return at >= base && length <= size && at - base <= size - length;
}

static unsigned char *span(const Startup *s, uint64_t address, uint64_t size, uint64_t permission) {
    if (address >= BB_AOT_IMPORT_BASE && address < BB_AOT_STACK_BASE) {
        const uint64_t delta = address - BB_AOT_IMPORT_BASE;
        const uint64_t index = delta / BB_AOT_IMPORT_STRIDE, offset = delta % BB_AOT_IMPORT_STRIDE;
        if (index >= s->boot->import_count || permission != 1 ||
            s->imports[index].kind < STACK_CANARY || !inside(0, 8, offset, size)) return NULL;
        return (unsigned char *)&s->imports[index].data + offset;
    }
    if (inside(BB_AOT_STACK_BASE, STACK_SIZE, address, size))
        return s->stack + (address - BB_AOT_STACK_BASE);
    if (inside(BB_AOT_SCRATCH_BASE, sizeof s->scratch, address, size))
        return (unsigned char *)s->scratch + (address - BB_AOT_SCRATCH_BASE);
    if (address - THREAD_BASE < MAX_WORKERS * THREAD_STRIDE) {
        /* init_worker assigns each stack and its TLS a distinct 32 MiB slot. */
        const Worker *worker = s->workers[(address - THREAD_BASE) / THREAD_STRIDE];
        if (!worker || (permission & 4)) return NULL;
        for (size_t j = 0; j < worker->mapping_count; ++j) {
            const ThreadMapping *m = &worker->mappings[j];
            if (inside(m->base, m->size, address, size)) return m->bytes + (address - m->base);
        }
        return NULL;
    }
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

#ifdef BB_AOT_GPU
static uint32_t map_compute_queue(Startup *s, const char *name, const uint64_t a[6]) {
    const uint32_t dwords = (uint32_t)a[3];
    /* A compute queue retains both addresses. Only the runtime's shared
       arena provides stable, same-address memory to both processes. */
    if (!bb_aot_memory_span(a[2], (uint64_t)dwords * 4, BB_AOT_MEM_READ)) {
        fprintf(stderr, "ARM64 GPU: compute ring %#" PRIx64 " (%u dwords) outside shared memory\n", a[2], dwords);
        return BB_GPU_GNM_QUEUE_BAD_RING_BASE;
    }
    unsigned char *read_ptr = bb_aot_memory_span(a[4], sizeof(uint32_t), BB_AOT_MEM_WRITE);
    if (!read_ptr) {
        fprintf(stderr, "ARM64 GPU: compute read pointer %#" PRIx64 " outside shared memory\n", a[4]);
        return BB_GPU_GNM_QUEUE_BAD_READ_PTR;
    }
    const uintptr_t entry = bbgpu_resolve(name);
    if (!entry) return BB_GPU_GNM_QUEUE_BAD_RING_BASE;
    const int32_t result = runtime_nid_is(name, "A+uGq+3KFtQ")
        ? ((int32_t (ABI *)(uint32_t, uint32_t, uint64_t, uint32_t, uint32_t *, uint32_t))entry)
            ((uint32_t)a[0], (uint32_t)a[1], a[2], dwords, (uint32_t *)read_ptr, (uint32_t)a[5])
        : ((int32_t (ABI *)(uint32_t, uint32_t, uint64_t, uint32_t, uint32_t *))entry)
            ((uint32_t)a[0], (uint32_t)a[1], a[2], dwords, (uint32_t *)read_ptr);
    if (result > 0 && result <= BB_GPU_GNM_MAX_COMPUTE_QUEUES) {
        const size_t index = (size_t)result - 1;
        s->compute_queues[index].ring = a[2];
        s->compute_queues[index].read_ptr = a[4];
        s->compute_queues[index].dwords = dwords;
        s->compute_queues[index].signalled = 0;
        printf("ARM64 GPU: registered compute queue %d, ring %#" PRIx64
               ", read pointer %#" PRIx64 "\n", result, a[2], a[4]);
    }
    return (uint32_t)result;
}

static uint32_t init_gpu_commands(Startup *s, const char *name, uint64_t address, uint32_t dwords) {
    if (dwords < BB_GPU_GNM_HW_INIT_WORDS) return 0;
    const uint64_t bytes = BB_GPU_GNM_HW_INIT_WORDS * sizeof(uint32_t);
    uint32_t *commands = (uint32_t *)span(s, address, bytes, 2);
    uint32_t (ABI *init)(uint32_t *, uint32_t) = (void *)bbgpu_resolve(name);
    if (!commands || address % sizeof(uint32_t) || !init) return 0;
    return init(commands, BB_GPU_GNM_HW_INIT_WORDS);
}

static uint32_t emit_shader(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    /* Register counts and packet reservations in gnm_commands.cpp, in dwords.
     * Snapshot the input first in case it aliases the output. Only PS allows
     * null registers (disable the pixel shader). */
    static const struct { uint8_t regs, words, modifier; } stages[] = {
        [GNM_CS_SHADER] = {BB_GPU_GNM_CS_REG_WORDS, 25, 0},
        [GNM_PS_SHADER] = {12, 40, 0}, [GNM_VS_SHADER] = {7, 29, 1},
        [GNM_ES_SHADER] = {4, 20, 1}, [GNM_GS_SHADER] = {7, 29, 0},
        [GNM_HS_SHADER] = {7, 30, 1}, [GNM_LS_SHADER] = {4, 23, 1},
    };
    const uint32_t dwords = (uint32_t)a[1];
    if (dwords < stages[op].words || a[0] % sizeof(uint32_t)) return UINT32_MAX;
    uint32_t registers[12];
    if (a[2]) {
        const size_t size = stages[op].regs * sizeof(uint32_t);
        const unsigned char *source = span(s, a[2], size, 1);
        if (!source) return UINT32_MAX;
        memcpy(registers, source, size);
    } else if (op != GNM_PS_SHADER) return UINT32_MAX;
    uint32_t *commands = (uint32_t *)span(s, a[0], (uint64_t)dwords * 4, 2);
    const uintptr_t entry = bbgpu_resolve(name);
    if (!commands || !entry) return UINT32_MAX;
    if (stages[op].modifier)
        return (uint32_t)((int32_t (ABI *)(uint32_t *, uint32_t, const uint32_t *, uint32_t))entry)
            (commands, dwords, registers, (uint32_t)a[3]);
    return (uint32_t)((int32_t (ABI *)(uint32_t *, uint32_t, const uint32_t *))entry)
        (commands, dwords, a[2] ? registers : NULL);
}

static uint32_t compute_queue_call(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    const uint32_t queue = (uint32_t)a[0], next = (uint32_t)a[1];
    if (!queue || queue > BB_GPU_GNM_MAX_COMPUTE_QUEUES ||
        !s->compute_queues[queue - 1].dwords) return ORBIS_EINVAL;
    const size_t index = queue - 1;
    const uintptr_t entry = bbgpu_resolve(name);
    if (!entry) return ORBIS_EINVAL;
    if (op == GNM_UNMAP_COMPUTE) {
        const uint32_t result = (uint32_t)((int32_t (ABI *)(uint32_t))entry)(queue);
        if (!result) s->compute_queues[index].dwords = 0;
        return result;
    }
    const uint32_t words = s->compute_queues[index].dwords;
    if (next > words || !bb_aot_memory_span(s->compute_queues[index].ring, (uint64_t)words * 4, BB_AOT_MEM_READ) ||
        !bb_aot_memory_span(s->compute_queues[index].read_ptr, sizeof(uint32_t), BB_AOT_MEM_WRITE))
        return ORBIS_EINVAL;
    ((void (ABI *)(uint32_t, uint32_t))entry)(queue, next);
    s->compute_queues[index].signalled = 1;
    if (!s->announced_compute_submit && next) {
        printf("ARM64 GPU: signalled compute queue %u through dword %u\n", queue, next);
        s->announced_compute_submit = 1;
    }
    return 0;
}
#endif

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
                s->active->invalid_import = 1;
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
    *h = (HostHandle){.pointer = ptr, .kind = kind, .generation = generation, .mutex_type = 1};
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

static uint64_t mutex_owner(const Execution *exec) {
    return exec->worker ? exec->worker->token : BB_AOT_STACK_BASE;
}

#define ORBIS_EFAULT UINT32_C(0x8002000e)
#define ORBIS_ENOMEM UINT32_C(0x8002000c)
#define ORBIS_EBUSY UINT32_C(0x80020010)
#define ORBIS_ESRCH UINT32_C(0x80020003)
#define ORBIS_EDEADLK UINT32_C(0x8002000b)
#define ORBIS_EAGAIN UINT32_C(0x80020023)
#define ORBIS_ETIMEDOUT UINT32_C(0x8002003c)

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

#ifdef BB_AOT_GPU
/* Only the arrays describing the submission are temporary. The GPU process
 * reads commands asynchronously at their original shared guest addresses. */
enum { MAX_GFX_BUFFERS = 256 };
typedef struct {
    uint32_t *data[MAX_GFX_BUFFERS];
    uint32_t bytes[MAX_GFX_BUFFERS];
} CommandBuffers;

static int read_command_buffers(Startup *s, CommandBuffers *out, uint32_t count,
                                uint64_t pointers, uint64_t sizes, int allow_empty) {
    if (!count || count > MAX_GFX_BUFFERS) return 0;
    const unsigned char *addresses = span(s, pointers, count * sizeof(uint64_t), 1);
    const unsigned char *lengths = span(s, sizes, count * sizeof(uint32_t), 1);
    if (!addresses || !lengths) return 0;
    memcpy(out->bytes, lengths, count * sizeof(uint32_t));
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t address = load64(addresses + i * sizeof(uint64_t));
        const uint32_t bytes = out->bytes[i];
        if (allow_empty && !bytes) {
            out->data[i] = NULL;
            continue;
        }
        if (!bytes || bytes > 0x3ffffc || ((address | bytes) & 3)) return 0;
        out->data[i] = (uint32_t *)bb_aot_memory_span(address, bytes, BB_AOT_MEM_READ);
        if (!out->data[i]) return 0;
    }
    return 1;
}

static uint32_t submit_graphics(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    const uintptr_t entry = bbgpu_resolve(name);
    if (!entry) return BB_GPU_GNM_INVALID;
    if (op == GNM_SUBMIT_DONE || op == GNM_SUBMITS_ALLOWED) {
        const uint32_t result = (uint32_t)((int32_t (ABI *)(void))entry)();
        if (op == GNM_SUBMIT_DONE && !result && ++s->submitted_frames == 1)
            puts("ARM64 GPU: first sceGnmSubmitDone accepted");
        return result;
    }
    if (op == GNM_WAIT_FLIP) {
        if ((uint32_t)a[1] != 7 || (a[0] & 3) || s->video_handle <= 0 ||
            (int32_t)a[2] != s->video_handle || (uint32_t)a[3] >= BB_VIDEOOUT_MAX_BUFFERS) return UINT32_MAX;
        uint32_t *cmd = (uint32_t *)span(s, a[0], 7 * sizeof(uint32_t), 2);
        if (!cmd) return UINT32_MAX;
        return (uint32_t)((int32_t (ABI *)(uint32_t *, uint32_t, int32_t, uint32_t))entry)
            (cmd, 7, s->video_handle, (uint32_t)a[3]);
    }
    CommandBuffers draw, constant;
    const uint32_t count = (uint32_t)a[0];
    if (!read_command_buffers(s, &draw, count, a[1], a[2], 0) ||
        (a[4] && !read_command_buffers(s, &constant, count, a[3], a[4], 1))) return BB_GPU_GNM_INVALID;
    uint32_t result;
    if (op == GNM_SUBMIT_FLIP) {
        /* The guest passes arguments 7..9 above its return address. The
         * driver replaces a reserved 64-dword NOP in the final draw buffer. */
        const uint64_t sp = s->active->cpu.state.gpr[4];
        const unsigned char *stack = span(s, sp, 32, 1);
        const uint32_t size = draw.bytes[count - 1];
        if (!stack || size < 256 || s->video_handle <= 0 || (int32_t)a[5] != s->video_handle)
            return BB_GPU_GNM_INVALID;
        const uint32_t index = (uint32_t)load64(stack + 8);
        const uint32_t mode = (uint32_t)load64(stack + 16);
        const int64_t arg = (int64_t)load64(stack + 24);
        const uintptr_t tail = (uintptr_t)draw.data[count - 1] + size - 256;
        const uint32_t *packet = (const uint32_t *)bb_aot_memory_span(tail, 256, BB_AOT_MEM_READ | BB_AOT_MEM_WRITE);
        if (index >= BB_VIDEOOUT_MAX_BUFFERS || !packet || packet[0] != 0xc03e1000 ||
            (packet[1] == 0x68750778 && (packet[2] & 3))) return BB_GPU_GNM_INVALID;
        result = (uint32_t)((int32_t (ABI *)(uint32_t, uint32_t **, uint32_t *, uint32_t **, uint32_t *,
                                             uint32_t, uint32_t, uint32_t, int64_t))entry)
            (count, draw.data, draw.bytes, a[4] ? constant.data : NULL, a[4] ? constant.bytes : NULL,
             (uint32_t)a[5], index, mode, arg);
        if (!result && ++s->requested_flips == 1)
            printf("ARM64 GPU: first graphics flip requested for buffer %u\n", index);
    } else {
        const uint32_t *dcbs[MAX_GFX_BUFFERS], *ccbs[MAX_GFX_BUFFERS];
        for (uint32_t i = 0; i < count; ++i) {
            dcbs[i] = draw.data[i];
            if (a[4]) ccbs[i] = constant.data[i];
        }
        result = (uint32_t)((int32_t (ABI *)(uint32_t, const uint32_t **, uint32_t *,
                                             const uint32_t **, uint32_t *))entry)
            (count, dcbs, draw.bytes, a[4] ? ccbs : NULL, a[4] ? constant.bytes : NULL);
    }
    if (!result && ++s->gfx_submissions == 1)
        printf("ARM64 GPU: submitted first graphics commands (%u buffers)\n", count);
    return result;
}

static uint32_t insert_marker(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    /* A type-3 PM4 packet encodes its size minus two in 14 bits. */
    const uint32_t words = (uint32_t)a[1];
    if (words <= 2 || words > 0x4001 || a[0] % sizeof(uint32_t)) return UINT32_MAX;
    uint32_t *commands = (uint32_t *)span(s, a[0], words * sizeof(uint32_t), 2);
    const uintptr_t entry = bbgpu_resolve(name);
    if (!commands || !entry) return UINT32_MAX;
    if (op == GNM_POP_MARKER)
        return (uint32_t)((int32_t (ABI *)(uint32_t *, uint32_t))entry)(commands, words);

    /* The driver uses strlen. Snapshot a terminated label before it writes
     * the command buffer, including when the guest aliases the two. */
    const size_t capacity = (words - 2) * sizeof(uint32_t);
    char local[256];
    char *label = capacity <= sizeof local ? local : malloc(capacity);
    uint32_t result = UINT32_MAX;
    if (label && copy_guest_string(s, a[2], label, capacity)) {
        if (op == GNM_COLOR_MARKER)
            result = (uint32_t)((int32_t (ABI *)(uint32_t *, uint32_t, const char *, uint32_t))entry)
                (commands, words, label, (uint32_t)a[3]);
        else
            result = (uint32_t)((int32_t (ABI *)(uint32_t *, uint32_t, const char *))entry)
                (commands, words, label);
    }
    if (label != local) free(label);
    return result;
}

static uint32_t dispatch_pad(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    const uintptr_t entry = runtime_pad_resolve(name);
    if (!entry) return BB_PAD_INVALID_ARGUMENT;
    const int32_t handle = (int32_t)a[0];
    if (op == PAD_INIT) return (uint32_t)((int32_t (ABI *)(void))entry)();
    if (op == PAD_OPEN) {
        /* The SDL provider ignores the optional device-specific parameter. */
        return (uint32_t)((int32_t (ABI *)(int32_t, int32_t, int32_t, const void *))entry)
            (handle, (int32_t)a[1], (int32_t)a[2], NULL);
    }
    if (op == PAD_CLOSE || op == PAD_RESET)
        return (uint32_t)((int32_t (ABI *)(int32_t))entry)(handle);
    if (op == PAD_FLAG)
        return (uint32_t)((int32_t (ABI *)(int32_t, uint8_t))entry)(handle, (uint8_t)a[1]);
    if (op == PAD_VIBRATION) {
        const uint8_t *motors = span(s, a[1], 2, 1);
        if (!motors) return BB_PAD_INVALID_ARGUMENT;
        return (uint32_t)((int32_t (ABI *)(int32_t, const uint8_t *))entry)(handle, motors);
    }
    /* A guest buffer can be unaligned. Sample into native typed storage and
     * copy exactly one record after a successful read. */
    union { PadData data; ControllerInfo info; } sample;
    const size_t size = op == PAD_STATE ? sizeof sample.data : sizeof sample.info;
    unsigned char *out = span(s, a[1], size, 2);
    if (!out) return BB_PAD_INVALID_ARGUMENT;
    const int32_t status = op == PAD_STATE
        ? ((int32_t (ABI *)(int32_t, PadData *))entry)(handle, &sample.data)
        : ((int32_t (ABI *)(int32_t, ControllerInfo *))entry)(handle, &sample.info);
    if (!status) memcpy(out, &sample, size);
    return (uint32_t)status;
}

static uint32_t dispatch_video_startup(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    const uintptr_t entry = bbgpu_resolve(name);
    if (!entry) return ORBIS_EINVAL;
    if (op == GPU_VIDEO_OPEN) {
        if ((uint32_t)a[1] != 0 || a[3]) return BB_VIDEOOUT_INVALID_VALUE;
        const int32_t result = ((int32_t (ABI *)(int32_t, int32_t, int32_t, const void *))entry)
            ((int32_t)a[0], (int32_t)a[1], (int32_t)a[2], NULL);
        if (result > 0) {
            s->video_handle = result;
            printf("ARM64 GPU: opened VideoOut port %d\n", result);
        }
        return (uint32_t)result;
    }
    if (op == GPU_EQ_CREATE) {
        int64_t handle;
        char queue_name[34];
        unsigned char *out = span(s, a[0], sizeof handle, 2);
        if (!out || !copy_guest_string(s, a[1], queue_name, sizeof queue_name)) return ORBIS_EINVAL;
        const uint32_t result = (uint32_t)((int32_t (ABI *)(int64_t *, const char *))entry)(&handle, queue_name);
        if (!result) memcpy(out, &handle, sizeof handle);
        return result;
    }
    if (op == GPU_EQ_DELETE) return (uint32_t)((int32_t (ABI *)(int64_t))entry)((int64_t)a[0]);
    if (op == GPU_VIDEO_RATE) return (uint32_t)((int32_t (ABI *)(int32_t, int32_t))entry)
        ((int32_t)a[0], (int32_t)a[1]);
    if (op == GPU_VIDEO_ADD_FLIP) return (uint32_t)((int32_t (ABI *)(int64_t, int32_t, void *))entry)
        ((int64_t)a[0], (int32_t)a[1], (void *)(uintptr_t)a[2]);
    if (op == GPU_VIDEO_ATTR) {
        _Alignas(8) unsigned char attribute[BB_VIDEOOUT_BUFFER_ATTRIBUTE_BYTES];
        unsigned char *out = span(s, a[0], sizeof attribute, 2);
        const unsigned char *stack_arg = span(s, s->active->cpu.state.gpr[4] + 8, 8, 1);
        if (!out || !stack_arg) return BB_VIDEOOUT_INVALID_ADDRESS;
        ((void (ABI *)(void *, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t))entry)
            (attribute, (uint32_t)a[1], (uint32_t)a[2], (uint32_t)a[3], (uint32_t)a[4], (uint32_t)a[5],
             (uint32_t)load64(stack_arg));
        memcpy(out, attribute, sizeof attribute);
        return 0;
    }
    if (op == GPU_VIDEO_REGISTER) {
        const int32_t first = (int32_t)a[1], count = (int32_t)a[3];
        if (first < 0 || first > BB_VIDEOOUT_MAX_BUFFERS || count < 0 ||
            count > BB_VIDEOOUT_MAX_BUFFERS - first) return BB_VIDEOOUT_INVALID_VALUE;
        const unsigned char *list = span(s, a[2], (uint64_t)count * sizeof(uint64_t), 1);
        const unsigned char *source = span(s, a[4], BB_VIDEOOUT_BUFFER_ATTRIBUTE_BYTES, 1);
        if (!list || !source) return BB_VIDEOOUT_INVALID_ADDRESS;
        _Alignas(8) unsigned char attribute[BB_VIDEOOUT_BUFFER_ATTRIBUTE_BYTES];
        void *buffers[BB_VIDEOOUT_MAX_BUFFERS];
        memcpy(attribute, source, sizeof attribute);
        for (int32_t i = 0; i < count; ++i) {
            const uint64_t address = load64(list + i * sizeof(uint64_t));
            buffers[i] = bb_aot_memory_span(address, 1, BB_AOT_MEM_READ);
            if (!buffers[i]) return BB_VIDEOOUT_INVALID_ADDRESS;
        }
        const int32_t result = ((int32_t (ABI *)(int32_t, int32_t, void *const *, int32_t, const void *))entry)
            ((int32_t)a[0], first, buffers, count, attribute);
        if (result >= 0) printf("ARM64 GPU: registered %d display buffers\n", count);
        return (uint32_t)result;
    }
    if (op == GPU_VIDEO_FLIP_STATUS) {
        _Alignas(8) unsigned char status[BB_VIDEOOUT_FLIP_STATUS_BYTES];
        unsigned char *out = span(s, a[1], sizeof status, 2);
        if (!out) return BB_VIDEOOUT_INVALID_ADDRESS;
        const uint32_t result = (uint32_t)((int32_t (ABI *)(int32_t, void *))entry)((int32_t)a[0], status);
        if (!result) memcpy(out, status, sizeof status);
        return result;
    }
    return (uint32_t)((int32_t (ABI *)(int32_t, int32_t, int32_t, int64_t))entry)
        ((int32_t)a[0], (int32_t)a[1], (int32_t)a[2], (int64_t)a[3]);
}
#endif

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
        uint32_t timeout = 0;
        if (slot) memcpy(&timeout, slot, sizeof timeout);
        return (uint32_t)((int32_t (ABI *)(uint32_t, int32_t, uint32_t *))fn)
            ((uint32_t)a[0], (int32_t)a[1], &timeout);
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
    if (state != 0 || s->active->once_depth == MAX_ONCE_DEPTH) return ORBIS_EINVAL;

    const uint64_t sp = s->active->cpu.state.gpr[4];
    if (sp < 16 || sp % 16 != 8 || !inside(s->active->stack_base, s->active->stack_size, sp - 16, 24))
        return ORBIS_EINVAL;
    unsigned char *saved = span(s, sp - 16, 8, 2);
    if (!saved) return ORBIS_EINVAL;
    store64(saved, GUEST_ONCE_RETURN);
    state = 2;
    memcpy(control, &state, sizeof state);
    s->active->once_frames[s->active->once_depth++] = (OnceFrame){address, sp};
    s->active->callback_entry = routine;
    s->active->cpu.state.gpr[4] = sp - 16;
    return 0;
}

static void on_once_return(Startup *s) {
    const OnceFrame frame = s->active->once_depth ? s->active->once_frames[s->active->once_depth - 1] : (OnceFrame){0};
    unsigned char *control = s->active->once_depth ? span(s, frame.control, sizeof(uint32_t), 3) : NULL;
    if (!control || s->active->cpu.state.gpr[4] != frame.caller_sp - 8) {
        s->active->invalid_import = 1;
        return;
    }
    const uint32_t complete = 1;
    memcpy(control, &complete, sizeof complete);
    --s->active->once_depth;
    s->active->cpu.state.gpr[4] = frame.caller_sp;
    s->active->cpu.state.gpr[0] = 0;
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
    if (op == USER_INIT) {
        int32_t priority;
        const unsigned char *params = a ? span(s, a, sizeof priority, 1) : NULL;
        if (a && !params) return (uint32_t)BB_USER_INVALID_ARGUMENT;
        if (params) memcpy(&priority, params, sizeof priority);
        return (uint32_t)runtime_user_initialize(params ? &priority : NULL);
    }
    if (op == USER_INITIAL || op == USER_LIST || op == USER_EVENT) {
        int32_t values[4];
        const size_t size = op == USER_INITIAL ? 4 : op == USER_EVENT ? 8 : 16;
        /* Validate before consuming the single pending login event. */
        unsigned char *slot = span(s, a, size, 2);
        if (!slot) return (uint32_t)BB_USER_INVALID_ARGUMENT;
        const int32_t result = op == USER_INITIAL ? runtime_user_initial(values)
            : op == USER_EVENT ? runtime_user_event(values) : runtime_user_list(values);
        if (!result) memcpy(slot, values, size);
        return (uint32_t)result;
    }
    if (op == USER_NAME) {
        char *name_buffer = (char *)span(s, b, c ? c : 1, 2);
        return (uint32_t)runtime_user_name((int32_t)a, name_buffer, c);
    }
    if (op == USER_TERMINATE) return (uint32_t)runtime_user_terminate();
    if (op == SYSTEM_STATUS) return (uint32_t)runtime_system_status(span(s, a, 12, 2));
    if (op == SYSTEM_EVENT) return (uint32_t)runtime_system_event(NULL);
    if (op == HIDE_SPLASH) return (uint32_t)runtime_hide_splash();
    if (op == COMMON_DIALOG_INIT) {
        const uint32_t status = (uint32_t)runtime_common_dialog_initialize();
        if (!status) puts("ARM64 startup: sceCommonDialogInitialize returned 0");
        return status;
    }
    if (op == SYSTEM_PARAM) {
        unsigned char *slot = span(s, b, sizeof(int32_t), 2);
        if (!slot) return (uint32_t)BB_SYSTEM_PARAMETER_ERROR;
        int32_t value;
        const uint32_t status = (uint32_t)runtime_system_param_get_int((int32_t)a, &value);
        if (!status) {
            memcpy(slot, &value, sizeof value);
            printf("ARM64 startup: sceSystemServiceParamGetInt(%d) returned %d\n", (int32_t)a, value);
        }
        return status;
    }
    if (op == NP_RESTRICTION) {
        /* x86-64 ABI: size, age, padding, count and a guest pointer. */
        const unsigned char *restriction = a ? span(s, a, 24, 1) : NULL;
        if (a && !restriction) return (uint32_t)BB_NP_INVALID_ARGUMENT;
        const uint32_t status = (uint32_t)runtime_np_set_content_restriction(restriction);
        if (!status) puts("ARM64 startup: sceNpSetContentRestriction returned 0");
        return status;
    }
    if (op == NETCTL_NAT) {
        uint32_t info[4];
        unsigned char *slot = span(s, a, sizeof info, 3);
        if (!slot) return (uint32_t)BB_NETCTL_INVALID_ADDR;
        memcpy(info, slot, sizeof info[0]);
        if (info[0] < sizeof info) return (uint32_t)BB_NETCTL_INVALID_ADDR;
        const uint32_t status = (uint32_t)runtime_netctl_nat(info);
        if (!status) {
            memcpy(slot + 4, info + 1, sizeof info - 4);
            if (s->booting_eboot && !s->announced_nat) {
                printf("ARM64 startup: sceNetCtlGetNatInfo returned offline NAT type %u\n", info[2]);
                s->announced_nat = 1;
            }
        }
        return status;
    }
    if (op == NETCTL_STATE || op == NETCTL_REGISTER || op == NP_STATE) {
        int32_t value;
        const uint64_t address = op == NETCTL_STATE ? a : op == NETCTL_REGISTER ? c : b;
        unsigned char *out = span(s, address, sizeof value, 2);
        if (!out) return (uint32_t)(op == NP_STATE ? BB_NP_INVALID_ARGUMENT : BB_NETCTL_INVALID_ADDR);
        const int32_t status = op == NETCTL_STATE ? runtime_netctl_state(&value)
            : op == NETCTL_REGISTER ? runtime_netctl_register(NULL, NULL, &value)
            : runtime_np_state((int32_t)a, &value);
        if (!status) memcpy(out, &value, sizeof value);
        return (uint32_t)status;
    }
    if (op == NETCTL_INFO) return (uint32_t)BB_NETCTL_NOT_CONNECTED;
    if (op == NP_ID) return (uint32_t)BB_NP_SIGNED_OUT;
    /* Offline mode never retains or calls guest callbacks. The NP state
     * registration returns status, while NetCtl writes a callback ID. */
    if (op == NETCTL_CHECK || op == NETCTL_UNREGISTER || op == NP_CHECK ||
        op == NP_REGISTER_STATE || op == NP_REGISTER_PRESENCE || op == NP_UNREGISTER ||
        op == NP_TITLE || op == NP_MATCHING_INIT || op == NP_SIGNALING_INIT) return 0;
    if (op == NP_WEB_API_INIT || op == NP_REGISTER_PLUS) return (uint32_t)runtime_offline_service_create();
    if (op == NET_INIT) return (uint32_t)runtime_offline_net_initialize();
    if (op == NET_POOL_CREATE) {
        char label[64];
        if (a && !copy_guest_string(s, a, label, sizeof label)) return UINT32_C(0x80410116);
        return (uint32_t)runtime_offline_net_pool_create(a ? label : NULL, (int32_t)b, (int32_t)c);
    }
    if (op == SSL_INIT || op == HTTP_INIT || op == HTTP_TEMPLATE) {
        const int32_t id = runtime_offline_service_create();
        if (op == HTTP_INIT) printf("ARM64 startup: sceHttpInit returned %d\n", id);
        return (uint32_t)id;
    }
    if (op == HTTP_OPTION) {
        const uint32_t status = (uint32_t)runtime_offline_http_set_option((int32_t)a, (uint32_t)b);
        if (s->booting_eboot && !status)
            printf("ARM64 startup: %s accepted by offline HTTP provider\n", runtime_import_name(name));
        return status;
    }
    if (op == HTTP_NONBLOCK) {
        const uint32_t status = (uint32_t)runtime_offline_http_set_nonblock((int32_t)a, (int32_t)b);
        if (!status) puts("ARM64 startup: sceHttpSetNonblock returned 0");
        return status;
    }
    if (op == HTTP_EPOLL_CREATE) {
        unsigned char *slot = span(s, b, 8, 2);
        if (!slot) return (uint32_t)BB_HTTP_INVALID_VALUE;
        void *handle;
        const uint32_t status = (uint32_t)runtime_offline_http_create_epoll((int32_t)a, &handle);
        if (!status) {
            store64(slot, (uintptr_t)handle);
            puts("ARM64 startup: sceHttpCreateEpoll returned 0");
        }
        return status;
    }
    if (op == SIGPROCMASK) {
        BbGuestSigset set, old;
        const unsigned char *in = b ? span(s, b, sizeof set, 1) : NULL;
        unsigned char *out = c ? span(s, c, sizeof old, 2) : NULL;
        if ((b && !in) || (c && !out)) {
            *runtime_errno() = 14; /* PS4 EFAULT */
            return UINT32_MAX;
        }
        if (in) memcpy(&set, in, sizeof set);
        const uint32_t status = (uint32_t)runtime_guest_sigprocmask((int32_t)a, in ? &set : NULL,
                                                                    out ? &old : NULL);
        if (!status && out) memcpy(out, &old, sizeof old);
        return status;
    }
    if (op == CLOCK_GETTIME || op == KERNEL_CLOCK_GETTIME) {
        BbGuestTimespec time;
        unsigned char *out = span(s, b, sizeof time, 2);
        if (!out) {
            if (op == KERNEL_CLOCK_GETTIME) return b ? UINT32_C(0x8002000e) : ORBIS_EINVAL;
            *runtime_errno() = 14; /* PS4 EFAULT */
            return UINT32_MAX;
        }
        const uint32_t status = (uint32_t)(op == CLOCK_GETTIME
            ? runtime_posix_clock_gettime((uint32_t)a, &time)
            : runtime_kernel_clock_gettime((uint32_t)a, &time));
        if (!status) memcpy(out, &time, sizeof time);
        return status;
    }
    if (op == ERRNO_LOCATION) return BB_AOT_SCRATCH_BASE + s->active->errno_offset;
    if (op == GNM_TESS_FACTOR_RING_BASE) return BB_GPU_TESS_FACTOR_RING_BASE;
    if (op == GNM_VALIDATE_BUFFERS) return (uint64_t)(int64_t)(int32_t)BB_GPU_GNM_VALIDATION_OFF;
#ifdef BB_AOT_GPU
    if (op == GNM_USER_PA_ENABLED) {
        int64_t (ABI *query)(void) = (void *)bbgpu_resolve(name);
        return query ? (uint64_t)query() : ORBIS_EINVAL;
    }
#endif
    if (op == PROCESS_TIME) return runtime_process_time_us();
    if (op == READ_TSC) return bb_aot_read_tsc();
    if (op == TSC_FREQUENCY) return bb_aot_tsc_frequency();
    if (op == AJM_INIT) {
        unsigned char *slot = span(s, b, sizeof(uint32_t), 2);
        uint32_t id;
        int32_t (ABI *init)(int64_t, uint32_t *) = (void *)runtime_ajm_resolve(name);
        const uint32_t status = (uint32_t)init((int64_t)a, slot ? &id : NULL);
        if (!status) memcpy(slot, &id, sizeof id);
        return status;
    }
    if (op == AJM_REGISTER) {
        int32_t (ABI *register_module)(uint32_t, uint32_t, int64_t) = (void *)runtime_ajm_resolve(name);
        return (uint32_t)register_module((uint32_t)a, (uint32_t)b, (int64_t)c);
    }
    if (op == AUDIO_INIT) {
        int32_t (ABI *init)(void) = (void *)runtime_audio_resolve(name);
        return (uint32_t)init();
    }
    if (op == AUDIO_STATE) {
        BbAudioPortState state;
        unsigned char *out = span(s, b, sizeof state, 2);
        if (!out) return (uint32_t)BB_AUDIO_INVALID_POINTER;
        int32_t (ABI *get_state)(int32_t, BbAudioPortState *) = (void *)runtime_audio_resolve(name);
        const uint32_t status = (uint32_t)get_state((int32_t)a, &state);
        if (!status) memcpy(out, &state, sizeof state);
        return status;
    }
    if (op == AUDIO_VOLUME) {
        int32_t volume[8] = {0};
        for (size_t i = 0; c && i < sizeof volume / sizeof *volume; ++i) {
            if (!(b & (UINT64_C(1) << i))) continue;
            const uint64_t address = c + i * sizeof volume[i];
            const unsigned char *slot = address >= c ? span(s, address, sizeof volume[i], 1) : NULL;
            if (!slot) return UINT32_C(0x80260004);
            memcpy(&volume[i], slot, sizeof volume[i]);
        }
        int32_t (ABI *set_volume)(int32_t, int32_t, const int32_t *) = (void *)runtime_audio_resolve(name);
        return (uint32_t)set_volume((int32_t)a, (int32_t)b, c ? volume : NULL);
    }
    if (op == PROC_PARAM) return AOT_BASE + s->boot->procparam;
    if (op == PTHREAD_ONCE) return start_once(s, a, b);
    if (op == HEAP_API) {
        if (!span(s, a, 8, 1)) { s->active->invalid_import = 1; return 0; }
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
        s->active->exit_requested = 1;
        s->active->exit_code = (uint32_t)a;
        return 0;
    }
    if (op == TLS_ADDR) {
        const unsigned char *index = span(s, a, 16, 1);
        if (index) {
            const uint64_t id = load64(index), offset = load64(index + 8);
            if (id == 1 && offset < s->boot->main_tls[2])
                return s->active->tls_base + TLS_STRIDE + offset;
            for (uint64_t i = 0; i < s->boot->module_count; ++i) {
                const BbBootModule *m = &s->boot->modules[i];
                if (m->tls_module && m->tls_module == id && offset < m->tls_memsz)
                    return s->active->tls_base + id * TLS_STRIDE + offset;
            }
        }
        s->active->invalid_import = 1;
        return 0;
    }
    if (op >= THREAD_AFFINITY_SET && op <= THREAD_PRIO_GET) {
        const int affinity = op == THREAD_AFFINITY_SET || op == THREAD_AFFINITY_GET;
        const int read = op == THREAD_AFFINITY_GET || op == THREAD_PRIO_GET;
        unsigned char *out = read ? span(s, b, affinity ? 8 : 4, 2) : NULL;
        if (read && !out) return ORBIS_EINVAL;
        HostHandle *h = handle(s, a, WORKER_THREAD);
        if (h) {
            Worker *w = h->pointer;
            if (affinity && read) store64(out, w->options.affinity);
            if (affinity && !read) w->options.affinity = b;
            if (!affinity && read) memcpy(out, &w->options.priority, sizeof w->options.priority);
            if (!affinity && !read) w->options.priority = (int)b;
            return 0;
        }
        h = handle(s, a, MAIN_THREAD);
        if (!h) return ORBIS_ESRCH;
        uintptr_t fn = runtime_thread_resolve(name);
        if (!read) return affinity ? ((int32_t (ABI *)(void *, uint64_t))fn)(h->pointer, b)
                                    : ((int32_t (ABI *)(void *, int))fn)(h->pointer, (int)b);
        uint64_t mask;
        int priority;
        const uint32_t status = affinity ? ((int32_t (ABI *)(void *, uint64_t *))fn)(h->pointer, &mask)
                                         : ((int32_t (ABI *)(void *, int *))fn)(h->pointer, &priority);
        if (!status && affinity) store64(out, mask);
        if (!status && !affinity) memcpy(out, &priority, sizeof priority);
        return status;
    }
    if (op == SELF) {
        if (s->active->worker) return s->active->worker->token;
        void *(ABI *self)(void) = (void *)runtime_thread_resolve(name);
        return save_handle(s, self(), MAIN_THREAD);
    }

    unsigned char *slot = span(s, op == ATTR_GET ? b : a, 8, 3);
    if (!slot) return ORBIS_EINVAL;
    uintptr_t fn = op >= ATTR_INIT ? runtime_thread_resolve(name) : runtime_mutex_resolve(name);
    if (!fn) { s->active->invalid_import = 1; return 0; }

    void *created = NULL;
    HandleKind kind = MUTEX;
    uint32_t status;
    int mutex_type = 1, acquired_mutex = 0;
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
        if (attr) mutex_type = attr->mutex_type;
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
        if (h) {
            for (CondWaiter *w = s->cond_waiters; w; w = w->next) {
                if (w->token != token) continue;
                if (op == COND_DESTROY) return ORBIS_EBUSY;
                if (w->signaled) continue;
                w->signaled = 1;
                if (op == COND_SIGNAL) break;
            }
        }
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
        if (!status && (op == MUTEX_LOCK || op == MUTEX_TRYLOCK)) {
            if (h) {
                h->mutex_owner = mutex_owner(s->active);
                ++h->mutex_depth;
            } else {
                acquired_mutex = 1;
            }
        }
        if (!status && op == MUTEX_UNLOCK && h && h->mutex_depth && !--h->mutex_depth)
            h->mutex_owner = 0;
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
        if (op == MUTEX_ATTR_TYPE) {
            status = (uint32_t)((int32_t (ABI *)(GuestAttr **, int))fn)(&attr, (int)b);
            if (!status) h->mutex_type = (int)b;
            return status;
        }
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
        s->active->invalid_import = 1;
        return 0;
    }
    if (!status) {
        const uint64_t token = save_handle(s, created, kind);
        if (!token) return ORBIS_ENOMEM;
        if (kind == MUTEX) {
            HostHandle *h = handle(s, token, MUTEX);
            h->mutex_type = mutex_type;
            if (acquired_mutex) {
                h->mutex_owner = mutex_owner(s->active);
                h->mutex_depth = 1;
            }
        }
        store64(slot, token);
    }
    return status;
}

static uint32_t try_guest_mutex(Startup *s, uint64_t address) {
    const uint32_t result = (uint32_t)dispatch(s, MUTEX_TRYLOCK, "upoVrzMHFeE", address, 0, 0);
    if (result != ORBIS_EBUSY) return result;
    const unsigned char *slot = span(s, address, 8, 1);
    const HostHandle *mutex = slot ? handle(s, load64(slot), MUTEX) : NULL;
    if (mutex && mutex->mutex_owner == mutex_owner(s->active) &&
        (mutex->mutex_type == 1 || mutex->mutex_type == 4)) return ORBIS_EDEADLK;
    return result;
}

static uint32_t dispatch_rtc(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    const uintptr_t fn = runtime_rtc_resolve(name);
    if (!fn) {
        s->active->invalid_import = 1;
        return 0;
    }
    if (op == RTC_RESOLUTION) return ((uint32_t (ABI *)(void))fn)();
    if (op == RTC_WEEKDAY)
        return (uint32_t)((int32_t (ABI *)(int32_t, int32_t, int32_t))fn)
            ((int32_t)a[0], (int32_t)a[1], (int32_t)a[2]);

    /* Guest inputs and outputs may be unaligned or overlap. Snapshot the input
     * and only publish the native result after a successful conversion. */
    const int convert = op == RTC_TO_LOCAL || op == RTC_TO_UTC;
    uint64_t tick = 0;
    if (convert || op == RTC_SET_TICK || (op == RTC_FORMAT_LOCAL && a[1])) {
        const unsigned char *in = span(s, convert ? a[0] : a[1], sizeof tick, 1);
        if (!in) return BB_RTC_INVALID_POINTER;
        tick = load64(in);
    }
    int32_t status;
    if (op == RTC_FORMAT_LOCAL) {
        char text[BB_RTC_RFC2822_SIZE];
        unsigned char *out = span(s, a[0], sizeof text, 2);
        if (!out) return BB_RTC_INVALID_POINTER;
        status = ((int32_t (ABI *)(char *, const uint64_t *))fn)(text, a[1] ? &tick : NULL);
        if (!status) memcpy(out, text, sizeof text);
        return (uint32_t)status;
    }
    BbRtcDateTime date;
    if (convert || op == RTC_GET_TICK || op == RTC_NETWORK_TICK) {
        uint64_t result;
        unsigned char *out = span(s, op == RTC_NETWORK_TICK ? a[0] : a[1], sizeof result, 2);
        if (!out) return BB_RTC_INVALID_POINTER;
        if (convert) {
            status = ((int32_t (ABI *)(const uint64_t *, uint64_t *))fn)(&tick, &result);
        } else if (op == RTC_GET_TICK) {
            const unsigned char *in = span(s, a[0], sizeof date, 1);
            if (!in) return BB_RTC_INVALID_POINTER;
            memcpy(&date, in, sizeof date);
            status = ((int32_t (ABI *)(const BbRtcDateTime *, uint64_t *))fn)(&date, &result);
        } else {
            status = ((int32_t (ABI *)(uint64_t *))fn)(&result);
        }
        if (!status) store64(out, result);
        return (uint32_t)status;
    }
    unsigned char *out = span(s, a[0], sizeof date, 2);
    if (!out) return BB_RTC_INVALID_POINTER;
    if (op == RTC_SET_TICK)
        status = ((int32_t (ABI *)(BbRtcDateTime *, const uint64_t *))fn)(&date, &tick);
    else if (op == RTC_SET_TIME)
        status = ((int32_t (ABI *)(BbRtcDateTime *, int64_t))fn)(&date, (int64_t)a[1]);
    else {
        status = ((int32_t (ABI *)(BbRtcDateTime *))fn)(&date);
        if (!status && s->booting_eboot && !s->announced_local_clock) {
            puts("ARM64 startup: sceRtcGetCurrentClockLocalTime returned 0");
            s->announced_local_clock = 1;
        }
    }
    if (!status) memcpy(out, &date, sizeof date);
    return (uint32_t)status;
}

static uint32_t dispatch_playgo(Startup *s, Import op, const uint64_t a[6]) {
    /* Offline installation needs no persistent guest pointers. Validate the
     * work buffer described by the x86-64 init record before reading app0. */
    if (op == PLAYGO_INIT) {
        const unsigned char *params = span(s, a[0], 16, 1);
        if (!params) return BB_PLAYGO_BAD_POINTER;
        const uint32_t size = (uint32_t)load64(params + 8);
        if (!size) return BB_PLAYGO_BAD_SIZE;
        if (!span(s, load64(params), size, 3)) return BB_PLAYGO_BAD_POINTER;
        return (uint32_t)runtime_playgo_init(NULL);
    }
    if (op == PLAYGO_OPEN) {
        unsigned char *out = span(s, a[0], sizeof(int32_t), 2);
        if (!out) return BB_PLAYGO_BAD_POINTER;
        int32_t handle;
        const int32_t result = runtime_playgo_open(&handle, NULL);
        if (!result) memcpy(out, &handle, sizeof handle);
        return (uint32_t)result;
    }
    const int32_t handle = (int32_t)a[0];
    if (op == PLAYGO_SPEED) return (uint32_t)runtime_playgo_speed(handle, (int32_t)a[1]);
    const uint32_t count = (uint32_t)a[2];
    if (op == PLAYGO_CHUNK_IDS) {
        uint32_t n;
        int32_t result = runtime_playgo_chunk_ids(handle, NULL, 0, &n);
        if (result) return (uint32_t)result;
        unsigned char *out = span(s, a[3], sizeof n, 2);
        if (!out) return BB_PLAYGO_BAD_POINTER;
        if (a[1]) {
            if (!count) return BB_PLAYGO_BAD_SIZE;
            const uint32_t capacity = count < n ? count : n;
            unsigned char *ids = span(s, a[1], (uint64_t)capacity * sizeof(uint16_t), 2);
            if (!ids || ((uintptr_t)ids & 1)) return BB_PLAYGO_BAD_POINTER;
            result = runtime_playgo_chunk_ids(handle, (uint16_t *)ids, count, &n);
        }
        if (!result) memcpy(out, &n, sizeof n);
        return (uint32_t)result;
    }
    if (!count) return BB_PLAYGO_BAD_SIZE;
    const unsigned char *ids = span(s, a[1], (uint64_t)count * sizeof(uint16_t), 1);
    unsigned char *loci = span(s, a[3], count, 2);
    if (!ids || ((uintptr_t)ids & 1) || !loci) return BB_PLAYGO_BAD_POINTER;
    return (uint32_t)runtime_playgo_locus(handle, (const uint16_t *)ids, count, (int8_t *)loci);
}

static uint32_t dispatch_http_header(Startup *s, const uint64_t args[6]) {
    char name[256], value[1024];
    if ((args[1] && !copy_guest_string(s, args[1], name, sizeof name)) ||
        (args[2] && !copy_guest_string(s, args[2], value, sizeof value)))
        return (uint32_t)BB_HTTP_INVALID_VALUE;
    return (uint32_t)runtime_offline_http_add_header((int32_t)args[0], args[1] ? name : NULL,
                                                    args[2] ? value : NULL, (uint32_t)args[3]);
}

static uint32_t dispatch_audio_open(const char *name, const uint64_t args[6]) {
    int32_t (ABI *open)(int32_t, int32_t, int32_t, uint32_t, uint32_t, uint32_t) =
        (void *)runtime_audio_resolve(name);
    return (uint32_t)open((int32_t)args[0], (int32_t)args[1], (int32_t)args[2], (uint32_t)args[3],
                          (uint32_t)args[4], (uint32_t)args[5]);
}

static uint64_t file_fault(const char *name) {
    /* Some POSIX symbols, including fstat and _read, also use #p#J. */
    const char *symbol = runtime_symbol(name);
    if (symbol && strncmp(symbol, "sceKernel", 9)) {
        *runtime_errno() = 14; /* PS4 EFAULT */
        return UINT64_MAX;
    }
    return (uint64_t)(int64_t)(int32_t)ORBIS_EFAULT;
}

static uint64_t dispatch_file(Startup *s, Import op, const char *name, const uint64_t a[6]) {
    uintptr_t fn = runtime_file_resolve(name);
    if (!fn) { s->active->invalid_import = 1; return 0; }
    if (op == FILE_CLOSE) return ((int64_t (ABI *)(int))fn)((int)a[0]);
    if (op == FILE_LSEEK)
        return ((int64_t (ABI *)(int, int64_t, int))fn)((int)a[0], (int64_t)a[1], (int)a[2]);
    if (op == FILE_READ || op == FILE_PREAD || op == FILE_GETDENTS) {
        unsigned char empty;
        unsigned char *out = a[2] ? span(s, a[1], a[2], 2) : &empty;
        if (!out) return file_fault(name);
        if (op == FILE_GETDENTS) {
            int64_t base;
            unsigned char *offset = a[3] ? span(s, a[3], sizeof base, 2) : NULL;
            if (a[3] && !offset) return file_fault(name);
            const int64_t result = ((int64_t (ABI *)(int, char *, uint64_t, int64_t *))fn)
                ((int)a[0], (char *)out, a[2], offset ? &base : NULL);
            if (result >= 0 && offset) memcpy(offset, &base, sizeof base);
            return (uint64_t)result;
        }
        if (op == FILE_READ) return ((int64_t (ABI *)(int, void *, uint64_t))fn)((int)a[0], out, a[2]);
        return ((int64_t (ABI *)(int, void *, uint64_t, int64_t))fn)((int)a[0], out, a[2], (int64_t)a[3]);
    }

    char path[1024];
    if (op != FILE_FSTAT && !copy_guest_string(s, a[0], path, sizeof path)) return file_fault(name);
    if (op == FILE_MKDIR)
        return ((int64_t (ABI *)(const char *, int))fn)(path, (int)a[1]);
    if (op == FILE_OPEN)
        return ((int64_t (ABI *)(const char *, int, int))fn)(path, (int)a[1], (int)a[2]);
    BbGuestStat status;
    unsigned char *out = span(s, a[1], sizeof status, 2);
    if (!out) return file_fault(name);
    const uint64_t result = op == FILE_STAT ? ((int64_t (ABI *)(const char *, BbGuestStat *))fn)(path, &status)
                                           : ((int64_t (ABI *)(int, BbGuestStat *))fn)((int)a[0], &status);
    if (!result) memcpy(out, &status, sizeof status);
    return result;
}

static int32_t load_guest_errno(Startup *s) {
    int32_t value;
    memcpy(&value, s->scratch + s->active->errno_offset, sizeof value);
    return value;
}

static void store_guest_errno(Startup *s, int32_t value) {
    memcpy(s->scratch + s->active->errno_offset, &value, sizeof value);
}

static void on_import(Startup *s, uint64_t address) {
    const uint64_t delta = address - BB_AOT_IMPORT_BASE;
    const uint64_t idx = delta / BB_AOT_IMPORT_STRIDE;
    if (delta % BB_AOT_IMPORT_STRIDE || idx >= s->boot->import_count) {
        s->active->invalid_import = 1;
        return;
    }
    const char *name = s->boot->names[idx];
    const uint64_t args[] = {s->active->cpu.state.gpr[7], s->active->cpu.state.gpr[6],
        s->active->cpu.state.gpr[2], s->active->cpu.state.gpr[1],
        s->active->cpu.state.gpr[8], s->active->cpu.state.gpr[9]};
    const BbMemoryImport mem = s->imports[idx].memory;
    const Import op = s->imports[idx].kind;
    const int posix_sync = ((op >= MUTEX_INIT && op <= COND_BROADCAST) ||
                            (op >= ATTR_INIT && op <= ATTR_SET_PARAM)) && strstr(name, "#I#J");
    if (op == MUTEX_LOCK) {
        *runtime_errno() = load_guest_errno(s);
        const uint32_t result = try_guest_mutex(s, args[0]);
        store_guest_errno(s, *runtime_errno());
        /* An uncontended lock can return through the import stub's RET. */
        if (result != ORBIS_EBUSY) {
            if (!s->active->invalid_import) s->active->cpu.state.gpr[0] = posix_sync ? (result & UINT16_MAX) : result;
            return;
        }
    }
    const unsigned char *once_control = op == PTHREAD_ONCE ? span(s, args[0], sizeof(uint32_t), 1) : NULL;
    uint32_t once_state = 0;
    if (once_control) memcpy(&once_state, once_control, sizeof once_state);
    if ((op == PTHREAD_ONCE && once_state == 2) ||
        (op >= THREAD_CREATE && op <= THREAD_EXIT) || op == SEMA_WAIT || op == AUDIO_OUTPUT ||
        op == KERNEL_USLEEP || op == HTTP_WAIT || op == GPU_EQ_WAIT ||
        op == COND_WAIT || op == COND_TIMED_WAIT || op == MUTEX_LOCK || op == RW_READ || op == RW_WRITE ||
        op == RW_TIMED_READ || op == RW_TIMED_WRITE) {
        s->active->pending_import = idx + 1;
        memcpy(s->active->args, args, sizeof args);
        return;
    }
    const char *native_name = name;
    if (posix_sync && op == MUTEX_INIT) native_name = "cmo1RIYva9o";
    if (posix_sync && op == COND_INIT) native_name = "2Tb92quprl0";
    *runtime_errno() = load_guest_errno(s);
    uint64_t value = mem ? bb_aot_memory_call(mem, name, args, memory_span, s)
#ifdef BB_AOT_GPU
        : op == GNM_MAP_COMPUTE ? map_compute_queue(s, name, args)
        : op == GNM_INIT_COMMANDS ? init_gpu_commands(s, name, args[0], (uint32_t)args[1])
        : op >= GNM_CS_SHADER && op <= GNM_LS_SHADER ? emit_shader(s, op, name, args)
        : op == GNM_DING_DONG || op == GNM_UNMAP_COMPUTE ? compute_queue_call(s, op, name, args)
        : op >= GNM_MARKER && op <= GNM_POP_MARKER ? insert_marker(s, op, name, args)
        : op >= GNM_SUBMIT && op <= GNM_WAIT_FLIP ? submit_graphics(s, op, name, args)
        : op >= PAD_INIT && op <= PAD_STATE ? dispatch_pad(s, op, name, args)
        : op >= GPU_EQ_CREATE && op <= GPU_VIDEO_SUBMIT_FLIP ? dispatch_video_startup(s, op, name, args)
#endif
        : op >= SEMA_CREATE && op <= SEMA_DELETE ? dispatch_sema(s, op, name, args)
        : op >= PLAYGO_INIT && op <= PLAYGO_SPEED ? dispatch_playgo(s, op, args)
        : op >= RTC_LOCAL_CLOCK && op <= RTC_WEEKDAY ? dispatch_rtc(s, op, name, args)
        : op == HTTP_ADD_HEADER ? dispatch_http_header(s, args)
        : op == AUDIO_OPEN ? dispatch_audio_open(name, args)
        : op >= FILE_OPEN && op <= FILE_GETDENTS ? dispatch_file(s, op, name, args)
        : dispatch(s, op, native_name, args[0], args[1], args[2]);
    store_guest_errno(s, *runtime_errno());
    if (posix_sync) value &= UINT16_MAX;
    if (bb_aot_memory_failed()) s->active->invalid_import = 1;
    if (!s->active->invalid_import && !s->active->exit_requested && !s->active->callback_entry)
        s->active->cpu.state.gpr[0] = value;
}

static BbStep resume_translated_leaf(Startup *s) {
    BbCpuState *cpu = &s->active->cpu.state;
    const uint64_t sp = cpu->gpr[4];
    unsigned char *ret = span(s, sp, 8, 1);
    if (!ret || load64(ret) != AOT_RETURN || !inside(BB_AOT_STACK_BASE, STACK_SIZE, sp, 8))
        return BB_STEP_INVALID;
    BbGuestMemory window = {.bytes = ret, .guest_base = sp, .byte_size = 8, .permissions = 1};
    const uint64_t previous = cpu->rflags;
    entry_libc_finish(cpu, s->regions, &window);
    if (cpu->status || cpu->rip != AOT_RETURN) return BB_STEP_EXCEPTION;
    const uint64_t defined = UINT64_C(0x8c5);
    cpu->rflags = (previous & ~defined) | (cpu->rflags & defined);
    ++s->aot_calls;
    return BB_STEP_OK;
}

/* Probe and image entries are separately sorted by guest offset. */
static size_t avx_index(uint64_t rip) {
    const size_t count = sizeof aot_avx_entries / sizeof *aot_avx_entries;
    const uint64_t offset = rip - AOT_BASE;
    size_t first = offset >= AOT_AVX_PROBE ? 0 : AOT_AVX_PROBE_SITES;
    size_t last = first ? count : AOT_AVX_PROBE_SITES;
    while (first < last) {
        size_t mid = first + (last - first) / 2;
        uint64_t at = aot_avx_entries[mid].offset;
        if (at == offset) return mid;
        if (at < offset) first = mid + 1;
        else last = mid;
    }
    return SIZE_MAX;
}

static BbStep resume_avx(Startup *s, size_t entry, const unsigned char *code, size_t available) {
    const size_t size = aot_avx_entries[entry].size;
    if (available < size || memcmp(code, aot_avx_entries[entry].bytes, size)) return BB_STEP_INVALID;
    BbAotCpu *active = &s->active->cpu;
    BbCpuState cpu = active->state;
    const uint64_t rip = cpu.rip;
    BbGuestRegions bridge = {.region_limit = s->regions->region_limit};
    BbGuestMemory operand = {0};
    if (aot_avx_entries[entry].memory_size) {
        uint64_t address = (uint64_t)aot_avx_entries[entry].displacement;
        if (aot_avx_entries[entry].rip_relative) address += rip + size;
        if (aot_avx_entries[entry].base >= 0) address += cpu.gpr[aot_avx_entries[entry].base];
        if (aot_avx_entries[entry].index >= 0)
            address += cpu.gpr[aot_avx_entries[entry].index] * aot_avx_entries[entry].scale;
        const uint64_t bytes = aot_avx_entries[entry].memory_size;
        const uint8_t access = aot_avx_entries[entry].memory_access;
        unsigned char *backing = span(s, address, bytes, access);
        if (!backing) {
            active->fault_address = address;
            active->fault_size = (int)bytes;
            return access == 2 ? BB_STEP_WRITE : BB_STEP_READ;
        }
        operand = (BbGuestMemory){.bytes = backing, .guest_base = address, .byte_size = bytes, .permissions = access};
        bridge.regions = &operand;
        bridge.count = 1;
    }
    memcpy(bridge.ymm_high, active->ymm_high, sizeof bridge.ymm_high);
    BbGuestMemory unused_stack = {0};
    aot_avx_entries[entry].entry(&cpu, &bridge, &unused_stack);
    if (cpu.status || cpu.rip != rip + size) return BB_STEP_EXCEPTION;
    active->state = cpu;
    memcpy(active->ymm_high, bridge.ymm_high, sizeof active->ymm_high);
    ++s->avx_calls;
    return BB_STEP_OK;
}

static uint64_t round_guest_page(uint64_t n) { return (n + 4095) & ~UINT64_C(4095); }

static int map_guest(Startup *s) {
    for (uint64_t i = 0; i < s->boot->import_count; ++i) {
        const Import op = s->imports[i].kind;
#ifdef BB_AOT_GPU
        if (op >= GNM_MAP_COMPUTE && op <= GPU_VIDEO_SUBMIT_FLIP && !s->gpu_active) continue;
#endif
        if (op == UNSUPPORTED && !s->imports[i].memory) continue;
        if (op == INIT_ENV) {
            const uint64_t bound = AOT_BASE + s->boot->bindings[i];
            const unsigned char *entry = span(s, bound, 1, 1);
            if (s->boot->binding_kinds[i] != 1 || !entry || !executable(s, bound) || *entry != 0xc3)
                return 0;
        }
        if (op >= STACK_CANARY)
            s->imports[i].data = op == NEED_LIBC ? 1 : UINT64_C(0xd47dc4bd57234b00);
    }
    const char path[] = "/app0/eboot.bin";
    const uint64_t params[] = {1, BB_AOT_SCRATCH_BASE + 64, 0};
    memcpy(s->scratch, params, sizeof params);
    memcpy(s->scratch + 64, path, sizeof path);
    s->fixtures[0] = 0xc3;
    return 1;
}

static BbStep execute_guest(Startup *s, uint64_t pc, uint64_t end);
static void report_stop(const Startup *s, const char *phase, BbStep error);

/* Each guest thread owns its register file. The gate serializes guest memory access. */
static int pause_engine(Startup *s, Execution *exec) {
    if (s->active != exec) return 0;
    s->active = NULL;
    pthread_mutex_unlock(&s->gate);
    return 1;
}

static int resume_engine(Startup *s, Execution *exec) {
    pthread_mutex_lock(&s->gate);
    s->active = exec;
    return 1;
}

static int schedule_workers(Startup *s) {
    Execution *exec = s->active;
    if (!pause_engine(s, exec)) return 0;
    const struct timespec delay = {.tv_nsec = 1000000};
    nanosleep(&delay, NULL);
    return resume_engine(s, exec);
}

static int map_thread_memory(Worker *w, uint64_t base, uint64_t size,
                             const unsigned char *image, uint64_t filesz) {
    if (!size || w->mapping_count == sizeof w->mappings / sizeof *w->mappings) return 0;
    unsigned char *bytes = calloc(1, size);
    if (!bytes) return 0;
    if (filesz) memcpy(bytes, image, filesz);
    w->mappings[w->mapping_count++] = (ThreadMapping){bytes, base, size};
    return 1;
}

static void release_worker_cpu(Worker *w) {
    for (size_t j = 0; j < w->mapping_count; ++j) {
        const ThreadMapping *m = &w->mappings[j];
        free(m->bytes);
    }
    w->mapping_count = 0;
}

static void dispose_worker(Worker *w) {
    release_worker_cpu(w);
    free(w);
}

static int init_worker(Worker *w, size_t index, uint64_t stack, uint64_t guard) {
    Startup *s = w->startup;
    Execution *exec = &w->exec;
    exec->worker = w;
    exec->errno_offset = ERRNO_OFFSET + (index + 1) * sizeof(int32_t);
    memset(s->scratch + exec->errno_offset, 0, sizeof(int32_t));
    const uint64_t base = THREAD_BASE + index * THREAD_STRIDE;
    exec->tls_base = base + THREAD_TLS_OFFSET;
    exec->stack_size = round_guest_page(stack);
    exec->stack_base = base + round_guest_page(guard);
    if (!map_thread_memory(w, exec->stack_base, exec->stack_size, NULL, 0)) return 0;

    /* Use the original TLS templates, not another thread's live TLS. */
    const BbBootImage *boot = s->boot;
    const uint64_t tls = exec->tls_base + TLS_STRIDE;
    const uint64_t tcb_offset = s->regions->thread_pointer - (TLS_BASE + TLS_STRIDE);
    if (!map_thread_memory(w, tls, round_guest_page(tcb_offset + 256),
                           boot->image + boot->main_tls[0], boot->main_tls[1])) return 0;
    w->thread_pointer = tls + tcb_offset;
    store64(w->mappings[1].bytes + tcb_offset, w->thread_pointer);
    for (uint64_t i = 0; i < boot->module_count; ++i) {
        const BbBootModule *m = &boot->modules[i];
        if (!m->tls_module || !m->tls_memsz) continue;
        if (!map_thread_memory(w, exec->tls_base + m->tls_module * TLS_STRIDE,
                               round_guest_page(m->tls_memsz), boot->image + m->tls_address,
                               m->tls_filesz)) return 0;
    }

    const uint64_t sp = exec->stack_base + exec->stack_size - 8;
    store64(w->mappings[0].bytes + exec->stack_size - 8, AOT_RETURN);
    exec->cpu.state.gpr[4] = sp;
    exec->cpu.state.gpr[7] = w->argument;
    exec->cpu.state.rflags = 0x202;
    exec->cpu.state.mxcsr = 0x1f80;
    exec->cpu.fp_control = 0x37f;
    exec->cpu.tls = w->thread_pointer;
    return 1;
}

static void *run_worker(void *arg) {
    Worker *w = arg;
    Startup *s = w->startup;
    pthread_mutex_lock(&s->gate);
    s->active = &w->exec;
    if (!s->stopping && !s->worker_failed) {
        printf("ARM64 guest worker '%s' entered\n", w->name);
        BbStep error = execute_guest(s, w->entry, AOT_RETURN);
        const uint64_t ip = s->active->cpu.state.rip;
        const uint64_t sp = s->active->cpu.state.gpr[4];
        if (!error && !w->exec.invalid_import &&
            (w->exec.explicit_thread_exit || (ip == AOT_RETURN && sp == w->exec.stack_base + w->exec.stack_size))) {
            if (!w->exec.explicit_thread_exit) w->exec.thread_result = s->active->cpu.state.gpr[0];
            ++s->workers_finished;
        } else if (!s->stopping && !s->worker_failed) {
            fprintf(stderr, "Guest worker %s did not return\n", w->name);
            report_stop(s, "Guest worker", error);
            s->worker_frontier = error == BB_STEP_FETCH &&
                inside(BB_AOT_IMPORT_BASE, s->boot->import_count * BB_AOT_IMPORT_STRIDE, ip, 1);
            s->worker_failed = 1;
            runtime_sema_stop_waits();
        }
    }
    while (w->exec.once_depth) {
        const OnceFrame frame = w->exec.once_frames[--w->exec.once_depth];
        unsigned char *slot = span(s, frame.control, sizeof(uint32_t), 2);
        if (slot) memset(slot, 0, sizeof(uint32_t));
    }
    w->finished = 1;
    --s->running_workers;
    if (w->detached) release_worker_cpu(w);
    s->active = NULL;
    pthread_mutex_unlock(&s->gate);
    return NULL;
}

static uint32_t create_worker(Startup *s, const char *name, const uint64_t args[6]) {
    const uint64_t entry = args[2];
    unsigned char *out = span(s, args[0], 8, 2);
    char label[32] = "guest";
    if (!out || (!executable(s, entry) && !(s->verifying_thread && entry == GUEST_THREAD_FIXTURE)) ||
        (args[4] && !runtime_nid_is(name, "OxhIB8LB-PQ") && !copy_guest_string(s, args[4], label, sizeof label)))
        return ORBIS_EINVAL;

    const unsigned char *slot = args[1] ? span(s, args[1], 8, 1) : NULL;
    HostHandle *h = slot ? handle(s, load64(slot), THREAD_ATTR) : NULL;
    BbThreadOptions options;
    if ((args[1] && !h) || runtime_thread_options(h ? h->pointer : NULL, &options)) return ORBIS_EINVAL;
    if (!options.stack || options.stack > THREAD_TLS_OFFSET || options.guard > THREAD_TLS_OFFSET ||
        round_guest_page(options.stack) + round_guest_page(options.guard) > THREAD_TLS_OFFSET)
        return ORBIS_EINVAL;

    size_t index = 0;
    while (index < MAX_WORKERS && s->workers[index]) ++index;
    if (index == MAX_WORKERS) return ORBIS_EAGAIN;
    Worker *w = calloc(1, sizeof *w);
    if (!w) return ORBIS_ENOMEM;
    w->startup = s;
    w->entry = entry;
    w->argument = args[3];
    w->options = options;
    w->detached = options.detached;
    memcpy(w->name, label, sizeof label);
    if (!init_worker(w, index, options.stack, options.guard)) {
        dispose_worker(w);
        return ORBIS_ENOMEM;
    }
    w->token = save_handle(s, w, WORKER_THREAD);
    if (!w->token || pthread_create(&w->host, NULL, run_worker, w)) {
        if (w->token) handle(s, w->token, WORKER_THREAD)->pointer = NULL;
        dispose_worker(w);
        return ORBIS_EAGAIN;
    }
    s->workers[index] = w;
    ++s->running_workers;
    ++s->workers_started;
    store64(out, w->token);
    printf("ARM64 guest worker '%s' created at %#" PRIx64 " (stack=%" PRIu64 ")\n",
           w->name, w->entry, w->exec.stack_size);
    return 0;
}

static void reap_worker(Startup *s, Worker *w) {
    pthread_join(w->host, NULL); /* It already released the gate on its way out. */
    release_worker_cpu(w);
    handle(s, w->token, WORKER_THREAD)->pointer = NULL;
    for (size_t i = 0; i < MAX_WORKERS; ++i) {
        if (s->workers[i] == w) {
            s->workers[i] = NULL;
            break;
        }
    }
    free(w);
}

static uint32_t wait_semaphore(Startup *s, const char *name, const uint64_t args[6], uint64_t deadline) {
    const uint32_t immediate = dispatch_sema(s, SEMA_WAIT, name, args);
    if (immediate != ORBIS_ETIMEDOUT) return immediate;
    uint32_t timeout = UINT32_MAX;
    if (args[2]) memcpy(&timeout, span(s, args[2], sizeof timeout, 3), sizeof timeout);
    if (!timeout) return immediate;
    const uint64_t now = runtime_wait_clock();
    if (now >= deadline) return immediate;
    const uint64_t available = (deadline - now) / 1000;
    const uint32_t bounded = timeout > available ? (uint32_t)available : timeout;
    uint32_t remaining = bounded;
    Execution *exec = s->active;
    if (!pause_engine(s, exec)) return ORBIS_EINVAL;
    int32_t (ABI *fn)(uint32_t, int32_t, uint32_t *) = (void *)runtime_sema_resolve(name);
    const uint32_t result = (uint32_t)fn((uint32_t)args[0], (int32_t)args[1], &remaining);
    if (!resume_engine(s, exec)) return ORBIS_EINVAL;
    if (args[2]) {
        unsigned char *slot = span(s, args[2], sizeof timeout, 2);
        if (!slot) return ORBIS_EINVAL;
        remaining = result ? 0 : timeout - (bounded - remaining);
        memcpy(slot, &remaining, sizeof remaining);
    }
    return result;
}

static int guest_time_expired(const GuestTime *deadline) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    return now.tv_sec > deadline->seconds ||
           (now.tv_sec == deadline->seconds && now.tv_nsec >= deadline->nanoseconds);
}

static uint32_t wait_lock(Startup *s, Import op, uint64_t address, const GuestTime *end, uint64_t deadline) {
    Execution *exec = s->active;
    for (;;) {
        uint32_t result;
        if (op == MUTEX_LOCK) result = try_guest_mutex(s, address);
        else if (op == RW_READ || op == RW_TIMED_READ)
            result = dispatch_rwlock(s, RW_TRY_READ, "XD3mDeybCnk", address, 0);
        else result = dispatch_rwlock(s, RW_TRY_WRITE, "bIHoZCTomsI", address, 0);
        if (result != ORBIS_EBUSY) return result;
        const unsigned char *slot = op == MUTEX_LOCK ? span(s, address, 8, 1) : NULL;
        HostHandle *mutex = slot ? handle(s, load64(slot), MUTEX) : NULL;
        if (end && guest_time_expired(end)) return ORBIS_ETIMEDOUT;
        if (runtime_wait_clock() >= deadline && !s->worker_failed && !s->stopping) {
            const uint64_t owner = mutex ? mutex->mutex_owner : 0;
            const HostHandle *worker = handle(s, owner, WORKER_THREAD);
            const char *name = owner == BB_AOT_STACK_BASE ? "main" :
                worker ? ((const Worker *)worker->pointer)->name : "unknown";
            fprintf(stderr, "ARM64 guest lock deadline: %s waits on %#" PRIx64 ", owner %s (%#" PRIx64 ")\n",
                    exec->worker ? exec->worker->name : "main", address, name, owner);
            exec->invalid_import = 1;
            return ORBIS_ETIMEDOUT;
        }
        if (s->worker_failed || s->stopping || !schedule_workers(s)) {
            exec->invalid_import = 1;
            return ORBIS_ETIMEDOUT;
        }
    }
}

static uint32_t wait_condition(Startup *s, const char *name, Import op, const uint64_t a[6], uint64_t deadline) {
    Execution *exec = s->active;
    const int posix = strstr(name, "#I#J") != NULL;
    GuestTime absolute;
    uint64_t relative = 0;
    if (op == COND_TIMED_WAIT && posix) {
        const unsigned char *slot = span(s, a[2], sizeof absolute, 1);
        if (!slot) return ORBIS_EINVAL;
        memcpy(&absolute, slot, sizeof absolute);
        if (absolute.nanoseconds < 0 || absolute.nanoseconds >= 1000000000) return ORBIS_EINVAL;
    } else if (op == COND_TIMED_WAIT) {
        relative = runtime_wait_clock() + (uint64_t)(uint32_t)a[2] * 1000;
    }

    unsigned char *slot = span(s, a[0], 8, 3);
    if (!slot) return ORBIS_EINVAL;
    if (load64(slot) <= 1) {
        const uint64_t result = dispatch(s, COND_INIT, "2Tb92quprl0", a[0], 0, 0);
        if (result) return (uint32_t)result;
    }
    const uint64_t token = load64(slot);
    if (!handle(s, token, COND)) return ORBIS_EINVAL;
    uint32_t result = (uint32_t)dispatch(s, MUTEX_UNLOCK, "tn3VlD0hG60", a[1], 0, 0);
    if (result) return result;

    /* The gate covers mutex release, waiter registration, and guest signals. */
    CondWaiter waiter = {.token = token};
    CondWaiter **tail = &s->cond_waiters;
    while (*tail) tail = &(*tail)->next;
    *tail = &waiter;
    while (!waiter.signaled) {
        const uint64_t now = runtime_wait_clock();
        if (op == COND_TIMED_WAIT && (posix ? guest_time_expired(&absolute) : now >= relative)) {
            result = ORBIS_ETIMEDOUT;
            break;
        }
        if (now >= deadline || s->worker_failed || s->stopping || !schedule_workers(s)) {
            exec->invalid_import = 1;
            result = ORBIS_ETIMEDOUT;
            break;
        }
    }
    CondWaiter **link = &s->cond_waiters;
    while (*link != &waiter) link = &(*link)->next;
    *link = waiter.next;
    if (exec->invalid_import) return result;
    const uint32_t lock_result = wait_lock(s, MUTEX_LOCK, a[1], NULL, deadline);
    return lock_result ? lock_result : result;
}

static uint32_t run_audio_output(Startup *s, int32_t handle, uint64_t address) {
    unsigned char samples[BB_AUDIO_MAX_PORT_BYTES];
    size_t bytes = 0;
    if (address) {
        int32_t status = runtime_audio_buffer_size(handle, &bytes);
        if (status) return (uint32_t)status;
        const unsigned char *data = bytes <= sizeof samples ? span(s, address, bytes, 1) : NULL;
        if (!data) return (uint32_t)BB_AUDIO_INVALID_POINTER;
        memcpy(samples, data, bytes);
    }
    /* Audio pacing can block while other guest threads are ready to run. */
    Execution *exec = s->active;
    if (!pause_engine(s, exec)) return ORBIS_EINVAL;
    int32_t status = runtime_audio_output_checked(handle, address ? samples : NULL, bytes);
    if (!resume_engine(s, exec)) return ORBIS_EINVAL;
    return (uint32_t)status;
}

#ifdef BB_AOT_GPU
static uint32_t wait_equeue(Startup *s, const char *name, const uint64_t a[6], uint64_t deadline) {
    int32_t (ABI *wait)(int64_t, void *, int32_t, int32_t *, uint32_t *) = (void *)bbgpu_resolve(name);
    if (!wait) return ORBIS_EINVAL;
    const int32_t max = (int32_t)a[2];
    int32_t count = 0;
    unsigned char *out = span(s, a[3], sizeof count, 2);
    if (!out || !a[1]) return ORBIS_EFAULT;
    if (max < 1) {
        memcpy(out, &count, sizeof count);
        return ORBIS_EINVAL;
    }
    const size_t size = (size_t)max * BB_KERNEL_EVENT_BYTES;
    if (!span(s, a[1], size, 2)) return ORBIS_EFAULT;
    if (a[4]) {
        uint32_t micros;
        const unsigned char *p = span(s, a[4], sizeof micros, 1);
        if (!p) return ORBIS_EFAULT;
        memcpy(&micros, p, sizeof micros);
        const uint64_t until = runtime_wait_clock() + (uint64_t)micros * 1000;
        if (until < deadline) deadline = until;
    }

    /* A null timeout waits for an event. Use short host waits so startup
     * shutdown and worker failures can still interrupt a blocked renderer.
     * Guest mappings may change while another worker owns the engine. */
    _Alignas(8) unsigned char local[4 * BB_KERNEL_EVENT_BYTES];
    unsigned char *events = size <= sizeof local ? local : malloc(size);
    if (!events) return ORBIS_ENOMEM;
    Execution *exec = s->active;
    uint32_t result;
    do {
        const uint64_t now = runtime_wait_clock();
        const uint64_t left = deadline > now ? (deadline - now + 999) / 1000 : 0;
        uint32_t slice = left > 10000 ? 10000 : (uint32_t)left;
        if (!pause_engine(s, exec)) {
            result = ORBIS_EINVAL;
            break;
        }
        result = (uint32_t)wait((int64_t)a[0], events, max, &count, &slice);
        resume_engine(s, exec);
    } while (result == ORBIS_ETIMEDOUT && !s->stopping && !s->worker_failed &&
             runtime_wait_clock() < deadline);
    if ((!result || result == ORBIS_ETIMEDOUT) && !s->stopping && !s->worker_failed) {
        out = span(s, a[3], sizeof count, 2);
        unsigned char *dst = span(s, a[1], size, 2);
        if (!out || !dst) result = ORBIS_EFAULT;
        else if (count < 0 || count > max) result = ORBIS_EINVAL;
        else {
            memcpy(dst, events, (size_t)count * BB_KERNEL_EVENT_BYTES);
            memcpy(out, &count, sizeof count);
            if (s->booting_eboot) s->queue_events += count;
        }
    }
    if (events != local) free(events);
    return result;
}
#endif

static uint32_t run_pending_import(Startup *s, uint64_t deadline) {
    Execution *exec = s->active;
    const size_t index = exec->pending_import - 1;
    const char *name = s->boot->names[index];
    const uint64_t *a = exec->args;
    const Import op = s->imports[index].kind;
    exec->pending_import = 0;
    uint32_t result = ORBIS_EINVAL;
    if (op == PTHREAD_ONCE) {
        for (size_t i = 0; i < exec->once_depth; ++i)
            if (exec->once_frames[i].control == a[0]) return ORBIS_EDEADLK;
        while (!s->worker_failed && !s->stopping && runtime_wait_clock() < deadline) {
            const unsigned char *slot = span(s, a[0], sizeof(uint32_t), 1);
            if (!slot) return ORBIS_EINVAL;
            uint32_t state;
            memcpy(&state, slot, sizeof state);
            if (state != 2) return start_once(s, a[0], a[1]);
            if (!schedule_workers(s)) break;
        }
        exec->invalid_import = 1;
    } else if (op == THREAD_CREATE) {
        for (size_t i = 0; i < MAX_WORKERS; ++i) {
            Worker *w = s->workers[i];
            if (w && w->detached && w->finished) reap_worker(s, w);
        }
        result = create_worker(s, name, a);
        if (!result && !schedule_workers(s)) exec->invalid_import = 1;
    } else if (op == THREAD_JOIN || op == THREAD_DETACH) {
        HostHandle *h = handle(s, a[0], WORKER_THREAD);
        Worker *w = h ? h->pointer : NULL;
        if (!w) result = ORBIS_ESRCH;
        else if (w->detached || w->joining) result = ORBIS_EINVAL;
        else if (op == THREAD_DETACH) {
            w->detached = 1;
            if (w->finished) reap_worker(s, w);
            result = 0;
        } else if (w == exec->worker) {
            result = ORBIS_EDEADLK;
        } else if (!a[1] || span(s, a[1], 8, 2)) {
            w->joining = 1;
            while (!w->finished && !s->worker_failed && !s->stopping &&
                   runtime_wait_clock() < deadline && schedule_workers(s)) {}
            unsigned char *out = a[1] ? span(s, a[1], 8, 2) : NULL;
            if (!w->finished || s->worker_failed || s->stopping) {
                w->joining = 0;
                exec->invalid_import = 1;
            } else {
                if (out) store64(out, w->exec.thread_result);
                result = a[1] && !out ? ORBIS_EINVAL : 0;
                reap_worker(s, w);
            }
        }
    } else if (op == THREAD_EXIT) {
        exec->explicit_thread_exit = 1;
        exec->thread_result = a[0];
    } else if (op == THREAD_YIELD) {
        result = 0;
        if (!schedule_workers(s)) exec->invalid_import = 1;
    } else if (op == SEMA_WAIT) {
        result = wait_semaphore(s, name, a, deadline);
#ifdef BB_AOT_GPU
    } else if (op == GPU_EQ_WAIT) {
        result = wait_equeue(s, name, a, deadline);
#endif
    } else if (op == AUDIO_OUTPUT) {
        result = run_audio_output(s, (int32_t)a[0], a[1]);
    } else if (op == HTTP_WAIT) {
        const int32_t count = (int32_t)a[2], timeout = (int32_t)a[3];
        enum { HTTP_EVENT_SIZE = 24 };
        if (!a[0] || count <= 0 || !span(s, a[1], (uint64_t)count * HTTP_EVENT_SIZE, 2))
            return (uint32_t)BB_HTTP_INVALID_VALUE;
        const uint64_t now = runtime_wait_clock();
        const uint64_t remaining = deadline > now ? (deadline - now) / 1000 : 0;
        const uint64_t bounded = timeout <= 0 ? 0 : (uint32_t)timeout < remaining ? (uint32_t)timeout : remaining;
        if (!bounded) return 0;
        if (!pause_engine(s, exec)) return (uint32_t)BB_HTTP_INVALID_VALUE;
        result = (uint32_t)runtime_offline_http_wait((void *)(uintptr_t)a[0], NULL, count, (int64_t)bounded);
        if (!resume_engine(s, exec)) return (uint32_t)BB_HTTP_INVALID_VALUE;
    } else if (op == KERNEL_USLEEP) {
        const uint64_t requested = runtime_wait_clock() + (uint64_t)(uint32_t)a[0] * 1000;
        const uint64_t end = requested < deadline ? requested : deadline;
        const struct timespec time = {(time_t)(end / 1000000000), (long)(end % 1000000000)};
        if (!pause_engine(s, exec)) return ORBIS_EINVAL;
        bb_sleep_until(&time);
        result = resume_engine(s, exec) ? 0 : ORBIS_EINVAL;
    } else if (op == COND_WAIT || op == COND_TIMED_WAIT) {
        result = wait_condition(s, name, op, a, deadline);
    } else {
        /* A blocking host lock must never pin the shared engine. */
        const int timed = (op == RW_TIMED_READ || op == RW_TIMED_WRITE) && a[1];
        GuestTime end;
        if (timed) {
            const unsigned char *slot = span(s, a[1], sizeof end, 1);
            if (!slot) return ORBIS_EINVAL;
            memcpy(&end, slot, sizeof end);
            if (end.nanoseconds < 0 || end.nanoseconds >= 1000000000) return ORBIS_EINVAL;
        }
        result = wait_lock(s, op, a[0], timed ? &end : NULL, deadline);
    }
    return result;
}

static void report_frames(const Startup *s) {
    uint64_t frame = s->active->cpu.state.gpr[5];
    for (unsigned depth = 0; depth < 8 && inside(s->active->stack_base, s->active->stack_size, frame, 16); ++depth) {
        const unsigned char *slot = span(s, frame, 16, 1);
        if (!slot) break;
        printf("  guest return %#" PRIx64 "\n", load64(slot + 8));
        const uint64_t parent = load64(slot);
        if (parent <= frame) break;
        frame = parent;
    }
}

static const unsigned char *guest_code(const Startup *s, uint64_t pc, size_t *available) {
    const uint64_t offset = pc - AOT_BASE;
    for (uint64_t i = 0; i < s->boot->segment_count; ++i) {
        const BbBootSegment *segment = &s->boot->segments[i];
        if ((segment->flags & 1) && inside(segment->address, segment->size, offset, 1)) {
            *available = segment->size - (offset - segment->address);
            return s->boot->image + offset;
        }
    }
    if (inside(GUEST_FINALIZER, sizeof s->fixtures, pc, 1) && (!s->booting_eboot || pc == GUEST_FINALIZER)) {
        *available = sizeof s->fixtures - (pc - GUEST_FINALIZER);
        return s->fixtures + (pc - GUEST_FINALIZER);
    }
    if (!s->booting_eboot && inside(AOT_AVX_PROBE, sizeof aot_avx_probe, offset, 1)) {
        *available = sizeof aot_avx_probe - (offset - AOT_AVX_PROBE);
        return aot_avx_probe + (offset - AOT_AVX_PROBE);
    }
    /* Executable guest pages are read as data, never run as host code.
     * Limit the decoder at a protection boundary, even for a short RET. */
    const unsigned char *mapped = bb_aot_memory_span(pc, 1, BB_AOT_MEM_EXEC);
    if (mapped) {
        size_t length = 15;
        while (length > 1 && !bb_aot_memory_span(pc, length, BB_AOT_MEM_EXEC)) --length;
        *available = length;
        return mapped;
    }
    return NULL;
}

static BbStep dispatch_stub(Startup *s, uint64_t deadline) {
    Execution *exec = s->active;
    BbCpuState *cpu = &exec->cpu.state;
    if (cpu->rip == GUEST_ONCE_RETURN) {
        on_once_return(s);
    } else {
        const uint64_t delta = cpu->rip - BB_AOT_IMPORT_BASE;
        const uint64_t index = delta / BB_AOT_IMPORT_STRIDE;
        if (delta % BB_AOT_IMPORT_STRIDE || index >= s->boot->import_count) return BB_STEP_FETCH;
        const GuestImport *import = &s->imports[index];
        if ((!import->kind && !import->memory) || import->kind >= STACK_CANARY) return BB_STEP_FETCH;
#ifdef BB_AOT_GPU
        if (!s->gpu_active && import->kind >= GNM_MAP_COMPUTE && import->kind <= GPU_VIDEO_SUBMIT_FLIP)
            return BB_STEP_FETCH;
#endif
        on_import(s, cpu->rip);
    }
    if (exec->pending_import) {
        const char *name = s->boot->names[exec->pending_import - 1];
        const int32_t initial_errno = load_guest_errno(s);
        *runtime_errno() = initial_errno;
        uint32_t value = run_pending_import(s, deadline);
        if (*runtime_errno() != initial_errno) store_guest_errno(s, *runtime_errno());
        cpu->gpr[0] = strstr(name, "#I#J") ? value & UINT16_MAX : value;
    }
    if (exec->invalid_import || exec->explicit_thread_exit || exec->exit_requested) return BB_STEP_OK;
    if (exec->callback_entry) {
        cpu->rip = exec->callback_entry;
        exec->callback_entry = 0;
    } else {
        const unsigned char *ret = span(s, cpu->gpr[4], 8, 1);
        if (!ret) return BB_STEP_READ;
        cpu->rip = load64(ret);
        cpu->gpr[4] += 8;
    }
    return BB_STEP_OK;
}

static BbStep execute_guest_bounded(Startup *s, uint64_t pc, uint64_t end, uint64_t instruction_budget) {
    Execution *exec = s->active;
    BbAotCpu *cpu = &exec->cpu;
    cpu->state.rip = pc;
    cpu->fault_size = 0;
    exec->instructions = 0;
    const uint64_t deadline = s->booting_eboot ? s->boot_deadline
        : runtime_wait_clock() + UINT64_C(5000000000);
    const size_t initial_avx = s->avx_calls;
    while ((pc = cpu->state.rip) != end) {
        if (s->stopping || s->worker_failed) return BB_STEP_LIMIT;
        if (exec->instructions == instruction_budget) {
            if (s->booting_eboot)
                fprintf(stderr, "Guest %s exhausted its instruction budget (%" PRIu64 " steps)\n",
                        exec->worker ? exec->worker->name : "eboot", instruction_budget);
            return BB_STEP_LIMIT;
        }
        if (!(exec->instructions & 4095) && runtime_wait_clock() >= deadline) return BB_STEP_LIMIT;
        if (exec->instructions && exec->instructions % 100000 == 0) {
            if (s->booting_eboot && !exec->worker && exec->instructions % 100000000 == 0) {
                printf("ARM64 eboot progress: %" PRIu64 " instructions, RIP %#" PRIx64 ", %zu AVX handoffs\n",
                       exec->instructions, pc, s->avx_calls - initial_avx);
                report_frames(s);
            }
            if (s->running_workers && !schedule_workers(s)) return BB_STEP_LIMIT;
            if (s->worker_failed || s->stopping) return BB_STEP_LIMIT;
        }
        ++exec->instructions;
        if (pc == GUEST_ONCE_RETURN || (pc >= BB_AOT_IMPORT_BASE && pc < BB_AOT_STACK_BASE)) {
            const BbStep status = dispatch_stub(s, deadline);
            if (status || exec->explicit_thread_exit || exec->exit_requested || exec->invalid_import) return status;
            continue;
        }
        if (pc == AOT_BASE + AOT_LIBC_FINISH) {
            const BbStep status = resume_translated_leaf(s);
            /* Nested calls return to guest code, outside the AOT leaf contract. */
            if (status != BB_STEP_INVALID) return status;
        }
        size_t available;
        const unsigned char *code = guest_code(s, pc, &available);
        if (!code) return BB_STEP_FETCH;
        const int stores = *code == 0xf3 && (pc - AOT_BASE < s->boot->size ||
            (!s->booting_eboot && inside(GUEST_FINALIZER, sizeof s->fixtures, pc, 1)));
        int compare = 0;
#ifdef AOT_LIBC_STRCMP
        /* Recheck the linked bytes in case of relocation or a guest patch. */
        compare = pc == AOT_BASE + AOT_LIBC_STRCMP && available >= sizeof aot_libc_strcmp &&
                  !inside(pc, sizeof aot_libc_strcmp, end, 1) &&
                  !memcmp(code, aot_libc_strcmp, sizeof aot_libc_strcmp);
#endif
        if (stores || compare) {
            /* Keep block accounting identical to single stepping. Never cross
             * a clock check, worker scheduling point or instruction limit. */
            const uint64_t before = exec->instructions - 1;
            const uint64_t to_clock = 4096 - before % 4096;
            const uint64_t to_yield = 100000 - before % 100000;
            uint64_t limit = instruction_budget - before;
            if (limit > to_clock) limit = to_clock;
            if (limit > to_yield) limit = to_yield;
            const uint64_t steps = compare ? bb_aot_strcmp_body(cpu, memory_span, s, limit)
                                           : bb_aot_batch_stos(cpu, code, available, memory_span, s, limit);
            if (steps) {
                if (compare) {
                    ++s->strcmp_calls;
                    s->strcmp_steps += steps;
                }
                exec->instructions += steps - 1;
                continue;
            }
        }
        const size_t index = (*code == 0xc4 || *code == 0xc5) ? avx_index(pc) : SIZE_MAX;
        BbStep status = index != SIZE_MAX ? resume_avx(s, index, code, available)
            : bb_aot_step(s->decoder, cpu, code, available, memory_span, s);
        if (status) return status;
    }
    return BB_STEP_OK;
}

static BbStep execute_guest(Startup *s, uint64_t pc, uint64_t end) {
    return execute_guest_bounded(s, pc, end, s->booting_eboot ? s->boot_instructions : 3000000);
}

static BbStep call_guest_args(Startup *s, uint64_t pc, const uint64_t args[6]) {
    const uint64_t sp = BB_AOT_STACK_BASE + STACK_SIZE - 8;
    store64(s->stack + STACK_SIZE - 8, AOT_RETURN);
    s->active->cpu.state.gpr[4] = sp;
    static const int registers[] = {7, 6, 2, 1, 8, 9};
    for (size_t i = 0; i < sizeof registers / sizeof *registers; ++i)
        s->active->cpu.state.gpr[registers[i]] = args[i];
    return execute_guest(s, pc, AOT_RETURN);
}

static BbStep call_guest(Startup *s, uint64_t pc, uint64_t arg0, uint64_t arg1) {
    return call_guest_args(s, pc, (const uint64_t[6]){arg0, arg1});
}

static int reached_return(const Startup *s) {
    return s->active->cpu.state.rip == AOT_RETURN &&
           s->active->cpu.state.gpr[4] == BB_AOT_STACK_BASE + STACK_SIZE;
}

static int run_finalizers(Startup *s) {
    unsigned remaining = MAX_FINALIZERS;
    while (s->finalizer_count && remaining--) {
        const uint64_t callback = s->finalizers[--s->finalizer_count];
        if (call_guest(s, callback, 0, 0) || !reached_return(s) ||
            s->active->invalid_import || s->active->exit_requested) return 0;
    }
    return !s->finalizer_count;
}

static int write_fixture(Startup *s, uint64_t pc, const void *data, size_t size) {
    if (!inside(GUEST_FINALIZER, sizeof s->fixtures, pc, size)) return 1;
    memcpy(s->fixtures + (pc - GUEST_FINALIZER), data, size);
    return 0;
}

static int verify_x87(Startup *s) {
    /* fninit; fld1; fld1; faddp; fstp qword [rdi]; ret */
    const unsigned char check[] = {0xdb,0xe3,0xd9,0xe8,0xd9,0xe8,0xde,0xc1,0xdd,0x1f,0xc3};
    const uint64_t code = GUEST_FINALIZER + 16;
    const uint64_t data = BB_AOT_SCRATCH_BASE + 256;
    if (write_fixture(s, code, check, sizeof check) || call_guest(s, code, data, 0) ||
        !reached_return(s) || load64(s->scratch + 256) != UINT64_C(0x4000000000000000)) return 0;
    printf("Compatibility x87 probe returned 2.0\n");
    return 1;
}

static int verify_finalizers(Startup *s) {
    const uint64_t word = BB_AOT_SCRATCH_BASE + 264;
    const uint64_t entry = GUEST_FINALIZER + 64;
    /* movabs rax, word; shl qword [rax], 4; add byte [rax], n; ret */
    unsigned char code[] = {0x48,0xb8,0,0,0,0,0,0,0,0,0x48,0xc1,0x20,4,0x80,0x00,1,0xc3};
    store64(code + 2, word);
    if (write_fixture(s, entry, code, sizeof code)) return 0;
    code[16] = 2;
    if (write_fixture(s, entry + 32, code, sizeof code)) return 0;
    s->finalizers[s->finalizer_count++] = entry;
    s->finalizers[s->finalizer_count++] = entry + 32;
    if (!run_finalizers(s) || load64(s->scratch + 264) != 0x21)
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
    if (dispatch_sema(s, SEMA_WAIT, "Zxa0VhQVTsk", args) != ORBIS_ETIMEDOUT ||
        dispatch_sema(s, SEMA_SIGNAL, "4czppHBiriw", args) ||
        dispatch_sema(s, SEMA_WAIT, "Zxa0VhQVTsk", args) ||
        dispatch_sema(s, SEMA_DELETE, "R1Jvn8bSCW8", args))
        return 0;
    const uint64_t mutex = BB_AOT_SCRATCH_BASE + 296, attr = BB_AOT_SCRATCH_BASE + 304;
    store64(s->scratch + 296, 0);
    const uint64_t deadline = runtime_wait_clock() + UINT64_C(1000000000);
    if (wait_lock(s, MUTEX_LOCK, mutex, NULL, deadline) ||
        wait_lock(s, MUTEX_LOCK, mutex, NULL, deadline) != ORBIS_EDEADLK ||
        dispatch(s, MUTEX_UNLOCK, "tn3VlD0hG60", mutex, 0, 0) ||
        dispatch(s, MUTEX_DESTROY, "2Of0f+3mhhE", mutex, 0, 0) ||
        dispatch(s, MUTEX_ATTR_INIT, "F8bUHwAG284", attr, 0, 0) ||
        dispatch(s, MUTEX_ATTR_TYPE, "iMp8QpE+XO4", attr, 2, 0) ||
        dispatch(s, MUTEX_INIT, "cmo1RIYva9o", mutex, attr, 0) ||
        dispatch(s, MUTEX_ATTR_DESTROY, "smWEktiyyG0", attr, 0, 0) ||
        wait_lock(s, MUTEX_LOCK, mutex, NULL, deadline) ||
        wait_lock(s, MUTEX_LOCK, mutex, NULL, deadline) ||
        dispatch(s, MUTEX_UNLOCK, "tn3VlD0hG60", mutex, 0, 0) ||
        dispatch(s, MUTEX_UNLOCK, "tn3VlD0hG60", mutex, 0, 0) ||
        dispatch(s, MUTEX_DESTROY, "2Of0f+3mhhE", mutex, 0, 0))
        return 0;
    puts("Startup mutex probe verified self-lock detection and recursive release");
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
    if (write_fixture(s, GUEST_ONCE_FIXTURE, caller, sizeof caller) ||
        write_fixture(s, GUEST_ONCE_FIXTURE_CALLBACK, callback, sizeof callback))
        return 0;
    s->verifying_once = 1;
    for (unsigned attempt = 0; attempt < 2; ++attempt)
        if (call_guest(s, GUEST_ONCE_FIXTURE, control, GUEST_ONCE_FIXTURE_CALLBACK) ||
            !reached_return(s) || s->active->cpu.state.gpr[0] || s->active->once_depth)
            return 0;
    s->verifying_once = 0;
    if (load64(s->scratch + 352) != 1 || load64(s->scratch + 360) != 1) return 0;
    puts("Pthread once probe verified a guest callback ran exactly once");
    return 1;
}

static int write_ymm(Startup *s, unsigned reg, const void *value) {
    if (reg >= 16) return -1;
    memcpy(s->active->cpu.state.xmm[reg], value, 16);
    memcpy(s->active->cpu.ymm_high[reg], (const unsigned char *)value + 16, 16);
    return 0;
}

static int read_ymm(Startup *s, unsigned reg, void *value) {
    if (reg >= 16) return -1;
    memcpy(value, s->active->cpu.state.xmm[reg], 16);
    memcpy((unsigned char *)value + 16, s->active->cpu.ymm_high[reg], 16);
    return 0;
}

static int verify_avx_handoff(Startup *s) {
    const uint64_t a[] = {1, 2, 3, 4};
    const uint64_t b[] = {7, 4, 5, 6};
    uint64_t result[4];
    const size_t before = s->avx_calls;
    const uint64_t broadcast = UINT64_C(0x3f800000);
    store64(s->scratch + 272, broadcast);
    if (write_ymm(s, 0, a) || write_ymm(s, 1, b) ||
        write_ymm(s, 2, a) || write_ymm(s, 3, b) ||
        call_guest(s, AOT_BASE + AOT_AVX_PROBE, BB_AOT_SCRATCH_BASE + 272, 0) || !reached_return(s) ||
        read_ymm(s, 2, result) ||
        result[0] != (a[0] ^ b[0]) || result[1] != (a[1] ^ b[1]) || result[2] || result[3])
        return 0;
    if (read_ymm(s, 0, result) ||
        result[0] != b[0] || result[1] != a[0] || result[2] || result[3])
        return 0;
    if (read_ymm(s, 3, result) ||
        result[0] != b[0] || result[1] != b[1] || result[2] || result[3])
        return 0;
    const uint64_t pair = broadcast | (broadcast << 32);
    if (read_ymm(s, 4, result) ||
        result[0] != pair || result[1] != pair || result[2] || result[3]) return 0;
    if (write_ymm(s, 0, a) || write_ymm(s, 2, b) ||
        write_ymm(s, 3, b) || write_ymm(s, 8, b) ||
        call_guest(s, AOT_BASE + AOT_AVX_PROBE + AOT_AVX_PROBE_HALVES, 0, 0) || !reached_return(s) ||
        read_ymm(s, 0, result) ||
        result[0] != a[0] || result[1] != a[1] || result[2] != b[0] || result[3] != b[1] ||
        read_ymm(s, 1, result) ||
        result[0] != b[0] || result[1] != b[1] || result[2] || result[3] ||
        read_ymm(s, 3, result) ||
        result[0] != a[0] + b[0] || result[1] != a[1] + b[1] || result[2] || result[3])
        return 0;
    const uint32_t mix_left[] = {0x3f800000, 0x40000000, 0x40800000, 0x41000000,
                                 0x41800000, 0x42000000, 0x42800000, 0x43000000};
    const uint32_t mix_right[] = {0xbf800000, 0xc0000000, 0xc0800000, 0xc1000000,
                                  0xc1800000, 0xc2000000, 0xc2800000, 0xc3000000};
    const uint32_t shuffled[] = {0x3f800000, 0x40000000, 0xc0800000, 0xc1000000,
                                  0x41800000, 0x42000000, 0xc2800000, 0xc3000000};
    const uint32_t summed[] = {0x40400000, 0x41400000, 0xc0400000, 0xc1400000,
                                0x42400000, 0x43400000, 0xc2400000, 0xc3400000};
    memcpy(s->scratch + 272, mix_right, 16);
    if (write_ymm(s, 0, mix_left) ||
        write_ymm(s, 2, mix_right) ||
        call_guest(s, AOT_BASE + AOT_AVX_PROBE + AOT_AVX_PROBE_MIXER, BB_AOT_SCRATCH_BASE + 272, 0) ||
        !reached_return(s) ||
        read_ymm(s, 5, result) || memcmp(result, shuffled, sizeof result) ||
        read_ymm(s, 6, result) || memcmp(result, summed, sizeof result) ||
        read_ymm(s, 7, result) || memcmp(result, mix_left, 16) ||
        memcmp(result + 2, mix_right, 16))
        return 0;
    const uint32_t reduction_left[8] = {1, 2, 3, 4, 17, 18, 19, 20};
    const uint32_t reduction_right[8] = {5, 6, 7, 8, 21, 22, 23, 24};
    const uint32_t comparison[] = {5, 0, 7, 0};
    const uint32_t compared[8] = {UINT32_MAX, 0, UINT32_MAX, 0};
    const uint32_t moved[8] = {3, 4, 3, 4};
    const uint32_t added[8] = {3, 7, 3, 7};
    const uint32_t fp_values[8] = {0x3f800000, 0x7fc00000, 0x80000000, 0x40000000};
    const uint32_t different[8] = {0, UINT32_MAX, 0, 0};
    /* VCMPNLESS xmm6,xmm2,xmm6 compares 1 > -1, copies the other three
     * lanes from xmm2 and clears the high half of the aliased destination. */
    const uint32_t not_less_equal[8] = {UINT32_MAX, 0x7fc00000, 0x80000000, 0x40000000};
    memcpy(s->scratch + 272, comparison, sizeof comparison);
    if (write_ymm(s, 0, reduction_left) ||
        write_ymm(s, 1, reduction_right) ||
        write_ymm(s, 2, fp_values) ||
        write_ymm(s, 6, mix_right) ||
        call_guest(s, AOT_BASE + AOT_AVX_PROBE + AOT_AVX_PROBE_REDUCTION, BB_AOT_SCRATCH_BASE + 272, 0) ||
        !reached_return(s) ||
        read_ymm(s, 3, result) || memcmp(result, compared, sizeof result) ||
        read_ymm(s, 1, result) || memcmp(result, moved, sizeof result) ||
        read_ymm(s, 4, result) || memcmp(result, different, sizeof result) ||
        read_ymm(s, 6, result) || memcmp(result, not_less_equal, sizeof result) ||
        read_ymm(s, 0, result) || memcmp(result, added, sizeof result))
        return 0;
    const uint64_t zero[] = {0, 0, 0, 0};
    if (s->avx_calls != before + AOT_AVX_PROBE_SITES ||
        write_ymm(s, 0, zero) || write_ymm(s, 1, zero) ||
        write_ymm(s, 8, zero) ||
        write_ymm(s, 2, zero) || write_ymm(s, 3, zero) ||
        write_ymm(s, 4, zero) || write_ymm(s, 5, zero) ||
        write_ymm(s, 6, zero) || write_ymm(s, 7, zero))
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
        if (write_ymm(s, 0, a) || execute_guest(s, pc, pc + sizeof xor_self) ||
            s->active->cpu.state.rip != pc + sizeof xor_self ||
            s->avx_calls != count + 1 || read_ymm(s, 0, result) ||
            memcmp(result, zero, sizeof result))
            return 0;
        printf("Game AVX site verified at image offset %#" PRIx64 "\n", aot_avx_entries[i].offset);
        break;
    }
    return 1;
}

static uint64_t find_import(const Startup *s, const char *name) {
    for (uint64_t i = 0; i < s->boot->import_count; ++i)
        if (!strcmp(s->boot->names[i], name)) return BB_AOT_IMPORT_BASE + i * BB_AOT_IMPORT_STRIDE;
    return 0;
}

#ifdef BB_AOT_GPU
static int verify_equeue(Startup *s) {
    const uint64_t create = find_import(s, "D0OdFMjp46I#p#J");
    const uint64_t destroy = find_import(s, "jpFjmgAC5AE#p#J");
    const uint64_t wait = find_import(s, "fzyMKs9kim0#p#J");
    int32_t (ABI *add)(int64_t, int) = (void *)bbgpu_resolve("WDszmSbWuDk#p#J");
    int32_t (ABI *trigger)(int64_t, int, void *) = (void *)bbgpu_resolve("F6e0kwo4cnk#p#J");
    const uint64_t base = BB_AOT_SCRATCH_BASE + 512, end = BB_AOT_SCRATCH_BASE + sizeof s->scratch;
    const uint64_t events = base + 33, count = base + 17, timeout = base + 25;
    unsigned char *data = s->scratch + 512;
    memset(data, 0xa5, 72);
    memcpy(data + 8, "queue", 6);
    memset(data + 25, 0, 4);
    if (!create || !destroy || !wait || !add || !trigger ||
        call_guest(s, create, base, base + 8) || !reached_return(s) || s->active->cpu.state.gpr[0]) return 0;
    const uint64_t eq = load64(data);
    if (add((int64_t)eq, 42) || trigger((int64_t)eq, 42, (void *)(uintptr_t)base)) return 0;
    /* Reject truncated spans before consuming the single edge. Poll again
     * after delivery to verify a timeout clears only the result count. */
    const uint64_t cases[][4] = {
        {end - 31, count, timeout, ORBIS_EFAULT},
        {events, end - 3, timeout, ORBIS_EFAULT},
        {events, count, end - 3, ORBIS_EFAULT},
        {events, count, 0, 0},
        {events, count, timeout, ORBIS_ETIMEDOUT},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        const uint64_t *c = cases[i];
        if (call_guest_args(s, wait, (uint64_t[6]){eq, c[0], 1, c[1], c[2]}) ||
            !reached_return(s) || s->active->cpu.state.gpr[0] != c[3]) return 0;
        if (c[3] == ORBIS_EFAULT) {
            if (data[33] != 0xa5) return 0;
        } else if (memcmp(data + 17, &(int32_t){c[3] == 0}, 4) ||
                   load64(data + 33) != 42 || load64(data + 57) != base) return 0;
        if (data[16] != 0xa5 || data[21] != 0xa5 || data[32] != 0xa5 || data[65] != 0xa5) return 0;
    }
    if (call_guest(s, destroy, eq, 0) || !reached_return(s) || s->active->cpu.state.gpr[0]) return 0;
    memset(data, 0, 72);
    puts("ARM64 GPU: verified event queue delivery, timeout and guest buffers");
    return 1;
}

/* Exercise the guest import slots and the real driver without submitting
 * packets. A bad span must fail before touching the destination. */
static int verify_gpu_commands(Startup *s) {
    const uint64_t marker = find_import(s, "W1Etj-jlW7Y#B#C");
    const uint64_t ps = find_import(s, "bQVd5YzCal0#B#C");
    const uint64_t addr = BB_AOT_SCRATCH_BASE + 512;
    unsigned char *buffer = s->scratch + 512;
    const uint64_t end = BB_AOT_SCRATCH_BASE + sizeof s->scratch;
    memset(buffer, 0xa5, 168);
    memcpy(buffer + 8, "GPU", 4);
    if (!marker || !ps ||
        call_guest_args(s, marker, (uint64_t[6]){addr, 6, addr + 8}) ||
        !reached_return(s) || s->active->cpu.state.gpr[0] ||
        load64(buffer) != UINT64_C(0x68750001c0041000) || memcmp(buffer + 8, "GPU", 4) ||
        buffer[24] != 0xa5) return 0;
    s->scratch[sizeof s->scratch - 1] = 'x';
    const uint64_t bad[][4] = {
        {marker, addr, 6, end - 1}, {marker, addr + 1, 6, addr + 8},
        {ps, addr, 39, 0}, {ps, addr, 40, end - 44}, {ps, end - 4, 40, 0}
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        if (call_guest_args(s, bad[i][0], (uint64_t[6]){bad[i][1], bad[i][2], bad[i][3]}) ||
            !reached_return(s) || (uint32_t)s->active->cpu.state.gpr[0] != UINT32_MAX ||
            load64(buffer) != UINT64_C(0x68750001c0041000)) return 0;
    }
    s->scratch[sizeof s->scratch - 1] = 0;
    if (call_guest_args(s, ps, (uint64_t[6]){addr, 40, 0}) || !reached_return(s) ||
        s->active->cpu.state.gpr[0] || load64(buffer + 8) || buffer[160] != 0xa5) return 0;
    /* A guest-readable but private packet cannot be consumed asynchronously. */
    const uint64_t submit = find_import(s, "zwY0YV91TTI#B#C");
    store64(buffer, addr + 16);
    store64(buffer + 8, 24);
    if (!submit || call_guest_args(s, submit, (uint64_t[6]){1, addr, addr + 8}) ||
        !reached_return(s) || s->active->cpu.state.gpr[0] != BB_GPU_GNM_INVALID ||
        s->gfx_submissions) return 0;
    /* Reject truncated pad records before SDL samples input or sends rumble. */
    const uint64_t pad[][2] = {
        {find_import(s, "YndgXqQVV7c#A#B"), sizeof(PadData)},
        {find_import(s, "gjP9-KQzoUk#A#B"), sizeof(ControllerInfo)},
        {find_import(s, "yFVnOdGxvZY#A#B"), 2},
    };
    for (size_t i = 0; i < sizeof pad / sizeof *pad; ++i)
        if (!pad[i][0] || call_guest(s, pad[i][0], 1, end - pad[i][1] + 1) ||
            !reached_return(s) || s->active->cpu.state.gpr[0] != (uint32_t)BB_PAD_INVALID_ARGUMENT)
            return 0;
    memset(buffer, 0, 168);
    puts("ARM64 GPU: verified marker and shader packets and rejected invalid guest buffers");
    return 1;
}
#endif

static int verify_libc_strcmp(Startup *s) {
#ifdef AOT_LIBC_STRCMP
    /* Compare the real linked instructions against the block on both aligned
     * and unaligned inputs, including differences after the terminator. */
    const uint64_t start = AOT_BASE + AOT_LIBC_STRCMP;
    const uint64_t end = start + sizeof aot_libc_strcmp;
    size_t available;
    const unsigned char *code = guest_code(s, start, &available);
    if (!code || available < sizeof aot_libc_strcmp || memcmp(code, aot_libc_strcmp, sizeof aot_libc_strcmp))
        return 1; /* A changed body uses single stepping. */
    unsigned char *data = s->scratch + 1280;
    const uint64_t base = BB_AOT_SCRATCH_BASE + 1280;
    unsigned cases = 0;
    for (unsigned left = 0; left < 8; ++left)
    for (unsigned right = 0; right < 8; ++right)
    for (unsigned mismatch = 0; mismatch <= 18; ++mismatch) {
        memset(data, 'a', 64);
        data[left + 17] = data[32 + right + 17] = 0;
        data[32 + right + mismatch] = 0xff;
        BbAotCpu ref = {.state = {.rip = start, .rflags = 0xad7}};
        ref.state.gpr[7] = base + left;
        ref.state.gpr[6] = base + 32 + right;
        BbAotCpu fast = ref;
        const uint64_t steps = bb_aot_strcmp_body(&fast, memory_span, s, 256);
        if (!steps || steps > 256 || fast.state.rip != end) return 0;
        for (uint64_t i = 0; i < steps; ++i) {
            const uint64_t offset = ref.state.rip - start;
            if (offset >= sizeof aot_libc_strcmp ||
                bb_aot_step(s->decoder, &ref, code + offset, sizeof aot_libc_strcmp - offset,
                            memory_span, s) != BB_STEP_OK) return 0;
        }
        if (memcmp(&fast.state, &ref.state, sizeof ref.state)) return 0;
        ++cases;
    }
    memset(data, 0, 64);
    printf("ARM64 libc: verified %u strcmp cases against the linked instructions\n", cases);
#else
    (void)s;
#endif
    return 1;
}

static int verify_instruction_budget(Startup *s) {
    /* movabs rax, yield; call rax; [host import]; movabs rax, avx; jmp rax;
       [translated AVX]. The budget must span both engine interruptions. */
    const uint64_t yield = find_import(s, "T72hz6ffq08#p#J");
    const uint64_t start = GUEST_FINALIZER + 0x300;
    const uint64_t avx = AOT_BASE + AOT_AVX_PROBE;
    const uint64_t end = avx + aot_avx_entries[0].size;
    const uint64_t sp = BB_AOT_STACK_BASE + STACK_SIZE;
    const size_t before = s->avx_calls;
    unsigned char code[] = {0x48,0xb8,0,0,0,0,0,0,0,0,0xff,0xd0,
                           0x48,0xb8,0,0,0,0,0,0,0,0,0xff,0xe0};
    store64(code + 2, yield);
    store64(code + 14, avx);
    if (!yield || write_fixture(s, start, code, sizeof code)) return 0;
    s->active->cpu.state.gpr[4] = sp;
    if (execute_guest_bounded(s, start, end, 5) != BB_STEP_LIMIT || s->main.instructions != 5 ||
        s->active->cpu.state.rip != avx || s->avx_calls != before ||
        execute_guest_bounded(s, start, end, 6) || s->main.instructions != 6 ||
        s->active->cpu.state.rip != end || s->avx_calls != before + 1 ||
        s->active->cpu.state.gpr[4] != sp) return 0;
    /* Stop inside a batched REP, then resume at the same guest address. */
    const unsigned char stos[] = {0xf3, 0x48, 0xab};
    const uint64_t dest = BB_AOT_SCRATCH_BASE + 832;
    uint64_t *g = s->active->cpu.state.gpr;
    if (write_fixture(s, start, stos, sizeof stos)) return 0;
    g[0] = 42;
    g[1] = 5;
    g[7] = dest;
    if (execute_guest_bounded(s, start, start + sizeof stos, 3) != BB_STEP_LIMIT ||
        s->main.instructions != 3 || s->active->cpu.state.rip != start ||
        g[1] != 2 || g[7] != dest + 24 || load64(s->scratch + 848) != 42 ||
        load64(s->scratch + 856) != 0 ||
        execute_guest_bounded(s, start, start + sizeof stos, 2) ||
        s->main.instructions != 2 || g[1] || g[7] != dest + 40 || load64(s->scratch + 864) != 42) return 0;
    memset(s->scratch + 832, 0, 40);
    puts("Instruction budget probe verified exact limits across import and AVX handoffs and REP stores");
    return 1;
}

static int verify_offline_network(Startup *s) {
    const uint64_t out = BB_AOT_SCRATCH_BASE + 1025;
    const uint64_t end = BB_AOT_SCRATCH_BASE + sizeof s->scratch;
    unsigned char *data = s->scratch + 1024;
    const uint32_t bad = (uint32_t)BB_NETCTL_INVALID_ADDR;
    const uint64_t nat = find_import(s, "JO4yuTuMoKI#J#K");
    const uint64_t net = find_import(s, "uBPlr0lbuiI#J#K");
    const uint64_t np = find_import(s, "eQH7nWPcAgc#R#S");
    const uint64_t reg = find_import(s, "UJ+Z7Q+4ck0#J#K");
    if (!nat || !net || !np || !reg) return 0;
    const char *options[] = {"f42K37mm5RM#K#L", "mSQCxzWTwVI#K#L", "0S9tTH0uqTU#K#L"};
    for (size_t i = 0; i < sizeof options / sizeof *options; ++i) {
        const uint64_t pc = find_import(s, options[i]);
        if (!pc || call_guest(s, pc, 1, 1000) || !reached_return(s) || s->active->cpu.state.gpr[0]) return 0;
    }
    memset(data, 0xa5, 18);
    memcpy(data + 1, &(uint32_t){12}, 4);
    if (call_guest(s, nat, end - 15, 0) || !reached_return(s) || s->active->cpu.state.gpr[0] != bad ||
        call_guest(s, nat, out, 0) || !reached_return(s) || s->active->cpu.state.gpr[0] != bad ||
        call_guest_args(s, reg, (uint64_t[6]){0, 0, end - 3}) || !reached_return(s) ||
        s->active->cpu.state.gpr[0] != bad || data[5] != 0xa5) return 0;
    memcpy(data + 1, &(uint32_t){16}, 4);
    if (call_guest(s, nat, out, 0) || !reached_return(s) || s->active->cpu.state.gpr[0] ||
        memcmp(data + 1, (uint32_t[]){16, 0, 3, 0}, 16) || data[0] != 0xa5 || data[17] != 0xa5 ||
        call_guest(s, net, out, 0) || !reached_return(s) || s->active->cpu.state.gpr[0] ||
        call_guest(s, np, 1, out + 4) || !reached_return(s) || s->active->cpu.state.gpr[0] ||
        memcmp(data + 1, (uint32_t[]){0, 1, 3, 0}, 16)) return 0;
    memset(data, 0, 18);
    puts("Offline network probe verified NAT, connection and sign-in state");
    return 1;
}

static int verify_rtc(Startup *s) {
    /* Exercise the actual import slots with unaligned and aliased buffers. */
    const uint64_t date = BB_AOT_SCRATCH_BASE + 1537, tick = date + 16, text = tick + 8;
    const uint64_t end = BB_AOT_SCRATCH_BASE + sizeof s->scratch;
    const uint32_t bad = (uint32_t)BB_RTC_INVALID_POINTER;
    unsigned char *data = s->scratch + 1537;
    const BbRtcDateTime epoch = {.year = 1970, .month = 1, .day = 1};
    const struct { const char *nid; uint64_t args[6]; uint32_t result; } cases[] = {
        {"jMNwqYr4R-k#H#I", {0}, 1000000},
        {"CyIK-i4XdgQ#H#I", {1970, 1, 1}, 4},
        {"ZPD1YOKI+Kw#H#I", {end - 15}, bad},
        {"8w-H19ip48I#H#I", {end - 15, tick}, bad},
        {"ueega6v3GUw#H#I", {date, end - 7}, bad},
        {"AxHBk3eat04#H#I", {end - BB_RTC_RFC2822_SIZE + 1, 0}, bad},
        {"ZPD1YOKI+Kw#H#I", {date}, 0},
        {"8w-H19ip48I#H#I", {date, tick}, 0},
        {"zO9UL3qIINQ#H#I", {tick}, 0},
        {"M1TvFst-jrM#H#I", {tick, tick}, 0},
        {"8Yr143yEnRo#H#I", {tick, tick}, 0},
        {"AxHBk3eat04#H#I", {text, 0}, 0},
        {"bDEVVP4bTjQ#H#I", {date, 0}, 0},
        {"8w-H19ip48I#H#I", {date, tick}, 0},
        {"AxHBk3eat04#H#I", {text, tick}, 0},
        {"ueega6v3GUw#H#I", {date, tick}, 0},
    };
    memset(data, 0xa5, 24 + BB_RTC_RFC2822_SIZE + 1);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        const uint64_t pc = find_import(s, cases[i].nid);
        if (!pc || call_guest_args(s, pc, cases[i].args) || !reached_return(s) ||
            s->active->cpu.state.gpr[0] != cases[i].result) {
            fprintf(stderr, "RTC probe failed at %s (case %zu)\n", cases[i].nid, i);
            return 0;
        }
    }
    if (memcmp(data, &epoch, sizeof epoch) || load64(data + 16) != UINT64_C(62135596800000000) ||
        data[27] != ',' || data[24 + BB_RTC_RFC2822_SIZE - 1] ||
        data[24 + BB_RTC_RFC2822_SIZE] != 0xa5) return 0;
    memset(data, 0, 24 + BB_RTC_RFC2822_SIZE + 1);
    puts("RTC probe verified clock, calendar, ticks and guest buffers");
    return 1;
}

static int verify_file_status(Startup *s) {
    const uint64_t posix_stat = find_import(s, "E6ao34wPw+U#I#J");
    const uint64_t kernel_stat = find_import(s, "eV9wAD2riIA#p#J");
    const uint64_t path = BB_AOT_SCRATCH_BASE + 64; /* /app0/eboot.bin */
    const uint64_t out = BB_AOT_SCRATCH_BASE + sizeof s->scratch - sizeof(BbGuestStat);
    if (!posix_stat || !kernel_stat) return 0;
    BbGuestStat status;
    unsigned char *slot = s->scratch + sizeof s->scratch - sizeof status;
    const int32_t saved = load_guest_errno(s);
    store_guest_errno(s, 42);
    if (call_guest(s, kernel_stat, path, out + 1) || !reached_return(s) ||
        (uint32_t)s->active->cpu.state.gpr[0] != ORBIS_EFAULT || load_guest_errno(s) != 42 ||
        call_guest(s, posix_stat, path, out + 1) || !reached_return(s) ||
        s->active->cpu.state.gpr[0] != UINT64_MAX || load_guest_errno(s) != 14 ||
        call_guest(s, posix_stat, path, out) || !reached_return(s) || s->active->cpu.state.gpr[0])
        return 0;
    memcpy(&status, slot, sizeof status);
    memset(slot, 0, sizeof status);
    store_guest_errno(s, saved);
    if (status.size <= 0) return 0;
    puts("File probe verified POSIX stat and distinct kernel and POSIX errors");
    return 1;
}

static int verify_system_param_output(Startup *s) {
    const uint64_t entry = find_import(s, "fZo48un7LK4#V#W");
    /* Reject a null output and a write to the read-only import page. */
    if (!entry) return 0;
    const uint64_t invalid[] = {0, entry};
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; ++i) {
        if (call_guest(s, entry, 1, invalid[i]) || !reached_return(s) ||
            (uint32_t)s->active->cpu.state.gpr[0] != (uint32_t)BB_SYSTEM_PARAMETER_ERROR)
            return 0;
    }
    /* Invalid outputs must leave the one-shot login event for eboot. */
    const uint64_t out = BB_AOT_SCRATCH_BASE + sizeof s->scratch - 4;
    const uint64_t bad[][3] = {
        {find_import(s, "yH17Q6NWtVg#D#E"), out, (uint32_t)BB_USER_INVALID_ARGUMENT},
        {find_import(s, "fPhymKNvK-A#D#E"), out, (uint32_t)BB_USER_INVALID_ARGUMENT},
        {find_import(s, "M1Gma1ocrGE#n#o"), entry, (uint32_t)BB_PLAYGO_BAD_POINTER},
        {find_import(s, "ts6GlZOKRrE#n#o"), out, (uint32_t)BB_PLAYGO_BAD_POINTER},
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i)
        if (!bad[i][0] || call_guest(s, bad[i][0], bad[i][1], 0) || !reached_return(s) ||
            s->active->cpu.state.gpr[0] != bad[i][2]) return 0;
    const uint64_t initial = find_import(s, "CdWp0oHWGr0#D#E");
    unsigned char *slot = s->scratch + sizeof s->scratch - 4;
    if (!initial || call_guest(s, initial, out, 0) || !reached_return(s) ||
        s->active->cpu.state.gpr[0] || memcmp(slot, &(int32_t){1}, 4)) return 0;
    memset(slot, 0, 4);
    puts("Offline service probe verified user ID and rejected invalid UserService and PlayGo buffers");
    return 1;
}

static int verify_posix_attributes(Startup *s) {
    const uint64_t slot = BB_AOT_SCRATCH_BASE + 768;
    unsigned char *data = s->scratch + 768;
    const uint64_t init = find_import(s, "wtkt-teR1so#I#J");
    const uint64_t stack = find_import(s, "2Q0z6rnBrTE#I#J");
    const uint64_t detach = find_import(s, "E+tyo3lp5Lw#I#J");
    const uint64_t param = find_import(s, "euKRgm0Vn2M#I#J");
    const uint64_t destroy = find_import(s, "zHchY8ft5pk#I#J");
    /* POSIX callers expect positive errno even for rejected guest handles. */
    const uint64_t cases[][3] = {
        {init, 0, 0}, {stack, 1024, 22}, {stack, 65536, 0},
        {detach, 1, 0}, {param, 0, 22}, {param, slot + 8, 0},
    };
    store64(data + 8, 600);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        if (!cases[i][0] || call_guest(s, cases[i][0], slot, cases[i][1]) ||
            !reached_return(s) || s->active->cpu.state.gpr[0] != cases[i][2]) return 0;
    }
    const uint64_t token = load64(data);
    HostHandle *h = handle(s, token, THREAD_ATTR);
    BbThreadOptions options;
    if (!h || runtime_thread_options(h->pointer, &options) || options.stack != 65536 ||
        !options.detached || options.priority != 600 || !destroy ||
        call_guest(s, destroy, slot, 0) || !reached_return(s) || s->active->cpu.state.gpr[0] ||
        load64(data) || handle(s, token, THREAD_ATTR)) return 0;
    store64(data, token);
    if (call_guest(s, stack, slot, 65536) || !reached_return(s) || s->active->cpu.state.gpr[0] != 22)
        return 0;
    memset(data, 0, 16);
    puts("POSIX thread probe verified attributes, errno and stale handles");
    return 1;
}

static int verify_threads(Startup *s) {
    const uint64_t base = BB_AOT_SCRATCH_BASE + 1024;
    unsigned char *data = s->scratch + 1024;
    const uint64_t create = find_import(s, "6UgtwV+0zb4#p#J");
    const uint64_t join = find_import(s, "onNY9Byn-W8#p#J");
    const uint64_t thread_exit = find_import(s, "3kg7rT0NQIs#p#J");
    const uint64_t errno_import = find_import(s, "9BcDykPmo1I#p#J");
    const uint64_t clock_import = find_import(s, "lLMT9vJAck0#p#J");
    uint64_t fixture[] = {
        find_import(s, "Zxa0VhQVTsk#p#J"), 0, find_import(s, "aI+OeCz8xrQ#p#J"),
        base + 128, base + 136, find_import(s, "9UK1vLZQft4#p#J"),
        find_import(s, "WKAXJ4XBPQ4#p#J"), find_import(s, "tn3VlD0hG60#p#J"),
        0, 0, 0, 0, 0, errno_import,
    };
    if (!errno_import || !clock_import || !create || !join || !thread_exit || !fixture[0] || !fixture[2] ||
        !fixture[5] || !fixture[6] || !fixture[7]) return 0;

    /* x86 guest: record GS/FS, RSP and pthread_self, then wait on a semaphore
       and condition. Return 42 either through RET or through scePthreadExit. */
    static const unsigned char code[] = {
        /* call [rbx+104]; save returned errno pointer; write 77 through it */
        0x53, 0x48, 0x89, 0xfb, 0xff, 0x53, 0x68, 0x48, 0x89, 0x83, 0x98, 0, 0, 0,
        0xc7, 0x00, 0x4d, 0, 0, 0,
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0x43,
        0x48, 0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0x43, 0x60, 0x48, 0x89,
        0x63, 0x50, 0xff, 0x53, 0x10, 0x48, 0x89, 0x43, 0x58, 0x8b, 0x7b, 0x08, 0xbe, 0x01, 0x00, 0x00,
        0x00, 0x31, 0xd2, 0xff, 0x13, 0x85, 0xc0, 0x75, 0x37, 0x48, 0x8b, 0x7b, 0x18, 0xff, 0x53, 0x28,
        0x85, 0xc0, 0x75, 0x2c, 0x48, 0x8b, 0x7b, 0x20, 0x48, 0x8b, 0x73, 0x18, 0xff, 0x53, 0x30, 0x85,
        0xc0, 0x75, 0x1d, 0x48, 0x8b, 0x7b, 0x18, 0xff, 0x53, 0x38, 0x85, 0xc0, 0x75, 0x12, 0xb8, 0x2a,
        0x00, 0x00, 0x00, 0x48, 0x8b, 0x4b, 0x40, 0x48, 0x85, 0xc9, 0x74, 0x04, 0x89, 0xc7, 0xff, 0xd1,
        0x5b, 0xc3,
    };
    if (write_fixture(s, GUEST_THREAD_FIXTURE, code, sizeof code)) return 0;

    const uint64_t label = base + 160;
    memcpy(data + 160, "thread probe", sizeof "thread probe");
    const uint64_t semaphore_slot[6] = {base + 144, label, 0, 0, 1};
    if (dispatch_sema(s, SEMA_CREATE, "188x57JYp0g", semaphore_slot)) return 0;
    fixture[1] = (uint32_t)load64(data + 144);
    const uint64_t sema[6] = {fixture[1], 1};
    const uint64_t create_args[6] = {base + 112, 0, GUEST_THREAD_FIXTURE, base, label};
    const size_t finished = s->workers_finished;
    s->verifying_thread = 1;
    store_guest_errno(s, 42);
    if (call_guest(s, errno_import, 0, 0) || !reached_return(s) ||
        s->active->cpu.state.gpr[0] != BB_AOT_SCRATCH_BASE + s->main.errno_offset)
        return 0;
    if (call_guest(s, clock_import, 0, 0) || !reached_return(s) ||
        (uint32_t)s->active->cpu.state.gpr[0] != UINT32_MAX || load_guest_errno(s) != 14)
        return 0;
    store_guest_errno(s, 42);

    for (unsigned pass = 0; pass < 2; ++pass) {
        fixture[8] = pass ? thread_exit : 0;
        memcpy(data, fixture, sizeof fixture);
        if (call_guest_args(s, create, create_args) || !reached_return(s) ||
            s->active->cpu.state.gpr[0]) return 0;
        const uint64_t token = load64(data + 112);
        const HostHandle *h = handle(s, token, WORKER_THREAD);
        if (!h) return 0;
        const Worker *w = h->pointer;
        const uint64_t deadline = runtime_wait_clock() + UINT64_C(1000000000);
        while (!runtime_sema_waiters((uint32_t)fixture[1])) {
            if (s->worker_failed || runtime_wait_clock() >= deadline || !schedule_workers(s)) return 0;
        }
        int32_t worker_errno;
        memcpy(&worker_errno, s->scratch + w->exec.errno_offset, sizeof worker_errno);
        if (worker_errno != 77 || load_guest_errno(s) != 42 ||
            load64(data + 152) != BB_AOT_SCRATCH_BASE + w->exec.errno_offset ||
            load64(data + 72) != w->thread_pointer || load64(data + 96) != w->thread_pointer ||
            w->thread_pointer == s->regions->thread_pointer || load64(data + 88) != token ||
            !inside(w->exec.stack_base, w->exec.stack_size, load64(data + 80), 8) ||
            s->active->cpu.tls != s->regions->thread_pointer ||
            dispatch_sema(s, SEMA_SIGNAL, "4czppHBiriw", sema)) return 0;
        while (!s->cond_waiters) {
            if (s->worker_failed || runtime_wait_clock() >= deadline || !schedule_workers(s)) return 0;
        }
        if (wait_lock(s, MUTEX_LOCK, fixture[3], NULL, deadline) ||
            dispatch(s, COND_SIGNAL, "kDh-NfxgMtE", fixture[4], 0, 0) ||
            dispatch(s, MUTEX_UNLOCK, "tn3VlD0hG60", fixture[3], 0, 0) ||
            call_guest(s, join, token, base + 120) || !reached_return(s) ||
            s->active->cpu.state.gpr[0] || load64(data + 120) != 42 ||
            handle(s, token, WORKER_THREAD)) return 0;
    }
    s->verifying_thread = 0;
    store_guest_errno(s, 0);
    puts("Guest errno probe verified independent main and worker values");
    if (s->workers_finished != finished + 2 ||
        dispatch_sema(s, SEMA_DELETE, "R1Jvn8bSCW8", sema) ||
        dispatch(s, MUTEX_DESTROY, "2Of0f+3mhhE", fixture[3], 0, 0) ||
        dispatch(s, COND_DESTROY, "g+PZd2hiacg", fixture[4], 0, 0)) return 0;
    puts("Guest thread probe verified stack, TLS, blocking waits and join");
    return 1;
}

static void report_stop(const Startup *s, const char *phase, BbStep error) {
    const uint64_t rip = s->active->cpu.state.rip;
    const uint64_t index = (rip - BB_AOT_IMPORT_BASE) / BB_AOT_IMPORT_STRIDE;
    if (error == BB_STEP_INVALID) {
        size_t available;
        const unsigned char *code = guest_code(s, rip, &available);
        if (code) {
            printf("Guest instruction bytes:");
            for (size_t i = 0; i < 15 && i < available; ++i) printf(" %02x", code[i]);
            printf(" (MXCSR=%#x)\n", s->active->cpu.state.mxcsr);
        }
    }
    printf("%s stopped at guest RIP %#" PRIx64 " (%s)", phase, rip, bb_step_error(error));
    if (index < s->boot->import_count)
        printf(", import %s (%s)", s->boot->names[index], runtime_import_name(s->boot->names[index]));
    if (index < s->boot->import_count) {
        const unsigned char *ret = span(s, s->active->cpu.state.gpr[4], 8, 1);
        if (ret && executable(s, load64(ret))) printf(", caller returns to %#" PRIx64, load64(ret));
    }
    if (s->active->cpu.fault_size)
        printf(", fault address %#" PRIx64 " size %d, rsp %#" PRIx64,
               s->active->cpu.fault_address, s->active->cpu.fault_size, s->active->cpu.state.gpr[4]);
    puts("");
    if (error == BB_STEP_WRITE || error == BB_STEP_READ) {
        printf("  rax=%#" PRIx64 " rbx=%#" PRIx64 " rcx=%#" PRIx64 " rdx=%#" PRIx64
               " rsi=%#" PRIx64 " rdi=%#" PRIx64 "\n",
               s->active->cpu.state.gpr[0], s->active->cpu.state.gpr[3],
               s->active->cpu.state.gpr[1], s->active->cpu.state.gpr[2],
               s->active->cpu.state.gpr[6], s->active->cpu.state.gpr[7]);
    }
    if (error == BB_STEP_WRITE || error == BB_STEP_READ || error == BB_STEP_LIMIT)
        report_frames(s);
}

static void report_worker_contexts(const Startup *s) {
    for (size_t i = 0; i < MAX_WORKERS; ++i) {
        const Worker *worker = s->workers[i];
        if (!worker || worker->finished) continue;
        const uint64_t rip = worker->exec.cpu.state.rip;
        const uint64_t index = (rip - BB_AOT_IMPORT_BASE) / BB_AOT_IMPORT_STRIDE;
        printf("  guest worker '%s' at %#" PRIx64, worker->name, rip);
        if (index < s->boot->import_count)
            printf(" (%s)", runtime_import_name(s->boot->names[index]));
        puts("");
    }
}

static int startup_limit(const char *name, uint64_t max, uint64_t *value) {
    const char *limit = getenv(name);
    if (!limit) return 1;
    char *end;
    errno = 0;
    const uint64_t parsed = strtoull(limit, &end, 10);
    if (errno || *limit < '0' || *limit > '9' || *end || !parsed || parsed > max) {
        fprintf(stderr, "%s must be an integer from 1 to %" PRIu64 "\n", name, max);
        return 0;
    }
    *value = parsed;
    return 1;
}

int bb_aot_startup(const BbBootImage *boot, BbGuestRegions *regions, const BbGpuConfig *gpu) {
    uint64_t boot_seconds = 150;
    Startup s = {.boot = boot, .regions = regions, .stack = MAP_FAILED, .boot_instructions = 2000000000};
    if (!startup_limit("BB_AOT_BOOT_SECONDS", 600, &boot_seconds) ||
        !startup_limit("BB_AOT_BOOT_INSTRUCTIONS", UINT64_MAX, &s.boot_instructions)) return 1;
#ifdef BB_AOT_GPU
    s.gpu_active = gpu != NULL;
#endif
    s.main = (Execution){.stack_base = BB_AOT_STACK_BASE, .stack_size = STACK_SIZE, .tls_base = TLS_BASE,
                         .errno_offset = ERRNO_OFFSET};
    s.active = &s.main;
    if (pthread_mutex_init(&s.gate, NULL)) return 1;
    BbStep err;
    pthread_mutex_lock(&s.gate);
    s.imports = calloc(boot->import_count, sizeof *s.imports);
    int result = 1;
    if (!s.imports) goto done;
    for (size_t i = 0; i < boot->import_count; ++i) {
        const char *name = boot->names[i];
        s.imports[i] = (GuestImport){.kind = import_kind(name), .memory = bb_aot_memory_import(name)};
    }
    s.stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    s.decoder = bb_decoder_create();
    if (s.stack == MAP_FAILED || !s.decoder || !map_guest(&s)) {
        fputs("ARM64 guest state setup failed\n", stderr);
        goto done;
    }
    const uint64_t leaf = AOT_BASE + AOT_LIBC_FINISH;
    const unsigned char *leaf_bytes = span(&s, leaf, sizeof aot_libc_finish, 1);
    if (!leaf_bytes || !executable(&s, leaf) || memcmp(leaf_bytes, aot_libc_finish, sizeof aot_libc_finish)) {
        fputs("ARM64 translated libc leaf does not match the image\n", stderr);
        goto done;
    }
    s.main.cpu.tls = regions->thread_pointer;
    s.main.cpu.state.rflags = 0x202;
    s.main.cpu.state.mxcsr = 0x1f80;
    s.main.cpu.fp_control = 0x37f;
#ifdef BB_AOT_GPU
    if (gpu && bbgpu_init(gpu)) {
        fputs("ARM64 GPU initialization failed\n", stderr);
        goto done;
    }
    if (gpu && !bb_aot_gpu_fault_install()) {
        fputs("ARM64 GPU page tracking setup failed\n", stderr);
        goto done;
    }
#endif
    /* Choose an arena free in both processes after the GPU reports its map. */
    if (!bb_aot_memory_attach()) {
        fputs("ARM64 guest arena setup failed\n", stderr);
        goto done;
    }
#ifdef BB_AOT_GPU
    if (gpu) bbgpu_register_kernel();
    if (gpu && (!verify_gpu_commands(&s) || !verify_equeue(&s))) {
        fputs("ARM64 GPU command probe failed\n", stderr);
        goto done;
    }
#endif
    if (!verify_x87(&s) || !verify_finalizers(&s) || !bb_aot_memory_verify(gpu != NULL) ||
        !verify_sync(&s) || !verify_once(&s) || !verify_avx_handoff(&s) || !verify_instruction_budget(&s) ||
        !verify_posix_attributes(&s) || !verify_threads(&s) || !verify_system_param_output(&s) ||
        !verify_file_status(&s) || !verify_offline_network(&s) || !verify_rtc(&s) || !verify_libc_strcmp(&s)) {
        fputs("ARM64 compatibility instruction, callback or memory probe failed\n", stderr);
        goto done;
    }

    for (uint64_t i = 0; i < boot->module_count; ++i) {
        const uint64_t entry = AOT_BASE + boot->modules[i].init;
        printf("Starting linked module %" PRIu64 " at %#" PRIx64 "\n", i, entry);
        err = call_guest(&s, entry, 0, 0);
        if (err || s.main.invalid_import || !reached_return(&s) || (uint32_t)s.main.cpu.state.gpr[0]) {
            report_stop(&s, "Module initializer", err);
            goto done;
        }
        printf("Module %" PRIu64 " initializer returned 0\n", i);
    }
    printf("Translated module tail calls: %zu\n", s.aot_calls);
    printf("Entering eboot on ARM64 at guest RIP %#" PRIx64 "\n", AOT_BASE + boot->entry);
    printf("ARM64 startup limits: %" PRIu64 " instructions per guest invocation, %" PRIu64 " seconds\n",
           s.boot_instructions, boot_seconds);
    s.booting_eboot = 1;
    s.boot_deadline = runtime_wait_clock() + boot_seconds * UINT64_C(1000000000);
    const size_t workers_before_eboot = s.workers_started;
    const size_t finished_before_eboot = s.workers_finished;
    const size_t avx_before_eboot = s.avx_calls;
    err = call_guest(&s, AOT_BASE + boot->entry, BB_AOT_SCRATCH_BASE, GUEST_FINALIZER);
    if (err == BB_STEP_LIMIT && runtime_wait_clock() >= s.boot_deadline) {
        printf("ARM64 startup reached its %" PRIu64 "-second limit\n", boot_seconds);
        report_worker_contexts(&s);
    }
    report_stop(&s, "eboot", err);
    printf("eboot main thread instructions: %" PRIu64 "\n", s.main.instructions);
    if (s.strcmp_calls)
        printf("ARM64 libc: %" PRIu64 " accelerated strcmp calls, %" PRIu64 " guest steps\n",
               s.strcmp_calls, s.strcmp_steps);
#ifdef BB_AOT_GPU
    if (s.video_handle > 0) {
        runtime_pad_report();
        printf("ARM64 GPU: %" PRIu64 " kernel queue events delivered to eboot\n", s.queue_events);
        printf("ARM64 GPU: %" PRIu64 " page tracking faults handled\n", bb_aot_gpu_fault_count());
        _Alignas(8) unsigned char status[BB_VIDEOOUT_FLIP_STATUS_BYTES];
        int32_t (ABI *get_flip)(int32_t, void *) = (void *)bbgpu_resolve("SbU3dwp80lQ#C#D");
        /* A pending first flip can finish on the remote presenter just after
         * guest execution stops. Only report completed flips from VideoOut. */
        const uint64_t until = runtime_wait_clock() + UINT64_C(1000000000);
        while (get_flip && !get_flip(s.video_handle, status)) {
            if (!s.requested_flips || load64(status) || runtime_wait_clock() >= until) {
                printf("ARM64 GPU: %" PRIu64 " graphics submissions, %" PRIu64
                       " submit-done calls, %" PRIu64 " completed VideoOut flips\n",
                       s.gfx_submissions, s.submitted_frames, load64(status));
                break;
            }
            nanosleep(&(struct timespec){.tv_nsec = 5000000}, NULL);
        }
    }
    for (size_t i = 0; i < BB_GPU_GNM_MAX_COMPUTE_QUEUES; ++i) {
        if (!s.compute_queues[i].dwords || !s.compute_queues[i].signalled) continue;
        const uint32_t *cursor = (const uint32_t *)bb_aot_memory_span(s.compute_queues[i].read_ptr,
                                                                   sizeof(uint32_t), BB_AOT_MEM_READ);
        if (cursor) printf("ARM64 GPU: compute queue %zu read cursor %u\n", i + 1,
                           __atomic_load_n(cursor, __ATOMIC_ACQUIRE));
    }
#endif
    printf("eboot AVX handoffs: %zu\n", s.avx_calls - avx_before_eboot);
    printf("Guest finalizers registered: %zu\n", s.finalizer_count);
    printf("eboot guest workers: %zu started, %zu returned\n",
           s.workers_started - workers_before_eboot, s.workers_finished - finished_before_eboot);
    if (s.worker_failed) {
        if (s.worker_frontier) result = 2;
    } else if (!err && s.main.exit_requested) {
        s.main.exit_requested = 0;
        if (run_finalizers(&s)) result = (int)(s.main.exit_code & 0xff);
    } else if (err == BB_STEP_FETCH) {
        const uint64_t rip = s.main.cpu.state.rip;
        if (inside(BB_AOT_IMPORT_BASE, boot->import_count * BB_AOT_IMPORT_STRIDE, rip, 1))
            result = 2; /* Reached an unmapped guest import after entering eboot. */
    }
done:
    s.stopping = 1;
    runtime_sema_stop_waits();
    pthread_mutex_unlock(&s.gate);
    for (size_t i = 0; i < MAX_WORKERS; ++i) {
        Worker *w = s.workers[i];
        if (!w) continue;
        pthread_join(w->host, NULL);
        pthread_mutex_lock(&s.gate);
        s.workers[i] = NULL;
        dispose_worker(w);
        pthread_mutex_unlock(&s.gate);
    }
    bb_decoder_destroy(s.decoder);
    pthread_mutex_destroy(&s.gate);
    free(s.imports);
    bb_aot_memory_detach();
#ifdef BB_AOT_GPU
    if (gpu) bb_aot_gpu_fault_restore();
#endif
    if (s.stack != MAP_FAILED) munmap(s.stack, STACK_SIZE);
    free(s.handles);
    return result;
}

/* Guest TLS and addressed mappings are private to the startup loader. */
void runtime_guest_call_sites(uint64_t sites[3]) { sites[0] = sites[1] = sites[2] = 0; }
void runtime_thread_keys_cleanup(void) {}
