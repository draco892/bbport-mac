#ifndef BB_RUNTIME_H
#define BB_RUNTIME_H
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <stddef.h>
#include "low_heap.h"
#include "platform.h" /* bbport (macOS): host-OS differences */
#include <setjmp.h>
/* Recovery point for speculative guest memory reads on this thread (probe.c fault handler). */
extern __thread sigjmp_buf *runtime_fault_recover;
/* Restarts the game (in-game settings menu, render resolution change). */
void runtime_restart(void);
#define ABI __attribute__((sysv_abi))
/* The clock of the runtime's condition variable deadlines: monotonic on Linux; winpthreads'
 * conditions take only CLOCK_REALTIME deadlines, and so do macOS's (no pthread_condattr_setclock;
 * platform.h accepts CLOCK_REALTIME there). */
#if defined(_WIN32) || defined(__APPLE__)
#define RUNTIME_COND_CLOCK CLOCK_REALTIME
#else
#define RUNTIME_COND_CLOCK CLOCK_MONOTONIC
#endif
/* A local time's offset east of UTC, seconds (Windows' struct tm has no tm_gmtoff). */
#ifdef _WIN32
#define RUNTIME_TM_GMTOFF(t) bb_gmtoff(&(t))
#else
#define RUNTIME_TM_GMTOFF(t) ((t).tm_gmtoff)
#endif
typedef void (ABI *GuestCallback)(void);
void runtime_start(uint64_t capabilities);
uintptr_t runtime_resolve(const char *name, int is_data);
void runtime_report(void);
void runtime_finalize(void *dso);
uintptr_t runtime_mutex_resolve(const char *name);
void runtime_mutex_report(void);
uintptr_t runtime_memory_resolve(const char *name);
void runtime_memory_report(void);
/* Reserves the guest's address range (Windows; probe.c, first thing). */
void runtime_memory_reserve(void);
int runtime_memory_is_mapped(uintptr_t address, uint64_t size);
int runtime_memory_vma_info(uintptr_t address, int *prot, int *type, uintptr_t *end);
/* Reserve the translated CPU's arena after the GPU reports its address ranges. */
int runtime_memory_exclude(uintptr_t start, uintptr_t end);
void *runtime_memory_reserve_guest_arena(uint64_t size);
enum { MIRROR_MAP, MIRROR_UNMAP, MIRROR_PROTECT };
typedef void (*MirrorHook)(int op, uintptr_t address, uint64_t size, uint64_t phys,
                           int kind, int prot, int type, int shared);
void runtime_memory_set_mirror_hook(MirrorHook);
/* CPU mirror callbacks run under the mapping lock and must not re-enter it. */
void runtime_memory_set_cpu_mirror_hook(MirrorHook);
/* The CPU is about to write the range outside guest code (a file read): tells the GPU side. */
void runtime_memory_note_write(uintptr_t address, uint64_t size);
void runtime_memory_note_cpu_write(uintptr_t address, uint64_t size);
void runtime_memory_prepare_cpu_write(uintptr_t address, uint64_t size);
/* bbport (frame stats): a guest thread was blocked `ns` in the runtime (0 cond, 1 mutex, 2 sema, 3 sleep). */
void runtime_wait_note(int kind, uint64_t ns);
void runtime_wait_report(double frames);
void runtime_guest_call_sites(uint64_t out[3]);
/* bbport: times the game's heap asked for more memory (posix_mmap): a sign it leaks. */
uint64_t runtime_heap_growths(void);
static inline uint64_t runtime_wait_clock(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec; }
const char *runtime_import_name(const char *name);
uintptr_t runtime_rwlock_resolve(const char *name);
void runtime_rwlock_report(void);
void runtime_set_libc_tls(const void *data, uint64_t filesz, uint64_t memsz);
void runtime_set_module_tls(uint64_t module, const void *data, uint64_t filesz, uint64_t memsz);
void runtime_set_procparam(void *param);
void **runtime_application_heap_api(void);
typedef struct {
    uint64_t stack, guard, affinity;
    int priority, detached;
} BbThreadOptions;
int32_t runtime_thread_options(void *attribute, BbThreadOptions *out);
uintptr_t runtime_thread_resolve(const char *name);
void runtime_thread_report(void);
void runtime_set_main_tls(const void *data, uint64_t filesz, uint64_t memsz, uint64_t align);
#ifdef __APPLE__
size_t runtime_tls_fixup(unsigned char *code, size_t size);
#endif
void runtime_thread_attach_main(void);
int32_t *runtime_errno(void);
typedef struct { uint32_t bits[4]; } BbGuestSigset;
ABI uintptr_t runtime_guest_signal(int sig, uintptr_t handler);
ABI int32_t runtime_guest_sigprocmask(int how, const BbGuestSigset *set, BbGuestSigset *old);
ABI int32_t runtime_guest_sigfillset(BbGuestSigset *set);
ABI int32_t runtime_guest_sigemptyset(BbGuestSigset *set);
uintptr_t runtime_sema_resolve(const char *name);
void runtime_sema_report(void);
unsigned runtime_sema_waiters(uint32_t id);
void runtime_sema_stop_waits(void);
uintptr_t runtime_time_resolve(const char *name);
uint64_t runtime_process_time_us(void);
uint64_t runtime_process_time_counter(void);
uint64_t runtime_tsc_frequency(void);
typedef struct { int64_t sec, nsec; } BbGuestTimespec;
ABI int32_t runtime_kernel_clock_gettime(uint32_t id, BbGuestTimespec *ts);
ABI int32_t runtime_posix_clock_gettime(uint32_t id, BbGuestTimespec *ts);
ABI int32_t runtime_posix_clock_getres(uint32_t id, BbGuestTimespec *ts);
void runtime_content_configure(const uint32_t values[5]);
int runtime_content_read_profile(const char *path);
uintptr_t runtime_content_resolve(const char *name);
void runtime_content_report(void);
ABI int32_t runtime_user_initialize(const void *params);
#define BB_USER_INVALID_ARGUMENT ((int32_t)0x80960005)
ABI int32_t runtime_user_terminate(void);
ABI int32_t runtime_user_initial(int32_t *id);
ABI int32_t runtime_user_list(int32_t *ids);
ABI int32_t runtime_user_name(int32_t id, char *name, uint64_t size);
ABI int32_t runtime_user_event(int32_t *event);
ABI int32_t runtime_common_dialog_initialize(void);
#define BB_SYSTEM_PARAMETER_ERROR ((int32_t)0x80A10003)
ABI int32_t runtime_system_param_get_int(int32_t id, int32_t *value);
ABI int32_t runtime_system_status(unsigned char *status);
ABI int32_t runtime_system_event(void *event);
ABI int32_t runtime_hide_splash(void);
ABI int32_t runtime_np_set_content_restriction(const void *restriction);
ABI int32_t runtime_offline_service_create(void);
ABI int32_t runtime_offline_net_initialize(void);
ABI int32_t runtime_offline_net_pool_create(const char *name, int size, int flags);
#define BB_NETCTL_INVALID_ADDR ((int32_t)0x80412107)
#define BB_NETCTL_NOT_CONNECTED ((int32_t)0x80412108)
#define BB_NP_INVALID_ARGUMENT ((int32_t)0x80550003)
#define BB_NP_SIGNED_OUT ((int32_t)0x80550006)
ABI int32_t runtime_netctl_nat(uint32_t *info);
ABI int32_t runtime_netctl_state(int32_t *state);
ABI int32_t runtime_netctl_register(void *callback, void *arg, int32_t *id);
ABI int32_t runtime_np_state(int32_t user, int32_t *state);
ABI int32_t runtime_offline_http_set_nonblock(int32_t id, int32_t enabled);
ABI int32_t runtime_offline_http_set_option(int32_t id, uint32_t value);
#define BB_HTTP_INVALID_VALUE ((int32_t)0x80431077)
ABI int32_t runtime_offline_http_create_epoll(int32_t ctx, void **handle);
ABI int32_t runtime_offline_http_add_header(int32_t id, const char *name, const char *value, uint32_t mode);
ABI int32_t runtime_offline_http_wait(void *handle, void *events, int32_t max, int64_t timeout_us);
#define BB_PLAYGO_BAD_HANDLE ((int32_t)0x80B20009)
#define BB_PLAYGO_BAD_POINTER ((int32_t)0x80B2000A)
#define BB_PLAYGO_BAD_SIZE ((int32_t)0x80B2000B)
#define BB_PLAYGO_BAD_CHUNK ((int32_t)0x80B2000C)
ABI int32_t runtime_playgo_init(const void *params);
ABI int32_t runtime_playgo_open(int32_t *handle, const void *param);
ABI int32_t runtime_playgo_chunk_ids(int32_t handle, uint16_t *ids, uint32_t count, uint32_t *out);
ABI int32_t runtime_playgo_locus(int32_t handle, const uint16_t *ids, uint32_t count, int8_t *loci);
ABI int32_t runtime_playgo_speed(int32_t handle, int32_t speed);
/* An import names `nid`: the NID alone decides (the hash of the symbol's name), whatever library
 * letters the game's import carries (pthread_mutex_lock is libScePosix's in one game, libkernel's
 * in another). */
static inline int runtime_nid_is(const char *name, const char *nid) {
    const size_t length = strcspn(name, "#");
    return length == strlen(nid) && !strncmp(name, nid, length);
}
typedef struct { const char *name; void *function; } RuntimeExport;
#define RUNTIME_LOOKUP(table, nid) runtime_lookup(table, sizeof(table)/sizeof(*(table)), nid)
const char *runtime_symbol(const char *nid);
uintptr_t runtime_lookup(const RuntimeExport *table, size_t count, const char *nid);
uintptr_t runtime_kernel_resolve(const char *name);
typedef struct {
    uint32_t dev, ino;
    uint16_t mode, nlink;
    uint32_t uid, gid, rdev;
    BbGuestTimespec atime, mtime, ctime;
    int64_t size, blocks;
    uint32_t blksize, flags, gen;
    int32_t lspare;
    BbGuestTimespec birthtime;
} BbGuestStat;
uintptr_t runtime_file_resolve(const char *name);
uintptr_t runtime_services_resolve(const char *name);
/* Online play (runtime_net.c, BB_ONLINE=1): the online module answers the network and PSN imports. */
void runtime_net_configure(const char *app0, const char *serial, const char *title, const char *version);
int runtime_net_enabled(void);
int runtime_net_symbol(const char *symbol);
uintptr_t runtime_net_resolve(const char *name);
void runtime_net_image_ready(uintptr_t base, uint64_t size);
void runtime_net_image_mapped(uint8_t *image, uint64_t size);
void runtime_net_start(void);
__attribute__((noreturn)) void runtime_thread_exit(void *value);
/* Guest threads for host code (the online module's NP threads); 0 or a positive errno value. */
int32_t runtime_thread_spawn(void **thread, void *(ABI *entry)(void *), void *argument, uint64_t stack, const char *name);
int32_t runtime_thread_join_spawned(void *thread, void **result);
void runtime_file_report(void);
void runtime_file_configure(const char *app0, const char *user);
int runtime_file_mount(const char *guest, const char *host);
void runtime_file_unmount(const char *guest);
int runtime_file_translate(const char *guest, char *out, size_t size);
int64_t runtime_file_open(const char *path, int flags, int mode);
int64_t runtime_file_close(int fd);
int64_t runtime_file_read(int fd, void *buffer, uint64_t size);
int64_t runtime_file_pread(int fd, void *buffer, uint64_t size, int64_t offset);
int64_t runtime_file_write(int fd, const void *buffer, uint64_t size);
int64_t runtime_file_lseek(int fd, int64_t offset, int whence);
int64_t runtime_file_stat(const char *path, void *guest_stat);
int64_t runtime_file_fstat(int fd, void *guest_stat);
int64_t runtime_file_getdents(int fd, char *buffer, uint64_t size, int64_t *base);
void runtime_thread_keys_cleanup(void);
/* Guest-visible errno values are FreeBSD's. */
int32_t runtime_guest_errno(int host_errno);
void *runtime_low_map(size_t size, int prot);
void *runtime_low_map_high(size_t size, int prot); /* macOS low heap: top of the low region */
uintptr_t runtime_ajm_resolve(const char *name);
void runtime_ajm_report(void);
uintptr_t runtime_audio_resolve(const char *name);
typedef struct {
    uint16_t output;
    uint8_t channel, reserved;
    int16_t volume;
    uint16_t reroute;
    uint64_t flag, reserved64[2];
} BbAudioPortState;
#define BB_AUDIO_MAX_PORT_BYTES (2048 * 8 * 4)
#define BB_AUDIO_INVALID_POINTER ((int32_t)0x80260004)
int32_t runtime_audio_buffer_size(int32_t handle, size_t *bytes);
int32_t runtime_audio_output_checked(int32_t handle, const void *data, size_t bytes);
void runtime_audio_report(void);
uintptr_t runtime_pad_resolve(const char *name);
void runtime_pad_report(void);
uintptr_t runtime_rtc_resolve(const char *name);
const char *runtime_file_user_dir(void);
void runtime_savedata_configure(const char *title);
uintptr_t runtime_savedata_resolve(const char *name);
void runtime_savedata_report(void);
void runtime_thread_attach_host(const char *name);
/* The game's libc.prx where it was linked (image + module base), 0 before or without it. */
extern uintptr_t runtime_libc_base;
/* What other games need beyond Bloodborne's set (runtime_compat.c). */
uintptr_t runtime_compat_resolve(const char *name);
void runtime_compat_report(void);
/* NGS2 voices mixed to the game's render buffers (runtime_ngs2.c). */
uintptr_t runtime_ngs2_resolve(const char *name);
void runtime_ngs2_report(void);
/* The USB toy pad behind sceUsbd (runtime_toypad.c). */
uintptr_t runtime_toypad_resolve(const char *name);
void runtime_toypad_lights(uint32_t out[3]);
void runtime_toypad_report(void);
#endif
