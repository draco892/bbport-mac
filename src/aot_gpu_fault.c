/* macOS reports access to GPU-tracked shared pages as SIGBUS or SIGSEGV.
 * The remote GPU handler checks the guest mapping and synchronizes its
 * tracked page before allowing the processor to retry the instruction. */
#include "aot_gpu_fault.h"
#include "gpu/bbgpu.h"
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <unistd.h>

static struct sigaction previous_bus, previous_segv;
static int installed;
static _Atomic uint64_t handled;
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2, "signal counter must be lock free");

static void on_gpu_fault(int sig, siginfo_t *info, void *context) {
    const int saved_errno = errno;
    if (info && info->si_code != SI_USER && bbgpu_handle_fault(context, info->si_addr)) {
        atomic_fetch_add_explicit(&handled, 1, memory_order_relaxed);
        errno = saved_errno;
        return;
    }
    /* A previous handler may itself recover. Keep handling subsequent GPU
     * faults after it returns, with the original address and CPU context. */
    const struct sigaction *prior = sig == SIGBUS ? &previous_bus : &previous_segv;
    errno = saved_errno;
    if (prior->sa_handler != SIG_DFL && prior->sa_handler != SIG_IGN &&
        !(prior->sa_flags & SA_RESETHAND)) {
        sigprocmask(SIG_BLOCK, &prior->sa_mask, NULL);
        if (prior->sa_flags & SA_SIGINFO) prior->sa_sigaction(sig, info, context);
        else prior->sa_handler(sig);
        return;
    }
    if (prior->sa_handler == SIG_IGN && (!info || info->si_code == SI_USER)) return;
    /* Let the OS handle a fatal fault at the original instruction. */
    if (sigaction(sig, prior, NULL)) _exit(128 + sig);
    if (!info || info->si_code == SI_USER) raise(sig);
    errno = saved_errno;
}

int bb_aot_gpu_fault_install(void) {
    if (installed) return 0;
    struct sigaction action = {.sa_sigaction = on_gpu_fault, .sa_flags = SA_SIGINFO};
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGSEGV);
    sigaddset(&action.sa_mask, SIGBUS);
    atomic_store_explicit(&handled, 0, memory_order_relaxed);
    if (sigaction(SIGBUS, &action, &previous_bus)) return 0;
    if (sigaction(SIGSEGV, &action, &previous_segv)) {
        sigaction(SIGBUS, &previous_bus, NULL);
        return 0;
    }
    installed = 1;
    return 1;
}

void bb_aot_gpu_fault_restore(void) {
    if (!installed) return;
    sigaction(SIGSEGV, &previous_segv, NULL);
    sigaction(SIGBUS, &previous_bus, NULL);
    installed = 0;
}

uint64_t bb_aot_gpu_fault_count(void) {
    return atomic_load_explicit(&handled, memory_order_relaxed);
}
