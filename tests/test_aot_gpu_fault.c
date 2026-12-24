/* Exercise real macOS page protection and instruction retry without a renderer. */
#include "aot_gpu_fault.h"
#include "gpu/bbgpu.h"
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

static unsigned char *pages;
static size_t page_size;
static volatile sig_atomic_t handled, declined, forwarded;

/* The mock GPU tracks only the first page. Unprotecting it lets the CPU
 * retry the faulting store, including its nonzero offset within the page. */
int bbgpu_handle_fault(void *context, void *address) {
    if (address == pages + page_size + 64) {
        if (declined) _exit(12);
        declined = 1;
        return 0;
    }
    if (address != pages + 64) _exit(13);
    if (!context || handled || mprotect(pages, page_size, PROT_READ | PROT_WRITE)) _exit(10);
    handled = 1;
    errno = EAGAIN;
    return 1;
}

static void previous_handler(int sig, siginfo_t *info, void *context) {
    if ((sig != SIGBUS && sig != SIGSEGV) || !context || !info ||
        info->si_addr != pages + page_size + 64 || forwarded ||
        mprotect(pages + page_size, page_size, PROT_READ | PROT_WRITE)) _exit(11);
    forwarded = 1;
}

int main(void) {
    page_size = (size_t)getpagesize();
    pages = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    assert(pages != MAP_FAILED);
    volatile unsigned char *bytes = pages;
    bytes[64] = bytes[page_size + 64] = 0;
    assert(!mprotect(pages, 2 * page_size, PROT_READ));

    struct sigaction action = {.sa_sigaction = previous_handler, .sa_flags = SA_SIGINFO};
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGUSR1);
    const int signals[] = {SIGBUS, SIGSEGV};
    struct sigaction original[2];
    for (unsigned i = 0; i < 2; ++i)
        assert(!sigaction(signals[i], &action, &original[i]));

    assert(bb_aot_gpu_fault_install());
    assert(bb_aot_gpu_fault_count() == 0);
    errno = EDOM;
    bytes[64] = 42;
    assert(errno == EDOM);
    assert(bytes[64] == 42 && handled && !forwarded && bb_aot_gpu_fault_count() == 1);
    bytes[page_size + 64] = 17;
    assert(bytes[page_size + 64] == 17 && declined && forwarded && bb_aot_gpu_fault_count() == 1);
    /* A recovered non-GPU fault must not detach the tracking handler. */
    handled = 0;
    assert(!mprotect(pages, page_size, PROT_READ));
    bytes[64] = 43;
    assert(bytes[64] == 43 && handled && bb_aot_gpu_fault_count() == 2);

    bb_aot_gpu_fault_restore();
    for (unsigned i = 0; i < 2; ++i) {
        struct sigaction restored;
        assert(!sigaction(signals[i], &original[i], &restored));
        assert((restored.sa_flags & SA_SIGINFO) && restored.sa_sigaction == previous_handler);
        assert(sigismember(&restored.sa_mask, SIGUSR1) == 1);
    }
    assert(!munmap(pages, 2 * page_size));
    return 0;
}
