#include "runtime.h"
#include <stdio.h>

static int32_t invalid_argument(void) { *runtime_errno() = 22; return -1; }

static _Thread_local BbGuestSigset signal_mask;
static uintptr_t handlers[128];
ABI uintptr_t runtime_guest_signal(int sig,uintptr_t handler) {
    if (sig<=0 || sig>=128) { *runtime_errno()=22; return (uintptr_t)-1; } /* SIG_ERR */
    uintptr_t old=handlers[sig]; handlers[sig]=handler;
    printf("Runtime: guest signal(%d) handler recorded (host signals are not forwarded)\n",sig);
    return old;
}
ABI int32_t runtime_guest_sigprocmask(int how,const BbGuestSigset *set,BbGuestSigset *old) {
    if (old) *old=signal_mask;
    if (!set) return 0;
    for (int i=0;i<4;++i) {
        if (how==1) signal_mask.bits[i]|=set->bits[i];        /* SIG_BLOCK */
        else if (how==2) signal_mask.bits[i]&=~set->bits[i];  /* SIG_UNBLOCK */
        else if (how==3) signal_mask.bits[i]=set->bits[i];    /* SIG_SETMASK */
        else return invalid_argument();
    }
    return 0;
}
ABI int32_t runtime_guest_sigfillset(BbGuestSigset *set) { if (!set) return invalid_argument(); memset(set,0xff,sizeof(*set)); return 0; }
ABI int32_t runtime_guest_sigemptyset(BbGuestSigset *set) { if (!set) return invalid_argument(); memset(set,0,sizeof(*set)); return 0; }
