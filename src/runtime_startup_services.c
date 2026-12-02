#include "runtime.h"
#include <stdio.h>

ABI int32_t runtime_user_initialize(const void *params) {
    (void)params;
    puts("Runtime: UserService initialized (user 1 logged in)");
    return 0;
}

ABI int32_t runtime_common_dialog_initialize(void) {
    /* The offline dialog provider has no resources to initialize here. */
    return 0;
}
