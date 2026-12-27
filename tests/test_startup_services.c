/* Exercise offline startup contracts without a game image or GPU process. */
#include "runtime.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static void check_user(void) {
    const int32_t invalid = (int32_t)0x80960005;
    int32_t id = -1, ids[5] = {0, 0, 0, 0, 42};
    assert(!runtime_user_initialize(NULL));
    assert(runtime_user_initial(NULL) == invalid);
    assert(!runtime_user_initial(&id) && id == 1);
    assert(runtime_user_list(NULL) == invalid);
    assert(!runtime_user_list(ids));
    assert(ids[0] == id && ids[1] == -1 && ids[2] == -1 && ids[3] == -1 && ids[4] == 42);

    char name[8] = "1234567";
    assert(!unsetenv("BB_USER_NAME"));
    assert(runtime_user_name(id, NULL, sizeof name) == invalid);
    assert(runtime_user_name(-1, name, sizeof name) == invalid);
    assert(runtime_user_name(id, name, 6) == (int32_t)0x8096000a);
    assert(!memcmp(name, "1234567", sizeof name));
    name[7] = '!';
    assert(!runtime_user_name(id, name, 7));
    assert(!strcmp(name, "Hunter") && name[7] == '!');
    assert(!setenv("BB_USER_NAME", "Ada", 1));
    name[4] = '!';
    assert(!runtime_user_name(id, name, 4));
    assert(!strcmp(name, "Ada") && name[4] == '!');

    /* A rejected output must leave the single login event pending. */
    int32_t event[3] = {-1, -1, 42};
    assert(runtime_user_event(NULL) == invalid);
    assert(!runtime_user_event(event));
    assert(event[0] == 0 && event[1] == id && event[2] == 42);
    event[0] = event[1] = -1;
    assert(runtime_user_event(event) == (int32_t)0x80960007);
    assert(event[0] == -1 && event[1] == -1 && event[2] == 42);
    assert(!runtime_user_terminate());
}

static void check_system(void) {
    unsigned char status[13];
    memset(status, 0xa5, sizeof status);
    assert(runtime_system_status(NULL) == (int32_t)0x80a10003);
    assert(!runtime_system_status(status));
    assert(!memcmp(status, (unsigned char[12]){0}, 12) && status[12] == 0xa5);
    int32_t event = 42;
    assert(runtime_system_event(&event) == (int32_t)0x80a10004 && event == 42);
    assert(runtime_system_event(NULL) == (int32_t)0x80a10004);
    assert(!runtime_hide_splash());
}

static void check_offline_network(void) {
    uint32_t nat[] = {16, 42, 42, 42, 42};
    assert(runtime_netctl_nat(NULL) == BB_NETCTL_INVALID_ADDR);
    assert(!runtime_netctl_nat(nat));
    assert(!memcmp(nat, (uint32_t[]){16, 0, 3, 0, 42}, sizeof nat));
    int32_t state = -1, first = -1, second = -1;
    assert(runtime_netctl_state(NULL) == BB_NETCTL_INVALID_ADDR);
    assert(!runtime_netctl_state(&state) && state == 0);
    assert(runtime_np_state(1, NULL) == BB_NP_INVALID_ARGUMENT);
    assert(!runtime_np_state(1, &state) && state == 1);
    assert(runtime_netctl_register(NULL, NULL, NULL) == BB_NETCTL_INVALID_ADDR);
    assert(!runtime_netctl_register(NULL, NULL, &first) && first > 0);
    assert(!runtime_netctl_register(NULL, NULL, &second) && second > 0 && second != first);
}

int main(void) {
    check_user();
    check_system();
    check_offline_network();
    return 0;
}
