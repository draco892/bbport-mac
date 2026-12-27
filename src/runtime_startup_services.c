#include "runtime.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { USER_ID = 1 };

ABI int32_t runtime_user_initialize(const void *params) {
    (void)params;
    puts("Runtime: UserService initialized (user 1 logged in)");
    return 0;
}

ABI int32_t runtime_user_terminate(void) { return 0; }

ABI int32_t runtime_user_initial(int32_t *id) {
    if (!id) return BB_USER_INVALID_ARGUMENT;
    *id = USER_ID;
    return 0;
}

ABI int32_t runtime_user_list(int32_t *ids) {
    if (!ids) return BB_USER_INVALID_ARGUMENT;
    ids[0] = USER_ID;
    ids[1] = ids[2] = ids[3] = -1;
    return 0;
}

ABI int32_t runtime_user_name(int32_t id, char *name, uint64_t size) {
    if (id != USER_ID || !name) return BB_USER_INVALID_ARGUMENT;
    const char *value = getenv("BB_USER_NAME");
    if (!value) value = "Hunter";
    const size_t bytes = strlen(value) + 1;
    if (bytes > size) return (int32_t)0x8096000a; /* BUFFER_TOO_SHORT */
    memcpy(name, value, bytes);
    return 0;
}

ABI int32_t runtime_user_event(int32_t *event) {
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static int login_event_pending = 1;
    if (!event) return BB_USER_INVALID_ARGUMENT;
    pthread_mutex_lock(&lock);
    const int pending = login_event_pending;
    login_event_pending = 0;
    pthread_mutex_unlock(&lock);
    if (!pending) return (int32_t)0x80960007; /* USER_NO_EVENT */
    event[0] = 0; /* LOGIN */
    event[1] = USER_ID;
    return 0;
}

ABI int32_t runtime_system_status(unsigned char *status) {
    if (!status) return BB_SYSTEM_PARAMETER_ERROR;
    memset(status, 0, 12); /* No events or overlay, foreground, normal CPU mode. */
    return 0;
}

ABI int32_t runtime_system_event(void *event) {
    (void)event;
    return (int32_t)0x80A10004; /* SYSTEM_NO_EVENT */
}

ABI int32_t runtime_hide_splash(void) {
    puts("Runtime: SystemService: splash screen hidden");
    return 0;
}

ABI int32_t runtime_common_dialog_initialize(void) {
    /* The offline dialog provider has no resources to initialize here. */
    return 0;
}

ABI int32_t runtime_system_param_get_int(int32_t id, int32_t *value) {
    if (!value) return BB_SYSTEM_PARAMETER_ERROR;
    switch (id) {
    case 1: {
        const char *language = getenv("BB_LANGUAGE");
        *value = language ? atoi(language) : 1;
        break;
    }
    case 2: /* DD/MM/YYYY */
    case 3: /* 24-hour clock */
    case 1000: /* Cross confirms. */
        *value = 1;
        break;
    case 4: {
        time_t now = time(NULL);
        struct tm local;
        if (!localtime_r(&now, &local)) return BB_SYSTEM_PARAMETER_ERROR;
        *value = (int32_t)(RUNTIME_TM_GMTOFF(local) / 60);
        break;
    }
    case 5: /* Summer time off. */
    case 7: /* Parental level off. */
        *value = 0;
        break;
    default:
        return BB_SYSTEM_PARAMETER_ERROR;
    }
    return 0;
}

ABI int32_t runtime_np_set_content_restriction(const void *restriction) {
    /* The offline provider has no NP content to configure. */
    (void)restriction;
    return 0;
}

ABI int32_t runtime_offline_service_create(void) {
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static int32_t next_id = 1;
    pthread_mutex_lock(&lock);
    const int32_t id = next_id++;
    pthread_mutex_unlock(&lock);
    return id;
}

ABI int32_t runtime_offline_net_initialize(void) { return 0; }

ABI int32_t runtime_netctl_nat(uint32_t *info) {
    if (!info) return BB_NETCTL_INVALID_ADDR;
    /* The caller owns the size word. Offline STUN fails with NAT type 3. */
    info[1] = 0;
    info[2] = 3;
    info[3] = 0;
    return 0;
}

ABI int32_t runtime_netctl_state(int32_t *state) {
    if (!state) return BB_NETCTL_INVALID_ADDR;
    *state = 0; /* disconnected */
    return 0;
}

ABI int32_t runtime_netctl_register(void *callback, void *arg, int32_t *id) {
    (void)callback;
    (void)arg;
    if (!id) return BB_NETCTL_INVALID_ADDR;
    *id = runtime_offline_service_create();
    return 0;
}

ABI int32_t runtime_np_state(int32_t user, int32_t *state) {
    (void)user;
    if (!state) return BB_NP_INVALID_ARGUMENT;
    *state = 1; /* local user signed out of PSN */
    return 0;
}

ABI int32_t runtime_offline_net_pool_create(const char *name, int size, int flags) {
    (void)name;
    (void)size;
    (void)flags;
    return runtime_offline_service_create();
}

ABI int32_t runtime_offline_http_set_nonblock(int32_t id, int32_t enabled) {
    (void)id;
    (void)enabled;
    return 0;
}

ABI int32_t runtime_offline_http_set_option(int32_t id, uint32_t value) {
    /* No socket or TLS session exists in the offline provider. Options on a
     * guest HTTP template do not change any host network settings. */
    (void)id;
    (void)value;
    return 0;
}

ABI int32_t runtime_offline_http_create_epoll(int32_t ctx, void **handle) {
    (void)ctx;
    if (!handle) return BB_HTTP_INVALID_VALUE;
    *handle = (void *)(uintptr_t)(0x100 + runtime_offline_service_create());
    return 0;
}

ABI int32_t runtime_offline_http_add_header(int32_t id, const char *name, const char *value, uint32_t mode) {
    (void)id;
    (void)name;
    (void)value;
    (void)mode;
    return 0;
}

ABI int32_t runtime_offline_http_wait(void *handle, void *events, int32_t max, int64_t timeout_us) {
    (void)handle; (void)events; (void)max;
    if (timeout_us > 0) {
        const struct timespec delay = {timeout_us / 1000000, (timeout_us % 1000000) * 1000};
        nanosleep(&delay, NULL);
    }
    return 0; /* Offline transfers produce no events. */
}
