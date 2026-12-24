/* The offline runtime treats every chunk in the local package as installed. */
#include "runtime.h"
#include <stdio.h>

static int32_t playgo_handle;
static uint32_t playgo_chunks = 1;

ABI int32_t runtime_playgo_init(const void *params) {
    (void)params;
    const int fd = (int)runtime_file_open("/app0/sce_sys/playgo-chunk.dat", 0, 0);
    unsigned char header[12];
    playgo_chunks = 1;
    if (fd >= 0) {
        if (runtime_file_read(fd, header, sizeof header) == sizeof header)
            playgo_chunks = header[10] | (uint32_t)header[11] << 8;
        runtime_file_close(fd);
    }
    printf("Runtime: PlayGo initialized; %u chunks, all installed locally\n", playgo_chunks);
    return 0;
}

ABI int32_t runtime_playgo_open(int32_t *handle, const void *param) {
    (void)param;
    if (!handle) return BB_PLAYGO_BAD_POINTER;
    playgo_handle = 1;
    *handle = playgo_handle;
    return 0;
}

ABI int32_t runtime_playgo_chunk_ids(int32_t handle, uint16_t *ids, uint32_t count, uint32_t *out) {
    if (handle != playgo_handle || !handle) return BB_PLAYGO_BAD_HANDLE;
    if (!out) return BB_PLAYGO_BAD_POINTER;
    if (ids && !count) return BB_PLAYGO_BAD_SIZE;
    const uint32_t n = ids && count < playgo_chunks ? count : playgo_chunks;
    if (ids) {
        for (uint32_t i = 0; i < n; ++i) ids[i] = (uint16_t)i;
    }
    *out = n;
    return 0;
}

ABI int32_t runtime_playgo_locus(int32_t handle, const uint16_t *ids, uint32_t count, int8_t *loci) {
    if (handle != playgo_handle || !handle) return BB_PLAYGO_BAD_HANDLE;
    if (!ids || !loci) return BB_PLAYGO_BAD_POINTER;
    if (!count) return BB_PLAYGO_BAD_SIZE;
    for (uint32_t i = 0; i < count; ++i) {
        if (ids[i] >= playgo_chunks) return BB_PLAYGO_BAD_CHUNK;
    }
    memset(loci, 3, count); /* LocalFast */
    return 0;
}

ABI int32_t runtime_playgo_speed(int32_t handle, int32_t speed) {
    (void)speed;
    return handle == playgo_handle && handle ? 0 : BB_PLAYGO_BAD_HANDLE;
}
