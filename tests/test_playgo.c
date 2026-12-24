/* Exercise the shared offline PlayGo provider without mounting a game. */
#include "runtime.h"
#include <assert.h>

#define BAD_HANDLE ((int32_t)0x80b20009)
#define BAD_POINTER ((int32_t)0x80b2000a)
#define BAD_SIZE ((int32_t)0x80b2000b)
#define BAD_CHUNK ((int32_t)0x80b2000c)

static const unsigned char header[12] = {'p', 'l', 'g', 'o', [10] = 2, 1};
static size_t available = sizeof header;
static int opened;

int64_t runtime_file_open(const char *path, int flags, int mode) {
    assert(!opened && !strcmp(path, "/app0/sce_sys/playgo-chunk.dat"));
    assert(!flags && !mode);
    if (!available) return -1;
    opened = 1;
    return 17;
}

int64_t runtime_file_read(int fd, void *buffer, uint64_t size) {
    assert(opened && fd == 17 && size >= available);
    memcpy(buffer, header, available);
    return available;
}

int64_t runtime_file_close(int fd) {
    assert(opened && fd == 17);
    opened = 0;
    return 0;
}

static int32_t open_package(uint32_t expected) {
    int32_t handle = 0;
    uint32_t count = 0;
    assert(!runtime_playgo_init(NULL) && !opened);
    assert(!runtime_playgo_open(&handle, NULL) && handle);
    assert(!runtime_playgo_chunk_ids(handle, NULL, 0, &count) && count == expected);
    return handle;
}

int main(void) {
    /* A little-endian count above 255 exercises both bytes of the header. */
    const int32_t handle = open_package(258);
    uint16_t ids[3] = {UINT16_MAX, UINT16_MAX, UINT16_MAX};
    uint32_t count = 0;
    assert(!runtime_playgo_chunk_ids(handle, ids, 2, &count));
    assert(count == 2 && ids[0] == 0 && ids[1] == 1 && ids[2] == UINT16_MAX);
    int8_t loci[3] = {-1, -1, -1};
    ids[1] = 257;
    assert(!runtime_playgo_locus(handle, ids, 2, loci));
    assert(loci[0] == 3 && loci[1] == 3 && loci[2] == -1);
    assert(!runtime_playgo_speed(handle, 1));

    assert(runtime_playgo_open(NULL, NULL) == BAD_POINTER);
    assert(runtime_playgo_chunk_ids(0, ids, 2, &count) == BAD_HANDLE);
    assert(runtime_playgo_chunk_ids(handle, ids, 2, NULL) == BAD_POINTER);
    assert(runtime_playgo_chunk_ids(handle, ids, 0, &count) == BAD_SIZE);
    assert(runtime_playgo_speed(0, 1) == BAD_HANDLE);
    assert(runtime_playgo_locus(handle + 1, ids, 2, loci) == BAD_HANDLE);
    assert(runtime_playgo_locus(handle, NULL, 2, loci) == BAD_POINTER);
    assert(runtime_playgo_locus(handle, ids, 2, NULL) == BAD_POINTER);
    assert(runtime_playgo_locus(handle, ids, 0, loci) == BAD_SIZE);
    ids[1] = 258;
    loci[0] = loci[1] = -1;
    assert(runtime_playgo_locus(handle, ids, 2, loci) == BAD_CHUNK);
    assert(loci[0] == -1 && loci[1] == -1);

    /* A truncated or missing file must discard the previous package's count. */
    available = sizeof header - 1;
    open_package(1);
    available = sizeof header;
    open_package(258);
    available = 0;
    const int32_t fallback = open_package(1);
    ids[0] = UINT16_MAX;
    assert(!runtime_playgo_chunk_ids(fallback, ids, 3, &count));
    assert(count == 1 && ids[0] == 0 && ids[1] == 258);
    return 0;
}
