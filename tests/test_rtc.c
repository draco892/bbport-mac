/* Exercise RTC through the same export resolver used by guest imports. */
#include "runtime.h"
#include "rtc_abi.h"
#include <assert.h>
#include <stdlib.h>

typedef int32_t (ABI *Format)(char *, const uint64_t *);
typedef int32_t (ABI *Convert)(const uint64_t *, uint64_t *);
typedef int32_t (ABI *SetTick)(BbRtcDateTime *, const uint64_t *);
typedef int32_t (ABI *SetTime)(BbRtcDateTime *, int64_t);

int main(void) {
    Format format = (Format)runtime_rtc_resolve("AxHBk3eat04#H#I");
    Convert to_local = (Convert)runtime_rtc_resolve("M1TvFst-jrM#H#I");
    Convert to_utc = (Convert)runtime_rtc_resolve("8Yr143yEnRo#H#I");
    SetTick set_tick = (SetTick)runtime_rtc_resolve("ueega6v3GUw#H#I");
    SetTime set_time = (SetTime)runtime_rtc_resolve("bDEVVP4bTjQ#H#I");
    assert(format && to_local && to_utc && set_tick && set_time);
    const int32_t invalid = (int32_t)0x80b50003;
    const uint64_t first = 0, last = UINT64_C(315537897599999999);
    BbRtcDateTime date;
    assert(!set_tick(&date, &last) && date.year == 9999 && date.microsecond == 999999);
    assert(!set_time(&date, INT64_C(253402300799)) && date.second == 59);
    assert(set_time(&date, INT64_C(253402300800)) == invalid);
    assert(set_time(&date, INT64_MAX) == invalid);
    assert(date.year == 9999 && date.second == 59);

    assert(!setenv("TZ", "UTC0", 1));
    tzset();
    char text[BB_RTC_RFC2822_SIZE + 1];
    memset(text, '!', sizeof text);
    assert(!format(text, &first) && !strcmp(text, "Mon, 01 Jan 0001 00:00:00 +0000"));
    assert(!format(text, &last) && !strcmp(text, "Fri, 31 Dec 9999 23:59:59 +0000"));
    assert(text[BB_RTC_RFC2822_SIZE] == '!');
    assert(format(NULL, &first) == BB_RTC_INVALID_POINTER);

    char original[sizeof text];
    memcpy(original, text, sizeof text);
    uint64_t out = 42;
    const uint64_t bad[] = {last + 1, INT64_MAX, UINT64_MAX};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        assert(format(text, &bad[i]) == invalid);
        assert(to_local(&bad[i], &out) == invalid && to_utc(&bad[i], &out) == invalid);
        assert(set_tick(&date, &bad[i]) == invalid && date.year == 9999);
    }

    /* A valid UTC date can fall outside the calendar after applying a zone. */
    assert(!setenv("TZ", "EST5", 1));
    tzset();
    assert(format(text, &first) == invalid);
    assert(to_local(&first, &out) == invalid && to_utc(&last, &out) == invalid);
    assert(out == 42 && !memcmp(original, text, sizeof text));
    uint64_t epoch = UINT64_C(62135596800000000);
    assert(!format(text, &epoch) && !strcmp(text, "Wed, 31 Dec 1969 19:00:00 -0500"));
    assert(!to_local(&epoch, &out) && out == epoch - UINT64_C(18000000000));
    assert(!to_utc(&out, &out) && out == epoch);
    return 0;
}
