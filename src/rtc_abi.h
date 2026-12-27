#ifndef BB_RTC_ABI_H
#define BB_RTC_ABI_H
#include <stdint.h>

#define BB_RTC_INVALID_POINTER ((int32_t)0x80B50002)
#define BB_RTC_RFC2822_SIZE 32 /* 31 characters plus the terminator */

typedef struct {
    uint16_t year, month, day, hour, minute, second;
    uint32_t microsecond;
} BbRtcDateTime;
_Static_assert(sizeof(BbRtcDateTime)==16,"OrbisRtcDateTime layout");
_Static_assert(__builtin_offsetof(BbRtcDateTime,microsecond)==12,"OrbisRtcDateTime microseconds");

#endif
