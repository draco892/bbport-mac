#include <stdint.h>

/* Scalar COMI/UCOMI with masked exceptions. Use integer encodings to keep the
 * comparison, DAZ and floating-point status independent of host FP controls. */
uint64_t bb_avx_compare(uint64_t a, uint64_t b, uint32_t width, uint32_t signaling, uint32_t *mxcsr) {
    const uint64_t sign = width == 32 ? UINT64_C(0x80000000) : UINT64_C(0x8000000000000000);
    const uint64_t inf = width == 32 ? UINT64_C(0x7f800000) : UINT64_C(0x7ff0000000000000);
    const uint64_t quiet = width == 32 ? UINT64_C(0x00400000) : UINT64_C(0x0008000000000000);
    const uint64_t normal = quiet << 1;
    const uint64_t abs_a = a & (sign - 1), abs_b = b & (sign - 1);
    const int nan_a = abs_a > inf, nan_b = abs_b > inf;
    if (nan_a || nan_b) {
        if (signaling || (nan_a && !(a & quiet)) || (nan_b && !(b & quiet))) *mxcsr |= 1;
        return 0x45;
    }

    const int denorm_a = abs_a && abs_a < normal, denorm_b = abs_b && abs_b < normal;
    if (*mxcsr & 0x40) {
        if (denorm_a) a &= sign;
        if (denorm_b) b &= sign;
    } else if (denorm_a || denorm_b) {
        *mxcsr |= 2;
    }
    if (a == b || !((a | b) & (sign - 1))) return 0x40;
    if ((a ^ b) & sign) return (a & sign) != 0;
    return a & sign ? a > b : a < b;
}
