/*
 * Bounded Model Checking Harness for CVE-2018-20330 (Integer Overflow, CWE-190)
 * Source model: turbojpeg.c:2001-2002 (tjLoadImage)
 *
 * v1.5.90 (unpatched): computes pitch * (*height) in 32-bit signed arithmetic
 *   before malloc(), overflowing when width * 4 * height > INT32_MAX.
 * v2.1.5.1 (-DPATCHED): performs 64-bit overflow check prior to malloc().
 */
#include "bmc_compat.h"

int main(void)
{
    int width = nondet_int();
    int height = nondet_int();
    int pixelSize = 4; /* TJPF_RGBA */

    BMC_ASSUME(width >= 1 && width <= 1000000);
    BMC_ASSUME(height >= 1 && height <= 1000000);

#ifdef PATCHED
    unsigned long long pitch64 = (unsigned long long)width * (unsigned long long)pixelSize;
    if (pitch64 > 0x7FFFFFFFULL) {
        return 0;
    }
    if (pitch64 * (unsigned long long)height > 0x7FFFFFFFULL) {
        return 0; /* THROWG("Memory allocation failure") */
    }
    unsigned long long alloc_size = pitch64 * (unsigned long long)height;
    BMC_ASSERT(alloc_size >= (unsigned long long)width * (unsigned long long)pixelSize);
    BMC_ASSERT(alloc_size <= 0x7FFFFFFFULL);
#else
    int pitch = width * pixelSize;
    int alloc_size = pitch * height; /* Signed integer overflow on large BMP */
    BMC_ASSERT(alloc_size > 0);
    BMC_ASSERT((unsigned long long)alloc_size ==
               (unsigned long long)width * (unsigned long long)pixelSize * (unsigned long long)height);
#endif

    return 0;
}
