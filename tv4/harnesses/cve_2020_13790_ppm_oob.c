/*
 * Bounded Model Checking Harness for CVE-2020-13790 (Heap Buffer Over-read, CWE-125)
 * Source model: rdppm.c:434 (get_rgb_row)
 *
 * v1.5.90 (unpatched): when maxval < 255, rescale[] is allocated with only
 *   (maxval + 1) entries, then indexed by raw input byte px (0..255).
 * v2.1.5.1 (-DPATCHED): allocates rescale[] with 256 entries (MAXJSAMPLE + 1).
 */
#include "bmc_compat.h"

int main(void)
{
    unsigned int maxval = nondet_uint();
    unsigned char px = nondet_uchar();
    unsigned int rescale_len;
    unsigned char *rescale;
    volatile unsigned char val;

    BMC_ASSUME(maxval >= 1U && maxval < 255U);

#ifdef PATCHED
    rescale_len = 256U;
#else
    rescale_len = maxval + 1U;
#endif

    rescale = (unsigned char *)malloc(rescale_len * sizeof(unsigned char));
    if (!rescale)
        return 0;

    BMC_ASSERT((unsigned int)px < rescale_len);
    val = rescale[px];
    (void)val;

    free(rescale);
    return 0;
}
