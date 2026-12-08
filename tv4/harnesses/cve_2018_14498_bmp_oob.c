/*
 * Bounded Model Checking Harness for CVE-2018-14498 (Heap Buffer Over-read, CWE-125)
 * Source model: rdbmp.c:180-182 (get_8bit_row)
 *
 * v1.5.90 (unpatched): allocates colormap of length biClrUsed (1..256), then
 *   reads colormap[t] where t is an untrusted 8-bit pixel byte (0..255).
 * v2.1.5.1 (-DPATCHED): rejects t >= cmap_length before indexing colormap[t].
 */
#include "bmc_compat.h"

int main(void)
{
    unsigned int biClrUsed = nondet_uint();
    unsigned char t = nondet_uchar();
    unsigned char *colormap;
    volatile unsigned char out;

    BMC_ASSUME(biClrUsed >= 1U && biClrUsed <= 256U);

    colormap = (unsigned char *)malloc(biClrUsed * sizeof(unsigned char));
    if (!colormap)
        return 0;

    for (unsigned int i = 0; i < 4U; i++) {
        if (i < biClrUsed)
            colormap[i] = (unsigned char)i;
    }

#ifdef PATCHED
    if ((unsigned int)t >= biClrUsed) {
        free(colormap);
        return 0; /* ERREXIT(cinfo, JERR_BMP_OUTOFRANGE) */
    }
#endif

    BMC_ASSERT((unsigned int)t < biClrUsed);
    out = colormap[t];
    (void)out;

    free(colormap);
    return 0;
}
