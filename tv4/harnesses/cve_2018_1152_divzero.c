/*
 * Bounded Model Checking Harness for CVE-2018-1152 (Divide-by-Zero, CWE-369)
 * Source model: rdbmp.c (start_input_bmp) + jmemmgr.c (alloc_sarray)
 *
 * v1.5.90 (unpatched): 32-bit unsigned multiplication (biWidth * 4) overflows
 *   to 0 when biWidth == 1073741824 (0x40000000), causing division by zero
 *   when alloc_sarray computes rowsperchunk = MAX_ALLOC_CHUNK / samplesperrow.
 * v2.1.5.1 (-DPATCHED): checks (unsigned long long)biWidth * 4ULL <= 0xFFFFFFFFULL.
 */
#include "bmc_compat.h"

#define MAX_ALLOC_CHUNK 1000000000U

int main(void)
{
    int biWidth = nondet_int();
    unsigned int row_width;
    unsigned int rowsperchunk;

    BMC_ASSUME(biWidth > 0);

#ifdef PATCHED
    if ((unsigned long long)biWidth * 4ULL > 0xFFFFFFFFULL) {
        return 0; /* ERREXIT(cinfo, JERR_WIDTH_OVERFLOW) */
    }
#endif

    row_width = (unsigned int)biWidth * 4U;
    while ((row_width & 3U) != 0U) {
        row_width++;
    }

    /* Check division-by-zero invariant in alloc_sarray / start_input_bmp */
    BMC_ASSERT(row_width != 0U);
    rowsperchunk = MAX_ALLOC_CHUNK / row_width;
    (void)rowsperchunk;

    return 0;
}
