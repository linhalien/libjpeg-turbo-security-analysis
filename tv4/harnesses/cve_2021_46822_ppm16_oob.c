/*
 * Bounded Model Checking Harness for CVE-2021-46822 (Heap Buffer Overflow WRITE, CWE-787)
 * Source model: turbojpeg.c (tjLoadImage(..., TJPF_GRAY)) + rdppm.c:550 (get_word_rgb_row)
 *
 * v1.5.90 (unpatched): caller requests grayscale (1 component/pixel), so
 *   row buffer has size (width * 1). get_word_rgb_row still writes 3 bytes/pixel.
 * v2.1.5.1 (-DPATCHED): start_input_ppm rejects 16-bit RGB PPM with JCS_GRAYSCALE.
 */
#include "bmc_compat.h"

int main(void)
{
    unsigned int width = nondet_uint();
    unsigned int out_components = 1U; /* TJPF_GRAY */
    unsigned char *row_buf;

    /* Bounded width to keep loop unwinding small (--unwind 8) */
    BMC_ASSUME(width >= 1U && width <= 4U);

#ifdef PATCHED
    /* start_input_ppm throws JERR_BAD_IN_COLORSPACE for 16-bit PPM -> GRAY */
    if (out_components != 3U) {
        return 0;
    }
#endif

    unsigned int buf_len = width * out_components;
    row_buf = (unsigned char *)malloc(buf_len * sizeof(unsigned char));
    if (!row_buf)
        return 0;

    unsigned int pos = 0U;
    for (unsigned int col = 0U; col < width; col++) {
        BMC_ASSERT(pos + 2U < buf_len);
        row_buf[pos++] = 1;
        row_buf[pos++] = 2;
        row_buf[pos++] = 3;
    }

    free(row_buf);
    return 0;
}
