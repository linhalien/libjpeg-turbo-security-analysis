#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
#include <setjmp.h>

#include <jpeglib.h>

#ifdef USE_HONGGFUZZ
#include "libhfuzz.h"
#endif

#define MAX_INPUT_SIZE (1024 * 1024)
#define MAX_DIMENSION 4096

struct harness_err {
    struct jpeg_error_mgr pub;
    jmp_buf setjmp_buffer;
};

static void harness_error_exit(j_common_ptr cinfo)
{
    struct harness_err *err = (struct harness_err *)cinfo->err;
    longjmp(err->setjmp_buffer, 1);
}

static void harness_output_message(j_common_ptr cinfo)
{
    (void)cinfo;
}

static void process_input(const uint8_t *data, size_t size)
{
    struct jpeg_decompress_struct cinfo;
    struct harness_err jerr;
    JSAMPROW row_buf = NULL;

    if (!data || size < 4 || size > MAX_INPUT_SIZE)
        return;

    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = harness_error_exit;
    jerr.pub.output_message = harness_output_message;

    if (setjmp(jerr.setjmp_buffer))
        goto cleanup;

    jpeg_create_decompress(&cinfo);
    jpeg_mem_src(&cinfo, data, (unsigned long)size);

    if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK)
        goto cleanup;

    /* Target CVE-2020-35538 path: merged upsampling (do_fancy_upsampling = FALSE) */
    cinfo.do_fancy_upsampling = FALSE;
    jpeg_start_decompress(&cinfo);

    if (cinfo.output_width == 0 || cinfo.output_height == 0 ||
        cinfo.output_width > MAX_DIMENSION || cinfo.output_height > MAX_DIMENSION)
        goto cleanup;

    {
        JDIMENSION skip_lines = (JDIMENSION)(data[size - 1] % cinfo.output_height);
        if (skip_lines == 0 && cinfo.output_height > 1)
            skip_lines = 1;
        jpeg_skip_scanlines(&cinfo, skip_lines);
    }

    row_buf = (JSAMPROW)malloc((size_t)cinfo.output_width * (size_t)cinfo.output_components);
    if (!row_buf)
        goto cleanup;

    while (cinfo.output_scanline < cinfo.output_height) {
        JSAMPROW rows[1] = { row_buf };
        jpeg_read_scanlines(&cinfo, rows, 1);
    }

    jpeg_finish_decompress(&cinfo);

cleanup:
    free(row_buf);
    jpeg_destroy_decompress(&cinfo);
}

#if defined(STANDALONE_REPLAY)

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        FILE *fp = fopen(argv[i], "rb");
        if (!fp)
            continue;
        if (fseek(fp, 0, SEEK_END) != 0) {
            fclose(fp);
            continue;
        }
        long sz = ftell(fp);
        rewind(fp);
        if (sz > 0 && sz <= MAX_INPUT_SIZE) {
            uint8_t *buf = (uint8_t *)malloc((size_t)sz);
            if (buf && fread(buf, 1, (size_t)sz, fp) == (size_t)sz) {
                process_input(buf, (size_t)sz);
            }
            free(buf);
        }
        fclose(fp);
    }
    return 0;
}

#elif defined(USE_HONGGFUZZ)

int main(void)
{
    const uint8_t *input = NULL;
    size_t size = 0;

    for (;;) {
        HF_ITER(&input, &size);
        process_input(input, size);
    }
    return 0;
}

#else

__AFL_FUZZ_INIT();

int main(void)
{
    unsigned char *input = __AFL_FUZZ_TESTCASE_BUF;

    while (__AFL_LOOP(1000)) {
        size_t size = __AFL_FUZZ_TESTCASE_LEN;
        process_input(input, size);
    }

    return 0;
}

#endif
