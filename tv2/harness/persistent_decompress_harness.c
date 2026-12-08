#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>

#include <turbojpeg.h>

#ifdef USE_HONGGFUZZ
#include "libhfuzz.h"
#endif

#define MAX_INPUT_SIZE (1024 * 1024)
#define MAX_DIMENSION 8192
#define MAX_OUTPUT_SIZE (64 * 1024 * 1024)

static void process_input(const uint8_t *data, size_t size)
{
    tjhandle handle = NULL;
    unsigned char *dst = NULL;
    int width = 0, height = 0;
    int subsamp = 0, colorspace = 0;
    int pixelFormat = TJPF_RGB;
    size_t output_size;

    if (!data || size < 4 || size > MAX_INPUT_SIZE)
        return;

    handle = tjInitDecompress();
    if (!handle)
        return;

    if (tjDecompressHeader3(handle, data, (unsigned long)size,
                            &width, &height, &subsamp,
                            &colorspace) != 0)
        goto cleanup;

    if (width <= 0 || height <= 0 ||
        width > MAX_DIMENSION || height > MAX_DIMENSION)
        goto cleanup;

    output_size = (size_t)width * (size_t)height * tjPixelSize[pixelFormat];
    if (output_size > MAX_OUTPUT_SIZE)
        goto cleanup;

    dst = (unsigned char *)malloc(output_size);
    if (!dst)
        goto cleanup;

    /* Test both standard fancy upsampling and merged (TJFLAG_FASTUPSAMPLE) paths */
    tjDecompress2(handle, data, (unsigned long)size,
                  dst, width, 0, height, pixelFormat, 0);
    tjDecompress2(handle, data, (unsigned long)size,
                  dst, width, 0, height, pixelFormat, TJFLAG_FASTUPSAMPLE);

cleanup:
    free(dst);
    tjDestroy(handle);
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
