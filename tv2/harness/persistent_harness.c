#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <limits.h>

#include <turbojpeg.h>
#ifdef USE_HONGGFUZZ
#include "libhfuzz.h"
#endif

#define MAX_INPUT_SIZE (1024 * 1024)
#ifndef TJLOAD_PIXEL_FORMAT
#define TJLOAD_PIXEL_FORMAT TJPF_GRAY
#endif

static void run_load_with_pf(const char *filename, int pf)
{
    int width = 0;
    int height = 0;
    int pixelFormat = pf;
    unsigned char *image = tjLoadImage(filename, &width, 1, &height, &pixelFormat, 0);
    if (image != NULL) {
        if (width > 0 && height > 0) {
            volatile unsigned char sink = image[0];
            (void)sink;
        }
        tjFree(image);
    }
}

static void process_input(const uint8_t *data, size_t size)
{
    char filename[] = "/tmp/tjloadimage_XXXXXX";
    int fd;
    size_t written = 0;

    if (data == NULL || size == 0 || size > MAX_INPUT_SIZE)
        return;

    fd = mkstemp(filename);
    if (fd < 0)
        return;

    while (written < size) {
        ssize_t n = write(fd, data + written, size - written);
        if (n <= 0) {
            close(fd);
            unlink(filename);
            return;
        }
        written += (size_t)n;
    }
    close(fd);

#ifdef TJLOAD_SINGLE_PF
    run_load_with_pf(filename, TJLOAD_PIXEL_FORMAT);
#else
    /* Exercise both TJPF_GRAY (CVE-2021-46822) and TJPF_RGBA (CVE-2018-1152 / CVE-2018-20330) */
    run_load_with_pf(filename, TJPF_GRAY);
    run_load_with_pf(filename, TJPF_RGBA);
#endif

    unlink(filename);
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
