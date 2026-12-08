#include <stdio.h>
#include <string.h>
#include <turbojpeg.h>

static int parse_pf(const char *arg)
{
    if (!arg || strcmp(arg, "gray") == 0)
        return TJPF_GRAY;
    if (strcmp(arg, "rgb") == 0)
        return TJPF_RGB;
    if (strcmp(arg, "rgba") == 0)
        return TJPF_RGBA;
    if (strcmp(arg, "unknown") == 0)
        return TJPF_UNKNOWN;
    return TJPF_GRAY;
}

int main(int argc, char **argv)
{
    int width = 0;
    int height = 0;
    int pixelFormat;

    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: %s <input_file> [gray|rgb|rgba|unknown]\n", argv[0]);
        return 2;
    }

    pixelFormat = parse_pf(argc == 3 ? argv[2] : "gray");
    fprintf(stderr, "[+] Calling tjLoadImage(pixelFormat=%d) on %s\n", pixelFormat, argv[1]);

    unsigned char *image = tjLoadImage(argv[1], &width, 1, &height, &pixelFormat, 0);
    if (image == NULL) {
        fprintf(stderr, "[-] tjLoadImage returned NULL: %s\n", tjGetErrorStr());
        return 1;
    }

    fprintf(stderr, "[+] Loaded: %d x %d, pixelFormat=%d\n", width, height, pixelFormat);
    tjFree(image);
    return 0;
}
