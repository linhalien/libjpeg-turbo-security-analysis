#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
#include <jpeglib.h>

struct repro_err {
    struct jpeg_error_mgr pub;
    jmp_buf setjmp_buffer;
};

static void repro_error_exit(j_common_ptr cinfo)
{
    struct repro_err *err = (struct repro_err *)cinfo->err;
    (*cinfo->err->output_message)(cinfo);
    longjmp(err->setjmp_buffer, 1);
}

int main(int argc, char **argv)
{
    FILE *fp = NULL;
    struct jpeg_decompress_struct cinfo;
    struct repro_err jerr;
    JSAMPROW row_buf = NULL;
    JDIMENSION skip_lines = 1;

    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: %s <input.jpg> [skip_lines]\n", argv[0]);
        return 2;
    }
    if (argc == 3)
        skip_lines = (JDIMENSION)strtoul(argv[2], NULL, 10);

    fp = fopen(argv[1], "rb");
    if (!fp) {
        perror("fopen");
        return 1;
    }

    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = repro_error_exit;

    if (setjmp(jerr.setjmp_buffer)) {
        free(row_buf);
        jpeg_destroy_decompress(&cinfo);
        fclose(fp);
        return 1;
    }

    jpeg_create_decompress(&cinfo);
    jpeg_stdio_src(&cinfo, fp);
    jpeg_read_header(&cinfo, TRUE);

    cinfo.do_fancy_upsampling = FALSE;
    jpeg_start_decompress(&cinfo);

    fprintf(stderr, "[+] Decompressing %ux%u with do_fancy_upsampling=FALSE, skip_lines=%u\n",
            cinfo.output_width, cinfo.output_height, skip_lines);

    jpeg_skip_scanlines(&cinfo, skip_lines);

    row_buf = (JSAMPROW)malloc((size_t)cinfo.output_width * (size_t)cinfo.output_components);
    if (!row_buf) {
        jpeg_destroy_decompress(&cinfo);
        fclose(fp);
        return 1;
    }

    while (cinfo.output_scanline < cinfo.output_height) {
        JSAMPROW rows[1] = { row_buf };
        jpeg_read_scanlines(&cinfo, rows, 1);
    }

    jpeg_finish_decompress(&cinfo);
    free(row_buf);
    jpeg_destroy_decompress(&cinfo);
    fclose(fp);
    fprintf(stderr, "[+] Completed cleanly\n");
    return 0;
}
