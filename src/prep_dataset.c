#include <stdio.h>
#include <stdlib.h>

#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "stb_image_write.h"

static void save_resized(const unsigned char *src, int sw, int sh,
                         int dw, int dh, int gray, const char *path) {
    int ch = gray ? 1 : 3;
    unsigned char *dst = (unsigned char *)malloc((size_t)dw * dh * ch);
    if (!dst) { printf("Loi cap phat bo nho!\n"); exit(1); }

    for (int y = 0; y < dh; y++) {
        float gy = (dh > 1) ? ((float)y * (sh - 1) / (dh - 1)) : 0.0f;
        int y0 = (int)gy;
        int y1 = (y0 + 1 < sh) ? y0 + 1 : sh - 1;
        float dy = gy - y0;

        for (int x = 0; x < dw; x++) {
            float gx = (dw > 1) ? ((float)x * (sw - 1) / (dw - 1)) : 0.0f;
            int x0 = (int)gx;
            int x1 = (x0 + 1 < sw) ? x0 + 1 : sw - 1;
            float dx = gx - x0;

            float rgb[3];
            for (int c = 0; c < 3; c++) {
                float p00 = src[(y0 * sw + x0) * 3 + c];
                float p10 = src[(y0 * sw + x1) * 3 + c];
                float p01 = src[(y1 * sw + x0) * 3 + c];
                float p11 = src[(y1 * sw + x1) * 3 + c];
                float top = p00 + dx * (p10 - p00);
                float bot = p01 + dx * (p11 - p01);
                rgb[c] = top + dy * (bot - top);
            }

            if (gray) {
                float g = 0.299f * rgb[0] + 0.587f * rgb[1] + 0.114f * rgb[2] + 0.5f;
                if (g > 255.0f) g = 255.0f;
                dst[y * dw + x] = (unsigned char)g;
            } else {
                for (int c = 0; c < 3; c++) {
                    float v = rgb[c] + 0.5f;
                    if (v > 255.0f) v = 255.0f;
                    dst[(y * dw + x) * 3 + c] = (unsigned char)v;
                }
            }
        }
    }

    if (!stbi_write_png(path, dw, dh, ch, dst, dw * ch)) {
        printf("LOI ghi file: %s\n", path);
        free(dst);
        exit(1);
    }
    printf("OK: %-28s (%dx%d, %d kenh, %d bytes)\n", path, dw, dh, ch, dw * dh * ch);
    free(dst);
}

int main(void) {
    const char *candidates[] = {
        "dataset/face_raw.jpg",
        "dataset/face_raw.png",
        "dataset/face_raw.jpeg"
    };
    int sw = 0, sh = 0, sc = 0;
    unsigned char *src = NULL;
    const char *found = NULL;

    for (int i = 0; i < 3; i++) {
        src = stbi_load(candidates[i], &sw, &sh, &sc, 3);
        if (src) { found = candidates[i]; break; }
    }

    if (!src) {
        printf("LOI: Khong tim thay anh goc! Hay copy 1 anh khuon mat vao:\n");
        printf("  dataset/face_raw.jpg  hoac  dataset/face_raw.png\n");
        return 1;
    }

    printf("Da doc anh goc: %s (%dx%d)\n\n", found, sw, sh);
    save_resized(src, sw, sh, 128, 128, 1, "dataset/face_128_gray.png");
    save_resized(src, sw, sh, 256, 256, 0, "dataset/face_256_rgb.png");
    save_resized(src, sw, sh, 640, 480, 0, "dataset/face_640x480_rgb.png");
    save_resized(src, sw, sh, 125, 125, 1, "dataset/face_125_odd.png");
    save_resized(src, sw, sh,   5,   5, 1, "dataset/mini_test_5x5.png");

    stbi_image_free(src);
    printf("\nHoan tat tao 5 anh thu nghiem!\n");
    return 0;
}
