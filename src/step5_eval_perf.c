#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <x86intrin.h>

#include "api.h"
#include "crypto_aead.h"

#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"

int main(int argc, char **argv) {
    const char *variant = (argc >= 2) ? argv[1] : "ref";
    const char *mode    = (argc >= 3 && strcmp(argv[2], "append") == 0) ? "a" : "w";

    FILE *csv = fopen("reports/cpu_benchmark.csv", mode);
    if (!csv) {
        printf("[LOI] Khong mo duoc reports/cpu_benchmark.csv\n");
        return 1;
    }
    if (strcmp(mode, "w") == 0) {
        fprintf(csv, "Variant,Image,Bytes,Runs,Enc_ms,Enc_Mbps,Enc_FPS,Enc_CPB,"
                     "Dec_ms,Dec_Mbps,Dec_FPS,Dec_CPB\n");
    }

    const char *images[] = {
        "face_128_gray",
        "face_256_rgb",
        "face_640x480_rgb",
        "face_125_odd"
    };

    unsigned char key[CRYPTO_KEYBYTES] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);

    printf("\n================================================================================\n");
    printf("BUOC 5: DO HIEU NANG CPU - PHIEN BAN LWC: [ %s ]\n", variant);
    printf("================================================================================\n");
    printf("%-17s | %7s | %-28s | %-28s\n",
           "Anh", "Bytes", "MA HOA (ms / Mbps / FPS / CPB)", "GIAI MA (ms / Mbps / FPS / CPB)");
    printf("--------------------------------------------------------------------------------\n");

    volatile unsigned char sink = 0;

    for (int idx = 0; idx < 4; idx++) {
        char path[256], ad[128];
        snprintf(path, sizeof(path), "dataset/%s.png", images[idx]);

        int w = 0, h = 0, ch = 0;
        unsigned char *plain = stbi_load(path, &w, &h, &ch, 0);
        if (!plain) { printf("[LOI] Khong doc duoc %s\n", path); continue; }

        unsigned long long mlen = (unsigned long long)w * h * ch;
        unsigned char nonce[CRYPTO_NPUBBYTES] = {
            0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
            0xA8, 0xA9, 0xAA, 0xAB, 0x00, 0x00, 0x00, (unsigned char)(idx + 1)
        };
        snprintf(ad, sizeof(ad), "SLOCK01|FRAME=%04d|W=%d|H=%d|CH=%d", idx + 1, w, h, ch);
        unsigned long long adlen = (unsigned long long)strlen(ad);

        unsigned char *ct  = (unsigned char *)malloc((size_t)(mlen + CRYPTO_ABYTES));
        unsigned char *dec = (unsigned char *)malloc((size_t)mlen);
        unsigned long long clen = 0, dlen = 0;

        /* Chon so vong lap phu hop theo kich thuoc anh de do chinh xac va nhanh */
        int runs = (mlen < 50000) ? 1000 : ((mlen < 300000) ? 300 : 100);
        int warmup = 20;

        /* --- DO MA HOA --- */
        for (int r = 0; r < warmup; r++) {
            crypto_aead_encrypt(ct, &clen, plain, mlen, (const unsigned char *)ad, adlen, NULL, nonce, key);
        }

        QueryPerformanceCounter(&t0);
        unsigned long long c0 = __rdtsc();
        for (int r = 0; r < runs; r++) {
            crypto_aead_encrypt(ct, &clen, plain, mlen, (const unsigned char *)ad, adlen, NULL, nonce, key);
            sink ^= ct[0];
        }
        unsigned long long c1 = __rdtsc();
        QueryPerformanceCounter(&t1);

        double enc_sec  = (double)(t1.QuadPart - t0.QuadPart) / (double)freq.QuadPart;
        double enc_ms   = (enc_sec * 1000.0) / runs;
        double enc_mbps = ((double)mlen * 8.0) / (enc_ms * 1000.0);
        double enc_fps  = 1000.0 / enc_ms;
        double enc_cpb  = (double)(c1 - c0) / ((double)mlen * runs);

        /* --- DO GIAI MA --- */
        int dec_ok = 1;
        for (int r = 0; r < warmup; r++) {
            if (crypto_aead_decrypt(dec, &dlen, NULL, ct, clen, (const unsigned char *)ad, adlen, nonce, key) != 0)
                dec_ok = 0;
        }

        QueryPerformanceCounter(&t0);
        c0 = __rdtsc();
        for (int r = 0; r < runs; r++) {
            if (crypto_aead_decrypt(dec, &dlen, NULL, ct, clen, (const unsigned char *)ad, adlen, nonce, key) != 0)
                dec_ok = 0;
            sink ^= dec[0];
        }
        c1 = __rdtsc();
        QueryPerformanceCounter(&t1);

        double dec_sec  = (double)(t1.QuadPart - t0.QuadPart) / (double)freq.QuadPart;
        double dec_ms   = (dec_sec * 1000.0) / runs;
        double dec_mbps = ((double)mlen * 8.0) / (dec_ms * 1000.0);
        double dec_fps  = 1000.0 / dec_ms;
        double dec_cpb  = (double)(c1 - c0) / ((double)mlen * runs);

        printf("%-17s | %7llu | %5.3fms %6.1fMbps %5.0ffps %4.1f | %5.3fms %6.1fMbps %5.0ffps %4.1f %s\n",
               images[idx], mlen,
               enc_ms, enc_mbps, enc_fps, enc_cpb,
               dec_ms, dec_mbps, dec_fps, dec_cpb,
               dec_ok ? "" : "[FAIL]");

        fprintf(csv, "%s,%s,%llu,%d,%.4f,%.2f,%.1f,%.2f,%.4f,%.2f,%.1f,%.2f\n",
                variant, images[idx], mlen, runs,
                enc_ms, enc_mbps, enc_fps, enc_cpb,
                dec_ms, dec_mbps, dec_fps, dec_cpb);

        free(dec);
        free(ct);
        stbi_image_free(plain);
    }

    (void)sink;
    fclose(csv);
    printf("--------------------------------------------------------------------------------\n");
    printf("Da ghi ket qua [ %s ] vao reports/cpu_benchmark.csv\n", variant);
    return 0;
}
