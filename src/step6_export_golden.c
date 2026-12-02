#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "api.h"
#include "crypto_aead.h"

#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"

/* Ghi 1 khoi 128-bit (toi da 16 byte) ra 1 dong 32 ky tu hex (tu byte 15 ve byte 0)
 * Giup Testbench Verilog doc bang $readmemh khop truc tiep voi bus [127:0] (little-endian) */
static void write_block128_hex(FILE *f, const unsigned char *buf, size_t valid_len) {
    unsigned char blk[16];
    memset(blk, 0, sizeof(blk));
    if (valid_len > 16) valid_len = 16;
    memcpy(blk, buf, valid_len);
    for (int i = 15; i >= 0; i--) {
        fprintf(f, "%02x", blk[i]);
    }
    fprintf(f, "\n");
}

static unsigned long long export_stream_hex(const char *path,
                                            const unsigned char *buf,
                                            unsigned long long len) {
    FILE *f = fopen(path, "w");
    if (!f) { printf("[LOI] Khong ghi duoc %s\n", path); exit(1); }
    unsigned long long blocks = 0;
    for (unsigned long long off = 0; off < len; off += 16) {
        size_t chunk = (len - off >= 16) ? 16 : (size_t)(len - off);
        write_block128_hex(f, buf + off, chunk);
        blocks++;
    }
    fclose(f);
    return blocks;
}

static void export_one_suite(const char *img_name, const char *prefix,
                             int frame_id, int trace_only) {
    char in_path[256], ad[128];
    snprintf(in_path, sizeof(in_path), "dataset/%s.png", img_name);

    int w = 0, h = 0, ch = 0;
    unsigned char *plain = stbi_load(in_path, &w, &h, &ch, 0);
    if (!plain) { printf("[LOI] Khong doc duoc %s\n", in_path); exit(1); }

    unsigned long long mlen = (unsigned long long)w * h * ch;
    unsigned char key[CRYPTO_KEYBYTES] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    unsigned char nonce[CRYPTO_NPUBBYTES] = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xAB, 0x00, 0x00, 0x00, (unsigned char)frame_id
    };
    snprintf(ad, sizeof(ad), "SLOCK01|FRAME=%04d|W=%d|H=%d|CH=%d", frame_id, w, h, ch);
    unsigned long long adlen = (unsigned long long)strlen(ad);

    unsigned char *ct_and_tag = (unsigned char *)malloc((size_t)(mlen + CRYPTO_ABYTES));
    unsigned char *dec        = (unsigned char *)malloc((size_t)mlen);
    unsigned long long clen = 0, dlen = 0;

    if (trace_only) {
        printf("============================================================\n");
        printf("STATE TRACE: %s (%llu bytes), AD = \"%s\" (%llu bytes)\n", img_name, mlen, ad, adlen);
        printf("==================== [1. ENCRYPT TRACE] ====================\n");
    }
    crypto_aead_encrypt(ct_and_tag, &clen,
                        plain, mlen,
                        (const unsigned char *)ad, adlen,
                        NULL, nonce, key);

    if (trace_only) {
        printf("\n==================== [2. DECRYPT TRACE] ====================\n");
    }
    int auth = crypto_aead_decrypt(dec, &dlen, NULL,
                                   ct_and_tag, clen,
                                   (const unsigned char *)ad, adlen,
                                   nonce, key);

    if (auth != 0 || dlen != mlen || memcmp(plain, dec, (size_t)mlen) != 0) {
        printf("[LOI] Tu kiem tra ma hoa/giai ma that bai cho %s!\n", img_name);
        exit(1);
    }

    if (!trace_only) {
        char p_key[256], p_nonce[256], p_ad[256], p_plain[256], p_ct[256], p_tag[256], p_meta[256];
        snprintf(p_key,   sizeof(p_key),   "golden_vectors/%s_key.hex", prefix);
        snprintf(p_nonce, sizeof(p_nonce), "golden_vectors/%s_nonce.hex", prefix);
        snprintf(p_ad,    sizeof(p_ad),    "golden_vectors/%s_ad.hex", prefix);
        snprintf(p_plain, sizeof(p_plain), "golden_vectors/%s_plain.hex", prefix);
        snprintf(p_ct,    sizeof(p_ct),    "golden_vectors/%s_cipher_golden.hex", prefix);
        snprintf(p_tag,   sizeof(p_tag),   "golden_vectors/%s_tag_golden.hex", prefix);
        snprintf(p_meta,  sizeof(p_meta),  "golden_vectors/%s_meta.txt", prefix);

        export_stream_hex(p_key,   key, CRYPTO_KEYBYTES);
        export_stream_hex(p_nonce, nonce, CRYPTO_NPUBBYTES);
        unsigned long long ad_blks   = export_stream_hex(p_ad, (const unsigned char *)ad, adlen);
        unsigned long long data_blks = export_stream_hex(p_plain, plain, mlen);
        export_stream_hex(p_ct,    ct_and_tag, mlen);
        export_stream_hex(p_tag,   ct_and_tag + mlen, CRYPTO_ABYTES);

        unsigned long long ad_rem   = adlen % 16;
        unsigned long long data_rem = mlen % 16;

        FILE *fm = fopen(p_meta, "w");
        fprintf(fm, "IMAGE_NAME            = %s.png\n", img_name);
        fprintf(fm, "WIDTH                 = %d\n", w);
        fprintf(fm, "HEIGHT                = %d\n", h);
        fprintf(fm, "CHANNELS              = %d\n", ch);
        fprintf(fm, "AD_STRING             = %s\n", ad);
        fprintf(fm, "AD_BYTES              = %llu\n", adlen);
        fprintf(fm, "AD_HEX_LINES          = %llu\n", ad_blks);
        fprintf(fm, "AD_LAST_VALID_BYTES   = %llu\n", (ad_rem == 0 && adlen > 0) ? 16ULL : ad_rem);
        fprintf(fm, "DATA_BYTES            = %llu\n", mlen);
        fprintf(fm, "DATA_HEX_LINES        = %llu\n", data_blks);
        fprintf(fm, "DATA_LAST_VALID_BYTES = %llu\n", (data_rem == 0 && mlen > 0) ? 16ULL : data_rem);
        fprintf(fm, "SELF_CHECK_DECRYPT    = PASS (0 diff bytes)\n");
        fclose(fm);

        printf("OK: Da xuat bo Golden Vectors [ %-8s ] -> %llu dong AD, %llu dong Pixel (%llu bytes)\n",
               prefix, ad_blks, data_blks, mlen);
    }

    free(dec);
    free(ct_and_tag);
    stbi_image_free(plain);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "trace") == 0) {
        export_one_suite("mini_test_5x5", "mini_5x5", 5, 1);
        return 0;
    }

    printf("=== BUOC 6: XUAT GOLDEN VECTORS (.HEX) CHO TESTBENCH FPGA ===\n");
    export_one_suite("mini_test_5x5", "mini_5x5", 5, 0);
    export_one_suite("face_128_gray", "face_128", 1, 0);
    printf("=============================================================\n");
    printf("Hoan tat xuat toan bo file .hex trong thu muc golden_vectors/!\n");
    return 0;
}
