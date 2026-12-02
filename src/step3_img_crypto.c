#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "api.h"
#include "crypto_aead.h"

#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "stb_image_write.h"

static void print_hex(const unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

static int process_one_image(const char *name, int frame_id) {
    char in_path[256], enc_path[256], tag_path[256], dec_path[256], ad[128];
    snprintf(in_path,  sizeof(in_path),  "dataset/%s.png", name);
    snprintf(enc_path, sizeof(enc_path), "output_images/%s_enc.png", name);
    snprintf(tag_path, sizeof(tag_path), "output_images/%s.tag", name);
    snprintf(dec_path, sizeof(dec_path), "output_images/%s_dec.png", name);

    /* 1. Doc anh goc thanh mang byte pixel tho */
    int w = 0, h = 0, ch = 0;
    unsigned char *plain = stbi_load(in_path, &w, &h, &ch, 0);
    if (!plain) {
        printf("[LOI] Khong doc duoc anh: %s\n", in_path);
        return 1;
    }
    unsigned long long mlen = (unsigned long long)w * h * ch;

    /* 2. Khoa bi mat cua Smart Lock (16 byte) & Nonce rieng cho tung khung hinh (16 byte) */
    unsigned char key[CRYPTO_KEYBYTES] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    unsigned char nonce[CRYPTO_NPUBBYTES] = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xAB, 0x00, 0x00, 0x00, (unsigned char)frame_id
    };

    /* 3. Sieu du lieu ngu canh Smart Lock dua vao Associated Data (AD) */
    snprintf(ad, sizeof(ad), "SLOCK01|FRAME=%04d|W=%d|H=%d|CH=%d", frame_id, w, h, ch);
    unsigned long long adlen = (unsigned long long)strlen(ad);

    /* 4. Ma hoa mang pixel bang Ascon-AEAD128 */
    unsigned char *ct_and_tag = (unsigned char *)malloc((size_t)(mlen + CRYPTO_ABYTES));
    if (!ct_and_tag) { printf("[LOI] Het bo nho!\n"); stbi_image_free(plain); return 1; }

    unsigned long long clen = 0;
    crypto_aead_encrypt(ct_and_tag, &clen,
                        plain, mlen,
                        (const unsigned char *)ad, adlen,
                        NULL, nonce, key);

    /* 5. Luu phan anh ma hoa (dinh dang PNG khong mat mat) va luu rieng the Tag 16 byte */
    if (!stbi_write_png(enc_path, w, h, ch, ct_and_tag, w * ch)) {
        printf("[LOI] Khong ghi duoc anh ma hoa: %s\n", enc_path);
        free(ct_and_tag); stbi_image_free(plain); return 1;
    }
    FILE *ft = fopen(tag_path, "wb");
    if (!ft) { printf("[LOI] Khong ghi duoc file tag: %s\n", tag_path); free(ct_and_tag); stbi_image_free(plain); return 1; }
    fwrite(ct_and_tag + mlen, 1, CRYPTO_ABYTES, ft);
    fclose(ft);

    /* 6. Mo phong phia nhan: doc nguoc anh ma hoa (.png) va the Tag (.tag) tu dia */
    int ew = 0, eh = 0, ech = 0;
    unsigned char *enc_read = stbi_load(enc_path, &ew, &eh, &ech, ch);
    if (!enc_read || ew != w || eh != h || ech != ch) {
        printf("[LOI] Doc nguoc anh ma hoa that bai!\n");
        free(ct_and_tag); stbi_image_free(plain); return 1;
    }

    unsigned char *rx_buf = (unsigned char *)malloc((size_t)(mlen + CRYPTO_ABYTES));
    unsigned char *dec    = (unsigned char *)malloc((size_t)mlen);
    memcpy(rx_buf, enc_read, (size_t)mlen);
    stbi_image_free(enc_read);

    ft = fopen(tag_path, "rb");
    fread(rx_buf + mlen, 1, CRYPTO_ABYTES, ft);
    fclose(ft);

    /* 7. Giai ma & Xac thuc tinh toan ven */
    unsigned long long dec_len = 0;
    int auth_ret = crypto_aead_decrypt(dec, &dec_len, NULL,
                                       rx_buf, clen,
                                       (const unsigned char *)ad, adlen,
                                       nonce, key);

    /* 8. So sanh tung byte anh giai ma voi anh goc */
    unsigned long long diff_bytes = 0;
    if (auth_ret == 0 && dec_len == mlen) {
        for (unsigned long long i = 0; i < mlen; i++) {
            if (plain[i] != dec[i]) diff_bytes++;
        }
        stbi_write_png(dec_path, w, h, ch, dec, w * ch);
    }

    /* 9. In ket qua tom tat */
    printf("============================================================\n");
    printf("Anh      : %s (%dx%d, %d kenh, %llu bytes)\n", name, w, h, ch, mlen);
    printf("AD       : %s\n", ad);
    printf("Tag 128b : "); print_hex(ct_and_tag + mlen, CRYPTO_ABYTES); printf("\n");
    printf("Xac thuc : %s\n", (auth_ret == 0) ? "HOP LE (PASS)" : "THAT BAI (FAIL)");
    printf("Khoi phuc: %llu / %llu byte sai lech -> %s\n",
           diff_bytes, mlen, (auth_ret == 0 && diff_bytes == 0) ? "KHOP 100%" : "LOI");

    free(dec);
    free(rx_buf);
    free(ct_and_tag);
    stbi_image_free(plain);
    return (auth_ret == 0 && diff_bytes == 0) ? 0 : 1;
}

int main(void) {
    const char *images[] = {
        "face_128_gray",
        "face_256_rgb",
        "face_640x480_rgb",
        "face_125_odd",
        "mini_test_5x5"
    };
    int total = 5, passed = 0;

    printf("=== BUOC 3: MA HOA & GIAI MA ANH KHUON MAT (ASCON-AEAD128) ===\n");
    for (int i = 0; i < total; i++) {
        if (process_one_image(images[i], i + 1) == 0) passed++;
    }
    printf("============================================================\n");
    printf("TONG KET BUOC 3: %d / %d anh PASS 100%%!\n", passed, total);
    return (passed == total) ? 0 : 1;
}
