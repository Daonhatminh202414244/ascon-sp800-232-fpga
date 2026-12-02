#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

#include "api.h"
#include "crypto_aead.h"

#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"

static inline unsigned char px_at(const unsigned char *img, int w, int ch, int r, int c, int k) {
    return img[((size_t)r * w + c) * ch + k];
}

/* Tinh Histogram, do phang deu (Chi-square) va do ngau nhien (Entropy) cho 1 kenh */
static void calc_hist_stats(const unsigned char *img, int w, int h, int ch, int k,
                            unsigned long hist[256], double *chi2_out, double *entropy_out) {
    memset(hist, 0, 256 * sizeof(unsigned long));
    unsigned long total = (unsigned long)w * h;
    for (int r = 0; r < h; r++) {
        for (int c = 0; c < w; c++) {
            hist[px_at(img, w, ch, r, c, k)]++;
        }
    }
    double expected = (double)total / 256.0;
    double chi2 = 0.0, ent = 0.0;
    for (int v = 0; v < 256; v++) {
        double diff = (double)hist[v] - expected;
        chi2 += (diff * diff) / expected;
        if (hist[v] > 0) {
            double p = (double)hist[v] / (double)total;
            ent -= p * log2(p);
        }
    }
    *chi2_out = chi2;
    *entropy_out = ent;
}

/* Tinh muc do tuong quan giua 5000 cap diem anh ke nhau theo 3 huong */
static double calc_corr(const unsigned char *img, int w, int h, int ch, int k, int dr, int dc) {
    const int N = 5000;
    double sum_x = 0.0, sum_y = 0.0;
    double *xs = (double *)malloc(N * sizeof(double));
    double *ys = (double *)malloc(N * sizeof(double));
    srand(12345 + k * 31 + dr * 7 + dc);

    for (int i = 0; i < N; i++) {
        int r = rand() % (h - 1);
        int c = rand() % (w - 1);
        xs[i] = (double)px_at(img, w, ch, r, c, k);
        ys[i] = (double)px_at(img, w, ch, r + dr, c + dc, k);
        sum_x += xs[i];
        sum_y += ys[i];
    }
    double mean_x = sum_x / N, mean_y = sum_y / N;
    double cov = 0.0, dx = 0.0, dy = 0.0;
    for (int i = 0; i < N; i++) {
        double vx = xs[i] - mean_x;
        double vy = ys[i] - mean_y;
        cov += vx * vy;
        dx  += vx * vx;
        dy  += vy * vy;
    }
    free(xs);
    free(ys);
    if (dx <= 0.0 || dy <= 0.0) return 0.0;
    return cov / sqrt(dx * dy);
}

/* Tinh ty le thay doi diem anh (NPCR) va muc thay doi trung binh (UACI) */
static void calc_npcr_uaci(const unsigned char *c1, const unsigned char *c2,
                           unsigned long long len, double *npcr_out, double *uaci_out) {
    unsigned long long diff_cnt = 0;
    double abs_sum = 0.0;
    for (unsigned long long i = 0; i < len; i++) {
        if (c1[i] != c2[i]) diff_cnt++;
        abs_sum += (double)abs((int)c1[i] - (int)c2[i]);
    }
    *npcr_out = 100.0 * (double)diff_cnt / (double)len;
    *uaci_out = 100.0 * abs_sum / (255.0 * (double)len);
}

/* Xuat file CSV Histogram cho bao cao (ve bieu do cot trong Excel) */
static void export_histogram_csv(const char *csv_path,
                                 const unsigned char *plain, const unsigned char *cipher,
                                 int w, int h, int ch) {
    FILE *f = fopen(csv_path, "w");
    if (!f) return;
    unsigned long hp[3][256], hc[3][256];
    double tmp1, tmp2;
    for (int k = 0; k < ch; k++) {
        calc_hist_stats(plain,  w, h, ch, k, hp[k], &tmp1, &tmp2);
        calc_hist_stats(cipher, w, h, ch, k, hc[k], &tmp1, &tmp2);
    }
    if (ch == 1) {
        fprintf(f, "Level,Plain_Gray,Cipher_Gray\n");
        for (int v = 0; v < 256; v++) fprintf(f, "%d,%lu,%lu\n", v, hp[0][v], hc[0][v]);
    } else {
        fprintf(f, "Level,Plain_R,Plain_G,Plain_B,Cipher_R,Cipher_G,Cipher_B\n");
        for (int v = 0; v < 256; v++) {
            fprintf(f, "%d,%lu,%lu,%lu,%lu,%lu,%lu\n",
                    v, hp[0][v], hp[1][v], hp[2][v], hc[0][v], hc[1][v], hc[2][v]);
        }
    }
    fclose(f);
}

/* Xuat 3000 cap pixel ke nhau (ngang) de ve do thi phan tan (Scatter Plot) */
static void export_corr_pairs_csv(const char *csv_path,
                                  const unsigned char *plain, const unsigned char *cipher,
                                  int w, int h) {
    FILE *f = fopen(csv_path, "w");
    if (!f) return;
    fprintf(f, "Plain_X,Plain_Y,Cipher_X,Cipher_Y\n");
    srand(999);
    for (int i = 0; i < 3000; i++) {
        int r = rand() % h;
        int c = rand() % (w - 1);
        fprintf(f, "%u,%u,%u,%u\n",
                plain[r * w + c], plain[r * w + c + 1],
                cipher[r * w + c], cipher[r * w + c + 1]);
    }
    fclose(f);
}

/* Chay 5 kich ban tan cong gia mao vao Smart Lock */
static int run_tamper_tests(const unsigned char *plain, unsigned long long mlen,
                            int w, int h, int ch) {
    unsigned char key[CRYPTO_KEYBYTES] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    unsigned char nonce[CRYPTO_NPUBBYTES] = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xAB, 0x00, 0x00, 0x00, 0x02
    };
    char ad[128];
    snprintf(ad, sizeof(ad), "SLOCK01|FRAME=0002|W=%d|H=%d|CH=%d", w, h, ch);
    unsigned long long adlen = (unsigned long long)strlen(ad);

    unsigned char *ct_orig = (unsigned char *)malloc((size_t)(mlen + CRYPTO_ABYTES));
    unsigned char *ct_mod  = (unsigned char *)malloc((size_t)(mlen + CRYPTO_ABYTES));
    unsigned char *dec     = (unsigned char *)malloc((size_t)mlen);
    unsigned long long clen = 0, dec_len = 0;

    crypto_aead_encrypt(ct_orig, &clen, plain, mlen, (const unsigned char *)ad, adlen, NULL, nonce, key);

    int blocked = 0;
    printf("\n====================================================================\n");
    printf("PHAN 3: THU 5 KICH BAN TAN CONG THUC TE VAO SMART LOCK (face_256_rgb)\n");
    printf("====================================================================\n");

    /* Kich ban 1: Lat 1 bit giua anh ma hoa */
    memcpy(ct_mod, ct_orig, (size_t)clen);
    ct_mod[mlen / 2] ^= 0x01;
    int r1 = crypto_aead_decrypt(dec, &dec_len, NULL, ct_mod, clen, (const unsigned char *)ad, adlen, nonce, key);
    if (r1 != 0) blocked++;
    printf("  1. Sua 1 bit anh ma hoa (Bit-flip)       : %s\n", (r1 != 0) ? "DA CHAN (PASS)" : "BI LOT (FAIL)");

    /* Kich ban 2: Xoa trang o vuong 16x16 giua anh ma hoa (mat goi/nhieu) */
    memcpy(ct_mod, ct_orig, (size_t)clen);
    for (int r = h / 2; r < h / 2 + 16; r++)
        for (int c = w / 2; c < w / 2 + 16; c++)
            for (int k = 0; k < ch; k++)
                ct_mod[((size_t)r * w + c) * ch + k] = 0;
    int r2 = crypto_aead_decrypt(dec, &dec_len, NULL, ct_mod, clen, (const unsigned char *)ad, adlen, nonce, key);
    if (r2 != 0) blocked++;
    printf("  2. Xoa vung anh 16x16 (Cropping/Nhieu)   : %s\n", (r2 != 0) ? "DA CHAN (PASS)" : "BI LOT (FAIL)");

    /* Kich ban 3: Gia mao thong tin khung hinh trong AD */
    char ad_fake[128];
    snprintf(ad_fake, sizeof(ad_fake), "SLOCK01|FRAME=9999|W=%d|H=%d|CH=%d", w, h, ch);
    int r3 = crypto_aead_decrypt(dec, &dec_len, NULL, ct_orig, clen, (const unsigned char *)ad_fake, strlen(ad_fake), nonce, key);
    if (r3 != 0) blocked++;
    printf("  3. Sua sieu du lieu AD (Gia mao FrameID) : %s\n", (r3 != 0) ? "DA CHAN (PASS)" : "BI LOT (FAIL)");

    /* Kich ban 4: Sua 1 bit the xac thuc Tag 128-bit */
    memcpy(ct_mod, ct_orig, (size_t)clen);
    ct_mod[mlen + 5] ^= 0x80;
    int r4 = crypto_aead_decrypt(dec, &dec_len, NULL, ct_mod, clen, (const unsigned char *)ad, adlen, nonce, key);
    if (r4 != 0) blocked++;
    printf("  4. Sua 1 bit the xac thuc Tag 128-bit    : %s\n", (r4 != 0) ? "DA CHAN (PASS)" : "BI LOT (FAIL)");

    /* Kich ban 5: Tan cong phat lai (Replay Attack - gui anh cu vao Nonce moi) */
    unsigned char nonce_new[CRYPTO_NPUBBYTES];
    memcpy(nonce_new, nonce, CRYPTO_NPUBBYTES);
    nonce_new[15] += 1;
    int r5 = crypto_aead_decrypt(dec, &dec_len, NULL, ct_orig, clen, (const unsigned char *)ad, adlen, nonce_new, key);
    if (r5 != 0) blocked++;
    printf("  5. Phat lai anh cu (Replay Attack)       : %s\n", (r5 != 0) ? "DA CHAN (PASS)" : "BI LOT (FAIL)");

    printf("  ---> TONG KET CHONG TAN CONG: %d / 5 kich ban bi CHAN THANH CONG!\n", blocked);

    free(dec); free(ct_mod); free(ct_orig);
    return blocked;
}

int main(void) {
    const char *images[] = {
        "face_128_gray",
        "face_256_rgb",
        "face_640x480_rgb",
        "face_125_odd"
    };
    const char *ch_names[] = {"R", "G", "B"};

    FILE *csv = fopen("reports/security_report.csv", "w");
    if (!csv) { printf("[LOI] Khong tao duoc reports/security_report.csv\n"); return 1; }
    fprintf(csv, "Image,Channel,Plain_Entropy,Cipher_Entropy,Plain_Chi2,Cipher_Chi2,"
                 "Plain_CorrH,Plain_CorrV,Plain_CorrD,Cipher_CorrH,Cipher_CorrV,Cipher_CorrD,"
                 "Key_NPCR,Key_UACI,Nonce_NPCR,Nonce_UACI,Plain_NPCR,Plain_UACI\n");

    unsigned char key[CRYPTO_KEYBYTES] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };

    printf("=== BUOC 4: DANH GIA BAO MAT ANH KHUON MAT (ASCON-AEAD128) ===\n");
    int tamper_passed = 0;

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

        unsigned char *c_base  = (unsigned char *)malloc((size_t)(mlen + CRYPTO_ABYTES));
        unsigned char *c_test  = (unsigned char *)malloc((size_t)(mlen + CRYPTO_ABYTES));
        unsigned char *p_mod   = (unsigned char *)malloc((size_t)mlen);
        unsigned long long clen = 0;

        /* Ma hoa chuan */
        crypto_aead_encrypt(c_base, &clen, plain, mlen, (const unsigned char *)ad, adlen, NULL, nonce, key);

        /* Xuat CSV Histogram & Scatter Plot cho bao cao */
        if (idx == 0) {
            export_histogram_csv("reports/hist_face_128_gray.csv", plain, c_base, w, h, ch);
            export_corr_pairs_csv("reports/corr_pairs_face_128_gray.csv", plain, c_base, w, h);
        }
        if (idx == 1) {
            export_histogram_csv("reports/hist_face_256_rgb.csv", plain, c_base, w, h, ch);
        }

        /* 3 kich ban thu do nhay (NPCR & UACI) */
        double k_npcr, k_uaci, n_npcr, n_uaci, p_npcr, p_uaci;

        /* (a) Doi 1 bit Key */
        unsigned char key2[CRYPTO_KEYBYTES];
        memcpy(key2, key, CRYPTO_KEYBYTES);
        key2[0] ^= 0x01;
        crypto_aead_encrypt(c_test, &clen, plain, mlen, (const unsigned char *)ad, adlen, NULL, nonce, key2);
        calc_npcr_uaci(c_base, c_test, mlen, &k_npcr, &k_uaci);

        /* (b) Doi 1 bit Nonce (2 khung hinh lien tiep cung 1 khuon mat) */
        unsigned char nonce2[CRYPTO_NPUBBYTES];
        memcpy(nonce2, nonce, CRYPTO_NPUBBYTES);
        nonce2[15] ^= 0x01;
        crypto_aead_encrypt(c_test, &clen, plain, mlen, (const unsigned char *)ad, adlen, NULL, nonce2, key);
        calc_npcr_uaci(c_base, c_test, mlen, &n_npcr, &n_uaci);

        /* (c) Doi 1 bit o pixel dau tien cua anh goc */
        memcpy(p_mod, plain, (size_t)mlen);
        p_mod[0] ^= 0x01;
        crypto_aead_encrypt(c_test, &clen, p_mod, mlen, (const unsigned char *)ad, adlen, NULL, nonce, key);
        calc_npcr_uaci(c_base, c_test, mlen, &p_npcr, &p_uaci);

        printf("\n--------------------------------------------------------------------\n");
        printf("ANH: %s (%dx%d, %d kenh)\n", images[idx], w, h, ch);
        printf("--------------------------------------------------------------------\n");
        printf("  [Thong ke tung kenh: Entropy, Do phang deu Chi2 (<293.25), Tuong quan]\n");

        unsigned long hist_tmp[256];
        for (int k = 0; k < ch; k++) {
            const char *cname = (ch == 1) ? "Gray" : ch_names[k];
            double p_chi2, p_ent, c_chi2, c_ent;
            calc_hist_stats(plain,  w, h, ch, k, hist_tmp, &p_chi2, &p_ent);
            calc_hist_stats(c_base, w, h, ch, k, hist_tmp, &c_chi2, &c_ent);

            double p_ch = calc_corr(plain,  w, h, ch, k, 0, 1);
            double p_cv = calc_corr(plain,  w, h, ch, k, 1, 0);
            double p_cd = calc_corr(plain,  w, h, ch, k, 1, 1);
            double c_ch = calc_corr(c_base, w, h, ch, k, 0, 1);
            double c_cv = calc_corr(c_base, w, h, ch, k, 1, 0);
            double c_cd = calc_corr(c_base, w, h, ch, k, 1, 1);

            printf("   Kenh %-4s | Entropy: %.4f -> %.4f | Chi2: %9.1f -> %6.2f (%s)\n",
                   cname, p_ent, c_ent, p_chi2, c_chi2, (c_chi2 < 293.25) ? "DAT" : "KIEM TRA");
            printf("             | Tuong quan (H/V/D) Goc: (%.3f, %.3f, %.3f) -> Ma hoa: (%+.4f, %+.4f, %+.4f)\n",
                   p_ch, p_cv, p_cd, c_ch, c_cv, c_cd);

            fprintf(csv, "%s,%s,%.5f,%.5f,%.2f,%.2f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f\n",
                    images[idx], cname, p_ent, c_ent, p_chi2, c_chi2,
                    p_ch, p_cv, p_cd, c_ch, c_cv, c_cd,
                    k_npcr, k_uaci, n_npcr, n_uaci, p_npcr, p_uaci);
        }

        printf("  [Do nhay doi 1 bit]\n");
        printf("   - Doi 1 bit Key   : NPCR = %.4f%% | UACI = %.4f%%\n", k_npcr, k_uaci);
        printf("   - Doi 1 bit Nonce : NPCR = %.4f%% | UACI = %.4f%%\n", n_npcr, n_uaci);
        printf("   - Doi 1 bit Anh   : NPCR = %.4f%% | UACI = %.4f%%\n", p_npcr, p_uaci);

        if (idx == 1) {
            tamper_passed = run_tamper_tests(plain, mlen, w, h, ch);
        }

        free(p_mod); free(c_test); free(c_base);
        stbi_image_free(plain);
    }

    fclose(csv);
    printf("\n====================================================================\n");
    printf("Da luu bang bao cao CSV tai:\n");
    printf("  - reports/security_report.csv\n");
    printf("  - reports/hist_face_128_gray.csv & reports/hist_face_256_rgb.csv\n");
    printf("  - reports/corr_pairs_face_128_gray.csv\n");
    printf("====================================================================\n");
    return (tamper_passed == 5) ? 0 : 1;
}
