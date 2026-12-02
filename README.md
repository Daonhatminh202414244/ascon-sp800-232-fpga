# NIST SP 800-232 Ascon-AEAD128 — C Golden Model & FPGA Hardware Architecture

Nghiên cứu, thiết kế và đánh giá kiến trúc phần cứng bảo mật dựa trên chuẩn mật mã hạng nhẹ **NIST SP 800-232 (`Ascon-AEAD128`)** trên nền tảng FPGA.

## Trạng thái dự án
- [x] **Phase 1 (`sw-golden-model`):** Triển khai C Golden Model chuẩn NIST SP 800-232, đánh giá bảo mật dữ liệu ảnh khuôn mặt, benchmark hiệu năng CPU (`ref` vs `opt64`), và xuất Golden Test Vectors (`.hex`, `state_trace.txt`) cho mô phỏng RTL.

## Cấu trúc thư mục
- `src/`: Mã nguồn C thực hiện mã hóa/giải mã, đánh giá bảo mật, đo CPU và xuất Golden Vectors.
- `golden_vectors/`: Tập vector kiểm thử 128-bit little-endian (`.hex`) và nhật ký trạng thái (`mini_5x5_state_trace.txt`) cho Testbench RTL.
- `reports/`: Các bảng số liệu đánh giá (`.csv`).

## Hướng dẫn tải lại thư viện phụ thuộc (để biên dịch lại Phase 1)
```bash
git clone https://github.com/ascon/ascon-c.git
mkdir stb
curl -L -o stb/stb_image.h https://raw.githubusercontent.com/nothings/stb/master/stb_image.h
curl -L -o stb/stb_image_write.h https://raw.githubusercontent.com/nothings/stb/master/stb_image_write.h
