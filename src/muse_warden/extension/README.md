# Muse Warden Cookie Helper (Chrome / Edge / Brave MV3)

Extension nội bộ chạy **100% offline** (không gửi bất kỳ request nào ra ngoài, không vướng Cloudflare Access) giúp trích xuất trọn bộ `HttpOnly` cookie của `muse.ai` (`hatch_sess`, `__Host-hatch_one_tap`, `hatch_native_auth_device`, `hatch_vml`) kèm hạn sống `expires` thật từ cửa sổ Ẩn danh.

## Cài đặt (chỉ làm 1 lần)

1. Giải nén file `muse-warden-extension.zip` thành một thư mục cố định trên máy.
2. Mở trình duyệt vào `chrome://extensions/` (hoặc `edge://extensions/`).
3. Bật **Developer mode (Chế độ dành cho nhà phát triển)** ở góc trên bên phải.
4. Bấm **Load unpacked (Tải tiện ích đã giải nén)** và chọn thư mục vừa giải nén.
5. **QUAN TRỌNG:** Bấm **Details (Chi tiết)** của *Muse Warden Cookie Helper* → bật **Allow in Incognito (Cho phép ở chế độ ẩn danh)**.
6. Ghim (Pin) icon extension lên thanh công cụ (hoặc dùng phím tắt `Alt+Shift+M`).

## Quy trình SOP chuẩn (Hồi sinh hàng loạt 10–50 acc)

1. Bật VPN US sạch.
2. Mở cửa sổ **Ẩn danh (Incognito)** → đăng nhập `https://muse.ai/` (nếu trình duyệt/Muse hỏi lưu đăng nhập One-Tap thì chọn **Save/Allow**) → chờ vào hẳn khung chat.
3. Bấm icon Extension (`Alt+Shift+M`):
   - Kiểm tra badge xanh **`One-Tap 90d ✓`**.
   - Nếu chỉ nạp 1 acc: bấm **Copy Cookie & Đóng**.
   - Nếu làm hàng loạt nhiều acc: bấm **+ Hàng đợi & Đóng** (cửa sổ Ẩn danh tự đóng sạch mà **không bấm Log Out**). Lặp lại cho các acc tiếp theo.
4. Làm xong thì tắt VPN US → mở tab `muse-warden` ở cửa sổ thường → bấm icon Extension → **Copy & Xóa** → dán 1 lần duy nhất vào **Bulk Import** (giữ tick **Smart Upsert** để `muse-warden` tự khớp `vm_id` và hồi sinh đúng từng acc cũ!).
