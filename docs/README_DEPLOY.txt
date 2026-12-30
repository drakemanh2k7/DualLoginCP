========================================================================
 DualLoginCP - Hướng dẫn triển khai, cấu hình Quick PIN & Cứu hộ an toàn
========================================================================

1. LƯU Ý QUAN TRỌNG TRƯỚC KHI KHỞI ĐỘNG LẠI MÁY
------------------------------------------------------------------------
(a) Nếu dùng tài khoản Microsoft (MSA) trên Windows 11:
    Vào Settings -> Accounts -> Sign-in options và TẮT mục:
      "For improved security, only allow Windows Hello sign-in for
       Microsoft accounts on this device"

(b) Nếu máy có bật BitLocker (hoặc Device Encryption):
    BẮT BUỘC sao lưu mã BitLocker Recovery Key (48 số) ra ngoài máy
    TRƯỚC KHI khởi động lại.

(c) Ghi nhớ/lưu mật khẩu đầy đủ của cả 2 tài khoản.

(d) Chép sẵn file uninstall_winpe.bat ra USB cứu hộ.

(e) Mở thử cmd -> Run as administrator để kiểm tra hộp thoại UAC hiển
    thị bình thường trước khi restart.

2. CẬP NHẬT MẬT KHẨU HOẶC QUICK PIN SAU KHI CÀI
------------------------------------------------------------------------
Mở Start Menu -> "DualLoginCP - Update Password & PIN" (hoặc chạy
PowerShell Admin với file update-credentials.ps1):
  - Chọn Slot 1, Slot 2 hoặc Cả 2.
  - Nếu mật khẩu Windows chưa đổi: chỉ cần nhập PIN hiện tại và PIN mới.
  - Nếu mật khẩu Windows đã đổi (hoặc PinNeedsResync = 1): nhập mật khẩu
    Windows mới và PIN mới (hoặc nhấn Enter để giữ PIN cũ và gõ xác nhận
    lại PIN cũ 1 lần).

3. BA CHẾ ĐỘ ĐỒNG BỘ MẬT KHẨU (HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode)
------------------------------------------------------------------------
- Hybrid (Khuyên dùng): Gõ mật khẩu mới -> tự dò ngầm (SilentFallback);
  quen tay gõ mật khẩu cũ -> khóa đúng ngữ cảnh tài khoản và nhắc nhập
  mật khẩu mới (ContextualRecovery).
- SilentFallback: Chỉ dò ngầm tối đa 2 slot (ưu tiên LastSuccessSlot).
- ContextualRecovery: Chỉ kích hoạt lời nhắc theo ngữ cảnh khi gõ pass cũ.

4. CƠ CHẾ BẢO MẬT BACKOFF, KHÓA 5 LẦN SAI & REBOOT LOCK
------------------------------------------------------------------------
- Bộ đếm sai dùng chung cho 2 tài khoản: 2s -> 5s -> 15s -> 60s -> Khóa PIN.
- Nếu có lượt sai hoặc đang chờ backoff mà máy bị khởi động lại, Quick PIN
  sẽ bị khóa ngay ở lần boot sau cho đến khi đăng nhập thành công 1 lần
  bằng mật khẩu đầy đủ.
- Audit log (không chứa mật khẩu/PIN/hash): C:\ProgramData\DualLoginCP\audit.log

5. GỠ BỎ & CỨU HỘ NGOẠI TUYẾN (SAFE MODE / WINPE)
------------------------------------------------------------------------
(A) Gỡ trực tiếp trên Windows hoặc Safe Mode:
    Settings -> Apps -> Installed apps -> DualLoginCP -> Uninstall.

(B) Cứu hộ từ WinPE / WinRE Command Prompt:
    1. Nếu ổ Windows bật BitLocker, mở khóa trước:
         manage-bde -status
         manage-bde -unlock C: -RecoveryPassword <48-so-recovery-key>
       (thay C: bằng ký tự ổ đĩa thật trong WinPE/WinRE).
    2. Chạy file:
         uninstall_winpe.bat
    3. Khởi động lại máy để trở về màn hình đăng nhập mặc định của Windows.
