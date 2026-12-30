# DualLoginCP

**Dual-Account Single-Password Windows Credential Provider** cho Windows 10 / Windows 11 (x64).

DualLoginCP thay thế danh sách tài khoản trên màn hình đăng nhập (`LogonUI`) bằng **một ô nhập duy nhất**:
- Gõ **Quick PIN** của tài khoản 1 hoặc tài khoản 2 → **tự động đăng nhập ngay không cần nhấn Enter** (mật khẩu thật được giải mã trong RAM từ kho 3 lớp `PBKDF2 + AES-256-GCM + TPM 2.0 + DPAPI`).
- Gõ **mật khẩu Windows đầy đủ** của bất kỳ tài khoản nào trong 2 tài khoản → nhấn Enter để đăng nhập trực tiếp (hỗ trợ cả tài khoản **Local** `.` và **Microsoft Account** `MicrosoftAccount`).
- `DualLoginCP.dll` chứa **0% dữ liệu cá nhân** — toàn bộ cấu hình tài khoản, mã băm và kho PIN đều đọc từ `HKLM\SOFTWARE\DualLoginCP` (ACL chỉ cấp quyền cho `SYSTEM` và `Administrators`).
- **An toàn tuyệt đối với UAC & chống khóa máy:** Bộ lọc `ICredentialProviderFilter` **không bao giờ lọc `CPUS_CREDUI`** (hộp thoại UAC giữ nguyên) và **tự động pass-through** nếu Registry chưa cấu hình slot hợp lệ.

---

## So sánh 3 chế độ đồng bộ khi đổi mật khẩu Windows (`RecoveryMode`)

Khi bạn đổi mật khẩu Windows của 1 trong 2 tài khoản, DualLoginCP lưu chế độ xử lý tại `HKLM\SOFTWARE\DualLoginCP\Config\RecoveryMode` (bắt buộc chọn khi cài `.exe` hoặc khi build từ source):

| Chế độ (`RecoveryMode`) | Cách hoạt động khi đổi mật khẩu Windows | Ưu điểm | Phù hợp với |
| :--- | :--- | :--- | :--- |
| **`Hybrid`** *(Khuyên dùng)* | **Gõ mật khẩu mới** → tự dò ngầm tối đa 2 tài khoản (Cách 1).<br>**Quen tay gõ mật khẩu cũ** → khóa đúng tài khoản đó và nhắc nhập mật khẩu mới ngay tại ô nhập (Cách 2). | Linh hoạt nhất; dù nhớ hay quên rằng mình vừa đổi mật khẩu đều tự đồng bộ `PasswordHash` mới + bật `PinNeedsResync = 1`. | **Đa số người dùng** |
| **`SilentFallback`** *(Cách 1)* | Dùng state machine `GetSerialization` → `ReportResult` → `CredentialsChanged` (không dùng `LogonUserW`, chạy chuẩn cả Microsoft Account), ưu tiên `LastSuccessSlot`, dò tối đa 2 slot. | Trải nghiệm mượt, nhập mật khẩu mới là vào ngay và tự cập nhật hash mới. | Người luôn nhớ mật khẩu mới sau khi đổi |
| **`ContextualRecovery`** *(Cách 2)* | Mật khẩu cũ khớp hash nhưng Windows trả `STATUS_LOGON_FAILURE` → khóa đúng ngữ cảnh tài khoản đó và hiện lời nhắc *"Mật khẩu của [User] đã thay đổi. Nhập mật khẩu mới để đồng bộ"*. | Không dò chéo sang tài khoản còn lại; hiển thị rõ tên tài khoản cần đồng bộ. | Người muốn kiểm soát chặt không dò slot |

> **Lưu ý sau khi tự đồng bộ mật khẩu:** Slot vừa đồng bộ sẽ tự động được gắn cờ `PinNeedsResync = 1` (tạm bỏ qua Quick PIN cũ để không gửi nhầm mật khẩu cũ). Sau khi vào Desktop, hãy mở **Start Menu → `DualLoginCP - Update Password & PIN`** để đồng bộ lại Quick PIN.

---

## Cài đặt nhanh bằng trình cài đặt `.exe` (Khuyên dùng)

1. Tải `DualLoginCP-Setup-v1.0.0-x64.exe`, `DualLoginCP-WinPE-Rescue-v1.0.0.zip` và `SHA256SUMS.txt` tại trang **Releases**.
2. Kiểm tra tính toàn vẹn file (xem mục SmartScreen & `Get-FileHash` bên dưới).
3. Chạy `DualLoginCP-Setup-v1.0.0-x64.exe` bằng quyền **Administrator**:
   - Chọn **1 trong 3 chế độ đồng bộ** (`Hybrid` được chọn mặc định).
   - Trình cài đặt sẽ copy `DualLoginCP.dll` vào `System32`, cài `DualLoginPinTool.exe` & các script vào `C:\Program Files\DualLoginCP\`, đăng ký Registry và tạo shortcut Start Menu.
   - Cuối quá trình cài đặt, cửa sổ cấu hình ban đầu cho 2 tài khoản & Quick PIN sẽ tự động mở.
4. **Cập nhật mật khẩu hoặc đổi Quick PIN về sau:** mở Start Menu → **`DualLoginCP - Update Password & PIN`** (`update-credentials.ps1`).

### Nếu dùng tài khoản Microsoft (MSA) trên Windows 11
Bắt buộc vào **Settings → Accounts → Sign-in options** và **TẮT** mục:
> *"For improved security, only allow Windows Hello sign-in for Microsoft accounts on this device"*

---

## Cảnh báo Windows SmartScreen ("Unknown publisher") & Xác minh `SHA256SUMS.txt`

Vì đây là dự án mã nguồn mở độc lập phát hành trực tiếp từ GitHub Actions (chưa mua chứng chỉ EV Code Signing thương mại), Windows SmartScreen có thể hiển thị cảnh báo **"Windows protected your PC — Unknown publisher"** khi chạy lần đầu.

Để xác minh bộ cài là nguyên bản, chưa bị chỉnh sửa:
1. Mở PowerShell tại thư mục chứa file đã tải và chạy:
   ```powershell
   Get-FileHash .\DualLoginCP-Setup-v1.0.0-x64.exe -Algorithm SHA256
   Get-FileHash .\DualLoginCP-WinPE-Rescue-v1.0.0.zip -Algorithm SHA256
   ```
2. Đối chiếu chuỗi `Hash` nhận được với tệp **`SHA256SUMS.txt`** đi kèm trong cùng bản Release (hoặc tự biên dịch trực tiếp từ mã nguồn theo hướng dẫn bên dưới).
3. Nếu mã băm khớp 100%, nhấn **More info → Run anyway** trên hộp thoại SmartScreen để tiếp tục cài đặt.

---

## Code Signing Policy

> Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
>
> *(Chú thích: Chữ ký số SignPath Foundation áp dụng cho các bản phát hành chính thức sau khi đơn đăng ký SignPath Foundation được xét duyệt. Trong thời gian chờ duyệt đối với bản `v1.0.0` hiện tại, vui lòng xác minh tệp cài đặt bằng `SHA256SUMS.txt` theo hướng dẫn ở mục SmartScreen phía trên.)*

### Build & Signing Transparency
- **Automated Public Builds Only:** Toàn bộ tệp phát hành (`.exe`, `.dll`) chỉ được biên dịch tự động trên **GitHub Actions** ([`.github/workflows/build.yml`](.github/workflows/build.yml)) từ mã nguồn công khai tại `https://github.com/drakemanh2k7/DualLoginCP`. Không ký các tệp biên dịch cục bộ từ máy cá nhân.
- **Team Roles (SignPath Foundation):**
  - **Authors / Committers:** `drakemanh2k7`
  - **Reviewers:** `drakemanh2k7`
  - **Approvers:** `drakemanh2k7`
- **Privacy Policy:** DualLoginCP hoạt động hoàn toàn ngoại tuyến (**100% offline**) trên máy tính cục bộ. Phần mềm **không thu thập, không lưu trữ từ xa và không gửi bất kỳ dữ liệu người dùng, thông tin đăng nhập hay telemetry nào** ra bên ngoài.

---

## Checklist BẮT BUỘC trước khi khởi động lại máy

Trước khi restart máy lần đầu sau khi cài DualLoginCP, hãy kiểm tra đủ 4 mục sau:
1. **Sao lưu BitLocker Recovery Key (48 số)** ra ngoài máy (giấy, điện thoại, hoặc tài khoản Microsoft) nếu máy có bật BitLocker / Device Encryption.
2. **Ghi nhớ / lưu mật khẩu đầy đủ** của cả 2 tài khoản Windows.
3. **Chép sẵn `uninstall_winpe.bat`** (từ `C:\Program Files\DualLoginCP\` hoặc gói `DualLoginCP-WinPE-Rescue-v1.0.0.zip`) ra USB cứu hộ.
4. **Kiểm tra UAC:** mở thử `cmd` → **Run as administrator** để xác nhận hộp thoại UAC hiển thị bình thường trước khi khởi động lại.

---

## Tự build từ mã nguồn (Build from Source)

### Yêu cầu
- Windows 10 / 11 x64
- Visual Studio 2022 trở lên (hoặc Build Tools) với workload **Desktop development with C++** và Windows 10/11 SDK
- *(Tuỳ chọn)* [Inno Setup 6](https://jrsoftware.org/isinfo.php) nếu muốn đóng gói lại file `.exe`

### Các bước build
```powershell
# Chạy script build tương tác (bắt buộc chọn 1 trong 3 RecoveryMode mặc định)
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1

# Hoặc truyền trực tiếp chế độ qua tham số:
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -RecoveryMode Hybrid
```
Kết quả biên dịch nằm tại `src\x64\Release\DualLoginCP.dll` và `src\x64\Release\DualLoginPinTool.exe`.

*(Tuỳ chọn build tĩnh)* Nếu muốn nhúng sẵn fallback hash vào DLL, sao chép `src\ConfigHashes.example.h` thành `src\ConfigHashes.h` (hoặc chạy `scripts\gen-hash.ps1`) rồi build với `-UseStaticFallback`. **Không bao giờ commit `src\ConfigHashes.h` lên GitHub.**

---

## Gỡ bỏ & Cứu hộ (Safe Mode / WinPE + BitLocker)

### Cách 1: Gỡ trực tiếp trên Windows hoặc Safe Mode
- Mở **Settings → Apps → Installed apps → DualLoginCP → Uninstall**, hoặc chọn **Start Menu → Uninstall DualLoginCP**.

### Cách 2: Cứu hộ ngoại tuyến qua WinPE / WinRE Command Prompt
1. Khởi động vào **WinRE** (*Troubleshoot → Advanced options → Command Prompt*) hoặc USB **WinPE**.
2. **Nếu ổ Windows bật BitLocker**, kiểm tra ký tự ổ đĩa và mở khóa trước:
   ```cmd
   manage-bde -status
   manage-bde -unlock C: -RecoveryPassword <nhap-48-so-recovery-key>
   ```
   *(Thay `C:` bằng ký tự ổ chứa thư mục `\Windows` thực tế trong WinPE/WinRE).*
3. Chạy `uninstall_winpe.bat` (từ USB cứu hộ hoặc `C:\Program Files\DualLoginCP\uninstall_winpe.bat`).
   Script sẽ tự động dò ổ Windows, xóa `DualLoginCP.dll`, nạp offline hive `SOFTWARE`, xóa toàn bộ khóa Provider / Filter / CLSID / `DualLoginCP`, rồi gỡ nạp hive an toàn.
4. Khởi động lại máy — màn hình đăng nhập mặc định của Windows sẽ hoạt động trở lại ngay lập tức.

---

## Bảo mật & Giấy phép
- Chi tiết mô hình mã hóa 3 lớp (`PBKDF2 + AES-256-GCM + TPM 2.0 + DPAPI + ACL`), cơ chế chống brute-force / Reboot Lock và cách báo cáo lỗ hổng: xem [SECURITY.md](SECURITY.md).
- Lịch sử phiên bản: xem [CHANGELOG.md](CHANGELOG.md).
- Giấy phép: [MIT License](LICENSE).
