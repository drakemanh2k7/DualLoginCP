<div align="center">

<img src="docs/logo.png" alt="DualLoginCP Logo" width="112" />

# DualLoginCP

**Dual-Account Single-Password Windows Credential Provider cho Windows 10 & Windows 11 (x64)**

Một ô nhập mật khẩu duy nhất trên màn hình đăng nhập (`LogonUI`). Điều hướng mượt mà vào 1 trong 2 tài khoản Windows độc lập (Local hoặc Microsoft Account) bằng **Quick PIN tự động đăng nhập** hoặc **mật khẩu Windows đầy đủ** — **0% dữ liệu cá nhân trong DLL**, **100% offline**, giữ nguyên **UAC** và có sẵn gói cứu hộ **WinPE + BitLocker**.

<p>
  <strong>🌐 Ngôn ngữ:</strong>
  <a href="README.md">English</a> &nbsp;|&nbsp;
  <b>Tiếng Việt</b>
</p>

<p>
  <a href="https://github.com/drakemanh2k7/DualLoginCP/releases"><img src="https://img.shields.io/github/v/tag/drakemanh2k7/DualLoginCP?sort=semver&label=release&style=flat-square&color=2563eb" alt="Latest Release" /></a>
  <a href="https://github.com/drakemanh2k7/DualLoginCP/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/drakemanh2k7/DualLoginCP/build.yml?style=flat-square&label=GitHub%20Actions%20Build" alt="CI Build" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-0ea5e9?style=flat-square" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/network-100%25%20Offline-16a34a?style=flat-square" alt="100% Offline" />
  <a href="#minh-bạch-biên-dịch--chứng-thực-build-provenance"><img src="https://img.shields.io/badge/provenance-GitHub%20Attestations-6366f1?style=flat-square" alt="GitHub Artifact Attestations" /></a>
</p>

</div>

---

<p align="center">
  <img src="docs/demo.gif" alt="DualLoginCP Live Demo" width="100%" />
</p>

<p align="center">
  <a href="https://youtu.be/Dk0s8TAKQT8">
    <img src="https://img.shields.io/badge/YouTube-Xem%20video%20Demo%20%26%20H%C6%B0%E1%BB%9Bng%20d%E1%BA%ABn%20c%C3%A0i%20%C4%91%E1%BA%B7t%20Windows%2011%20(1%3A41)-FF0000?style=for-the-badge&logo=youtube&logoColor=white" alt="Xem video Demo & Hướng dẫn cài đặt chi tiết trên Windows 11 (1:41)" />
  </a>
</p>

<p align="center">
  <img src="docs/banner-preview.png" alt="Tổng quan màn hình đăng nhập 1 ô duy nhất của DualLoginCP" width="100%" />
</p>

---

## Tính năng nổi bật & Cam kết an toàn

DualLoginCP thay thế danh sách tài khoản ở góc dưới trái màn hình đăng nhập (`LogonUI`) bằng **một ô nhập duy nhất** cho cả `CPUS_LOGON` và `CPUS_UNLOCK_WORKSTATION`:

- **Quick PIN tự động đăng nhập ngay (không cần nhấn Enter):** Gõ **Quick PIN** của tài khoản 1 hoặc tài khoản 2 để đăng nhập tức thì vào đúng không gian làm việc. Mật khẩu thật chỉ được giải mã tạm trong RAM từ kho 3 lớp (`PBKDF2-HMAC-SHA256 + AES-256-GCM + TPM 2.0 + DPAPI`) và xóa sạch bằng `SecureZeroMemory`.
- **Hỗ trợ mật khẩu Windows đầy đủ (Local & Microsoft Account):** Gõ mật khẩu Windows đầy đủ của bất kỳ tài khoản nào trong 2 tài khoản rồi nhấn **Enter** để đăng nhập trực tiếp qua Windows LSA (hỗ trợ cả tài khoản **Local** `.` và **Microsoft Account** `MicrosoftAccount`).
- **0% dữ liệu cá nhân trong `DualLoginCP.dll`:** File DLL hoàn toàn dùng chung. Toàn bộ cấu hình tài khoản, mã băm SHA-256 và kho PIN được lưu trong `HKLM\SOFTWARE\DualLoginCP` với quyền ACL nghiêm ngặt chỉ dành cho `SYSTEM` và `Administrators`.
- **4 trụ cột minh bạch & an toàn:**
  - **100% Mã nguồn mở & Build kiểm chứng mật mã trên GitHub Actions:** Đính kèm **GitHub Artifact Attestations (SLSA Build Provenance)** và `SHA256SUMS.txt` để đối chiếu toàn vẹn.
  - **100% Offline, không telemetry:** Không kết nối mạng, không thu thập hay gửi bất kỳ dữ liệu nào ra ngoài.
  - **An toàn tuyệt đối với UAC & chống khóa máy:** Bộ lọc `ICredentialProviderFilter` **không bao giờ lọc `CPUS_CREDUI`** (hộp thoại UAC giữ nguyên) và **tự động pass-through** về màn hình đăng nhập gốc nếu Registry chưa có slot hợp lệ.
  - **Gói cứu hộ ngoại tuyến sẵn sàng:** Đóng gói sẵn `DualLoginCP-WinPE-Rescue` (`uninstall_winpe.bat`) kèm hướng dẫn mở khóa **BitLocker**.

---

## Kiến trúc xác thực & Kho mã hóa 3 lớp

<p align="center">
  <img src="docs/architecture.png" alt="Kiến trúc xác thực và kho mã hóa 3 lớp của DualLoginCP" width="100%" />
</p>

- **Bảo vệ 3 lớp chiều sâu:** `PBKDF2-HMAC-SHA256` (150.000 vòng, salt 128-bit ngẫu nhiên) → `AES-256-GCM` → `TPM 2.0` 2048-bit RSA-OAEP-SHA256 (`MS_PLATFORM_CRYPTO_PROVIDER`, tự fallback rõ ràng sang DPAPI nếu máy không có TPM) → `DPAPI` cấp máy + DACL chỉ cấp quyền `SYSTEM` & `Administrators`.
- **Chống dò mật khẩu & Reboot Lock:** Bộ đếm sai dùng chung (`2s → 5s → 15s → 60s`), tự khóa Quick PIN ở lần sai thứ 5 cho đến khi đăng nhập thành công bằng mật khẩu đầy đủ; khóa volatile `HKLM\SOFTWARE\DualLoginCP\BootSession` khóa Quick PIN ngay ở lần boot sau nếu máy khởi động lại khi đang trong trạng thái sai/backoff.
- **Reset trễ chuẩn LSA:** Chỉ xóa trạng thái khóa bên trong `ReportResult` khi Windows LSA xác nhận `STATUS_SUCCESS`.

Chi tiết mô hình bảo mật xem thêm tại [SECURITY.md](SECURITY.md).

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

1. Tải `DualLoginCP-Setup-v1.0.1-x64.exe`, `DualLoginCP-WinPE-Rescue-v1.0.1.zip` và `SHA256SUMS.txt` tại trang [**Releases**](https://github.com/drakemanh2k7/DualLoginCP/releases).
2. Kiểm tra tính toàn vẹn file (xem mục SmartScreen & `Get-FileHash` bên dưới).
3. Chạy `DualLoginCP-Setup-v1.0.1-x64.exe` bằng quyền **Administrator**:
   - Chọn ngôn ngữ cài đặt (**English** mặc định hoặc **Tiếng Việt**).
   - Chọn **1 trong 3 chế độ đồng bộ** (`Hybrid` được chọn mặc định).
   - Trình cài đặt sẽ copy `DualLoginCP.dll` vào `System32`, cài `DualLoginPinTool.exe` & các script vào `C:\Program Files\DualLoginCP\`, đăng ký Registry và tạo shortcut Start Menu.
   - Cuối quá trình cài đặt, cửa sổ cấu hình ban đầu cho 2 tài khoản & Quick PIN sẽ tự động mở.
4. **Kiểm tra sức khỏe trước khi khởi động lại (khuyên dùng):** Mở **Start Menu → `DualLoginCP - Health Check (Doctor)`** (hoặc chạy `powershell -ExecutionPolicy Bypass -File "C:\Program Files\DualLoginCP\dual-login-doctor.ps1"` bằng quyền Administrator) để kiểm tra chỉ đọc DLL, Registry, TPM 2.0, BitLocker và Microsoft Account trước khi restart.
5. **Cập nhật mật khẩu hoặc đổi Quick PIN về sau:** mở **Start Menu → `DualLoginCP - Update Password & PIN`** (`update-credentials.ps1`, hỗ trợ `-Lang en|vi`).

### Nếu dùng tài khoản Microsoft (MSA) trên Windows 11
Bắt buộc vào **Settings → Accounts → Sign-in options** và **TẮT** mục:
> *"For improved security, only allow Windows Hello sign-in for Microsoft accounts on this device"*

---

## Cảnh báo Windows SmartScreen ("Unknown publisher") & Xác minh toàn vẹn tệp

Vì đây là dự án mã nguồn mở độc lập phát hành trực tiếp từ GitHub Actions (chưa mua chứng chỉ Authenticode Code Signing thương mại), Windows SmartScreen có thể hiển thị cảnh báo **"Windows protected your PC — Unknown publisher"** khi chạy lần đầu.

Để xác minh bộ cài là nguyên bản, chưa bị chỉnh sửa:
1. **Đối chiếu mã băm `SHA256SUMS.txt`:** Mở PowerShell tại thư mục chứa file đã tải và chạy:
   ```powershell
   Get-FileHash .\DualLoginCP-Setup-v1.0.1-x64.exe -Algorithm SHA256
   Get-FileHash .\DualLoginCP-WinPE-Rescue-v1.0.1.zip -Algorithm SHA256
   ```
   Đối chiếu chuỗi `Hash` nhận được với tệp **`SHA256SUMS.txt`** đi kèm trong cùng bản Release.
2. **Xác minh chứng thực nguồn gốc biên dịch SLSA (GitHub CLI — từ `v1.0.1` trở đi):**
   ```powershell
   gh attestation verify .\DualLoginCP-Setup-v1.0.1-x64.exe --owner drakemanh2k7
   ```
   Lệnh này dùng chữ ký OIDC của GitHub để chứng minh mật mã rằng tệp cài đặt được biên dịch nguyên bản trên GitHub Actions trực tiếp từ mã nguồn công khai của repo này.
3. Khi đã xác minh khớp 100% (hoặc tự biên dịch từ mã nguồn theo hướng dẫn bên dưới), nhấn **More info → Run anyway** trên hộp thoại SmartScreen để tiếp tục cài đặt.

---

## Minh bạch biên dịch & Chứng thực Build Provenance

- **Chỉ phát hành từ GitHub Actions công khai:** Toàn bộ tệp phát hành (`.exe`, `.zip`) chỉ được biên dịch tự động trên **GitHub Actions** ([`.github/workflows/build.yml`](.github/workflows/build.yml)) từ mã nguồn công khai tại `https://github.com/drakemanh2k7/DualLoginCP`. Không phát hành tệp biên dịch cục bộ từ máy cá nhân.
- **GitHub Artifact Attestations (SLSA Build Provenance):** Quy trình CI tự động sinh chứng thực nguồn gốc biên dịch (`actions/attest-build-provenance@v4`) cho tệp cài đặt và gói cứu hộ song song với `SHA256SUMS.txt`.
- **Gửi duyệt Microsoft Defender SmartScreen:** Bộ cài chính thức được gửi trực tiếp tới cổng **Microsoft Security Intelligence (`wdsi/filesubmission`)** dành cho nhà phát triển để giảm cảnh báo nhầm từ SmartScreen.
- **Trạng thái Code Signing:** Dự án hiện phát hành chưa có chứng chỉ Authenticode thương mại và dự định nộp lại **SignPath Foundation** khi đạt đủ tiêu chí cộng đồng; hiện tại người dùng có thể xác minh bộ cài qua `SHA256SUMS.txt`, GitHub Artifact Attestations hoặc tự build từ mã nguồn.
- **Chính sách quyền riêng tư (Privacy Policy):** DualLoginCP hoạt động hoàn toàn ngoại tuyến (**100% offline**) trên máy tính cục bộ. Phần mềm **không thu thập, không lưu trữ từ xa và không gửi bất kỳ dữ liệu người dùng, thông tin đăng nhập hay telemetry nào** ra bên ngoài.

---

## Checklist BẮT BUỘC trước khi khởi động lại máy

Trước khi restart máy lần đầu sau khi cài DualLoginCP, hãy kiểm tra đủ 4 mục sau:
1. **Sao lưu BitLocker Recovery Key (48 số)** ra ngoài máy (giấy, điện thoại, hoặc tài khoản Microsoft) nếu máy có bật BitLocker / Device Encryption.
2. **Ghi nhớ / lưu mật khẩu đầy đủ** của cả 2 tài khoản Windows.
3. **Chép sẵn `uninstall_winpe.bat`** (từ `C:\Program Files\DualLoginCP\` hoặc gói `DualLoginCP-WinPE-Rescue-v1.0.1.zip`) ra USB cứu hộ.
4. **Chạy Health Check & kiểm tra UAC:** mở **Start Menu → `DualLoginCP - Health Check (Doctor)`** và mở thử `cmd` → **Run as administrator** để xác nhận hộp thoại UAC hiển thị bình thường trước khi khởi động lại.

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
1. Khởi động vào **WinRE** (*Nhấn giữ Shift khi bấm Restart → Troubleshoot → Advanced options → Command Prompt*) hoặc USB **WinPE**.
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

## Bảo mật, Nhật ký phiên bản & Giấy phép

- **Chính sách bảo mật & mô hình mã hóa:** [SECURITY.md](SECURITY.md)
- **Lịch sử phiên bản:** [CHANGELOG.md](CHANGELOG.md)
- **Giấy phép:** [MIT License](LICENSE)
