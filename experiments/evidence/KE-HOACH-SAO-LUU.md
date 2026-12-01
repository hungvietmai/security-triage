# Kế hoạch sao lưu bằng chứng (v1, 01/12/2026)

Hiện mọi gói v1 nằm ở `D:\st-evidence\v1\`, cùng ổ với bản gốc `D:\security-triage\artifacts\`. Hỏng ổ D: hoặc mất máy là
mất cả bản gốc lẫn bản đóng gói. Việc cần làm là chép các gói sang một thiết bị hoặc một nơi độc lập, kiểm lại sau khi
chép, và làm mới định kỳ.

Ngày 01/12/2026 chủ đề án quyết định chép sang **một thiết bị lưu trữ vật lý độc lập** do chính chủ đề án cung cấp và tự
thao tác (mục 5 và 6). Tác tử bảo quản không chuyển gì ra khỏi máy. **Cho tới khi bản chép trên thiết bị được kiểm xong,
chưa có bản độc lập nào.**

## 1. Chép gì, theo thứ tự ưu tiên

Số liệu lấy từ `packages.tsv`. Dung lượng là kích thước tệp zip.

| Ưu tiên | Nhóm gói | Số gói | Dung lượng zip | Vì sao |
|---|---|---|---|---|
| 0 | Thư mục `experiments/evidence/` (một commit riêng do controller làm, chưa push) và bộ kê khai riêng `D:\st-vault\evidence-private\v1\` (luôn ở phần được mã hóa) | — | 5,4 MiB + 23 KiB | Mã băm neo mọi gói; thiếu nó thì không kiểm được bản chép. Bộ riêng giữ kê khai chi tiết của bốn thư mục đánh giá dành riêng |
| 1 | Toàn bộ lớp A (`A\A--*.zip`), kể cả `A--owner-verification--p01`, `A--worktree-*`, `A--repo-local--*`, `A--superpowers-sdd--*` | 92 | 0,78 GiB | Giao thức, nhãn, bộ chấm, kết quả, khóa: không tái sinh được |
| 2 | Toàn bộ lớp M (`M\M--*.zip`) | 28 | 0,01 GiB | Mã đã đo; nhiều tệp không còn ở đâu khác, ví dụ 4 tệp CWE-1471 chỉ còn là đối tượng Git có thể bị `git gc` xóa |
| 3 | Toàn bộ lớp B (`B\B--*.zip`) | 64 | 2,08 GiB | Đầu ra quét của tập giữ lại; quy tắc dự án cấm quét lại |
| 4 | Lớp C không có bản ghi tải lại (xem `c-sources.tsv`, cột `record` = `none`): phần lớn trong `C--cwe22js-eval--*`, `C--cwe918-eval--*`, `C--cwe79-eval--*`, `C--cwe89-r1--*`, `C--cwe22-completion--*`, `C--cwe1471-eval--*` | trong 45 gói C | khoảng 6,7 GiB dữ liệu gốc (thêm 1,1 GiB `C--st-audit-*--f01`, bản sao dữ liệu của các tác tử khác) | Mã bên thứ ba đã giải nén hoặc đã vá, không có mã băm archive để tải lại |
| 5 | Lớp E (image container đã lưu, `E\E--*.zip`; mọi phần của cùng một tiền tố phải đi cùng nhau) | 18 | 23,88 GiB (50 image; bộ `lock-pinned` 9,5 GiB là ưu tiên trong lớp này) | Môi trường chạy đã đo; image chỉ có cục bộ, không có trong registry nào |
| 6 | Phần lớp C còn lại (có SHA-256 archive, commit hoặc URL remote) | | khoảng 20,1 GiB dữ liệu gốc | Về nguyên tắc tải lại được. Lưu ý: tarball `codeload.github.com` không được cam kết ổn định từng byte; bản clone một phần thay đổi theo thời gian |

Cả bộ v1 gồm 247 gói, 52,6 GiB zip: lớp A, B, C, M khoảng 28,8 GiB; lớp E 23,9 GiB. Gói C hiện chưa tách theo bản ghi: gói
nào có phần thuộc ưu tiên 4 thì phải chép cả gói.

Chép cả các tệp đi kèm:

- `<gói>.zip.sha256` cạnh mỗi gói;
- `D:\st-evidence\v1\INDEX.tsv` và `INDEX.tsv.sha256`.

Với thiết bị vật lý, chép **toàn bộ** `D:\st-evidence\v1\` (mục 6). Thứ tự ưu tiên ở trên dùng khi dung lượng không đủ.

## 2. Kiểm lại sau khi chép

Trên Windows, từ thư mục gốc của kho (cần Python 3.12, chỉ dùng thư viện chuẩn). `X:` là ổ của nơi lưu:

```
python experiments/evidence/verify_evidence.py packages X:\st-evidence\v1
```

Kết quả phải là `N packages listed, 0 missing or mismatched`, với N bằng số dòng của `packages.tsv`.

Trên Linux, trong thư mục chứa các gói:

```
for f in */*.zip.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done
```

Sau đó so cột `zip_sha256` của `experiments/evidence/packages.tsv` với các tệp `.sha256` vừa kiểm: tệp `.sha256` chép cùng
gói nên không đủ để làm mốc.

Mỗi lần làm mới, hoặc ít nhất mỗi tháng, chạy thử khôi phục một phần trên nơi lưu:

```
python experiments/evidence/verify_evidence.py extract <gói.zip> <thư mục trống>
python experiments/evidence/verify_evidence.py restored <thư mục trống>
```

Nên chọn một gói A, một gói B và một gói M. Lệnh thứ hai phải báo `0 problems`. Với gói của bốn thư mục đánh giá dành
riêng, thêm `--private <bộ kê khai riêng>` để đối chiếu cả kê khai chi tiết.

## 3. Làm mới bao lâu một lần

- Sau mỗi vòng đo mới, mỗi lần đóng băng mới, và khi một thư mục đang ghi kết thúc. Lần gần nhất gồm H8,
  `comparator-audit-2026-12`, `tool-survey-2026-12`, `post-h7-improvement`, `incident-review-2026-12`,
  `data-catalogue-2026-12` và worktree `-py78`.
- Cách làm mới: tạo phiên bản mới `D:\st-evidence\v2\` theo cùng cách và commit bộ mã băm mới. Không ghi đè `v1`.
- Cho đến ngày bảo vệ: ít nhất mỗi tuần một lần, và ngay trước khi nộp.

## 4. Còn chưa được bảo vệ cho tới khi chép xong

- Mọi gói v1 và bộ kê khai riêng: cùng ổ D: với bản gốc.
- Commit chứa `experiments/evidence/`: theo quyết định, chưa push.
- Những thứ không đóng gói:
  - 12 volume Docker (khoảng 28,9 GB, gồm CSDL PostgreSQL và kho SeaweedFS của các stack đo);
  - CSDL CodeQL (lớp D, 13,86 GiB; đánh giá và khuyến nghị ở `TONG-QUAN.md` mục 10);
  - `D:\st-clean`;
  - `D:\st-audit\repro`;
  - `.kilo/`.
- 12 mục mã đã đo không còn bản nào có đúng mã băm (`measured-code-missing.tsv`). Sao lưu không cứu được những mục này.
- Thay đổi xảy ra sau lượt bổ sung lúc 16:16 ở các thư mục đang ghi.
- 59 image dự án mà không vòng nào nêu (không lưu).

## 5. Quyết định của chủ đề án (01/12/2026) và câu hỏi còn mở

**Đã quyết định:**

1. Bản độc lập đặt trên **một thiết bị lưu trữ vật lý** do chủ đề án cung cấp và tự thao tác. Cách làm theo từng bước ở
   mục 6.
2. Mã băm được kiểm trên chính bản chép. Dữ liệu có thông tin cá nhân được mã hóa. Phép thử khôi phục được chạy **từ thiết
   bị**.
3. Việc bảo quản **không** được tuyên bố là hoàn tất: 12 mục mã đã đo không khôi phục được, và CSDL CodeQL chưa đóng gói.
4. Được phép **một commit riêng** chứa các tệp kê khai trong `experiments/evidence/`, sau khi đã kiểm nội dung. Controller
   làm commit này; không push.
   - Không commit: các gói lớn, dữ liệu cá nhân, khóa giải ẩn danh, dữ liệu đánh giá dành riêng, và mọi thứ ngoài phạm
     vi.
   - Kê khai chi tiết của bốn thư mục đánh giá dành riêng nằm ở `D:\st-vault\evidence-private\v1\`. Git chỉ giữ mã băm tổng
     của bộ này (`private-manifests.sha256`).

**Còn mở:**

1. **Mã bên thứ ba (lớp C)** có được lưu trên thiết bị không, xét giấy phép? Theo `c-sources.tsv`:
   - 1 057 gốc MIT, 342 Apache-2.0, 107 GPL, 63 AGPL-3.0, 40 LGPL;
   - 3 497 gốc chưa thấy giấy phép (archive và pack git chưa được mở ra kiểm).

   Lưu nội bộ để nghiên cứu thường được chấp nhận; chia sẻ ra ngoài thì phải kiểm từng giấy phép.
2. **Image container:** chép cả 50 image (23,9 GiB zip) hay chỉ bộ `lock-pinned` (20 image, 9,5 GiB)? Image là cách duy nhất
   có lại đúng môi trường đã đo, và không có trong registry nào.
3. **Volume Docker** có cần xuất ra không? Quy tắc của đợt bảo quản này không cho đọc volume.
4. **CSDL CodeQL:** giữ tất cả, giữ một tập con, hay không giữ? Khuyến nghị ở `TONG-QUAN.md` mục 10. Nếu giữ thì cần một
   lượt đóng gói mới.
5. Có cần thêm vào kho một lệnh, hoặc một bước CI, kiểm `experiments/evidence/packages.tsv` định kỳ trên nơi lưu không?

## 6. Chép sang thiết bị vật lý: hướng dẫn từng bước cho chủ đề án

Các lệnh dưới đây chạy trong PowerShell, trên máy này (Windows 11 Pro), từ thư mục gốc của kho `D:\security-triage`.
`X:` là ký tự ổ mà Windows gán cho thiết bị. Thay `X:` bằng ký tự thật; không dùng `C:` hay `D:`.

### 6.1. Chọn thiết bị

| Mục | Yêu cầu |
|---|---|
| Dung lượng v1 | 56,5 GB (52,6 GiB) cho 496 tệp của `D:\st-evidence\v1\`, cộng 0,1 GB cho bộ kê khai riêng và nhật ký |
| Dung lượng nên có | **Tối thiểu 256 GB, nên dùng 500 GB–1 TB.** Như vậy còn chỗ cho v2 mà không phải xóa v1, và cho CSDL CodeQL nếu chủ đề án quyết định giữ (13,86 GiB dữ liệu gốc) |
| Hệ tệp | **NTFS** (khuyến nghị) hoặc exFAT. Không dùng FAT32: tệp lớn nhất hiện là 3 755 610 851 byte (3,5 GiB), sát giới hạn 4 GiB của FAT32 |
| Loại | Ổ SSD hoặc HDD gắn ngoài qua USB. Nên dán nhãn vật lý, ví dụ `ST-EVIDENCE-1` |

Định dạng ổ (nếu ổ mới): File Explorer → chuột phải vào ổ → **Format** → File system **NTFS**, Volume label
`ST-EVIDENCE-1` → **Start**. Việc này xóa mọi dữ liệu đang có trên thiết bị.

### 6.2. Mã hóa cả thiết bị (khuyến nghị): BitLocker To Go

Windows 11 Pro có sẵn BitLocker; không cần cài thêm gì.

1. Cắm thiết bị. File Explorer → chuột phải vào ổ `X:` → **Turn on BitLocker** (hoặc Control Panel → BitLocker Drive
   Encryption).
2. Chọn **Use a password to unlock the drive**, đặt một mật khẩu dài (ít nhất 20 ký tự) và chỉ chủ đề án biết.
3. Ở bước sao lưu khóa khôi phục (recovery key), chọn **Print the recovery key** hoặc **Save to a file** trên một USB khác.
4. Với ổ mới, trống, chọn **Encrypt used disk space only**; với ổ đã dùng, chọn **Encrypt entire drive**. Chọn
   **Compatible mode**, để mở được trên các máy Windows khác.
5. Bấm **Start encrypting**. Chờ đến khi báo xong rồi mới chép dữ liệu.

**Quyền quản trị.** Theo tài liệu BitLocker của Microsoft, người dùng thường bật được BitLocker cho ổ *gắn rời* (removable
data drive). Nhiều ổ cứng gắn ngoài lại được Windows coi là ổ *cố định* (fixed data drive); khi đó cần quyền Administrator.
Nếu Windows hỏi mật khẩu quản trị thì đó là trường hợp này.

**Phải giữ:**

- mật khẩu mở khóa;
- **khóa khôi phục** (48 chữ số). Mất cả hai là mất dữ liệu trên thiết bị.

**Không lưu khóa khôi phục ở các chỗ sau:**

- trên chính thiết bị;
- trong `D:\st-evidence\`, `D:\st-vault\` hay bất kỳ thư mục nào của kho `D:\security-triage`;
- trong Git;
- trong e-mail, tin nhắn hay công cụ AI;
- trong dịch vụ đám mây, trừ khi chủ đề án chủ động chọn như vậy.

Nên in ra giấy, hoặc lưu trên một USB riêng, và cất **ở nơi khác** với nơi cất thiết bị.

BitLocker To Go mở được trên Windows, kể cả bản Home. Trên Linux cần công cụ riêng (ví dụ `dislocker`).

**Cách thay thế: chỉ mã hóa các gói có dữ liệu cá nhân.** Không khuyến nghị, vì:

- việc quét chỉ đọc tệp văn bản, không mở archive, pack git và image, nên danh sách dưới đây có thể chưa đủ;
- e-mail của bên thứ ba có trong 80 gói A và B (loại `email-address` của `findings-summary.tsv`).

Nếu vẫn chọn cách này, phải mã hóa ít nhất:

- bộ kê khai riêng `D:\st-vault\evidence-private\v1\`;
- `A--owner-verification--p01` (phiếu xác minh của chủ đề án);
- 29 gói có phát hiện về chủ đề án trong `findings-summary.tsv`:

| Gói | Loại phát hiện |
|---|---|
| `A--audit-2026-12-01--p01` | `owner-home-path` |
| `A--cwe22-completion--p01`, `A--cwe78-heldout2--p01`, `A--cwe78-heldout3--p01`, `A--cwe78-js-eval--p01`, `A--cwe78-js-flow--p01`, `A--cwe78-js-h5--p01`, `A--cwe78-js-h8--p01`, `A--cwe78-py-h6--p01`, `A--cwe78-py-h7--p01`, `A--cwe78-redesign--p01`, `A--cwe79-eval--p01`, `A--cwe918-eval--p01`, `A--superpowers-sdd--p01`, `B--cwe78-py-h7--p01`, `B--cwe78-py-h7--p02`, `C--multi-cwe-p2b--p01` | `owner-login` |
| `A--cwe22js-eval--p01`, `A--incident-review-2026-12--f01`, `A--incident-review-2026-12--f02`, `A--py-families--p01` | `owner-login`, `student-number` |
| `A--repo-local--f02` | `student-number` |
| `A--cwe78-py-eval--p01`, `C--cwe78-heldout2--p01`, `C--cwe78-heldout3--p01`, `C--cwe78-py-eval--p01`, `C--cwe89-modes--p01`, `C--cwe89-repo-eval--p01`, `C--cwe918-mcp-eval--p01` | `owner-email`, `owner-login` |

Công cụ cho cách này là 7-Zip, với định dạng 7z, AES-256 và tùy chọn mã hóa cả tên tệp. 7-Zip là phần mềm phải cài
thêm, thường cần quyền quản trị. Sau khi giải mã, phải kiểm lại mã băm của gói zip bên trong.

### 6.3. Chép, có nhật ký

```
New-Item -ItemType Directory X:\st-evidence\logs
robocopy D:\st-evidence\v1 X:\st-evidence\v1 /E /COPY:DAT /DCOPY:DAT /R:2 /W:5 /NP /TEE /LOG:X:\st-evidence\logs\copy-v1-YYYYMMDD.txt
robocopy D:\st-vault\evidence-private\v1 X:\st-evidence\private\v1 /E /COPY:DAT /R:2 /W:5 /NP /TEE /LOG+:X:\st-evidence\logs\copy-v1-YYYYMMDD.txt
robocopy D:\security-triage\experiments\evidence X:\st-evidence\v1-git-manifests /E /COPY:DAT /R:2 /W:5 /NP /TEE /LOG+:X:\st-evidence\logs\copy-v1-YYYYMMDD.txt
```

- `YYYYMMDD` là ngày chép.
- Mã thoát của robocopy từ 0 đến 7 là thành công; từ 8 trở lên là lỗi. Bảng tổng ở cuối nhật ký phải có `FAILED` bằng 0.
- Bản chép `v1-git-manifests` chỉ để tiện tra. Mốc để kiểm vẫn là bản trong Git.

### 6.4. Kiểm trên thiết bị, theo `packages.tsv` trong Git

Không kiểm theo các tệp `.sha256` chép cùng gói: nếu cả gói lẫn tệp đó cùng hỏng thì phép kiểm vẫn "đạt".

```
$PY = 'D:\security-triage\backend\.venv\Scripts\python.exe'
& $PY -I -B experiments\evidence\verify_evidence.py packages X:\st-evidence\v1 | Tee-Object X:\st-evidence\logs\verify-v1-YYYYMMDD.txt
& $PY -I -B experiments\evidence\verify_evidence.py private X:\st-evidence\private\v1 | Tee-Object -Append X:\st-evidence\logs\verify-v1-YYYYMMDD.txt
```

Phải thấy:

- `247 packages listed, 0 missing or mismatched`;
- `private bundle OK: 7 files`.

Chạy trên Python nào cũng được, chỉ cần có thư viện chuẩn.

### 6.5. Thử khôi phục từ thiết bị sang một ổ khác

Đích là một thư mục trống trên một ổ **không phải** thiết bị và **không phải** D:, ví dụ `C:\st-restore-device-YYYYMMDD`
(C: hiện còn khoảng 111 GB trống; mẫu dưới đây cần chưa tới 1 GB). Giải nén bốn gói:

- `A--cwe78-py-h7--p01` (lớp A; chứa kết quả, khóa kết quả, nhãn và khóa nhãn của H7; 3 321 tệp);
- `B--cwe78-js-heldout--p01` (lớp B; 2 163 tệp);
- `M--cwe78-py-h7--p01` (lớp M; 2 000 tệp);
- tùy chọn: `A--cwe78-js-h8--p01`, một gói của thư mục dành riêng (16 tệp), để thử tùy chọn `--private`. Thử khôi phục chỉ
  băm tệp, không dùng nội dung.

```
$R = 'C:\st-restore-device-YYYYMMDD'
foreach ($p in 'A\A--cwe78-py-h7--p01','B\B--cwe78-js-heldout--p01','M\M--cwe78-py-h7--p01') {
  & $PY -I -B experiments\evidence\verify_evidence.py extract "X:\st-evidence\v1\$p.zip" $R
}
& $PY -I -B experiments\evidence\verify_evidence.py restored $R
```

Phải thấy `7484 files checked, 0 problems` (3 321 + 2 163 + 2 000).

Nếu thêm gói dành riêng, giải nén nó vào cùng `$R`, rồi chạy lại lệnh `restored` với `--private X:\st-evidence\private\v1`.
Lệnh kiểm mã băm tổng của bộ riêng trước, rồi mới đối chiếu từng tệp. Không có `--private`, lệnh vẫn kiểm từng tệp theo kê
khai bên trong gói và ghi một dòng `NOTE` nói rằng kê khai chi tiết là riêng.

Kiểm kết quả H7 so với khóa kết quả, và khóa nhãn. Lưu ý: `RESULT.sha256` ghi đường dẫn tuyệt đối trên ổ D:, nên **chỉ so
giá trị băm**, không dùng `sha256sum -c` với tệp này.

```
$m = Join-Path $R 'artifacts\cwe78-py-h7\measure'
$want = ((Get-Content "$m\RESULT.sha256" -TotalCount 1) -split '\s+')[0]
$got = (Get-FileHash "$m\RESULT.json" -Algorithm SHA256).Hash.ToLower()
if ($want -eq $got) { 'RESULT OK' } else { 'RESULT MISMATCH' }
Get-Content "$m\LABELS.sha256" | Where-Object { $_.Trim() } | ForEach-Object {
  $parts = $_ -split '\s+', 2; $p = $parts[1].TrimStart('*')
  $h = (Get-FileHash (Join-Path $m $p) -Algorithm SHA256).Hash.ToLower()
  if ($h -eq $parts[0]) { "OK $p" } else { "MISMATCH $p" }
}
```

Phải thấy `RESULT OK` và 3 dòng `OK`.

Ngày 01/12/2026, toàn bộ các lệnh của mục này đã được chạy thử, với nguồn `D:\st-evidence\v1` thay cho thiết bị và đích là
một thư mục trên C:. Kết quả:

- 7 484 tệp, 0 lỗi;
- `RESULT OK`, nhãn 3/3;
- khi thêm gói dành riêng: một dòng `NOTE` lúc chạy không có `--private`, và 0 lỗi lúc chạy có `--private`.

**Không chạy bộ chấm H7** (`measure\score.py`) hay bất kỳ script nào của H7: vòng này không bao giờ được chấm lại.

Xong thì có thể xóa thư mục `$R`. Đó là bản nháp khôi phục, không phải bản lưu.

### 6.6. Ghi lại kết quả

Thêm một dòng vào bảng "2. Kết quả đã ghi nhận" của `docs/validation.md` (tài liệu sống của kho, controller commit sau):

| Ngày | Commit | Môi trường | Kết quả | Nguồn |
|---|---|---|---|---|
| ngày chép | commit chứa `experiments/evidence/` | nhãn thiết bị (ví dụ `ST-EVIDENCE-1`), dung lượng, hệ tệp, BitLocker bật hay không | số gói chép được; kết quả `packages` (247/247, số lệch); `private bundle OK`; số tệp khôi phục và số lỗi; `RESULT OK`; nhãn 3/3; mọi chỗ lệch | `X:\st-evidence\logs\` và bản chép của nhật ký ở `artifacts/evidence-preservation-2026-12/logs/` |

Không ghi mật khẩu hay khóa khôi phục ở bất kỳ đâu trong kho.

### 6.7. Tháo thiết bị và cất giữ

1. Đóng mọi cửa sổ đang mở trên `X:`.
2. File Explorer → chuột phải vào ổ → **Eject** (hoặc biểu tượng "Safely Remove Hardware" ở khay hệ thống). Chỉ rút cáp
   khi Windows báo an toàn. Khi rút ra, BitLocker tự khóa ổ.
3. Cất thiết bị **ở nơi khác với máy tính**, ví dụ ở nhà nếu máy ở cơ quan hoặc ngược lại. Nơi cất khô, mát, tránh va
   đập và nam châm.
4. Không cất thiết bị chung chỗ với bản in khóa khôi phục.
5. Mỗi 6–12 tháng cắm lại và chạy mục 6.4 để chắc ổ vẫn đọc được.

### 6.8. Làm mới thành v2, không ghi đè v1

1. Một lượt bảo quản mới tạo `D:\st-evidence\v2\`, bộ kê khai riêng `D:\st-vault\evidence-private\v2\` (nếu cần), và bộ
   mã băm mới trong Git.
2. Chép sang `X:\st-evidence\v2\` bằng các lệnh ở mục 6.3, thay `v1` bằng `v2`.
3. Không xóa, không ghi đè `X:\st-evidence\v1\`. Nếu thiết bị hết chỗ, dùng thêm một thiết bị mới thay vì xóa v1.
4. Kiểm v2 theo mục 6.4 và 6.5, rồi ghi một dòng mới theo mục 6.6.
