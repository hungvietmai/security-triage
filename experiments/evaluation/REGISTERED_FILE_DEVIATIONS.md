# Sai lệch đã ghi nhận của tệp pipeline đã đăng ký

Ngày lập: 2026-12-15. Bản ghi máy đọc: [REGISTERED_FILE_DEVIATIONS.json](REGISTERED_FILE_DEVIATIONS.json);
phép kiểm dùng nó: [registered_deviations.py](registered_deviations.py). Các hồ sơ đăng ký
(`PREREGISTRATION.json`), mã băm đã đăng ký, dữ liệu và kết quả thực nghiệm gốc giữ nguyên. Bản ghi này không
sửa khóa nào, không đổi `minimal-v0.2` và không cập nhật số liệu nào của đề án.

## 1. Sai lệch

| Tệp | SHA-256 đã đăng ký | SHA-256 hiện tại |
|---|---|---|
| `backend/app/triage/reconcile.py` | `3cef7d864901c6e1e871ca5c3262ed172cdfd6e02b05f26900bac334935c5ac2` | `05a6dbe1c66338b6a730ddd82f793c3e174ef02ffcd00024eb450a6c95853555` |

- Bốn hồ sơ đăng ký băm tệp này với giá trị trên: `independent-secbench`, `independent-python`,
  `independent-labeled`, `independent-filter` (cùng commit đăng ký `c0e00a9`, 2026-11-15). Byte đã đăng ký là
  của commit `9763e9f` (2026-10-08).
- Chỉ một commit đổi tệp sau khi đăng ký: `ebb9f21` (2026-12-02), có trong tag `defence-2026-12-02`.
  - Ở `reconcile.py`, commit này thêm trường tùy chọn `arguments_unknown` vào đơn vị gộp, chép từ lời gọi khi bộ
    định vị không tách được đối số một cách chắc chắn (+5 −2 dòng).
  - Cùng commit sửa bộ đọc lời gọi JavaScript v1 (`backend/app/triage/sinks_javascript.py`, không nằm trong mã
    băm đã đăng ký) để đặt cờ đó, và sửa `types.py`.

## 2. Nguyên nhân của hệ quả

Trong `lsof_0.1.0`, lời gọi `cp.exec('lsof -i tcp:' + port, function(err, d) {...})` ở `lib/lsof.js` kéo dài
từ dòng 37 đến 67. Hàm gọi lại chứa một chú thích ở dòng 56 (`// These are things like '(LISTEN)' or
'(ESTABLISHED)'. ...`); dấu nháy và dấu ngoặc trong đó có thể làm lệch ranh giới đối số. Bộ đọc v1 của `ebb9f21`
coi cú pháp này là không tách chắc chắn được và đánh dấu đối số chưa biết. Đơn vị mất phép chứng minh luồng dựa
trên đối số, phép đã xếp nó vào P1.

## 3. Phát lại và hệ quả

Bằng chứng nằm ngoài kho, ở `artifacts/reconcile-deviation-2026-12-15/` (`SHA256SUMS.txt` có SHA-256
`8bddee843f9b901d92dccdca76758c69a03ea15fcb7cf1548118eedb758ed54f`).

**Cách phát lại.**
- Đầu ra công cụ đã lưu của `independent-secbench` (46 nguồn có lượt chạy) được đưa qua mã gộp và xếp bậc của
  từng nhánh. Không quét lại, không tải gì.
- Script so sánh được băm trước khi chạy nhánh nào.
- Chế độ `translate` tái lập đúng từng byte kết quả đã lưu của cây đăng ký (46/46), nên là chế độ được báo dưới
  đây.

| So sánh | Kết quả |
|---|---|
| Cây đăng ký `c0e00a9` so với kết quả đã lưu | tái lập đúng `configurations.json` và `posthoc-missed.json` (46/46) |
| Cây đăng ký, chỉ thay `reconcile.py` của `ebb9f21` | 46/46 giống hệt: riêng `reconcile.py` không đổi kết quả nào |
| Cây đăng ký, thay `reconcile.py`, `sinks_javascript.py`, `types.py` của `ebb9f21` | khác ở đúng một nguồn, `lsof_0.1.0` |
| `ebb9f21^` so với `ebb9f21` | khác ở đúng một nguồn, `lsof_0.1.0` |
| `ebb9f21` so với `14ad5aa` | 46/46 giống hệt |

**Hệ quả của thay đổi này.** Vị trí `lsof_0.1.0:lib/lsof.js:37` chuyển từ P1 xuống P2:
- vẫn được báo, bởi cả CodeQL, ESLint và Semgrep;
- vẫn ở hai bậc đầu (P1+P2);
- không bị lọc.

| Chỉ số | Kết quả đăng ký | Với thay đổi này |
|---|---|---|
| `kept_sites_by_priority` | P1 14, P2 15, P3 3, P4 0, U 0 | P1 13, P2 16, P3 3, P4 0, U 0 |

**Không đổi:**
- `documented_sites_scanned` (43);
- `reported_by_configuration`: mọi nguồn 32, CodeQL 27, Semgrep 12, ESLint 27, Semgrep hoặc CodeQL 29, hai bậc
  đầu sau khi lọc 29, mọi nguồn sau khi lọc 32;
- `reported_by_one_tool_only`;
- mọi khóa khác của `configurations.json` và `posthoc-missed.json`.

**Ngoài phạm vi bản ghi này, nguyên nhân đã truy ngày 15/12.**
- Khi phát lại ở chế độ `translate` bằng mã từ `89f905c` (18/11) trở đi, mất thêm hai vị trí:
  - `node-latex-pdf_0.0.2 node-latex-pdf.js:10`;
  - `wc-cmd_1.0.9 index.js:49`.

  Chế độ `translate` là đọc nguồn có chuyển đổi xuống dòng, như các lượt quét đăng ký ngày 14/11.
- Kéo theo đó:
  - `documented_sites_scanned` 43 → 41;
  - mọi nguồn 32 → 30, CodeQL 27 → 26, ESLint 27 → 25, Semgrep 12 → 11;
  - hai bậc đầu sau khi lọc 29 → 28.
- **Cơ chế:**
  - Hai tệp có xuống dòng CRLF, còn offset của bộ định vị tính theo byte trên đĩa. Khi chuyển đổi xuống dòng,
    đoạn mã của lời gọi bị cắt trễ 9 và 48 byte.
  - Bộ đọc lúc đăng ký chấp nhận đoạn cắt sai, vì dòng vẫn đúng. Chính các dòng đăng ký của hai vị trí đã mang tên
    lời gọi bị cắt sai, và mức P2 của `node-latex-pdf` là tác dụng phụ của việc đó; số đếm không bị ảnh hưởng.
  - `24afe44` (15/11) làm bộ đọc JavaScript v1 từ chối đoạn đó, nên phát lại dừng ở hai nguồn này: từ `24afe44`
    đến `3d4a46f` không có số đo. `89f905c` đổi việc từ chối thành bỏ qua lời gọi.
  - Chưa từng có phiên bản mã nào chạy thật tổ hợp này, vì bản sửa xuống dòng `539746b` có trước commit đăng ký.
- **Đọc giữ nguyên xuống dòng** (như sản phẩm đọc từ 15/11), mọi phiên bản đã phát lại từ `c0e00a9` đến mã hiện tại
  (profile `command-injection-v0.2`, bộ đọc v1) đều báo hai vị trí và cho đúng mọi số tổng của kết quả đăng ký:
  - 43; mọi nguồn 32, CodeQL 27, Semgrep 12, ESLint 27, hai bậc đầu 29;
  - báo 35, bỏ sót 17.

  Chỉ hai vị trí đổi bậc: `node-latex-pdf.js:10` P2 → P1, `lsof:37` P1 → P2.
- Offset của bộ định vị lấy từ lượt chạy đã lưu ngày 26/11, cùng phiên bản Semgrep, vì các lượt quét đăng ký
  không giữ đầu ra bộ định vị.
- Bằng chứng: `artifacts/reconcile-deviation-2026-12-15-bisect/` (`SHA256SUMS.txt` có SHA-256
  `b3a340ab26b70c0d65144177b7ea406f5a3f087e9b2eda4a24e512cc785b8daa`).
- Kiểm chứng độc lập ngày 15/12 (`artifacts/i2-verify-2026-12-15/`): xác nhận cơ chế, các số và việc bản đề án
  chính thức không dùng số liệu của đợt này.
- Kết quả đăng ký vẫn là kết quả của các lượt quét đăng ký. Nó được tái lập đúng theo hai cách: từ export đã lưu,
  và bằng mã đăng ký ở chế độ `translate`. Không tuyên bố rằng mã hiện tại cho đúng từng vị trí.

## 4. Những gì chưa phát lại

- `independent-python`: trên máy không có snapshot của ba nguồn Python nên không phát lại được. Chỉ có một nhận
  xét từ việc đọc mã: bộ định vị lời gọi Python của cây đăng ký và của cây hiện tại không bao giờ đặt
  `arguments_unknown`. Đây không phải bằng chứng thực nghiệm.
- `independent-filter`: không có snapshot của 20 nguồn; chưa phát lại.
- `independent-labeled`: có archive (`semgrep-rules.tgz` của đợt `multi-cwe-p2b`) nhưng chưa phát lại; bản ghi
  này không kết luận gì về đợt đó.

## 5. Ảnh hưởng tới số liệu đề án dùng

- Các số của đợt này mà tài liệu dự án dùng đều đến từ kết quả đăng ký:
  - 43 lượt quét hoàn tất, hợp các nguồn báo 32 vị trí, CodeQL 27, Semgrep 12, không vị trí nào bị lọc
    (`docs/research.md`);
  - hai bậc đầu chứa 29 trong 32 vị trí đó.
- Các số này được dựng lại từ export đã lưu bằng script chấm đã commit. Thay đổi này không đổi số nào trong đó:
  nó chỉ chuyển một vị trí giữa P1 và P2, cả hai đều thuộc hai bậc đầu.
- Kết quả đánh giá thứ tự ưu tiên rà soát (bộ đánh giá 0.9.4 đóng băng) không dùng đợt này. Các số đó dựa trên
  đầu ra `minimal-v0.2` của gate-v2, H7-flow và H5-JS. Phát lại `minimal-v0.2` bằng mã hiện tại (đã chứa
  `ebb9f21`) tái lập các đầu ra đó đúng từng byte: 36/36, 33/33, 65/65 (`docs/plans/app-completion-v03.md`).
- Bản đề án chính thức (bản PDF, bản tóm tắt và slide bảo vệ) không dùng số liệu nào của đợt này.
- Bản ghi này không tuyên bố hai phiên bản mã tương đương hoàn toàn, và không tuyên bố đã tái lập đầy đủ.

## 6. Phép kiểm có kiểm soát

- `_assert_registered` trong `experiments/tests/test_evaluation.py` chỉ chấp nhận một tệp đã đổi khi bản ghi có
  đúng cả bốn yếu tố:
  - đường dẫn;
  - mã băm đã đăng ký;
  - mã băm hiện tại;
  - hồ sơ đăng ký đang kiểm.
- Mọi thay đổi khác vẫn làm kiểm thử thất bại: tệp khác, hồ sơ khác, hay một lần đổi tiếp của chính
  `reconcile.py`.
- Lối cũ qua `PIPELINE_CHANGES.json` giữ nguyên.
- Test: `experiments/tests/test_registered_file_deviations.py`.

## 7. Truy xuất mã nguồn

- Mã lúc đăng ký: `git show c0e00a99ce94cdfa41bb9b31d3547b11dbd5136a:backend/app/triage/reconcile.py`.
- Mã của bản bảo vệ: `git show defence-2026-12-02:backend/app/triage/reconcile.py`.

## 8. Phê duyệt

Ngày 2026-12-15, chủ đề án đồng ý ghi sai lệch này kèm hệ quả, như một ngoại lệ có giới hạn của điều kiện trước
đó ("chỉ ghi sai lệch khi kết quả không đổi"). Các điều kiện kèm theo:
- giữ nguyên khóa, mã băm đăng ký, dữ liệu và kết quả gốc;
- ghi chính xác commit, cặp mã băm, nguyên nhân và hệ quả;
- nêu rõ chỉ số đổi, chỉ số không đổi và đợt chưa phát lại được;
- ngoại lệ chỉ cho đúng tệp và cặp mã băm này;
- không sửa `minimal-v0.2`, không cập nhật số liệu đề án, không ghi đè artifacts lịch sử;
- không mở thêm vòng nghiên cứu vì sai lệch này.
