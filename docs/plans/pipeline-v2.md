# Kế hoạch: pipeline với chứng minh hằng rộng hơn và Joern làm nguồn kiểm thứ hai

**Cập nhật:** 2026-11-25. **Trạng thái:** đã tích hợp ở mức thử nghiệm (hồ sơ `command-injection-v0.8`, quy tắc G9, Joern
tùy chọn trong image worker) và đã nghiệm thu trên stack thật bằng đầu vào tổng hợp (mục 6). Chủ đề án đã duyệt hướng này
ngày 24/11 (tích hợp chứng minh hằng, chấp nhận giả định môi trường chạy tin cậy, tích hợp Joern). Mọi số đo hiệu quả là
của các mục 3 và 5 là trên dữ liệu phát triển. **Phép đo trên tập kiểm độc lập đã làm xong (mục 8):** theo thước đo
trước–sau đã chốt, cả hai mục tiêu đạt trên 11 ca mới; phần phát hiện thêm đến từ Bandit, so với CodeQL thì không đạt,
và `v0.7` không có G9 cũng đạt. **Tích hợp (quyết định của chủ đề án ngày 24/11, mục 11):** từ 24/11 tới 25/11 chế độ quét thường là
`multi-cwe-v0.19` với `v0.7`, chế độ rà sâu là `multi-cwe-v0.20` với `v0.8`; mặc định của form đổi theo, mặc định của API
không đổi. **Hướng mở rộng** ở mục 12; việc A của nó (phạm vi rà cho mã kiểm thử) đã xây ở dạng hồ sơ thử nghiệm và nghiệm thu
trên dữ liệu phát triển (mục 13), cùng cách đọc hai yêu cầu do chủ đề án nêu. **Phép đo trên tập kiểm thứ ba đã làm
xong (mục 14):** 173 kho chỉ cho 1 ca, nên phần phát hiện chưa đủ dữ liệu; phạm vi rà qua các tiêu chí toàn vẹn, an
toàn và hiệu quả, và quy tắc chốt trước cho khuyến nghị "đủ điều kiện đổi". **Đổi chế độ (quyết định của chủ đề án ngày 25/11, mục
15):** chế độ quét thường là `multi-cwe-v0.21`, chế độ rà sâu là `multi-cwe-v0.22`; mặc định của form đổi theo, mặc
định của API không đổi. **Mở rộng trên năm nhóm (mục 16, 25/11):** ba cổng chốt trước trên dữ liệu đã lưu đều cho
kết quả âm (phạm vi rà không phải cơ chế chung; công cụ bắt mẫu thứ hai và mô hình đe dọa `local` của CodeQL đều quá
tốn mục rà); chỉ ghép thêm hai hồ sơ thử nghiệm `multi-cwe-v0.23`/`v0.24`. **Mô hình mở đề xuất nguồn (mục 17,
25/11):** cổng thứ tư, chốt trước, thử hai mô hình mã nguồn mở chạy cục bộ ở vai trò đề xuất nguồn cho CodeQL; không
mô hình nào qua cổng nhiều nhóm (mỗi mô hình chỉ đạt ở CWE-918), nên chưa tích hợp gì vào ứng dụng. **Gạn theo bằng
chứng cho CWE-89 Python (mục 18, 25/11):** cổng chốt trước trên dữ liệu đã lưu cho phép chứng minh "văn bản SQL không
chứa dữ liệu"; một lý do qua cổng (46/46 mục đọc là cảnh báo sai, không mục nào trúng ca đúng), nhưng phần chứng minh
được nhỏ (5,9 % và 2,4 % danh sách rà sâu ở hai khối) và chỉ có ở chế độ rà sâu. **Đã xây (mục 19, 25/11, theo quyết
định của chủ đề án):** quy tắc G10 với nguồn xác nhận thứ hai là một gói truy vấn CodeQL, thành viên
`sql-injection-v0.9` và hồ sơ ghép thử nghiệm `multi-cwe-v0.25`; nghiệm thu trên stack thật bằng một kho phát triển
(DIRAC 10/10 phép kiểm, 37 mục bị gạn đúng như dự đoán; erpnext 5/5, 51 mục trong phạm vi rà đúng như dự đoán). Chưa
đo trên dữ liệu mới, và hai nguồn advisory đã biết không còn
ca có nhãn mới cho CWE-89 Python. Chưa có gì được commit.

Tài liệu này thay bản kế hoạch ngày 24/11 trước đó (nguồn cục bộ cho CodeQL và nhánh đo Joern theo luồng). Lý do đổi hướng
ở mục 1.

## 1. Vì sao là hướng này

| Hướng đã thử | Kết quả trên dữ liệu đã lưu | Quyết định |
|---|---|---|
| Nhóm rà trước gồm mục có luồng tới ứng viên (CWE-89 Python, 15 kho) | Nguồn từ xa: 0 mục. Thêm tham số hàm công khai: 72 % danh sách, 64,5 mục mỗi ca so với trần 20 | Dừng (`artifacts/cwe89-seeded-spike/REPORT-SPIKE.md`) |
| Nguồn cục bộ cho CodeQL ở CWE-89 | Thêm 2 ca so với CodeQL chạy riêng, thêm 0 ca so với pipeline | Không làm |
| Chứng minh hằng ở CWE-89 | Khoảng 2/14 cảnh báo sai có nhãn là hằng chứng minh được | Không bắt đầu ở đây |
| Chứng minh hằng rộng hơn ở CWE-78 Python | 64 ứng viên gạn được so với 34 của `v0.7`, không mục đúng nào bị gạn (mục 3) | Làm |

Quy tắc lệnh hằng là loại quy tắc gạn duy nhất của dự án từng hoạt động trên mã chưa thấy (G2, G8). Hướng này mở rộng
chính loại đó và thêm một nguồn kiểm độc lập.

## 2. Pipeline

| Bước | Làm gì | Phục vụ | Trạng thái |
|---|---|---|---|
| 1. Phát hiện rộng | Semgrep, CodeQL, Bandit, ESLint chạy độc lập | Phát hiện | Có sẵn |
| 2. Chuẩn hóa và gộp | Mỗi lời gọi một mục rà | Giảm mục trùng | Có sẵn |
| 3a. Chứng minh hằng | `app/triage/const_origin.py`: lệnh chỉ gồm hằng viết sẵn, phép ghép và định dạng trên hằng, danh sách hằng, `sys.executable`, tên gán đúng một lần cho hằng | Giảm cảnh báo sai | Có trong `command-injection-v0.8` |
| 3b. Nguồn thứ hai | Joern đọc lại cùng lời gọi trên đồ thị mã của riêng nó (`rules/joern/const-origin-v0.1/confirm.sc`, bước `joern-confirm`) | Không gạn nhầm | Có trong `command-injection-v0.8`; worker phải được dựng kèm Joern |
| 3c. Quyết định | Quy tắc G9 trong sổ lý do: chỉ gạn khi 3a và 3b cùng đồng ý và mọi lý do báo đã được trả lời | Giảm cảnh báo sai | Có trong `command-injection-v0.8` |
| 4. Báo cáo trước–sau | Mục gạn theo G9 ghi giả định A1 khi có lý do B607; giao diện có nhãn cho G9 và cho mã giữ mới | Cả hai | Có |

**Phạm vi:** CWE-78 Python. JavaScript và các nhóm lỗi khác không đổi.

**Thước đo:**

- Phát hiện: số ca pipeline tìm được so với CodeQL chạy riêng và Semgrep chạy riêng, như đề cương liệt kê. Đề án ghi rõ
  phần thêm đến từ Bandit (trên dữ liệu đã có, pipeline bằng Bandit chạy riêng: 8 và 8, 11 và 10).
- Giảm cảnh báo sai: số cảnh báo sai trước và sau bước 3, với điều kiện không mất ca đúng nào.

**Giả định A1** (môi trường chạy tin cậy: `PATH`, trình thông dịch, tệp thực thi đã cài): chủ đề án chấp nhận ngày 24/11.
Sản phẩm đã dùng giả định này ở G2 (10/10 mục G2 gạn trong các lượt `command-injection-v0.5` đã lưu có lý do B607). Mỗi
mục gạn theo A1 ghi `assumptions: ["A1"]`, và đề án phải nêu giả định này.

## 3. Căn cứ đã đo (đều là dữ liệu phát triển)

- **Tập NVD, 11 kho, 271 ứng viên** (`artifacts/cwe78-const-proof/REPORT.md`): 64 gạn được, gồm đủ 34 mục `v0.7` đã gạn;
  30 mục thêm, trong đó 10 mục có nhãn "sai" đã lưu ở 5 kho. Không ứng viên nào có nhãn "đúng" hay "chưa xác định" bị
  chứng minh. 57/64 mục cần A1. Các ca kiểm của bộ chứng minh được viết từ chính tập này, nên đây là độ khớp.
- **Tập 14 kho của đợt 20/11, 265 ứng viên, bộ chứng minh chưa thấy** (`replay-e9/`): 46 gạn được, gồm đủ 5 mục
  `v0.5` đã gạn; 41 mục thêm ở 11 kho. Không ứng viên nào ở vị trí có nhãn của ca bị chứng minh (0/17).
- **Nhãn của 61 mục gạn thêm chưa có nhãn** (20 + 41): hai tác tử độc lập gán trên gói không ghi công cụ, trộn với 61
  ứng viên không được chứng minh (`labeling/`). Kết quả ở mục 5.
- **Joern** (`joern/`): trên ca tổng hợp, 0/27 ca "phải giữ" bị xác nhận, 11/15 ca "phải chứng minh" được xác nhận. Kết
  quả trên 25 snapshot ở mục 5.

Số của bộ chứng minh ở trên là của bản thử (`artifacts/cwe78-const-proof/const_origin.py`). Bản trong backend chặt hơn ở
hai điểm (từ khóa của lời gọi theo danh sách cho phép của G8; lời gọi trong thân lớp), nên số của sản phẩm được đo lại
(việc 6, kết quả ở mục 5).

## 4. Việc đã làm và việc còn lại

| # | Việc | Tệp | Trạng thái |
|---:|---|---|---|
| 1 | Bộ chứng minh trong backend, 50 kiểm thử | `backend/app/triage/const_origin.py`, `backend/tests/triage/test_const_origin.py` | Xong; ruff, mypy sạch |
| 2 | Quy tắc G9 trong sổ lý do, 10 kiểm thử; không có đối số mới thì quyết định và phiên bản như `v0.7` | `backend/app/triage/adjudicate.py`, `backend/tests/triage/test_constant_origin_rule.py` | Xong ở mức mô-đun |
| 3 | Image Joern riêng, ghim phiên bản và mã băm | `tools/joern/` | Xong: `security-triage-joern:v4.0.690`, 2,66 GB |
| 4 | Script xác nhận của Joern và phép đo trên dữ liệu đã lưu | `artifacts/cwe78-const-proof/joern/` | Xong (mục 5) |
| 5 | Hai lượt gán nhãn độc lập cho mục gạn thêm | `artifacts/cwe78-const-proof/labeling/` | Xong (mục 5) |
| 6 | Đo lại bằng bộ chứng minh của backend trên cả hai tập đã lưu | `artifacts/cwe78-const-proof/product-replay/` | Xong (mục 5) |
| 7 | Bước Joern trong luồng quét: bộ điều hợp `app/scanners/joern.py`, script chuyển vào `rules/joern/const-origin-v0.1/` có ghim mã băm, chạy sau khi có chứng minh | backend, `tests/scanners/test_joern.py` | Xong |
| 8 | Khóa hồ sơ `adjudication.constant_origin` (trong đó có `second_source`); `analysis._assess_pipeline` truyền `origin_proofs`, `origin_evidence` | `profile.py`, `analysis.py`, `tests/workflows/scans/test_constant_origin_scan.py` | Xong |
| 9 | Hồ sơ thử nghiệm `command-injection-v0.8` (bản `v0.7` thêm một khóa) và đăng ký | `profiles/`, `config.py`, `schemas.py`, `families.py`, form | Xong |
| 10 | Joern trong image worker: biến thể dựng có Joern (`JOERN_IMAGE`); không có Joern thì bước ở trạng thái `failed` và mọi mục được giữ. Worker kiểm phiên bản Joern đã cài lúc khởi động | `backend/Dockerfile.worker`, `compose.yaml`, `scripts/check_worker.py` | Xong |
| 11 | Nhãn giao diện cho G9 và mã giữ mới; `service.evidence_state` | frontend, `service.py` | Xong |
| 12 | Nghiệm thu trên stack thật bằng đầu vào tổng hợp; kiểm thử toàn bộ | `artifacts/cwe78-const-proof/control/`, `artifacts/joern-image/` | Xong (mục 6) |
| 13 | Cập nhật README, kiến trúc, kiểm chứng, Chương 3, Kết luận, PROGRESS, AGENTS | docs | Xong |
| 14 | Đưa bằng chứng (`artifacts/cwe78-const-proof/`) vào `experiments/evaluation/` có kiểm thử số liệu | `experiments/evaluation/` | Chưa: bằng chứng hiện chỉ ở `artifacts/`, không được Git theo dõi |
| 15 | Phép đo trên tập kiểm độc lập | `artifacts/cwe78-heldout2/` | Xong (mục 8): 11 ca, đo một lần |
| 16 | Hai hồ sơ ghép cho hai chế độ quét, đăng ký, giới hạn thời gian, form, nghiệm thu trên dữ liệu phát triển | `profiles/multi-cwe-v0.19/`, `profiles/multi-cwe-v0.20/`, backend, frontend, `artifacts/cwe78-heldout2/integration/` | Xong (mục 11) |
| 17 | Hướng mở rộng cho hai yêu cầu: phạm vi rà, điểm thực thi do dự án định nghĩa, quy tắc gạn mới | mục 12 | Kế hoạch; việc A xong (dòng 18), B và C chưa xây |
| 18 | Việc A: phạm vi rà cho CWE-78 Python sau thẩm định; hồ sơ `command-injection-v0.9`, `v0.10`, `multi-cwe-v0.21`, `v0.22`; nghiệm thu trên dữ liệu phát triển; bảng so từng công cụ | `backend/app/triage/scoped_review.py`, `backend/app/workflows/scans/scope_step.py`, `profiles/`, `artifacts/cwe78-scope/` | Xong (mục 13); đã đo (dòng 19); là hai chế độ quét từ 25/11 (dòng 20) |
| 19 | Phép đo trên tập kiểm thứ ba: phạm vi rà và bốn hồ sơ ghép | `artifacts/cwe78-heldout3/` | Xong (mục 14): 173 kho, 1 ca, 7 kho được quét, đo một lần |
| 20 | Đổi hai chế độ quét sang `multi-cwe-v0.21` và `multi-cwe-v0.22` (quyết định của chủ đề án, 25/11) | `frontend/src/features/scans/api/create-scan.ts`, `create-scan-dialog.tsx`, `backend/app/workflows/scans/schemas.py`, `frontend/openapi.json` | Xong (mục 15); chưa có lượt quét tạo từ form bằng hai chế độ mới, Playwright trên stack đầy đủ và CI chưa chạy |
| 21 | Mở rộng trên năm nhóm: ba cổng chốt trước trên dữ liệu đã lưu; hồ sơ thử nghiệm `multi-cwe-v0.23`, `v0.24` | `artifacts/multi-family/`, `profiles/multi-cwe-v0.23/`, `profiles/multi-cwe-v0.24/` | Xong (mục 16): ba cổng không đạt, hai hồ sơ đã nghiệm thu trên dữ liệu phát triển; hướng nguồn có mục tiêu hẹp chưa thử |
| 22 | Cổng thứ tư: mô hình mở chạy cục bộ đề xuất nguồn, CodeQL chứng minh (`qwen2.5-coder:14b`, `gpt-oss:20b`) | `artifacts/multi-family/GATES-4.md`, `artifacts/multi-family/llm/` | Xong (mục 17): không mô hình nào qua cổng nhiều nhóm; không tích hợp |
| 23 | Cổng cho bước gạn CWE-89 Python: chứng minh văn bản SQL không chứa dữ liệu (`sql-value-proof-v1`), trên dữ liệu đã lưu | `artifacts/cwe89-values/` | Xong phần cổng (mục 18): lý do `values_not_data` qua |
| 24 | Xây quy tắc G10: nguồn xác nhận thứ hai bằng CodeQL, `sql-injection-v0.9`, `multi-cwe-v0.25` (thử nghiệm) | `backend/app/triage/sql_text_proof.py`, `sql_text_evidence.py`, `rules/codeql/sql-text-evidence-py-v0.1/`, `profiles/sql-injection-v0.9/`, `profiles/multi-cwe-v0.25/`, `artifacts/cwe89-filter/` | Xong (mục 19): nghiệm thu trên dữ liệu phát triển 10/10; chưa đo trên dữ liệu mới (không còn ca có nhãn mới) |

Thứ tự: 4 và 5 quyết định có làm tiếp 7–12 không (mục 5). Việc 6 đi trước việc 9.

## 5. Cổng trước khi nối vào luồng quét

- **Nhãn độc lập:** không mục gạn thêm nào có nhãn "đúng" sau phân xử. Mục có nhãn "chưa xác định" phải được đọc lại và
  nêu trong báo cáo.
- **Joern:** J1 (ca tổng hợp), J2 (ít nhất 23/25 snapshot hoàn tất), J3 (không xác nhận ứng viên có nhãn "đúng" hay ở vị
  trí ca) phải đạt. J4 (xác nhận ít nhất 80 % mục bộ chứng minh gạn được) quyết định Joern là nguồn thứ hai duy nhất
  hay phải kèm tín hiệu chuỗi hằng của Bandit cho các mục nó không xác nhận.
- Nếu một cổng không đạt: dừng ở việc 6, ghi kết quả, không bật G9 trong hồ sơ nào.

**Kết quả của hai cổng (2026-11-24): cả hai đạt.**

- **Nhãn độc lập:** cả 61 mục gạn thêm chưa có nhãn được hai tác tử gán "sai"; không mục nào "đúng" hay "chưa xác định".
  Hai tác tử trùng nhau ở 122/122 gói và cùng họ mô hình với phiên điều phối. Đối chiếu với nhãn đã lưu trên 20 gói:
  trùng 12/20, không gói nào đảo giữa "đúng" và "sai".
- **Joern:** 25/25 snapshot hoàn tất; 0/44 ứng viên có nhãn "đúng" hay ở vị trí ca bị xác nhận; 91/110 mục gạn được của
  bộ chứng minh được xác nhận (82,7 %). Mỗi snapshot: dựng đồ thị tối đa 30 giây, chạy script tối đa 7 giây.
- **Đo lại bằng mã của backend, có Joern** (việc 6, xong): G9 gạn 59 mục ở tập NVD (30 mục mới so với `v0.7`) và 32 mục ở
  tập 14 kho (27 mục mới so với `v0.5`; khoảng 10 mục là phần riêng của G9, xem mục 7); không ứng viên đúng hay ở vị
  trí ca nào bị chứng minh (0/31 và 0/17).

Báo cáo: `artifacts/cwe78-const-proof/REPORT.md` (mục "Bổ sung"), `joern/REPORT-JOERN.md`. Việc 7–13 được mở và đã làm
xong.

Hai cổng này là điều kiện để nối vào luồng quét, đo trên dữ liệu phát triển. Chúng không phải kết quả trên tập kiểm.

## 6. Nghiệm thu sau khi tích hợp (2026-11-24)

Mọi kiểm thử Joern trong bộ kiểm thử đều dựng kịch bản ở ranh giới tiến trình. Phần này là lần đầu bộ điều hợp, image và
PostgreSQL chạy với Joern thật. Đầu vào đều là mã tổng hợp, chỉ được phân tích cú pháp.

**Ba điểm sửa trong lúc nghiệm thu:**

- **Tệp trùng đuôi đường dẫn.** Script tìm tệp của một lời gọi theo tên: đúng đường dẫn, hoặc mọi tệp có tên kết thúc bằng
  `/` cộng đường dẫn đó. Nếu Joern không đọc được tệp thứ nhất, một lời gọi cùng tên ở cùng dòng của tệp thứ hai sẽ được
  xác nhận thay. Bộ điều hợp nay không hỏi Joern về đường dẫn là đuôi của đường dẫn tệp khác (`joern.ambiguous_paths`);
  script đã ghim không đổi. Trên dữ liệu đã lưu không mục đã chứng minh nào nằm ở đường dẫn như vậy, nên 59 và 32 không
  đổi (`product-replay/ambiguous-paths.json`).
- **Phiên bản Joern.** Trước đó phiên bản chỉ được khai trong hồ sơ. Nay `scripts/check_worker.py` so phiên bản hồ sơ khai
  với `tools/joern/pins.env`, và so bản đã cài (đọc từ `lib/io.joern.joern-cli-<phiên bản>.jar`) với ghim lúc worker khởi
  động.
- **`JAVA_HOME`.** Image worker không đặt biến này: Joern lấy `java` từ `PATH`, CodeQL giữ runtime của riêng nó.

**Trong image worker, người dùng `appuser`** (`artifacts/joern-image/smoke_adapter.py`):

| Phép kiểm | Image có Joern | Image mặc định |
|---|---|---|
| `scripts.check_worker` | đạt, in `joern v4.0.690` | đạt, in `joern not installed (rule G9 keeps every candidate)` |
| `rules/joern/const-origin-v0.1/tests/check.py` | 42 ca, 11 xác nhận, 4 ca hằng không xác nhận (đúng số đã ghi), 0 ca "phải giữ" bị xác nhận | không áp dụng (không có Joern) |
| Bộ điều hợp với Joern thật, 44 lời gọi | 17 đã chứng minh, hỏi 16 (bỏ `dup.py` trùng đuôi), xác nhận 12, bước `completed`, 5,5 giây | bước `failed` (không có `joern-parse`), xác nhận 0 |

**Trên stack thật** (`artifacts/cwe78-const-proof/control/`): một đầu vào tổng hợp 4 tệp, 10 lời gọi, 18 cảnh báo, quét
ba lượt. Hai lượt đầu dùng chung một snapshot; lượt thứ ba dùng một bản ghi snapshot khác có cùng SHA-256, vì worker
được đổi sang image mặc định giữa chừng. Kết quả mong đợi của từng lời gọi được ghi vào `EXPECTED.json` trước lượt đầu.

| Lời gọi | `v0.7` | `v0.8`, worker có Joern | `v0.8`, worker mặc định |
|---|---|---|---|
| `subprocess.check_output("hostname")` | giữ | gạn, G9, giả định A1 | giữ, `evidence_step_failed` |
| `os.system("rm -f %s" % script)`, `script` gán một lần trong hàm | giữ | gạn, G9 | giữ, `evidence_step_failed` |
| `os.system("sh " + SCRIPT)`, hằng mức mô-đun | giữ | gạn, G9 | giữ, `evidence_step_failed` |
| `os.system("rm -f %s" % tag)`, `tag` là tham số | giữ | giữ; `examined.constant_origin = parameter` | giữ |
| `subprocess.run(["git", "describe"], check=True)` | gạn, G8 | gạn, G8 | gạn, G8 |
| `subprocess.call(args)`, `args` gán một lần cho danh sách hằng | giữ | giữ, `constant_origin_not_confirmed_by_second_source` | giữ, `evidence_step_failed` |
| `os.system("tar czf backup.tgz *")` | giữ | giữ, lý do B609 còn mở | giữ |
| `subprocess.run(request.args["cmd"], shell=True)` | giữ | giữ | giữ |
| `os.system("ls " + FLAGS)` ở `setup.py` (trùng đuôi với `vendor/setup.py`) | giữ | giữ, `constant_origin_not_confirmed_by_second_source` | giữ, `evidence_step_failed` |
| cùng lời gọi ở `vendor/setup.py` | giữ | gạn, G9 | giữ, `evidence_step_failed` |
| **Số mục gạn / 10** | **1** | **5** | **1** |

- Ba lượt đều `completed`, cùng 10 mục rà, cùng mức ưu tiên, cùng 18 cảnh báo.
- Bước `joern-confirm`: `v0.7` không có; `v0.8` có Joern `completed`, hỏi 7 lời gọi, xác nhận 6; `v0.8` mặc định `failed`.
- SARIF của lượt `v0.8` có Joern ghi `refutedBy: G9_CONSTANT_ORIGIN` ở 7 kết quả; hai lượt kia không có kết quả nào.
- Câu hỏi, câu trả lời và log của Joern được lưu cùng lượt quét (`python/joern-seeds.json`, `python/joern-confirm.json`).

**Hai điểm lệch so với `EXPECTED.json`, đều do kịch bản kiểm:**

1. Số lời gọi Joern xác nhận được chốt là 4, thực tế là 6. Con số chốt bỏ sót hai lời gọi mà bộ chứng minh cũng chứng minh
   và Joern cũng xác nhận, nhưng quyết định thuộc về quy tắc hay lý do khác: danh sách hằng (G8 gạn) và lệnh hằng có ký
   tự đại diện (giữ vì B609). Mọi quyết định đúng như đã chốt.
2. Phép so "cùng mục rà" của lượt đầu so cả mã luật Semgrep mà công cụ báo, vốn chứa tên thư mục tạm của từng lượt quét.
   Sửa sang mã luật chuẩn hóa thì đạt.

Sau khi sửa kịch bản: 61/61 phép kiểm đạt. Bản ghi lượt đầu (38/40) giữ ở `control/collect-joern-first-run.log`.

**Bộ kiểm thử:** xem dòng 2026-11-24 của [validation.md](../validation.md).

**Lượt quét chạy dở.** Ba lượt nghiệm thu đều hoàn tất. Trên lượt chạy dở, G9 theo phạm vi của `v0.6` như G2 và G8:
mục ở tệp có công cụ bỏ qua giữ với `candidate_file_not_analysed_by_every_tool`; không biết tệp nào bị bỏ qua thì giữ
cả lượt (`run_incomplete`); một luồng dữ liệu không kiểm được thì giữ mục. Mới có kiểm thử đơn vị cho ba nhánh này
(`tests/triage/test_constant_origin_rule.py`).

**Chưa chạy:** Playwright trên stack đầy đủ cho mục `v0.8` của form, CI, bản dựng từ bản tải sạch.

**Giới hạn của nghiệm thu:** nó cho thấy luồng chạy đúng thiết kế trên mã tổng hợp. Nó không đo hiệu quả giảm cảnh báo
sai trên dự án thật; số đó chỉ có ở mục 5 và là trên dữ liệu phát triển.

## 7. Sau nghiệm thu: chạy thử trên mã thật và thăm dò nguồn cho tập kiểm mới (2026-11-24)

**Chạy thử `v0.8` qua stack thật trên dữ liệu phát triển** (`artifacts/cwe78-heldout2/dryrun/`). Bốn snapshot đã lưu, không
tải gì thêm; `v0.8` là cấu hình mới nên không phải chạy lại nhánh đã đo.

| Snapshot | Lượt quét | Ứng viên (đã lưu = lượt này) | Phát lại dự báo gạn | Lượt này gạn | Theo quy tắc | Ứng viên đúng hay ở vị trí ca bị gạn |
|---|---|---:|---:|---:|---|---:|
| bit-team/backintime | hoàn tất | 68 = 68 | 11 | 11 | G8 7, G9 4 | 0 |
| ajenti/ajenti | chạy dở (Bandit, bộ định vị) | 65 = 65 | 26 | 26 | G8 21, G9 5 | 0 |
| web2py/web2py | chạy dở (Bandit, CodeQL, bằng chứng Semgrep, bộ định vị) | 21 = 21 | 11 | 11 | G2 2, G9 9 | 0 |
| ipython/ipython | hoàn tất | 75 = 75 | 8 | 8 | G8 3, G2 4, G9 1 | 0 |

- Khóa ứng viên trùng với lượt đã lưu ở cả bốn; không mục nào phát lại dự báo gạn mà lượt thật giữ, và ngược lại.
- Phạm vi theo từng mục của lượt chạy dở không bỏ mục nào ở ajenti và web2py.
- Bước `joern-confirm` hoàn tất ở cả bốn; mỗi lượt quét mất 1 đến 2 phút, hai lượt chạy cùng lúc.
- Sau nghiệm thu, `PROFILE.md` của hồ sơ được sửa ba câu (không còn viết "không còn tập độc lập"; thêm dòng về đường dẫn
  trùng đuôi và lượt chạy dở). Mã băm manifest vì vậy đổi từ `2a3ec7a1…` sang `8dca2fc0…`; `python.json` và script của
  Joern không đổi. Bốn lượt chạy thử dùng manifest mới.

**Một điểm sửa về số liệu.** Ở tập 14 kho, lượt đã lưu là `v0.5`, chưa có G8. Trong 27 mục "mới", 17 mục có danh sách đối
số hằng mà G8 của `v0.7` cũng chứng minh được (`product-replay/split-g8-g9.json`). Phần riêng của G9 so với `v0.7` ở tập
này là khoảng 10 mục ở 7 kho, không phải 27. Ở tập NVD, lượt đã lưu là `v0.7`, nên cả 30 mục là của G9 (6 kho).

**Thăm dò nguồn, chỉ đếm** (`artifacts/cwe78-heldout2/probe/REPORT-PROBE.md`). Bộ lọc `cweId` của NVD không trả về bản
ghi mà nhãn CWE-78/77 do bên báo cáo gắn. 3 673 bản ghi như vậy nằm ngoài kho dữ liệu của đợt 23/11; 124 kho chưa đụng
tới có liên kết commit. Cộng ba tầng nữa (từ khóa, advisory `pip` gắn CWE khác, liên kết pull request), ước lượng khoảng
16 ca; riêng tầng đầu 6–8 ca.

**Giao thức nháp:** `artifacts/cwe78-heldout2/PROTOCOL-DRAFT.md` (bản nháp 2; bản 1 giữ ở `PROTOCOL-DRAFT-v1.md`). Bản 2
tách tiêu chí thành hai mức: mục tiêu của đề án trên cả bước thẩm định (M1–M4: danh sách gộp của ba công cụ so với danh
sách rà của `v0.8`), và phần riêng của G9 so với `v0.7` (D1–D3, đếm bằng hiệu của hai lượt quét). Các con số (15 ca, tối
thiểu 8, bốn tầng, ngưỡng 2 kho) không đổi. Chủ đề án duyệt bản nháp 2; kết quả ở mục 8.

## 8. Kết quả trên tập kiểm thứ hai (2026-11-24)

Chủ đề án duyệt bản nháp 2; giao thức chốt lúc 11:10:05Z (`artifacts/cwe78-heldout2/PROTOCOL-HELDOUT2.md`, 57 tệp băm,
image khóa `cwe78-heldout2-lock`). Báo cáo: `REPORT-HELDOUT2.md`; sai lệch: `DEVIATIONS.md`.

- **Tập kiểm:** bốn tầng nguồn được xét hết, 224 kho chưa từng đụng tới, 23 kho có bản vá Python, 11 ca (T1 5, T2 1, T3
  3, T4 2). Dưới mục tiêu 15 vì nguồn đã hết; trên mức tối thiểu 8.
- **Chạy:** C, S, B chạy riêng (33 lượt) và `v0.7`, `v0.8` qua API (22 lượt); đều hoàn tất. Bước Joern hoàn tất ở cả 11
  lượt `v0.8`, lâu nhất 71 giây.

| Cấu hình | Ca đúng (11) | Mục rà | Cảnh báo sai đã xác nhận |
|---|---:|---:|---:|
| CodeQL | 2 | 19 | 0 |
| Semgrep | 6 | 41 | ≥ 4 |
| Bandit | 10 | 234 | ≥ 62 |
| C∪S∪B | 10 | 235 | ≥ 63 |
| `v0.7` | 10 | 202 | ≥ 30 |
| `v0.8` | 10 | 197 | ≥ 25 |

| Tiêu chí đã chốt | Kết quả |
|---|---|
| M1 phát hiện (có ca C bỏ sót và ca S bỏ sót) | Đạt; pipeline bằng Bandit chạy riêng |
| M2 không mất ca so với hợp ba công cụ | Đạt |
| M3 không mục bị gạn nào có nhãn đúng hay ở vị trí có nhãn | Đạt (0/38) |
| M4 giảm cảnh báo sai đã xác nhận ở ít nhất 2 kho | Đạt (7 kho; bỏ A1: 2 kho) |
| K3 ít cảnh báo sai đã xác nhận hơn CodeQL | Không đạt; không thể đạt |
| D1–D3 phần riêng của G9 | Đạt (5 mục, 4 kho; bỏ A1: 2 kho) |

**Đọc kết quả.**

- Theo thước đo trước–sau đã chốt, cả hai mục tiêu đạt trên tập này. Phần phát hiện thêm đến từ Bandit; so với CodeQL
  thì không đạt; 33/38 mục bị gạn cần giả định A1.
- Kết quả "đạt" không do `v0.8`: `v0.7` một mình cũng đạt M1–M4 (10 ca, 33 mục gạn đều sai, 7 kho).
- G2 và G8 đã gạn đúng trên hai tập chưa thấy liên tiếp (34 mục ngày 23/11, 33 mục ở đây).
- G9 an toàn nhưng chỉ thêm 5 mục (2,5 % danh sách rà), đều ở mã kiểm thử, mã minh họa hay kịch bản cài đặt. Cái giá của
  nó: image worker 4,7 GB thay vì 2,2 GB và thêm tối đa khoảng một phút mỗi lượt quét.
- Nhãn do AI gán. Hai tác tử gán nhãn mù với quyết định của từng gói, nhưng không mù với bối cảnh của dự án (sai lệch
  S7).

**Quyết định sau phép đo (chủ đề án, 24/11):** đưa `v0.7` vào chế độ quét thường và `v0.8` vào chế độ rà sâu (mục 11).
Giao thức để việc này cho chủ đề án; bản thân phép đo không đổi mặc định nào.

**Nguồn còn lại cho một tập sau:** bản ghi NVD khớp từ khóa rộng (khoảng 125 kho có liên kết commit, tỷ lệ chèn lệnh thật
thấp), và khoảng 50 kho của kho dữ liệu cũ chỉ dẫn tới advisory của chính kho. 224 kho đã xét ở đây không dùng lại được.

## 9. Ràng buộc

- Không sửa `tools/pins.env`, `backend/app/triage/reconcile.py`, `backend/app/scanners/acquisition.py`,
  `backend/app/scanners/codeql.py`, `backend/app/scanners/semgrep.py`, `backend/app/triage/path_evidence.py`,
  `backend/app/triage/argv_proof.py`, và mọi hồ sơ đã có. Ghim của Joern nằm ở `tools/joern/pins.env`.
- Không sửa `experiments/evaluation/PIPELINE_CHANGES.json` hay tệp khóa nào để kiểm thử đạt.
- Mọi thay đổi là bổ sung và phải bật bằng khóa hồ sơ. Golden hiện có không đổi. Mặc định của API không đổi; mặc định của
  form chỉ đổi theo quyết định của chủ đề án (ngày 24/11: `multi-cwe-v0.19`, mục 11; ngày 25/11: `multi-cwe-v0.21`,
  mục 15).
- `command-injection-v0.7`, `v0.8` và các mô-đun mà giao thức mục 8 đã băm không đổi hành vi: mọi việc ở mục 12 là một
  phiên bản thành viên mới trong một hồ sơ ghép mới.
- Không chạy lại nhánh nào đã đo (C, S, B, pipeline) trên các tập đã dùng. Mọi tập CWE-78 Python đã dùng nay là dữ liệu
  phát triển. Tập độc lập mới chỉ được dựng từ nguồn chưa dùng, theo giao thức chốt trước (mục 7).
- Không quét lại 11 snapshot của tập kiểm thứ hai bằng C, S, B, `v0.7` hay `v0.8`; 224 kho đã xét khi dựng tập đó không
  dùng lại cho một tập kiểm khác.
- Mã được quét chỉ được phân tích tĩnh, kể cả bởi Joern.
- Commit chỉ khi chủ đề án yêu cầu; thông điệp theo Conventional Commits, không có dòng ghi công cho AI.

## 10. Không làm

- Nhóm rà trước theo luồng, rào chắn giá trị số, điều kiện chuỗi tới lời gọi thực thi (mục 1).
- Nới quy tắc "tên gán đúng một lần" thành "mọi lần gán đều là hằng": nó sẽ gạn thêm 7 mục ở một kho, nhưng là thay đổi
  sau khi đã thấy kết quả. Nếu làm thì là một phiên bản mới, với ca kiểm và phép đo riêng.
- Train mô hình phân loại, hay dùng LLM để gạn.
- Mở rộng sang JavaScript hay nhóm lỗi khác trước khi các việc của mục 12 cho Python qua cổng của chúng và được đo
  (mục 12.6).

## 11. Tích hợp vào hai chế độ quét (2026-11-24)

**Quyết định của chủ đề án (24/11, sau khi chấm tập kiểm thứ hai):** chế độ quét thường dùng `command-injection-v0.7`,
chế độ rà sâu dùng `command-injection-v0.8`. Bảng dưới là hai chế độ từ 24/11 tới 25/11; từ 25/11 hai chế độ là
`multi-cwe-v0.21` và `multi-cwe-v0.22` (mục 15).

| Chế độ | Hồ sơ ghép | Cấu thành | Thời gian tối đa |
|---|---|---|---:|
| Quét thường, mặc định của form | `multi-cwe-v0.19` | `multi-cwe-v0.18` với thành viên CWE-78 `command-injection-v0.7` | 13 740 giây |
| Rà sâu | `multi-cwe-v0.20` | `multi-cwe-v0.13` với thành viên CWE-78 `command-injection-v0.8` | 15 540 giây |

- **Chỉ một thành viên đổi.** Mọi thành viên khác giữ manifest. Hai thành viên mới phát hiện bằng đúng cài đặt của
  `command-injection-v0.3` (công cụ, luật, truy vấn, phạm vi tệp của Semgrep), nên database dùng chung và các nhóm khác
  không đổi; JavaScript/TypeScript dùng chính tệp cấu hình của `v0.3`. Điểm khác duy nhất ở khâu phát hiện: Bandit của
  CWE-78 Python được đọc từ báo cáo JSON.
- **Mã đổi:** đăng ký hai hồ sơ (`config.py`, `schemas.py`, form và kiểu API); `families.STEP_KINDS` coi `joern-confirm`
  là bước bằng chứng; giới hạn mềm của tác vụ quét từ 14 700 lên 15 720 giây, giới hạn cứng 17 220 giây, dưới thời gian
  hiển thị lại 18 000 giây. Không tệp nào trong 57 tệp đã băm của giao thức mục 8 bị sửa; các manifest của tập kiểm thứ
  hai vẫn khớp sau thay đổi.
- **Việc tích hợp không đổi số liệu của mục 8.** Phép đo dùng hai hồ sơ đơn. Lúc tích hợp, hai hồ sơ ghép chưa được đo trên
  tập kiểm nào; cái đã kiểm là chúng cho đúng quyết định của hồ sơ đơn (dưới đây). Chúng được đo một lần ngày 25/11,
  trên tập kiểm thứ ba (mục 14).
- **Chưa đổi:** mặc định của API (`command-injection-v0.1`); lệnh `modes` và tùy chọn `--mode` của
  `tools/triage_cli.py` vẫn gọi cặp `multi-cwe-v0.12`/`multi-cwe-v0.13` (tệp đã băm; hai chế độ mới chạy bằng
  `--profile`); nhóm CWE-22 của chế độ rà sâu vẫn là của `multi-cwe-v0.13`, chưa có sổ lý do.

**Nghiệm thu trên stack thật** (`artifacts/cwe78-heldout2/integration/`: `accept_modes.py`, `accept-all.log`,
`accept-modes-runs-all.json`). Chỉ dùng dữ liệu phát triển: mẫu tổng hợp của mục 6, hai snapshot của tập NVD ngày 23/11
(backintime, ajenti) và pygoat. 11 snapshot của tập kiểm thứ hai không được quét. Các phép kiểm được ghi trong script
trước lượt quét của từng lô. 16 lượt quét, 52 phép kiểm, đều đạt.

| Đầu vào | Chế độ | Trạng thái lượt | Mục CWE-78 | Bị gạn | Bước `joern-confirm` | Nhóm CWE-78 so với hồ sơ đơn |
|---|---|---|---:|---|---|---|
| Mẫu tổng hợp | quét thường | `completed` | 10 | 1 (G8 1) | không có bước | như `v0.7` đã lưu |
|  | rà sâu | `completed` | 10 | 5 (G8 1, G9 4) | `completed`, xác nhận 6 | như `v0.8` đã lưu |
|  | rà sâu, worker không có Joern | `completed` | 10 | 1 (G8 1) | `failed` | như `v0.8` không Joern đã lưu |
| backintime | quét thường | `completed` | 68 | 7 (G8 7) | không có bước | như lượt `v0.7` ngày 23/11 |
|  | rà sâu | `completed` | 68 | 11 (G8 7, G9 4) | `completed`, xác nhận 9 | như lượt `v0.8` chạy thử ngày 24/11 |
|  | rà sâu, worker không có Joern | `completed` | 68 | 7 (G8 7) | `failed` | như lượt quét thường ở dòng trên |
| ajenti (lượt Python chạy dở) | quét thường | `partial` | 65 | 21 (G8 21) | không có bước | như lượt `v0.7` ngày 23/11 |
|  | rà sâu | `partial` | 65 | 26 (G8 21, G9 5) | `completed`, xác nhận 24 | như lượt `v0.8` chạy thử ngày 24/11 |
| pygoat | quét thường | `completed` | 4 | 2 (G8 2) | không có bước | không có lượt hồ sơ đơn để so |
|  | rà sâu | `completed` | 4 | 3 (G8 2, G9 1) | `completed`, xác nhận 3 | không có lượt hồ sơ đơn để so |

- **Nhóm CWE-78 giống hồ sơ đơn** ở mọi lượt có mốc so: cùng khóa ứng viên, cùng vị trí, điểm thực thi, công cụ, mức ưu
  tiên, quyết định và quy tắc gạn; từng bước của thành viên có cùng trạng thái và số kết quả.
- **Rà sâu trên worker không có Joern** (image mặc định): lượt quét vẫn `completed`, bước `joern-confirm` ở trạng thái
  `failed`, G9 không gạn gì, và trên backintime nhóm CWE-78 cho đúng quyết định của chế độ quét thường.
- **Các nhóm khác giống chế độ cũ**, so trên cùng snapshot và cùng image:

| Đầu vào | Mục của bốn nhóm khác, quét thường | `v0.19` so với `v0.18` | Mục của bốn nhóm khác, rà sâu | `v0.20` so với `v0.13` |
|---|---|---|---|---|
| ajenti | 1 (cross-site-scripting 1) | giống hệt | 1 (cross-site-scripting 1) | giống hệt |
| pygoat | 11 (cross-site-scripting 3, path-traversal 3, sql-injection 4, ssrf 1) | giống hệt | 12 (cross-site-scripting 3, path-traversal 3, sql-injection 5, ssrf 1) | giống hệt |

- **So với chế độ cũ, nhóm CWE-78 gạn được ở nơi trước đó không gạn gì:** trên ajenti, lượt Python chạy dở khiến bản cũ
  không gạn mục nào (0/65), bản mới gạn 21/65 ở quét thường; trên pygoat
  0/4 thành 2/4, hai mục là lời gọi `subprocess.check_call` với danh sách
  đối số hằng, còn lời gọi của bài thực hành chèn lệnh vẫn ở danh sách rà. Đây là dữ liệu phát triển, không phải số đo.
- **Một sai lệch của kịch bản kiểm.** Lượt thu đầu tiên đạt 28/34 (`accept-joern-first-run.log`): phép kiểm thứ ba so
  trạng thái lượt của nhóm theo ngôn ngữ, một trường mà báo cáo của hồ sơ đơn không có. Phép kiểm được sửa thành so từng
  bước của thành viên (trạng thái và số kết quả); không lượt nào bị quét lại, và mọi phép kiểm khác đạt ngay từ đầu.
- **Thời gian thực tế:** ajenti khoảng 8,5 phút mỗi lượt ở hồ sơ ghép, so với khoảng 2 phút ở hồ sơ đơn; phần thêm là các
  lượt của bốn nhóm còn lại, như ở chế độ cũ.

**Bộ kiểm thử:** dòng 2026-11-24 (đêm) của [validation.md](../validation.md).

**Chưa chạy:** Playwright trên stack đầy đủ cho hai mục mới của form, CI, bản dựng từ bản tải sạch.

**Giới hạn của nghiệm thu:** nó cho thấy hồ sơ ghép chạy đúng đường mã của hồ sơ đơn trên bốn đầu vào phát triển. Nó không
đo hiệu quả; số đo vẫn là của mục 8. Nhánh Joern lỗi hay quá giờ trên mã thật chưa xảy ra. Stack cục bộ đang chạy worker
có Joern; `.env` không đặt `JOERN_IMAGE`, nên một lần dựng lại không kèm biến đó cho worker không có Joern, và khi ấy
chế độ rà sâu quyết định CWE-78 như chế độ quét thường.

## 12. Hướng mở rộng để đạt hai yêu cầu (kế hoạch ngày 24/11, chưa xây gì)

Hai yêu cầu của đề án: (1) giảm cảnh báo sai; (2) phát hiện được lỗi mà một công cụ chạy riêng không phát hiện được.
Mục này nói pipeline còn thiếu gì ở từng yêu cầu và sẽ được mở rộng thế nào. Mọi con số dưới đây là **tính lại trên ba
tập CWE-78 Python đã dùng**, từ đầu ra và nhãn đã lưu, không quét lại
(`artifacts/cwe78-heldout2/integration/replay_agreement_tier.py`, `agreement-tier-replay.json`). Chúng là dữ liệu phát
triển: dùng để chọn việc và đặt cổng, không dùng để kết luận.

### 12.1. Đang ở đâu

| Tập đã dùng (pipeline lúc đo) | Ca | Có công cụ báo đúng vị trí | Mọi công cụ bỏ sót | Mục phải rà | Mục rà cho mỗi ca tìm được |
|---|---:|---:|---:|---:|---:|
| 14 kho GHSA, 20/11 (`v0.5`) | 14 | 11 | 3 | 260 | 23,6 |
| 11 kho NVD, 23/11 (`v0.7`) | 11 | 8 | 3 | 236 | 29,5 |
| 11 kho NVD, 24/11 (`v0.8`) | 11 | 10 | 1 | 197 | 19,7 |
| Cộng | 36 | 29 | 7 | 693 | 23,9 |

- **Yêu cầu 1.** Bước thẩm định gạn 34/270 và 38/235 mục trên hai tập chưa thấy (13–16 %), không gạn nhầm mục nào có
  nhãn đúng. Phần còn lại vẫn dài: khoảng 20–30 mục cho mỗi ca tìm được. So với CodeQL chạy riêng thì không bước gạn nào
  đạt được: trên tập 24/11 CodeQL có 0 cảnh báo sai đã xác nhận.
- **Yêu cầu 2.** Pipeline tìm được nhiều ca hơn CodeQL và Semgrep, nhưng trên tập 24/11 nó bằng đúng Bandit chạy riêng
  (10 ca). Nó chưa tìm được ca nào mà **không công cụ nào** báo: 7/36 ca bị cả ba công cụ chạy riêng bỏ sót (đã đối
  chiếu với cột phát hiện của ba tệp `score.json`).

### 12.2. Bảy ca mọi công cụ bỏ sót

| Ca | Kho | Lời gọi ở vị trí có nhãn | Vì sao không được tính |
|---|---|---|---|
| GHSA-h4mw-j7qp-8mwm | anthropics/claude-agent-sdk-python | `anyio.open_process` | không công cụ nào có điểm thực thi này; lỗi là chèn tùy chọn, không qua shell |
| CVE-2026-7725 | PrefectHQ/prefect | `anyio.run_process` (7 lời gọi) | không công cụ nào có điểm thực thi này; lỗi là chèn đối số, không qua shell |
| CVE-2026-54501 | webrecorder/browsertrix | `asyncio.create_subprocess_shell` | CodeQL có điểm thực thi này nhưng chỉ báo khi thấy luồng từ nguồn nó biết; không luật bắt mẫu nào đã ghim báo lời gọi này |
| CVE-2019-25066 | ajenti/ajenti | `pexpect.spawn` | như trên |
| GHSA-7h8w-hj9j-8rjw | OpenHands/OpenHands | hàm bọc `run` của dự án | Semgrep báo trong thân hàm bọc, không báo ở nơi gọi có dữ liệu ngoài |
| GHSA-wwv8-cqpr-vx3m | modoboa/modoboa | hàm bọc `exec_cmd` của dự án | Bandit báo trong thân hàm bọc, không báo ở nơi gọi |
| CVE-2025-6775 | xiaoyunjie/openvpn-cms-flask | hàm bọc `Cmd.onetime_shell` của dự án | Semgrep và Bandit báo trong thân hàm bọc, không báo ở nơi gọi |

- Bốn ca đầu nằm ở lời gọi tiến trình ngoài `subprocess`/`os`. Luật Semgrep đã ghim (4 tệp) chỉ bắt mẫu của `subprocess` và
  `os`; Bandit bắt mẫu của `subprocess`, `os` và mọi lời gọi có `shell=True` (B604), và không báo ở bốn lời gọi này; thư viện CodeQL 2.27.1 có `asyncio.create_subprocess_*` và `pexpect` làm điểm thực thi, không có
  `anyio`.
- Ba ca sau: công cụ đã báo ở thân hàm bọc dùng chung. Mục đó có trong danh sách rà, nhưng không chỉ tới nơi gọi có lỗi,
  nên theo quy tắc chấm đã chốt thì không tính là phát hiện. Việc cần làm ở đây là **chuyển mục rà tới đúng nơi gọi**,
  không phải tìm một điểm thực thi mới.

### 12.3. Các việc, theo thứ tự đề xuất

| # | Việc | Yêu cầu | Căn cứ trên ba tập đã dùng | Rủi ro, giới hạn |
|---|---|---|---|---|
| A | **Phạm vi rà cho CWE-78 Python.** Mục ở mã kiểm thử ra khỏi danh sách rà, vẫn được lưu, đếm riêng và xuất trong SARIF. Cơ chế `review-scope-v1` đã có cho CWE-89 (`app/triage/review_scope.py`) | 1 | 156/693 mục rà nằm ở mã kiểm thử (96, 5, 55); 0/29 ca rời danh sách. Chỉ 15 mục trong số đó có nhãn: 14 sai, 1 chưa xác định, 0 đúng; 141 mục chưa gán nhãn | Là quyết định phạm vi, không phải bằng chứng "sai". Lỗi thật trong mã kiểm thử sẽ không ở danh sách rà |
| B | **Điểm thực thi do dự án định nghĩa.** B1: báo theo mẫu tại lời gọi tiến trình ngoài `subprocess`/`os` (ghim thêm luật Semgrep chuẩn cho `asyncio`; luật của dự án cho `anyio`, `pexpect`), và bộ định vị nhận các lời gọi đó để chúng có sổ lý do và chứng minh hằng. B2: hàm của dự án có tham số đi thẳng vào lệnh của một lời gọi đã định vị; mục rà chuyển từ thân hàm bọc sang từng nơi gọi có đối số không phải hằng, nơi gọi truyền hằng được bác bỏ | 2 (B2 cũng phục vụ 1) | 7/36 ca mọi công cụ bỏ sót: 4 thuộc B1, 3 thuộc B2. Luật viết sau khi đã thấy các ca này, nên mới là giả thuyết | B1 thêm mục rà. Hai ca `anyio` là chèn tùy chọn/đối số, cần một loại lý do báo mới mà lệnh hằng không bác bỏ hết. Ca chỉ tìm được nhờ luật Semgrep chuẩn mới ghim là "mở rộng bộ luật", phải đếm riêng với ca do luật của dự án tìm |
| C | **Quy tắc gạn cho cơ chế còn lại.** C1: danh sách đối số hằng gán vào tên rồi mới gọi (bộ chứng minh đã nhận, script Joern 0.1 chưa xác nhận). C2: lệnh hay đường dẫn dựng từ `__file__`, thư mục làm việc, thư mục tạm | 1 | Tập 24/11 còn 25 cảnh báo sai đã xác nhận trong danh sách rà: 10 ở mã kiểm thử (việc A lấy), 15 ở ngoài. Trong 15 mục ngoài: tên chương trình từ biến môi trường 8 (một kho), đường dẫn từ `__file__` 3, đối số hằng 3, thư mục làm việc/tạm 1 | Sau A, C chỉ còn với tới khoảng 7 mục ở 2–3 kho của tập này. Nhóm 8 mục cần một giả định mới có tên riêng (biến môi trường do người vận hành đặt), không phải nới A1, và mới thấy ở một kho. Dự báo của G9 từ dữ liệu phát triển (khoảng 10 và 30 mục) đã cao hơn hẳn số đo (5) |
| D | **Hai tầng trong danh sách rà.** Mục có từ hai công cụ trở lên đọc trước | trình bày | Tầng trên: 32, 34, 43 mục cho 6/11, 3/8, 7/10 ca; nhãn 13 đúng–1 sai và 30 đúng–3 sai ở hai tập có nhãn | Không phải bước gạn, không đổi số đo nào. 5, 5 và 3 ca chỉ có ở tầng sau, đúng nhóm ca chỉ Bandit thấy; mục 3.3.15 Chương 3 đã thấy cùng hạn chế |
| E | **Đồng bộ CWE-22 của chế độ rà sâu** với sổ lý do của chế độ quét thường | bảo trì | mục 11 | Đổi quyết định ở trường hợp D6 (kế hoạch nhiều nhóm, mục 41) |

- "Tham số mà mọi nơi gọi truyền hằng" (4 mục sai ở tập 24/11, cả 4 ở mã kiểm thử) không là một việc riêng: nó là nửa
  "bác bỏ" của B2.
- Việc D lặp lại ở độ chính xác (ít nhãn sai ở tầng trên) nhưng không lặp lại ở độ phủ (3/8 ca trên tập 23/11), nên không
  phải hướng chính.

### 12.4. Cổng trên dữ liệu phát triển, trước khi xây tiếp từng việc

Như mục 5: mỗi việc phải qua một cổng trên ba tập đã dùng trước khi được đưa vào luồng quét. Ngưỡng ghi ở đây, trước khi
viết mã.

| Việc | Cổng | Trạng thái |
|---|---|---|
| A | Không ca nào rời danh sách rà; không mục có nhãn đúng nào ở mã kiểm thử | Đã qua trên cả ba tập, nhưng vế nhãn chỉ dựa trên 15 mục có nhãn ở hai tập. Đã xây (mục 13) |
| B1 | Báo đúng vị trí có nhãn ở ít nhất 3/4 ca (vế này gần như chắc đạt, vì luật được viết từ chính bốn ca đó; vế có thông tin là vế sau); thêm không quá 3 mục rà mỗi kho, tính trung bình trên 36 kho, sau khi sổ lý do và việc A đã áp dụng | Chưa làm |
| B2 | Có mục rà ở nơi gọi có nhãn của ít nhất 2/3 ca; tổng số mục rà của ba kho đó không tăng quá số nơi gọi có đối số không phải hằng; không nơi gọi có nhãn nào bị bác bỏ | Chưa làm |
| C | Bác bỏ ít nhất 5 trong 15 mục sai ngoài mã kiểm thử, ở ít nhất 2 kho; không mục có nhãn đúng hay ở vị trí có nhãn nào bị bác bỏ, trên cả hai tập có nhãn | Chưa làm |

Không qua cổng thì dừng việc đó và ghi lại, không nới ngưỡng.

### 12.5. Sau các việc này, "đạt" nghĩa là gì

- **Yêu cầu 1:** phần gạn theo bằng chứng và phần ngoài phạm vi rà cùng tăng, không mất ca, không gạn mục đúng nào.
  Việc A một mình, tính lại trên tập 24/11: 197 → 142 mục, tức 14,2 mục cho mỗi ca thay vì 19,7. Mốc "ít cảnh báo sai
  hơn CodeQL" vẫn không đạt được và không nên là tiêu chí; mốc so sánh được là số mục phải rà cho mỗi ca tìm được.
- **Yêu cầu 2:** pipeline báo đúng vị trí ở ít nhất một phần các ca mà cả ba công cụ chạy riêng đều bỏ sót. Chỉ việc B
  làm được điều này. Chừng nào chưa đo trên dữ liệu mới, câu đúng vẫn là "phần phát hiện thêm đến từ Bandit".

### 12.6. Cách đưa vào và cách đo

- Mỗi việc là một khóa mới trong một phiên bản thành viên mới (`command-injection-v0.9`), ghép vào hồ sơ mới
  (`multi-cwe-v0.21` quét thường, `multi-cwe-v0.22` rà sâu). `v0.7`, `v0.8` và các mô-đun đã băm không đổi hành vi khi
  không có khóa.
- **Hai quy tắc của việc A phải chốt trong giao thức.** Thứ tự: thẩm định trước, phạm vi sau, để số "gạn theo bằng
  chứng" so được với các đợt trước (18/38 mục bị gạn ở tập 24/11 nằm ở mã kiểm thử; chúng vẫn là "gạn theo bằng
  chứng"). Cùng phạm vi cho mọi nhánh so sánh: nếu danh sách của pipeline bỏ mã kiểm thử thì danh sách của CodeQL,
  Semgrep, Bandit và hợp ba công cụ cũng bỏ, nếu không mức giảm chỉ là một bộ lọc đường dẫn.
- **Lượng dữ liệu Python còn lại không đủ cho yêu cầu 2.** 224 kho đã cho 11 ca. Nguồn còn lại là khoảng 125 kho NVD
  khớp từ khóa rộng, chất lượng thấp hơn, và khoảng 50 kho chỉ có advisory của chính kho: ước chừng 6 ca. Với tỷ lệ
  7/36, trong đó có khoảng một ca mọi công cụ bỏ sót. Vì vậy trên Python, phép đo tiếp theo chỉ có thể kết luận về yêu
  cầu 1 (A, B2 phần bác bỏ, C); phần phát hiện của B hoặc được đo trên JavaScript/TypeScript, nơi nguồn advisory còn
  nhiều hơn, hoặc vẫn là giả thuyết. Kết quả "chưa đủ dữ liệu" phải được ghi trước trong giao thức là một kết quả hợp
  lệ.
- A, B, C của Python đi cùng một phiên bản và được đo **một lần** trên nguồn còn lại đó, theo giao thức chốt trước như
  của mục 8: ngưỡng ít nhất 2 kho và 8 ca cho mọi kết luận dương; đếm riêng "gạn theo bằng chứng" và "ngoài phạm vi
  rà"; đối chứng "một công cụ chạy riêng" là ba công cụ với đúng bộ luật đã ghim của `v0.7`; mọi mục bị gạn hay ra
  khỏi phạm vi ở vị trí có nhãn là lỗi an toàn, tính ở mọi cỡ mẫu.
- Sau đó: chuyển cùng thiết kế (phạm vi rà, sổ lý do, điểm thực thi riêng) sang CWE-78 JavaScript/TypeScript.

### 12.7. Không làm trong hướng này

- Nhóm rà trước theo luồng (mục 1): phép thử ngày 23–24/11 đã cho kết luận dừng. Việc B2 chỉ đi một bước từ tham số tới
  lệnh trong cùng hàm, không dựng lại luồng dữ liệu.
- Dùng tầng "≥ 2 công cụ" làm bộ lọc: nó bỏ 3–5 ca mỗi tập.
- Đo lại bất kỳ cấu hình nào trên ba tập đã dùng để lấy số báo cáo.

## 13. Cách đọc hai yêu cầu của chủ đề án, và việc A: phạm vi rà cho CWE-78 Python (2026-11-25)

### 13.1. Cách đọc hai yêu cầu (chủ đề án nêu ngày 24/11, khi chọn việc A)

- Yêu cầu "tốt hơn một công cụ" được hiểu là tốt hơn **một số công cụ tiêu biểu**, so từng công cụ một. Không cần hơn
  mọi công cụ, và không vì một công cụ mà phủ nhận phần pipeline hơn các công cụ khác.
- Mục tiêu chính vẫn là **giảm cảnh báo sai**; yêu cầu phát hiện không được bỏ quên.
- Được phép thử mọi cách để cải thiện pipeline theo hai yêu cầu.

Hệ quả cho tài liệu: tiêu chí đã chốt của các phép đo trước (K3 và các tiêu chí khác) giữ nguyên như đã ghi, kết luận
của chúng không được viết lại. Cách đọc này dùng cho bảng so từng công cụ dưới đây và sẽ là tiêu chí của giao thức kế
tiếp.

### 13.2. Pipeline so với từng công cụ, trên hai tập chưa thấy có nhãn

Tính lại từ đầu ra và nhãn đã lưu (`artifacts/cwe78-scope/per_tool.py`, `per-tool.json`); không quét lại. Hai tập đã
được chấm trước khi có cách đọc ở 13.1, nên đây là đọc lại số đã có, không phải phép đo mới. "Nhãn sai" là cận dưới:
không phải mục nào cũng được gán nhãn. Ba cột cuối bỏ mã kiểm thử khỏi **mọi** danh sách, kể cả của từng công cụ.

**Tập NVD ngày 23/11 (11 ca):**

| Danh sách | Ca tìm được | Mục phải rà | Mục mỗi ca | Nhãn đúng | Nhãn sai | Bỏ mã kiểm thử: mục | Mục mỗi ca | Nhãn sai |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeQL | 2/11 | 8 | 4,0 | 6 | 0 | 8 | 4,0 | 0 |
| Semgrep | 1/11 | 27 | 27,0 | 8 | 1 | 27 | 27,0 | 1 |
| Bandit | 8/11 | 270 | 33,8 | 31 | 67 | 265 | 33,1 | 63 |
| Hợp ba công cụ | 8/11 | 270 | 33,8 | 31 | 67 | 265 | 33,1 | 63 |
| Pipeline `v0.5` | 8/11 | 270 | 33,8 | 31 | 67 | 265 | 33,1 | 63 |
| Pipeline `v0.7` | 8/11 | 236 | 29,5 | 31 | 33 | 231 | 28,9 | 29 |

**Tập NVD ngày 24/11 (11 ca):**

| Danh sách | Ca tìm được | Mục phải rà | Mục mỗi ca | Nhãn đúng | Nhãn sai | Bỏ mã kiểm thử: mục | Mục mỗi ca | Nhãn sai |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeQL | 2/11 | 19 | 9,5 | 19 | 0 | 19 | 9,5 | 0 |
| Semgrep | 6/11 | 41 | 6,8 | 27 | 4 | 38 | 6,3 | 1 |
| Bandit | 10/11 | 234 | 23,4 | 40 | 62 | 161 | 16,1 | 34 |
| Hợp ba công cụ | 10/11 | 235 | 23,5 | 40 | 63 | 162 | 16,2 | 35 |
| Pipeline `v0.7` | 10/11 | 202 | 20,2 | 40 | 30 | 145 | 14,5 | 18 |
| Pipeline `v0.8` | 10/11 | 197 | 19,7 | 40 | 25 | 142 | 14,2 | 15 |

Đọc theo từng công cụ, với danh sách rà của `v0.7` (tập 23/11) và `v0.8` (tập 24/11):

- **So với Bandit**, công cụ tìm được nhiều ca nhất: pipeline tìm cùng số ca (8 và 10), với ít mục hơn
  (236 so với 270; 197 so với 234) và ít cảnh báo sai đã xác nhận hơn (33 so với 67; 25 so với 62). Hơn ở
  yêu cầu 1, bằng ở yêu cầu 2, trên cả hai tập.
- **So với Semgrep:** pipeline tìm nhiều ca hơn (8 so với 1; 10 so với 6): hơn ở yêu cầu 2. Đổi lại nhiều mục và nhiều cảnh báo sai
  hơn (33 so với 1; 25 so với 4).
- **So với CodeQL:** pipeline tìm nhiều ca hơn (8 so với 2; 10 so với 2): hơn ở yêu cầu 2. CodeQL có ít mục hơn hẳn và 0
  cảnh báo sai đã xác nhận.
- **Không công cụ nào tìm được ca mà pipeline bỏ.** Không công cụ nào hơn pipeline ở cả hai yêu cầu: CodeQL và
  Semgrep tìm ít ca hơn, Bandit có nhiều cảnh báo sai hơn.

Bốn điều phải đọc kèm:

- Phép so với Bandit là kết quả trước–sau của mục 3.3.18 và 3.3.22 dưới một tên khác, không phải bằng chứng mới: danh
  sách của Bandit là 270/270 và 234/235 mục của hợp ba công cụ.
- 33/38 mục bị gạn ở tập 24/11 cần giả định A1 (môi trường chạy tin cậy).
- Nhãn do AI gán; "nhãn sai" chỉ là cận dưới.
- Cách đọc theo từng công cụ được nêu sau khi cả hai tập đã chấm.

### 13.3. Việc A đã xây: phạm vi rà sau thẩm định

- **Hồ sơ mới (lúc xây là thử nghiệm, không phải mặc định; là chế độ của form từ 25/11, mục 15):** `command-injection-v0.9` là `v0.7` thêm một khóa trong cấu hình
  Python, `"review_scope": "review-scope-v1"`; `command-injection-v0.10` là `v0.8` thêm cùng khóa đó.
  `multi-cwe-v0.21` là `multi-cwe-v0.19` với `v0.9`; `multi-cwe-v0.22` là `multi-cwe-v0.20` với `v0.10`. Thời gian tối
  đa không đổi (13 740 và 15 540 giây).
- **Quy tắc** (`backend/app/triage/scoped_review.py`, `backend/app/workflows/scans/scope_step.py`): sau thẩm định, mục
  CWE-78 Python **còn ở danh sách rà** mà nằm ở mã kiểm thử (`test/`, `tests/`, `testing/`, `test_*.py`, `*_test.py`,
  `conftest.py`) nhận trạng thái `out_of_scope`.
  - Thứ tự: thẩm định trước, phạm vi sau. Mục đã bị gạn theo bằng chứng giữ nguyên bản ghi, dù ở tệp nào, nên số "gạn
    theo bằng chứng" so được với các đợt trước.
  - Mục ngoài phạm vi giữ khóa, cảnh báo, mức ưu tiên và sổ lý do; được lưu, liệt kê theo tệp trong báo cáo, xuất trong
    `/report.sarif` kèm `reviewScope` và suppression, và đếm riêng. Nó không ở danh sách rà và không tính là đã gạn.
  - JavaScript/TypeScript không có phạm vi. Cảnh báo của lượt chạy hỏng trước khi được thẩm định vẫn được giữ để rà.
- **Tệp đã khóa.** `review_scope.py` (đã băm bởi phép đo CWE-89 ngày 20/11) được gọi lại, không sửa. Không tệp nào
  trong 57 tệp của giao thức mục 8 đổi, kể cả `analysis.py` và `adjudicate.py`. Bước mới nằm ở một hàm,
  `scope_step.scope_and_store`, mà cả ba nơi gọi `scan_language` đều đi qua: `task.py` (hồ sơ đơn), `families.py`
  (thành viên chính của hồ sơ ghép) và công cụ dòng lệnh `scripts/scan_families.py`. Ba tệp điều phối và đăng ký
  (`profile.py`, `task.py`, `families.py`) có trong manifest của các đợt cũ hơn và đã khác các bản đó; chưa kiểm
  được từng manifest lệch từ lúc nào (`artifacts/cwe78-scope/manifest-check.txt`). Thay đổi là bổ sung và bật bằng
  khóa hồ sơ: hồ sơ không có khóa cho đúng kết quả cũ.
- **Phạm vi rà không phải bằng chứng.** Nó là quyết định về tệp nào được rà trước. Lỗi thật trong mã kiểm thử sẽ không
  ở danh sách rà của hai hồ sơ này, nhưng vẫn ở trong lượt quét.

### 13.4. Nghiệm thu trên stack thật (dữ liệu phát triển)

`artifacts/cwe78-scope/`: `predict.py` ghi kết quả mong đợi của từng ứng viên vào `predicted.json` trước mọi lượt quét
(`PREDICTED.sha256`), từ các lượt quét không có phạm vi đã lưu; `accept_scope.py` so từng lượt quét mới với nó. Với
ipython, chưa có lượt hồ sơ ghép nào được lưu, nên mỗi cặp (có và không có phạm vi) được quét mới và so bằng cùng quy
tắc. 14 lượt quét, 64 phép kiểm, đều đạt. Không snapshot nào của tập kiểm thứ hai được quét.

| Đầu vào | Hồ sơ | Trạng thái lượt | Mục CWE-78: còn rà | Gạn theo bằng chứng | Ngoài phạm vi rà | Mục bị gạn nằm ở mã kiểm thử (giữ nguyên) | Mục của nhóm khác |
|---|---|---|---:|---:|---:|---:|---:|
| Mẫu tổng hợp | quét thường | `completed` | 9 | 1 | 0 | 0 | 0 |
|  | rà sâu | `completed` | 5 | 5 | 0 | 0 | 0 |
| backintime | quét thường | `completed` | 60 | 7 | 1 | 0 | 0 |
|  | rà sâu | `completed` | 57 | 11 | 0 | 1 | 0 |
| ajenti (lượt Python chạy dở) | quét thường | `partial` | 44 | 21 | 0 | 0 | 1 |
|  | rà sâu | `partial` | 39 | 26 | 0 | 0 | 1 |
| pygoat | quét thường | `completed` | 2 | 2 | 0 | 0 | 11 |
|  | rà sâu | `completed` | 1 | 3 | 0 | 0 | 12 |
| ipython | quét thường | `completed` | 51 | 7 | 17 | 0 | 1 |
|  | rà sâu | `completed` | 50 | 8 | 17 | 0 | 1 |
|  | hồ sơ đơn `v0.10` | `completed` | 50 | 8 | 17 | 0 | 0 |
| web2py (lượt chạy dở) | hồ sơ đơn `v0.10` | `partial` | 8 | 11 | 2 | 0 | 0 |

- **Mọi ứng viên đúng như dự đoán:** cùng khóa, vị trí, công cụ, mức ưu tiên và quy tắc gạn với lượt không có phạm vi;
  chỉ các mục CWE-78 Python còn rà ở mã kiểm thử đổi trạng thái: 1 mục ở backintime, 17 mục ở mỗi lượt ipython, 2
  mục ở web2py.
- **ipython:** danh sách rà của nhóm CWE-78 từ 68 còn 51 mục ở quét thường, và từ 67 còn 50 ở rà sâu; số
  mục gạn theo bằng chứng không đổi (7 và 8).
- **Thứ tự được giữ:** ở backintime, một mục ở mã kiểm thử ra khỏi danh sách rà ở quét thường; ở rà sâu chính mục đó
  đã bị G9 gạn và vẫn là "đã gạn".
- **Nhóm khác không đổi**, và báo cáo cùng SARIF đánh dấu đúng các mục ngoài phạm vi, không mục nào khác.
- **Tệp lưu của lượt quét** (`python/assessments.json`) ghi đúng trạng thái `out_of_scope`, quyết định
  `S1_OUTSIDE_REVIEW_SCOPE` và bản ghi `review_scope` (`read_stored.py`); giao diện hiện mục ngoài phạm vi với sổ lý do.
- **Sau nghiệm thu, lời gọi được gom về một hàm** (`scope_and_store`) để công cụ dòng lệnh phát triển cũng đi qua. Stack
  được dựng lại từ mã cuối và bốn lượt ngắn được quét lại (backintime, ba lượt ipython): 17/17 phép kiểm đạt
  (`final-image/accept.log`).

Bộ kiểm thử: dòng 2026-11-25 của [validation.md](../validation.md). Chưa chạy: Playwright trên stack đầy đủ, CI.

### 13.5. Hệ quả cho các việc còn lại

- **Chưa đổi chế độ quét.** `multi-cwe-v0.19` và `multi-cwe-v0.20` vẫn là hai chế độ của form. Ngày 25/11 chủ đề án
  chọn **đo trước** khi đưa `v0.21`/`v0.22` lên làm chế độ (mục 13.6).
- **Việc A được đo sau đó, trên tập kiểm thứ ba (mục 14).** Con số ở 13.2 (ba cột cuối) vẫn là tính lại trên tập đã dùng: pipeline có phạm
  vi còn 142 mục cho 10 ca (14,2 mục mỗi ca), so với 161 mục của Bandit sau khi bỏ cùng các tệp.
- **Việc D (hai tầng) theo cách đọc mới.** Tầng "từ hai công cụ trở lên" gần như là danh sách của Semgrep cộng các
  mục CodeQL và Bandit cùng báo. Trên tập 23/11 nó chứa trọn danh sách của Semgrep: 34 mục, 3 ca, 1 nhãn sai, so với
  27 mục, 1 ca, 1 nhãn sai. Trên tập 24/11 nó bỏ một mục chỉ Semgrep báo và thêm ba mục CodeQL cùng Bandit: 43 mục,
  7 ca, 3 nhãn sai, so với 41 mục, 6 ca, 4 nhãn sai. Nó cho một danh sách đọc trước ngắn, nhưng không phải kết quả
  mới so với Semgrep; vẫn là trình bày, không phải bước gạn.
- **Việc B** vẫn là cách duy nhất để hơn Bandit về số ca. Theo cách đọc ở 13.1, yêu cầu 2 đã được đáp ứng so với
  CodeQL và Semgrep, nên B không còn là điều kiện để kết luận về yêu cầu 2.
- **Giao thức kế tiếp** ghi tiêu chí theo từng công cụ: với mỗi công cụ, pipeline hơn ở yêu cầu nào, bằng ở yêu cầu
  nào, thua ở yêu cầu nào; cùng phạm vi tệp cho mọi danh sách.

### 13.6. Đo trước khi đổi chế độ: tập kiểm thứ ba (bản nháp giao thức, chưa chốt)

- **Nguồn còn lại**, đếm ngày 25/11 từ siêu dữ liệu đã lưu (`artifacts/cwe78-heldout3/probe/count_pool.py`): 173 kho
  chưa đụng tới ở bốn tầng chưa dùng (NVD theo từ khóa rộng có liên kết commit 57, chỉ có liên kết pull request 15;
  advisory `pip` theo từ khóa rộng 17; NVD gắn CWE-78/77 chỉ dẫn tới advisory của chính kho 84). Dự kiến 6–9 ca.
- **Bản nháp giao thức:** `artifacts/cwe78-heldout3/PROTOCOL-DRAFT.md`. Chưa mở danh sách ứng viên, bản vá hay mã nguồn
  nào; chưa có lượt quét nào.
  - Cấu hình: CodeQL, Semgrep, Bandit chạy riêng, và bốn hồ sơ ghép `multi-cwe-v0.19` đến `v0.22`. Lần đầu hồ sơ ghép
    được đo trên tập kiểm.
  - Tiêu chí riêng của phạm vi rà: toàn vẹn, an toàn (không ca nào rời danh sách rà, không mục ngoài phạm vi nào có nhãn
    đúng) và hiệu quả (kích thước trước–sau, nhãn của mục bị đưa ra). Phạm vi rà không tự tạo ra kết luận "hơn một công
    cụ", vì khi so phải bỏ cùng tệp khỏi danh sách của công cụ.
  - Bảng so theo từng công cụ, theo cách đọc ở 13.1; ngưỡng 8 ca cho kết luận dương về phát hiện được giữ, nên phần
    phát hiện nhiều khả năng sẽ ghi "chưa đủ dữ liệu".
  - Quy tắc khuyến nghị cho việc đổi chế độ được ghi trước.
- **Cái giá:** đây là nguồn Python độc lập cuối cùng đã biết. Sau phép đo, việc B và C không còn tập Python độc lập để
  đo.
- **Không gộp thêm phạm vi rộng hơn vào phép đo.** Tính lại trên ba tập đã dùng
  (`artifacts/cwe78-scope/replay_nonproduct.py`, không quét): ngoài mã kiểm thử, mã ví dụ, tài liệu và benchmark chỉ có
  1, 0 và 4 mục rà; nhóm tệp dựng có một mục nhãn đúng; nhóm thư mục `scripts`/`tools`/`utils` có 31, 15 và 18 mục
  nhưng sẽ làm 2 ca của tập 20/11 rời danh sách rà. Tức mở rộng phạm vi hoặc không đáng, hoặc không an toàn.
- **Chủ đề án đã chốt bản nháp ngày 25/11;** kết quả ở mục 14.

## 14. Kết quả trên tập kiểm thứ ba (2026-11-25): phạm vi rà và hai hồ sơ ghép

Chủ đề án chốt bản nháp giao thức ngày 25/11. Giao thức được băm lúc 19:50:25Z ngày 24/11 (giờ UTC; 92 tệp, image khóa
`cwe78-heldout3-lock`), trước khi mở bất kỳ ứng viên nào. Báo cáo: `artifacts/cwe78-heldout3/REPORT-HELDOUT3.md`;
bảng: `REPORT-TABLES.md`; sai lệch: `DEVIATIONS.md`.

**Tập kiểm.** Xét hết 173 kho chưa đụng tới của bốn tầng nguồn còn lại. 24 kho có bản vá Python; **1 kho thành ca**
(codecov/codecov-python, CVE-2019-10800). Tập R gồm ca đó và sáu kho không thành ca lấy theo thứ tự băm. Dự báo của
giao thức là 6–9 ca.

**Chạy.** 7 snapshot, mỗi snapshot một lần mỗi cấu hình: 21 lượt CodeQL, Semgrep, Bandit chạy riêng và 28 lượt của bốn
hồ sơ ghép. Một kho cho lượt chạy dở. Nhãn: 30 gói, hai tác tử, trùng nhau 29/30.

| Danh sách | Ca tìm được | Mục phải rà | Nhãn sai | Bỏ mã kiểm thử: mục | Nhãn sai |
|---|---:|---:|---:|---:|---:|
| CodeQL | 0/1 | 0 | 0 | 0 | 0 |
| Semgrep | 0/1 | 1 | 0 | 1 | 0 |
| Bandit | 0/1 | 156 | 26 | 70 | 9 |
| Quét thường `multi-cwe-v0.19` | 0/1 | 147 | 18 | 66 | 5 |
| Rà sâu `multi-cwe-v0.20` | 0/1 | 121 | 11 | 64 | 4 |
| Quét thường có phạm vi `multi-cwe-v0.21` | 0/1 | 66 | 5 | 66 | 5 |
| Rà sâu có phạm vi `multi-cwe-v0.22` | 0/1 | 64 | 4 | 64 | 4 |

| Tiêu chí | Kết quả |
|---|---|
| I: hồ sơ có phạm vi bằng hồ sơ gốc cộng đúng các mục đổi trạng thái | Đạt ở cả 7 kho |
| S1: không ca nào rời danh sách rà vì phạm vi | Đạt theo nghĩa rỗng: ca duy nhất không được danh sách nào tìm thấy |
| S2: không mục ngoài phạm vi nào trúng vị trí có nhãn hay có nhãn đúng | Đạt (0 mục) |
| E1: danh sách rà ngắn hơn ở ít nhất 2 kho | Đạt: 3 kho; 147 → 66 mục (quét thường), 121 → 64 mục (rà sâu) |
| E2: ít nhất 10 mục ngoài phạm vi có nhãn sai, không mục nào đúng | Đạt: 13 sai, 1 chưa xác định, 0 đúng; 67/81 mục chưa gán nhãn |
| M2: không mất ca so với hợp ba công cụ | Đạt theo nghĩa rỗng |
| M3: không mục bị gạn nào đúng | Đạt (0 mục) |
| M4: nhãn sai giảm ở ít nhất 2 kho | Đạt (3 kho ở quét thường, 4 kho ở rà sâu) |
| Phát hiện so với từng công cụ | Chưa đủ dữ liệu (1 ca, không ai tìm được) |
| Cảnh báo sai so với Bandit | Quét thường 18 so với 26: hơn; rà sâu 11 so với 26: hơn; có phạm vi 5 so với 9: chưa đủ dữ liệu; rà sâu có phạm vi 4 so với 9: hơn |
| Cảnh báo sai so với CodeQL và Semgrep | Kém: hai công cụ gần như không báo gì trên tập này (0 và 1 mục) |
| **Khuyến nghị theo quy tắc chốt trước** | **đủ điều kiện đổi** |

**Phải đọc kèm khuyến nghị:**

- **S1 và M2 chỉ đạt theo nghĩa rỗng.** Không danh sách nào tìm được ca duy nhất, nên không có ca nào để mất. Bằng
  chứng "phạm vi rà không làm mất ca" vẫn chỉ là phép tính lại trên ba tập đã dùng (29 ca, không ca nào rời danh sách).
- **Hiệu quả tập trung ở ba kho**, chủ yếu hai kho; ba kho không có mục CWE-78 nào ở mã kiểm thử, và ở tqdm cả 3 mục ở
  mã kiểm thử đã bị gạn theo bằng chứng nên giữ nguyên.
- **Kho có nhiều mục ngoài phạm vi nhất là kho chạy dở.** Ở mistralai/mistral-vibe, bước CodeQL và bước bằng chứng
  Semgrep của nhóm CWE-78 dừng ở `partial` trong cả bốn hồ sơ; kho này có 47/81 và 38/57 mục ngoài phạm vi. Mọi mục ở
  đó đến từ Bandit, bước này hoàn tất, nên việc một mục nằm ở mã kiểm thử không phụ thuộc bước chạy dở. Nhưng nếu bước
  bằng chứng chạy trọn, một phần số mục này có thể đã bị gạn theo bằng chứng thay vì ra ngoài phạm vi.
- **Hồ sơ quét thường có phạm vi chưa có kết luận "hơn" so với Bandit.** Sau khi bỏ cùng tệp khỏi danh sách của
  Bandit: 5 so với 9 nhãn sai, chưa đủ dữ liệu (chỉ 1 kho ít hơn); rà sâu có phạm vi 4 so với 9, hơn.
- **Khi bật phạm vi rà, rà sâu gần bằng quét thường:** 24/26 mục G9 gạn nằm ở mã kiểm thử (filesystem_spec 15,
  mistral-vibe 9), nên danh sách rà là 66 và 64 mục.
- **Nhãn do AI gán**, người gán nhãn không mù với bối cảnh của dự án; chỉ 14/81 mục ngoài phạm vi được gán nhãn.
- **Phạm vi rà là quyết định về tệp**, không phải bằng chứng rằng cảnh báo sai. Khi bỏ cùng tệp khỏi danh sách của
  Bandit, khoảng cách còn 70 so với 66 và 64 mục.
- **Năm sai lệch** so với giao thức được ghi ở `DEVIATIONS.md`; đáng kể nhất là cách đọc advisory của tầng W4 (S3).

**Bước thẩm định trong hồ sơ ghép**, lần đầu đo ở dạng này: quét thường gạn 9 mục (8 có nhãn sai, 0 đúng); rà
sâu gạn 35 mục, trong đó G9 26 mục (15 có nhãn sai, 0 đúng, 20 chưa gán nhãn). G9 gạn nhiều hơn hẳn tập
kiểm thứ hai (5 mục); 24/26 mục nằm ở mã kiểm thử của hai kho.

**Hệ quả.**

- Quy tắc chốt trước cho khuyến nghị "đủ điều kiện đổi" đối với `multi-cwe-v0.21`/`v0.22`. Quyết định đổi chế độ quét
  là của chủ đề án: chủ đề án quyết định đổi ngày 25/11 (mục 15).
- Tài liệu đi kèm hồ sơ (`COMPOSITION.md` của `multi-cwe-v0.19`, `v0.21`, `v0.22`; `PROFILE.md` của
  `command-injection-v0.9`, `v0.10`) vẫn ghi "chưa đo": chúng đã băm trong `profile.json` và trong giao thức nên
  không sửa. Trạng thái hiện tại là mục này và mục 15.
- Yêu cầu phát hiện không có số liệu mới: tập này không thêm được gì ngoài một ca nữa mà cả ba công cụ đều bỏ sót
  (lệnh đi qua hàm chạy lệnh dùng chung của dự án, như ba ca dạng hàm bọc ở mục 12.2).
- 173 kho này và 224 kho của tập kiểm thứ hai không dùng lại được. Nguồn Python độc lập đã biết đã hết; việc B và C
  của mục 12 chỉ còn đo được trên JavaScript/TypeScript.

## 15. Đổi hai chế độ quét sang hồ sơ có phạm vi rà (2026-11-25)

**Quyết định của chủ đề án (25/11, sau khi xem kết quả mục 14):** đổi. Chế độ quét thường là `multi-cwe-v0.21`, chế độ
rà sâu là `multi-cwe-v0.22`.

| Chế độ | Hồ sơ ghép | Cấu thành | Thời gian tối đa |
|---|---|---|---:|
| Quét thường, mặc định của form | `multi-cwe-v0.21` | `multi-cwe-v0.19` với thành viên CWE-78 `command-injection-v0.9` | 13 740 giây |
| Rà sâu | `multi-cwe-v0.22` | `multi-cwe-v0.20` với thành viên CWE-78 `command-injection-v0.10` | 15 540 giây |

**Đã đổi.**

- **Form:** `multi-cwe-v0.21` là mục đầu và là mặc định, `multi-cwe-v0.22` là mục thứ hai. `multi-cwe-v0.19` và
  `multi-cwe-v0.20` còn trong danh sách với nhãn "bản trước 25/11", đứng trước hai bản "trước 24/11". Mô tả của hai
  chế độ ghi rõ mục ngoài phạm vi rà không tính là đã gạn, và kèm số đo của mục 14.
- **Hợp đồng API:** mô tả của trường `profile` (`schemas.py`), `frontend/openapi.json` và kiểu API sinh lại.
- **Không đổi:** mặc định của API (`command-injection-v0.1`), mọi hồ sơ, mọi mô-đun đã băm, image worker, và lệnh
  `modes` của `tools/triage_cli.py` (tệp đã băm, vẫn gọi cặp `multi-cwe-v0.12`/`multi-cwe-v0.13`; hai chế độ hiện hành
  chạy bằng `--profile`).

**Căn cứ và giới hạn, đọc kèm quyết định.**

- **Căn cứ:** quy tắc chốt trước của mục 14 cho "đủ điều kiện đổi", và cách đọc hai yêu cầu ở mục 13.1 (mục tiêu chính
  là giảm số mục phải rà).
- **Phạm vi rà là quyết định theo tệp, không phải bằng chứng rằng cảnh báo sai.** Mục ngoài phạm vi vẫn được lưu, có
  trong SARIF và được đếm riêng; chọn hồ sơ "bản trước 25/11" là có lại danh sách cũ.
- **"Không ca nào rời danh sách rà" trên tập kiểm thứ ba chỉ đạt theo nghĩa rỗng:** ca duy nhất không danh sách nào tìm
  được. Bằng chứng còn lại là phép tính lại trên ba tập đã dùng (29 ca, không ca nào rời danh sách), tức dữ liệu phát
  triển.
- **So với Bandit sau khi bỏ cùng tệp:** hồ sơ quét thường có phạm vi 5 so với 9 nhãn sai, chưa đủ dữ liệu (1 kho); rà
  sâu có phạm vi 4 so với 9, hơn.
- **Khi bật phạm vi rà, rà sâu gần bằng quét thường:** trên tập đó 64 so với 66 mục, vì 24/26 mục G9 gạn nằm ở mã kiểm
  thử. Rà sâu vẫn cần worker dựng kèm Joern; không có Joern thì G9 không gạn gì.
- **Số đo có giới hạn riêng:** kho có nhiều mục ngoài phạm vi nhất chạy dở ở CodeQL và bước bằng chứng Semgrep; 67/81
  mục bị đưa ra chưa gán nhãn; nhãn do AI gán.
- **Tài liệu đã khóa không sửa:** `COMPOSITION.md` của `multi-cwe-v0.21` và `multi-cwe-v0.22` vẫn ghi "thử nghiệm" và
  "không phải chế độ của form"; của `multi-cwe-v0.19` và `multi-cwe-v0.20` vẫn gọi chúng là hai chế độ. Trạng thái
  hiện tại là mục này.

**Kiểm tra sau khi đổi:** [docs/validation.md](../validation.md), dòng "2026-11-25 (đổi chế độ quét)".

## 16. Mở rộng trên năm nhóm lỗi: ba cổng chốt trước trên dữ liệu đã lưu (2026-11-25)

**Yêu cầu của chủ đề án (25/11):** mở rộng và thử nghiệm tiếp để pipeline đạt hai yêu cầu **trên nhiều nhóm lỗi**, không
dồn vào một nhóm.

Mọi con số của mục này là **dữ liệu phát triển**: tính lại từ đầu ra đã lưu của các đợt đã chấm, hoặc một nhánh mới
chạy trên tập đã dùng. Chúng dùng để chọn việc, không để kết luận hiệu quả, và không thay số liệu nào của các đợt gốc.
Ba cổng được viết và băm trước khi tính (`artifacts/multi-family/GATES.md` 03:24:43Z, `GATES-2.md` 03:51:06Z,
`GATES-3.md` 07:58:37Z); kết luận và mười một sai lệch ở `DEVIATIONS.md`. Báo theo từng nhóm, không cộng dồn.

### 16.1. Hiện trạng của hai chế độ quét, theo nhóm

| Nhóm | Ngôn ngữ | Công cụ phát hiện | Gộp | Gạn theo bằng chứng | Phạm vi rà |
|---|---|---|---|---|---|
| CWE-78 | Python | CodeQL, Semgrep, Bandit | theo lời gọi | G1–G3, G8, G9 (rà sâu) | có |
| CWE-78 | JS/TS | CodeQL, Semgrep, ESLint | theo lời gọi | lệnh hằng | không |
| CWE-22 | Python | CodeQL | không | bằng chứng an toàn | không |
| CWE-22 | JS/TS | CodeQL | không | G6 | không |
| CWE-89 | Python | CodeQL, Semgrep (rà sâu: thêm Bandit) | theo lời gọi SQL | không | không |
| CWE-89 | JS/TS | CodeQL, Semgrep | không | không | không |
| CWE-79 | JS/TS | CodeQL | không | không | không |
| CWE-918 | Python, JS/TS | CodeQL | không | không | không |

Hai điểm lệch: ở CWE-22, CWE-79 và CWE-918 pipeline chỉ chạy một công cụ, nên ở đó nó không thể hơn "một công cụ" về
phát hiện; và phạm vi rà mới có ở một ô.

### 16.2. Cổng 1: phạm vi rà cho mã kiểm thử không phải cơ chế chung

Mục ở mã kiểm thử trên mục phải rà của pipeline, từng đợt đã lưu (`gate-table.json`, `gate-verdicts.json`):

| Ô | Mục ở mã kiểm thử / mục phải rà | Số kho có mục ở mã kiểm thử |
|---|---|---|
| CWE-78 Python | 96/260, 5/236, 55/197; đo trên tập kiểm thứ ba: 81/147 | tập kiểm thứ ba: 3/7 |
| CWE-89 Python | 557/1 716; 74/228 và 155/615; 564/1 316 và 720/2 391; 4/152 và 7/300 | 8; 6 và 7; 12 và 15; 1 và 2 |
| CWE-78 JS/TS | 4/48; 1/145 | 2; 1 |
| CWE-79 JS/TS | 9/201; 3/123; 1/92 | 6; 3; 1 |
| CWE-22 Python | 0/32; 0/10; 16/32 (quyết định đã lưu của hai kho, không có SARIF) | 0; 0; 2 |
| CWE-22 JS/TS | 0/11; 0/41 | 0 |
| CWE-918 Python | 0/5; 0/1; 0/0 | 0 |
| CWE-918 JS/TS | 1/33; 0/1; 0/7; 0/0 | 1 |
| CWE-89 JS/TS | chỉ một kho có nhãn | chưa thử |

- **An toàn: đạt ở mọi ô có dữ liệu.** Không vị trí có nhãn nào nằm ở mã kiểm thử, không nhánh nào mất ca.
- **Hiệu quả: chỉ rõ ở hai ô Python có công cụ bắt mẫu.** Ở các ô chỉ chạy CodeQL gần như không có gì để bỏ.
- **Cổng "ít nhất 3/5 nhóm" không đạt** theo cách đọc chặt (nhánh pipeline, từng đợt). Câu chữ của cổng mơ hồ; cách đọc
  lỏng (cả ô) cho đạt ở bốn nhóm. Lấy cách đọc chặt (sai lệch S1).
- **Giới hạn:** ở hai đợt CWE-79 có Semgrep, công cụ đã tự bỏ thư mục kiểm thử và nhãn đã loại đường dẫn kiểm thử, nên
  hai con số đó thấp do cách dựng (S5). Bỏ thêm thư mục ví dụ làm mất một ca thật của CWE-89 (S7); chỉ loại mã kiểm thử
  được dùng.

### 16.3. Cổng 1 và 2: công cụ bắt mẫu thứ hai quá tốn mục rà, và hai cách chọn đều không cứu được

Số mục thêm cho mỗi ca thêm, so với CodeQL chạy riêng (số ca thêm trong ngoặc):

| Nhóm, đợt | Công cụ thứ hai | Gốc | Bỏ mã kiểm thử | Chỉ luật `vuln` | Chỉ luật `taint` | Ngưỡng |
|---|---|---:|---:|---:|---:|---|
| CWE-79, đợt Semgrep | Semgrep, 36 tệp luật | 573 (9) | 562 (9) | 81 (1) | 95 (1) | 20 |
| CWE-79, đợt luật ghép | Semgrep | — | 318 (5) | 15 (2) | 16,5 (2) | 20; đợt cần ít nhất 3 ca |
| CWE-79, đợt luật ghép | luật ghép HTML của dự án | 223 (12) | 199 (12) | không áp | không áp | 20 |
| CWE-918, tập MCP giữ lại | Semgrep | 43,3 (3) | 43,3 (3) | 43,0 (3) | 43,0 (3) | 15, áp tương tự |
| CWE-89 Python, quét cả kho | Semgrep | — | 59,8 (10) | 2,0 (1) | 39,3 (3) | không có ngưỡng chốt |
| CWE-78 JS/TS, H2 | Semgrep | — | 4,0 (7) | 5,0 (1) | 4,0 (7) | không có ngưỡng chốt |

- **Bỏ mã kiểm thử không đổi bức tranh** (cổng D của `GATES.md`: không đạt ở cả ba chỗ).
- **Chọn luật theo siêu dữ liệu không dùng chung được** (cổng D2 của `GATES-2.md`: không đạt). Tiêu chí `vuln` bỏ mất
  8/9 ca thêm ở CWE-79, 9/10 ở CWE-89 và 6/7 ở CWE-78 JS/TS; tiêu chí `HIGH` không giữ luật nào có cảnh báo. Các luật
  tìm ra nhiều ca nhất đều là luật bắt mẫu ồn (`insecure-innerhtml`: 6 ca, 460 mục).
- **Bandit cho CWE-89:** hai đợt cho kết quả trái nhau sau khi bỏ mã kiểm thử (S4); giữ như hiện nay, chỉ ở rà sâu.

### 16.4. Cổng 3: mô hình đe dọa `local` của CodeQL cũng quá tốn

Căn cứ để thử: hai lần mở rộng **nguồn** đã lưu đều rẻ (truy vấn nguồn MCP ở CWE-918: 6,5–10 mục cho mỗi ca thêm; truy
vấn chuẩn của CWE-89 với `--threat-model local`: 8,0). Phép thử: 12 ca mỗi ô (chọn theo SHA-256 của mã ca), bản trước
vá, một database cho hai lượt: truy vấn chuẩn của nhóm ở cấu hình mặc định và thêm `--threat-model local`. Lượt mặc
định chạy lại đúng nhánh CodeQL đã đo của bốn tập đã dùng, ngoài ứng dụng, chỉ làm mốc so; không số liệu nào của các
đợt gốc được thay (S11). 60/60 bản
chạy xong trong 22 phút (`artifacts/multi-family/local-tm/`).

| Ô | Mục, mặc định | Mục thêm với `local` | Ca có mục thêm trong tệp có nhãn | Mục thêm cho mỗi ca, nếu mọi ca đó được xác nhận |
|---|---:|---:|---:|---:|
| CWE-22 JS/TS | 4 | 211 | 3 | 70 |
| CWE-22 Python | 32 | 689 | 6 | 115 |
| CWE-918 JS/TS | 8 | 61 | 1 | 61 |
| CWE-918 Python | 4 | 34 | 0 | — |
| CWE-79 JS/TS | 8 | 0 | 0 | — |

- **Không ô nào đạt** (cần ít nhất 1 ca thêm với không quá 20 mục cho mỗi ca). Cơ chế dừng ở đây.
- **Nguồn của mục thêm.** Ở JS/TS, nút nguồn của đường đi chủ yếu là biến môi trường và đối số dòng lệnh. Trong 7 ca có mục thêm nằm trong khoảng dòng có nhãn (62 mục), nút nguồn của đường đi là biến môi trường ở 2 ca (n8n-mcp 43 mục, browse-mcp), đối số dòng lệnh ở 1 ca (mjml), và chưa phân loại được ở 4 ca, gồm cả ba ca Python.
  Bảng phân loại này dùng khớp từ khóa trên nút đầu của đường đi, tính sau khi có kết quả, chỉ để mô tả (S10).
  **Chưa đối chiếu** các luồng đó với luồng mà advisory của từng ca mô tả; kết luận của cổng không phụ thuộc vào việc
  này.
- Chưa xác nhận tay từng ca (S8) và chưa đối chiếu lượt mặc định với nhánh CodeQL đã lưu (S9); cả hai không đổi được
  kết luận.

### 16.5. Đã xây: `multi-cwe-v0.23` và `multi-cwe-v0.24` (thử nghiệm)

- `multi-cwe-v0.23` là `multi-cwe-v0.21` với thành viên CWE-89 `sql-injection-v0.6`; `multi-cwe-v0.24` là
  `multi-cwe-v0.22` với `sql-injection-v0.7`. Phạm vi rà cho mã kiểm thử nay có ở cả hai ô đã thấy tác dụng rõ.
- Chỉ ghép lại thành viên đã có và đã đo; không thêm mã xử lý, không đổi mô-đun đã băm. Hai chế độ của form không đổi.
- Chúng được ghép dù cổng "nhiều nhóm" không đạt (S2): căn cứ là riêng ô CWE-89 Python.
- **Nghiệm thu trên stack dựng lại** (dữ liệu phát triển, kho `sqlalchemy/alembic`): 14/14 phép kiểm. Hồ sơ mới có đúng
  các mục của chế độ mà nó mở rộng; chỉ mục CWE-89 ở mã kiểm thử đổi trạng thái (6/6 ở quét thường, 17/19 ở rà sâu);
  mọi nhóm khác giữ nguyên số đếm.

### 16.6. Điều rút ra

- **Yêu cầu 1 là vấn đề của nơi chạy công cụ bắt mẫu** (CWE-78 và CWE-89 Python): ở đó danh sách dài, và phạm vi rà cùng
  bước thẩm định có tác dụng. Ở các nhóm chỉ chạy CodeQL danh sách vốn ngắn: 5–201 mục cho cả một tập, so với 1 716 mục của CWE-89
  Python trên 15 kho.
- **Yêu cầu 2 là vấn đề của các nhóm chỉ chạy CodeQL** (CWE-22, CWE-79, CWE-918): trên các tập advisory, CodeQL một
  mình tìm 0–27 % số ca, nhưng ba cách thêm ca đã thử đều tốn 43–562 mục cho mỗi ca thêm. Nơi duy nhất công cụ bắt mẫu rẻ là CWE-78 JS/TS
  (4 mục cho mỗi ca thêm), và ở đó nó đã được tích hợp.
- **Thứ rẻ duy nhất từng thấy là nguồn có mục tiêu hẹp:** truy vấn lấy đối số của công cụ MCP làm nguồn, 6,5–10 mục cho
  mỗi ca thêm ở CWE-918. Nguồn rộng (mô hình `local`, hay tham số hàm công khai ở mục 1) thì ồn.

### 16.7. Việc tiếp theo (chưa làm)

- **Giả thuyết còn lại:** dùng cùng một mô hình nguồn hẹp (đối số của công cụ MCP và của lời gọi công cụ từ LLM) cho
  điểm nguy hiểm của các nhóm khác, bằng truy vấn kiểu `rules/codeql/ssrf-mcp-*`. Căn cứ đã lưu: 14 vị trí có nhãn ở 2
  kho của CWE-22 JS/TS và 1 kho Python (`artifacts/cwe22-detection/dev-misses/REPORT.md`), cùng kết quả ở CWE-918.
  Giới hạn biết trước: nó chỉ áp cho máy chủ MCP và tác tử, không phải cho mọi phần mềm.
- Việc đó cần cổng riêng trên dữ liệu phát triển và, để kết luận, một tập kiểm mới trên nhiều nhóm theo giao thức chốt
  trước. Dựng tập đó là quyết định của chủ đề án.

**Kiểm tra của đợt:** [docs/validation.md](../validation.md), dòng "2026-11-25 (mở rộng trên năm nhóm)".

## 17. Cổng thứ tư: mô hình mở đề xuất nguồn, CodeQL chứng minh (2026-11-25)

**Quyết định của chủ đề án (25/11).** Cho phép một thành phần LLM, chỉ ở vai trò **đề xuất nguồn**; CodeQL vẫn là bên
chứng minh, LLM không gạn cảnh báo (mục 10 giữ nguyên). Mô hình phải là mã nguồn mở và chạy ngay trong ứng dụng, không
gọi dịch vụ ngoài. Không tự huấn luyện mô hình. Thử từng mô hình một. Đề cương chỉ nêu LLM ở cam kết 18 ("hỗ trợ giải
thích, tùy chọn"); vai trò rộng hơn này cần giảng viên hướng dẫn đồng ý trước khi đưa vào luận văn.

Toàn bộ là dữ liệu phát triển (các tập advisory đã chấm), làm ngoài ứng dụng, ở `artifacts/multi-family/llm/`. Cổng
`artifacts/multi-family/GATES-4.md` chốt lúc 10:45:11Z, trước khi chạy ca nào của phần cổng.

### 17.1. Cơ chế

1. **CodeQL liệt kê ứng viên.** Truy vấn ở `llm/pack-js`, `llm/pack-py` dùng cấu hình chuẩn của CodeQL (nguồn, đích,
   rào chắn chuẩn) và coi thêm tham số điểm vào là nguồn: tham số của hàm được xuất khẩu, của hàm truyền cho lời gọi ra
   ngoài dự án, của hàm không có lời gọi nào trong dự án (JS/TS); tham số của hàm và phương thức công khai (Python).
2. **Mô hình xét từng tham số có luồng tới một đích.** Nó nhận phần đầu tệp, đoạn mã quanh tham số và tên tham số, rồi
   trả lời có cấu trúc: giá trị có do bên ngoài chương trình quyết định không. Nó không thấy đích, nhãn, advisory hay
   bản vá. Mã được quét không rời máy.
3. **Nguồn được chấp nhận** khi mô hình trả lời "có" ở cả hai lần hỏi (nhiệt độ 0, hai hạt giống). Mô hình sai "có"
   chỉ thêm mục rà; sai "không" thì kết quả bằng CodeQL mặc định.

Runtime: Ollama 0.40.18 trong Docker với GPU (RTX 5080 16 GB); mô hình `qwen2.5-coder:14b` và `gpt-oss:20b`, đều giấy
phép Apache 2.0; image, mã băm mô hình và câu nhắc ghim ở `llm/PINS.json`. Câu nhắc và định nghĩa ứng viên được chỉnh
trên 60 ca của phần chỉnh (ba bản câu nhắc, `DEVIATIONS.md` T1–T5); phần cổng là 43 ca kế tiếp.

### 17.2. Cổng

Một ô đạt khi có ít nhất 1 ca thêm đã xác nhận tay và không quá 20 mục thêm cho mỗi ca thêm; số ứng viên mà hai lần
hỏi trả lời khác nhau không quá 5 %. Mô hình qua cổng khi có ô đạt ở ít nhất 2 trong 3 nhóm CWE-22, CWE-79, CWE-918.

### 17.3. Kết quả trên phần cổng

**Không mô hình nào qua cổng:** mỗi mô hình chỉ có ô đạt ở CWE-918 (ô Python).

| Ô (số ca; CodeQL mặc định tìm) | Mọi tham số điểm vào, không mô hình | `qwen2.5-coder:14b` | `gpt-oss:20b` |
|---|---|---|---|
| CWE-22 JS/TS (10; 3) | +2 ca, +164 mục, 82,0 mỗi ca | nhận 15/161; +0 mục, 0 ca: không đạt | nhận 32/161, lệch 9,3 %; +32 mục, 2 ca, 16,0 mỗi ca: không đạt (ổn định) |
| CWE-79 JS/TS (12; 0) | +0 ca, +112 mục | nhận 0/125; 0 ca: không đạt | nhận 10/125, lệch 8,8 %; +17 mục, 0 ca: không đạt |
| CWE-918 JS/TS (12; 0) | +3 ca, +218 mục, 72,7 mỗi ca | nhận 3/315; 0 ca: không đạt | nhận 24/315, lệch 7,9 %; +16 mục, 0 ca: không đạt |
| CWE-918 Python (9; 0) | +4 ca, +73 mục, 18,25 mỗi ca | nhận 82/194, lệch 0,5 %; +30 mục, 3 ca đã xác nhận (4 theo vị trí), 10,0 mỗi ca: đạt | nhận 48/194, lệch 4,1 %; +11 mục, 2 ca, 5,5 mỗi ca: đạt |

"Nhận" là số ứng viên mô hình trả lời "có" ở cả hai lần; "lệch" là tỷ lệ ứng viên hai lần trả lời khác nhau. Ca thêm
của nhánh không mô hình tính theo vị trí, chưa xác nhận tay. CWE-22 Python không còn ca cho phần cổng.

### 17.4. Điều rút ra

- **Tham số điểm vào làm CodeQL tới được vị trí có nhãn ở nhiều ca hơn, nhưng tốn mục:** 9 ca thêm với 18–82 mục cho
  mỗi ca trên phần cổng (29–296 trên phần chỉnh); các ca này tính theo vị trí, chưa xác nhận tay. Ở CWE-79 nó không tới vị trí có nhãn nào trong 12 ca, nên với cơ chế này
  không mô hình nào đạt được ô đó.
- **`gpt-oss:20b` lọc được ở hai ô:** CWE-22 JS/TS giữ cả 2 ca thêm với 32 trong 164 mục; CWE-918 Python giữ 2 trong 4
  ca với 11 trong 73 mục. Ô CWE-22 JS/TS không đạt chỉ vì điều kiện ổn định (15 ứng viên lệch, tất cả ở một ca).
- **`qwen2.5-coder:14b` xét theo công dụng của hàm, không theo cách hàm được gọi.** Ở JS/TS nó nhận 18 trong 601 ứng
  viên và không giữ ca nào. Ở Python nó giữ cả 4 ca theo vị trí, với lý do "hàm này gửi yêu cầu tới URL".
- **Ở ô duy nhất đạt, nhánh không mô hình đã ở dưới ngưỡng** (18,25 mục mỗi ca, theo vị trí). Phần của mô hình ở đó là
  bớt mục, không phải tìm thêm ca.
- **CWE-918 JS/TS:** cả hai mô hình mất cả 3 ca thêm. Một ca là phương thức xuất khẩu của thư viện (webfinger.js), mà
  câu nhắc chủ ý không coi là nguồn; ở hai ca còn lại (novu, cors-proxy) mô hình trả lời "mã nội bộ" hoặc "không rõ".
- Chi phí: 1,7 giây mỗi lời gọi với `qwen2.5-coder:14b`, 4,7 giây với `gpt-oss:20b`; 43 ca cần 1 562 lời gọi cho mỗi
  mô hình (781 ứng viên, hai lần hỏi).

### 17.5. Giới hạn và việc tiếp theo (chưa làm)

- Dữ liệu phát triển, 9–12 ca mỗi ô, nhãn chỉ có nhãn dương, ca thêm tính theo vị trí rồi mới xác nhận tay. Xác nhận
  tay do trợ lý làm sau khi biết số theo vị trí; ô CWE-918 Python của `qwen2.5-coder:14b` nhạy với cách xác nhận
  (1, 3 hay 4 ca: không đạt, đạt, đạt), còn kết luận nhiều nhóm thì không (`DEVIATIONS.md` T6–T11).
- Không tích hợp bước này vào ứng dụng: không dịch vụ, hồ sơ hay mã worker nào được thêm. Container `st-ollama` chỉ
  là môi trường thử, nằm ngoài Compose.
- Phần cổng nay đã được xem. Mọi biến thể của luật (câu nhắc khác, hỏi ba lần lấy đa số, liệt kê ứng viên khác cho
  CWE-79) cần cổng chốt mới trên các ca chưa chạy với cơ chế này. Thử một mô hình khác với đúng câu nhắc, luật và phần
  cổng này thì cổng đã chốt không cấm (nó áp cho từng mô hình), nhưng mô hình đó được chọn sau khi đã xem kết quả, và
  phải nêu điều đó khi báo. Trong các tập đã chấm còn 22 ca CWE-79 JS/TS
  và 11 ca CWE-918 JS/TS chưa dùng; CWE-22 JS/TS, CWE-22 Python và CWE-918 Python không còn ca nào
  (`llm/selection-gate.json`), tức hai ô mà mô hình có kết quả tốt nhất không còn dữ liệu để thử tiếp.
- Tiếp tục hay dừng hướng này là quyết định của chủ đề án.

**Kiểm tra của đợt:** [docs/validation.md](../validation.md), dòng "2026-11-25 (mô hình mở đề xuất nguồn)".

## 18. Bước gạn theo bằng chứng cho CWE-89 Python: cổng trên dữ liệu đã lưu (2026-11-25)

**Vì sao.** Sau bốn cổng nhiều nhóm không đạt, chủ đề án chọn (25/11) làm cho CWE-89 Python điều đã làm cho CWE-78
Python. Ở đợt 20/11, chế độ rà sâu thấy 28/33 vị trí có nhãn, nhiều hơn CodeQL chạy riêng và Semgrep chạy riêng (quét
thường, gồm hai công cụ đó, thấy 2/33); phần thêm đến từ Bandit (26 vị trí chỉ Bandit thấy). Nhóm này cũng có danh
sách rà dài nhất. Nếu có bước gạn đo được, nó là nhóm thứ hai đạt cả hai yêu cầu, **ở chế độ rà sâu**.

**Điểm xuất phát.** Sổ lý do đã có từ đợt 20/11 (`artifacts/cwe89-deep-eval/`): trên mẫu 85 mục chỉ-Bandit, 35 % là
cảnh báo sai, 53 % chưa xác định (chủ yếu tên bảng, tên cột lấy từ cấu hình), 11,5 % đúng. Nhóm "từ cấu hình" không
gạn được: đọc mã không xác định được đúng hay sai. Phần chứng minh được bằng máy là giá trị đưa vào văn bản SQL không
phải dữ liệu. Một ứng viên lỏng của đợt đó chạm 140/919 mục, 130 mục ở hai kho.

### 18.1. Bộ chứng minh và cổng

- `artifacts/cwe89-values/sql_value_proof.py` (`sql-value-proof-v1`, Python thuần, ngoài ứng dụng) chứng minh về biểu
  thức dựng chuỗi mà Bandit B608 báo. Ba lý do, chấm riêng: `values_not_data` (mọi giá trị đưa vào là hằng, tên gán
  một lần cho hằng, số qua `%d`/`int()`/`len()`, hoặc placeholder), `literals_only`, `not_executed` (văn bản chỉ tới
  `print`, `logging`, `raise` hay phép so sánh). Văn bản phải đi thẳng vào một lời gọi, hoặc vào một tên cục bộ mà
  mọi lần gán đều đã chứng minh và mọi lần đọc đều là đối số của lời gọi. Theo luật "tên gán đúng một lần" của G9.
- Cổng `artifacts/cwe89-values/GATE.md`, băm cùng bộ chứng minh và 37 ca tổng hợp lúc 13:31:33Z, trước khi chạy trên
  mục nào. Mỗi lý do cần: **S** không mục được chứng minh nào là ca đúng đã biết hay mang nhãn đúng/chưa xác định;
  **C** mọi mục được đọc là cảnh báo sai (tác tử đọc mù, có trộn mồi); **E** có mục ở ít nhất 2 kho (dạng của tiêu chí
  D3/M4 mục 8), bền khi bỏ DIRAC hay erpnext.
- Hai khối, đều là đầu ra đã lưu, không quét lại: **P** 919 mục chỉ-Bandit của 24 snapshot phát triển (đã xem);
  **H** 145 mục chỉ-Bandit của 7 kho NVD đợt 20/11 (chưa ứng viên gạn nào từng chạy trên đó). Cả hai là dữ liệu phát
  triển.

### 18.2. Kết quả

| Lý do | Được chứng minh (P / H) | S | C | E | Kết quả |
|---|---|---|---|---|---|
| `values_not_data` | 91 / 7 | đạt | 38/38 mục đọc là sai | H 3 kho; P 2 kho khi bỏ DIRAC, 2 khi bỏ erpnext | **qua** |
| `literals_only` | 3 / 0 | đạt | 3/3 | H 0 kho | không qua |
| `not_executed` | 5 / 0 | đạt | 5/5 | H 0 kho | không qua |

- **An toàn và độ đúng:** không mục được chứng minh nào trúng 18 mục chắc chắn, 33 vị trí có nhãn của khối H, hay
  nhãn đúng/chưa xác định của mẫu. 46 mục được chứng minh có nhãn (41 đọc mù, 5 từ mẫu 20/11): 46 sai. 23 mồi: 18 chưa
  xác định, 5 sai.
- **Độ lớn:** khối P 99/1 671 mục rà = 5,9 % (DIRAC 39, erpnext 51, sáu snapshot khác 9; bỏ hai kho lớn 9/989 =
  0,9 %); khối H 7/293 = 2,4 % ở 3 trong 7 kho (calibre 4, QAnything 2, hrms 1).
- **Dạng chứng minh được:** số qua `%d`, danh sách placeholder sinh từ độ dài, tên gán một lần cho hằng. Trong 31 mục
  sai của mẫu 20/11, bộ chứng minh chỉ bắt được 5; phần còn lại là hàm thoát chuỗi của dự án, tên định danh trong mã,
  tham số số không ép kiểu.
- Tiêu chí E ở khối P dựa trên một mục ngoài hai kho lớn; phần rộng của kết quả đến từ khối H.

### 18.3. Điều rút ra

- **Bước gạn này đúng nhưng nhỏ.** Nó không đụng tới phần lớn nhất của danh sách (53 % chưa xác định). Theo thước đo
  trước–sau của dự án (không mất ca, không gạn nhầm, có giảm ở ít nhất 2 kho) nó có thể đạt trên dữ liệu mới; trên
  hai khối đã xem, mức giảm là 5,9 % và 2,4 % danh sách rà CWE-89. Chưa có phép đo nào trên dữ liệu mới.
- **Chỉ có tác dụng ở chế độ rà sâu.** Mọi mục được chứng minh là mục chỉ-Bandit, mà chế độ quét thường (mặc định của
  form) không chạy Bandit cho CWE-89. Ở chế độ mặc định bước gạn này không đổi gì. Mục có cảnh báo Semgrep hay CodeQL
  (752 và 148 mục ở hai khối) chưa được thử.
- **Qua cổng chưa phải là được gạn.** Quy tắc của dự án cần nguồn xác nhận thứ hai, độc lập, cho cùng biểu thức;
  nguồn đó chưa được thiết kế cho dạng nào trong ba dạng trên.
- **Độ độc lập của khối H:** 3 trong 7 kho có mục; một trong ba (hrms) dùng nền Frappe như erpnext của khối P, nên
  hai kho độc lập với khối P.
- **Kho mới để đo: tối đa 12 kho.** Danh mục GHSA (pip, CWE-89, tới 22/10) có 30 kho chưa từng được chọn; 13 kho có
  bản vá đối chiếu được chạm tệp `.py`; bỏ `frappe/frappe` còn 12. Đây là trần: chưa kiểm giới hạn tải, và phần lớn
  là trình điều khiển cơ sở dữ liệu hay ORM. Chưa tải gì. Vì sao đợt 19/11 không chọn chúng: mục 19.1 (đều bị loại
  theo luật chọn ca, tức không có ca có nhãn).

### 18.4. Việc tiếp theo (lúc đóng cổng; việc 1 và 2 đã làm ở mục 19)

1. Nguồn xác nhận thứ hai cho ba dạng trên (luật Semgrep bằng chứng như G8, hoặc script Joern như G9).
2. Thành viên thử nghiệm mới (`sql-injection` phiên bản mới, quy tắc gạn mới, sổ lý do), cặp hồ sơ ghép mới; không sửa
   mô-đun đã băm.
3. Giao thức chốt trước và một phép đo trên kho mới (cần chủ đề án cho phép tải).

Nếu chủ đề án không muốn xây vì mức giảm nhỏ: ghi kết quả này như giới hạn của CWE-89 và dừng.

**Kiểm tra của đợt:** [docs/validation.md](../validation.md), dòng "2026-11-25 (cổng gạn CWE-89)".

## 19. Xây bước gạn CWE-89 Python: quy tắc G10, `sql-injection-v0.9`, `multi-cwe-v0.25` (2026-11-25)

**Quyết định của chủ đề án (25/11):** xây tiếp sau cổng của mục 18, làm phần rẻ trước và dừng sớm nếu hỏng. Mọi thứ
ở mục này là dữ liệu phát triển; chưa có phép đo nào trên dữ liệu mới. Ghi chú chi tiết:
`artifacts/cwe89-filter/NOTES.md`.

### 19.1. Hai phép kiểm trước khi xây (không chạy công cụ)

- **Quy tắc chạy được ở đâu.** G10 chỉ gạn khi lượt của nhóm hoàn tất, như G6. Trong sáu kho có mục được chứng minh,
  các bước SQL đã lưu hoàn tất ở năm kho (DIRAC, erpnext, calibre, QAnything, hrms) và chạy dở ở một kho (PraisonAI).
- **Có gì để đo.** Danh mục GHSA (pip, CWE-89) không có advisory mới sau 22/10, và đợt 19/11 đã xét hết 49 kho đủ
  điều kiện: 19 kho có ca, 30 kho bị loại theo luật chọn ca của đợt đó. Nguồn NVD có commit cũng đã dùng hết theo
  luật của đợt 20/11. Vậy **không còn ca có nhãn mới** cho CWE-89 Python từ hai nguồn đã biết. Một phép đo mới chỉ
  kiểm được "không gạn nhầm" (đọc mù mọi mục bị gạn) và "có giảm ở ít nhất 2 kho" trên kho chưa từng quét; "không
  mất ca" chỉ kiểm được trên các tập đã lưu. Mức "kết luận tích cực cần ít nhất 8 ca" của mục 8 hiện không đạt được.

### 19.2. Nguồn xác nhận thứ hai: gói CodeQL `rules/codeql/sql-text-evidence-py-v0.1`

- Truy vấn đối chứng `st/cwe-89-py/sql-text-examined` báo mọi biểu thức dựng chuỗi quanh một chuỗi đọc như SQL; truy
  vấn bằng chứng `st/cwe-89-py/sql-text-not-data` báo các biểu thức nó chứng minh. Gói khẳng định **cả hai nửa** của
  điều bộ chứng minh Python khẳng định (giá trị đưa vào, và nơi văn bản đi tới), trên cây cú pháp và phép phân giải
  biến của CodeQL. Phép chứng minh viết ở dạng "chưa chứng minh", phủ định một lần, nên dạng không được nêu thì không
  bao giờ được chứng minh do bỏ sót.
- 33 ca tổng hợp của gói: đúng nhãn. Vùng mã của 33/33 biểu thức trùng đúng với vùng bộ chứng minh Python nêu.
- **Trên ba kho phát triển** (dựng database từ kho lưu trữ đã lưu; 7 kho của khối H không dựng):

  | Kho | `values_not_data` được CodeQL xác nhận | Python không chứng minh, CodeQL chứng minh |
  |---|---:|---:|
  | DIRAC | 37/39 | 0/357 |
  | erpnext | 51/51 | 0/225 |
  | PraisonAI | 1/1 | 0/28 |

  Hai mục DIRAC không được xác nhận là hai mục cất văn bản vào danh sách qua `.append` (chỗ hở V15 của mục 18). Hai
  truy vấn chạy 12–44 giây mỗi kho. Không dòng QL nào được sửa sau khi thấy dữ liệu thật.

### 19.3. Đã xây

- **`app/triage/sql_text_proof.py`** (`sql-value-proof-v2`, thuần, 44 kiểm thử): bản của cổng, thêm một điều kiện chỉ
  làm nó chứng minh ít hơn: văn bản là đối số của phương thức trên vật chứa thì không chứng minh. Chạy lại trên hai
  khối đã lưu: tập mục nó chứng minh là tập con của bản cổng (khối P 89 so với 91, mất đúng hai mục `.append`; khối H
  7 so với 7).
- **`app/triage/sql_text_evidence.py`**, quy tắc **G10** (`G10_SQL_TEXT_NOT_DATA`, quyết định
  `F8_SQL_TEXT_NOT_DATA`, phiên bản `adjudicate-v0.9-sql-text`). Một mục bị gạn chỉ khi: lượt của nhóm và bước bằng
  chứng hoàn tất; mục chỉ có cảnh báo Bandit B608; bộ chứng minh chứng minh mọi cảnh báo với lý do `values_not_data`;
  truy vấn đối chứng báo đúng biểu thức; truy vấn bằng chứng báo đúng biểu thức. Mọi trường hợp khác giữ mục kèm một
  trong bảy lý do. `literals_only` và `not_executed` không gạn, vì không qua cổng. G10 chạy trước phạm vi rà.
- **`profiles/sql-injection-v0.9/`**: các tệp cấu hình của `sql-injection-v0.7` (cùng mục, cùng cảnh báo) thêm khối
  `evidence`; bước `codeql-evidence-sql-injection`, giới hạn 120 giây.
- **`profiles/multi-cwe-v0.25/`** (thử nghiệm, không phải chế độ của form): `multi-cwe-v0.24` với thành viên đó. Thời
  gian tối đa 15 660 giây. Không có bản quét thường, vì G10 chỉ xét mục chỉ Bandit báo.
- Đăng ký ở `config.py`, `schemas.py`, `families.py`, form, `openapi.json`; image worker chép gói truy vấn. `profile.py`
  nhận khối `evidence` ở hồ sơ schema 2 chỉ cho quy tắc này và chỉ cho Python; `detection.py` gọi G10 cho thành viên
  có khối đó. Thành viên không có khối đi đúng đường cũ.

### 19.4. Nghiệm thu trên stack dựng lại (dữ liệu phát triển)

Kho phát triển DIRAC, quét một lượt bằng `multi-cwe-v0.24` và một lượt bằng `multi-cwe-v0.25` trên ba image dựng lại
(`artifacts/cwe89-filter/acceptance/`): **10/10 phép kiểm.**

- Hai lượt cùng hoàn tất, cùng 554 mục. Bước `codeql-evidence-sql-injection` chạy và hoàn tất, chỉ có ở hồ sơ mới.
- Chỉ 37 mục đổi trạng thái: mục CWE-89 chỉ-Bandit, từ danh sách rà sang "đã gạn" theo G10. Chúng **trùng đúng** 37
  mục dự đoán ngoài ứng dụng ở mục 19.2.
- Danh sách rà CWE-89 của kho: 406 → 369 mục (−9,1 %). Nhóm CWE-78 không đổi.
- 363 mục chỉ-Bandit không chứng minh được; 26 mục chứng minh được theo lý do không gạn (`print` trong mã kiểm thử).
- **Kho thứ hai, erpnext** (một lượt `multi-cwe-v0.25`; có dạng danh sách placeholder mà DIRAC không có): 5/5 phép
  kiểm. 57 mục bị gạn; 51 mục ở mã trong phạm vi rà trùng đúng 51 mục dự đoán; 6 mục ở tệp kiểm thử, nơi dự đoán
  không phủ (G10 quyết định trước phạm vi rà), đã đọc mã cả 6. Nhóm CWE-89 của kho: 225 còn rà, 57 đã gạn, 7 ngoài
  phạm vi rà.
- Dự đoán đến từ chính bộ chứng minh và gói truy vấn đó chạy ngoài ứng dụng: nghiệm thu kiểm việc lắp ráp, không
  phải bằng chứng độc lập về độ đúng.

Kiểm thử: backend 1 217 đạt, 2 bỏ qua; frontend 102/102; gói truy vấn qua 33 ca của nó trong image worker.

### 19.5. Điều chưa có

- **Chưa đo trên dữ liệu mới**, và không còn ca có nhãn mới để đo theo cách của các đợt trước (mục 19.1).
- Nghiệm thu trên hai kho phát triển; Playwright trên stack đầy đủ cho mục mới của form, bộ kiểm
  Docker/PostgreSQL và CI chưa chạy.
- Chỉ có tác dụng ở chế độ rà sâu. Phần G10 gạn được trên đầu ra đã lưu: 89/1 671 mục rà sâu CWE-89 (5,3 %) ở khối
  phát triển, hai nguồn cùng xác nhận; ở khối 7 kho, tối đa 7/293 (2,4 %), vì truy vấn CodeQL chưa chạy ở đó.
- **Tệp băm của các đợt trước.** Ba mô-đun đổi (thêm đường tùy chọn): `profile.py`, `families.py`, `detection.py`.
  Bốn mục vốn khớp nay lệch, ở ba tệp băm: `artifacts/cwe78-heldout3/PROTOCOL-HELDOUT3.sha256` (`profile.py`, `families.py`), `artifacts/cwe89-deep-eval/PROTOCOL-HELDOUT.files.sha256` (`detection.py`) và `artifacts/cwe22-completion/heldout/PROTOCOL-HELDOUT.sha256` (`detection.py`).
  Tệp băm ghi trạng thái lúc đo và không được sửa. Hồ sơ đã đo không đổi hành vi: kiểm thử cũ của chúng vẫn đạt
  (`artifacts/cwe89-filter/manifest-state.json`).
