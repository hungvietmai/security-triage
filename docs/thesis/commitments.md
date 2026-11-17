# Đối chiếu cam kết của đề cương với hiện trạng

Đề cương: "Xây dựng quy trình sàng lọc và thẩm định cảnh báo lỗ hổng kết hợp Semgrep và CodeQL"
(đề án thạc sĩ định hướng ứng dụng, PTIT). Đối chiếu lần đầu ngày 2026-11-14, cập nhật ngày
2026-11-17 trên nhánh `feat/multi-cwe-p2a`.

- **Mã đã kiểm thử của mốc mở rộng `multi-cwe-v0.6`:** commit `aa53444`. Các thư mục `backend/`,
  `frontend/`, `profiles/`, `rules/` của commit trùng cây đã kiểm thử `7b2a527`.
- **Hồ sơ thực nghiệm:** commit `4308d21`.
- **Push và CI:** nhánh đã push tới `4308d21`. Workflow CI chỉ chạy khi push lên `main` hoặc mở pull
  request; nhánh chưa có pull request, nên GitHub Actions có **0 lượt chạy** trên nhánh này. Lượt CI
  gần nhất của repo chạy trên `main` (`b35413d`, ngày 2026-10-08, thành công). Kiểm thử cục bộ ghi ở
  [validation.md](../validation.md).

**Cách đọc cột "Hiện trạng":**

- *Đạt:* có mã chạy được và có đầu ra đã kiểm chứng;
- *Đạt một phần:* có, nhưng phạm vi hẹp hơn cam kết;
- *Còn thiếu:* chưa có.

## 1. Bốn bước của đề cương trên năm nhóm lỗi

Bốn bước là phát hiện rộng, chuẩn hóa và gộp, thẩm định và gạn, báo cáo trước–sau. Từ `multi-cwe-v0.1`,
một lượt quét chạy được nhiều nhóm lỗi; mỗi nhóm (một CWE) do đúng một profile thành viên xử lý. Bảng
cho biết mỗi nhóm có gì trong `multi-cwe-v0.6`. Bản đồ nhóm và thành viên ở
[profiles/multi-cwe-v0.6/COMPOSITION.md](../../profiles/multi-cwe-v0.6/COMPOSITION.md).

| Nhóm (thành viên) | Ngôn ngữ | 1. Phát hiện | 2. Chuẩn hóa và gộp | 3. Thẩm định và gạn | 4. Báo cáo trước–sau | Vai trò trong đề án |
|---|---|---|---|---|---|---|
| CWE-78 (`command-injection-v0.3`) | Python, JS/TS | Semgrep, Bandit, ESLint + eslint-plugin-security, CodeQL | **Có bằng chứng gộp**: theo lời gọi và vai trò đối số; 51 cảnh báo → 20 ứng viên trên OWASP (đo bằng hồ sơ đơn `command-injection-v0.2`) | **Có bằng chứng thẩm định và gạn**: G1–G4; 2/7 cảnh báo sai bị gạn, 0/13 lỗi thật bị gạn (OWASP, `command-injection-v0.2`); 0 lỗi thật bị gạn trên mọi phép đo độc lập (`v0.2`, `v0.3`) | Có, theo nhóm | **Kịch bản đánh giá chính** ([chuong-3 §3.3.1–3.3.3](chuong-3-thuc-nghiem.md#33-các-chỉ-số-đánh-giá)) |
| CWE-22 (`path-traversal-v0.2`) | Python | CodeQL | Mỗi vị trí một đơn vị | **Có bằng chứng thẩm định và gạn**: gói bằng chứng an toàn CodeQL v0.2; mã thật: loại 4/43 cảnh báo sai, giữ 7/7 lỗi thật (số của giai đoạn nghiên cứu; nguyên mẫu chạy lại đúng trên hai kho) | Có | Thẩm định bằng bằng chứng ([chuong-3 §3.3.2(h)](chuong-3-thuc-nghiem.md#332-mức-giảm-cảnh-báo-sai-theo-đối-chiếu)) |
| CWE-89 (`sql-injection-v0.3`) | Python, JS/TS | Semgrep (37 tệp luật), Bandit (Python), CodeQL | **Có bằng chứng gộp**: trong một lời gọi SQL Python, và nối B608 với lời gọi; SVEN: 343 → 306 mục rà trong vùng có nhãn (sau sửa sai lệch D1; theo giao thức lúc chốt: 322) | Không: phát hiện và giữ, mọi mục ở danh sách rà | Có | Giảm mục rà nhờ gộp ([chuong-3 §3.3.4(c)](chuong-3-thuc-nghiem.md#334-mở-rộng-sang-năm-nhóm-lỗi)) |
| CWE-79 (`cross-site-scripting-v0.1`) | JS/TS | CodeQL (7 truy vấn) | Mỗi vị trí một đơn vị | Không: phát hiện và giữ | Có | Mở rộng; giới hạn phát hiện ([chuong-3 §3.3.4(d)](chuong-3-thuc-nghiem.md#334-mở-rộng-sang-năm-nhóm-lỗi)) |
| CWE-918 (`ssrf-v0.1`) | Python, JS/TS | CodeQL (3 truy vấn) | Mỗi vị trí một đơn vị | Không: phát hiện và giữ | Có | Mở rộng; giới hạn phát hiện ([chuong-3 §3.3.4(e)](chuong-3-thuc-nghiem.md#334-mở-rộng-sang-năm-nhóm-lỗi)) |

"Phát hiện và giữ" nghĩa là mọi cảnh báo của nhóm vào danh sách rà chính ở mức U, không có điều
kiện gạn; người dùng rà toàn bộ. Không nhóm nào dùng điều kiện gạn của nhóm khác.

## 2. Cam kết của đề cương

| # | Cam kết trong đề cương | Hiện trạng | Phần còn thiếu | Minh chứng |
|---:|---|---|---|---|
| 1 | Hệ thống hóa lý thuyết SAST và cảnh báo sai (Chương 1) | Đạt: văn bản đủ đề mục, trích dẫn đã đối chiếu với nguồn | Sửa danh mục tài liệu tham khảo của đề cương: [1], [6], [8] ghi sai tác giả, không tìm thấy bài [9] | [chuong-1-tong-quan.md](chuong-1-tong-quan.md), [tai-lieu-tham-khao.md](tai-lieu-tham-khao.md) |
| 2 | Quy trình nhiều bước: quét nhanh rồi thẩm định sâu | Đạt, có điều chỉnh: tập ứng viên là hợp các nguồn, CodeQL vừa phát hiện vừa thẩm định | Người hướng dẫn chấp thuận điều chỉnh | [chuong-2 §2.2](chuong-2-thiet-ke.md#22-thiết-kế-tổng-thể-quy-trình-phân-tích-nhiều-bước) |
| 3 | Semgrep quét nhanh | Đạt (CWE-78, CWE-89) | — | Profile `command-injection-v0.2`, `v0.3`, `sql-injection-v0.2`, `v0.3`; [validation.md](../validation.md) |
| 4 | Công cụ bổ trợ theo ngôn ngữ: Bandit (Python) | Đạt (CWE-78, CWE-89) | — | [bandit.py](../../backend/app/scanners/bandit.py); CWE-78: Bandit báo riêng 2/13 lỗi thật trên OWASP; CWE-89: Bandit thêm 45 ca dương trên SVEN |
| 5 | Công cụ bổ trợ theo ngôn ngữ: eslint-plugin-security (JS/TS) | Đạt một phần | Rule duy nhất liên quan CWE-78 chỉ bắt `exec()` có đối số không phải hằng; không dùng cho nhóm khác | [eslint.py](../../backend/app/scanners/eslint.py); [chuong-3 §3.3.2](chuong-3-thuc-nghiem.md#332-mức-giảm-cảnh-báo-sai-theo-đối-chiếu) |
| 6 | CodeQL thẩm định sâu để giảm cảnh báo sai | Đạt một phần | Bằng chứng thẩm định chỉ có cho CWE-78 (Python: G1; JS/TS: lệnh hằng, G4, bằng Semgrep CE) và CWE-22 (Python). CWE-89, CWE-79, CWE-918 chưa có điều kiện gạn | OWASP: gạn 2/7 cảnh báo sai, 0/13 cảnh báo đúng; 84 package JS: G4 gạn 1/11 cảnh báo sai, 0/122 cảnh báo đúng; CWE-22 mã thật: 4/43, 0/7 |
| 7 | Tiêu chí quyết định sau thẩm định | Đạt | — | [adjudicate.py](../../backend/app/triage/adjudicate.py), [PRIORITY_V0_3.md](../../profiles/command-injection-v0.3/PRIORITY_V0_3.md) |
| 8 | Chuẩn hóa và tổng hợp kết quả theo SARIF | Đạt, cả năm nhóm | — | SARIF 2.1.0 hợp nhất (`/report.sarif`) giữ mọi cảnh báo gốc, nhóm phân tích và nhãn CWE gốc; `v0.6`: 288/288 kết quả trên 8 nguồn ([plans/multi-cwe.md §26.5](../plans/multi-cwe.md)) |
| 9 | Báo cáo thống nhất thể hiện danh sách trước và sau thẩm định | Đạt, theo từng nhóm | — | `GET /scans/{id}/report`; bảng "Trước–sau theo nhóm phân tích" trên giao diện; [demo luồng 1 và 2](../demo/README.md#defence-scenarios-2026-11-17) |
| 10 | Nguyên mẫu tự động chạy công cụ, thu thập, chuẩn hóa | Đạt | — | Ứng dụng web + worker; [README](../../README.md); một lượt quét `v0.6` chạy năm nhóm (demo luồng 1, 2026-11-17) |
| 11 | Phạm vi JavaScript/TypeScript và Python | Đạt một phần | CWE-78: độ chính xác đo trên dữ liệu phát triển (Python: benchmark tổng hợp; JS/TS: 84 package, một người rà, không mù). CWE-22 chỉ Python, CWE-79 chỉ JS/TS | [chuong-3 §3.3.2](chuong-3-thuc-nghiem.md#332-mức-giảm-cảnh-báo-sai-theo-đối-chiếu), [§3.3.4](chuong-3-thuc-nghiem.md#334-mở-rộng-sang-năm-nhóm-lỗi) |
| 12 | Dữ liệu: dự án mã nguồn mở từ GitHub | Đạt một phần | CWE-78 có nhãn đầy đủ trên benchmark tổng hợp và trên 84 package npm (dữ liệu phát triển, chủ đề án rà, không mù); mã thật chưa từng xem chỉ có nhãn dương tính (52 package npm, 6 ứng dụng, `pairs-v1`). Nhóm mở rộng: CWE-89 trên SVEN (174 cặp), CWE-79 trên OSSF (49 ca) và 60 advisory GHSA, CWE-918 trên 64 advisory GHSA; nhãn GHSA do AI gán | [experiments/evaluation/README.md](../../experiments/evaluation/README.md), [cwe918-ghsa-v0.6/](../../experiments/evaluation/cwe918-ghsa-v0.6/README.md), [plans/multi-cwe.md §21–27](../plans/multi-cwe.md) |
| 13 | Chỉ số: precision, recall, F1, tỷ lệ cảnh báo sai | Đạt cho CWE-78 trên dữ liệu phát triển; số đếm phát hiện cho các nhóm mở rộng | Chưa có độ chính xác trên mã thật chưa từng xem với người rà độc lập; gói rà mù 38 đơn vị JS đang chờ người rà thứ hai | [results/owasp-benchmarkpython-v0.2.json](../../experiments/evaluation/results/owasp-benchmarkpython-v0.2.json), [independent-secbench/results](../../experiments/evaluation/independent-secbench/results/configurations.json), [js-labels-v0.3/](../../experiments/evaluation/js-labels-v0.3/README.md) |
| 14 | Chi phí thời gian trước và sau thẩm định | Đạt một phần | Một lần đo mỗi nguồn, có tranh chấp CPU; chưa đo lặp | Bảng thời gian [chuong-3 §3.3.3](chuong-3-thuc-nghiem.md#333-thời-gian-chạy-theo-từng-bước-và-tổng-thời-gian-chạy); `v0.6` thêm 5,5–12,3 giây mỗi lượt quét khi bộ đệm biên dịch đã có, khoảng 460 giây ở hai lượt đầu sau khi dựng lại worker ([plans/multi-cwe.md §26.7](../plans/multi-cwe.md)) |
| 15 | So sánh trước và sau thẩm định | Đạt (CWE-78) | Nhóm phát hiện và giữ không có bước gạn, nên "trước" và "sau" bằng nhau | Bảng trước–sau CWE-78 [chuong-3 §3.3.2(a)](chuong-3-thuc-nghiem.md#332-mức-giảm-cảnh-báo-sai-theo-đối-chiếu) |
| 16 | Cố định bộ dữ liệu và phiên bản công cụ để tái lập | Đạt | Tệp kết quả của CWE-89, CWE-79 và nghiệm thu năm nhóm được chép nguyên byte vào repo; lượt quét, SARIF và snapshot của chúng chứa mã của bên thứ ba nên ở lại ngoài Git | [tools/pins.env](../../tools/pins.env), profile ghim hash, [test_evaluation.py](../../experiments/tests/test_evaluation.py) (CWE-78), [test_cwe918_ghsa_bundle.py](../../experiments/tests/test_cwe918_ghsa_bundle.py) (CWE-918), [test_multi_cwe_extension_figures.py](../../experiments/tests/test_multi_cwe_extension_figures.py) (CWE-89, CWE-79, năm nhóm: 43 số) |
| 17 | Dễ tích hợp CI/CD (kết quả kỳ vọng) | Đạt một phần | Workflow CI chạy khi push lên `main` hoặc mở pull request. Job `scan-parity` của nó dựng stack và quét một package qua API/worker, nhưng bằng hồ sơ mặc định, không bằng các hồ sơ của đề án (`v0.2`, `v0.3`, `v0.6`). CI chưa chạy trên nhánh đề án (0 lượt). Chạy thử bộ kiểm thử thực nghiệm trên bản xuất sạch của nhánh: 157/158 không lỗi (1 bỏ qua), 1 lỗi có từ `95e1007`, vì kiểm thử đọc `experiments/evaluation/pairs-v1/held_out/collection.log` mà `.gitignore` bỏ qua; job thực nghiệm của CI sẽ lỗi như vậy khi mở pull request | [.github/workflows/ci.yml](../../.github/workflows/ci.yml); [scan_families.py](../../backend/scripts/scan_families.py) chạy lớp ghép không qua cơ sở dữ liệu |
| 18 | LLM hỗ trợ giải thích (tùy chọn, hướng phát triển) | Không làm | Giữ ở mục hướng phát triển | — |
| 19 | Mở rộng sang nhóm lỗi khác (ngoài cam kết; đề cương chỉ nêu CWE-78) | Đạt về kỹ thuật cho năm nhóm; đánh giá phát hiện có số đếm cho CWE-79 và CWE-918 | Ba nhóm mở rộng chưa có điều kiện gạn; CodeQL phát hiện ít ca có nhãn độc lập: CWE-79 2/60 ca, CWE-918 3/41 cặp đo hoàn tất | [plans/multi-cwe.md §26–27](../plans/multi-cwe.md), [chuong-3 §3.3.4](chuong-3-thuc-nghiem.md#334-mở-rộng-sang-năm-nhóm-lỗi) |

## 3. Điều chỉnh cần được người hướng dẫn chấp thuận

1. **Tập ứng viên:** là hợp kết quả các công cụ, không phải chỉ kết quả quét nhanh (cam kết 2).
2. **Bước gạn có hai lớp:**
   - luật bằng chứng của Semgrep CE (mã nguồn mở);
   - truy vấn bằng chứng của CodeQL (bộ máy CodeQL CLI không phải mã nguồn mở).
3. **Phạm vi nhóm lỗi:**
   - CWE-78 là kịch bản đánh giá chính;
   - CWE-22 (Python) minh họa thẩm định bằng bằng chứng;
   - CWE-89, CWE-79, CWE-918 là phần mở rộng thử nghiệm qua profile ghép `multi-cwe-v0.6`: chỉ phát
     hiện và giữ (CWE-89 có thêm gộp), không có gạn.
