# Nguồn kết quả cho Chương 3 (kiểm kê ngày 30/11/2026)

Tệp này kiểm kê mọi kết quả đã đo, kèm nguồn, để người soạn Chương 3 trích đúng số và không nói quá bằng chứng. Đây là
bản tổng hợp từ tài liệu và tệp kết quả đã có, không có phép đo mới. Chỉ một dòng ở mục 3 do người kiểm kê tự tính
(thời gian H5-JS), và dòng đó có ghi rõ.

**Quy ước.**

- **Ký hiệu.** C = CodeQL, S = Semgrep, B = Bandit, E = ESLint + eslint-plugin-security. P = danh sách rà của cấu hình
  được đo. L = danh sách rà của hồ sơ có hai danh sách, T = danh sách tham khảo. P0 = danh sách rà hiện hành, dùng để
  đối chiếu.
- **Hai yêu cầu.** R1 là ít cảnh báo sai hơn, R2 là tìm được nhiều ca hơn. Cả hai so từng công cụ một (chủ đề án nêu
  ngày 24/11; `docs/plans/pipeline-v2.md` §13.1, dòng 499–508).
- **"Đạt" theo hai trong ba.** "Đạt" nghĩa là thắng ít nhất hai trong ba công cụ (`docs/plans/cwe78-py-h7.md` §2),
  xét chặt: bằng nhau là không thắng ("strict, ties fail", `artifacts/cwe78-py-h7/MEASURE-PLAN.md`, mục Global
  Constraints). Bộ chấm theo đúng cách này chỉ được chốt trước ở **H4-JS và H5-JS**. Báo cáo H5 ghi rõ ngưỡng hai trong
  ba là cách người điều phối diễn giải thước đo của chủ đề án (`artifacts/cwe78-js-h5/REPORT.md`, dòng 126–127).
- **Các bộ chấm khác.** Tập giữ lại CWE-22/CWE-79 Python có bộ chấm ba mức (đạt / đạt một phần / không đạt). Quy tắc
  mức nằm trong `artifacts/py-families/heldout/PROTOCOL.md`; lượt kiểm kê này chưa đọc tệp đó. Cổng 4–5 của CWE-89 chỉ
  chấm R1 theo từng công cụ. Mọi vòng khác chấm theo tiêu chí riêng (K, M, D, T…). Với các vòng đó, tệp này **không**
  tự áp thước đo hai trong ba.
- **Đơn vị của R1.** Mỗi dòng ghi rõ một trong ba loại:
  - "An toàn": số mục có nhãn an toàn trong danh sách, khi mọi mục đều được gán nhãn;
  - "≥": cận dưới của số cảnh báo sai đã xác nhận, khi chỉ một phần mục có nhãn;
  - "không đo": tập chỉ có nhãn dương.
- **Nhãn.** Từ 15/11, nhãn gần như luôn do trợ lý AI gán, thường là hai luồng cùng một mô hình. Chủ đề án chưa duyệt.
- **Nơi lưu.** Mọi tệp dưới `artifacts/` bị `.gitignore` bỏ qua (dòng 29; `git ls-files artifacts` trả 0 tệp). Nguồn
  của phần lớn bảng dưới đây vì thế chỉ có trên máy này.

## 1. Các phép đo

### 1A. Tập giữ lại tổng quát, đo một lần

**CWE-78 Python**

| Ngày | Tập (cỡ) | Cấu hình đo | R1 theo công cụ | R2 (ca) theo công cụ | Phán quyết chốt trước | Đọc kèm | Nguồn |
|---|---|---|---|---|---|---|---|
| 14/11 | I1 (DSVW) + I3: 4 kho, 7 vị trí lỗi | `command-injection-v0.2` | không đo | P 7/7; C 5, S 7, B 7 | Giao thức băm trước; nguồn đã đọc không nêu phán quyết | 0 gạn; lỗi DSVW nằm ở P3 | chuong-3 §3.3.14 dòng 1957; chapter-3-results.md dòng 235–256 |
| 15/11 | `pairs-v1` giữ lại: 16 cặp CVE, Python và JS (12 lượt hoàn tất, 4 dở) | `command-injection-v0.3`, đóng băng trước (Amendment 08) | không đo | P 7/7 vị trí ở lượt hoàn tất (9/9 tính cả lượt dở); C 6, S 3, E 4 | Nguồn đã đọc không nêu phán quyết; 0 mục bị gạn | Chỉ 9 vị trí, chỉ nhãn dương | research.md dòng 336–340; chuong-3 dòng 1961 |
| 20/11 | E9: 14 ca ở 14 kho, GHSA `pip` | `command-injection-v0.5` | không đo cho danh sách rà; 10/10 mục bị gạn là gạn đúng | P 11; C 3, S 4, B 10 | "K1, K2, K3 đều đạt" (so với CodeQL) | Bandit chạy riêng rồi gộp: 262 mục, P: 260. Mục rà mỗi ca: P 23,6, C 3,0 | `artifacts/cwe78-py-eval/REPORT-CWE78-PY.md` dòng 12–49; chuong-3 dòng 1962 |
| 20/11 | E10: 5 kho dự trữ | v0.5 | không đo | P 2; C 0, S 0, B 2 | Bước nối bộ chạy: lợi ích chưa kiểm được | | chuong-3 dòng 1963 |
| 23/11 | NVD-11: 11 ca, 17 vị trí | `command-injection-v0.7` | ≥: P 33; C 0 (đủ nhãn), S 1, B 67 | P 8; C 2, S 1, B 8 | "Không tuyên bố đạt đồng thời hai mục tiêu": K3 không đạt vì CodeQL có 0 cảnh báo sai | 34 mục gạn, đều sai (270 → 236); 30/31 mục G8 gạn cần giả định A1 | `artifacts/cwe78-redesign/heldout/REPORT-HELDOUT.md` dòng 53–106 |
| 24/11 | Tập kiểm thứ hai: 11 ca (đã xét 224 kho) | v0.7 và v0.8 | ≥: v0.8 25, v0.7 30; C 0, S 4, B 62 | P 10; C 2, S 6, B 10 | Theo thước đo trước–sau: "đạt cả mục tiêu phát hiện lẫn mục tiêu giảm cảnh báo sai" (M1–M4, D1–D3); K3 không đạt | 38 mục gạn, đều sai (235 → 197); 33/38 cần A1, bỏ A1 còn 2 kho (sát ngưỡng). v0.7 một mình cũng đạt M1–M4 | `artifacts/cwe78-heldout2/REPORT-HELDOUT2.md` dòng 6–30, 81–88, 135–138 |
| 24–25/11 | Tập kiểm thứ ba: xét 173 kho, được 1 ca; 7 kho được quét | v0.19–v0.22 | Nhãn sai (cận dưới), cùng bỏ mã kiểm thử: v0.21 5, v0.22 4, B 9. Không bỏ: v0.19 18, v0.20 11, B 26. C 0 (0 mục), S 0 (1 mục) | 0/1 ở mọi danh sách | Khuyến nghị "đủ điều kiện đổi"; phát hiện "chưa đủ dữ liệu" | "Không mất ca" chỉ đạt theo nghĩa rỗng. So với Bandit cùng tệp, v0.21 "chưa đủ dữ liệu", v0.22 "hơn". Kém C và S về nhãn sai | `artifacts/cwe78-heldout3/REPORT-HELDOUT3.md` dòng 9–21, 78–93 |
| 29/11 | H6-Py | thành viên py-v0.1/v0.2 | — | — | "Không đủ dữ liệu": biết trước khi tải, không tải, không quét | Đã xét 8 650 advisory; nhiều nhất 4 ca (3 nếu loại roxy-wi, ca lọt qua do lỗi kiểm trùng) | research.md dòng 846–851; `artifacts/cwe78-py-h6/LISTING-RESULT.md` |
| 30/11 | H7-Py (dữ liệu thật) và H7-Inj (lỗi cấy) | `command-injection-py-v0.3` / `multi-cwe-v0.35` | — | — | **Chưa có kết quả** lúc kiểm kê (khoảng 10:15Z ngày 30/11): giao thức và bộ chấm đang soạn, chưa có tệp chốt | Thư mục đang được ghi; để chỗ trống "đang đo" | `artifacts/cwe78-py-h7/MEASURE-PLAN.md`; `docs/plans/cwe78-py-h7.md` |

Hai tập NVD (23/11 và 24/11) có bảng đọc lại theo từng công cụ ở `pipeline-v2.md` §13.2 (dòng 510–556). Bảng đó tự
ghi rằng nó "đọc lại số đã có, không phải phép đo mới" và được làm sau khi cả hai tập đã chấm. Theo bảng này, so với
Bandit, pipeline hơn ở R1 và bằng ở R2. So với C và S, pipeline hơn ở R2 nhưng nhiều cảnh báo sai hơn.
**Không có phán quyết hai trong ba nào được chốt trước cho CWE-78 Python.**

**CWE-78 JavaScript/TypeScript**

| Ngày | Tập (cỡ) | Cấu hình đo | R1 theo công cụ | R2 (ca) theo công cụ | Phán quyết chốt trước | Đọc kèm | Nguồn |
|---|---|---|---|---|---|---|---|
| 14/11 | I1 phần JS: dvna, nodejs-goof (2 vị trí) | v0.2 | không đo | P 2/2; C 2, E 2 | Giao thức băm trước; nguồn đã đọc không nêu phán quyết | Cả hai ở P1 | chapter-3-results.md dòng 237–251 |
| 14/11 | I2 SecBench.js: 52 npm, 43 vị trí ở lượt hoàn tất | v0.2 | không đo | P 32; C 27, S 12, E 27; S∪C 29 | Đăng ký trước; nguồn đã đọc không nêu phán quyết | P1+P2 chứa 29/32 | chuong-3 dòng 1965; research.md dòng 303–312 |
| 17/11 | H2: 40 advisory GHSA npm; 22 ca, 44 vị trí, 48 đơn vị có nhãn | v0.3 và v0.4 (G5) | An toàn: P 14; S 11, C 1, E 4 | P 17/22; S 11, C 10, E 11. Luồng của đề cương (S sàng lọc, C thẩm định): 4/22 | "Không đưa G5 vào luồng chính" (G5 gạn 0) | Precision P 0,70, C 0,93; recall P 0,70. Chưa đọc theo R1/R2 | chuong-3 dòng 818–827, 915 |
| 26/11 | H3-JS: 21 ca ở 21 kho, 43 vị trí | `command-injection-v0.11`, nay là phần JS/TS của hai chế độ form | Mục sai có nhãn, cùng phạm vi tệp: P 28; S 6, E 6, C 7 | P 18; S 11, E 9, C 8 (v0.9: 13) | "Đủ điều kiện đưa v0.11 vào hai chế độ". D2 (yêu cầu 2) đạt với cả ba công cụ; R1 (yêu cầu 1) không đạt với công cụ nào; hai dòng này báo cáo, không quyết định | 5 ca chỉ có nhờ luật `promisify(exec)`; ba luật mới còn lại không báo gì | `artifacts/cwe78-js-heldout/REPORT.md` dòng 10–29, 51–62 |
| 27/11 | H4-JS: 41 ca dựng được; bảng chính 30 ca, 80 vị trí | `command-injection-js-v0.1` (`multi-cwe-v0.28`) | An toàn: L 3; S 3, E 3, C 0 | L 18; S 6, E 16, C 16 | Nguyên văn: "không đọc được: thiếu kết quả quét". Cách đọc D5, ghi trước khi chấm: "không đạt" | P0 (v0.11): 10 an toàn, 23 ca. Dự đoán ghi trước là "đạt"; dự đoán sai | `artifacts/cwe78-js-flow/heldout/REPORT.md` dòng 9–43 |
| 29/11 | H5-JS: 65 ca dựng được; bảng chính 40 ca, 59 vị trí | `command-injection-js-v0.2` (`multi-cwe-v0.32`) | An toàn: L 0; S 2, E 5, C 3 | L 24; S 11, E 30, C 22 | **"Đạt"**: thắng S và C, thua E | Đọc sau khi chấm: nếu 3 cảnh báo `publint` được đếm tại lời gọi, C có 0 an toàn và 23 ca, kết quả còn "đạt một phần". Nguồn A (34/40 ca) cũng chỉ "đạt một phần". P0 (v0.11): 11 an toàn, 35 ca; 12 ca chỉ nằm ở T | `artifacts/cwe78-js-h5/REPORT.md` dòng 9–39, 69–84 |

Báo cáo H3-JS dùng "R2" cho tiêu chí chi phí (mục rà thêm mỗi snapshot, 0,92 so với trần 1,0). Ở đó yêu cầu 2 có mã
D2, yêu cầu 1 có mã R1. Khi trích, không lẫn hai chữ "R2".

**CWE-78, tập có nhãn âm hoặc không có nhãn (độc lập, 14–15/11)**

| Tập | Kết quả | Nguồn |
|---|---|---|
| I4: 210 dòng mã minh họa của semgrep-rules (135 lỗi, 75 an toàn) | Lượt quét đã đăng ký **thất bại**. Lượt quét lại nằm ngoài đăng ký: P/R/F1 của hợp mọi nguồn 0,66/0,71/0,69; S 0,88/0,36/0,51; C 1,00/0,15/0,26. Lượt này `partial` nên không gạn gì | research.md dòng 313–319; chuong-3 dòng 1958 |
| I5: 20 công cụ dòng lệnh Python, không có nhãn | Gạn 19/145 ứng viên, đều theo G2. Phép kiểm đã đăng ký chấp nhận 17; đọc lại thì cả 19 là lệnh hằng | research.md dòng 320–324 |

**CWE-22**

| Ngày | Tập (cỡ) | Cấu hình đo | R1 | R2 (ca) | Phán quyết chốt trước | Đọc kèm | Nguồn |
|---|---|---|---|---|---|---|---|
| 21/10 | Đợt C (công bố giao thức trước): chọn 12 kho, quét được 7; 8 sink | `path-traversal-v0.2`, v0.3 | 8/8 là cảnh báo sai (nhãn xác minh 29/10); v0.2 loại 3/8, v0.3 loại thêm 0/5 | chỉ có CodeQL | v0.3 loại thêm 0 | Theo cách đọc thận trọng, cả 3 mục v0.2 loại thành "chưa xác định", nên không khẳng định được "không loại nhầm" (chapter-3-results.md dòng 176–180). Con số 4/43 là gộp đợt C (3) với đợt B (1, dữ liệu phát triển) | research.md dòng 159–165, 252–259; chuong-3 dòng 1969–1970 |
| 18/11 | CWE-22 JS/TS giữ lại: 25 ca (22 snapshot, 15 ca, 52 vị trí) | `multi-cwe-v0.7` | 1 an toàn trong 11 mục (precision 8/9 = 0,89) | C = P: 4/15 ca, 7/52 vị trí | Chỉ phát hiện và giữ; 0 gạn | | `docs/plans/multi-cwe.md` dòng 4367–4369; chuong-3 dòng 1971 |
| 18/11 | Dự trữ CWE-22 JS/TS: 20 kho, 30 snapshot, 15 ca | `multi-cwe-v0.9` (G6) | 3 an toàn còn trong danh sách; 0 gạn | 23/23 mục có lỗi được giữ | G6 không có ca để áp dụng | | chuong-3 dòng 1972 |
| 23/11 | Tập T: 24 ca NVD (12 Python, 12 JS) | `multi-cwe-v0.18` | Sai đã xác nhận: P 19 = C 19 | P 5 = C 5 (Python 2/12, JS 3/12) | "Hai mục tiêu: không đạt" | G6 gạn 0: truy vấn bằng chứng trả 0 kết quả ở 11 kho | `artifacts/cwe22-completion/REPORT.md` dòng 8–19, §3.2 |
| 27/11 | Python giữ lại CWE-22: 12 kho, bảng chính 11 ca | `path-traversal-v0.7` / `multi-cwe-v0.30` | An toàn / tổng mục: P 5/77; C 2/73, S 0/0, B 3/10 | P 4; C 4, S 0, B 1 | **"Đạt một phần"** | R1 không đạt với công cụ nào; R2 hơn S và B, bằng C. Kappa nhãn mục 0,25 | `docs/plans/pipeline-py.md` dòng 363–407; `artifacts/py-families/heldout/SCORE.md` dòng 1–16 |

**CWE-89 (Python)**

| Ngày | Tập (cỡ) | Cấu hình đo | R1 | R2 | Phán quyết chốt trước | Đọc kèm | Nguồn |
|---|---|---|---|---|---|---|---|
| 16/11 | SVEN: 174 cặp hàm ở 56 kho (biến thể "file") | `multi-cwe-v0.3` | Ca âm bị báo: C 0, S 4, B 23, C+S 4, cả ba 24 | Ca dương: C 7, S 126, B 167, C+S 126, cả ba 171 | "Đề xuất dùng thường xuyên": Bandit thêm 45 ca dương, không ít hơn 20 ca âm nó báo thêm | +150 mục rà trong vùng có nhãn. 45 ca thêm đến từ 12 kho | `docs/plans/multi-cwe.md` §22.4 (dòng 2160–2256) |
| 19/11 | E7: 19 advisory GHSA `pip`, đo được 15 kho | `multi-cwe-v0.9` (`sql-injection-v0.3`) | không đo (1 625 đơn vị chưa phân loại) | Kho: C 0, S 10, B 11, hợp ba công cụ 14/15 | Theo giao thức: "bật thường xuyên", nhưng kết luận đảo khi bỏ rucio. Khuyến nghị: Bandit ở chế độ rà sâu | 6/15 kho chỉ có mặt nhờ tiêu chí độc lập đã nới (xem 1B) | research.md dòng 457–470; ket-luan.md dòng 46–52, 373–396 |
| 20/11 | E8: 9 kho (3 ca có nhãn, 6 kho không nhãn) | v0.12 so với v0.9/v0.13 | không đo | Quét thường 2/3, rà sâu 2/3. Gộp với E7: 12/18 và 16/18 | Kiểm chứng quy trình sử dụng, không cho tỉ lệ | Rà sâu thêm ≥ 387 mục; C không báo gì | research.md dòng 471–490 |
| 20/11 | 7 kho NVD, 33 vị trí | v0.13, v0.15–v0.17 | không đo | Vị trí tìm được: quét thường 2/33, rà sâu 28/33; 26 vị trí chỉ Bandit thấy | v0.17 không đạt tiêu chí 1 (chỉ calibre giảm), giữ thử nghiệm; phạm vi rà đủ điều kiện | Rà sâu thêm 145 mục (293 so với 148) | `artifacts/cwe89-deep-eval/REPORT-DEEP.md` dòng 145–204 |
| 26/11 | G10: 17 kho (phần A: 8 ca NVD) | `multi-cwe-v0.25` | T3 không đạt: trong 24 mục bị gạn, đọc mù được 19 FP và 5 U | T2 "đạt, căn cứ mỏng" | "G10 không an toàn như đã xây: không tích hợp, không tuyên bố gì về yêu cầu 1" | G10 gạn 64 mục, tất cả vốn đã ngoài phạm vi rà | `artifacts/cwe89-g10-heldout/REPORT-G10.md` dòng 9–22, 46–50 |
| 28/11 | Cổng 4: 120 kho mới, 185 mục | Hợp trừ D (`multi-cwe-v0.24` cộng bước bằng chứng chạy ngoài ứng dụng) | FP trong danh sách: P 98; B 83, S 78, C 0 | không đo (không có ca có nhãn) | **"Dừng"** | 41/41 mục đưa ra là FP. Trước–sau 139 → 98 (−29,5 %), tính sau khi chấm, ngoài tiêu chí | `artifacts/cwe89-r1/g4/measure/REPORT.md` dòng 3–7, 43–57 |
| 28–29/11 | Cổng 5: 160 kho mới; 168 mục ở 28 kho | Danh sách nền Bandit R | FP: R 48; B 54, S 28, C 0 (danh sách rỗng) | Lấy từ dữ liệu đã lưu: R 23, B 21 ca (48 kho cũ). Trên kho mới, R và B có cùng 34 mục TP | **"Đạt so với Bandit"**; không đạt so với S và C | Chỉ hơn Bandit 6 mục (3 khi bỏ python-diskcache). 3 TP chỉ Semgrep báo rời danh sách rà. Đối chứng dương 15/20, vừa đúng ngưỡng | `artifacts/cwe89-r1/g5/measure/REPORT.md` dòng 3–11, 58–75, 91–112 |

**CWE-79**

| Ngày | Tập (cỡ) | Cấu hình đo | R1 | R2 (ca) | Phán quyết chốt trước | Đọc kèm | Nguồn |
|---|---|---|---|---|---|---|---|
| 16/11 | OSSF CVE Benchmark: 49 ca XSS, 41 đo được; nhãn không độc lập với C | `multi-cwe-v0.5` | không đo | C 14/41 | — | 387 mục; 1/41 vị trí đã vá vẫn bị báo | research.md dòng 388–395; chuong-3 dòng 1979 |
| 16/11 | E5: 60 advisory GHSA npm, nhãn độc lập | C so với C+S | không đo; vị trí đã vá bị báo: C 0/60, C∪S 6/60 | C 2; S thêm 9 (C∪S 11) | "Không tích hợp Semgrep": 573 mục rà thêm mỗi ca thêm, trần 20 | Kiểm tay liên kết gộp: 36/47 đúng | `docs/plans/multi-cwe.md` §25.4–25.6 (dòng 3143–3265) |
| 21/11 | 46 ca GHSA npm mới; luật ghép HTML R | 8 luật Semgrep | không đo | C 0, S 5, R 12 (cả 12 là ca C và S cùng bỏ sót) | "Không được tích hợp": khoảng 223 mục mỗi ca thêm, trần 20 | R vẫn báo dòng đã vá ở 7/12 ca | chuong-3 §3.3.17 (dòng 2415–2503) |
| 27/11 | Python giữ lại CWE-79: 11 kho, bảng chính 8 ca | `cross-site-scripting-py-v0.1` / v0.30 | An toàn / tổng: P 44/78 (11 mục chưa nhãn); C 1/1, S 43/77, B 27/49 | P 2; C 0, S 2, B 2 | **"Không đạt"** | | `artifacts/py-families/heldout/SCORE.md` dòng 18–27 |

**CWE-918, CWE-1471, và thử nghiệm ngoài ứng dụng**

| Ngày | Tập | Kết quả | Phán quyết | Nguồn |
|---|---|---|---|---|
| 17/11 | 64 advisory GHSA (24 pip, 40 npm), `ssrf-v0.1` | C: Python 1/20, JS 2/21. 3/3 vị trí đã vá vẫn bị báo. Mục chưa phân loại: Python 4, JS 31 | Kết luận mô tả: CodeQL "phát hiện rất ít ca"; 22/40 ca bỏ sót có nguyên nhân đã xác minh | `docs/plans/multi-cwe.md` §27.4, §27.9 (dòng 4014–4034, 4180–4200) |
| 19/11 | MCP: 8 kho giữ lại | C 0/8; P (v0.9) 0/8; S 3/8 (130 mục); truy vấn MCP Q 2/8 (20 mục), cả 2 ca S cũng thấy | "Dừng, không tích hợp"; 5/8 kho bị mọi cấu hình bỏ sót | research.md dòng 450–456; chuong-3 dòng 1984 |
| 18/11 | CWE-1471: Fastify, Qwik (2 ca giữ lại) | Không cấu hình nào trúng | Chỉ là một ca minh họa (Hono, dữ liệu phát triển); chưa bật mặc định | research.md dòng 445–448 |
| 26/11 | LLM giải thích, cổng 2: 57 mục CWE-89 mô hình chưa thấy | Lời giải thích sai với mã ở 9/57 mục; 1 gợi ý sửa gây hại | "Không đạt"; không tích hợp | research.md dòng 703–709 |

### 1B. Tập giữ lại chọn theo cơ chế hoặc có tiêu chí độc lập bị nới

Các tập này không được trình bày như tập tổng quát.

- **G6, tập bổ sung `multer`** (30 kho, 29 snapshot): 153 → 69 mục; 84 mục gạn đúng ở 3 phép kiểm thuộc 6 kho, 0 gạn
  nhầm; 45 mục an toàn vẫn còn trong danh sách. Phán quyết: "đạt ngưỡng trên tập bổ sung". Nguồn: chuong-3 dòng 1973;
  research.md dòng 432–434.
- **Tập M** (10 kho chọn theo cơ chế G6): C có 30 FP, P có 27; 3 mục gạn đúng ở 2 kho. Kết luận cho M không dùng cho
  tiêu chí của hai mục tiêu. Nguồn: `artifacts/cwe22-completion/REPORT.md` §3.3.
- **E11** (6 kho chọn theo cơ chế, `command-injection-v0.6`): 662 ứng viên, gạn thêm 0. "Chưa đủ dữ liệu". Nguồn:
  chuong-3 dòng 1964.
- **E7, 6/15 kho chỉ có mặt nhờ tiêu chí nới.** Trên 9 kho theo tiêu chí cũ: hợp ba công cụ tìm 8/9, Bandit bổ sung 2;
  quy tắc chốt trước cho "chỉ khi rà sâu" nhưng đảo ở 7/9 lần bỏ một kho. Nguồn: ket-luan.md dòng 385–396.
- **G10, phần B** (9 kho): đã clone lịch sử từ 19/11 để đọc bản vá (sai lệch D1). Nguồn: `REPORT-G10.md` dòng 51.
- **Tập kiểm thứ ba, 6 kho N:** lấy từ bản ghi không phải chèn lệnh hệ điều hành. Nguồn: `REPORT-HELDOUT3.md` dòng
  123–124.

### 1C. Dữ liệu phát triển (không bao giờ trình bày như kết quả trên tập giữ lại)

- **CWE-78 Python, OWASP 20 vị trí (v0.2):** P 13/13; precision 0,72 so với C 0,85; F1 0,84 so với 0,85; gạn 2/7 cảnh
  báo sai (1/7 chỉ với công cụ mã nguồn mở), 0/13 lỗi thật. Nguồn: chapter-3-results.md dòng 43–91.
- **CWE-78 Python, giai đoạn 1, chuỗi Semgrep → CodeQL:** F1 tối đa 0,70, CodeQL riêng 0,85. Nguồn: research.md dòng
  50–53.
- **`pairs-v1` phát triển (34 cặp, v0.2):** 21/22; C 18, S 11; 71 mục gạn, đều lệnh hằng. Nguồn: research.md dòng 325–328.
- **G9 (v0.8) trên NVD-11 và E9 đã lưu:** gạn 59 và 32 mục; 0/31, 0/17 ứng viên đúng. Nguồn: research.md dòng 583–589.
- **CWE-78 Python, cổng 36 snapshot (B1/B2) và cổng v2 của H7:** L "không đọc được", đọc theo D1 thì "đạt". Nguồn:
  research.md dòng 833–844; `artifacts/cwe78-py-h7/gate-v2/DEVIATIONS.md`.
- **CWE-78 JS/TS:**
  - 84 package: 122 TP, 11 FP; G4 gạn 1/11 (chuong-3 dòng 1966).
  - Cổng v0.11: "không đọc được"; C2-JS 6/57 và C3-JS 14/57, cả hai "dừng".
  - `evidence-list-v2` phát lại trên H3-JS và H4-JS; Opengrep và Bearer "dừng".
  - Nguồn: research.md dòng 715–783.
- **CWE-22:**
  - Benchmark, nửa kiểm tra: 49/53 FP (92,5 %), 0/37 TP (research.md dòng 98–100, 250).
  - Đợt B (11 cặp CVE): CodeQL báo 0/11 vị trí CVE; v0.2 loại 1 FP. Mlflow/Django của đợt này là dữ liệu phát triển
    của v0.3 (research.md dòng 120–130, 146).
  - Tập phát triển Python CWE-22/79; khảo sát CWE-79 khoảng 6/110 (research.md dòng 805–809, 823).
- **CWE-89:**
  - Gộp B608 với lời gọi (v0.4), chạy lại trên SARIF SVEN đã lưu: 343 → 306 mục, không gạn gì (research.md dòng
    381–387).
  - Cổng "văn bản SQL không chứa dữ liệu" 46/46; nghiệm thu G10; cổng 1–3 "dừng" (cổng 3: 163 mục an toàn, so với B
    116, S 118, C 0). R2 của cổng 5 (23 so với 21) cũng là dữ liệu đã lưu. Nguồn: research.md dòng 646–693.
- **Khác:** ba cổng năm nhóm không đạt; LLM đề xuất nguồn (43 ca) không qua; LLM giải thích đợt 1 (66 mục); xếp ưu
  tiên v0.14 không tích hợp. Nguồn: research.md dòng 509–517, 634–645, 703–706.
- **Các tập đã đo trở thành dữ liệu phát triển** và không được quét lại: research.md dòng 827.

## 2. Ứng dụng như đã xây

**Luồng đầu cuối** (`docs/architecture.md` §1 dòng 8–14, §3 dòng 114–198)

1. Người dùng tạo dự án, rồi yêu cầu quét một package npm theo version chính xác hoặc một commit GitHub.
2. Worker tải mã nguồn và kiểm giới hạn: 50 MiB tải về, 200 MiB giải nén, 20 000 mục; từ chối path traversal và
   symlink ra ngoài.
3. Worker kiểm hash của mọi profile và scanner, rồi chạy công cụ theo profile đã ghim: Semgrep, CodeQL, Bandit, ESLint
   với eslint-plugin-security; Joern là tùy chọn.
4. Cảnh báo được chuẩn hóa và gộp theo lời gọi và vai trò đối số thành đơn vị, rồi ứng viên rà soát. Mỗi đơn vị được
   xếp mức P1–P4 hoặc U.
5. Bước thẩm định chỉ gạn khi có bằng chứng. Thiếu bằng chứng hay lượt chạy dở thì giữ mục, kèm mã lý do. Quy tắc có
   trong hai chế độ form: G1, G2, G3, G8 (CWE-78 Python; G9 thêm ở rà sâu), G4 (CWE-78 JS/TS), gói bằng chứng v0.2
   (CWE-22 Python) và G6 (CWE-22 JS/TS). G5, G7 và G10 chỉ có ở hồ sơ thử nghiệm.
6. Phạm vi rà đưa mục ở mã kiểm thử sang "ngoài phạm vi". Mục đó vẫn được lưu và đếm riêng, không tính là đã gạn.
7. Kết quả gồm báo cáo trước–sau (`/report`) và SARIF 2.1.0 giữ mọi cảnh báo gốc, mục đã gạn có `suppressions`.
8. Hai lượt quét cùng commit so sánh được với nhau (`/compare`); có CLI `tools/triage_cli.py` và giao diện web.

Ứng dụng chạy bằng Docker Compose trên máy cục bộ, cho một người dùng, không có đăng nhập (`architecture.md` dòng
101–112).

**Chế độ hiện hành của form** (README.md dòng 13–17, 196–209; `architecture.md` dòng 16–18, 61; danh sách thành viên
đọc từ `profiles/multi-cwe-v0.26/profile.json` và `profiles/multi-cwe-v0.27/profile.json`)

- **Quét thường, mặc định từ 26/11: `multi-cwe-v0.26`.** **Rà sâu: `multi-cwe-v0.27`.** Mặc định của API vẫn là
  `command-injection-v0.1`.
- **Thành viên của v0.26:** `command-injection-v0.11`, `path-traversal-v0.5`, `path-traversal-js-v0.4`,
  `sql-injection-v0.4`, `cross-site-scripting-v0.1`, `ssrf-v0.1`.
- **Thành viên của v0.27:** `command-injection-v0.12`, `path-traversal-v0.2`, `path-traversal-js-v0.3`,
  `sql-injection-v0.5`, `cross-site-scripting-v0.1`, `ssrf-v0.1`.
- **CWE-78 Python:** cấu hình của `command-injection-v0.9`/`v0.10`, gồm sổ lý do, G8 và phạm vi rà cho mã kiểm thử.
  Rà sâu thêm G9 với Joern xác nhận; worker không có Joern thì G9 không gạn gì.
- **CWE-78 JS/TS:** bốn luật Semgrep của dự án, bộ định vị v2 và phạm vi rà; quy tắc gạn vẫn chỉ là G4.
- **CWE-22:** quét thường có sổ lý do (Python v0.5, JS v0.4). Rà sâu dùng `path-traversal-v0.2` và
  `path-traversal-js-v0.3`, tức G6 không có sổ lý do.
- **CWE-89:** quét thường (`sql-injection-v0.4`) chạy CodeQL và Semgrep. Rà sâu (`v0.5`) thêm Bandit đọc JSON và gộp
  B608. Không có bước gạn, không có phạm vi rà; phạm vi rà CWE-89 chỉ có ở `multi-cwe-v0.23`/`v0.24` thử nghiệm.
- **CWE-79 (chỉ JS/TS) và CWE-918:** CodeQL, chỉ phát hiện và giữ.
- **Thời gian tối đa của một lượt quét:** 13 740 giây ở quét thường, 15 540 giây ở rà sâu.

**Hồ sơ thử nghiệm.**

- **`multi-cwe-v0.31` và `v0.32`:** chỉ chọn được qua API, form không có (`frontend/src/features/scans/api/create-scan.ts`
  dòng 12–18). v0.31 là danh sách nền Bandit cho CWE-89; v0.32 là `command-injection-js-v0.2` của H5-JS.
- **Có thư mục profile nhưng chưa đăng ký:** `multi-cwe-v0.28`–`v0.30` và `v0.33`–`v0.35`.

**"Như đã xây" là cây làm việc chưa commit.**

- Mọi thư mục `profiles/multi-cwe-v0.26` đến `v0.35`, `command-injection-v0.11`/`v0.12`, `-js-*`, `-py-*` đều
  untracked (`git status`).
- Phần đăng ký v0.26/v0.27/v0.31/v0.32 và v0.11/v0.12 trong `backend/app/core/config.py` là thay đổi chưa commit so
  với HEAD (`eb5bb68`).

## 3. Chi phí thời gian

Số đo một lần trên máy cá nhân, có tranh chấp CPU. Chỉ dùng để biết bậc độ lớn.

| Phạm vi | Số | Nguồn |
|---|---|---|
| OWASP, một lượt `command-injection-v0.2` | 53 s; một lần khác lúc máy bận 171 s. Các bước: S 3,2; B 1,9; E 0,7; C tạo DB 18,9; C phân tích 17,5; bằng chứng S 3,6; bằng chứng C 10,4 | chapter-3-results.md dòng 197–222 |
| I2 (52 npm) và các đợt 14–15/11 | I2: trung vị 14,5 s, lớn nhất 28,8 s, tổng 720 s. I3: trung vị 15,3 s. I4: 165 s. I5: trung vị 17,0 s. P1: trung vị 14,8 s, lớn nhất 410 s. H1: trung vị 15,1 s. Từng bước trên I2 (trung vị): S 1,2; E/B 0,4; C tạo DB 4,5; C phân tích 7,4 | chuong-3 §3.3.3 dòng 605–628 |
| Thêm nhóm (v0.6), G5, CWE-22 JS | v0.6 thêm 5,5–12,3 s mỗi lượt (bộ đệm đã có); khoảng 460 s ở hai lượt đầu sau khi dựng lại worker. Bước G5: trung vị 3,97 s. Lượt CWE-22 JS: trung vị 5,74 s (44 lượt) | commitments.md dòng 71 |
| E9, CWE-78 Python | Mỗi kho, lượt P: 15–163 s | `REPORT-CWE78-PY.md` dòng 53–68 |
| SVEN, CWE-89 | Một lượt: C 6,5 s, S 6,6 s, B 1,9 s | `multi-cwe.md` §22.4 |
| E8, CWE-89 rà sâu | Lượt Bandit thêm 0,4–9 s | ket-luan.md dòng 69 |
| CWE-79, E5 (mỗi snapshot) | C: trung vị 30,8 s (tổng 5 412 s); S: trung vị 9,7 s, tức thêm khoảng 37 % | `multi-cwe.md` §25.4 |
| CWE-918, GHSA | Tạo DB / phân tích, trung vị: Python 10,3 / 13,1 s; JS 11,0 / 14,4 s | `multi-cwe.md` §27.4 |
| Joern (G9) | `joern-confirm` lâu nhất 71 s; lượt v0.8 dài hơn v0.7 nhiều nhất 58 s. Image 4,7 GB so với 2,2 GB | `REPORT-HELDOUT2.md` dòng 74–76, 110–111 |
| H3-JS, 30 snapshot | v0.9 tổng 746 s; v0.11 tổng 753 s | `cwe78-js-heldout/REPORT.md` dòng 86 |
| H5-JS, 65 snapshot (**người kiểm kê tự tính** từ `RESULT.json`, khóa `scan_seconds`) | v0.11: trung vị 15,8 s, lớn nhất 262 s, tổng 1 981 s. js-v0.2: trung vị 16,5 s, lớn nhất 259 s, tổng 2 034 s | `artifacts/cwe78-js-h5/RESULT.json` |
| Tập T và M, CWE-22 (trung vị) | Lượt ghép v0.18: T Python 95,2 s, T JS 85,2 s, M 50,1 s. Các bước CWE-22: 5–7 s. Sổ lý do: 0,26 ms (Python), 0,10 ms (JS) | `cwe22-completion/REPORT.md` §3.4 |
| So sánh hai lượt (cpython) | 0,07–0,12 s qua HTTP, sau khi sửa lỗi truy vấn | research.md dòng 518–521 |
| Hồ sơ thử nghiệm | v0.29: 167 s trên mã tổng hợp. v0.32: 450 s qua API trên một snapshot phát triển | research.md dòng 795; `cwe78-js-corroboration.md` dòng 20–23 |

**Chưa đo:** thời gian rà của người dùng (chapter-3-results.md dòng 291). Chưa có lượt đo lặp (commitments.md dòng 71).

## 4. Điều được nói và điều không được nói

**Được nói, kèm điều kiện ghi bên cạnh.**

- **Lấy hợp các công cụ tìm được nhiều ca hơn CodeQL và Semgrep chạy riêng, trên dữ liệu chưa thấy** (CWE-78 cả hai
  ngôn ngữ, CWE-89 Python; số ở mục 1A). So với công cụ bắt mẫu mạnh nhất thì chỉ bằng hoặc hơn ít: ở Python, P bằng
  Bandit ở hai tập NVD và hơn 1 ca ở E9. Ở H5-JS, danh sách rà L tìm ít hơn ESLint (24 so với 30); chỉ P0 (35) hơn.
  Phần lớn lợi ích đến từ Bandit hoặc ESLint, không phải từ việc phối hợp.
- **Bước gạn theo bằng chứng đã gạn đúng trên dữ liệu chưa thấy.**
  - CWE-78 Python: 34 và 38 mục, đều có nhãn sai (NVD-11, tập kiểm thứ hai); 10/10 ở E9.
  - CWE-22 JS: G6 gạn 84 mục trên tập chọn theo cơ chế.
  - Trong các mục bị gạn đã có nhãn, chưa quy tắc **đã tích hợp** nào gạn một mục có nhãn đúng. Không phải mọi mục bị
    gạn đều có nhãn: ở tập kiểm thứ ba chỉ 8/9 và 15/35 mục bị gạn được gán nhãn.
  - Điều kiện phải nêu: 33/38 mục cần giả định A1; nhãn do AI gán; G10 (không tích hợp) có 5/24 mục được đọc là
    "chưa xác định".
- **H5-JS là phép đo duy nhất đạt "hai trong ba" theo bộ chấm chốt trước.** Câu đúng: hồ sơ thử nghiệm
  `command-injection-js-v0.2` đạt so với Semgrep và CodeQL, không đạt so với ESLint. Phải nêu kèm: mức hơn CodeQL đứng
  trên 3 mục của một snapshot; nguồn A chỉ "đạt một phần"; 12 ca chỉ nằm ở danh sách tham khảo.
- **CWE-22 Python, giai đoạn nghiên cứu.** Trên benchmark loại 92,5 % FP. Trên mã thật loại 4/43 FP (khoảng 9 %) và
  không loại nhầm TP nào, phụ thuộc giả định P1 và A-SYM (research.md dòng 248–261). Phần chốt trước chỉ là 3/8 của
  đợt C, và theo cách đọc thận trọng ba mục đó là "chưa xác định".
- **Gộp làm giảm số mục:** E7 2 709 → 1 716; E9 390 → 265 (phần lớn là Bandit tự gộp).

**Không được nói.**

- **"Quy trình đạt hai yêu cầu" cho CWE-78 Python.** Không có phán quyết hai trong ba chốt trước nào. Trên hai tập NVD,
  R2 chỉ bằng Bandit, và R1 so với CodeQL không thể đạt vì CodeQL có 0 cảnh báo sai. H6 không quét gì; H7 chưa có kết
  quả.
- **Cặp "33 so với 67; 25 so với 62"** là đọc lại sau khi chấm, ghép v0.7 trên tập 23/11 với v0.8 trên tập 24/11
  (`pipeline-v2.md` dòng 553–556). Trên tập 24/11, v0.7 có ≥ 30.
- **"Chế độ của form đạt hai yêu cầu ở JS/TS."** Cấu hình form (v0.11, P0) không đạt R1 ở cả ba tập: H3-JS 28 mục sai
  so với 6–7; H4-JS 10 an toàn so với 3/3/0; H5-JS 11 so với 2/5/3. Hồ sơ đạt (`multi-cwe-v0.32`) chỉ chọn được qua
  API, không nằm trong form.
- **"CWE-89 đạt yêu cầu 1."** Cổng 5 chỉ "đạt so với Bandit": hơn 6 mục, một công cụ, và R2 không lấy từ dữ liệu mới.
  Cổng 4: 98 FP, nhiều hơn cả B (83) và S (78).
- **"CWE-22 và CWE-79 Python đạt."** CWE-22 chỉ "đạt một phần", nhờ R2. R1 không đạt với mọi công cụ ở cả hai nhóm.
- **"Quy trình tốt hơn CodeQL."** Các chỗ bằng hoặc kém CodeQL: OWASP (F1), I4 và H2 (precision), tập T (bằng
  nhau), hai tập NVD (R1). Luồng nối tiếp của đề cương (Semgrep sàng lọc, CodeQL thẩm định) kém CodeQL riêng ở giai
  đoạn 1 (F1 0,70 so với 0,85) và chỉ tìm 4/22 ca ở H2.
- **Tỷ lệ 9 % (CWE-22) là đại diện**, hay nhãn đã được kiểm chứng độc lập (research.md dòng 263–268).
- **Thời gian rà của người dùng giảm.** Chưa có phép đo với người rà.
- **"Chắc chắn"** hay "không bao giờ gạn nhầm": nhãn do AI gán, thường hai luồng cùng mô hình. H5 trùng 64/65 và 56/56;
  báo cáo ghi điều này "không phải hai người độc lập cùng xác nhận" (`cwe78-js-h5/REPORT.md` dòng 64–65).
- **Phạm vi rà không phải bằng chứng cảnh báo sai.** Đó là quyết định theo tệp (`REPORT-HELDOUT3.md` dòng 122).

**Nơi lấy giới hạn tuyên bố.** Lấy từ research.md §4 (dòng 246–268) và mục giới hạn của từng báo cáo.
`chapter-3-results.md` §3.8 là bản chụp ngày 14/11. Câu "Trên cả ba đợt dữ liệu độc lập, bước gạn không gạn gì"
(dòng 287–288) đã bị E9, NVD-11 và tập kiểm thứ hai vượt qua, nên không trích như hiện trạng.

## 5. Mâu thuẫn và việc còn mở

**Mâu thuẫn giữa tài liệu (mỗi mục nêu cả hai nguồn).**

1. **Số profile.** Ba nguồn cho ba số khác nhau:
   - README.md dòng 12: "ba mươi bảy profile";
   - `architecture.md` dòng 16: "bốn mươi mốt profile";
   - `backend/app/core/config.py` dòng 37–83: 44 mục (cây làm việc). Bảng `SCAN_PROFILES` của form
     (`create-scan.ts`, từ dòng 136) có 42 mục, vì không có v0.31 và v0.32.
2. **`multi-cwe-v0.32` đã đăng ký chưa.**
   - "Chưa đăng ký": research.md dòng 773–774; `cwe78-js-corroboration.md` dòng 8–9.
   - "Đăng ký làm hồ sơ thử nghiệm chỉ qua API": `cwe78-js-corroboration.md` dòng 20–21; `config.py` dòng 79.
3. **`pairs-v1`.** research.md dòng 819 ghi "chưa quét", nhưng dòng 325–328 và 336–340 ghi tập phát triển và tập giữ
   lại đã quét ngày 15/11.
4. **Precision từng công cụ ở H3-JS.**
   - `cwe78-js-heldout/REPORT.md` dòng 59–60 cho 0,74, 0,71 và 0,73;
   - `commitments.md` dòng 106 cho 0,731–0,769.
   - Có thể một bên tính trước, một bên tính sau khi bỏ tệp ngoài phạm vi. Người soạn phải ghi rõ dùng cách nào.
5. **Chế độ hiện hành bị ghi lệch.**
   - ket-luan.md dòng 157–158 ghi "nay `multi-cwe-v0.21`", trong khi README.md dòng 13 ghi v0.26.
   - README.md dòng 524–525 gọi `multi-cwe-v0.22`/`command-injection-v0.10` là chế độ rà sâu; hiện hành là v0.27/v0.12.
6. **`multi-cwe-v0.25`.** README.md dòng 185 và `architecture.md` dòng 60 ghi "chưa đo trên dữ liệu mới". Thực tế đã
   đo ngày 26/11 (`REPORT-G10.md`; research.md dòng 656–661).
7. **`commitments.md` dòng 102** viết "Bốn nhóm có thành viên JS/TS" rồi liệt kê năm nhóm.
8. **Đo CWE-78 Python trên dữ liệu mới.**
   - research.md dòng 864–866 ghi "đo trên dữ liệu mới cho CWE-78 Python dừng ở đây".
   - `docs/plans/cwe78-py-h7.md` dòng 3–9 ghi chủ đề án đã đồng ý đo H7 ngày 30/11, và KE-HOACH.md dành chỗ "đang đo"
     cho H7.
   - Đầu tệp kế hoạch H7 ghi "chưa xây… chưa quét", nhưng `artifacts/cwe78-py-h7/` đã có cổng v2, quy tắc chọn H7-Inj
     đã chốt, bản tải phần 1, và thư mục profile `command-injection-py-v0.3`, `multi-cwe-v0.35`.
   - research.md §5.1 mới tới v0.2/v0.34.
9. **ket-luan.md dừng ở ngày 27/11** (điểm 26).
   - Chưa có H5-JS, các cổng CWE-89, luồng Python CWE-22/CWE-79, H6, H7.
   - Câu "Trên mã chưa từng xem, chỉ quy tắc 'lệnh là hằng' hoạt động" (dòng 319–321) không còn đúng với G6: quy tắc
     bằng chứng CodeQL, 84 mục gạn trên tập bổ sung và 3 mục trên tập M.
   - Câu "chưa làm mất lỗi thật nào trong mọi phép đo" (dòng 28) chỉ đúng với các quy tắc đã tích hợp.
10. **Dòng ngày ở đầu tệp đã cũ.** research.md dòng 3–5 ghi "mục 5 cập nhật tới 15/11", và `architecture.md` dòng 3 ghi
    "cập nhật 2026-11-15"; nội dung của cả hai kéo tới 29–30/11.

**Việc còn mở.**

- **H7-Py và H7-Inj:** chưa có kết quả. Kết quả H7-Inj phải ghi là "trên lỗi cấy", không phải dữ liệu thật.
- **Commit:** chế độ form v0.26/v0.27 và mọi hồ sơ từ v0.26 đến v0.35 chưa commit. `artifacts/` không được version,
  nên nguồn số liệu chỉ có trên máy này.
- **Nhãn:** chưa có người rà thứ hai là con người. Chủ đề án chưa duyệt nhãn của H3-JS, H4-JS, H5-JS, hai tập NVD,
  tập giữ lại Python, cổng 4 và cổng 5.
- **`pairs-v1`:** cần một câu thống nhất về tình trạng quét (mâu thuẫn 3).
- **Cách đếm publint ở H5-JS:** phải nêu cả hai kết quả, "đạt" theo bộ chấm và "đạt một phần" khi đếm tại lời gọi.
  Đây là giới hạn của bộ định vị với `util.promisify(cp.exec)`.
- **Điều chỉnh so với đề cương** (`commitments.md` §3, dòng 78–90) cần người hướng dẫn chấp thuận. Cách trình bày phần
  JS/TS trước hội đồng cũng vậy (dòng 110–113).
- **CI:** chưa chạy trên nhánh đề án (0 lượt; `commitments.md` dòng 74).
