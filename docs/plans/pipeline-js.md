# Luồng JS/TS riêng cho CWE-78: thiết kế

**Trạng thái (2026-11-26):** chủ đề án đã chọn hướng ("phương án 1 … và đo trên dữ liệu mới, nếu thiếu kiếm thêm"):
JS/TS là một hồ sơ thành viên riêng, có thêm bằng chứng xác nhận từ đầu vào công cụ MCP. Đã xây
(`command-injection-js-v0.1`, `multi-cwe-v0.28`, không đăng ký vào ứng dụng) và **đã đo một lần trên tập mới H4-JS
ngày 27/11: không đạt** (mục 10). Các
con số ở mục 1 đến 9 là đọc lại dữ liệu phát triển sau khi đã có nhãn; kết quả đo nằm ở mục 10. Hai cổng đã chốt trước
(C2-JS và C3-JS, [pipeline-v2.md](pipeline-v2.md) mục 22.9 và 22.10) vẫn cho kết luận "dừng" trên cả danh sách rà;
thiết kế này đổi định nghĩa danh sách rà của JS/TS, không đảo hai kết luận đó.

## 1. Vì sao

Quy trình hiện tại được dựng theo Python: gộp cảnh báo của các công cụ, rồi **gạn** mục nào chứng minh được là an
toàn. Với Python cách đó có tác dụng vì hơn nửa mục sai là lệnh viết sẵn mà Bandit vẫn báo. Với JS/TS thì không
([pipeline-v2.md](pipeline-v2.md) mục 22.11): mục sai phần lớn an toàn vì ngữ cảnh, chứng minh an toàn chỉ với tới
14/57 mục, và danh sách rà (hợp của ba công cụ) có nhiều mục sai hơn từng công cụ chạy riêng.

Dữ liệu phát triển cho thấy thứ tách được mục đúng khỏi mục sai ở JS/TS là **bằng chứng có luồng dữ liệu**, không
phải bằng chứng an toàn:

| Trên 241 mục có nhãn của ba tập phát triển | Có lỗi | An toàn |
|---|---|---|
| CodeQL báo cùng ít nhất một công cụ khác | 75 | 3 |
| Chỉ ESLint báo | 9 | 20 |

Vì vậy luồng JS/TS đổi nguyên tắc: **xác nhận** thay cho gạn.

## 2. Mục tiêu, không phải mục tiêu, điều phải tránh

- **Mục tiêu:** trên dữ liệu mới, danh sách rà của JS/TS có ít mục sai hơn và tìm được nhiều ca hơn từng công cụ chạy
  riêng (so từng công cụ một, theo thước đo chủ đề án nêu ngày 24/11), cả hai yêu cầu chấm **trên cùng một danh sách**.
- **Không phải mục tiêu:** "ngang bằng Python". Python được đọc yêu cầu 1 trên cả danh sách đã gạn; JS/TS trên danh
  sách có bằng chứng. Hai cách đọc khác nhau, không gộp thành một con số.
- **Không đổi gì ở Python.** Kết quả Python đã đo phải giữ nguyên từng byte.
- **Điều phải tránh:** làm mất cảnh báo (mọi mục vẫn được lưu và hiển thị, không mục nào bị tính là "đã gạn" vì thiếu
  bằng chứng); chọn dữ liệu đo theo thứ làm lợi cho cơ chế mới; sửa hồ sơ, bộ ghép hay tệp đã khóa.

## 3. Ràng buộc

- Hồ sơ đã đo (`command-injection-v0.9` … `v0.12`, `multi-cwe-v0.26/27`) không được sửa; thay đổi hành vi là hồ sơ mới.
- `backend/app/triage/reconcile.py` và `review_scope.py` bị ghim bởi các phép đo trước: gọi, không sửa.
- Mã được quét không bao giờ được chạy. Dữ liệu H3-JS, H2, J1 là dữ liệu phát triển, không dùng để báo cáo số đo.
- Không thêm trạng thái mục, không đổi biểu mẫu hay giao diện trước khi có kết quả đo.

## 4. Các phương án đã xét

| Phương án | Nội dung | Vì sao chọn hay không |
|---|---|---|
| A | Chỉ tách danh sách: danh sách rà là hai bậc ưu tiên đầu | Rẻ nhất; trên H3-JS chỉ hơn công cụ tốt nhất 1 ca, 6 ca nằm ở danh sách tham khảo |
| **B (đã chọn)** | A, cộng truy vấn CodeQL lấy đầu vào công cụ MCP làm nguồn | 4 trong 6 ca nói trên là máy chủ MCP; kho đã có mô hình nguồn MCP |
| C | B, cộng quy tắc "không qua shell thì xuống danh sách tham khảo" | Bỏ: trong 15 mục thuộc lớp đó có 3 mục có lỗi và 3 chưa xác định; là giả định A2 chưa được chấp nhận |

Cách tách hai luồng: (1) chỉ tách cấu hình trong một hồ sơ, hoặc (2) **hai hồ sơ thành viên** (đã chọn). Cách 2 để
Python giữ đúng hồ sơ đã đo và JS/TS tiến hóa độc lập; cái giá là một phiên bản ghép mới.

## 5. Thiết kế

### 5.1 Hai luồng trong một lượt quét ghép

Phiên bản ghép mới `family-composition-v0.3`: mỗi mục thành viên trong manifest ghép được ghi rõ ngôn ngữ nó phục vụ
(`languages`). Bộ nạp cho thành viên một khung nhìn chỉ gồm các ngôn ngữ đó; manifest của thành viên không đổi. Mỗi
ngôn ngữ có đúng một thành viên chạy công cụ (thay cho "đúng một thành viên cho mọi ngôn ngữ" của v0.1 và v0.2).

Hồ sơ ghép thử nghiệm `multi-cwe-v0.28` = `multi-cwe-v0.26` với họ CWE-78 tách đôi:

| Ngôn ngữ | Thành viên CWE-78 | Ghi chú |
|---|---|---|
| Python | `command-injection-v0.9`, giới hạn ở Python | manifest đã đo, dùng nguyên; kết quả phải bằng lượt Python của `multi-cwe-v0.21` |
| JS/TS | `command-injection-js-v0.1` (mới) | luồng mô tả dưới đây |

Các họ khác giữ thành viên của `multi-cwe-v0.26`, không đổi một byte. Bản cho chế độ rà sâu (Python `v0.10`) chỉ lập
sau khi có kết quả đo.

### 5.2 Các bước của luồng JS/TS

| Bước | Nội dung | So với hồ sơ hiện hành (`v0.11`) |
|---|---|---|
| Phát hiện | Semgrep (4 luật gốc, 4 luật dự án), ESLint, CodeQL | CodeQL chạy thêm truy vấn MCP (5.3) |
| Định vị lời gọi | bộ định vị v2 | như cũ |
| Gộp thành mục, phân loại lời khẳng định, xếp bậc | `reconcile-v0.1`, bảng lời khẳng định `rule-claims-js-v1`, chính sách `priority-v0.2` | chính sách không đổi; bảng thêm một dòng cho truy vấn MCP |
| Gạn theo bằng chứng | G4 | như cũ |
| Phạm vi rà | `review-scope-v1` | như cũ |
| **Danh sách rà** | 5.5 | mới |

Chính sách xếp bậc được giữ nguyên có chủ ý: hai bậc đầu của nó vốn đã là "có bằng chứng luồng". Thứ mới là luồng
JS/TS **dùng** bậc để định nghĩa danh sách, và có thêm một nguồn bằng chứng luồng.

### 5.3 Bằng chứng xác nhận mới: đầu vào công cụ MCP

Gói truy vấn `rules/codeql/command-injection-mcp-js-v0.1`:

- bản sao nguyên byte hai truy vấn chuẩn đang dùng (`js/command-line-injection`,
  `js/shell-command-constructed-from-input`), cùng băm;
- truy vấn dự án `st/cwe-78-js/mcp-command-injection`: nguồn là đầu vào một lệnh gọi công cụ MCP (thư viện
  `McpTool.qll` đã có ở gói SSRF, sao nguyên byte: `setRequestHandler(CallToolRequestSchema, …)`, `McpServer.tool`,
  `registerTool`); đích, điểm báo và bộ làm sạch là của truy vấn chuẩn `js/command-line-injection`.

Cảnh báo của truy vấn MCP được phân loại là lời khẳng định luồng, loại nguồn `mcp_tool_input`. Khi nó trùng một lời
gọi mà luật khác đã báo, mục có "CodeQL cùng công cụ khác" và lên bậc P1 hoặc P2 theo chính sách sẵn có.

Chạy thử bản nháp trên dữ liệu phát triển (bốn ca MCP của H3-JS mà hôm nay chỉ nằm ở bậc P3): truy vấn báo đúng lời gọi
có nhãn ở cả bốn ca (1, 1, 3 và 7 lời gọi). Ở vòng SSRF, cùng mô hình nguồn chỉ tìm 2/8 ca trên dữ liệu mới, nên con
số này không dự báo được kết quả đo.

### 5.4 Cảnh báo dựng lệnh của CodeQL: không thêm bước nối

`js/shell-command-constructed-from-input` thường báo ở dòng dựng chuỗi lệnh, không ở lời gọi chạy lệnh. Bản thiết kế
đầu định thêm một bước nối cảnh báo đó vào lời gọi. Khi xây thì thấy bộ gộp hiện có (`reconcile.py`) **đã** nối khi
thông điệp nêu đúng một vị trí `[shell command]`; phần còn lại (thông điệp nêu nhiều lời gọi) thành mục "chưa ánh xạ"
bậc U, tức đã nằm ở danh sách tham khảo, và lời gọi đích của chúng trên dữ liệu phát triển đều đã ở bậc P1 hay P2.
Bước nối vì vậy không đổi danh sách rà và **không được đưa vào bản này**. Khi đo, các mục trùng lặp đó được xử lý
bằng một quy tắc đếm không dùng nhãn, áp như nhau cho mọi danh sách (giao thức đo, mục 5).

### 5.5 Danh sách rà và danh sách tham khảo

Bước thuần `evidence-list-v1`, chạy sau gạn và sau phạm vi rà, chỉ ghi thêm vào bản ghi đánh giá của mục:

| Mục đang rà ở bậc | Thuộc | Nghĩa |
|---|---|---|
| P1, P2 | **danh sách rà** | có lời khẳng định luồng tới lời gọi (hoặc CodeQL cùng một công cụ khác) |
| U, P3, P4 | **danh sách tham khảo** | chỉ có luật mẫu, chưa ánh xạ được, hoặc lệnh hằng |

Bậc, trạng thái, cảnh báo và lý do của mục không đổi. Mục ở danh sách tham khảo vẫn được lưu, xuất SARIF và đếm riêng;
nó **không** phải mục đã gạn và không phải mục ngoài phạm vi. Bản ghi nêu vì sao mục chưa lên danh sách rà (thiếu
bằng chứng nào).

### 5.6 Thứ không đưa vào bản này

- Bước nối cảnh báo dựng lệnh của CodeQL: xem 5.4.
- Chứng minh lệnh hằng bằng Joern: chưa có nguồn xác nhận thứ hai.
- Quy tắc bỏ cảnh báo `require` của ESLint: đã gạn nhầm 3 mục có lỗi ở cổng C3-JS.
- Quy tắc "không qua shell": xem phương án C.
- Giao diện, báo cáo, biểu mẫu tạo lượt quét: chờ kết quả đo và quyết định của chủ đề án.
- Các họ lỗi khác của JS/TS: mỗi họ cần đánh giá riêng.

## 6. Dữ liệu phát triển cho thấy gì

Bảng chính của H3-JS, đọc lại theo bậc (lát cắt chọn sau khi đã có nhãn):

| Danh sách | Mục | Có lỗi | An toàn | Ca tìm được |
|---|---|---|---|---|
| Cả danh sách rà hôm nay | 72 | 41 | 28 | 18 |
| Bậc P1 và P2 | 31 | 26 | 4 | 12 |
| Semgrep chạy riêng | 28 | 20 | 6 | 11 |
| ESLint chạy riêng | 27 | 20 | 6 | 9 |
| CodeQL chạy riêng | 26 | 19 | 7 | 8 |

Sáu ca chỉ nằm ở bậc dưới: bốn máy chủ MCP (truy vấn MCP nhắm tới), một công cụ dòng lệnh và một ca cấu hình (không cơ
chế nào ở đây nhắm tới). Trên H2 và J1, hai bậc đầu không kém Semgrep và ESLint về tỉ lệ mục đúng, kém CodeQL.

## 7. Đo trên dữ liệu mới

- **Tập H4-JS**, chọn theo `artifacts/cwe78-js-flow/heldout/SELECTION.md` (chốt băm 2026-11-26T13:04:25Z, trước khi
  lập danh sách): (A) 237 advisory npm chưa từng dùng vì không nêu commit vá, lấy mã từ kho gói npm ở phiên bản mới
  nhất còn lỗi; (A0) advisory npm công bố sau 17/11; (B) advisory chưa duyệt có commit vá ở kho JS/TS, công bố từ 2025.
  Không chọn theo từ khóa; ca là máy chủ MCP hay không được xác định bằng máy sau khi tải và chỉ để báo cáo tách lớp.
- **Chủ đề án duyệt danh sách tải** trước khi tải bất kỳ tệp nào.
- **Giao thức chốt trước khi tải** (`PROTOCOL.md` cùng thư mục). Danh sách được so: S, E, C (từng công cụ chạy riêng,
  dựng như ở H3-JS), P0 (danh sách rà của `v0.11` hôm nay), **L** (danh sách rà của luồng mới), T (danh sách tham
  khảo).
- **Tiêu chí, ghi trước:**
  - Cảnh báo dựng lệnh của CodeQL được đếm tại lời gọi nó nêu, ở mọi danh sách (quy tắc không dùng nhãn), để phép
    so với CodeQL không phụ thuộc quy ước gán nhãn.
  - Không mất: mọi vị trí lỗi có nhãn mà P0 tìm thấy phải nằm trong L hoặc T.
  - Với từng công cụ X: L có ít mục "An toàn" hơn X **và** L tìm được nhiều ca hơn X.
  - Kết luận: "đạt" khi điều trên đúng với ít nhất hai trong ba công cụ; "đạt một phần" khi đúng với một; "không đạt"
    khi không đúng với công cụ nào; "không đủ dữ liệu" khi bảng chính có dưới 12 ca.
  - Báo cáo kèm, không có ngưỡng: phần của truy vấn MCP (ca và mục sai nó đưa lên L), số ca chỉ có ở T, kết quả tách
    theo lớp MCP và theo nguồn.
- Người gán nhãn không thấy bậc, danh sách hay kết quả công cụ nào. Mỗi snapshot được mỗi hồ sơ quét đúng một lần.

Ngưỡng "ít nhất hai trong ba công cụ" là cách diễn giải thước đo ngày 24/11 (hơn một số công cụ tiêu biểu, so từng
công cụ, không công cụ nào có quyền phủ quyết). Chủ đề án có thể đổi ngưỡng **trước khi giao thức được chốt**.

## 8. Thứ tự xây và nghiệm thu trên dữ liệu phát triển

1. Bộ ghép v0.3 và khung nhìn theo ngôn ngữ; kiểm rằng mọi hồ sơ ghép hiện có nạp và chạy như cũ.
2. Gói truy vấn MCP cùng bộ ca tổng hợp của nó; bảng lời khẳng định riêng của hồ sơ JS/TS.
3. Bước danh sách rà.
4. Hồ sơ `command-injection-js-v0.1` và `multi-cwe-v0.28`.
5. Nghiệm thu: kiểm thử backend; lượt Python của `multi-cwe-v0.28` bằng lượt của `multi-cwe-v0.21` trên đầu vào tổng
   hợp; chạy lại trên dữ liệu phát triển, ghi rõ là số phát triển.
6. Chốt giao thức, tải sau khi được duyệt, gán nhãn, quét một lần, báo cáo.

## 9. Điều còn để ngỏ

- Tên hiển thị của hai danh sách và cách trình bày trong báo cáo: quyết sau khi đo.
- Nếu truy vấn MCP không đưa thêm ca nào lên danh sách rà trên dữ liệu mới, luồng JS/TS còn lại là phương án A; kết
  quả vẫn được báo cáo đúng như đo.
- Nguồn A không có bản vá nên sẽ có ca không gán được vị trí lỗi; số ca dùng được chỉ biết sau khi gán nhãn.

## 10. Kết quả đo trên H4-JS (2026-11-27)

Hồ sơ đầy đủ: `artifacts/cwe78-js-flow/heldout/REPORT.md`. Nhãn do trợ lý AI gán, chủ đề án chưa duyệt.

**Kết luận.** Bộ chấm đã chốt cho kết luận nguyên văn **"không đọc được: thiếu kết quả quét"**: một snapshot bị bộ
giải nén của ứng dụng từ chối ở cả hai hồ sơ, do bước dựng ca của vòng đo không kiểm đường dẫn trùng trong tệp nén.
Theo cách đọc đã ghi trước khi có nhãn mục và trước khi chấm (coi ca đó là không dựng được), kết luận là **"không
đạt"**: danh sách rà của luồng mới không đạt cả hai yêu cầu so với công cụ nào. Dự đoán ghi trước ("đạt" theo ngưỡng
hai trong ba công cụ) sai.

| Danh sách (32 snapshot quét hoàn tất; bảng chính 30 ca) | Mục | Có lỗi | An toàn | Ca tìm được |
|---|---|---|---|---|
| Semgrep, bốn luật gốc | 61 | 57 | 3 | 6 |
| ESLint | 31 | 28 | 3 | 16 |
| CodeQL, hai truy vấn chuẩn | 29 | 29 | 0 | 16 |
| Danh sách rà hiện hành (`v0.11`) | 114 | 99 | 10 | 23 |
| **Danh sách rà của luồng mới** | 87 | 82 | 3 | 18 |
| Danh sách tham khảo của luồng mới | 27 | 17 | 7 | 7 (5 ca chỉ có ở đây) |

- **Yêu cầu 2 đúng với cả ba công cụ** (18 ca so với 6, 16, 16). **Yêu cầu 1 không đúng với công cụ nào**: 3 mục "An
  toàn" so với 3 của Semgrep, 3 của ESLint và 0 của CodeQL; tiêu chí đòi ít hơn.
- **Vì sao.** Ba mục sai của danh sách rà chính là ba mục sai của Semgrep: chính sách xếp bậc đặt mọi lời khẳng định
  luồng của luật `detect-child-process` tại một lời gọi được định vị vào bậc P2, nên danh sách rà nhận nguyên các mục
  sai loại đó. CodeQL không có mục sai nào trên tập này. (Mô tả sau kết quả.)
- **So với danh sách rà hiện hành:** 7 trong 10 mục sai sang danh sách tham khảo (10 còn 3), cùng 17 mục có lỗi và 5 ca
  (23 còn 18).
- **Truy vấn MCP:** 4 cảnh báo ở 2 ca; 1 ca vào danh sách rà chỉ nhờ nó, không mục sai nào được đưa lên. Lớp MCP chỉ
  có 2 ca, vì mười advisory của nguồn GitHub không được duyệt tải.
- **Toàn vẹn:** cảnh báo chuẩn giống hệt nhau ở hai lượt quét; không vị trí có nhãn hay mục đang rà nào bị mất.

**Hệ quả.** Luồng JS/TS riêng không được đưa vào ứng dụng: hai hồ sơ không được đăng ký, hai chế độ của form không
đổi. Mã của cách ghép theo ngôn ngữ, bước danh sách và gói truy vấn nằm trong kho ở dạng thử nghiệm. Tập H4-JS đã
dùng và không được quét lại; mười advisory GitHub chưa tải vẫn chưa bị đọc.
