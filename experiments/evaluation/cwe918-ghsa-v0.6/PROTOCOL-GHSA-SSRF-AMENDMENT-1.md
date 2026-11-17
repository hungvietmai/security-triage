# Sửa đổi 1 của giao thức CWE-918 GHSA: nguồn URL và cách báo hai bảng

Giao thức gốc `PROTOCOL-GHSA-SSRF.md` (sha256 `f644076d…`) khóa lúc 2026-11-17T12:21:51Z và không đổi. Sửa
đổi này chỉ **thêm** một trường nhãn và các bảng báo cáo; kết quả chính vẫn tính đúng như giao thức gốc,
bằng `score.py` đã khóa. Băm của sửa đổi và của các tệp nó dựa vào nằm ở
`PROTOCOL-GHSA-SSRF-AMENDMENT-1.sha256`.

## 1. Thời điểm và những gì đã thấy

- Yêu cầu của chủ đề án đến khi phép đo đang chạy (bốn container bắt đầu lúc 2026-11-17T12:21:57Z).
- Đến lúc khóa sửa đổi này, **chưa đọc kết quả nào**:
  - chưa chạy `score.py`;
  - chưa mở `result.json` hay SARIF nào của tập chính.
- Phép theo dõi chỉ đếm số tệp `result.json` và tìm hai chuỗi `infrastructure_error`, `preparation_error`.
  Kết quả: chưa có tệp nào chứa hai chuỗi đó. Không đọc trạng thái hay cảnh báo của lượt nào.
- Phân loại nguồn (mục 2) làm trên `source/digest.md`. Tệp này chỉ gồm văn bản advisory, tệp bản vá và nhãn
  đã khóa, không có kết quả công cụ.

## 2. Trường mới: nguồn của đích yêu cầu

Mỗi ca nhận đúng một **nguồn**: kênh mà qua đó, theo advisory, kẻ tấn công đặt đích của yêu cầu (URL,
máy, cổng hay đường dẫn). Nếu advisory nêu nhiều kênh, chọn kênh của đường tấn công advisory mô tả (PoC).
Căn cứ là advisory, bản vá và nhãn đã khóa.

| Nguồn | Định nghĩa |
|---|---|
| `yêu cầu web` | Dữ liệu một máy khách gửi tới máy chủ của kho qua HTTP: query, body, đường dẫn, header, biểu mẫu, tài liệu tải lên. Gồm cả giá trị được lưu qua một yêu cầu như vậy rồi dùng sau, ví dụ URL webhook lưu qua API. |
| `socket` | Thông điệp trên kênh không phải HTTP mà mã của kho nhận: WebSocket, socket.io, TCP thô, kết nối điều khiển FTP. |
| `tệp cấu hình` | Cấu hình do người triển khai hay vận hành đặt: tệp cấu hình, biến môi trường, tham số dòng lệnh, cấu hình framework như quy tắc rewrite. |
| `tham số thư viện` | Tham số của một hàm hay lớp công khai của thư viện, do mã dùng thư viện truyền vào; kho không có điểm vào nhận nó từ bên ngoài. |
| `đầu vào công cụ AI` | Đối số của một lời gọi công cụ AI (công cụ MCP, công cụ của agent), hoặc nội dung do mô hình sinh. |
| `nội dung bên ngoài` | Nội dung mà phần mềm tải về hay phân tích từ nơi khác: HTML của trang đã tải, tham chiếu trong một đặc tả hay tài liệu, phản hồi chuyển hướng, dữ liệu trả về từ dịch vụ hay hợp đồng ở xa. **Nhóm thêm:** không thuộc năm nguồn chủ đề án nêu, và xếp vào "chưa xác định" sẽ che mất thông tin. |
| `chưa xác định` | Advisory và bản vá không đủ để biết. |

**Cách gán:**

- Hai người phân loại độc lập trên cùng `source/digest.md`:
  - trợ lý chính (`source/main.json`);
  - Codex, qua plugin `codex` (`source/codex.json`).
- Đồng thuận được ghi lại. Ở ca bất đồng, trợ lý chính đọc lại gói nhãn của ca và ghi quyết định cùng lý do
  (`source/adjudication.json`). Kết quả cuối ở `source/sources.json`.
- Nhãn nguồn là nhãn do AI gán, không phải nhãn chuẩn đã xác minh.

## 3. Báo cáo thêm

Tính bằng `score_sources.py` từ `score.json`, `labels.json` và `source/sources.json`. Không sửa `score.py`.

1. **Bảng chính, 43 ca thuộc phạm vi đo chính** (`request_sink` có nhãn: 20 Python, 23 JS/TS): giữ đúng như
   giao thức gốc.
2. **Bảng trạng thái của cả 64 advisory**, theo ngôn ngữ: nhãn cả ca, loại điểm yếu, nguồn, tầng đo (cặp
   hoàn tất, dở, không đo được), và có cảnh báo ở vị trí có nhãn hay không.
3. **21 ca báo riêng** (8 chưa xác định, 6 `validator`, 7 `other`), tách theo lý do, ngôn ngữ, và đã đo hay
   chưa đo (cặp hoàn tất hay không).
4. **Phát hiện theo nguồn và ngôn ngữ:** số ca được phát hiện trên số ca của nguồn đó trong bảng chính.
5. **Hai mẫu số cho câu hỏi 1:**
   - số ca phát hiện trên số ca thuộc phạm vi đo chính;
   - số ca có cảnh báo ở vị trí có nhãn trên tổng số advisory của ngôn ngữ (24 Python, 40 JS/TS).
   Ví dụ: "x/23 ca có lời gọi trong kho; x/40 advisory JS/TS".

## 4. Kết luận về giới hạn mô hình của CodeQL

Như mục 8 của giao thức gốc: chỉ kết luận một ca bị bỏ sót vì giới hạn mô hình khi có bằng chứng cho
**chính ca đó** trên hiện vật đã lưu, ví dụ:

- tệp có nhãn có trong database (`extracted-files.txt`);
- thư viện gửi yêu cầu hay nguồn dữ liệu của ca không có mô hình trong gói truy vấn đã ghim (tìm trong mã
  của gói).

Không suy ra từ nhóm nguồn hay từ ca khác.

## 5. Bốn ca chuyển sang `other` trước khi khóa

**Tiêu chí** (ghi ở `labels/adjudication.json`, áp cho mọi lô):

- `request_sink` là lời gọi API có mục đích gửi yêu cầu hay mở kết nối tới đích được truyền vào: thư viện
  HTTP, hàm tải URL, kết nối socket.
- Yêu cầu xảy ra như tác dụng phụ của một thao tác rộng hơn là `other`: công cụ xuất hay nhập, tùy chọn của
  bộ thu thập, chương trình tải chạy ngoài, dựng trang, SDK của bên thứ ba.
- Tiền lệ là ca karakeep, mà người gán thứ nhất (lô 2) đã gán `other`.

**Căn cứ từng ca:**

| Ca | Ngôn ngữ | Người gán thứ nhất | Căn cứ chuyển |
|---|---|---|---|
| contentful-mcp-server | JS/TS | `request_sink` tại `contentfulExport.default(...)`, `contentfulImport.default(...)` (lô 3) | Yêu cầu do các gói `contentful-export`, `contentful-import` gửi bên trong; kho chỉ truyền tùy chọn `host` |
| peertube | JS/TS | `request_sink` tại `execa(PYTHON_PATH, [youtubeDLBinaryPath, ..., url])` (lô 3) | Yêu cầu do chương trình youtube-dl chạy ngoài gửi |
| hackmd-mcp | JS/TS | `request_sink` tại 12 lời gọi phương thức SDK `@hackmd/api` (lô 1) | Yêu cầu do SDK bên thứ ba gửi; kho chỉ gọi phương thức của SDK |
| happy-dom | JS/TS | `request_sink` tại `Fetch.ts` (lô 1); người gán thứ hai: `other` | Tải iframe và stylesheet là tác dụng phụ của việc phân tích HTML; ca thuộc mẫu kiểm chéo |

**Thời điểm:** quyết định cuối được ghi vào `labels/adjudication.json` lúc 2026-11-17T12:21:20Z. Giao thức
khóa lúc 12:21:51Z, và băm của `labels/adjudication.json` (`24068185…`) cùng `labels.json` (`8275e3ac…`)
nằm trong `PROTOCOL-GHSA-SSRF.sha256`. Việc chuyển nhóm vì vậy xảy ra **trước khi khóa** và trước mọi lượt
chạy CodeQL; đây không phải thay đổi giao thức.

Mục 9.1 của giao thức gốc đã ghi cả bốn ca. Bảng 3 của sửa đổi này báo chúng như mọi ca `other` khác:
trạng thái đo và có cảnh báo ở vị trí có nhãn hay không.

## 6. Đồng thuận phân loại nguồn

- **Đồng thuận:** trợ lý chính và Codex gán cùng nguồn cho **58/64 ca** (90,6%).
- **Phân xử 6 ca bất đồng** (`source/adjudication.json`): giữ nhãn của trợ lý chính ở cả 6 ca.
  - Quy tắc: chọn kênh đưa đích ban đầu vào tại **ranh giới của chính kho**; `nội dung bên ngoài` chỉ
    khi kẻ tấn công không điều khiển gì ngoài một phản hồi hay tài liệu từ xa.
  - Các ca và lý do:
    - **papra, cors-proxy:** URL ban đầu đi qua API hay đường dẫn yêu cầu; chuyển hướng đến từ máy của
      kẻ tấn công.
    - **nanobot:** URL đưa vào công cụ `web_fetch` của agent.
    - **google-translate-api-browser:** điểm cuối `POST /translate` của PoC là ứng dụng mẫu ngoài kho.
    - **mcp-sanitizer:** thư viện làm sạch URL, URL đến từ ứng dụng.
    - **frontmcp:** tùy chọn của lớp adapter, nhận trong mã.

**Phân bố cuối** (`source/sources.json`):

| Nguồn | Python, cả 24 | Python, phạm vi chính (20) | JS/TS, cả 40 | JS/TS, phạm vi chính (23) |
|---|---|---|---|---|
| yêu cầu web | 12 | 12 | 17 | 12 |
| tham số thư viện | 2 | 2 | 10 | 5 |
| nội dung bên ngoài | 4 | 3 | 7 | 4 |
| đầu vào công cụ AI | 4 | 2 | 3 | 1 |
| tệp cấu hình | 1 | 1 | 0 | 0 |
| socket | 0 | 0 | 1 | 1 |
| chưa xác định | 1 | 0 | 2 | 0 |

## 7. Phép kiểm sau đo: cảnh báo có đi theo đường dữ liệu advisory mô tả không

Phép kiểm này **được đăng ký trước khi đọc kết quả**. Nó báo riêng, không đổi mẫu số hay kết quả chính.

- **Lý do:** một ca được tính là phát hiện khi CodeQL báo tại lời gọi có nhãn. Nhiều nhãn lại nằm trong
  hàm bọc dùng chung (ví dụ `client.get(url)` của vLLM, `axios(...)` của Flowise), nên cảnh báo có thể đến
  từ một đường dữ liệu khác với đường advisory nêu.
- **Phạm vi:**
  - mọi ca thuộc phạm vi chính được phát hiện trước bản vá;
  - mọi vị trí đã vá vẫn bị báo sau bản vá.
- **Căn cứ:** chỉ hiện vật đã lưu.
  - SARIF của lượt: `relatedLocations` (nguồn) và `codeFlows` (các bước của đường). CodeQL chỉ ghi một số
    đường đại diện cho mỗi cảnh báo.
  - Mã của hai commit, đọc qua `dataflow-material.txt` do `report.py` xuất.
  - Không quét lại.
- **Trạng thái của mỗi ca, mỗi phía (trước và sau bản vá), đếm mỗi ca một lần:**
  - **khớp:** ít nhất một đường đã ghi đi qua điểm vào advisory nêu (cùng trình xử lý, tham số, header, đối
    số công cụ hay thông điệp; với Python, nguồn có thể được đặt ở dòng import của framework, nên xét các
    bước của đường, không chỉ bước đầu);
  - **đường khác:** mọi đường đã ghi đều đi từ điểm vào khác, không đường nào qua điểm vào advisory nêu;
  - **chưa đủ bằng chứng:** SARIF không ghi đường; advisory không nêu điểm vào đủ cụ thể; hoặc không liên
    hệ được các bước với điểm vào.
- **Người xét:** trợ lý chính, ghi từng ca vào `dataflow-review.json` kèm bước đường làm căn cứ. Đây là
  nhận định của AI, không phải nhãn chuẩn. Kết quả được báo thành một bảng sau đo riêng.

## 8. Thiếu sót của phần tổng hợp trong `score.py`, phát hiện trước khi chấm

Trước khi chạy `score.py` trên tập chính, Codex đã rà `score.py` theo các mục 5–7 của giao thức gốc; trợ
lý chính kiểm lại từng điểm trên mã. Bản ghi chi tiết theo ca và theo vị trí trong `score.json` đúng. Phần
**tổng hợp** của `score.py` thì lệch giao thức gốc ở bốn chỗ:

- **(a) Câu hỏi 2:** tổng hợp đếm theo ca, chưa theo vị trí, và chưa tách theo nhãn sau bản vá.
- **(b) Vị trí không ánh xạ được:** chỉ một vị trí không ánh xạ được làm cả ca bị loại khỏi câu hỏi 2.
- **(c) Mục rà:** chỉ tính trên cặp hoàn tất.
- **(d) Thời gian:** gộp theo ngôn ngữ của ca, không tách tạo database và phân tích.

`score.py` đã khóa nên giữ nguyên. Các con số đúng giao thức được tính từ bản ghi chi tiết bằng
`report.py`, theo ngôn ngữ của lượt và theo vị trí. Việc này ghi ở `PROTOCOL-GHSA-SSRF-DEVIATIONS.md`, mục
D1.
