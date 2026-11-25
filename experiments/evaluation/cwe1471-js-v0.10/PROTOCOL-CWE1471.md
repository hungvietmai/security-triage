# Giao thức thí điểm CWE-1471 trên JavaScript/TypeScript (ca phát triển Hono)

Viết ngày 2026-11-18, trước mọi lượt quét của đợt này. Băm trong `FREEZE-PROTOCOL.json`. Mọi thay đổi sau khi
băm ghi ở `DEVIATIONS.md`, không sửa tệp này.

## 1. Câu hỏi

Đối chiếu bằng chứng giữa hai bước xử lý cùng một đầu vào có giúp pipeline chỉ ra đúng một ca CWE-1471
(Insufficiently Controlled Parser Differential, con của CWE-436) mà CodeQL và Semgrep chạy riêng bỏ sót hay không.
Đợt này chỉ dùng phân tích tĩnh và bản vá công khai. Không chạy mã của dự án được quét, không chạy kiểm thử của nó.

## 2. Ca phát triển: Hono

- **Advisory:** GHSA-4h7h-rv7c-7m2v, CVE-2026-126356, CWE-20 và CWE-1471. `hono` (npm) từ 4.5.1 đến 4.13.15, vá ở
  4.13.16. Tiêu đề: "`validator('form')` skips validation for `multipart/form-data` requests with extra parameters".
- **Cơ chế theo nhà bảo trì:** phép kiểm quyết định body có phải form không dùng một mẫu chặt trên toàn bộ giá trị
  `Content-Type`; chỉ nhận `multipart/form-data` với đúng một tham số `boundary`. Một tham số hợp lệ khác (ví dụ
  `charset`) hay khoảng trắng thừa sau dấu chấm phẩy làm phép kiểm thất bại; middleware bỏ đọc body và đưa đối
  tượng rỗng cho hàm kiểm tra, trong khi handler vẫn đọc được mọi trường bằng `c.req.parseBody()` hay
  `c.req.formData()`. Nhánh `application/x-www-form-urlencoded` được nêu là không bị ảnh hưởng.
- **Cặp snapshot:**
  - trước vá: `honojs/hono@34f90432a1794b28e52802670efcd01963f716d6` (cha duy nhất của commit vá), tệp nén
    codeload sha256 `21a6652df806a227c23a17cf88ec2eac7880c3839e6684d376442c2694a27ec0`;
  - sau vá: `honojs/hono@d88fab372415277a9e540e895650943dd08eef4a` (commit vá, "Merge commit from fork"), tệp nén
    sha256 `f26269e8996b1efcc4f36d856694128e72c690d77fe1bdee2f0787b057474622`.
  - Bản vá đổi một dòng mã (`src/validator/validator.ts`, `multipartRegex`) và thêm một kiểm thử.
- **Vùng mã liên quan** (đọc ở snapshot trước vá):
  - bước kiểm tra (gọi là *cổng*): `src/validator/validator.ts`, định nghĩa `multipartRegex` và điều kiện
    `if (!contentType || !(multipartRegex.test(contentType) || urlencodedRegex.test(contentType))) { break }`
    trong `case 'form'`; khi điều kiện đúng, `value` giữ `{}` và vẫn được đưa cho `validationFunc`;
  - bước đọc (gọi là *bộ đọc*): `src/utils/body.ts`, `parseBody`: `contentType?.split(';')[0].trim().toLowerCase()`
    so với `'multipart/form-data'` rồi đọc body.
  - Hai bước đọc cùng một đầu vào: trường `Content-Type` của cùng request (`c.req.header('Content-Type')` và
    `headers.get('Content-Type')`).
- Hono đã xuất hiện một lần trong tập Semgrep-XSS (mục 25 của kế hoạch, CWE-79, commit khác). Đợt này không dùng
  lại nhãn hay kết quả của tập đó.

## 3. Điều kiện tính cảnh báo đúng

- **Trúng (trên snapshot trước vá):** một cảnh báo hay một mục rà
  1. chỉ vào cổng (dòng định nghĩa `multipartRegex` hoặc điều kiện cổng của `case 'form'`), hoặc nêu cặp cổng và
     bộ đọc; và
  2. nêu đúng cơ chế: cổng từ chối một giá trị `Content-Type` mà bộ đọc vẫn nhận, nên phép kiểm bị bỏ qua mà body
     vẫn được đọc.
  - Cảnh báo ở cùng dòng với cơ chế khác (ReDoS, chất lượng regex, thiếu neo, làm sạch chưa đủ…) được liệt kê
    nhưng không tính là trúng.
- **Lớp của advisory (bảng chính):** A1 "thêm tham số hợp lệ" và A2 "khoảng trắng sau dấu chấm phẩy". Theo bản vá và
  kiểm thử của nhà bảo trì, cổng trước vá từ chối một số giá trị A1/A2, cổng sau vá nhận mọi giá trị A1/A2.
  - Trên snapshot sau vá, một mục còn nêu chênh lệch lớp A1/A2 ở cổng `multipart` là **cảnh báo sai**.
  - Chênh lệch thuộc lớp khác (mục 5) ở bất kỳ snapshot nào ghi ở cột riêng **"chưa xác nhận"**: không tính đúng,
    không tính sai. Bản vá và advisory không nói gì về các lớp đó.
- **Chiều:** chỉ tính chiều "cổng từ chối, bộ đọc nhận" (phép kiểm bị bỏ qua mà body vẫn được đọc). Chiều ngược
  lại liệt kê riêng, không tính.
- **Bỏ sót:** chỉ ghi khi lượt phân tích tương ứng đã hoàn tất. Pipeline `multi-cwe-v0.9` không có nhóm nào cho
  CWE-1471, nên ghi là **không bao phủ**, không phải bỏ sót. Nếu lượt của nó chạy dở, không kết luận gì về nó.

## 4. Các cấu hình

Cùng hai snapshot, cùng image worker `security-triage-worker:v09-measure` (`sha256:c6c0e856…`).

- **C (CodeQL riêng):** CodeQL 2.27.1, gói `codeql/javascript-queries` 2.4.6. Một database JavaScript/TypeScript
  cho mỗi snapshot; chạy hai suite `javascript-security-extended.qls` và `javascript-security-and-quality.qls`. Kiểm
  rằng `src/validator/validator.ts` và `src/utils/body.ts` có trong database.
- **S (Semgrep riêng):** Semgrep CE 1.178.0, `--metrics=off`. Luật: mọi tệp `.yaml`/`.yml` dưới `javascript/` và
  `typescript/` của `semgrep/semgrep-rules@a84ff9cc2453ca91d581380de4b8b3f272f6f4be` (tệp nén sha256
  `b227c2d234ffd9c84c4dbd6619a5897a7192637c141baeace3bfc37b0715a887`, bản đã ghim ở đợt P2b), không sửa tệp nào. Ghi số
  tệp luật và danh sách tệp đã quét; kiểm rằng hai tệp ở mục 2 được quét.
- **V (pipeline hiện hành):** `multi-cwe-v0.9` qua API, nguồn là commit GitHub. Ghi trạng thái từng nhóm, số mục rà
  và mọi cảnh báo ở các tệp của mục 2.
- **C∪S:** hợp cảnh báo gốc của C và S.
- **Q (truy vấn mới chạy riêng) và P (pipeline có bước đối chiếu):** chỉ định nghĩa nếu C, S, V cho thấy thiếu một
  bước phân tích. Q là phần cấu trúc (tìm các bước diễn giải cùng một đầu vào) không có phép đối chiếu; P là Q cộng
  phép đối chiếu bằng chứng. Định nghĩa của Q và P ghi trong một tài liệu riêng và được khóa trước khi mở tập giữ
  lại.
- **Ghi công:** nếu Q đã cho kết quả trúng mà không có cảnh báo sai ở snapshot sau vá, ghi công cho truy vấn. Phần
  tăng thêm chỉ quy cho bước đối chiếu khi Q không tách được trước và sau vá mà P tách được.
- **Đối chứng một phía:** chạy P với phép đối chiếu luôn trả "nhất quán" và luôn trả "không nhất quán", để thấy kết
  quả phụ thuộc vào phép đối chiếu chứ không vào cách đếm.

## 5. Tập giá trị thử (cho phép đối chiếu, nếu có)

Sinh từ ngữ pháp `media-type` của RFC 9110 (`type "/" subtype parameters`, `parameters = *( OWS ";" OWS
[ parameter ] )`), không từ ba chuỗi trong kiểm thử của bản vá. `M` là loại media mà hai bước cùng nêu; `B` là một
boundary hợp lệ.

| Lớp | Ý nghĩa | Ví dụ |
|---|---|---|
| A0 | cơ sở | `M`, `M; boundary=B` |
| A1 | thêm tham số hợp lệ | `M; boundary=B; charset=utf-8`, `M; charset=utf-8; boundary=B`, `M; boundary=B; x-extra=1` |
| A2 | khoảng trắng sau `;` | `M;boundary=B`, `M;  boundary=B`, `M;\tboundary=B` |
| U1 | khoảng trắng trước `;` | `M ; boundary=B`, `M\t; boundary=B` |
| U2 | tham số rỗng | `M;; boundary=B`, `M; boundary=B;` |
| U3 | giá trị trong dấu nháy | `M; boundary="B"`, `M; boundary=B; x="a;b"` |
| U4 | ký tự token khác chữ, số, `-` trong tên tham số | `M; boundary=B; x_y=1`, `M; boundary=B; x.y=1` |
| U5 | chữ hoa | `MULTIPART/FORM-DATA; boundary=B`, `M; BOUNDARY=B` |
| M1 | giá trị sai ngữ pháp | `M charset=utf-8`, `M\tcharset=utf-8`, `M; charset`, `M; charset=` |

- Với loại media khác `multipart/form-data`, tham số cơ sở là `charset=utf-8` thay cho `boundary=B`.
- Không thử khoảng trắng đầu hay cuối giá trị: giá trị trường HTTP không có OWS đầu và cuối (RFC 9110 §5.5).
- Lớp M1 được thêm khi đã thấy tóm tắt của advisory Fastify (mục 7); điều này được ghi lại để đọc kết quả tập giữ
  lại cho đúng.
- Bảng chính của Hono chỉ dùng A1, A2. Lớp nêu trong advisory của ca giữ lại được ánh xạ theo bảng sau, ghi trước
  khi mở ca: "extra parameter" → A1; "whitespace after semicolon" → A2; "whitespace before semicolon" → U1;
  "quoted" → U3; "casing" → U5; khoảng trắng hay tab rồi văn bản tùy ý, ký tự không thuộc ngữ pháp → M1; khoảng trắng
  đầu giá trị → không có lớp tương ứng (ghi là ngoài tập thử).

## 6. Đếm

- **Mục phải rà:** C, S: số cảnh báo khác nhau (rule, tệp, dòng); V: số đơn vị của lượt quét; C∪S: hợp theo
  (công cụ, rule, tệp, dòng); Q, P: số mục mà cấu hình đưa ra để rà.
- **Thời gian:** giây đồng hồ của từng lượt, thời gian tạo database tách riêng.
- **Trạng thái:** hoàn tất, chạy dở, thất bại, theo từng lượt.

## 7. Tập giữ lại

- **Rò rỉ đã xảy ra:** trước khi có tiêu chí này, kết quả tìm kiếm đã cho thấy tiêu đề và tóm tắt của ba advisory
  Fastify (GHSA-mg2h-6x62-wpwc, GHSA-247c-9743-5963, GHSA-jx2c-rxcm-jvmq) và một advisory Parse Server
  (GHSA-42ph-pf9q-cr72), gồm một chi tiết mã của Fastify (tách theo `/[ ;]/` trước khi cắt khoảng trắng). Chưa mở
  diff hay mã của các ca này.
- **Tiêu chí:**
  1. advisory GitHub đã duyệt, hệ npm, kho khác `honojs/hono`, không có trong các kiểm kê và tập đo trước đây của
     dự án;
  2. văn bản advisory nêu rõ: một bước kiểm tra an toàn hay kiểm tra dữ liệu và một bước phân tích đầu vào **trong
     cùng gói** diễn giải cùng một giá trị đầu vào (một trường header hay một phần của request) khác nhau, và bước
     kiểm tra bị bỏ qua hay cho qua trong khi bước phân tích vẫn xử lý đầu vào;
  3. bản vá là một commit trong kho của chính gói, sửa mã JavaScript hay TypeScript;
  4. mỗi kho một ca; nếu nhiều advisory của một kho đạt, lấy advisory công bố gần nhất;
  5. sự tương đồng về cơ chế được xét bằng văn bản advisory và danh sách tệp đổi, không mở diff hay mã trước khi
     khóa.
- **Snapshot:** trước vá là cha thứ nhất của commit vá, sau vá là commit vá; tệp nén codeload ghim bằng sha256.
- **Chấm:** như mục 3, với lớp của advisory lấy theo bảng ánh xạ ở mục 5.

## 8. Khóa và chạy

- Trước khi mở tập giữ lại: băm giao thức, định nghĩa Q và P, gói truy vấn, mã đối chiếu, tập giá trị thử, script
  chấm và hồ sơ thử nghiệm (`LOCK-CWE1471.json`).
- Mỗi snapshot của tập giữ lại chạy mỗi cấu hình **một lần**. Không chạy lại, không sửa quy tắc sau khi mở.
- Nếu chỉ Hono có đủ bằng chứng, kết quả được báo ở mức một ca minh họa.
