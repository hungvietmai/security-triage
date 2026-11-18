# Rà lại 25 mục An toàn của dữ liệu phát triển CWE-22 JS/TS (đợt quy tắc gạn, 2026-11-18)

Nguồn: nhãn phát triển (`../ghsa/unit-labels-development.json`, nhãn do trợ lý AI gán), SARIF đã lưu của lượt phát
triển (`../ghsa/runs-development/*/report.sarif`, đọc lại, không quét lại) và mã ở hai commit. Mỗi mục ghi: luồng
mà CodeQL **thực sự báo** (nguồn → điểm chìm), bằng chứng nào đủ để kết luận an toàn, và khi nào vẫn phải giữ.
`PATTERN-DECISION.md` của đợt trước được giữ nguyên; tài liệu này là cách đọc lại của đợt mới.

## 1. Năm mục "đã giới hạn trong thư mục" (`contained`)

| Mục | Luồng CodeQL báo | Bằng chứng đủ để kết luận an toàn | Kết luận cho quy tắc |
|---|---|---|---|
| `send` sau vá `lib/send.js` 570, 593, 621, 648 | `req.url` trong kiểm thử → `new SendStream(path)` → `utils.decode` → nhánh `root === null`: `upPathRegexp.test` (427) → `resolve(path)` (436) → `pipe` → `sendFile`/`sendIndex`/`stream` | Nhãn An toàn dựa vào hợp đồng của thư viện: khi không có `root`, đường dẫn do bên gọi chọn và `..` bị chặn. Phép kiểm tiền tố `normalize(root + sep)` (414–421) **không nằm trên luồng được báo** | **Giữ.** Bản trước vá (Có lỗi, `root = normalize(root)` thiếu dấu phân cách) có **đúng các luồng đó**: mọi điều kiện dựa trên luồng được báo sẽ gạn cả bốn mục Có lỗi. Không có phép kiểm nào áp được |
| `mcphub` sau vá `mcpbController.ts` 157 | `req.file.path` → `path.dirname` → `path.join(…, \`temp-extracted-${timestamp}\`)` → đối số **nguồn** của `renameSync` | Lập luận của người gán (kiểm tên + `resolve`/`relative`) nói về đối số **đích**, không có cảnh báo. Đối số được báo là thư mục tạm do máy chủ chọn | Thuộc cơ chế đường dẫn tải lên (mục 3); **được chứng minh** |

Theo cách đếm mới: 5 mục, 2 kho, **0 phép kiểm giới hạn thư mục** áp được (4 mục `send` không qua phép kiểm, mục
`mcphub` thuộc cơ chế khác). Một điều kiện gạn duy nhất **không** bao quát được cả hai.

## 2. Hai mươi mục "không phải dữ liệu bên ngoài" (`not_external`)

| Mục | Luồng CodeQL báo | Bằng chứng đủ để kết luận an toàn | Kết luận cho quy tắc |
|---|---|---|---|
| `payload` (12 = 6 vị trí × trước/sau vá): `generateImportMap/index.ts` 166, 180; `resolveImportMapFilePath.ts` 6, 30, 45, 50 | Tham số phân rã `{ collection, config, … }` của handler đăng nhập/đăng xuất (`login.ts:26`, `logout.ts:10`) → `config` → `getPayload` → `generateImportMap` → đường dẫn import map | An toàn chỉ khi tin cấu hình của nhà phát triển và biết mọi nơi gọi (CLI `generate:importmap`, khởi tạo Payload). Không phép kiểm tĩnh cục bộ nào chứng minh giá trị cấu hình không do bên ngoài đặt | **Giữ.** Nguồn không phải tệp tải lên; giá trị đi qua tham số và đối tượng cấu hình mà chứng minh không giải thích |
| `mcphub` sau vá 124, 128, 177, 178; trước vá 85, 89, 136, 137 (8) | `req.file.path` → `path.dirname` → `path.join(…, \`temp-extracted-${Date.now()}\`)` (→ `path.join(…, 'manifest.json')`) → `existsSync`/`readFileSync`/`rmSync` | Cấu hình multer cố định: thư mục `path.join(process.cwd(), 'data/uploads/mcpb')`, tên `${path.parse(originalname).name}-${Date.now()}.mcpb` (một đoạn, có phần neo). `dirname` của `file.path` vì vậy là thư mục cố định | **Được chứng minh** (G6) |

## 3. Cơ chế được chọn: đường dẫn do máy chủ chọn, kể cả vị trí multer đặt cho tệp tải lên

Điều kiện chung (đặc tả đầy đủ ở `profiles/path-traversal-js-v0.3/FILTER.md` và README của gói
`rules/codeql/path-traversal-evidence-js-v0.1`): **toàn bộ** giá trị đường dẫn ở cảnh báo được chứng minh chỉ gồm
hằng, số, thư mục do tiến trình hoặc người vận hành chọn, tên ngẫu nhiên và `req.file.path`/`destination`/`filename`
khi **mọi** cấu hình multer trong database được chứng minh; mọi nguồn CodeQL báo tới đó là tệp tải lên.

Trên dữ liệu phát triển gốc, cơ chế này phủ 15 mục An toàn của `mcphub` (9 `not_external` kể cả mục 157, 6
`name_only`) và giữ đúng 3 mục Có lỗi cùng xuất phát từ `req.file.path` (trước vá 111, 112 và đối số đích ở 116,
nơi ghép `manifest.name` lấy từ tệp nén). Dòng 116 có hai cảnh báo trong một lời gọi: một chứng minh được, một
không; G6 giữ cả hai.

**Đếm ba số trên dữ liệu phát triển gốc:** 15 mục rà, **1 phép kiểm độc lập** (một cấu hình lưu tệp, cùng mã ở hai
commit), **1 kho**. Chưa đạt ngưỡng của đợt mới (ít nhất 3 phép kiểm độc lập ở ít nhất 2 kho); theo tiêu chí cũ
(3 mục ở 2 kho) cũng chưa đạt vì chỉ có 1 kho.
