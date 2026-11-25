# Đặc tả profile sql-injection-v0.5

- **Ngày:** 2026-11-20.
- **Trạng thái:** thành viên CWE-89 của chế độ **rà sâu** (`multi-cwe-v0.13`). Phát hiện và giữ, không xếp hạng hay
  gạn. Thiết kế và nghiệm thu: [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 33.
- **Kiểu profile:** `detection`, schema 2. Chỉ chạy như thành viên của một profile ghép.
- **Nhóm phân tích:** `sql-injection` (CWE-89), Python và JavaScript/TypeScript.
- **Quan hệ với `sql-injection-v0.3`:**
  - Cùng luật Semgrep, cùng truy vấn CodeQL, cùng các luật Bandit B608, B610, B611, cùng `bandit.ini`, cùng ánh xạ CWE
    và cùng phép gộp `sql-call-site-v2`.
  - Khác duy nhất: lượt `bandit-sql-injection` lấy báo cáo JSON của Bandit rồi tự viết SARIF
    (`"report": "json-to-sarif-v1"`, `backend/app/scanners/bandit_report.py`), thay vì dùng bộ định dạng SARIF của
    Bandit.
  - Cấu hình JavaScript/TypeScript là chính tệp `profiles/sql-injection-v0.3/javascript.json`, cùng hash.
  - v0.3 không đổi. Nó vẫn là thành viên của `multi-cwe-v0.9`, hồ sơ rà sâu đã đo ở mục 32 và trong đợt hai chế độ,
    nên các đợt đó tái lập được đúng như cũ.

## 1. Vì sao

- Bandit 1.9.4, bản ghim và cũng là bản mới nhất trên PyPI ngày 2026-11-20, không phải lúc nào cũng viết được SARIF.
  Nhánh `main` ngày đó vẫn còn lỗi này.
- **Nguyên nhân:** bộ định dạng SARIF lấy đoạn trích của cảnh báo ở chỉ số "dòng đầu của khoảng dòng − dòng đầu của
  đoạn mã trích". Với chuỗi nhiều dòng, đoạn trích có thể bắt đầu sau khoảng dòng, nên chỉ số âm:
  - **vượt độ dài đoạn trích:** Bandit lỗi, thoát mã 1 và để lại tệp SARIF rỗng, mất **mọi** cảnh báo của lượt. Gặp ở
    datasette, `datasette/fixtures.py:351` (khoảng 47–351, đoạn trích từ dòng 350), nơi lượt rà sâu mất cả 110 cảnh
    báo;
  - **trong độ dài đoạn trích:** Python đếm từ cuối, nên Bandit ghi đoạn trích của một dòng khác mà không báo lỗi.
    Gặp ở pypika, khoảng từ dòng 32, đoạn trích từ dòng 34, đoạn trích ghi là của dòng 39.
- Bộ định dạng JSON của Bandit không có bước này.

## 2. Đường chuyển đổi `json-to-sarif-v1`

- Lượt chạy đúng lệnh của v0.3, chỉ đổi `--format json`. Báo cáo JSON được giữ nguyên là `bandit-sql-injection.json`,
  lưu cùng các tệp khác của lượt để truy vết; hash của nó ghi ở `report_sha256` của bước.
- SARIF được viết từ JSON theo từng trường như bộ định dạng của Bandit:
  - mã luật, chỉ số luật, thông điệp, mức theo độ nghiêm trọng (bỏ mức mặc định `warning`, như Bandit);
  - tệp dạng URI tương đối;
  - vùng: dòng đầu là dòng đầu của khoảng; dòng cuối là dòng **thứ hai** của khoảng, đúng cách Bandit làm; cột cộng 1;
  - đoạn trích và vùng ngữ cảnh;
  - luật, phiên bản ghim, số đo.
- **Thứ tự:** JSON xếp cảnh báo theo tên tệp (sắp xếp ổn định trên danh sách tệp đã sắp), nên thứ tự và chỉ số kết quả
  bằng của SARIF.
- **Hai khác biệt có chủ đích:**
  1. Khi đoạn trích không chứa dòng đầu của khoảng, vùng không có `snippet`, còn vùng ngữ cảnh vẫn giữ đoạn trích.
  2. Tệp Bandit không phân tích được (`errors` của JSON) thành thông báo thực thi mức `error`. Lượt khi đó là `partial`,
     và phép so sánh liệt kê các tệp đó. SARIF của Bandit chỉ ghi chúng là thông báo cấu hình, nên một lượt bỏ sót tệp
     vẫn hiện là `completed`.
- **Trạng thái:**
  - lượt chạy xong và không có cảnh báo: `completed`, 0 kết quả;
  - Bandit không để lại JSON, hay để lại JSON rỗng hoặc hỏng: bước `failed`, lỗi nêu mã thoát và dòng cuối stderr của
    Bandit;
  - Bandit bỏ qua tệp: `partial`.

## 3. Nghiệm thu trước khi dùng

`artifacts/cwe89-modes/bandit-json/`:

- **Đối chứng độc lập (không qua pipeline):** Bandit 1.9.4 trong image worker đã khóa, cùng tham số, mỗi snapshot chạy
  hai lần (SARIF, JSON).
  - **6 kho mà Bandit viết được SARIF:** peewee, redash, healthchecks, pypika, sqlite-utils và mem0, tổng 149 cảnh báo.
    Mã luật, tệp và toạ độ vùng giống hệt ở 149/149.
  - Toàn bộ kết quả SARIF, mọi trường, giống hệt ở 148/149. Kết quả còn lại là ca pypika ở trên, chỉ khác `snippet`.
  - **datasette:** 110/110 cảnh báo khớp JSON gốc về luật, tệp, dòng, cột và thông điệp; 1 cảnh báo không có
    `snippet`.
- **Qua pipeline:** xem mục 33 của kế hoạch.

## 4. Chọn chế độ (từ 2026-11-20)

| Chế độ | Profile ghép | Thành viên CWE-89 | CWE-89 Python chạy |
|---|---|---|---|
| Quét thường | `multi-cwe-v0.12` | `sql-injection-v0.4` | CodeQL + Semgrep, gộp `sql-call-site-v2` |
| Rà sâu | `multi-cwe-v0.13` | `sql-injection-v0.5` | CodeQL + Semgrep + Bandit (JSON → SARIF), gộp `sql-call-site-v2` (nối B608 với lời gọi) |
| Rà sâu, bản đã đo | `multi-cwe-v0.9` | `sql-injection-v0.3` | như trên, Bandit viết SARIF trực tiếp |
