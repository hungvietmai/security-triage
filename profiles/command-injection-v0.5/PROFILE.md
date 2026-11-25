# Đặc tả profile command-injection-v0.5

- **Ngày:** 2026-11-20.
- **Trạng thái:** hồ sơ đơn cho CWE-78 (chèn lệnh hệ điều hành), Python và JavaScript/TypeScript; hồ sơ của phép đo
  CWE-78 Python trên kho độc lập ([docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 34).
- **Quan hệ với `command-injection-v0.3`:** cùng luật Semgrep, cùng truy vấn CodeQL, cùng luật Bandit (B602–B607,
  B609), cùng `bandit.ini`, cùng bộ định vị, cùng chính sách ưu tiên (`profiles/command-injection-v0.2/priority-v0.2.yaml`,
  đặc tả ở `profiles/command-injection-v0.3/PRIORITY_V0_3.md`), cùng quy tắc gạn G1–G4 và cùng phạm vi tệp
  (`worker-controlled-v1`). Cấu hình JavaScript/TypeScript là chính tệp `profiles/command-injection-v0.3/javascript.json`.
- **Khác duy nhất:** lượt Bandit của Python (`bandit`, bộ điều hợp `app/scanners/bandit.py`) lấy báo cáo JSON của Bandit,
  giữ nguyên văn làm bằng chứng (`python/bandit.json`, hash ở `report_sha256` của bước), rồi tự viết SARIF
  (`"report": "json-to-sarif-v1"`, `app/scanners/bandit_report.py`). Đường này đã dùng cho CWE-89 ở `multi-cwe-v0.13`.
- **Vì sao:** bộ định dạng SARIF của Bandit 1.9.4 sập khi đoạn mã trích của một cảnh báo không chứa dòng đầu khoảng dòng
  của nó (chuỗi nhiều dòng). Ở đợt CWE-89 cả kho, lượt Bandit CWE-78 của PraisonAI sập ở cả hai phía, mất mọi cảnh báo
  (`artifacts/bandit-audit/AUDIT.md`). Đường SARIF cũ cũng ghi `completed` khi Bandit bỏ qua tệp. Với đường JSON:
  - Bandit sập hay để lại JSON rỗng: bước `failed`, lỗi nêu mã thoát và dòng cuối stderr;
  - Bandit bỏ qua tệp: bước `partial`, tên tệp ở thông báo thực thi của SARIF, các cảnh báo khác vẫn giữ;
  - không có cảnh báo: `completed`, 0 kết quả.
- **Bước gạn:** một lượt Bandit `partial` làm ngôn ngữ Python chạy dở, nên không gạn gì (quy tắc "chạy dở thì giữ").
  Ở mọi lượt đã lưu mà Bandit bỏ qua tệp, bộ định vị của v0.3 đã ghi Python `partial` vì chính các tệp đó, nên quy tắc
  này không tắt thêm bước gạn nào so với v0.3 (`artifacts/bandit-audit/AUDIT.md`, mục 2).
- **Mốc đối chứng:** `command-injection-v0.3`. Với cùng snapshot mà Bandit của v0.3 viết được SARIF, cảnh báo và đơn vị
  phải giống hệt.
