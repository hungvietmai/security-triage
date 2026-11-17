# Sai lệch so với `PROTOCOL-GHSA-SSRF.md`

## D1. Phần tổng hợp của `score.py` chưa đúng mục 7 (ghi trước khi chấm)

- **Phát hiện:** Codex, khi rà `score.py`; trợ lý chính đã kiểm lại trên mã. Thời điểm: trước khi chạy
  `score.py` trên tập chính và trước khi đọc bất kỳ kết quả nào.
- **Đúng:** bản ghi chi tiết theo ca và theo vị trí: trạng thái, tầng, phát hiện, dòng ánh xạ, cảnh báo
  sau bản vá, đơn vị.
- **Lệch:** phần tổng hợp.
  - Câu hỏi 2 đếm theo ca, không theo vị trí, không tách theo nhãn sau bản vá. Một vị trí không ánh xạ
    được làm cả ca bị loại.
  - Mục rà chỉ tính trên cặp hoàn tất.
  - Thời gian gộp theo ngôn ngữ của ca, không tách tạo database và phân tích.
  - Đơn vị không lọc theo luật. Không ảnh hưởng: bộ chạy chỉ chạy ba truy vấn đã ghim, và `score.py` báo
    riêng số cảnh báo ngoài luật.
- **Xử lý:**
  - `score.py` không sửa.
  - Các con số theo đúng mục 7 được tính bằng `report.py` từ bản ghi chi tiết của `score.json`.
  - Các tóm tắt có sẵn của `score.py` vẫn được giữ trong `score.json`; khi báo cáo, mọi con số đều ghi rõ
    lấy từ tệp nào.
