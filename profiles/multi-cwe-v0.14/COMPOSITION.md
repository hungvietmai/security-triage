# Đặc tả profile multi-cwe-v0.14

- **Ngày:** 2026-11-20.
- **Trạng thái:** thử nghiệm. Đây là chế độ rà sâu `multi-cwe-v0.13` có thêm thứ tự danh sách rà theo bằng chứng
  (`"review_order": "evidence-order-v1"`). Thiết kế, giao thức và kết quả đo:
  [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 36, và `artifacts/ranking-eval/`.
- **Khác `multi-cwe-v0.13`:** chỉ thêm khóa `review_order`.
  - Sáu thành viên, manifest, hash và cách ghép (`family-composition-v0.2`) giống hệt v0.13.
  - Đơn vị, mức ưu tiên, quyết định gạn, trạng thái chạy dở, SARIF xuất ra và báo cáo cũng giống hệt v0.13.
- **Cái thay đổi:** thứ tự mặc định của `GET /scans/{id}/units`. Lượt quét của profile này trả các mục theo thứ tự
  bằng chứng (`app/triage/review_order.py`), cùng lý do ưu tiên của từng mục. Ba tín hiệu được xét lần lượt:
  1. công cụ báo một đường dữ liệu tới vị trí;
  2. cảnh báo nằm trên lời gọi thực thi đã định vị;
  3. số công cụ cùng báo, là tín hiệu phụ.

  Cùng mức bằng chứng thì giữ thứ tự hàng đợi (mức P1, P2, U, P3, P4, rồi `unit_key`).
- **Quay về thứ tự cũ:** truyền `order=queue` để nhận lại thứ tự hàng đợi. Với lượt quét của profile khác, có thể
  xem thứ tự bằng chứng bằng `order=evidence`; thứ tự mặc định của chúng không đổi.

**Thời gian tối đa:** bằng của `multi-cwe-v0.13`.
