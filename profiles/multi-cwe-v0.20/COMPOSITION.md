# Đặc tả profile multi-cwe-v0.20

- **Ngày:** 2026-11-24.
- **Trạng thái:** profile ghép của chế độ **rà sâu** từ ngày này, thay `multi-cwe-v0.13`. Chế độ **quét thường** là
  `multi-cwe-v0.19`. Chủ đề án quyết định ngày 24/11, sau phép đo trên tập kiểm thứ hai của CWE-78 Python
  ([docs/plans/pipeline-v2.md](../../docs/plans/pipeline-v2.md), mục 8).
- **Khác `multi-cwe-v0.13`:** chỉ thành viên chính, nhóm `command-injection` (CWE-78):
  `command-injection-v0.8` thay `command-injection-v0.3`.
  - **JavaScript/TypeScript:** không đổi. `v0.8` dùng chính tệp cấu hình JavaScript của `v0.3`.
  - **Python:** mọi điểm khác của `command-injection-v0.7` so với `v0.3` (xem `multi-cwe-v0.19`: Bandit qua JSON, lượt
    chạy dở theo từng mục, sổ lý do, quy tắc G8), cộng quy tắc **G9**: hệ thống chứng minh lệnh của lời gọi chỉ gồm hằng
    (`const-origin-v1`), và Joern v4.0.690 xác nhận cùng lời gọi trên đồ thị mã của riêng nó. Thiếu một trong hai thì
    mục được giữ.
- **Joern là tùy chọn trong image worker** (`backend/Dockerfile.worker`, biến dựng `JOERN_IMAGE`). Worker không có Joern
  vẫn quét được: bước `joern-confirm` ở trạng thái `failed`, G9 không gạn gì, mọi quyết định bằng của
  `command-injection-v0.7`, và lượt quét vẫn `completed`.
- **Thành viên chính quyết định hai thứ dùng chung:** database CodeQL và phạm vi tệp của Semgrep. Cả hai không đổi so
  với `multi-cwe-v0.13`.
- **Giữ nguyên:** năm thành viên còn lại giống hệt `multi-cwe-v0.13` (cùng manifest, cùng hash); cách ghép
  `family-composition-v0.2`.
- **Căn cứ của G9:** trên tập kiểm thứ hai, G9 gạn thêm 5 mục so với `v0.7` (33 mục), ở 4 kho, đều sai; không mục đúng
  nào bị gạn. Đóng góp nhỏ; lý do đưa vào chế độ rà sâu là chế độ này vốn chấp nhận quét lâu hơn.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | **`command-injection-v0.8`** | xếp hạng và gạn (G1–G4; Python thêm sổ lý do, G8 và G9) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | `sql-injection-v0.5` | chỉ phát hiện và giữ; Bandit qua JSON | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** 15 540 giây, hơn `multi-cwe-v0.13` 1 200 giây: hai bước của Joern (dựng đồ thị, chạy script), mỗi
bước tối đa 600 giây. Giới hạn mềm của tác vụ quét được nâng lên 15 720 giây cho hồ sơ này.

**Giới hạn còn lại:**

- Hai thành viên CWE-22 vẫn là bản của `multi-cwe-v0.13`, chưa có sổ lý do và bản sửa D6 mà chế độ quét thường đã có.
  Mỗi phiên bản hồ sơ ghép chỉ đổi một thứ.
- Nhánh Joern lỗi hay quá giờ chưa xảy ra trên mã thật; mới được kiểm bằng đầu vào tổng hợp và image không có Joern.
