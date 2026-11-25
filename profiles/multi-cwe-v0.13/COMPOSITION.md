# Đặc tả profile multi-cwe-v0.13

- **Ngày:** 2026-11-20.
- **Trạng thái:** profile ghép của chế độ **rà sâu**, thay `multi-cwe-v0.9` từ ngày này. Chế độ **quét thường** là
  `multi-cwe-v0.12`. Thiết kế và nghiệm thu: [docs/plans/multi-cwe.md](../../docs/plans/multi-cwe.md), mục 33.
- **Khác `multi-cwe-v0.9`:** chỉ thành viên của nhóm `sql-injection`.
  - `sql-injection-v0.5` thay `sql-injection-v0.3`, cùng công cụ, luật, `bandit.ini` và phép gộp.
  - Lượt Bandit lấy báo cáo JSON rồi tự viết SARIF (`json-to-sarif-v1`). Lý do: bộ định dạng SARIF của Bandit 1.9.4 có
    thể lỗi và làm mất mọi cảnh báo của lượt.
  - Năm thành viên còn lại giống hệt `multi-cwe-v0.9`: cùng manifest, cùng hash. Cách ghép là
    `family-composition-v0.2`.
- **`multi-cwe-v0.9` không đổi.** Đó là bản rà sâu đã đo ở mục 32 và trong đợt hai chế độ; đầu ra của các đợt đó gắn
  với nó.
- **Phạm vi tệp:** như v0.9, do thành viên chính `command-injection-v0.3` quyết định.
- **Mốc đối chứng:** `multi-cwe-v0.9`. Với cùng commit và khi Bandit của v0.9 viết được SARIF, đơn vị của mọi nhóm phải
  giống hệt. Phép so sánh `GET /scans/{v0.13}/compare/{v0.9}` cho mọi mục "không đổi". Với commit mà Bandit của v0.9
  lỗi, v0.13 có thêm cảnh báo Bandit.

| Nhóm phân tích | CWE | Profile thành viên | Kiểu | Ngôn ngữ |
|---|---|---|---|---|
| `command-injection` | CWE-78 | `command-injection-v0.3` | xếp hạng và gạn (G1–G4) | Python, JavaScript/TypeScript |
| `path-traversal` | CWE-22 | `path-traversal-v0.2` | bằng chứng an toàn | Python |
| `path-traversal` | CWE-22 | `path-traversal-js-v0.3` | phát hiện, gạn theo G6 | JavaScript/TypeScript |
| `sql-injection` | CWE-89 | **`sql-injection-v0.5`** | chỉ phát hiện và giữ; Bandit qua JSON | Python, JavaScript/TypeScript |
| `cross-site-scripting` | CWE-79 | `cross-site-scripting-v0.1` | chỉ phát hiện và giữ | JavaScript/TypeScript |
| `ssrf` | CWE-918 | `ssrf-v0.1` | chỉ phát hiện và giữ | Python, JavaScript/TypeScript |

**Thời gian tối đa:** bằng của `multi-cwe-v0.9`, vì số lượt và giới hạn thời gian của từng lượt không đổi.

**Giới hạn còn lại:** Bandit của nhóm CWE-78 (thành viên chính `command-injection-v0.3`) vẫn dùng bộ định dạng SARIF
của Bandit. Muốn đổi nó phải có một phiên bản mới của thành viên đó.
