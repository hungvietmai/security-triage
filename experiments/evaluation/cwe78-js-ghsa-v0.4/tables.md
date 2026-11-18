Bảng chính: 35 snapshot trước bản vá, lượt quét `completed`; 44 vị trí lỗi đã biết; 48 đơn vị.

| Cấu hình | Mục phải rà | Vị trí đã biết được báo | Bỏ sót | Có lỗi | An toàn | Chưa xác định / khác nhau | Chưa gán nhãn | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Semgrep riêng | 38 | 25 | 19 | 25 | 11 | 2 | 0 | 0,6944 | 0,5682 | 0,625 |
| CodeQL riêng | 14 | 12 | 32 | 13 | 1 | 0 | 0 | 0,9286 | 0,2727 | 0,4216 |
| ESLint riêng | 15 | 11 | 33 | 10 | 4 | 1 | 0 | 0,7143 | 0,25 | 0,3704 |
| Semgrep sàng lọc → CodeQL thẩm định (đề cương) | 7 | 6 | 38 | 6 | 1 | 0 | 0 | 0,8571 | 0,1364 | 0,2353 |
| (Semgrep ∪ ESLint) sàng lọc → CodeQL thẩm định | 11 | 10 | 34 | 10 | 1 | 0 | 0 | 0,9091 | 0,2273 | 0,3637 |
| Hợp mọi nguồn sau gộp | 48 | 31 | 13 | 32 | 14 | 2 | 0 | 0,6957 | 0,7045 | 0,7001 |
| Sau thẩm định hiện tại (`v0.3`, G1–G4) | 48 | 31 | 13 | 32 | 14 | 2 | 0 | 0,6957 | 0,7045 | 0,7001 |
| Sau bằng chứng mới (`v0.4`, thêm G5) | 48 | 31 | 13 | 32 | 14 | 2 | 0 | 0,6957 | 0,7045 | 0,7001 |

| Bước gạn | Đơn vị bị gạn | Theo nhãn | Có nhãn Có lỗi hay Chưa xác định |
|---|---:|---|---:|
| `v0.3` (G1–G4) | 0 | {} | 0 |
| `v0.4` (G1–G5) | 0 | {} | 0 |
| Chỉ G5 gạn | 0 | {} | 0 |
| G5 chứng minh nhưng giữ vì mâu thuẫn | 0 | {} | 0 |

| Bước | Lượt | Trung vị (giây) | Lớn nhất (giây) |
|---|---:|---:|---:|
| `codeql` | 69 | 7,58 | 11,94 |
| `codeql-create` | 69 | 4,78 | 8,63 |
| `codeql-evidence` | 69 | 3,97 | 4,73 |
| `codeql-version` | 69 | 0,41 | 0,47 |
| `eslint` | 69 | 0,41 | 6,13 |
| `eslint-version` | 69 | 0,11 | 0,11 |
| `semgrep` | 69 | 1,27 | 1,62 |
| `semgrep-evidence` | 69 | 1,12 | 6,13 |
| `semgrep-version` | 69 | 0,77 | 0,87 |
| `sink-locator` | 69 | 1,07 | 6,28 |

Quy tắc tích hợp: lợi ích False, không gạn nhầm True, tích hợp False.
Mục gộp nhầm theo phép kiểm đã khóa: 18 cảnh báo ở 5 đơn vị (trên 109 đơn vị kiểm; đọc lại ở D6 và figures.py).
