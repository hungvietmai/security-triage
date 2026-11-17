# Sai lệch so với PROTOCOL-SEMGREP-XSS.md

`sha256sum -c PROTOCOL-SEMGREP-XSS.sha256` sau lượt chạy và sau khi chấm: mọi tệp khớp. Ba container
chạy hết danh sách việc một lần, thoát với mã 0, không việc nào chạy lại (`runs/container-*.log`).
Không công cụ nào `failed` trên 120 snapshot.

## D1. Xác nhận tay không giấu được công cụ ở mức ca

**Giao thức nói:** người xét đọc từng vị trí trúng mà không biết công cụ hay luật nào đã báo.

**Đã xảy ra:**

- Gói xét (`score-hit-packets.txt`) đúng là không ghi công cụ hay luật.
- Nhưng lần chạy `score.py` đầu tiên, chưa có `--review`, đã in ra danh sách các ca chỉ Semgrep báo
  trúng (`semgrep_only_cases`) **trước khi** người xét đọc gói. Người xét vì vậy biết ca nào chỉ có
  Semgrep trúng.
- Dạng mã ở dòng trúng cũng có thể gợi ý công cụ: `innerHTML` là dạng Semgrep hay báo.

**Ảnh hưởng:**

- Không đổi quyết định. Tiêu chí 2 cần `G ≥ 258` mới đạt, trong khi chỉ có 9 ca chỉ Semgrep trúng.
- Tiêu chí 1 vẫn đạt nếu bỏ ca có vẻ trúng tình cờ ở Umbraco: `G = 8 ≥ 6`. Ca này là luật
  `prohibit-jquery-html` khớp một template `html` của Lit, dù dòng đó đúng là đoạn mã bản vá sửa.
- Các nhận định "đúng/sai/chưa xác định" giữ nguyên như đã ghi trong `hit-review.json`.

## Phân tích sau đo, không thuộc giao thức

Ghi ở `posthoc.json`, không đổi số nào của `score.json`.

- Nguồn của khối mục rà, theo luật và theo commit.
- Độ vững của tiêu chí 2 khi bỏ các commit nặng nhất.
- Cảnh báo biến mất sau bản vá ở các ca cả hai bỏ sót.
- Bản xuất mọi mục gộp với mã gốc của từng cảnh báo (`units-export.json`).
