# Sai lệch so với PROTOCOL-MERGE.md

`PROTOCOL-MERGE.md` (sha256 `fa7cc7ea…`, chốt 2026-11-16T11:16:06Z) không bị sửa.

## D1. Cách so vùng báo B608 với chuỗi literal (ghi sau lần chạy đầu trên SVEN, 2026-11-16)

**Lỗi tìm thấy sau khi đã thấy số đo SVEN.** Lần chạy đầu theo đúng giao thức cho:

- 58 liên kết; 322 mục trong vùng có nhãn;
- 119 cảnh báo B608 có lý do `not_sql_string_of_value`, xem `merge/measure-frozen.txt`.

**Chẩn đoán** (đọc trực tiếp vị trí trong mã và SARIF của Bandit, không dùng nhãn): trong 119
cảnh báo đó,

- **98 cảnh báo** có dòng đầu, cột đầu và cột cuối trùng đúng một chuỗi literal nhiều dòng, nhưng
  `endLine` của Bandit 1.9.4 không phải dòng cuối của chuỗi. Ví dụ:
  - `solrcheckup.py` ghi `303:13–304:8` cho một chuỗi `"""` trải nhiều dòng;
  - `sql_manager.py` ghi `11:22–12:12` cho một chuỗi kết thúc ở dòng 15.
- **19 cảnh báo** trùng hẳn một chuỗi literal, nhưng chuỗi đó không phải vế phải được gán, ví dụ
  `query = db.query("…")`. Đây là trường hợp đúng ra phải không nối.
- **2 cảnh báo** không bắt đầu tại chuỗi literal nào.

Luật lúc chốt so cả bốn tọa độ, nên loại cả 98 cảnh báo thuộc nhóm đầu. Trên dữ liệu phát triển chỉ
có một chuỗi nhiều dòng (dvpwa); ở đó `endLine` của Bandit tình cờ trùng dòng cuối, nên lỗi không lộ
ra.

**Sửa:**

- `string_link` so dòng đầu, cột đầu và cột cuối, không so `endLine`. Hai chuỗi literal không thể
  bắt đầu cùng vị trí.
- Phép thử "vùng báo nằm trong câu gán" cũng chỉ dùng điểm đầu của vùng báo. Lúc chốt, nó dùng cả
  điểm cuối, nên `endLine` sai của Bandit đẩy vùng báo ra ngoài câu gán. Vì vậy, sau sửa, lý do
  "không nằm trong câu gán đơn" giảm từ 43 xuống 18, còn các lý do được xét tiếp tăng theo: "biến bị
  gán lại" từ 59 lên 84, "không lời gọi thực thi nào nhận biến" từ 149 lên 202.
- Thêm kiểm thử `test_a_multi_line_literal_is_named_by_its_start_and_end_column`.
- Mục 2 của `profiles/sql-injection-v0.3/DETECTION.md` được chỉnh theo.

**Hash sau sửa:**

| File | sha256 |
|---|---|
| `sql_sites.py` | `b5ccd1272eced4771392d11fee13c6e7b8855407894ff9539a34a78fc0ac1d23` |
| `detection.py` | `8a041fab…`, không đổi |
| `profiles/sql-injection-v0.3/profile.json` | `5f33257e0909c8e7c5d2a27778309ff0c1bbbff9af4aa009ec43ad7cacd23c38` |
| `profiles/multi-cwe-v0.4/profile.json` | `24441fd8e0c4825a398baa19e23e4c26593dad0acfc9bba1cefcdf052091d0fc` |

`replay_merge.py` và `measure_merge.py` không đổi. Năm nguồn phát triển cho cùng kết quả như trước
khi sửa.

**Kiểm lại sau khi đo** (`merge/hashes-after.txt`), với `sha256sum`:

- `replay_merge.py`, `measure_merge.py` và `detection.py` vẫn bằng hash lúc chốt.
- `sql_sites.py` và hai `profile.json` bằng hash sau sửa ở bảng trên.
- `PROTOCOL-MERGE.md` và `PROTOCOL-SVEN.md` vẫn khớp file `.sha256` của chúng.

**Báo cáo:**

- Cả hai kết quả được báo:
  - theo giao thức lúc chốt: `merge/*-frozen.*`;
  - sau sửa D1: `merge/replay-v2*.json`, `merge/measure.*`.
- Rà thủ công dùng mẫu của bản sau sửa, vì đó là mã đi vào profile.
- Quy tắc đề xuất ở mục 5 được áp cho cả hai, và báo nếu hai kết quả cho kết luận khác nhau.
