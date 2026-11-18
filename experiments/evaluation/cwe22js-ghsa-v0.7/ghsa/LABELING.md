# Hướng dẫn gán nhãn: CWE-22 JavaScript/TypeScript, tập GHSA npm

Nhãn có ba giá trị: **Có lỗi**, **An toàn**, **Chưa xác định**. Người gán là trợ lý AI chạy riêng; chủ
đề án đã chấp nhận dùng nhãn và phân xử của trợ lý AI (2026-11-18). Mọi số đo dựa trên các nhãn này ghi
rõ nguồn nhãn.

## Phần 1. Vị trí lỗi đã biết, từ advisory và bản vá

Trên tập giữ lại, gán **trước khi chạy bất kỳ công cụ nào** trên snapshot của tập đó; chỉ từ advisory,
bản vá của bên bảo trì và mã của hai commit.

**Được dùng:** gói `site-packets/<ca>.md` (advisory, diff bản vá); lệnh git chỉ đọc trên
`repos/<owner>__<repo>`: `git show <commit>:<tệp>`, `git grep -n <mẫu> <commit>`,
`git diff <cha> <bản vá>`, `git ls-tree -r <commit>`. Không checkout, không chạy mã của kho.

**Không được dùng:** công cụ phân tích nào (CodeQL, Semgrep, ESLint, LSP, linter); kết quả của lượt
quét nào; mạng; nhãn của người gán khác.

Mỗi ca cho một bản ghi:

```json
{
  "case": "<tên ca>",
  "case_label": "labeled | chưa xác định",
  "weakness_kind": "path_traversal | zip_slip | other",
  "sites": [
    {
      "file": "<đường dẫn trong kho>",
      "pre_line": 0,
      "pre_end_line": 0,
      "call": "<mã của lời gọi, rút gọn>",
      "operation": "read | write | delete | serve | list | stat | other",
      "pre": "Có lỗi",
      "certainty": "cao | trung bình",
      "post_line": 0,
      "post_end_line": 0,
      "post": "An toàn | Chưa xác định | không còn lời gọi",
      "evidence_advisory": "<câu trích từ advisory>",
      "evidence_patch": "<hunk hay dòng của bản vá liên quan>",
      "reasoning": "<vì sao lời gọi này là điểm yếu advisory nói tới>"
    }
  ]
}
```

- Một **vị trí** là một lời gọi **thao tác hệ thống tệp** ở commit trước bản vá (đọc, ghi, xóa, liệt
  kê, `stat`, mở luồng, gửi tệp như `res.sendFile`, `send`, `serve-static`), mà đường dẫn của nó nhận
  dữ liệu vào advisory nói tới. Không phải lời gọi `path.join`/`path.resolve`, không phải hàm bao của
  chính gói: lời gọi thao tác tệp bên trong mới là vị trí.
- `pre_line` và `pre_end_line` là dòng bắt đầu và dòng kết thúc của **biểu thức lời gọi** đó.
- Một vị trí được tính là **được báo** khi có đơn vị cùng tệp mà dòng bắt đầu nằm trong
  `[pre_line, pre_end_line]`.
- Nhiều lời gọi cùng nhận dữ liệu đó và đều được bản vá sửa (thêm kiểm tra, đổi đường dẫn, bỏ lời
  gọi): mỗi lời gọi là một vị trí. Lời gọi bản vá không đụng tới thì không tính. Bản vá không sửa lời
  gọi nào: vị trí là lời gọi mà đúng trường dữ liệu advisory nêu đi tới.
- `weakness_kind`: `path_traversal` khi dữ liệu vào chứa `..`, dấu phân cách hay đường dẫn tuyệt đối
  làm lời gọi ra ngoài thư mục dự kiến; `zip_slip` khi tên mục của kho nén làm việc giải nén ghi ra
  ngoài thư mục đích; `other` khi bản vá không sửa một thao tác tệp nào (ví dụ chỉ sửa liên kết
  tượng trưng hay cấu hình).
- `post`: **An toàn** khi bản vá làm dữ liệu vào không còn ra ngoài thư mục dự kiến tại lời gọi;
  **Chưa xác định** khi bản vá chỉ giảm bớt; **không còn lời gọi** khi lời gọi bị xóa.
- `case_label: chưa xác định` khi không xác định được lời gọi từ advisory và bản vá.

## Phần 2. Nhãn của đơn vị được báo

Gán trên gói `unit-packets/<n>.md`. Gói chỉ có: kho, commit, tệp, dòng của đơn vị và mã quanh dòng đó.
Gói **không** ghi công cụ nào báo, quy tắc nào, quyết định giữ/gạn, đơn vị có phải vị trí lỗi đã biết
hay không, và không có advisory. Người gán được đọc thêm mã của kho ở đúng commit đó bằng các lệnh git
chỉ đọc ở Phần 1.

Câu hỏi cho mỗi đơn vị: **ở thao tác tệp tại dòng này, giá trị do một bên ngoài (người dùng ứng dụng,
bên gọi API công khai của thư viện, nội dung của kho nén hay tệp do người dùng đưa vào) có làm thao
tác đó truy cập một đường dẫn nằm ngoài thư mục mà mã dự định giới hạn không?**

| Nhãn | Khi nào |
|---|---|
| **Có lỗi** | Có đường đi từ một giá trị bên ngoài tới đường dẫn của thao tác, mã dự định giới hạn thao tác trong một thư mục (thư mục phục vụ, thư mục tải lên, thư mục giải nén, thư mục làm việc), và không có bước nào chặn `..`, dấu phân cách hay đường dẫn tuyệt đối |
| **An toàn** | Không giá trị bên ngoài nào đi tới đường dẫn; hoặc đường dẫn đã được chuẩn hóa và kiểm nằm trong thư mục đó; hoặc chỉ còn phần tên (`basename`, tên sinh ra, danh sách cho phép); hoặc dòng này không phải một thao tác tệp |
| **Chưa xác định** | Không đủ căn cứ trong mã để nói một trong hai, kể cả khi không rõ mã có dự định giới hạn đường dẫn hay không |

Mỗi nhãn ghi: `label`, `class` (với An toàn: `contained`, `name_only`, `not_external`,
`no_boundary_intended`, `not_a_file_access`), `reasoning` (một đến ba câu, nêu dòng mã làm căn cứ),
`labeler`. `no_boundary_intended` chỉ dùng khi mã rõ ràng được viết để truy cập đúng đường dẫn bên gọi
chọn (ví dụ một hàm thư viện nhận đường dẫn tệp làm tham số) và không có thư mục nào đường dẫn phải ở
trong; nếu không rõ, dùng Chưa xác định.
