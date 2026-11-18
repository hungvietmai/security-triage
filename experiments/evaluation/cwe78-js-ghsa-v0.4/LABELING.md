# Hướng dẫn gán nhãn: CWE-78 JavaScript/TypeScript, tập GHSA npm

Tệp này nằm trong danh sách băm của giao thức. Nhãn có ba giá trị: **Có lỗi**, **An toàn**,
**Chưa xác định**. Người gán là trợ lý AI chạy riêng, không phải trợ lý đã viết gói bằng chứng; nhãn
của họ không là nhãn chuẩn, và mọi số đo dựa trên chúng đều ghi rõ điều đó.

## Phần 1. Vị trí lỗi đã biết, gán trước khi quét

Gán **trước khi chạy bất kỳ công cụ nào** trên snapshot của tập này, chỉ từ advisory, bản vá của bên
bảo trì và mã của hai commit.

**Được dùng:** gói `packets/<ca>.md` (advisory, diff bản vá); lệnh git chỉ đọc trên
`repos/<owner>__<repo>`: `git show <commit>:<tệp>`, `git grep -n <mẫu> <commit>`,
`git diff <cha> <bản vá>`, `git ls-tree`. Không checkout, không chạy mã của kho.

**Không được dùng:** công cụ phân tích nào (CodeQL, Semgrep, ESLint, LSP, linter); kết quả của lượt
quét nào; mạng; nhãn của người gán khác.

Mỗi ca cho một bản ghi:

```json
{
  "case": "<tên ca>",
  "case_label": "labeled | chưa xác định",
  "weakness_kind": "shell_command | argument_injection | other",
  "sites": [
    {
      "file": "<đường dẫn trong kho>",
      "pre_line": 0,
      "call": "<mã của lời gọi, rút gọn>",
      "sink": "exec | execSync | spawn | spawnSync | execFile | execFileSync | fork | shelljs | other",
      "pre": "Có lỗi",
      "certainty": "cao | trung bình",
      "post_line": 0,
      "post": "An toàn | Chưa xác định | không còn lời gọi",
      "evidence_advisory": "<câu trích từ advisory>",
      "evidence_patch": "<hunk hay dòng của bản vá liên quan>",
      "reasoning": "<vì sao lời gọi này là điểm yếu advisory nói tới>"
    }
  ]
}
```

- `pre_line` là **dòng bắt đầu của biểu thức lời gọi** chạy lệnh (dòng có tên hàm, ví dụ
  `cp.exec(`), ở commit trước bản vá. Một vị trí được tính là "được báo" khi có ứng viên cùng tệp và
  bắt đầu đúng dòng đó.
- `weakness_kind`: `shell_command` khi dữ liệu vào chèn được cú pháp shell vào dòng lệnh;
  `argument_injection` khi lệnh không qua shell nhưng dữ liệu vào thành tùy chọn hay đối số của
  chương trình (CWE-88); `other` khi bản vá không sửa một lời gọi chạy lệnh nào.
- `post`: **An toàn** khi bản vá làm cho dữ liệu vào không còn chèn được cú pháp shell tại lời gọi
  (đổi sang `execFile` hay `spawn` không qua shell, trích dẫn hay kiểm tra đúng); **Chưa xác định**
  khi bản vá chỉ giảm bớt; **không còn lời gọi** khi lời gọi bị xóa.
- `case_label: chưa xác định` khi không xác định được lời gọi từ advisory và bản vá.

## Phần 2. Nhãn của ứng viên, gán sau khi quét

Gán sau lượt quét, **trước khi chấm**, trên gói `candidate-packets/<n>.md`. Gói chỉ có: kho, commit,
tệp, dòng bắt đầu của ứng viên và mã quanh dòng đó (hàm chứa lời gọi, các hàm cùng tệp nó gọi tới,
nơi giá trị đi vào). Gói **không** ghi công cụ nào báo, mức ưu tiên, quyết định giữ/gạn, ứng viên có
phải vị trí lỗi đã biết hay không, và không có advisory.

Người gán được đọc thêm mã của kho ở đúng commit đó bằng các lệnh git chỉ đọc ở Phần 1.

Câu hỏi cho mỗi ứng viên: **ở lời gọi này, giá trị do người dùng thư viện hay ứng dụng cung cấp có
thể chèn cú pháp shell vào dòng lệnh không?**

| Nhãn | Khi nào |
|---|---|
| **Có lỗi** | Có đường đi từ một giá trị bên ngoài (tham số của hàm được xuất, dữ liệu yêu cầu, tệp cấu hình do người dùng cung cấp, `process.argv`, biến môi trường) tới chuỗi lệnh mà không có bước trích dẫn hay kiểm tra làm mất cú pháp shell |
| **An toàn** | Dòng lệnh chỉ gồm hằng, số, hay giá trị đã được trích dẫn hoặc kiểm tra đúng; hoặc lời gọi không qua shell và đối số không thành tùy chọn nguy hiểm |
| **Chưa xác định** | Không đủ căn cứ trong mã để nói một trong hai, kể cả khi mục đích của gói là chạy lệnh do bên gọi đưa vào |

Mỗi nhãn ghi: `label`, `class` (với An toàn: `constant_command`, `numbers_only`,
`validated_or_escaped`, `internal_values_only`, `no_shell`, `not_a_command`), `reasoning` (một đến ba
câu, nêu dòng mã làm căn cứ), `labeler`.

**Người gán thứ hai.** Mọi ứng viên bị gạn (theo bất kỳ quy tắc nào) và một mẫu cố định các ứng viên
khác được một người gán thứ hai gán độc lập, không thấy nhãn của người thứ nhất. Hai nhãn khác nhau
thì giữ cả hai; khi tính quy tắc tích hợp, một ứng viên bị gạn mà **một** người gán nói "Có lỗi" hay
"Chưa xác định" được tính là gạn nhầm.
